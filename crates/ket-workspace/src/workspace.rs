mod attest;
mod binding;
pub(crate) mod bundles;
pub use bundles::ReviewedOffer;
mod candidate;
pub use candidate::{BlockedLandingRecord, CandidateFingerprint, CandidateScopeMode, LensCheckOptions};
pub(crate) mod change_set;
pub use change_set::{
    ChangeSetPublicationOptions, ChangeSetPublicationOutcome, DetachedChangeSetVerifyJob,
    HistoricalChangeSetEvidence, PreparedChangeSetLanding, PreverifiedChangeSet,
    PublishedChangeSetReport, VerifiedFrontierCheckout, WorkspaceChangeSetPublishOptions,
    WorkspaceChangeSetVerifyOptions,
};
pub mod shared_verify;
pub use shared_verify::{
    current_verification_subscriber_context, enter_verification_subscriber_context,
    graph_has_sensitive_nodes, DeliveryAuthorizerFn, JobResourceAcquirerFn,
    ScopedVerificationDiagnostics, SharedVerificationConfig, SharedVerificationCoordinator,
    SharedVerificationError, SharedVerificationKey, SharedVerificationKeyInput,
    SharedVerificationTelemetry, SubscriberCancelSignal, VerificationLeaseRecord,
    VerificationPriority, VerificationSubscriberContext, VerificationSubscriberGuard,
};
mod check;
pub mod commit;
pub use commit::{
    batch_operation_id, clear_pending_lens_submission, compute_lens_submission_fingerprint,
    generate_operation_id, load_pending_lens_submission, save_pending_lens_submission,
    semantic_patch_payload_digest, validate_operation_id, CommitContention, CommitRetryPolicy,
    LensLock, PendingLensBatch, PendingLensSubmission, SnapshotToken, SubmissionState,
    DEFAULT_COMMIT_INITIAL_BACKOFF_MS, DEFAULT_COMMIT_LOCK_TIMEOUT_MS,
    DEFAULT_COMMIT_MAX_BACKOFF_MS, DEFAULT_COMMIT_MAX_RETRIES, OPERATION_ID_METADATA_KEY,
};
mod config_inspect;
pub use config_inspect::{
    apply_sandbox_config, EffectiveSandboxCaps,
};
mod deps;
pub use deps::fingerprints as dependency_fingerprints;
pub use deps::{
    active_dependency_environment_lease_count, dependency_coalescing_stats, host_abi,
    normalize_manifest_path, sanitize_for_persistence, ComputedEnvironmentFingerprint,
    CrashRecoveryReport, DependencyCoalescingStats, DependencyConfig, DependencyInstallPolicy,
    EnvironmentOrigin, EnvironmentRecord, FingerprintInputsSummary, FingerprintPlatformContext,
    GenerationLeaseGuard, GenerationLeaseRecord, LensDepsState, LensEcosystemBinding,
    ProvisioningFailure, PruneGenerationsReport,
};
mod diagnostics;
pub mod genesis_worker;
mod goals;
mod proposal_change_sets;
mod revisions;
pub use goals::{
    add_goals, add_goals_bounded, build_goals_resource_response, external_selection,
    valid as valid_goal_id, GoalRecord, GoalRegistry, GoalStatus,
};
pub use revisions::SubmissionWorker;
use revisions::ProposalJournal;
mod discovery;
mod edit;
pub(crate) mod excision;
mod explain;
mod filesystem;
pub use explain::enrich_value_with_service_diagnostics;
pub use filesystem::{
    materialize_workspace_file_paths, materialize_workspace_file_paths_with_backend,
    probe_workspace_filesystem_paths, probe_workspace_filesystem_paths_with_backend,
    validate_workspace_destination_ownership, WorkspaceFilesystemMaterializeRequest,
    WorkspaceFilesystemProbeRequest,
};
pub use excision::{
    AdditionalRemovalsPlan, CosignatureImpact, InvariantConflict, ProposalApprovalImpact,
    UnaffectedSiblingGroup,
};
mod mcp_tools;
mod probes;
mod read;
mod readiness;
pub use readiness::{
    inspect_filesystem_diagnostics, inspect_filesystem_diagnostics_with_provider,
    inspect_workspace_readiness_readonly, inspect_workspace_readiness_with_env,
    readiness_request_from_mcp_args, CallerReadinessContext, CertificateReadinessSummary, DefaultFilesystemReadinessProvider,
    DependenciesReadinessSection, DependencyEcosystemReadiness, DiskReadinessSummary,
    ExternalPluginReadiness, FilesystemReadinessInput, FilesystemReadinessProvider,
    FilesystemReadinessSection, HostResourceProbe, MemoryReadinessSummary, MemoryTelemetry,
    OsHostResourceProbe, PrerequisiteStatus, ReadinessDiagnostic, ReadinessEnvironment,
    ResourceProbeOutcome, ResourceThresholds, ResourcesReadinessSection, RunnerCommandReadiness,
    RunnersReadinessSection, ScopedRightsReadinessSection, SynchronizationReadinessSection,
    ToolchainEntry, ToolchainsReadinessSection, TrustReadinessSection,
    WorkspaceProvisioningSection, WorkspaceReadinessReport, WorkspaceReadinessRequest,
    READINESS_REPORT_SCHEMA_VERSION,
};
mod readonly;
mod response;
pub(crate) mod revert;
pub use revert::{
    AffectedRevertNode, DownstreamDependentInfo, OriginChangeSetSummary, PersistentInvariantCheck,
    PreparedRevertExecution, PreparedRevertPayload, RevertAuthorizationPreview, RevertBlocker,
    RevertExecutionOutcome, RevertOverlapInfo, RevertPrepareOptions, RevertPreview,
    RevertPreviewRequest, RevertSelection, RevertSiblingInfo, RevertVerificationScope,
    SelectedRevertPatch, REVERT_DIGEST_METADATA_KEY, REVERT_OF_METADATA_KEY,
    REVERT_ORIGIN_CHANGE_SET_METADATA_KEY, REVERT_ORIGIN_ROOT_METADATA_KEY,
    REVERT_PREVIEW_ID_METADATA_KEY, REVERT_SCOPE_METADATA_KEY,
};
pub(crate) mod schema_change;
mod search_index;
mod search_index_v3;
mod secrets;
mod superposition;
mod media;
mod text;
pub use superposition::{add_ownership, format_superpositions_for_mcp, SuperpositionPolicy};
mod webhook;
mod witness_index;
use crate::security::{Context as SecurityContext, Forwarder, Kind, Restrictions};
pub use access::{policy_fingerprint, EffectivePolicy, ReadAuthoritySnapshot};
pub use discovery::{
    bound_tracks_response, build_explore_base_status, build_explore_direct,
    build_explore_response, build_explore_unfiltered, build_list_nodes_response,
    build_status_response, build_superpositions_resource_response, effective_file_path,
    execute_search_with_index, has_explore_options, has_status_options,
    merge_status_counterexamples, node_kind_str, DirectExploreInput, DirectStatusInput,
    DEFAULT_EXPLORE_SUMMARY_MODULE_LIMIT, DEFAULT_STATUS_HISTORY_LIMIT,
    DEFAULT_STATUS_INLINE_NODE_THRESHOLD, DEFAULT_STATUS_NODE_LIMIT, MAX_STATUS_NODE_LIMIT,
};
pub use search_index::SearchIndexCache;
pub use read::{
    classify_node_meta_read_access, classify_node_read_access, filter_status_payload_for_policy,
    filter_ui_state_for_policy, reject_read, render_safe_node_code, resolve_symbol_alias,
    NodeReadAccess, ReadContextData, ReadContextRef, ReadTracking, RegisteredWitnesses,
    WitnessSummary,
};
pub use witness_index::{
    derive_snapshot_index, resolve_live_index as resolve_live_witness_index, CachedWitnessState,
    DiscoveredWitnessIndex,
};
pub use readonly::{
    replay_frontier_graph_from_audit_readonly, replay_frontier_graph_readonly, FileMetadataStamp,
    ReadOnlyWorkspaceSnapshot, WorkspaceDirFingerprint,
};
pub use secrets::{
    DecryptedGraphView, GrantScopeReport, RevokeScopeReport, ScopeAuditEntry, SecretAuditReport,
    SecretKeyAuditEntry, SecretNeedsRotationEntry, SetConfidentialityReport, SetSecretReport,
    SetSecretRequest, ShredScopeReport,
};
pub use ket_crypto::{
    canonical_proposal_approval_payload, canonical_read_payload, canonical_rpc_action_payload,
};
pub use webhook::{
    compute_webhook_signature, deliver_webhook_json, flush_webhook_outbox,
    flush_webhook_outbox_redacted, load_webhook_outbox, verify_webhook_signature,
    HttpProposalWebhookHook, WebhookConfig, WebhookFlushReport, WebhookOutbox, WebhookOutboxEntry,
    WebhookOutboxStatus,
};
use webhook::{spawn_outbox_flush, stage_outbox_for_transaction, StagingProposalWebhookHook};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand_core::{OsRng, RngCore};

use crate::object_store::{CheckpointPrefixCache, ContentObjectStore, FrontierCheckpoint};
use crate::remote::ExcisionSyncRecord;
use crate::transaction::{
    bytes_digest, combine_revision, file_digest, file_sha512_state, file_tail_fingerprint,
    revision, JournalFileUpdate, Transaction,
};
use crate::write_atomic;
use ket_core::{
    apply_patch_set, format_info_flow_violations, hash_body, hash_contract,
    proposal_patch_ids_digest, validate_patch_info_flow, ActorType, Assumption,
    BilingualMigrationTracker, BilingualNode, CausalPatch, CounterexampleTrace, DataWitness,
    EdgeKind, FinalityController, FrontierId, GitExportPolicy, GraphOp, InfoFlowContext, KetRepo,
    LandingAuthorization, LivePairState, MetricsTracker, MigrationStatus, NarrativeEntry,
    NarrativeLedger, NodeId, NodeKind, PatchId, PersistedTrackState, Principal, Proposal,
    ProposalApprovalRecord, ProposalEvent, RedactionRegistry, SecretScopeConfig, SemanticGraph,
    SolveReport, TrackDefinition, TrackManager, TrackState, TrackUpdate, VerificationResult,
    VerificationTier, VerificationTimings, Witness,
};
pub use ket_core::TracksConfig;
use ket_crypto::persistence::{read_json_lines_with_bytes, WorkspaceLock};
use ket_crypto::schema;
use ket_crypto::{
    allows_pattern, authorize_cosigner_with_context, build_slsa_provenance_bundle,
    canonical_release_root_recovery_bytes, patch_digest_sha512,
    sign_patch, sign_slsa_provenance_bundle, verify_crl_offline, verify_landing_approval,
    verify_patch_signature, verify_release_rotation_attestation, ActorKeyPair, AuthDecision,
    CapabilityPolicy, KeyRegistry, LmsReleaseAttestation, LmsReleaseKeyPair,
    LmsReleasePublicKey, PatchLogStore, ProvenanceBuildInput, ReleaseManifest,
    ReleaseRootRecoveryAuthorization, ReleaseRotationAttestation, ReleaseTrustRoot,
    ReleaseTrustRootStatus, ShortLivedCert, SignedCrl, SlsaProvenanceBundle,
};
use ket_lang::cache::{
    config_and_asset_digest_checked, environment_fingerprint_for_lang,
    expand_local_closure_with_completeness, graph_nondeterminism_reason, hash_witness_batch,
    sandbox_policy_bypass_reason, subgraph_nondeterminism_reason, verifier_fingerprint_for_custom,
    witness_subgraph_nodes, CacheLookupResult, CachedVerificationPayload, DeterminismTier,
    VerificationCacheKey,
};
use ket_lang::suites::TestPolicy;
use ket_lang::{
    create_default_language_registry,
    relink_advanced_frontier_on_repo, replay_frontier_batch_on_repo, try_asset_node_with_store,
    unsafe_unsandboxed_env_enabled, ExternalLanguagePluginPin, IncrementalRelinkReport,
    LanguageBindRequest, LanguageBindResult, LanguageRegistry, SandboxPolicy,
    StorageCodecRegistry, VerificationCache, VerificationCacheConfig, WarmVerificationPool,
};
pub use genesis_worker::{
    ensure_genesis_in_child_if_needed, genesis_already_published, run_genesis_worker,
    run_genesis_worker_for_exit, scrubbed_genesis_env, set_genesis_worker_unsafe_unsandboxed,
    sweep_stale_genesis_artifacts, use_genesis_worker_process, GENESIS_IN_PROCESS_ENV,
};
pub use probes::{finality_events, run_probe_worker, use_probe_process};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{json, Value};
use sha2::{Digest, Sha512};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpProfile {
    Full,
    Agent,
}

impl McpProfile {
    /// Return whether `name` is permitted to be dispatched under this MCP profile.
    pub fn allows_tool(self, name: &str) -> bool {
        match self {
            Self::Agent => matches!(
                name,
                "ket_explore"
                    | "ket_search"
                    | "ket_read"
                    | "ket_changes"
                    | "ket_check"
                    | "ket_land"
                    | "ket_resolve"
            ),
            Self::Full => matches!(
                name,
                "ket_status"
                    | "ket_explore"
                    | "ket_search"
                    | "ket_list_nodes"
                    | "ket_read"
                    | "ket_changes"
                    | "ket_diff"
                    | "ket_check"
                    | "ket_edit"
                    | "ket_land"
                    | "ket_solve"
                    | "ket_resolve"
                    | "ket_resolve_superposition"
                    | "ket_withdraw"
                    | "ket_story"
                    | "ket_releases"
                    | "ket_tracks"
                    | "ket_track_show"
                    | "ket_track_create"
                    | "ket_track_update"
                    | "ket_track_set_default"
                    | "ket_track_delete"
                    | "ket_proposal_inspect"
                    | "ket_proposal_revise"
                    | "ket_proposal_review"
                    | "ket_proposal_withdraw"
                    | "ket_proposal_verify"
                    | "ket_goal_create"
                    | "ket_goal_complete"
                    | "ket_goal_revert"
                    | "ket_proposal_create"
                    | "ket_proposal_combine"
                    | "ket_proposal_approve"
                    | "ket_integrate"
                    | "ket_security_response"
                    | "ket_excise_actor"
                    | "ket_metrics"
                    | "ket_config"
                    | "ket_readiness"
                    | "ket_migration_register"
                    | "ket_migration_verify"
                    | "ket_migration_status"
                    | "ket_migration_cutover"
                    | "ket_pin_counterexample"
            ),
        }
    }
}

pub(crate) fn validate_patch_paths_on_graph(
    graph: &SemanticGraph,
    patch: &CausalPatch,
) -> Result<(), String> {
    ket_core::validate_metadata(&patch.metadata)?;
    for op in &patch.mutates {
        ket_core::validate_graph_op_paths(op, Some(graph))?;
        if let Some(blob_ref) = op.blob_ref() {
            blob_ref.validate()?;
        }
    }
    Ok(())
}

pub fn check_tool_profile(profile: McpProfile, name: &str) -> Result<(), String> {
    if profile.allows_tool(name) {
        return Ok(());
    }
    if McpProfile::Full.allows_tool(name) {
        return Err(format!(
            "Tool '{name}' is not allowed under {profile:?} MCP profile"
        ));
    }
    Err(format!("Unknown ket tool: {name}"))
}

pub fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Generate a cryptographically random replay-protection nonce for signed RPC actions.
pub fn generate_action_nonce() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|e| format!("Failed to generate action nonce: {e}"))?;
    Ok(hex::encode(bytes))
}

/// Sign a canonical state-mutating daemon RPC action payload client-side using ML-DSA-87.
pub fn sign_rpc_action(
    action: &str,
    workspace_id: &str,
    frontier: &str,
    signer: &ActorKeyPair,
    target: &Value,
    nonce: &str,
    timestamp: u64,
) -> Result<String, String> {
    let payload = canonical_rpc_action_payload(
        action,
        workspace_id,
        frontier,
        &signer.actor_id,
        target,
        nonce,
        timestamp,
    )?;
    signer.sign_bytes(&payload)
}

/// Attach ML-DSA-87 authentication fields to `ket_read` arguments for tracked reads.
pub fn sign_read_args(
    signer: &ActorKeyPair,
    mut args: Value,
    cert: Option<&ShortLivedCert>,
) -> Result<Value, String> {
    let target = ket_crypto::canonical_read_target(&args)?;
    let timestamp = unix_now_secs();
    let payload = canonical_read_payload(&signer.actor_id, &target, timestamp)?;
    let sig = signer.sign_bytes(&payload)?;
    args["actorId"] = json!(signer.actor_id);
    args["timestamp"] = json!(timestamp);
    args["readSignature"] = json!(sig);
    if let Some(c) = cert {
        args["cert"] = json!(c);
    }
    Ok(args)
}

type CosignerGrant = (ActorKeyPair, Option<ShortLivedCert>);
type BoundLandingAuth = (LandingAuthorization, Option<CosignerGrant>);

fn is_default_git_export_policy(policy: &GitExportPolicy) -> bool {
    *policy == GitExportPolicy::default()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteConfig {
    pub url: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedKetConfig {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub remotes: BTreeMap<String, RemoteConfig>,
    pub superposition: SuperpositionPolicy,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub require_explicit_goals: bool,
    pub version: u32,
    pub domain: String,
    pub policies: BTreeMap<String, CapabilityPolicy>,
    pub public_keys: BTreeMap<String, String>,
    #[serde(default)]
    pub human_actors: BTreeSet<String>,
    #[serde(default)]
    pub webhook_urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tracks: Option<TracksConfig>,
    #[serde(default)]
    pub tests: TestPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deps: Option<DependencyConfig>,
    #[serde(default)]
    pub access: AccessControl,
    #[serde(default)]
    pub trusted_ca_keys: BTreeMap<String, String>,
    #[serde(default)]
    pub revoked_cert_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signed_crls: Vec<SignedCrl>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub release_trust_roots: Vec<ReleaseTrustRoot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(default)]
    pub policy_model_version: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_plugins: Vec<ExternalLanguagePluginPin>,
    #[serde(default, skip_serializing_if = "is_default_git_export_policy")]
    pub git_export: GitExportPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formatters: Option<ket_lang::ProjectionFormatters>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_projection: Option<ket_core::CanonicalProjectionConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format_activation: Option<ket_crypto::change_set::FormatActivationRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_anchor_mac: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PersistedKetConfigWire {
    #[serde(default)]
    remotes: BTreeMap<String, RemoteConfig>,
    #[serde(default)]
    superposition: SuperpositionPolicy,
    #[serde(default)]
    require_explicit_goals: bool,
    #[serde(
        rename = "schemaVersion",
        default,
        deserialize_with = "ket_crypto::schema::check_version"
    )]
    _schema_version: bool,
    version: u32,
    domain: String,
    policies: BTreeMap<String, CapabilityPolicy>,
    public_keys: BTreeMap<String, String>,
    #[serde(default)]
    human_actors: BTreeSet<String>,
    #[serde(default)]
    webhook_urls: Vec<String>,
    #[serde(default)]
    tracks: Option<TracksConfig>,
    #[serde(default)]
    tests: TestPolicy,
    #[serde(default)]
    deps: Option<DependencyConfig>,
    #[serde(default)]
    access: AccessControl,
    #[serde(default)]
    trusted_ca_keys: BTreeMap<String, String>,
    #[serde(default)]
    revoked_cert_ids: Vec<String>,
    #[serde(default)]
    signed_crls: Vec<SignedCrl>,
    #[serde(default)]
    release_trust_roots: Vec<ReleaseTrustRoot>,
    #[serde(default)]
    pub(crate) key_id: Option<String>,
    #[serde(default)]
    policy_model_version: u32,
    #[serde(default)]
    external_plugins: Vec<ExternalLanguagePluginPin>,
    #[serde(default)]
    git_export: GitExportPolicy,
    #[serde(default)]
    formatters: Option<ket_lang::ProjectionFormatters>,
    #[serde(default)]
    canonical_projection: Option<ket_core::CanonicalProjectionConfig>,
    #[serde(default)]
    format_activation: Option<ket_crypto::change_set::FormatActivationRecord>,
    #[serde(default)]
    trust_anchor_mac: Option<String>,
}

impl<'de> serde::Deserialize<'de> for PersistedKetConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = PersistedKetConfigWire::deserialize(deserializer)?;
        Ok(Self {
            remotes: wire.remotes,
            superposition: wire.superposition,
            require_explicit_goals: wire.require_explicit_goals,
            version: wire.version,
            domain: wire.domain,
            policies: wire.policies,
            public_keys: wire.public_keys,
            human_actors: wire.human_actors,
            webhook_urls: wire.webhook_urls,
            tracks: wire.tracks,
            tests: wire.tests,
            deps: wire.deps,
            access: wire.access,
            trusted_ca_keys: wire.trusted_ca_keys,
            revoked_cert_ids: wire.revoked_cert_ids,
            signed_crls: wire.signed_crls,
            release_trust_roots: wire.release_trust_roots,
            key_id: wire.key_id,
            policy_model_version: wire.policy_model_version,
            external_plugins: wire.external_plugins,
            git_export: wire.git_export,
            formatters: wire.formatters,
            canonical_projection: wire.canonical_projection,
            format_activation: wire.format_activation,
            trust_anchor_mac: wire.trust_anchor_mac,
        })
    }
}

impl PersistedKetConfig {
    pub(crate) fn validate_version(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!("Unsupported config.json version {}. Upgrade ket.", self.version));
        }
        Ok(())
    }
}

pub(crate) struct WorkspaceState {
    pub(crate) track: PersistedTrackState,
    pub(crate) patch_counter: usize,
    pub(crate) log_entry_count: usize,
    pub(crate) log_tip: Option<String>,
    pub(crate) frontier_tips: BTreeMap<FrontierId, Vec<String>>,
    pub(crate) finality: FinalityController,
    pub(crate) pending: Vec<CausalPatch>,
    pub(crate) pending_certs: BTreeMap<String, (ShortLivedCert, String)>,
    pub(crate) pending_cosigner_certs: BTreeMap<String, ShortLivedCert>,
    pub(crate) pending_change_sets: BTreeMap<String, ket_crypto::change_set::SignedChangeSet>,
    pub(crate) superposition_change_sets: BTreeMap<String, ket_crypto::change_set::SignedChangeSet>,
    pub(crate) restrictions: Restrictions,
    pub(crate) quarantined_patches: Vec<QuarantinedPatch>,
    pub(crate) superpositions: Vec<ket_core::SuperpositionNode>,
    pub(crate) conflicts: Vec<ket_core::CausalConflict>,
    pub(crate) proposal_journal: ProposalJournal,
    pub(crate) goals: GoalRegistry,
    pub(crate) consumed_action_nonces: Vec<ConsumedActionNonce>,
    pub(crate) excision_records: Vec<ExcisionSyncRecord>,
    pub releases: crate::releases::Releases,
    pub(crate) remote_sync_anchors: BTreeMap<String, RemoteSyncAnchor>,
    pub(crate) format_activation: Option<ket_crypto::change_set::FormatActivationRecord>,
    pub(crate) trust_anchor_mac: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WorkspaceStateWire {
    #[serde(
        rename = "schemaVersion",
        default,
        deserialize_with = "ket_crypto::schema::check_version"
    )]
    _schema_version: bool,
    tracks: BTreeMap<String, TrackState>,
    proposals: BTreeMap<String, Proposal>,
    #[serde(default)]
    patch_catalog: BTreeMap<PatchId, CausalPatch>,
    #[serde(default)]
    excised_patch_ids: BTreeSet<PatchId>,
    #[serde(default)]
    default_landing: Option<String>,
    #[serde(default)]
    default_proposal_base: Option<String>,
    #[serde(default)]
    pub(crate) patch_counter: usize,
    #[serde(default)]
    log_entry_count: usize,
    #[serde(default)]
    log_tip: Option<String>,
    #[serde(default)]
    frontier_tips: BTreeMap<FrontierId, Vec<String>>,
    #[serde(default)]
    finality: FinalityController,
    #[serde(default)]
    pending: Vec<CausalPatch>,
    #[serde(default)]
    pending_certs: BTreeMap<String, (ShortLivedCert, String)>,
    #[serde(default)]
    pending_cosigner_certs: BTreeMap<String, ShortLivedCert>,
    #[serde(default)]
    pending_change_sets: BTreeMap<String, ket_crypto::change_set::SignedChangeSet>,
    #[serde(default)]
    superposition_change_sets: BTreeMap<String, ket_crypto::change_set::SignedChangeSet>,
    #[serde(default)]
    restrictions: Restrictions,
    #[serde(default)]
    quarantined_patches: Vec<QuarantinedPatch>,
    #[serde(default)]
    superpositions: Vec<ket_core::SuperpositionNode>,
    #[serde(default)]
    conflicts: Vec<ket_core::CausalConflict>,
    #[serde(default)]
    goals: GoalRegistry,
    #[serde(default)]
    proposal_journal: ProposalJournal,
    #[serde(default)]
    consumed_action_nonces: Vec<ConsumedActionNonce>,
    #[serde(default)]
    excision_records: Vec<ExcisionSyncRecord>,
    #[serde(default)]
    releases: crate::releases::Releases,
    #[serde(default)]
    remote_sync_anchors: BTreeMap<String, RemoteSyncAnchor>,
    #[serde(default)]
    format_activation: Option<ket_crypto::change_set::FormatActivationRecord>,
    #[serde(default)]
    trust_anchor_mac: Option<String>,
}

/// Last cryptographically verified remote audit history anchored for a given remote target,
/// preventing silent unauthorized history rewrites and protocol downgrades on subsequent pulls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteSyncAnchor {
    pub audit: Vec<String>,
    pub excision_epoch: u64,
    pub latest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frontier: Option<FrontierId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synced_at_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format_activation: Option<ket_crypto::change_set::FormatActivationRecord>,
}

const MAX_QUARANTINED_PATCHES: usize = 512;
const DEFAULT_ACTION_MAX_AGE_SECS: u64 = 300;
const MAX_CONSUMED_ACTION_NONCES: usize = 4096;
/// Default maximum number of metric events retained in `.ket/metrics.jsonl` before rotation.
pub const DEFAULT_MAX_METRICS_EVENTS: usize = 10_000;
/// Default maximum byte size of `.ket/metrics.jsonl` before oldest entries are rotated out.
pub const DEFAULT_MAX_METRICS_BYTES: usize = 4 * 1024 * 1024;

/// Structured rejection record for a stale or unauthorized pending patch quarantined by `solve_repo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuarantinedPatch {
    pub patch_id: PatchId,
    pub author: String,
    pub reason: String,
    pub quarantined_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsumedActionNonce {
    pub nonce: String,
    pub timestamp: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WorkspaceStateRef<'a> {
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    proposal_journal: &'a ProposalJournal,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    goals: &'a GoalRegistry,
    tracks: &'a BTreeMap<String, TrackState>,
    proposals: &'a BTreeMap<String, Proposal>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    patch_catalog: &'a BTreeMap<PatchId, CausalPatch>,
    excised_patch_ids: &'a BTreeSet<PatchId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    default_landing: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    default_proposal_base: &'a Option<String>,
    pub(crate) patch_counter: usize,
    log_entry_count: usize,
    log_tip: &'a Option<String>,
    frontier_tips: &'a BTreeMap<FrontierId, Vec<String>>,
    finality: &'a FinalityController,
    pending: &'a Vec<CausalPatch>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pending_certs: &'a BTreeMap<String, (ShortLivedCert, String)>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pending_cosigner_certs: &'a BTreeMap<String, ShortLivedCert>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pending_change_sets: &'a BTreeMap<String, ket_crypto::change_set::SignedChangeSet>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    superposition_change_sets: &'a BTreeMap<String, ket_crypto::change_set::SignedChangeSet>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    quarantined_patches: &'a Vec<QuarantinedPatch>,
    restrictions: &'a Restrictions,
    superpositions: &'a Vec<ket_core::SuperpositionNode>,
    conflicts: &'a Vec<ket_core::CausalConflict>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    consumed_action_nonces: &'a Vec<ConsumedActionNonce>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    excision_records: &'a Vec<ExcisionSyncRecord>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    releases: &'a crate::releases::Releases,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    remote_sync_anchors: &'a BTreeMap<String, RemoteSyncAnchor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    format_activation: &'a Option<ket_crypto::change_set::FormatActivationRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trust_anchor_mac: &'a Option<String>,
}

impl Serialize for WorkspaceState {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        WorkspaceStateRef {
            tracks: &self.track.tracks,
            proposals: &self.track.proposals,
            patch_catalog: &self.track.patch_catalog,
            excised_patch_ids: &self.track.excised_patch_ids,
            default_landing: &self.track.default_landing,
            default_proposal_base: &self.track.default_proposal_base,
            patch_counter: self.patch_counter,
            log_entry_count: self.log_entry_count,
            log_tip: &self.log_tip,
            frontier_tips: &self.frontier_tips,
            finality: &self.finality,
            pending: &self.pending,
            pending_certs: &self.pending_certs,
            pending_cosigner_certs: &self.pending_cosigner_certs,
            pending_change_sets: &self.pending_change_sets,
            superposition_change_sets: &self.superposition_change_sets,
            quarantined_patches: &self.quarantined_patches,
            restrictions: &self.restrictions,
            superpositions: &self.superpositions,
            conflicts: &self.conflicts,
            proposal_journal: &self.proposal_journal,
            goals: &self.goals,
            consumed_action_nonces: &self.consumed_action_nonces,
            excision_records: &self.excision_records,
            releases: &self.releases,
            remote_sync_anchors: &self.remote_sync_anchors,
            format_activation: &self.format_activation,
            trust_anchor_mac: &self.trust_anchor_mac,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for WorkspaceState {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = WorkspaceStateWire::deserialize(deserializer)?;
        Ok(Self {
            track: PersistedTrackState {
                tracks: wire.tracks,
                proposals: wire.proposals,
                patch_catalog: wire.patch_catalog,
                excised_patch_ids: wire.excised_patch_ids,
                default_landing: wire.default_landing,
                default_proposal_base: wire.default_proposal_base,
            },
            patch_counter: wire.patch_counter,
            log_entry_count: wire.log_entry_count,
            log_tip: wire.log_tip,
            frontier_tips: wire.frontier_tips,
            finality: wire.finality,
            pending: wire.pending,
            pending_certs: wire.pending_certs,
            pending_cosigner_certs: wire.pending_cosigner_certs,
            pending_change_sets: wire.pending_change_sets,
            superposition_change_sets: wire.superposition_change_sets,
            quarantined_patches: wire.quarantined_patches,
            restrictions: wire.restrictions,
            superpositions: wire.superpositions,
            conflicts: wire.conflicts,
            proposal_journal: wire.proposal_journal,
            goals: wire.goals,
            consumed_action_nonces: wire.consumed_action_nonces,
            excision_records: wire.excision_records,
            releases: wire.releases,
            remote_sync_anchors: wire.remote_sync_anchors,
            format_activation: wire.format_activation,
            trust_anchor_mac: wire.trust_anchor_mac,
        })
    }
}

/// Per-phase startup timings recorded by [`KetWorkspaceServer::new`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupTimings {
    pub used_prefix_cache: bool,
    pub log_open_and_verify_us: u64,
    pub state_load_us: u64,
    pub revision_us: u64,
    pub checkpoint_hydrate_us: u64,
    pub dag_restore_us: u64,
    pub suffix_replay_us: u64,
    pub total_us: u64,
}

#[derive(Debug, Clone)]
struct PersistedLogDigest {
    entry_count: usize,
    byte_len: usize,
    raw_sha512: String,
    tip_hash: String,
}

#[derive(Clone)]
struct AppendFileState {
    entry_count: usize,
    byte_len: u64,
    hasher: Sha512,
    sha512_hex: String,
    tip_hash: Option<String>,
}

impl std::fmt::Debug for AppendFileState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppendFileState")
            .field("entry_count", &self.entry_count)
            .field("byte_len", &self.byte_len)
            .field("sha512_hex", &self.sha512_hex)
            .field("tip_hash", &self.tip_hash)
            .finish_non_exhaustive()
    }
}

impl AppendFileState {
    fn empty(tip_hash: Option<String>) -> Self {
        let hasher = Sha512::new();
        let sha512_hex = hex::encode(hasher.clone().finalize());
        Self {
            entry_count: 0,
            byte_len: 0,
            hasher,
            sha512_hex,
            tip_hash,
        }
    }

    fn from_bytes(entry_count: usize, bytes: &[u8], tip_hash: Option<String>) -> Self {
        let mut hasher = Sha512::new();
        hasher.update(bytes);
        let sha512_hex = hex::encode(hasher.clone().finalize());
        Self {
            entry_count,
            byte_len: bytes.len() as u64,
            hasher,
            sha512_hex,
            tip_hash,
        }
    }

    fn from_hasher(
        entry_count: usize,
        byte_len: u64,
        hasher: Sha512,
        tip_hash: Option<String>,
    ) -> Self {
        let sha512_hex = hex::encode(hasher.clone().finalize());
        Self {
            entry_count,
            byte_len,
            hasher,
            sha512_hex,
            tip_hash,
        }
    }

    fn advanced(&self, new_entry_count: usize, suffix: &str, new_tip: Option<String>) -> Self {
        let mut hasher = self.hasher.clone();
        hasher.update(suffix.as_bytes());
        let sha512_hex = hex::encode(hasher.clone().finalize());
        Self {
            entry_count: new_entry_count,
            byte_len: self.byte_len.saturating_add(suffix.len() as u64),
            hasher,
            sha512_hex,
            tip_hash: new_tip,
        }
    }
}

#[derive(Debug, Clone)]
struct LastCheckpointState {
    graph: SemanticGraph,
    label: String,
    checkpoint: FrontierCheckpoint,
}

impl LastCheckpointState {
    fn new(graph: SemanticGraph, label: String, mut checkpoint: FrontierCheckpoint) -> Self {
        if checkpoint.base_checkpoint.is_none() {
            checkpoint.node_headers.clear();
        }
        Self {
            graph,
            label,
            checkpoint,
        }
    }
}

pub(crate) fn read_optional_bytes(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("Read {}: {e}", path.display())),
    }
}

fn elapsed_us(start: Instant) -> u64 {
    start.elapsed().as_micros() as u64
}

/// Legacy request encoding, retained only to identify old signatures.
#[deprecated(
    since = "0.2.0",
    note = "Use prepareOnly and ket_crypto::sign_patch on the returned unsignedPatch"
)]
pub fn canonical_client_edit_payload(actor_id: &str, module: &str, code: &str) -> Vec<u8> {
    format!("ket-client-edit-v1:{actor_id}:{module}:{code}").into_bytes()
}

#[deprecated(
    since = "0.2.0",
    note = "Use ket_crypto::sign_landing_approval on the LandingAuthorization envelope returned by prepareOnly"
)]
pub fn canonical_human_cosign_payload(actor_id: &str, module: &str, code: &str) -> Vec<u8> {
    format!("ket-human-cosign-v1:{actor_id}:{module}:{code}").into_bytes()
}

pub type CustomVerifierFn =
    Arc<dyn Fn(&SemanticGraph, &[Witness]) -> VerificationResult + Send + Sync>;

#[derive(Clone)]
struct VerifierHook(CustomVerifierFn);

impl std::fmt::Debug for VerifierHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VerifierHook(..)")
    }
}

const CUSTOM_CACHE_MARKERS: &[&str] = &[
    "tsconfig.json",
    "package.json",
    "Cargo.toml",
    "Cargo.lock",
    "pyproject.toml",
];

const MAX_VERIFIED_CLEAN_ROOTS: usize = 1_024;

fn clean_root_cache_key(root: &str, policy_salt: &str, env_token: &str) -> String {
    format!("{root}|{policy_salt}|{env_token}")
}

fn record_verified_clean_root(
    roots: &RwLock<BTreeSet<String>>,
    root: &str,
    policy_salt: &str,
    env_token: Option<&str>,
) {
    let Some(env_token) = env_token else {
        return;
    };
    let mut guard = roots
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.len() >= MAX_VERIFIED_CLEAN_ROOTS {
        guard.clear();
    }
    guard.insert(clean_root_cache_key(root, policy_salt, env_token));
}

fn contains_verified_clean_root(
    roots: &RwLock<BTreeSet<String>>,
    root: &str,
    policy_salt: &str,
    env_token: Option<&str>,
) -> bool {
    let Some(env_token) = env_token else {
        return false;
    };
    roots
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains(&clean_root_cache_key(root, policy_salt, env_token))
}

fn language_clean_root_token(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    policy: &SandboxPolicy,
    policy_salt: &str,
) -> Option<String> {
    let lang_token =
        ket_lang::warm::graph_verification_environment_token(graph, policy, policy_salt).ok()?;
    let adapters = registry.witness_registry_fingerprints().ok()?;
    if adapters.values().any(|fp| fp == "uncacheable") {
        return None;
    }
    let mut h = Sha512::new();
    h.update(b"ket-lang-clean-root-v1:");
    h.update(lang_token.as_bytes());
    for (id, fp) in &adapters {
        h.update([0u8]);
        h.update(id.as_bytes());
        h.update([0u8]);
        h.update(fp.as_bytes());
    }
    Some(hex::encode(&h.finalize()[..32]))
}

fn custom_clean_root_token(custom_fp: &str, env_fp: &str, cfg_digest: &str) -> String {
    let mut h = Sha512::new();
    h.update(b"ket-custom-clean-root-v1:");
    for part in [custom_fp, env_fp, cfg_digest] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    hex::encode(&h.finalize()[..32])
}

fn custom_clean_root_token_for(
    custom_fp: &str,
    graph: &SemanticGraph,
    policy: &SandboxPolicy,
) -> Option<String> {
    if sandbox_policy_bypass_reason(policy).is_some()
        || graph_nondeterminism_reason(graph).is_some()
    {
        return None;
    }
    let cfg = config_and_asset_digest_checked(graph, CUSTOM_CACHE_MARKERS, None).ok()?;
    let env = environment_fingerprint_for_lang("*", policy).ok()?;
    Some(custom_clean_root_token(custom_fp, &env, &cfg))
}

fn compute_workspace_policy_salt(
    tests: &TestPolicy,
    deps_config: Option<&deps::DependencyConfig>,
) -> String {
    let mut h = Sha512::new();
    h.update(b"ket-ws-verify-policy-v1:");
    h.update([u8::from(tests.red_to_green)]);
    h.update(tests.timeout_seconds.unwrap_or(0).to_be_bytes());
    h.update(tests.non_determinism_policy.tag().as_bytes());
    h.update([0u8]);
    for (runner, argv) in &tests.runners {
        h.update(format!("{runner:?}").as_bytes());
        h.update([0u8]);
        for arg in argv {
            h.update(arg.as_bytes());
            h.update([0u8]);
        }
    }
    h.update(tests.overlap_policy.tag().as_bytes());
    h.update([
        u8::from(tests.batching.unwrap_or(false)),
        u8::from(tests.batching.is_some()),
        u8::from(tests.warm_workers.unwrap_or(false)),
        u8::from(tests.warm_workers.is_some()),
        u8::from(tests.reuse_cargo_artifacts.unwrap_or(true)),
        u8::from(tests.reuse_cargo_artifacts.is_some()),
    ]);
    if let Ok(raw) = serde_json::to_vec(&tests.runner_plugins) {
        h.update((raw.len() as u64).to_be_bytes());
        h.update(&raw);
    }
    if let Ok(raw) = serde_json::to_vec(&tests.suite_owners) {
        h.update((raw.len() as u64).to_be_bytes());
        h.update(&raw);
    }
    if let Some(cfg) = deps_config {
        if let Ok(raw) = serde_json::to_vec(cfg) {
            h.update([1u8]);
            h.update(&raw);
        }
    } else {
        h.update([0u8]);
    }
    hex::encode(&h.finalize()[..16])
}

fn is_custom_graph_cached_clean(
    graph: &SemanticGraph,
    custom_fp: &str,
    cache: &VerificationCache,
    policy: &SandboxPolicy,
) -> bool {
    if sandbox_policy_bypass_reason(policy).is_some()
        || graph_nondeterminism_reason(graph).is_some()
    {
        return false;
    }
    let Ok(cfg_digest) = config_and_asset_digest_checked(graph, CUSTOM_CACHE_MARKERS, None) else {
        return false;
    };
    let Ok(env_fp) = environment_fingerprint_for_lang("*", policy) else {
        return false;
    };
    let tier = DeterminismTier::DeterministicUnit;
    let salt = format!("{}|env={env_fp}", cache.effective_salt_for_policy(policy));
    let key = VerificationCacheKey {
        verifier_fingerprint: verifier_fingerprint_for_custom(custom_fp, tier, Some(&salt)),
        witness_or_suite_hash: hash_witness_batch("custom:full", &[]),
        transitive_subgraph_digest: graph.merkle_root_hex(),
        config_and_asset_digest: cfg_digest,
    };
    cache.has_positive_entry(&key, tier)
}

#[allow(clippy::too_many_arguments)]
fn run_custom_verifier_cached(
    hook: &VerifierHook,
    custom_fp: &str,
    cache: &VerificationCache,
    verified_clean_roots: &RwLock<BTreeSet<String>>,
    base: Option<&SemanticGraph>,
    base_known_clean: bool,
    graph: &SemanticGraph,
    witnesses: &[Witness],
    policy: &SandboxPolicy,
) -> VerificationResult {
    let t0 = Instant::now();
    let tier = DeterminismTier::DeterministicUnit;
    let check_id = format!("custom:{custom_fp}");
    let policy_salt = cache.effective_salt_for_policy(policy);
    let policy_bypass = sandbox_policy_bypass_reason(policy);

    let cfg_res = config_and_asset_digest_checked(graph, CUSTOM_CACHE_MARKERS, None);
    let env_res = environment_fingerprint_for_lang("*", policy);
    let full_nondet = graph_nondeterminism_reason(graph);
    let changed = base.map_or_default(|b| b.diff_node_ids(graph));
    let all_targets_bounded = witnesses.iter().all(|w| !w.target_nodes.is_empty());

    let (cfg_digest, env_fp) = match (cfg_res, env_res) {
        (Ok(c), Ok(e)) => (c, e),
        (Err(reason), _) | (_, Err(reason)) => {
            cache.record_bypass();
            let mut res = (hook.0)(graph, witnesses);
            if policy.has_redactions() {
                let mut reg = policy.redaction_registry();
                reg.register_graph_opaque_nodes(graph);
                ket_lang::scrub_verification_result_with_registry(&mut res, &reg);
            }
            res.timings.evidence.record(ket_core::EvidenceDecision {
                check_id,
                class: ket_core::CheckDeterminismClass::EnvironmentDependent,
                outcome: ket_core::EvidenceOutcome::Bypassed,
                reason,
                actual_executed: true,
                detail: None,
            });
            return res;
        }
    };
    let effective_salt = format!("{policy_salt}|env={env_fp}");
    let fp = verifier_fingerprint_for_custom(custom_fp, tier, Some(&effective_salt));
    let clean_token = (policy_bypass.is_none() && full_nondet.is_none())
        .then(|| custom_clean_root_token(custom_fp, &env_fp, &cfg_digest));

    let full_key = VerificationCacheKey {
        verifier_fingerprint: fp.clone(),
        witness_or_suite_hash: hash_witness_batch("custom:full", witnesses),
        transitive_subgraph_digest: graph.merkle_root_hex(),
        config_and_asset_digest: cfg_digest.clone(),
    };

    let cone_info = base.and_then(|prev| {
        if changed.is_empty() || !all_targets_bounded {
            return None;
        }
        let touches_asset = changed.iter().any(|id| {
            prev.get_node(id)
                .into_iter()
                .chain(graph.get_node(id))
                .any(|n| n.kind == NodeKind::Asset)
        });
        if touches_asset {
            return None;
        }
        let mut cone = graph.verification_cone(Some(prev), &changed);
        for w in witnesses {
            cone.extend(witness_subgraph_nodes(graph, w, None));
        }
        let (expanded, widened) = expand_local_closure_with_completeness(graph, &cone);
        if widened {
            return None;
        }
        let cone_nondet = subgraph_nondeterminism_reason(graph, &expanded);
        let cone_key = VerificationCacheKey {
            verifier_fingerprint: fp,
            witness_or_suite_hash: hash_witness_batch("custom:dirty_cone", witnesses),
            transitive_subgraph_digest: graph.subgraph_digest(&expanded),
            config_and_asset_digest: cfg_digest,
        };
        Some((cone_key, cone_nondet))
    });

    let effective_nondet = if base_known_clean {
        cone_info
            .as_ref()
            .map_or(full_nondet, |(_, cone_nd)| *cone_nd)
    } else {
        full_nondet
    };
    if let Some((class, reason)) = effective_nondet.or(policy_bypass) {
        cache.record_bypass();
        let mut res = (hook.0)(graph, witnesses);
        if policy.has_redactions() {
            let mut reg = policy.redaction_registry();
            reg.register_graph_opaque_nodes(graph);
            ket_lang::scrub_verification_result_with_registry(&mut res, &reg);
        }
        if res.ok
            && !policy.bypass_verification_cache
            && !policy.has_redactions()
            && effective_nondet.is_none()
        {
            record_verified_clean_root(
                verified_clean_roots,
                &graph.merkle_root_hex(),
                &policy_salt,
                clean_token.as_deref(),
            );
        }
        res.timings.evidence.record(ket_core::EvidenceDecision {
            check_id,
            class,
            outcome: ket_core::EvidenceOutcome::Bypassed,
            reason,
            actual_executed: true,
            detail: None,
        });
        return res;
    }

    let mut miss_reason = ket_core::EvidenceReason::CacheMiss;
    let mut cache_disabled = false;
    match cache.get_detailed(&full_key, tier) {
        CacheLookupResult::Hit(payload) => {
            if let CachedVerificationPayload::FullVerification {
                ok,
                type_errors,
                witness_results,
                sandbox,
            } = *payload
            {
                let ok = ok && type_errors.is_empty() && witness_results.iter().all(|w| w.passed);
                if ok {
                    record_verified_clean_root(
                        verified_clean_roots,
                        &graph.merkle_root_hex(),
                        &policy_salt,
                        clean_token.as_deref(),
                    );
                }
                let mut evidence = ket_core::VerificationEvidenceSummary::default();
                evidence.record(ket_core::EvidenceDecision {
                    check_id,
                    class: ket_core::CheckDeterminismClass::Deterministic,
                    outcome: ket_core::EvidenceOutcome::Reused,
                    reason: if ok {
                        ket_core::EvidenceReason::CacheHitFull
                    } else {
                        ket_core::EvidenceReason::CacheHitNegative
                    },
                    actual_executed: false,
                    detail: None,
                });
                return VerificationResult {
                    ok,
                    type_errors,
                    witness_results,
                    timings: VerificationTimings {
                        total_ms: t0.elapsed().as_secs_f64() * 1000.0,
                        cache_hits: 1,
                        cache_misses: 0,
                        evidence,
                        ..VerificationTimings::default()
                    },
                    sandbox,
                };
            }
        }
        CacheLookupResult::Corrupt => {
            miss_reason = ket_core::EvidenceReason::TamperedOrCorrupt;
        }
        CacheLookupResult::Expired => {
            miss_reason = ket_core::EvidenceReason::ExpiredTtl;
        }
        CacheLookupResult::Bypassed(r) => {
            miss_reason = r;
            cache_disabled = true;
        }
        CacheLookupResult::Miss => {}
    }

    if !cache_disabled && base_known_clean {
        if let Some((ref cone_key, None)) = cone_info {
            match cache.get_detailed(cone_key, tier) {
                CacheLookupResult::Hit(payload) => {
                    if let CachedVerificationPayload::FullVerification {
                        ok,
                        type_errors,
                        witness_results,
                        sandbox,
                    } = *payload
                    {
                        let ok = ok
                            && type_errors.is_empty()
                            && witness_results.iter().all(|w| w.passed);
                        if ok {
                            record_verified_clean_root(
                                verified_clean_roots,
                                &graph.merkle_root_hex(),
                                &policy_salt,
                                clean_token.as_deref(),
                            );
                        }
                        let mut evidence = ket_core::VerificationEvidenceSummary::default();
                        evidence.record(ket_core::EvidenceDecision {
                            check_id,
                            class: ket_core::CheckDeterminismClass::Deterministic,
                            outcome: ket_core::EvidenceOutcome::Reused,
                            reason: if ok {
                                ket_core::EvidenceReason::CacheHitDirtyCone
                            } else {
                                ket_core::EvidenceReason::CacheHitNegative
                            },
                            actual_executed: false,
                            detail: None,
                        });
                        return VerificationResult {
                            ok,
                            type_errors,
                            witness_results,
                            timings: VerificationTimings {
                                total_ms: t0.elapsed().as_secs_f64() * 1000.0,
                                cache_hits: 1,
                                cache_misses: 0,
                                evidence,
                                ..VerificationTimings::default()
                            },
                            sandbox,
                        };
                    }
                }
                CacheLookupResult::Corrupt => {
                    miss_reason = ket_core::EvidenceReason::TamperedOrCorrupt;
                }
                CacheLookupResult::Expired
                    if miss_reason == ket_core::EvidenceReason::CacheMiss =>
                {
                    miss_reason = ket_core::EvidenceReason::ExpiredTtl;
                }
                _ => {}
            }
        }
    }

    let mut res = (hook.0)(graph, witnesses);
    res.ok = res.ok && res.type_errors.is_empty() && res.witness_results.iter().all(|w| w.passed);
    if !cache_disabled {
        res.timings.cache_misses += 1;
        let payload = CachedVerificationPayload::FullVerification {
            ok: res.ok,
            type_errors: res.type_errors.clone(),
            witness_results: res.witness_results.clone(),
            sandbox: res.sandbox.clone(),
        };
        if full_nondet.is_none() {
            cache.put(&full_key, tier, payload.clone());
        }
        if let Some((ref cone_key, None)) = cone_info {
            if base_known_clean || res.ok {
                cache.put(cone_key, tier, payload);
            }
        }
    }
    if res.ok {
        record_verified_clean_root(
            verified_clean_roots,
            &graph.merkle_root_hex(),
            &policy_salt,
            clean_token.as_deref(),
        );
    }
    res.timings.evidence.record(ket_core::EvidenceDecision {
        check_id,
        class: ket_core::CheckDeterminismClass::Deterministic,
        outcome: if cache_disabled {
            ket_core::EvidenceOutcome::Bypassed
        } else {
            ket_core::EvidenceOutcome::Recomputed
        },
        reason: miss_reason,
        actual_executed: true,
        detail: None,
    });
    res
}

#[allow(clippy::too_many_arguments)]
fn run_verifier(
    registry: &LanguageRegistry,
    warm: &WarmVerificationPool,
    cache: &VerificationCache,
    verified_clean_roots: &RwLock<BTreeSet<String>>,
    scope: &str,
    custom: Option<&VerifierHook>,
    custom_fp: &str,
    base: Option<&SemanticGraph>,
    base_known_clean: bool,
    graph: &SemanticGraph,
    witnesses: &[Witness],
    policy: &SandboxPolicy,
) -> VerificationResult {
    run_verifier_with_options(
        registry,
        warm,
        cache,
        verified_clean_roots,
        scope,
        custom,
        custom_fp,
        base,
        base_known_clean,
        graph,
        witnesses,
        policy,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_verifier_with_options(
    registry: &LanguageRegistry,
    warm: &WarmVerificationPool,
    cache: &VerificationCache,
    verified_clean_roots: &RwLock<BTreeSet<String>>,
    scope: &str,
    custom: Option<&VerifierHook>,
    custom_fp: &str,
    base: Option<&SemanticGraph>,
    base_known_clean: bool,
    graph: &SemanticGraph,
    witnesses: &[Witness],
    policy: &SandboxPolicy,
    skip_typecheck: bool,
) -> VerificationResult {
    if let Some(hook) = custom {
        if skip_typecheck {
            if witnesses.is_empty() {
                return VerificationResult {
                    ok: true,
                    type_errors: vec![],
                    witness_results: vec![],
                    timings: VerificationTimings::default(),
                    sandbox: None,
                };
            }
            let mut res = (hook.0)(graph, witnesses);
            res.type_errors.clear();
            res.timings.typecheck_ms = 0.0;
            res.ok = res.witness_results.iter().all(|w| w.passed);
            if policy.has_redactions() {
                let mut reg = policy.redaction_registry();
                reg.register_graph_opaque_nodes(graph);
                ket_lang::scrub_verification_result_with_registry(&mut res, &reg);
            }
            return res;
        }
        return run_custom_verifier_cached(
            hook,
            custom_fp,
            cache,
            verified_clean_roots,
            base,
            base_known_clean,
            graph,
            witnesses,
            policy,
        );
    }
    if skip_typecheck && witnesses.is_empty() {
        return VerificationResult {
            ok: true,
            type_errors: vec![],
            witness_results: vec![],
            timings: VerificationTimings::default(),
            sandbox: None,
        };
    }
    match registry.verify_polyglot_graph_cached_with_sandbox_options(
        warm,
        scope,
        base,
        base_known_clean,
        graph,
        witnesses,
        cache,
        policy,
        skip_typecheck,
    ) {
        Ok(mut res) => {
            if policy.has_redactions() {
                let mut reg = policy.redaction_registry();
                reg.register_graph_opaque_nodes(graph);
                ket_lang::scrub_verification_result_with_registry(&mut res, &reg);
            }
            if !skip_typecheck
                && res.ok
                && !policy.bypass_verification_cache
                && !policy.has_redactions()
            {
                let policy_salt = cache.effective_salt_for_policy(policy);
                let token = (sandbox_policy_bypass_reason(policy).is_none()
                    && graph_nondeterminism_reason(graph).is_none())
                .then(|| language_clean_root_token(registry, graph, policy, &policy_salt))
                .flatten();
                record_verified_clean_root(
                    verified_clean_roots,
                    &graph.merkle_root_hex(),
                    &policy_salt,
                    token.as_deref(),
                );
            }
            res
        }
        Err(err) => VerificationResult {
            ok: false,
            type_errors: vec![format!("Verification failed (fail-closed): {err}")],
            witness_results: vec![],
            timings: VerificationTimings::default(),
            sandbox: None,
        },
    }
}

fn patch_introduces_or_touches_network_effect(
    graph: &SemanticGraph,
    patch: &CausalPatch,
) -> bool {
    if patch
        .mutates
        .iter()
        .any(|op| op.edges().iter().any(|e| e.kind == EdgeKind::EffectNet))
    {
        return true;
    }
    for op in &patch.mutates {
        if graph
            .get_node(op.target_node_id())
            .is_some_and(|n| n.edges.iter().any(|e| e.kind == EdgeKind::EffectNet))
        {
            return true;
        }
    }
    for w in &patch.witnesses {
        if w.target_nodes.iter().any(|id| {
            graph
                .get_node(id)
                .is_some_and(|n| n.edges.iter().any(|e| e.kind == EdgeKind::EffectNet))
        }) {
            return true;
        }
    }
    false
}

fn patch_has_cosign_envelope(patch: &CausalPatch) -> bool {
    patch.co_signed
        && patch.authorization.as_ref().is_some_and(|auth| {
            auth.cosigner_id
                .as_deref()
                .is_some_and(|cid| !cid.trim().is_empty() && cid != patch.author)
                && auth
                    .cosignature
                    .as_deref()
                    .is_some_and(|sig| !sig.trim().is_empty())
        })
}

fn effective_allow_network_for_patch(
    policies: &BTreeMap<String, CapabilityPolicy>,
    pending_certs: &BTreeMap<String, (ShortLivedCert, String)>,
    override_allow_network: Option<bool>,
    patch: &CausalPatch,
) -> bool {
    if patch_has_cosign_envelope(patch) {
        return true;
    }
    if let Some(allow) = override_allow_network {
        return allow;
    }
    if let Some((cert, _)) = pending_certs.get(&patch.id) {
        let base = policies
            .get(&cert.actor_id)
            .is_some_and(|p| p.allow_new_network_effect);
        return match &cert.scope {
            Some(scope) => base && scope.allow_network_effects,
            None => base,
        };
    }
    policies
        .get(&patch.author)
        .is_some_and(|p| p.allow_new_network_effect)
}

fn compute_sandbox_policy(
    graph: &SemanticGraph,
    patches: &[CausalPatch],
    policies: &BTreeMap<String, CapabilityPolicy>,
    pending_certs: &BTreeMap<String, (ShortLivedCert, String)>,
    override_allow_network: Option<bool>,
    unsafe_unsandboxed: bool,
    sandbox_caps: EffectiveSandboxCaps,
) -> SandboxPolicy {
    if bundles::external(patches) {
        return sandbox_caps.apply_external_strict(SandboxPolicy::default());
    }
    let allow_network = if patches.is_empty() {
        false
    } else {
        let has_net = patches
            .iter()
            .any(|p| patch_introduces_or_touches_network_effect(graph, p));
        let all_authorized = patches.iter().all(|p| {
            effective_allow_network_for_patch(policies, pending_certs, override_allow_network, p)
        });
        has_net && all_authorized
    };
    sandbox_caps.apply_to_policy(
        SandboxPolicy::default()
            .with_allow_network(allow_network)
            .with_unsafe_allow_unsandboxed(unsafe_unsandboxed),
    )
}

pub type PreverifiedKey = (String, String, Vec<String>, Vec<String>, Option<String>);
pub type PreverifiedResults = BTreeMap<PreverifiedKey, VerificationResult>;

fn preverified_key(
    repo: &KetRepo,
    graph: &SemanticGraph,
    witnesses: &[Witness],
    patches: &[CausalPatch],
    target_track: Option<&str>,
) -> PreverifiedKey {
    let witness_digests = witnesses
        .iter()
        .map(|w| {
            let mut h = Sha512::new();
            h.update(w.id.as_bytes());
            h.update([0]);
            h.update(w.code.as_bytes());
            h.update([0]);
            for tid in &w.target_nodes {
                h.update(tid.as_bytes());
                h.update([0]);
            }
            hex::encode(h.finalize())
        })
        .collect();
    let patch_digests = patches
        .iter()
        .map(|p| patch_digest_sha512(p).unwrap_or_else(|_| p.id.clone()))
        .collect();
    (
        repo.graph.merkle_root_hex(),
        graph.merkle_root_hex(),
        witness_digests,
        patch_digests,
        target_track.map(str::to_owned),
    )
}

#[derive(Clone)]
pub(crate) struct DetachedVerifier {
    security: Forwarder,
    registry: Arc<LanguageRegistry>,
    warm: Arc<WarmVerificationPool>,
    cache: VerificationCache,
    verified_clean_roots: Arc<RwLock<BTreeSet<String>>>,
    scope: &'static str,
    custom: Option<VerifierHook>,
    custom_fp: String,
    tests: TestPolicy,
    deps: deps::Dependencies,
    policies: BTreeMap<String, CapabilityPolicy>,
    pending_certs: BTreeMap<String, (ShortLivedCert, String)>,
    override_allow_network: Option<bool>,
    unsafe_unsandboxed: bool,
    sandbox_caps: EffectiveSandboxCaps,
    bypass_cache: bool,
    cancel: Option<ket_lang::CancelFlag>,
    injected_secrets: BTreeMap<String, String>,
    redaction: RedactionRegistry,
}

impl DetachedVerifier {
    pub(crate) const fn with_bypass_cache(mut self, bypass_cache: bool) -> Self {
        self.bypass_cache = bypass_cache;
        self
    }

    pub(crate) fn with_lens_patch_certs(
        &self,
        patches: &[CausalPatch],
        cert: Option<&ShortLivedCert>,
        target_track: &str,
    ) -> Self {
        let mut cloned = self.clone();
        if let Some(c) = cert {
            for patch in patches {
                cloned
                    .pending_certs
                    .insert(patch.id.clone(), (c.clone(), target_track.to_string()));
            }
        }
        cloned
    }

    pub(crate) fn verify(
        &self,
        repo: &KetRepo,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        patches: &[CausalPatch],
    ) -> VerificationResult {
        self.verify_for_track(repo, graph, witnesses, patches, None)
    }

    pub(crate) fn verify_for_track(
        &self,
        repo: &KetRepo,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        patches: &[CausalPatch],
        target_track: Option<&str>,
    ) -> VerificationResult {
        if let Some(sub_ctx) = shared_verify::current_verification_subscriber_context() {
            if sub_ctx.cancel.is_cancelled() {
                let err = SharedVerificationError::Cancelled(
                    "Verification subscriber cancelled".to_owned(),
                );
                sub_ctx.record_error(err.clone());
                return deps::failure(err.to_string());
            }
            let coalesce_key =
                self.build_coalesce_key_for_track(&sub_ctx, repo, graph, witnesses, patches, target_track);
            let mut worker_verifier = self.clone();
            let repo_owned = repo.clone();
            let graph_owned = graph.clone();
            let witnesses_owned = witnesses.to_vec();
            let patches_owned = patches.to_vec();
            let track_owned = target_track.map(str::to_owned);
            match sub_ctx.coordinator.execute_or_join(
                &sub_ctx,
                coalesce_key,
                move |job_cancel| {
                    worker_verifier.cancel = Some(job_cancel);
                    worker_verifier.as_checks().verify_for_track(
                        &repo_owned,
                        &graph_owned,
                        &witnesses_owned,
                        &patches_owned,
                        track_owned.as_deref(),
                    )
                },
            ) {
                Ok(result) => return result,
                Err(err) => {
                    sub_ctx.record_error(err.clone());
                    return deps::failure(err.to_string());
                }
            }
        }
        self.as_checks()
            .verify_for_track(repo, graph, witnesses, patches, target_track)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn verify_on_demand(
        &self,
        repo: &KetRepo,
        witnesses: &[Witness],
        selected_suite_ids: Option<&BTreeSet<String>>,
        run_suites: bool,
        run_static_witnesses: bool,
        tests_only: bool,
        target_track: Option<&str>,
    ) -> VerificationResult {
        if let Some(sub_ctx) = shared_verify::current_verification_subscriber_context() {
            if sub_ctx.cancel.is_cancelled() {
                let err = SharedVerificationError::Cancelled(
                    "Verification subscriber cancelled".to_owned(),
                );
                sub_ctx.record_error(err.clone());
                return deps::failure(err.to_string());
            }
            let coalesce_key = self.build_coalesce_key_on_demand(
                &sub_ctx,
                repo,
                witnesses,
                selected_suite_ids,
                run_suites,
                run_static_witnesses,
                tests_only,
                target_track,
            );
            let mut worker_verifier = self.clone();
            let repo_owned = repo.clone();
            let witnesses_owned = witnesses.to_vec();
            let selected_owned = selected_suite_ids.cloned();
            let track_owned = target_track.map(str::to_owned);
            match sub_ctx.coordinator.execute_or_join(
                &sub_ctx,
                coalesce_key,
                move |job_cancel| {
                    worker_verifier.cancel = Some(job_cancel);
                    worker_verifier.as_checks().verify_on_demand(
                        &repo_owned,
                        &witnesses_owned,
                        selected_owned.as_ref(),
                        run_suites,
                        run_static_witnesses,
                        tests_only,
                        track_owned.as_deref(),
                    )
                },
            ) {
                Ok(result) => return result,
                Err(err) => {
                    sub_ctx.record_error(err.clone());
                    return deps::failure(err.to_string());
                }
            }
        }
        self.as_checks().verify_on_demand(
            repo,
            witnesses,
            selected_suite_ids,
            run_suites,
            run_static_witnesses,
            tests_only,
            target_track,
        )
    }

    fn deps_policy_fingerprint(&self, graph: &SemanticGraph, patches: &[CausalPatch]) -> String {
        let mut h = Sha512::new();
        h.update(b"ket-shared-deps-policy-v1:");
        if let Some(ref cfg) = self.deps.config {
            if let Ok(raw) = serde_json::to_vec(cfg) {
                h.update([1u8]);
                h.update(&raw);
            }
        } else {
            h.update([0u8]);
        }
        let wanted = self.deps.wanted(graph);
        h.update((wanted.len() as u64).to_be_bytes());
        for (k, v) in &wanted {
            h.update((k.len() as u64).to_be_bytes());
            h.update(k.as_bytes());
            h.update((v.len() as u64).to_be_bytes());
            h.update(v.as_bytes());
        }
        if !wanted.is_empty() {
            h.update([u8::from(self.deps.signed)]);
            let allow_deps = self.override_allow_network.unwrap_or_else(|| {
                !patches.is_empty()
                    && patches.iter().all(|patch| {
                        self.deps
                            .cert_grants
                            .get(&patch.id)
                            .copied()
                            .unwrap_or_else(|| {
                                self.policies
                                    .get(&patch.author)
                                    .is_some_and(|p| p.allow_new_network_effect)
                            })
                    })
            });
            h.update([u8::from(allow_deps)]);
        }
        hex::encode(&h.finalize()[..32])
    }

    fn build_coalesce_key_for_track(
        &self,
        sub_ctx: &VerificationSubscriberContext,
        repo: &KetRepo,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        patches: &[CausalPatch],
        target_track: Option<&str>,
    ) -> Option<SharedVerificationKey> {
        let checks = self.as_checks();
        checks.sync_policy_to_cache();
        let policy = checks.sandbox_policy(graph, patches);
        if self.bypass_cache
            || checks.has_injected_secrets()
            || !self.redaction.secret_values().is_empty()
            || !self.redaction.opaque_identifiers().is_empty()
            || sandbox_policy_bypass_reason(&policy).is_some()
            || bundles::external(patches)
            || shared_verify::graph_has_sensitive_nodes(&repo.graph)
            || shared_verify::graph_has_sensitive_nodes(graph)
            || graph_nondeterminism_reason(&repo.graph).is_some()
            || graph_nondeterminism_reason(graph).is_some()
            || self.tests.require_trust().is_err()
            || !self.tests.all_applicable_probes_cacheable(target_track)
        {
            return None;
        }
        if crate::plugins::verification_registry(&repo.graph, graph)
            .ok()
            .is_none_or(|p| p.is_some())
        {
            return None;
        }
        let cfg_digest = config_and_asset_digest_checked(graph, CUSTOM_CACHE_MARKERS, None).ok()?;
        let policy_salt = self.cache.effective_salt_for_policy(&policy);
        let env_fp = if self.custom.is_some() {
            environment_fingerprint_for_lang("*", &policy).ok()?
        } else {
            ket_lang::warm::graph_verification_environment_token(graph, &policy, &policy_salt)
                .ok()?
        };
        let adapters = self.registry.witness_registry_fingerprints().ok()?;
        if adapters.values().any(|fp| fp == "uncacheable") {
            return None;
        }
        let mut red_base_roots = Vec::new();
        if self.tests.red_to_green {
            for patch in patches {
                let snap = repo.graph_at_frontier(&patch.base_frontier)?;
                if shared_verify::graph_has_sensitive_nodes(snap) {
                    return None;
                }
                red_base_roots.push(snap.merkle_root_hex());
            }
        }
        let base_merkle = repo.graph.merkle_root_hex();
        let cand_merkle = graph.merkle_root_hex();
        let tests_fp = candidate::tests_policy_fingerprint(&self.tests);
        let deps_fp = self.deps_policy_fingerprint(graph, patches);
        let sandbox_fp = ket_lang::sandbox_policy_fingerprint(&policy);
        Some(SharedVerificationKey::compute(&SharedVerificationKeyInput {
            store_key: &sub_ctx.store_key,
            workspace_id: &sub_ctx.workspace_id,
            trust_scope_digest: &sub_ctx.worker_scope.trust_boundary_digest,
            mode_tag: "candidate_for_track",
            scope: self.scope,
            base_merkle_root: &base_merkle,
            candidate_merkle_root: &cand_merkle,
            red_base_merkle_roots: &red_base_roots,
            patches,
            witnesses,
            target_track,
            selected_suite_ids: None,
            run_suites: self.tests.has_configured_runners(),
            run_static_witnesses: true,
            tests_only: false,
            custom_verifier_fp: self.custom.is_some().then_some(self.custom_fp.as_str()),
            tests_policy_fingerprint: &tests_fp,
            deps_policy_fingerprint: &deps_fp,
            sandbox_policy_fingerprint: &sandbox_fp,
            config_and_asset_digest: &cfg_digest,
            environment_fingerprint: &env_fp,
            adapter_fingerprints: &adapters,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn build_coalesce_key_on_demand(
        &self,
        sub_ctx: &VerificationSubscriberContext,
        repo: &KetRepo,
        witnesses: &[Witness],
        selected_suite_ids: Option<&BTreeSet<String>>,
        run_suites: bool,
        run_static_witnesses: bool,
        tests_only: bool,
        target_track: Option<&str>,
    ) -> Option<SharedVerificationKey> {
        let graph = &repo.graph;
        let checks = self.as_checks();
        checks.sync_policy_to_cache();
        let policy = checks.sandbox_policy(graph, &[]);
        if self.bypass_cache
            || checks.has_injected_secrets()
            || !self.redaction.secret_values().is_empty()
            || !self.redaction.opaque_identifiers().is_empty()
            || sandbox_policy_bypass_reason(&policy).is_some()
            || shared_verify::graph_has_sensitive_nodes(graph)
            || graph_nondeterminism_reason(graph).is_some()
            || (run_suites && self.tests.require_trust().is_err())
        {
            return None;
        }
        if crate::plugins::registry_for(graph, crate::plugins::Operation::Verify, &[], false)
            .ok()
            .is_none_or(|p| p.is_some())
        {
            return None;
        }
        let cfg_digest = config_and_asset_digest_checked(graph, CUSTOM_CACHE_MARKERS, None).ok()?;
        let policy_salt = self.cache.effective_salt_for_policy(&policy);
        let env_fp = if self.custom.is_some() {
            environment_fingerprint_for_lang("*", &policy).ok()?
        } else {
            ket_lang::warm::graph_verification_environment_token(graph, &policy, &policy_salt)
                .ok()?
        };
        let adapters = self.registry.witness_registry_fingerprints().ok()?;
        if adapters.values().any(|fp| fp == "uncacheable") {
            return None;
        }
        let merkle = graph.merkle_root_hex();
        let tests_fp = candidate::tests_policy_fingerprint(&self.tests);
        let deps_fp = self.deps_policy_fingerprint(graph, &[]);
        let sandbox_fp = ket_lang::sandbox_policy_fingerprint(&policy);
        Some(SharedVerificationKey::compute(&SharedVerificationKeyInput {
            store_key: &sub_ctx.store_key,
            workspace_id: &sub_ctx.workspace_id,
            trust_scope_digest: &sub_ctx.worker_scope.trust_boundary_digest,
            mode_tag: "on_demand",
            scope: self.scope,
            base_merkle_root: &merkle,
            candidate_merkle_root: &merkle,
            red_base_merkle_roots: &[],
            patches: &[],
            witnesses,
            target_track,
            selected_suite_ids,
            run_suites,
            run_static_witnesses,
            tests_only,
            custom_verifier_fp: self.custom.is_some().then_some(self.custom_fp.as_str()),
            tests_policy_fingerprint: &tests_fp,
            deps_policy_fingerprint: &deps_fp,
            sandbox_policy_fingerprint: &sandbox_fp,
            config_and_asset_digest: &cfg_digest,
            environment_fingerprint: &env_fp,
            adapter_fingerprints: &adapters,
        }))
    }

    fn as_checks(&self) -> Checks<'_> {
        Checks {
            security: &self.security,
            registry: &self.registry,
            warm: &self.warm,
            cache: &self.cache,
            verified_clean_roots: &self.verified_clean_roots,
            scope: self.scope,
            custom: self.custom.as_ref(),
            custom_fp: &self.custom_fp,
            tests: &self.tests,
            deps: &self.deps,
            local: None,
            policies: &self.policies,
            pending_certs: &self.pending_certs,
            override_allow_network: self.override_allow_network,
            unsafe_unsandboxed: self.unsafe_unsandboxed,
            sandbox_caps: self.sandbox_caps,
            bypass_cache: self.bypass_cache,
            cancel: self.cancel.as_ref(),
            injected_secrets: Some(&self.injected_secrets),
            redaction: Some(&self.redaction),
        }
    }
}

impl std::fmt::Debug for DetachedVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DetachedVerifier")
            .field("scope", &self.scope)
            .field("custom_fp", &self.custom_fp)
            .field("unsafe_unsandboxed", &self.unsafe_unsandboxed)
            .field("bypass_cache", &self.bypass_cache)
            .finish_non_exhaustive()
    }
}

/// Prepared `ket_check` execution: either already resolved (rejection/conflicts) or ready
/// to execute compiler/witness verification without holding workspace or file locks.
#[derive(Debug)]
pub enum PreparedCheck {
    Immediate(Value),
    NeedsVerification(Box<DetachedCheckJob>),
}

#[derive(Debug)]
pub enum DetachedCheckJob {
    Edit(Box<DetachedEditCheckJob>),
    OnDemand(Box<DetachedOnDemandCheckJob>),
}

#[derive(Debug)]
pub struct DetachedEditCheckJob {
    verifier: DetachedVerifier,
    repo: KetRepo,
    candidate_graph: SemanticGraph,
    targeted_witnesses: Vec<Witness>,
    patches: Vec<CausalPatch>,
    target_track: Option<String>,
    op_count: usize,
    bound_symbols: Vec<ket_lang::BoundSymbol>,
    auth_decision: Option<AuthDecision>,
    structural_conflicts: Vec<ket_core::StructuralConflict>,
    superpositions: Vec<ket_core::SuperpositionNode>,
    causal_conflicts: Vec<ket_core::CausalConflict>,
    resource_relink: IncrementalRelinkReport,
    actor_policy: Option<CapabilityPolicy>,
    caller_actor: Option<String>,
    finality: FinalityController,
    raw_superpositions: bool,
    candidate: CandidateFingerprint,
    base_frontier: FrontierId,
    live_frontier: FrontierId,
    fresh: bool,
    diagnostic_options: ket_core::DiagnosticOptions,
    _preview_dir: Option<tempfile::TempDir>,
}

#[derive(Debug)]
pub struct DetachedOnDemandCheckJob {
    verifier: DetachedVerifier,
    repo: KetRepo,
    frontier: FrontierId,
    target_track: Option<String>,
    tests_only: bool,
    typecheck_only: bool,
    fresh: bool,
    scope: check::OnDemandScope,
    selection: check::OnDemandWitnessSelection,
    actor_policy: Option<CapabilityPolicy>,
    finality: FinalityController,
    raw_superpositions: bool,
    diagnostic_options: ket_core::DiagnosticOptions,
}

impl DetachedCheckJob {
    pub fn with_cancel(mut self, cancel: ket_lang::CancelFlag) -> Self {
        match &mut self {
            Self::Edit(job) => job.verifier.cancel = Some(cancel),
            Self::OnDemand(job) => job.verifier.cancel = Some(cancel),
        }
        self
    }

    pub fn execute(self) -> Value {
        let mut out = match self {
            Self::Edit(job) => job.execute(),
            Self::OnDemand(job) => job.execute(),
        };
        if out["verification"]["typeErrors"]
            .as_array()
            .is_some_and(|errors| {
                errors
                    .iter()
                    .any(|e| e.as_str().is_some_and(|s| s.starts_with("deps_changed:")))
            })
        {
            out["status"] = json!("deps_changed");
        }
        out
    }
}

impl DetachedEditCheckJob {
    fn execute(self) -> Value {
        let diag_start = (!self.diagnostic_options.is_disabled()).then(Instant::now);
        let verification = self.verifier.verify_for_track(
            &self.repo,
            &self.candidate_graph,
            &self.targeted_witnesses,
            &self.patches,
            self.target_track.as_deref(),
        );
        let ok = verification.ok;
        let raw_summary = diagnostics::format_verification_summary(
            ok,
            Some(&verification),
            &self.structural_conflicts,
            &self.superpositions,
            &self.causal_conflicts,
            diagnostics::SummaryOptions::default(),
        );
        let summary = self.verifier.redaction.redact_text(&raw_summary);
        let rendered_superpositions = superposition::format_superpositions_for_mcp(
            &self.superpositions,
            &self.repo.graph,
            self.actor_policy.as_ref(),
            Some(&verification),
            Some(&self.finality),
            self.raw_superpositions,
        );
        let mut out = json!({
            "ok": ok,
            "dryRun": true,
            "fresh": self.fresh,
            "frontier": self.live_frontier,
            "baseFrontier": self.base_frontier,
            "candidate": self.candidate,
            "opCount": self.op_count,
            "boundSymbols": self.bound_symbols,
            "authDecision": self.auth_decision,
            "structuralConflicts": self.structural_conflicts,
            "superpositions": rendered_superpositions,
            "causalConflicts": self.causal_conflicts,
            "resourceRelink": self.resource_relink,
            "verification": verification,
            "summary": summary,
        });
        if let Some(start) = diag_start {
            explain::attach_mcp_edit_check_diagnostics(
                &mut out,
                self.diagnostic_options,
                "standalone",
                start.elapsed().as_secs_f64() * 1000.0,
                &self.repo,
                &self.repo.graph,
                &self.candidate_graph,
                &self.patches,
                &self.targeted_witnesses,
                Some(&verification),
                &self.structural_conflicts,
                &self.superpositions,
                &self.causal_conflicts,
                Some(&self.candidate),
                self.fresh,
                self.actor_policy.as_ref(),
                self.caller_actor.as_deref(),
                self.target_track.as_deref(),
                &self.verifier.redaction,
            );
        }
        out
    }
}

impl DetachedOnDemandCheckJob {
    fn execute(self) -> Value {
        let diag_start = (!self.diagnostic_options.is_disabled()).then(Instant::now);
        let mut verification = self.verifier.verify_on_demand(
            &self.repo,
            &self.selection.registered_witnesses,
            self.selection.selected_suite_ids.as_ref(),
            self.selection.run_suites,
            self.selection.run_static_witnesses,
            self.tests_only,
            self.target_track.as_deref(),
        );
        let effective_redaction = check::sanitize_and_filter_on_demand_result(
            &self.repo.graph,
            &self.scope,
            self.tests_only,
            self.actor_policy.as_ref(),
            &self.verifier.redaction,
            &mut verification,
        );
        let ok = verification.ok;
        let raw_summary = diagnostics::format_verification_summary(
            ok,
            Some(&verification),
            &[],
            &[],
            &[],
            diagnostics::SummaryOptions {
                tests_only: self.tests_only,
                typecheck_only: self.typecheck_only,
            },
        );
        let summary = effective_redaction.redact_text(&raw_summary);
        let matching_sups: Vec<ket_core::SuperpositionNode> = self
            .repo
            .active_superpositions
            .iter()
            .filter(|sup| !self.scope.has_scope || self.scope.target_node_ids.contains(&sup.node_id))
            .cloned()
            .collect();
        let rendered_sups = superposition::format_superpositions_for_mcp(
            &matching_sups,
            &self.repo.graph,
            self.actor_policy.as_ref(),
            Some(&verification),
            Some(&self.finality),
            self.raw_superpositions,
        );
        let mut out = json!({
            "ok": ok,
            "dryRun": true,
            "mode": "on_demand",
            "frontier": self.frontier,
            "fresh": self.fresh,
            "testsOnly": self.tests_only,
            "typecheckOnly": self.typecheck_only,
            "selectedWitnesses": self.selection.selected_witness_ids,
            "verification": verification,
            "summary": summary,
        });
        if !rendered_sups.is_empty() {
            out["activeSuperpositions"] = Value::Array(rendered_sups);
        }
        if let Some(start) = diag_start {
            explain::attach_mcp_on_demand_check_diagnostics(
                &mut out,
                self.diagnostic_options,
                "standalone",
                start.elapsed().as_secs_f64() * 1000.0,
                &self.repo,
                &self.scope,
                &self.selection,
                self.tests_only,
                self.typecheck_only,
                self.fresh,
                &verification,
                self.actor_policy.as_ref(),
                self.target_track.as_deref(),
                &effective_redaction,
            );
        }
        out
    }
}

/// Speculative solve job executed completely outside the workspace mutex and `.ket/lock`,
/// producing pre-verified component results that are optimistically re-validated on commit.
#[derive(Debug)]
pub struct SpeculativeSolveJob {
    pub snapshot: SnapshotToken,
    pub base_merkle_root: String,
    pub tests_fingerprint: String,
    pub unsafe_unsandboxed: bool,
    pub sandbox_caps: EffectiveSandboxCaps,
    pub target_track: Option<String>,
    verifier: DetachedVerifier,
    repo: KetRepo,
}

#[derive(Debug)]
pub struct PreverifiedSolve {
    pub snapshot: SnapshotToken,
    pub base_merkle_root: String,
    pub tests_fingerprint: String,
    pub unsafe_unsandboxed: bool,
    pub sandbox_caps: EffectiveSandboxCaps,
    pub results: PreverifiedResults,
}

impl SpeculativeSolveJob {
    pub fn with_cancel(mut self, cancel: ket_lang::CancelFlag) -> Self {
        self.verifier.cancel = Some(cancel);
        self
    }

    pub fn execute(mut self) -> PreverifiedSolve {
        let verifier = &self.verifier;
        let target_track = self.target_track.as_deref();
        let results = RefCell::new(PreverifiedResults::new());
        let _ = self
            .repo
            .solve_with_context(Some(&|repo, graph, witnesses, patches| {
                let key = preverified_key(repo, graph, witnesses, patches, target_track);
                let res = verifier.verify_for_track(repo, graph, witnesses, patches, target_track);
                results.borrow_mut().insert(key, res.clone());
                res
            }));
        PreverifiedSolve {
            snapshot: self.snapshot,
            base_merkle_root: self.base_merkle_root,
            tests_fingerprint: self.tests_fingerprint,
            unsafe_unsandboxed: self.unsafe_unsandboxed,
            sandbox_caps: self.sandbox_caps,
            results: results.into_inner(),
        }
    }
}

struct Checks<'a> {
    security: &'a Forwarder,
    registry: &'a LanguageRegistry,
    warm: &'a WarmVerificationPool,
    cache: &'a VerificationCache,
    verified_clean_roots: &'a RwLock<BTreeSet<String>>,
    scope: &'a str,
    custom: Option<&'a VerifierHook>,
    custom_fp: &'a str,
    tests: &'a TestPolicy,
    deps: &'a deps::Dependencies,
    local: Option<(&'a KetWorkspaceServer, Option<&'a str>, Option<&'a ShortLivedCert>)>,
    policies: &'a BTreeMap<String, CapabilityPolicy>,
    pending_certs: &'a BTreeMap<String, (ShortLivedCert, String)>,
    override_allow_network: Option<bool>,
    unsafe_unsandboxed: bool,
    sandbox_caps: EffectiveSandboxCaps,
    bypass_cache: bool,
    cancel: Option<&'a ket_lang::CancelFlag>,
    injected_secrets: Option<&'a BTreeMap<String, String>>,
    redaction: Option<&'a RedactionRegistry>,
}

impl Checks<'_> {
    fn has_injected_secrets(&self) -> bool {
        self.injected_secrets.is_some_and(|m| !m.is_empty())
    }

    fn sync_policy_to_cache(&self) {
        let ws_salt = compute_workspace_policy_salt(self.tests, self.deps.config.as_ref());
        self.cache.set_workspace_policy_salt(Some(ws_salt));
        self.cache
            .set_non_determinism_policy(self.tests.non_determinism_policy);
    }

    fn is_clean(&self, graph: &SemanticGraph, policy: &SandboxPolicy) -> bool {
        if self.bypass_cache
            || self.has_injected_secrets()
            || self.unsafe_unsandboxed
            || !self.sandbox_caps.require_isolation
            || sandbox_policy_bypass_reason(policy).is_some()
        {
            return false;
        }
        self.sync_policy_to_cache();
        let root = graph.merkle_root_hex();
        let policy_salt = self.cache.effective_salt_for_policy(policy);
        let token = if self.custom.is_some() {
            custom_clean_root_token_for(self.custom_fp, graph, policy)
        } else {
            language_clean_root_token(self.registry, graph, policy, &policy_salt)
        };
        let Some(token) = token else {
            return false;
        };
        if contains_verified_clean_root(self.verified_clean_roots, &root, &policy_salt, Some(&token))
        {
            return true;
        }
        if self.custom.is_some() {
            if is_custom_graph_cached_clean(graph, self.custom_fp, self.cache, policy) {
                record_verified_clean_root(
                    self.verified_clean_roots,
                    &root,
                    &policy_salt,
                    Some(&token),
                );
                return true;
            }
            return false;
        }
        if ket_lang::warm::is_graph_typecheck_cached_clean_for_policy(graph, self.cache, policy) {
            record_verified_clean_root(self.verified_clean_roots, &root, &policy_salt, Some(&token));
            return true;
        }
        false
    }

    fn sandbox_policy(&self, graph: &SemanticGraph, patches: &[CausalPatch]) -> SandboxPolicy {
        let mut policy = compute_sandbox_policy(
            graph,
            patches,
            self.policies,
            self.pending_certs,
            self.override_allow_network,
            self.unsafe_unsandboxed,
            self.sandbox_caps,
        );
        if self.bypass_cache {
            policy = policy.with_bypass_verification_cache(true);
        }
        if let Some(cancel) = self.cancel {
            policy = policy.with_cancel(cancel.clone());
        }
        if let Some(secrets) = self.injected_secrets {
            for (key, value) in secrets {
                policy = policy.with_secret_env(key.clone(), value.clone());
            }
        }
        if self.bypass_cache {
            if let Some(reg) = self.redaction {
                policy = policy
                    .with_secret_redaction_values(reg.secret_values().iter().cloned())
                    .with_opaque_redaction_identifiers(reg.opaque_identifiers().iter().cloned());
            }
        }
        policy
    }

    fn verify(
        &self,
        repo: &KetRepo,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        patches: &[CausalPatch],
    ) -> VerificationResult {
        self.verify_for_track(repo, graph, witnesses, patches, None)
    }

    fn verify_for_track(
        &self,
        repo: &KetRepo,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        patches: &[CausalPatch],
        target_track: Option<&str>,
    ) -> VerificationResult {
        self.sync_policy_to_cache();
        let mut policy = self.sandbox_policy(graph, patches);
        if policy.is_cancelled() {
            return deps::failure("Verification cancelled".into());
        }
        if bundles::external(patches)
            && (self.custom.is_some()
                || !ket_lang::sandbox::probe_sandbox_capabilities().full_isolation()
                || self.deps.has_dependencies(graph))
        {
            return deps::failure("Verification failed (fail-closed): isolated runner unavailable".into());
        }
        if let Err(reason) = schema_change::check_pin_edit(&repo.graph, graph, patches) {
            return deps::failure(reason);
        }
        let portable = match crate::plugins::verification_registry(&repo.graph, graph) {
            Ok(value) => value,
            Err(reason) => return deps::failure(reason),
        };
        let registry = portable.as_ref().unwrap_or(self.registry);
        if let Err(reason) =
            ket_lang::derived::verify(graph, registry.resource_registry().map(AsRef::as_ref))
        {
            return deps::failure(reason);
        }
        let authorized = || {
            if let Some((server, actor, cert)) = self.local {
                return server.local_deps_allowed_with_cert(actor, cert);
            }
            self.override_allow_network.unwrap_or_else(|| {
                !patches.is_empty()
                    && patches.iter().all(|patch| {
                        self.deps
                            .cert_grants
                            .get(&patch.id)
                            .copied()
                            .unwrap_or_else(|| {
                                self.policies
                                    .get(&patch.author)
                                    .is_some_and(|p| p.allow_new_network_effect)
                            })
                    })
            })
        };
        let prepared = match self
            .deps
            .prepare(&repo.graph, graph, authorized, &mut policy)
        {
            Ok(candidate) => candidate,
            Err(reason) => return deps::failure(reason),
        };
        let graph = &prepared.graph;
        let base = match self.red_base(repo, patches, &policy) {
            Ok(graph) => graph,
            Err(reason) => {
                return VerificationResult {
                    ok: false,
                    type_errors: vec![reason],
                    witness_results: vec![],
                    timings: VerificationTimings::default(),
                    sandbox: None,
                }
            }
        };
        let patch_added_witness_ids: BTreeSet<String> = patches
            .iter()
            .flat_map(|p| p.witnesses.iter().map(|w| w.id.clone()))
            .collect();
        let effective_witnesses = ket_lang::filter_witnesses_for_semantic_diff(
            registry,
            &repo.graph,
            graph,
            witnesses,
            &patch_added_witness_ids,
        );
        let base_known_clean = portable.is_none() && self.is_clean(&repo.graph, &policy);
        let mut result = run_verifier(
            registry,
            self.warm,
            self.cache,
            self.verified_clean_roots,
            self.scope,
            self.custom,
            self.custom_fp,
            Some(&repo.graph),
            base_known_clean,
            graph,
            &effective_witnesses,
            &policy,
        );
        if self.tests.red_to_green && result.ok {
            for w in patches.iter().flat_map(|patch| &patch.witnesses) {
                if !result
                    .witness_results
                    .iter()
                    .any(|r| r.witness_id == w.id && r.passed)
                {
                    result.ok = false;
                    result
                        .type_errors
                        .push(format!("Missing passing result for {}", w.id));
                }
            }
        }
        let suite_cache = if policy.bypass_verification_cache || self.has_injected_secrets() {
            None
        } else {
            Some(self.cache)
        };
        let run_landing_probes = result.ok && self.tests.has_any_landing_probes(target_track);
        let run_suites_parallel = run_landing_probes && self.tests.has_configured_runners();
        if run_suites_parallel {
            let mut suite_res = VerificationResult {
                ok: true,
                type_errors: Vec::new(),
                witness_results: Vec::new(),
                timings: VerificationTimings::default(),
                sandbox: None,
            };
            let mut probe_res = VerificationResult {
                ok: true,
                type_errors: Vec::new(),
                witness_results: Vec::new(),
                timings: VerificationTimings::default(),
                sandbox: None,
            };
            let (suite_err, probe_err) = std::thread::scope(|scope| {
                let suite_handle = scope.spawn(|| {
                    self.tests.verify_suites_cached_with_sandbox(
                        registry,
                        &repo.graph,
                        base,
                        graph,
                        suite_cache,
                        &policy,
                        &mut suite_res,
                    )
                });
                let probe_err = self.tests.verify_landing_probes_with_sandbox(
                    registry,
                    graph,
                    target_track,
                    suite_cache,
                    &policy,
                    &mut probe_res,
                );
                let suite_err = suite_handle
                    .join()
                    .unwrap_or_else(|_| Err("Project suite verification panicked".into()));
                (suite_err, probe_err)
            });
            if let Err(error) = suite_err {
                suite_res.ok = false;
                suite_res.type_errors.push(error);
            }
            if let Err(error) = probe_err {
                probe_res.ok = false;
                probe_res.type_errors.push(error);
            }
            result.ok &= suite_res.ok && probe_res.ok;
            result.type_errors.extend(suite_res.type_errors);
            result.type_errors.extend(probe_res.type_errors);
            result.witness_results.extend(suite_res.witness_results);
            result.witness_results.extend(probe_res.witness_results);
            result.timings.witnesses_ms +=
                suite_res.timings.witnesses_ms.max(probe_res.timings.witnesses_ms);
            result.timings.total_ms +=
                suite_res.timings.total_ms.max(probe_res.timings.total_ms);
            result.timings.cache_hits = result
                .timings
                .cache_hits
                .saturating_add(suite_res.timings.cache_hits)
                .saturating_add(probe_res.timings.cache_hits);
            result.timings.cache_misses = result
                .timings
                .cache_misses
                .saturating_add(suite_res.timings.cache_misses)
                .saturating_add(probe_res.timings.cache_misses);
            if let Some(rb) = suite_res.timings.runner_breakdown {
                match result.timings.runner_breakdown {
                    Some(ref mut existing) => existing.merge(&rb),
                    None => result.timings.runner_breakdown = Some(rb),
                }
            }
            result.sandbox = ket_lang::aggregate_sandbox_telemetry(&result.witness_results);
        } else {
            if let Err(error) = self.tests.verify_suites_cached_with_sandbox(
                registry,
                &repo.graph,
                base,
                graph,
                suite_cache,
                &policy,
                &mut result,
            ) {
                result.ok = false;
                result.type_errors.push(error);
            }
            if result.ok && self.tests.has_any_landing_probes(target_track) {
                if let Err(error) = self.tests.verify_landing_probes_with_sandbox(
                    registry,
                    graph,
                    target_track,
                    suite_cache,
                    &policy,
                    &mut result,
                ) {
                    result.ok = false;
                    result.type_errors.push(error);
                }
            }
        }
        let secret_witnesses = ket_lang::evaluate_secret_and_env_witnesses(graph, target_track);
        for w in secret_witnesses {
            if !w.passed {
                result.ok = false;
            }
            result.witness_results.push(w);
        }
        let resource_witnesses = registry.resources().verify_resources(graph);
        for w in resource_witnesses {
            if !result
                .witness_results
                .iter()
                .any(|existing| existing.witness_id == w.witness_id)
            {
                if !w.passed {
                    result.ok = false;
                }
                result.witness_results.push(w);
            }
        }
        let mut effective_redaction = self
            .redaction
            .cloned()
            .unwrap_or_else(RedactionRegistry::new);
        effective_redaction.merge(&policy.redaction_registry());
        effective_redaction.register_graph_opaque_nodes(&repo.graph);
        effective_redaction.register_graph_opaque_nodes(graph);
        ket_lang::scrub_verification_result_with_registry(&mut result, &effective_redaction);
        for telemetry in result.sandbox.iter().chain(
            result
                .witness_results
                .iter()
                .filter_map(|w| w.sandbox.as_ref()),
        ) {
            let patch = if let [p] = patches { Some(p) } else { None };
            let context = SecurityContext {
                frontier_id: Some(repo.frontier_id()),
                patch_id: patch.map(|p| p.id.clone()),
                ..Default::default()
            }
            .certificate(
                patch
                    .and_then(|p| self.pending_certs.get(&p.id))
                    .map(|(c, _)| c),
            );
            self.security
                .sandbox(patch.map_or("", |p| &p.author), &context, telemetry);
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_on_demand(
        &self,
        repo: &KetRepo,
        witnesses: &[Witness],
        selected_suite_ids: Option<&BTreeSet<String>>,
        run_suites: bool,
        run_static_witnesses: bool,
        tests_only: bool,
        target_track: Option<&str>,
    ) -> VerificationResult {
        let graph = &repo.graph;
        let portable = match crate::plugins::registry_for(
            graph,
            crate::plugins::Operation::Verify,
            &[],
            false,
        ) {
            Ok(value) => value,
            Err(reason) => return deps::failure(reason),
        };
        let registry = portable.as_ref().unwrap_or(self.registry);
        if let Err(reason) =
            ket_lang::derived::verify(graph, registry.resource_registry().map(AsRef::as_ref))
        {
            return deps::failure(reason);
        }
        self.sync_policy_to_cache();
        let mut policy = self.sandbox_policy(graph, &[]);
        let prepared = match self.deps.prepare(
            graph,
            graph,
            || self.override_allow_network == Some(true),
            &mut policy,
        ) {
            Ok(candidate) => candidate,
            Err(reason) => return deps::failure(reason),
        };
        let graph = &prepared.graph;
        let mut result = run_verifier_with_options(
            registry,
            self.warm,
            self.cache,
            self.verified_clean_roots,
            self.scope,
            self.custom,
            self.custom_fp,
            None,
            false,
            graph,
            witnesses,
            &policy,
            tests_only,
        );
        if run_suites {
            let suite_cache =
                if self.bypass_cache || policy.bypass_verification_cache || self.has_injected_secrets()
                {
                    None
                } else {
                    Some(self.cache)
                };
            if let Err(error) = self.tests.verify_selected_suites_cached_with_sandbox(
                registry,
                graph,
                selected_suite_ids,
                suite_cache,
                &policy,
                &mut result,
            ) {
                result.ok = false;
                result.type_errors.push(error);
            }
        }
        if run_static_witnesses {
            let secret_witnesses = ket_lang::evaluate_secret_and_env_witnesses(graph, target_track);
            for w in secret_witnesses {
                if !w.passed {
                    result.ok = false;
                }
                result.witness_results.push(w);
            }
            let resource_witnesses = registry.resources().verify_resources(graph);
            for w in resource_witnesses {
                if !result
                    .witness_results
                    .iter()
                    .any(|existing| existing.witness_id == w.witness_id)
                {
                    if !w.passed {
                        result.ok = false;
                    }
                    result.witness_results.push(w);
                }
            }
        }
        let mut effective_redaction = self
            .redaction
            .cloned()
            .unwrap_or_else(RedactionRegistry::new);
        effective_redaction.merge(&policy.redaction_registry());
        effective_redaction.register_graph_opaque_nodes(graph);
        ket_lang::scrub_verification_result_with_registry(&mut result, &effective_redaction);
        for telemetry in result.sandbox.iter().chain(
            result
                .witness_results
                .iter()
                .filter_map(|w| w.sandbox.as_ref()),
        ) {
            self.security.sandbox(
                "",
                &SecurityContext {
                    frontier_id: Some(repo.frontier_id()),
                    ..Default::default()
                },
                telemetry,
            );
        }
        result
    }

    fn red_base<'r>(
        &self,
        repo: &'r KetRepo,
        patches: &[CausalPatch],
        policy: &SandboxPolicy,
    ) -> Result<&'r SemanticGraph, String> {
        self.tests.require_trust()?;
        if !self.tests.red_to_green {
            return Ok(&repo.graph);
        }
        let has_suites = self.tests.has_configured_runners() || self.registry.has_external_plugins();
        let mut base = &repo.graph;
        let mut seen = BTreeSet::new();
        for patch in patches {
            if patch.witnesses.is_empty() && !has_suites {
                continue;
            }
            let snapshot = repo
                .graph_at_frontier(&patch.base_frontier)
                .ok_or_else(|| format!("Missing red-to-green base {}", patch.base_frontier))?;
            if has_suites {
                if patch.base_frontier != patches[0].base_frontier {
                    return Err("Red-to-green requires a common suite base frontier".into());
                }
                base = snapshot;
            }
            for w in &patch.witnesses {
                if !seen.insert(&w.id) || repo.registered_witnesses.contains_id(&w.id) {
                    return Err(format!("Duplicate witness id {}", w.id));
                }
                let red = run_verifier(
                    self.registry,
                    self.warm,
                    self.cache,
                    self.verified_clean_roots,
                    "red_base",
                    self.custom,
                    self.custom_fp,
                    None,
                    false,
                    snapshot,
                    std::slice::from_ref(w),
                    policy,
                );
                if !red.type_errors.is_empty()
                    || !red.witness_results.iter().any(|r| {
                        r.witness_id == w.id
                            && !r.passed
                            && !r.error.as_deref().is_some_and(|e| {
                                e.contains("timed out") || e.contains("unavailable")
                            })
                    })
                {
                    return Err(format!(
                        "Red-to-green rejected {}: already passes or no failing result on {}",
                        w.id, patch.base_frontier
                    ));
                }
            }
        }
        Ok(base)
    }
}

fn parse_explicit_parents(args: &Value) -> Result<Option<Vec<String>>, String> {
    let Some(raw) = args.get("parents").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let arr = raw
        .as_array()
        .ok_or_else(|| "Invalid causal parents: expected an array of patch IDs".to_string())?;
    let mut parents = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(id) = item.as_str() else {
            return Err("Invalid causal parents: every parent ID must be a string".to_string());
        };
        parents.push(id.to_string());
    }
    Ok(Some(parents))
}

fn parse_witnesses_arg(args: &Value) -> Result<Vec<Witness>, String> {
    let Some(raw) = args.get("witnesses").filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let arr = raw
        .as_array()
        .ok_or_else(|| "Invalid witnesses argument: expected an array".to_string())?;
    let mut witnesses = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let witness: Witness = serde_json::from_value(item.clone())
            .map_err(|e| format!("Invalid witness at witnesses[{idx}]: {e}"))?;
        if witness.id.trim().is_empty() {
            return Err(format!(
                "Invalid witness at witnesses[{idx}]: id must not be empty"
            ));
        }
        if witness.code.trim().is_empty() {
            return Err(format!(
                "Invalid witness '{}' at witnesses[{idx}]: code must not be empty",
                witness.id
            ));
        }
        witnesses.push(witness);
    }
    Ok(witnesses)
}

const MAX_RECENT_SUBMISSIONS: usize = 512;

#[derive(Debug, Clone)]
struct RecordedSubmission {
    actor_id: String,
    patch_id: String,
    patch_digest_sha512: String,
    signature: String,
    operation_id: Option<String>,
    response: Value,
}

/// Lightweight runtime settings preserved across managed workspace unload and on-demand wake.
#[derive(Debug, Clone)]
pub struct WorkspaceOpenSpec {
    pub source_dir: PathBuf,
    pub store_root: PathBuf,
    pub profile: McpProfile,
    pub key_home_override: Option<PathBuf>,
    pub hosted_mode: bool,
    pub cache_budgets: ket_core::WorkspaceCacheBudgets,
    pub cache_hard_limits: ket_core::CacheHardLimits,
    pub cache_mode: ket_core::WorkspaceCacheMode,
    pub unsafe_unsandboxed_witnesses: bool,
    pub sandbox_caps: EffectiveSandboxCaps,
    pub config_flag_overrides: Vec<(String, String, ket_core::ConfigValue)>,
    pub webhook_urls: Vec<String>,
    pub webhook_secrets: BTreeMap<String, String>,
    pub webhook_config: WebhookConfig,
    pub webhook_auto_dispatch: bool,
    pub max_metrics_events: usize,
    pub max_metrics_bytes: usize,
    custom_verifier: Option<VerifierHook>,
    custom_verifier_fingerprint: String,
    verification_cancel: Option<ket_lang::CancelFlag>,
}

fn probe_lock_held(ket_dir: &Path) -> bool {
    let path = ket_dir.join("probes.lock");
    if !path.is_file() {
        return false;
    }
    let Ok(file) = fs::File::options().read(true).write(true).open(&path) else {
        return false;
    };
    matches!(file.try_lock(), Err(std::fs::TryLockError::WouldBlock))
}

/// Evidence that the last clean, relinked track replay matched the live graph.
/// Keep only the identities, so no additional graph or patch history is pinned.
#[derive(Debug)]
struct RelinkedTip {
    base: String,
    tip: String,
    root: String,
    registry: std::sync::Weak<LanguageRegistry>,
}

#[derive(Debug)]
pub struct KetWorkspaceServer {
    relinked_tip: Option<RelinkedTip>,
    pub auto_install_plugins: bool,
    pub goals: GoalRegistry,
    proposal_journal: ProposalJournal,
    pub source_dir: PathBuf,
    pub store_root: PathBuf,
    pub profile: McpProfile,
    pub registry: Arc<LanguageRegistry>,
    pub genesis_graph: SemanticGraph,
    pub repo: KetRepo,
    pub tracks: TrackManager,
    pub keys: KeyRegistry,
    pub policies: BTreeMap<String, CapabilityPolicy>,
    pub human_actors: BTreeSet<String>,
    pub access: AccessControl,
    pub trusted_cas: BTreeMap<String, ActorKeyPair>,
    pub revoked_cert_ids: Vec<String>,
    pub signed_crls: Vec<SignedCrl>,
    pub release_trust_roots: Vec<ReleaseTrustRoot>,
    pub log: PatchLogStore,
    pub(crate) mixed_audit_entries: Vec<ket_crypto::change_set::AuditLogEntry>,
    pub(crate) mixed_sealed_len: usize,
    pub(crate) change_set_index: crate::change_set_index::ChangeSetIndex,
    pub(crate) pending_change_sets: BTreeMap<String, ket_crypto::change_set::SignedChangeSet>,
    pub(crate) superposition_change_sets: BTreeMap<String, ket_crypto::change_set::SignedChangeSet>,
    pub(crate) change_set_replay_guard: ket_crypto::change_set::ChangeSetReplayGuard,
    pub(crate) change_set_verification_cache:
        ket_crypto::change_set::BoundedChangeSetVerificationCache,
    pub format_activation: Option<ket_crypto::change_set::FormatActivationRecord>,
    pub object_store: ContentObjectStore,
    pub checkpoint_replayed_from: usize,
    pub startup_timings: StartupTimings,
    pub finality: FinalityController,
    pub tests: TestPolicy,
    deps: deps::Dependencies,
    pub migrations: BilingualMigrationTracker,
    pub external_plugins: Vec<ExternalLanguagePluginPin>,
    pub git_export_policy: GitExportPolicy,
    pub canonical_projection: Option<ket_core::CanonicalProjectionConfig>,
    redaction: Arc<Mutex<RedactionRegistry>>,
    pub excised_patch_ids: BTreeSet<String>,
    pub excision_records: Vec<ExcisionSyncRecord>,
    pub releases: crate::releases::Releases,
    pub(crate) remote_sync_anchors: BTreeMap<String, RemoteSyncAnchor>,
    pub narrative: NarrativeLedger,
    pub metrics: MetricsTracker,
    max_metrics_events: usize,
    max_metrics_bytes: usize,
    pub webhook_urls: Arc<Mutex<Vec<String>>>,
    webhook_secrets: Arc<Mutex<BTreeMap<String, String>>>,
    staged_webhook_events: Arc<Mutex<Vec<ProposalEvent>>>,
    webhook_config: WebhookConfig,
    webhook_auto_dispatch: bool,
    pub remotes: BTreeMap<String, RemoteConfig>,
    pub tracks_config: Option<TracksConfig>,
    pub superposition_policy: SuperpositionPolicy,
    pub require_explicit_goals: bool,
    staged_escalations: RefCell<BTreeSet<String>>,
    consumed_action_nonces: Vec<ConsumedActionNonce>,
    persisted_actors: RefCell<BTreeSet<String>>,
    last_persisted_log: RefCell<Option<PersistedLogDigest>>,
    sealed_log_sha512: RefCell<Option<String>>,
    writer_patch_indices: RefCell<BTreeMap<PatchId, usize>>,
    patch_catalog_needs_log_hydration: Cell<bool>,
    log_append_state: RefCell<Option<AppendFileState>>,
    metrics_append_state: RefCell<Option<AppendFileState>>,
    last_checkpoint: RefCell<Option<LastCheckpointState>>,
    pending_certs: BTreeMap<String, (ShortLivedCert, String)>,
    pending_cosigner_certs: BTreeMap<String, ShortLivedCert>,
    pub quarantined_patches: Vec<QuarantinedPatch>,
    pub(crate) restrictions: Restrictions,
    pub security: Forwarder,
    disk_revision: Cell<Option<[u8; 64]>>,
    pub(crate) patch_counter: usize,
    commit_retry_policy: CommitRetryPolicy,
    pub(crate) verified_certs: access::VerifiedCertCache,
    recent_submissions: std::collections::VecDeque<RecordedSubmission>,
    cached_discovered_witnesses: RefCell<Option<CachedWitnessState>>,
    pub read_tracking: ReadTracking,
    warm_verifiers: Arc<WarmVerificationPool>,
    pub verification_cache: VerificationCache,
    verified_clean_roots: Arc<RwLock<BTreeSet<String>>>,
    preverified_solve: RefCell<Option<PreverifiedResults>>,
    custom_verifier: Option<VerifierHook>,
    custom_verifier_fingerprint: String,
    key_home_override: Option<PathBuf>,
    hosted_mode: bool,
    read_only: bool,
    pub key_id: Option<String>,
    pub unsafe_unsandboxed_witnesses: bool,
    pub(crate) sandbox_caps: EffectiveSandboxCaps,
    verification_cancel: Option<ket_lang::CancelFlag>,
    pub last_phase_timings: ket_core::PhaseTimings,
    pub search_index: SearchIndexCache,
    pub cache_budgets: ket_core::WorkspaceCacheBudgets,
    cache_hard_limits: ket_core::CacheHardLimits,
    cache_pool: Arc<ket_core::WorkspaceCachePool>,
    config_flag_overrides: Vec<(String, String, ket_core::ConfigValue)>,
    frontier_snapshot_cache: RefCell<ket_core::BoundedArcLru<FrontierId, ()>>,
}

use std::sync::atomic::{AtomicU64, Ordering};

/// Process-wide deterministic workspace open and reload counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceOpenCounts {
    pub initial_opens: u64,
    pub review_opens: u64,
    pub reloads: u64,
    pub total_loads: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkspaceLoadReason {
    Initial,
    Review,
    Reload,
}

impl WorkspaceLoadReason {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Initial => "initial",
            Self::Review => "review",
            Self::Reload => "reload",
        }
    }
}

static WORKSPACE_INITIAL_OPENS: AtomicU64 = AtomicU64::new(0);
static WORKSPACE_REVIEW_OPENS: AtomicU64 = AtomicU64::new(0);
static WORKSPACE_RELOADS: AtomicU64 = AtomicU64::new(0);

fn record_workspace_load(reason: WorkspaceLoadReason) {
    match reason {
        WorkspaceLoadReason::Initial => {
            WORKSPACE_INITIAL_OPENS.fetch_add(1, Ordering::Relaxed);
        }
        WorkspaceLoadReason::Review => {
            WORKSPACE_REVIEW_OPENS.fetch_add(1, Ordering::Relaxed);
        }
        WorkspaceLoadReason::Reload => {
            WORKSPACE_RELOADS.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Snapshot of process-wide `KetWorkspaceServer` open and reload counters.
pub fn workspace_open_counts() -> WorkspaceOpenCounts {
    let initial_opens = WORKSPACE_INITIAL_OPENS.load(Ordering::Relaxed);
    let review_opens = WORKSPACE_REVIEW_OPENS.load(Ordering::Relaxed);
    let reloads = WORKSPACE_RELOADS.load(Ordering::Relaxed);
    WorkspaceOpenCounts {
        initial_opens,
        review_opens,
        reloads,
        total_loads: initial_opens
            .saturating_add(review_opens)
            .saturating_add(reloads),
    }
}

impl KetWorkspaceServer {
    pub fn new(
        source_dir: impl AsRef<Path>,
        store_root: Option<PathBuf>,
        profile: McpProfile,
    ) -> Result<Self, String> {
        Self::new_with_key_home(source_dir, store_root, profile, None)
    }

    /// Open without resuming checks, scheduling background probes, or spawning webhook workers.
    pub fn open_for_review(source_dir: PathBuf, store_root: Option<PathBuf>) -> Result<Self, String> {
        if !source_dir.is_dir() {
            return Err(format!(
                "Workspace source directory {} is unavailable (missing path or disconnected drive)",
                source_dir.display()
            ));
        }
        let store = store_root.unwrap_or_else(|| source_dir.clone());
        let lock = WorkspaceLock::acquire(&store.join(".ket"))?;
        Transaction::recover_with_key_home(&store, None)?;
        let mut ws = Self::load_locked(
            source_dir,
            store,
            McpProfile::Full,
            None,
            &lock,
            false,
            WorkspaceLoadReason::Review,
        )?;
        ws.webhook_auto_dispatch = false;
        ws.search_index = SearchIndexCache::new(None);
        Ok(ws)
    }

    /// Open a workspace strictly read-only without acquiring `.ket/lock`, recovering
    /// transactions, or mutating any file under `.ket/`.
    pub fn open_readonly(source_dir: PathBuf, store_root: Option<PathBuf>) -> Result<Self, String> {
        Self::load_readonly(source_dir, store_root, WorkspaceLoadReason::Review)
    }

    fn load_readonly(
        source_dir: PathBuf,
        store_root: Option<PathBuf>,
        reason: WorkspaceLoadReason,
    ) -> Result<Self, String> {
        if !source_dir.is_dir() {
            return Err(format!(
                "Workspace source directory {} is unavailable (missing path or disconnected drive)",
                source_dir.display()
            ));
        }
        let store = store_root.unwrap_or_else(|| source_dir.clone());
        let ket_dir = store.join(".ket");
        for guarded in ["lock", "transaction.json"] {
            let p = ket_dir.join(guarded);
            if let Ok(meta) = fs::symlink_metadata(&p) {
                if meta.is_symlink() {
                    return Err(format!("Refusing symlink {}", p.display()));
                }
            }
        }
        if ket_dir.join("transaction.json").exists() {
            return Err(
                "Pending transaction requires a writable .ket store to complete recovery. Re-run on a writable workspace."
                    .into(),
            );
        }
        let mut ws = Self::load_inner(source_dir, store, McpProfile::Full, None, None, false, reason)?;
        ws.webhook_auto_dispatch = false;
        ws.search_index = SearchIndexCache::new(None);
        Ok(ws)
    }

    /// Open a workspace normally when `.ket/` is writable (preserving transaction recovery
    /// and background workers), falling back to [`Self::open_readonly`] only when `.ket/`
    /// cannot be locked read-write due to read-only permissions.
    pub fn open_or_readonly(
        source_dir: PathBuf,
        store_root: Option<PathBuf>,
        profile: McpProfile,
    ) -> Result<Self, String> {
        match Self::new(source_dir.clone(), store_root.clone(), profile) {
            Ok(ws) => Ok(ws),
            Err(err) if Self::is_readonly_lock_error(&err) => {
                Self::open_readonly(source_dir, store_root)
            }
            Err(err) => Err(err),
        }
    }

    /// Open a workspace for non-mutating CLI inspection, using locked review when `.ket/`
    /// is writable and seamlessly falling back to [`Self::open_readonly`] on read-only stores.
    pub fn open_for_inspection(
        source_dir: PathBuf,
        store_root: Option<PathBuf>,
    ) -> Result<Self, String> {
        let store = store_root.clone().unwrap_or_else(|| source_dir.clone());
        match WorkspaceLock::acquire(&store.join(".ket")) {
            Ok(lock) => {
                if !source_dir.is_dir() {
                    return Err(format!(
                        "Workspace source directory {} is unavailable (missing path or disconnected drive)",
                        source_dir.display()
                    ));
                }
                Transaction::recover_with_key_home(&store, None)?;
                let mut ws =
                    Self::load_locked(source_dir, store, McpProfile::Full, None, &lock, false, WorkspaceLoadReason::Review)?;
                ws.webhook_auto_dispatch = false;
                ws.search_index = SearchIndexCache::new(None);
                Ok(ws)
            }
            Err(err) if Self::is_readonly_lock_error(&err) => {
                Self::open_readonly(source_dir, store_root)
            }
            Err(err) => Err(err),
        }
    }

    pub(crate) fn is_readonly_lock_error(err: &str) -> bool {
        let lower = err.to_ascii_lowercase();
        lower.contains("permission denied")
            || lower.contains("read-only file system")
            || lower.contains("access is denied")
            || lower.contains("os error 13")
            || lower.contains("os error 30")
            || lower.contains("os error 5")
    }

    /// Open a workspace in hosted mode: public keys only, zero caller signing keys,
    /// and `local_signer()` / `signer_at()` disabled so callers always sign outside
    /// the hosting boundary.
    pub fn open_hosted(
        source_dir: impl AsRef<Path>,
        store_root: Option<PathBuf>,
        profile: McpProfile,
    ) -> Result<Self, String> {
        Self::open_hosted_with_key_home(source_dir, store_root, profile, None)
    }

    /// Open a workspace in hosted mode with an explicit trust-anchor `key_home` while
    /// strictly keeping caller ML-DSA-87 signing keys outside the hosting interface.
    pub fn open_hosted_with_key_home(
        source_dir: impl AsRef<Path>,
        store_root: Option<PathBuf>,
        profile: McpProfile,
        key_home: Option<PathBuf>,
    ) -> Result<Self, String> {
        let mut ws = Self::new_with_key_home(source_dir, store_root, profile, key_home)?;
        ws.enter_hosted_mode();
        Ok(ws)
    }

    /// Open a workspace in hosted read-only review mode without starting background
    /// probe, decision, or webhook workers, and with zero caller signing keys.
    pub fn open_hosted_for_review(
        source_dir: impl AsRef<Path>,
        store_root: Option<PathBuf>,
        profile: McpProfile,
    ) -> Result<Self, String> {
        let source_dir = source_dir.as_ref().to_path_buf();
        let store = store_root.unwrap_or_else(|| source_dir.clone());
        let lock = WorkspaceLock::acquire(&store.join(".ket"))?;
        Transaction::recover_with_key_home(&store, None)?;
        let mut ws = Self::load_locked(
            source_dir,
            store,
            profile,
            None,
            &lock,
            false,
            WorkspaceLoadReason::Review,
        )?;
        ws.webhook_auto_dispatch = false;
        ws.search_index = SearchIndexCache::new(None);
        ws.enter_hosted_mode();
        Ok(ws)
    }

    /// Transition this workspace handle into hosted mode, clearing any private key
    /// material and preventing future access to local caller signing keys.
    pub fn enter_hosted_mode(&mut self) {
        self.hosted_mode = true;
        for key in self.keys.keys.values_mut() {
            key.private_key_b64 = None;
        }
        for ca in self.trusted_cas.values_mut() {
            ca.private_key_b64 = None;
        }
    }

    /// Return `true` when this workspace enforces hosted mode (no caller signing keys).
    pub const fn is_hosted_mode(&self) -> bool {
        self.hosted_mode
    }

    /// Return `true` if any private signing key material is currently held in memory.
    pub fn has_caller_signing_keys(&self) -> bool {
        self.keys
            .keys
            .values()
            .chain(self.trusted_cas.values())
            .any(|key| key.private_key_b64.is_some())
    }

    pub fn new_with_key_home(
        source_dir: impl AsRef<Path>,
        store_root: Option<PathBuf>,
        profile: McpProfile,
        key_home: Option<PathBuf>,
    ) -> Result<Self, String> {
        let source_dir = source_dir.as_ref().to_path_buf();
        if !source_dir.is_dir() {
            return Err(format!(
                "Workspace source directory {} is unavailable (missing path or disconnected drive)",
                source_dir.display()
            ));
        }
        let store_root = store_root.unwrap_or_else(|| source_dir.clone());
        if let Some(worker_exe) = genesis_worker::active_worker_exe() {
            genesis_worker::ensure_genesis_in_child_if_needed(
                &worker_exe,
                &source_dir,
                &store_root,
                key_home.as_deref(),
                genesis_worker::active_unsafe_unsandboxed(),
                None,
            )?;
        }
        Self::open_direct_with_key_home(source_dir, store_root, profile, key_home)
    }

    /// Open a workspace using an explicit short-lived genesis worker executable when
    /// `.ket/checkpoints/genesis.json` has not yet been published.
    pub fn open_with_genesis_child(
        source_dir: impl AsRef<Path>,
        store_root: Option<PathBuf>,
        profile: McpProfile,
        key_home: Option<PathBuf>,
        worker_exe: &Path,
        unsafe_unsandboxed_witnesses: bool,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Self, String> {
        let source_dir = source_dir.as_ref().to_path_buf();
        let store_root = store_root.unwrap_or_else(|| source_dir.clone());
        genesis_worker::ensure_genesis_in_child_if_needed(
            worker_exe,
            &source_dir,
            &store_root,
            key_home.as_deref(),
            unsafe_unsandboxed_witnesses,
            cancel,
        )?;
        Self::open_direct_with_key_home(source_dir, store_root, profile, key_home)
    }

    fn open_direct_with_key_home(
        source_dir: PathBuf,
        store_root: PathBuf,
        profile: McpProfile,
        key_home: Option<PathBuf>,
    ) -> Result<Self, String> {
        let ket_dir = store_root.join(".ket");
        let lock = WorkspaceLock::acquire(&ket_dir)?;
        Transaction::recover_with_key_home(&store_root, key_home.as_deref())?;
        let mut server = Self::load_locked(
            source_dir,
            store_root,
            profile,
            key_home.as_deref(),
            &lock,
            true,
            WorkspaceLoadReason::Initial,
        )?;
        server.key_home_override = key_home;
        server.resume_decisions(lock)?;
        server.resolve_legacy_tentative_records()?;
        server.cache_pool.calibrate_baseline_rss();
        Ok(server)
    }

    fn load_locked(
        source_dir: PathBuf,
        store_root: PathBuf,
        profile: McpProfile,
        key_home: Option<&Path>,
        lock: &WorkspaceLock,
        start_background_workers: bool,
        reason: WorkspaceLoadReason,
    ) -> Result<Self, String> {
        Self::load_inner(
            source_dir,
            store_root,
            profile,
            key_home,
            Some(lock),
            start_background_workers,
            reason,
        )
    }

    fn load_inner(
        source_dir: PathBuf,
        store_root: PathBuf,
        profile: McpProfile,
        key_home: Option<&Path>,
        lock: Option<&WorkspaceLock>,
        start_background_workers: bool,
        reason: WorkspaceLoadReason,
    ) -> Result<Self, String> {
        let read_only = lock.is_none();
        record_workspace_load(reason);
        let total_start = Instant::now();
        let mut timings = StartupTimings::default();
        let ket_dir = store_root.join(".ket");
        let mut registry = create_default_language_registry();
        registry.set_semantic_key_cache(Arc::new(ket_lang::SemanticKeyCache::open(
            ket_dir.join("cache/semantic-keys.json"),
            read_only,
        )));
        registry.set_canonical_projection_cache(Arc::new(
            ket_lang::CanonicalProjectionCache::open(
                ket_dir.join("cache/canonical-projection.json"),
                read_only,
            ),
        ));
        let object_store = if read_only {
            ContentObjectStore::open_readonly(&store_root)?
        } else {
            ContentObjectStore::open(&store_root)?
        };

        let state_start = Instant::now();
        let config_path = ket_dir.join("config.json");
        let config_bytes = read_optional_bytes(&config_path)?;
        let parsed_config = if let Some(raw) = config_bytes.as_deref() {
            let cfg: PersistedKetConfig =
                schema::decode(raw).map_err(|e| format!("{}: {e}", config_path.display()))?;
            cfg.validate_version()?;
            if let Some(ref canonical) = cfg.canonical_projection {
                canonical.validate()?;
            }
            if let Some(ref id) = cfg.key_id {
                if !identity::is_valid_key_id(id) {
                    return Err("Invalid keyId in .ket/config.json".into());
                }
            }
            registry.formatters.clone_from(&cfg.formatters);
            registry.set_opaque_paths(&cfg.superposition.opaque_paths);
            Some(cfg)
        } else {
            None
        };
        let state_path = ket_dir.join("state.json");
        let state_bytes = read_optional_bytes(&state_path)?;
        let parsed_state = if let Some(raw) = state_bytes.as_deref() {
            let st: WorkspaceState = serde_json::from_slice(raw)
                .map_err(|e| format!("{}: {e}", state_path.display()))?;
            Some(st)
        } else {
            None
        };
        let migrations_path = ket_dir.join("migrations.json");
        let migrations_bytes = read_optional_bytes(&migrations_path)?;
        let migrations: BilingualMigrationTracker = if let Some(raw) = migrations_bytes.as_deref() {
            schema::decode(raw).map_err(|e| format!("{}: {e}", migrations_path.display()))?
        } else {
            BilingualMigrationTracker::default()
        };
        let metrics_path = ket_dir.join("metrics.jsonl");
        let (metric_events, metrics_bytes) = if read_only {
            match read_optional_bytes(&metrics_path)? {
                Some(data) => {
                    let (records, _, _) =
                        ket_crypto::persistence::parse_json_lines_slice(&metrics_path, &data, 0)?;
                    (records, Some(data))
                }
                None => (Vec::new(), None),
            }
        } else {
            read_json_lines_with_bytes(&metrics_path)?
        };
        let metrics_append_state = match metrics_bytes.as_deref() {
            Some(bytes) => AppendFileState::from_bytes(metric_events.len(), bytes, None),
            None => AppendFileState::empty(None),
        };
        let metrics = MetricsTracker {
            events: metric_events,
        };
        let mut load_keys = KeyRegistry::default();
        if let Some(ref cfg) = parsed_config {
            let verified = identity::verify_trust_anchors(&store_root, key_home, cfg, parsed_state.as_ref())?;
            if !verified && !cfg.external_plugins.is_empty() {
                if let Some(pin) = cfg
                    .external_plugins
                    .iter()
                    .find(|p| !Path::new(&p.entry_path).is_file())
                {
                    return Err(format!("Plugin entry not found: {}", pin.entry_path));
                }
                return Err("Cannot authenticate external plugin pins".into());
            }
            if !verified && !cfg.remotes.is_empty() {
                return Err("Cannot authenticate configured remotes without the workspace trust key".into());
            }
            crate::plugins::register(&mut registry, &store_root, &cfg.external_plugins, false)?;
            for (aid, pk) in &cfg.public_keys {
                load_keys.register_public_key(aid, pk);
            }
        }
        if let Some(st) = &parsed_state {
            for (label, r) in &st.releases {
                r.validate(label, &load_keys)?;
            }
        }
        timings.state_load_us = elapsed_us(state_start);

        let rev_start = Instant::now();
        let config_rev = config_bytes.as_deref().map(bytes_digest);
        let state_rev = state_bytes.as_deref().map(bytes_digest);
        let metrics_rev = file_tail_fingerprint(&metrics_path)?;
        let migrations_rev = migrations_bytes.as_deref().map(bytes_digest);
        timings.revision_us = elapsed_us(rev_start);

        let effective_cfg =
            config_inspect::resolve_workspace_config_strict(&store_root, None, &[])?;
        let cache_config = config_inspect::cache_config_from_report(&effective_cfg);
        let cache_budgets = cache_config.budgets;
        let cache_hard_limits = cache_config.hard_limits;
        let cache_pool = ket_core::WorkspaceCachePool::new(cache_config);
        let sandbox_caps = EffectiveSandboxCaps::from_report(&effective_cfg);
        let initial_unsandboxed = effective_cfg
            .value("sandbox.allowUnsandboxed")
            .and_then(ket_core::ConfigValue::as_bool)
            .unwrap_or_else(unsafe_unsandboxed_env_enabled);
        let search_index = SearchIndexCache::new((!read_only).then(|| ket_dir.join("search")));
        search_index.set_budgets(cache_budgets);
        search_index.attach_cache_pool(&cache_pool);
        object_store.set_pack_catalog_budget_bytes(cache_budgets.pack_catalog_bytes);
        object_store.attach_cache_pool(&cache_pool);
        let cp_start = Instant::now();
        let (genesis_graph, genesis_cp) =
            if let Some(genesis_cp) = object_store.load_checkpoint_meta("genesis")? {
                let graph = object_store
                    .hydrate_graph_named("genesis", &genesis_cp)?
                    .with_project_root(&source_dir)
                    .with_store_root(&store_root);
                (graph, Some(genesis_cp))
            } else if read_only {
                let path = source_dir.join(crate::plugins::FILE);
                if path.is_file() {
                    let bytes = fs::read(path).map_err(|e| e.to_string())?;
                    let mut portable = crate::plugins::Contract::decode(&bytes)?.registry(false)?;
                    portable.inherit_settings(&registry);
                    registry = portable;
                }
                let graph = registry
                    .ingest_polyglot_repo(&source_dir)?
                    .graph
                    .with_store_root(&store_root);
                (graph, None)
            } else {
                let path = source_dir.join(crate::plugins::FILE);
                if path.is_file() {
                    let bytes = fs::read(path).map_err(|e| e.to_string())?;
                    let mut portable = crate::plugins::Contract::decode(&bytes)?.registry(false)?;
                    portable.inherit_settings(&registry);
                    registry = portable;
                }
                genesis_worker::sweep_stale_genesis_artifacts(&ket_dir, true);
                let published = genesis_worker::publish_streaming_genesis_locked(
                    &source_dir,
                    &store_root,
                    &registry,
                    &object_store,
                    &search_index,
                    true,
                    false,
                    false,
                    None,
                )?;
                let final_graph = published
                    .graph
                    .ok_or_else(|| "Streaming genesis did not return materialized graph".to_string())?;
                let _ = registry.retire_idle_workers();
                (final_graph, Some(published.checkpoint))
            };
        let latest_cp = object_store.load_checkpoint_meta("latest")?;
        timings.checkpoint_hydrate_us = elapsed_us(cp_start);

        let empty_excised = BTreeSet::new();
        let excised_ref = parsed_state
            .as_ref()
            .map_or(&empty_excised, |st| &st.track.excised_patch_ids);

        let log_path = ket_dir.join("log.jsonl");
        let sealed_audit_pack = crate::log_pack::open_optional_audit_log_pack(&ket_dir)?;
        let log_has_v2_tail = match fs::read(&log_path) {
            Ok(bytes) => {
                let (tail, _, _) =
                    ket_crypto::change_set::parse_audit_log_jsonl_slice(&log_path, &bytes, 0)?;
                tail.iter().any(ket_crypto::change_set::AuditLogEntry::is_v2)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(format!("Read {}: {e}", log_path.display())),
        };
        let store_has_v2 = log_has_v2_tail
            || sealed_audit_pack
                .as_ref()
                .is_some_and(crate::log_pack::SealedAuditLog::is_ketl2)
            || parsed_config
                .as_ref()
                .is_some_and(|c| c.format_activation.is_some())
            || parsed_state
                .as_ref()
                .is_some_and(|s| s.format_activation.is_some());

        let sealed_pack = match &sealed_audit_pack {
            Some(crate::log_pack::SealedAuditLog::Ketl1(p)) => Some(p.clone()),
            _ => None,
        };
        let sealed_count = sealed_audit_pack
            .as_ref()
            .map_or(0, crate::log_pack::SealedAuditLog::entry_count);
        let sealed_sha512 = sealed_audit_pack
            .as_ref()
            .map(|p| p.file_sha512_hex().to_string());
        let mut fast_path_result = None;
        let mut initial_writer_indices: BTreeMap<PatchId, usize> = BTreeMap::new();
        let mut initial_mixed_entries: Vec<ket_crypto::change_set::AuditLogEntry> = Vec::new();
        let mut initial_mixed_sealed_len: usize = 0;
        let mut initial_change_set_index = crate::change_set_index::ChangeSetIndex::default();

        if !store_has_v2 {
            if let Some(lock) = lock {
                if let Some(cp) = latest_cp.as_ref().filter(|cp| cp.log_entry_count > 0) {
                    if let (Some(expected_history_hash), Some(expected_prefix_sha512)) = (
                        cp.history_hash.as_deref(),
                        cp.prefix_cache_sha512.as_deref(),
                    ) {
                        let dag_start = Instant::now();
                        let maybe_cache = object_store.load_latest_prefix_cache(expected_prefix_sha512)?;
                        timings.dag_restore_us = elapsed_us(dag_start);
                        if let Some(cache) = maybe_cache {
                            let sealed_matches = cache.sealed_log_entry_count == sealed_count
                                && cache.sealed_log_sha512 == sealed_sha512;
                            let metadata_matches = sealed_matches
                                && cache.frontier_id == cp.frontier_id
                                && cache.frontier_index == cp.frontier_index
                                && cache.merkle_root_hex == cp.merkle_root_hex
                                && cache.log_entry_count == cp.log_entry_count
                                && cache.history_hash == expected_history_hash
                                && Self::prefix_hash_from_tip(Some(&cache.log_tip_hash), excised_ref)
                                    == expected_history_hash;
                            if metadata_matches {
                                let log_start = Instant::now();
                                let mut sealed_wanted = BTreeSet::new();
                                let mut jsonl_wanted = BTreeSet::new();
                                for &idx in cache.writer_patch_indices.values() {
                                    if idx < sealed_count {
                                        sealed_wanted.insert(idx);
                                    } else {
                                        jsonl_wanted.insert(idx);
                                    }
                                }
                                let mut resolved_patches: BTreeMap<usize, CausalPatch> = BTreeMap::new();
                                if !sealed_wanted.is_empty() {
                                    if let Some(ref pack) = sealed_pack {
                                        for (idx, entry) in pack.read_entries_by_index(&sealed_wanted)? {
                                            resolved_patches.insert(idx, entry.patch);
                                        }
                                    }
                                }
                                let sealed_arg = sealed_pack.as_ref().map(|p| {
                                    (p.entry_count, p.tip_hash_hex(), p.clone().into_loader())
                                });
                                let opened = PatchLogStore::open_with_verified_prefix_and_capture_locked(
                                    log_path.clone(),
                                    sealed_arg,
                                    cache.log_byte_len,
                                    &cache.log_prefix_sha512,
                                    cache.log_entry_count,
                                    &cache.log_tip_hash,
                                    (!jsonl_wanted.is_empty()).then_some(&jsonl_wanted),
                                    Some(&load_keys),
                                    lock,
                                )?;
                                timings.log_open_and_verify_us = elapsed_us(log_start);
                                if let Some((log, log_hasher, _full_log_digest, total_log_bytes, captured)) =
                                    opened
                                {
                                    for (idx, entry) in captured {
                                        resolved_patches.insert(idx, entry.patch);
                                    }
                                    let cached_indices = cache.writer_patch_indices.clone();
                                    let dag_restore_start = Instant::now();
                                    let restored = cache.restore_repo_state_with_patches(&resolved_patches);
                                    timings.dag_restore_us += elapsed_us(dag_restore_start);
                                    if let Some((dag, last_writer_by_node, registered_witnesses)) = restored
                                    {
                                        initial_writer_indices = cached_indices;
                                        for entry in log.entries.suffix() {
                                            initial_writer_indices
                                                .insert(entry.patch.id.clone(), entry.index);
                                        }
                                        let tip = log.tip_hash();
                                        let tracker = AppendFileState::from_hasher(
                                            log.entries.len(),
                                            total_log_bytes as u64,
                                            log_hasher,
                                            Some(tip),
                                        );
                                        fast_path_result = Some((
                                            log,
                                            tracker,
                                            dag,
                                            last_writer_by_node,
                                            registered_witnesses,
                                        ));
                                    }
                                }
                            }
                        }
                    } else {
                        object_store.check_latest_prefix_schema()?;
                    }
                } else {
                    object_store.check_latest_prefix_schema()?;
                }
            }
        }

        let (log, log_append_state, fast_dag) = if let Some((
            log,
            tracker,
            dag,
            last_writer_by_node,
            registered_witnesses,
        )) = fast_path_result
        {
            timings.used_prefix_cache = true;
            (
                log,
                tracker,
                Some((dag, last_writer_by_node, registered_witnesses)),
            )
        } else if store_has_v2 {
            let log_start = Instant::now();
            let (sealed_opt, _tail, all_entries) = if let Some(lock) = lock {
                crate::log_pack::open_combined_audit_log_locked(&ket_dir, lock)?
            } else {
                let entries = crate::log_pack::read_combined_audit_log_entries_readonly(&ket_dir)?;
                (sealed_audit_pack, Vec::new(), entries)
            };
            let format_activation = parsed_config
                .as_ref()
                .and_then(|c| c.format_activation.as_ref())
                .or_else(|| parsed_state.as_ref().and_then(|s| s.format_activation.as_ref()));
            if let (Some(c_act), Some(s_act)) = (
                parsed_config.as_ref().and_then(|c| c.format_activation.as_ref()),
                parsed_state.as_ref().and_then(|s| s.format_activation.as_ref()),
            ) {
                if c_act != s_act {
                    return Err("config.json and state.json formatActivation disagree".into());
                }
            }
            let expected_repo = ket_crypto::change_set::RepositoryBinding::from_genesis_root(
                genesis_graph.merkle_root_hex(),
            )
            .map_err(|e| e.to_string())?;
            let issued_certs = parsed_config.as_ref().map(|c| &c.access.issued_certs);
            let integrity = ket_crypto::change_set::verify_mixed_audit_log_integrity(
                &all_entries,
                Some(&expected_repo),
                Some(&load_keys),
                issued_certs,
                format_activation,
            );
            if !integrity.ok {
                return Err(format!(
                    "Audit verification failed (corrupt mixed log): {}",
                    integrity.errors.join(", ")
                ));
            }
            for entry in &all_entries {
                for pid in entry.patch_ids() {
                    initial_writer_indices.insert(pid, entry.index());
                }
            }
            let tip = ket_crypto::change_set::mixed_log_tip_hash(&all_entries);
            let count = all_entries.len();
            initial_mixed_sealed_len = sealed_opt
                .as_ref()
                .map_or(0, crate::log_pack::SealedAuditLog::entry_count);
            let sealed_sha_ref = sealed_opt
                .as_ref()
                .map(crate::log_pack::SealedAuditLog::file_sha512_hex);
            initial_change_set_index =
                if let Some(idx) = crate::change_set_index::ChangeSetIndex::load_verified(
                    &store_root,
                    count,
                    &tip,
                    sealed_sha_ref,
                )? {
                    idx
                } else {
                    let rebuilt = crate::change_set_index::ChangeSetIndex::rebuild_from_entries(
                        &all_entries,
                        sealed_opt.as_ref(),
                    );
                    if !read_only {
                        let _ = rebuilt.save(&store_root);
                    }
                    rebuilt
                };
            initial_mixed_entries = all_entries;
            timings.log_open_and_verify_us = elapsed_us(log_start);
            let tracker = match file_sha512_state(&log_path)? {
                Some((byte_len, hasher)) => {
                    AppendFileState::from_hasher(count, byte_len, hasher, Some(tip))
                }
                None => AppendFileState::from_bytes(count, b"", Some(tip)),
            };
            (PatchLogStore::from_entries(log_path.clone(), Vec::new()), tracker, None)
        } else {
            let log_start = Instant::now();
            let log = if let Some(lock) = lock {
                crate::log_pack::open_combined_log_locked(&ket_dir, lock)?
            } else {
                let entries = crate::log_pack::read_combined_log_entries_readonly(&ket_dir)?;
                PatchLogStore::from_entries(log_path.clone(), entries)
            };
            let integrity = log.verify_integrity(Some(&load_keys));
            if !integrity.ok {
                return Err(format!(
                    "Audit verification failed (corrupt log.jsonl): {}",
                    integrity.errors.join(", ")
                ));
            }
            for entry in log.entries.try_as_slice()? {
                initial_writer_indices.insert(entry.patch.id.clone(), entry.index);
            }
            timings.log_open_and_verify_us = elapsed_us(log_start);
            let tracker = match file_sha512_state(&log_path)? {
                Some((byte_len, hasher)) => AppendFileState::from_hasher(
                    log.entries.len(),
                    byte_len,
                    hasher,
                    Some(log.tip_hash()),
                ),
                None => AppendFileState::from_bytes(
                    log.entries.len(),
                    b"",
                    Some(log.tip_hash()),
                ),
            };
            (log, tracker, None)
        };

        let rev_combine_start = Instant::now();
        let log_rev = file_tail_fingerprint(&log_path)?;
        let log_pack_rev = file_tail_fingerprint(&crate::log_pack::log_pack_path(&ket_dir))?;
        let disk_rev = combine_revision(&[
            config_rev,
            log_rev,
            log_pack_rev,
            state_rev,
            metrics_rev,
            migrations_rev,
        ]);
        timings.revision_us += elapsed_us(rev_combine_start);

        let registry = Arc::new(registry);
        let repo = KetRepo::new(genesis_graph.clone(), vec![]);
        let genesis_graph_for_cp = genesis_graph.clone();
        let mut tracks = TrackManager::new(genesis_graph.clone());
        let webhook_urls = Arc::new(Mutex::new(Vec::new()));
        let webhook_secrets = Arc::new(Mutex::new(BTreeMap::new()));
        let staged_webhook_events = Arc::new(Mutex::new(Vec::new()));
        tracks.register_proposal_hook(Box::new(StagingProposalWebhookHook::new(
            staged_webhook_events.clone(),
        )));

        let cache_cfg = VerificationCacheConfig {
            max_bytes: cache_budgets.verification_cache_bytes,
            ..VerificationCacheConfig::default()
        };
        let verification_cache = if read_only {
            VerificationCache::in_memory(cache_cfg)
        } else {
            VerificationCache::open(ket_dir.join("cache"), cache_cfg)
        };
        verification_cache.set_policy_salt(Some(sandbox_caps.policy_fingerprint()));
        let effective_tip = if initial_mixed_entries.is_empty() {
            log.tip_hash()
        } else {
            ket_crypto::change_set::mixed_log_tip_hash(&initial_mixed_entries)
        };
        let last_persisted_log = (log_append_state.byte_len > 0
            || log.sealed_len() > 0
            || initial_mixed_sealed_len > 0)
            .then(|| PersistedLogDigest {
                entry_count: log_append_state.entry_count,
                byte_len: usize::try_from(log_append_state.byte_len).unwrap_or(usize::MAX),
                raw_sha512: log_append_state.sha512_hex.clone(),
                tip_hash: effective_tip,
            });
        let mut server = Self {
            relinked_tip: None,
            deps: deps::Dependencies::new(&ket_dir, &genesis_graph)
                .with_source_root(source_dir.clone()),
            source_dir,
            store_root,
            profile,
            registry,
            genesis_graph,
            repo,
            tracks,
            keys: KeyRegistry::default(),
            policies: BTreeMap::new(),
            human_actors: BTreeSet::new(),
            access: AccessControl::default(),
            trusted_cas: BTreeMap::new(),
            revoked_cert_ids: Vec::new(),
            signed_crls: Vec::new(),
            release_trust_roots: Vec::new(),
            log,
            mixed_audit_entries: initial_mixed_entries,
            mixed_sealed_len: initial_mixed_sealed_len,
            change_set_index: initial_change_set_index,
            pending_change_sets: BTreeMap::new(),
            superposition_change_sets: BTreeMap::new(),
            change_set_replay_guard: ket_crypto::change_set::ChangeSetReplayGuard::default(),
            change_set_verification_cache:
                ket_crypto::change_set::BoundedChangeSetVerificationCache::default(),
            format_activation: None,
            object_store,
            checkpoint_replayed_from: 0,
            startup_timings: StartupTimings::default(),
            finality: FinalityController::default(),
            tests: TestPolicy::default(),
            migrations,
            auto_install_plugins: false,
            external_plugins: Vec::new(),
            git_export_policy: GitExportPolicy::default(),
            canonical_projection: None,
            redaction: Arc::new(Mutex::new(RedactionRegistry::new())),
            excised_patch_ids: BTreeSet::new(),
            excision_records: Vec::new(),
            releases: BTreeMap::new(),
            remote_sync_anchors: BTreeMap::new(),
            narrative: NarrativeLedger::default(),
            metrics,
            max_metrics_events: DEFAULT_MAX_METRICS_EVENTS,
            max_metrics_bytes: DEFAULT_MAX_METRICS_BYTES,
            webhook_urls,
            webhook_secrets,
            staged_webhook_events,
            webhook_config: WebhookConfig::default(),
            webhook_auto_dispatch: true,
            remotes: BTreeMap::new(),
            tracks_config: None,
            superposition_policy: SuperpositionPolicy::default(),
            require_explicit_goals: false,
            staged_escalations: RefCell::default(),
            proposal_journal: BTreeMap::new(),
            goals: BTreeMap::new(),
            consumed_action_nonces: Vec::new(),
            persisted_actors: RefCell::default(),
            last_persisted_log: RefCell::new(last_persisted_log),
            sealed_log_sha512: RefCell::new(sealed_sha512),
            writer_patch_indices: RefCell::new(initial_writer_indices),
            patch_catalog_needs_log_hydration: Cell::new(false),
            log_append_state: RefCell::new(Some(log_append_state)),
            metrics_append_state: RefCell::new(Some(metrics_append_state)),
            last_checkpoint: RefCell::new(genesis_cp.map(|cp| {
                LastCheckpointState::new(genesis_graph_for_cp, "genesis".to_string(), cp)
            })),
            pending_certs: BTreeMap::new(),
            pending_cosigner_certs: BTreeMap::new(),
            quarantined_patches: Vec::new(),
            restrictions: Restrictions::default(),
            security: Forwarder::default(),
            disk_revision: Cell::new(Some(disk_rev)),
            patch_counter: 0,
            commit_retry_policy: CommitRetryPolicy::default(),
            verified_certs: access::VerifiedCertCache::default(),
            recent_submissions: std::collections::VecDeque::new(),
            cached_discovered_witnesses: RefCell::new(None),
            read_tracking: ReadTracking::default(),
            warm_verifiers: Arc::new(WarmVerificationPool::new()),
            verification_cache,
            verified_clean_roots: Arc::new(RwLock::new(BTreeSet::new())),
            preverified_solve: RefCell::new(None),
            custom_verifier: None,
            custom_verifier_fingerprint: "custom-verifier-v1".to_string(),
            key_home_override: None,
            hosted_mode: false,
            read_only,
            key_id: None,
            unsafe_unsandboxed_witnesses: initial_unsandboxed,
            sandbox_caps,
            verification_cancel: None,
            last_phase_timings: ket_core::PhaseTimings::default(),
            search_index,
            cache_budgets,
            cache_hard_limits,
            cache_pool,
            config_flag_overrides: Vec::new(),
            frontier_snapshot_cache: RefCell::new(ket_core::BoundedArcLru::new(
                cache_budgets.frontier_snapshot_bytes,
            )),
        };
        server.genesis_graph.attach_cache_pool(&server.cache_pool);
        server.repo.graph.attach_cache_pool(&server.cache_pool);

        if let Some(st) = parsed_state {
            server.apply_persisted_state(st)?;
        }
        if let Some(cfg) = parsed_config {
            server.apply_persisted_config(cfg)?;
        }

        if let Some(cp) = latest_cp {
            if cp.log_entry_count > server.audit_entry_count() {
                return Err("Checkpoint is ahead of log.jsonl: possible audit log truncation".into());
            }
            if let Some((dag, last_writer_by_node, registered_witnesses)) = fast_dag {
                let hydrate_start = Instant::now();
                server.repo.graph = server
                    .object_store
                    .hydrate_graph_with_base("latest", &cp, "genesis", &server.genesis_graph)?
                    .with_project_root(&server.source_dir);
                timings.checkpoint_hydrate_us += elapsed_us(hydrate_start);
                server.repo.frontier_index = cp.frontier_index;
                server.repo.record_current_snapshot();
                server
                    .repo
                    .frontier_snapshots
                    .insert("F0".to_string(), server.genesis_graph.clone());
                server.repo.dag = dag;
                server.repo.last_writer_by_node = last_writer_by_node;
                server.repo.registered_witnesses = registered_witnesses;
                server.checkpoint_replayed_from = cp.log_entry_count;
                let cp_label = cp.frontier_id.clone();
                server.last_checkpoint.replace(Some(LastCheckpointState::new(
                    server.repo.graph.clone(),
                    cp_label,
                    cp,
                )));
            } else if cp.history_hash.as_ref() == Some(&server.history_hash(cp.log_entry_count)) {
                let hydrate_start = Instant::now();
                server.repo.graph = server
                    .object_store
                    .hydrate_graph_with_base("latest", &cp, "genesis", &server.genesis_graph)?
                    .with_project_root(&server.source_dir);
                timings.checkpoint_hydrate_us += elapsed_us(hydrate_start);
                server.repo.frontier_index = cp.frontier_index;
                server.repo.record_current_snapshot();
                server.checkpoint_replayed_from = cp.log_entry_count;
                let cp_log_count = cp.log_entry_count;
                let cp_label = cp.frontier_id.clone();
                server.last_checkpoint.replace(Some(LastCheckpointState::new(
                    server.repo.graph.clone(),
                    cp_label,
                    cp,
                )));
                let dag_start = Instant::now();
                server.hydrate_dag_from_log(cp_log_count);
                timings.dag_restore_us = elapsed_us(dag_start);
            }
        }
        let replay_start = Instant::now();
        server.replay_log_from(server.checkpoint_replayed_from)?;
        server.refresh_plugins()?;
        server.refresh_goals();
        {
            let mut reg = server
                .redaction
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            reg.register_graph_opaque_nodes(&server.repo.graph);
        }
        timings.suffix_replay_us = elapsed_us(replay_start);
        timings.total_us = elapsed_us(total_start);
        server.startup_timings = timings;
        ket_core::startup_profile_span(
            "workspace.load",
            total_start,
            &format!(
                "reason={} frontier={} store={}",
                reason.as_str(),
                server.repo.frontier_id(),
                server.store_root.display()
            ),
        );
        if start_background_workers
            && server.webhook_auto_dispatch
            && load_webhook_outbox(&ket_dir).is_ok_and(|ob| ob.pending_count() > 0)
        {
            spawn_outbox_flush(
                ket_dir,
                server.webhook_secrets.clone(),
                server.webhook_config.clone(),
                server.redaction.clone(),
            );
        }

        server.cache_pool.calibrate_baseline_rss();
        Ok(server)
    }

    pub(crate) const fn has_v2_audit_entries(&self) -> bool {
        !self.mixed_audit_entries.is_empty()
    }

    /// Return the total number of committed audit log entries (v1 + v2).
    pub fn audit_entry_count(&self) -> usize {
        if self.has_v2_audit_entries() {
            self.mixed_audit_entries.len()
        } else {
            self.log.entries.len()
        }
    }

    /// Return the current cryptographic tip hash of the audit log (v1 or v2).
    pub fn audit_tip_hash(&self) -> String {
        if self.has_v2_audit_entries() {
            ket_crypto::change_set::mixed_log_tip_hash(&self.mixed_audit_entries)
        } else {
            self.log.tip_hash()
        }
    }

    pub(crate) fn audit_entry_hash_at(&self, count: usize) -> Result<Option<String>, String> {
        if self.has_v2_audit_entries() {
            if count == 0 {
                Ok(Some(PatchLogStore::genesis_hash()))
            } else if count <= self.mixed_audit_entries.len() {
                Ok(Some(self.mixed_audit_entries[count - 1].entry_hash().to_string()))
            } else {
                Ok(None)
            }
        } else {
            self.log.entry_hash_at(count)
        }
    }

    pub(crate) fn audit_sealed_len(&self) -> usize {
        if self.has_v2_audit_entries() {
            self.mixed_sealed_len
        } else {
            self.log.sealed_len()
        }
    }

    /// Return all committed audit log entries (v1 and v2) in log order.
    pub fn audit_entries(&self) -> Result<Vec<ket_crypto::change_set::AuditLogEntry>, String> {
        if self.has_v2_audit_entries() {
            Ok(self.mixed_audit_entries.clone())
        } else {
            Ok(self
                .log
                .entries
                .try_as_slice()?
                .iter()
                .cloned()
                .map(ket_crypto::change_set::AuditLogEntry::V1)
                .collect())
        }
    }

    /// Return all committed audit log entries (v1 and v2) in log order after verifying
    /// hash-chain, signature, repository-binding, certificate, and downgrade-guard integrity.
    pub fn authenticated_audit_entries(
        &self,
    ) -> Result<Vec<ket_crypto::change_set::AuditLogEntry>, String> {
        let entries = self.audit_entries()?;
        let expected_repo = self.repository_binding().map_err(|e| e.to_string())?;
        let integrity = ket_crypto::change_set::verify_mixed_audit_log_integrity(
            &entries,
            Some(&expected_repo),
            Some(&self.keys),
            Some(&self.access.issued_certs),
            self.format_activation.as_ref(),
        );
        if !integrity.ok {
            return Err(format!(
                "Audit verification failed: {}",
                integrity.errors.join(", ")
            ));
        }
        Ok(entries)
    }

    fn history_hash(&self, count: usize) -> String {
        if self.has_v2_audit_entries() {
            let tip = if count == 0 {
                None
            } else {
                self.mixed_audit_entries
                    .get(count - 1)
                    .map(ket_crypto::change_set::AuditLogEntry::entry_hash)
            };
            Self::prefix_hash_from_tip(tip, &self.excised_patch_ids)
        } else {
            Self::prefix_hash(&self.log, count, &self.excised_patch_ids)
        }
    }

    pub(crate) fn prefix_hash_from_tip(tip: Option<&str>, excised: &BTreeSet<String>) -> String {
        let mut hash = Sha512::new();
        if let Some(entry_hash) = tip {
            hash.update(entry_hash.as_bytes());
        }
        for id in excised {
            hash.update([0]);
            hash.update(id.as_bytes());
        }
        hex::encode(hash.finalize())
    }

    pub(crate) fn prefix_hash(
        log: &PatchLogStore,
        count: usize,
        excised: &BTreeSet<String>,
    ) -> String {
        let tip = if count == 0 {
            None
        } else {
            log.entry_hash_at(count)
                .ok()
                .flatten()
                .or_else(|| log.entries[..count].last().map(|e| e.entry_hash.clone()))
        };
        Self::prefix_hash_from_tip(tip.as_deref(), excised)
    }

    fn hydrate_dag_from_log(&mut self, up_to: usize) {
        self.repo
            .frontier_snapshots
            .insert("F0".to_string(), self.genesis_graph.clone());
        if self.has_v2_audit_entries() {
            let limit = up_to.min(self.mixed_audit_entries.len());
            for entry in &self.mixed_audit_entries[..limit] {
                for patch in entry.causal_patches() {
                    if self.excised_patch_ids.contains(&patch.id) {
                        continue;
                    }
                    self.repo.dag.record_committed(&patch);
                    self.repo.apply_patch_witnesses(&patch);
                    for op in &patch.mutates {
                        self.repo
                            .last_writer_by_node
                            .insert(op.target_node_id().to_string(), patch.clone());
                    }
                }
            }
            return;
        }
        let limit = up_to.min(self.log.entries.len());
        for entry in &self.log.entries[..limit] {
            if self.excised_patch_ids.contains(&entry.patch.id) {
                continue;
            }
            self.repo.dag.record_committed(&entry.patch);
            self.repo.apply_patch_witnesses(&entry.patch);
            for op in &entry.patch.mutates {
                self.repo
                    .last_writer_by_node
                    .insert(op.target_node_id().to_string(), entry.patch.clone());
            }
        }
    }

    pub fn workspace_id(&self) -> String {
        format!("ket-ws-v1:{}", self.genesis_graph.merkle_root_hex())
    }

    /// Resolve the default landing track from `.ket/config.json` (`tracks.defaultLanding`)
    /// or the active [`TrackManager`] topology.
    pub fn default_landing_track(&self) -> String {
        self.tracks.default_landing(
            self.tracks_config
                .as_ref()
                .and_then(|cfg| cfg.default_landing.as_deref()),
        )
    }

    /// Resolve the default base track for new proposals from `.ket/config.json`
    /// (`tracks.defaultProposalBase`), falling back to a configured track.
    pub fn default_proposal_base(&self) -> String {
        self.tracks.default_proposal_base(
            self.tracks_config
                .as_ref()
                .and_then(|cfg| cfg.default_proposal_base.as_deref()),
        )
    }

    /// Export the effective declarative [`TracksConfig`] for this workspace.
    pub fn effective_tracks_config(&self) -> TracksConfig {
        let mut cfg = self.tracks.to_config();
        cfg.default_landing = Some(self.default_landing_track());
        cfg.default_proposal_base = Some(self.default_proposal_base());
        cfg
    }

    /// Build the full untruncated tracks/proposals/events snapshot used internally by daemon
    /// snapshot capture and diffing; MCP `ket_tracks` and `ket://tracks` bound this view.
    pub fn tracks_full_snapshot_json(&self) -> Value {
        let default_landing = self.default_landing_track();
        let default_proposal_base = self.default_proposal_base();
        let tracks: Vec<Value> = self
            .tracks
            .tracks
            .values()
            .map(|t| self.track_view_json(t, &default_landing, &default_proposal_base))
            .collect();
        json!({
            "ok": true,
            "defaultLanding": default_landing,
            "defaultProposalBase": default_proposal_base,
            "tracks": tracks,
            "proposals": self.tracks.proposals.values().collect::<Vec<_>>(),
            "emittedEvents": self.tracks.emitted_events,
        })
    }

    fn track_view_json(
        &self,
        track: &TrackState,
        default_landing: &str,
        default_proposal_base: &str,
    ) -> Value {
        json!({
            "name": track.name,
            "frontierIndex": track.frontier_index,
            "frontierLabel": track.frontier_label(),
            "patchIds": track.patch_ids,
            "requireApproval": track.require_approval,
            "integrateFrom": track.integrate_from,
            "downstreamTracks": self.tracks.downstream_tracks(&track.name),
            "minVerificationTier": track.min_verification_tier,
            "allowedBuilderIds": track.allowed_builder_ids,
            "secretScope": track.secret_scope,
            "resolvedSecretScope": track.resolved_secret_scope(),
            "protected": track.protected,
            "isDefaultLanding": track.name == default_landing,
            "isDefaultProposalBase": track.name == default_proposal_base,
        })
    }

    /// Configure outbound proposal webhook timeouts, retry attempts, and outbox backoff.
    pub const fn set_webhook_config(&mut self, config: WebhookConfig) {
        self.webhook_config = config;
    }

    /// Enable or disable automatic background dispatch of durable outbox entries after commit.
    pub const fn set_webhook_auto_dispatch(&mut self, enabled: bool) {
        self.webhook_auto_dispatch = enabled;
    }

    /// Configure bounded retention limits for `.ket/metrics.jsonl` rotation.
    pub const fn set_metrics_limits(&mut self, max_events: usize, max_bytes: usize) {
        self.max_metrics_events = if max_events == 0 { 1 } else { max_events };
        self.max_metrics_bytes = if max_bytes < 128 { 128 } else { max_bytes };
    }

    /// Update and persist the repository's Git-bridge export policy in `.ket/config.json`.
    pub fn set_git_export_policy(&mut self, policy: GitExportPolicy) -> Result<(), String> {
        self.mutate(false, |ws| {
            ws.git_export_policy = policy;
            Ok(())
        })
    }

    /// Resolve effective project canonical projection settings for `graph`.
    ///
    /// Precedence: explicit `override_config` > `.ket/config.json` (`canonicalProjection`)
    /// > committed `ket.projection.json` in `graph` > compiled defaults.
    pub fn effective_canonical_projection_config(
        &self,
        graph: &SemanticGraph,
        override_config: Option<&ket_core::CanonicalProjectionConfig>,
    ) -> Result<ket_core::CanonicalProjectionConfig, String> {
        if let Some(explicit) = override_config {
            explicit.validate()?;
            return Ok(explicit.clone());
        }
        if let Some(ref configured) = self.canonical_projection {
            configured.validate()?;
            return Ok(configured.clone());
        }
        if let Some(tracked) = ket_core::CanonicalProjectionConfig::from_graph(graph)? {
            return Ok(tracked);
        }
        Ok(ket_core::CanonicalProjectionConfig::default())
    }

    /// Update and persist the repository's `.ket/config.json` canonical projection settings.
    pub fn set_canonical_projection_config(
        &mut self,
        config: Option<ket_core::CanonicalProjectionConfig>,
    ) -> Result<(), String> {
        if let Some(ref cfg) = config {
            cfg.validate()?;
        }
        self.mutate(false, |ws| {
            ws.canonical_projection = config;
            Ok(())
        })
    }

    /// Register a plaintext secret byte sequence in this workspace's central redaction registry.
    pub fn register_redaction_secret(&self, value: &[u8]) {
        self.redaction
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .register_secret_bytes(value);
    }

    /// Register an `OpaqueScope` or private-lens identifier in this workspace's redaction registry.
    pub fn register_opaque_redaction_identifier(&self, ident: impl Into<String>) {
        self.redaction
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .register_opaque_identifier(ident);
    }

    /// Register metadata for an `OpaqueScope` / private-lens node in the redaction registry.
    pub fn register_opaque_node_redaction(
        &self,
        node_id: &str,
        module: Option<&str>,
        name: Option<&str>,
        file_path: Option<&str>,
    ) {
        self.redaction
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .register_opaque_node(node_id, module, name, file_path);
    }

    /// Capture a snapshot of this workspace's central [`RedactionRegistry`] merged with all
    /// `OpaqueScope` and private-lens node IDs in the current frontier graph.
    pub fn redaction_snapshot(&self) -> RedactionRegistry {
        let mut reg = self
            .redaction
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        reg.register_graph_opaque_nodes(&self.repo.graph);
        reg
    }

    /// Build an [`InfoFlowContext`] from registered opaque/private-lens identifiers for strict
    /// no-write-down enforcement.
    pub fn build_info_flow_context(&self) -> InfoFlowContext {
        let mut ctx = InfoFlowContext::default();
        let reg = self.redaction_snapshot();
        for ident in reg.opaque_identifiers() {
            if ident.contains('/') || ident.contains('.') {
                ctx.restricted_file_paths.insert(ident.clone());
            } else if ident.starts_with("private_lens_") {
                ctx.private_lens_node_ids.insert(ident.clone());
            } else if ident.starts_with("opaque_") {
                ctx.opaque_node_ids.insert(ident.clone());
            } else if ident.len() >= 3 {
                ctx.restricted_module_names.insert(ident.clone());
                ctx.restricted_symbol_names.insert(ident.clone());
            }
        }
        ctx
    }

    /// Validate `patch` against the strict information-flow lattice ("no write-down") relative
    /// to `graph` and this workspace's known restricted scope context.
    pub fn validate_patch_info_flow_against(
        &self,
        graph: &SemanticGraph,
        patch: &CausalPatch,
    ) -> Result<(), String> {
        let ctx = self.build_info_flow_context();
        validate_patch_info_flow(graph, patch, Some(&ctx))
            .map_err(|violations| format_info_flow_violations(&violations))
    }

    /// Inspect the durable webhook outbox persisted in `.ket/webhook_outbox.json`.
    pub fn webhook_outbox(&self) -> Result<WebhookOutbox, String> {
        load_webhook_outbox(&self.store_root.join(".ket"))
    }

    /// Synchronously flush all currently due pending webhook outbox entries.
    pub fn flush_webhook_outbox(&self) -> Result<WebhookFlushReport, String> {
        let secrets = self
            .webhook_secrets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let redaction = self.redaction_snapshot();
        flush_webhook_outbox_redacted(
            &self.store_root.join(".ket"),
            &secrets,
            &self.webhook_config,
            false,
            &redaction,
        )
    }

    /// Synchronously flush all pending webhook outbox entries regardless of backoff timestamps.
    pub fn flush_webhook_outbox_force(&self) -> Result<WebhookFlushReport, String> {
        let secrets = self
            .webhook_secrets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let redaction = self.redaction_snapshot();
        flush_webhook_outbox_redacted(
            &self.store_root.join(".ket"),
            &secrets,
            &self.webhook_config,
            true,
            &redaction,
        )
    }

    pub fn spawn_due_webhook_flush(&self) {
        if !self.webhook_auto_dispatch {
            return;
        }
        let ket_dir = self.store_root.join(".ket");
        if load_webhook_outbox(&ket_dir).is_ok_and(|ob| ob.pending_count() > 0) {
            spawn_outbox_flush(
                ket_dir,
                self.webhook_secrets.clone(),
                self.webhook_config.clone(),
                self.redaction.clone(),
            );
        }
    }

    pub fn invalidate_disk_revision(&self) {
        self.disk_revision.set(None);
    }

    pub(crate) fn detached_verifier_for_lens_check(
        &self,
        lens_dir: Option<&Path>,
        actor: Option<&str>,
        cert: Option<&ShortLivedCert>,
        bypass_cache: bool,
    ) -> DetachedVerifier {
        let local_allowed = self.local_deps_allowed_with_cert(actor, cert);
        let mut verifier = self
            .detached_verifier("repo", Some(local_allowed), None)
            .with_bypass_cache(bypass_cache);
        verifier.deps = verifier
            .deps
            .with_lens_dir(lens_dir.map(Path::to_path_buf));
        verifier
    }

    fn detached_verifier(
        &self,
        scope: &'static str,
        override_allow_network: Option<bool>,
        extra_pending_cert: Option<(String, ShortLivedCert, String)>,
    ) -> DetachedVerifier {
        let mut pending_certs = self.pending_certs.clone();
        if let Some((pid, cert, env)) = extra_pending_cert {
            pending_certs.insert(pid, (cert, env));
        }
        DetachedVerifier {
            security: self.security.clone(),
            registry: Arc::clone(&self.registry),
            warm: Arc::clone(&self.warm_verifiers),
            cache: self.verification_cache.clone(),
            verified_clean_roots: Arc::clone(&self.verified_clean_roots),
            scope,
            custom: self.custom_verifier.clone(),
            custom_fp: self.custom_verifier_fingerprint.clone(),
            tests: self.tests.clone(),
            deps: self.deps_for_patches(&pending_certs),
            policies: self.policies.clone(),
            pending_certs,
            override_allow_network,
            unsafe_unsandboxed: self.unsafe_unsandboxed_witnesses,
            sandbox_caps: self.sandbox_caps,
            bypass_cache: false,
            cancel: self.verification_cancel.clone(),
            injected_secrets: BTreeMap::new(),
            redaction: self.redaction_snapshot(),
        }
    }

    /// Run actor-scoped verification, enforcing `allowed_secret_scopes`, transparently
    /// decrypting authorized confidential modules when `enc_kp` is provided, bypassing shared
    /// verification caches whenever decrypted secrets or decrypted confidential modules are
    /// accessed, and scrubbing all decrypted secret bytes from returned diagnostics.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_for_actor(
        &self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        actor_id: &str,
        cert: Option<&ShortLivedCert>,
        target_track: Option<&str>,
        enc_kp: Option<&ket_crypto::ActorEncryptionKeyPair>,
        inject_secrets: bool,
    ) -> Result<VerificationResult, String> {
        let cert_val = cert.map_or(Value::Null, |c| json!(c));
        let (_, effective) = self
            .resolve_actor_authority(actor_id, &cert_val)
            .map_err(|(reason, _)| format!("security_rejected: {reason}"))?;
        let policy = &effective.policy;

        let mut injected_secrets = BTreeMap::new();
        if inject_secrets {
            if policy.allowed_secret_scopes.is_empty() {
                return Err(format!(
                    "security_rejected: actor '{actor_id}' has no allowed_secret_scopes for secret injection"
                ));
            }
            let kp = enc_kp.ok_or_else(|| {
                "security_rejected: actor encryption keypair is required to inject decrypted secrets"
                    .to_string()
            })?;
            let default_track = self.default_landing_track();
            let track_name = target_track.unwrap_or(default_track.as_str());
            injected_secrets = self.decrypt_env_secrets_for_policy(track_name, policy, kp)?;
            if injected_secrets.is_empty() {
                let has_track_secrets = self.repo.graph.nodes.values().any(|n| {
                    n.kind.is_secret()
                        && n.secret_metadata
                            .as_ref()
                            .is_some_and(|m| m.encrypted_values.contains_key(track_name))
                });
                if has_track_secrets {
                    return Err(format!(
                        "security_rejected: actor '{actor_id}' is not authorized for any secret scope in track '{track_name}'"
                    ));
                }
            }
        }

        let view = self.decrypt_graph_for_actor(policy, enc_kp)?;
        let mut effective_graph = graph.clone();
        if view.decrypted_confidential {
            for (nid, decrypted_node) in &view.graph.nodes {
                if effective_graph
                    .get_node(nid)
                    .is_some_and(ket_core::SemanticNode::is_confidential)
                {
                    effective_graph.nodes.insert(nid.to_string(), decrypted_node.clone());
                }
            }
        }
        let bypass_cache = view.decrypted_confidential || !injected_secrets.is_empty();
        let mut verifier = self.detached_verifier("actor_verify", Some(policy.allow_new_network_effect), None);
        verifier.deps.signed = false;
        verifier.bypass_cache = bypass_cache;
        verifier.injected_secrets = injected_secrets;
        verifier.redaction = self.redaction_snapshot();
        Ok(verifier.as_checks().verify_for_track(
            &self.repo,
            &effective_graph,
            witnesses,
            &[],
            target_track,
        ))
    }

    /// Return the bounded retry and lock-wait policy used by optimistic commits.
    pub const fn commit_retry_policy(&self) -> CommitRetryPolicy {
        self.commit_retry_policy
    }

    /// Configure the bounded retry and lock-wait policy used by optimistic commits.
    pub const fn set_commit_retry_policy(&mut self, policy: CommitRetryPolicy) {
        self.commit_retry_policy = policy;
    }

    /// Capture the current consistent snapshot identity (revision, frontier,
    /// patch counter, authority fingerprint, and log length) for optimistic
    /// verification outside `.ket/lock` and recheck under lock at commit.
    pub fn snapshot_token(&self) -> Option<SnapshotToken> {
        Some(SnapshotToken {
            disk_revision: self.disk_revision.get()?,
            frontier_id: self.repo.frontier_id(),
            frontier_index: self.repo.frontier_index,
            patch_counter: self.patch_counter,
            authority_fingerprint: self.authority_fingerprint(),
            log_entry_count: self.audit_entry_count(),
        })
    }

    /// Verify that the workspace's durable revision, frontier, patch counter,
    /// authority state, and log length still match `token`.
    pub fn matches_snapshot_token(&self, token: &SnapshotToken) -> bool {
        self.disk_revision.get() == Some(token.disk_revision)
            && self.repo.frontier_id() == token.frontier_id
            && self.repo.frontier_index == token.frontier_index
            && self.patch_counter == token.patch_counter
            && self.authority_fingerprint() == token.authority_fingerprint
            && self.audit_entry_count() == token.log_entry_count
    }

    /// Return a deterministic fingerprint covering live frontier, graph Merkle root, test/probe
    /// policy, and sandbox settings for detecting invalidation during detached dry-run checks.
    pub fn verification_policy_state_fingerprint(&self) -> String {
        let mut h = Sha512::new();
        h.update(b"ket-verify-live-state-v1:");
        h.update(self.repo.frontier_id().as_bytes());
        h.update([0u8]);
        h.update(self.repo.graph.merkle_root_hex().as_bytes());
        h.update([0u8]);
        h.update(candidate::tests_policy_fingerprint(&self.tests).as_bytes());
        h.update([0u8]);
        h.update([u8::from(self.unsafe_unsandboxed_witnesses)]);
        h.update([u8::from(self.sandbox_caps.require_isolation)]);
        h.update(self.sandbox_caps.max_memory_bytes.to_be_bytes());
        h.update(self.sandbox_caps.max_processes.to_be_bytes());
        h.update(self.sandbox_caps.max_cpu_secs.to_be_bytes());
        h.update(self.sandbox_caps.max_output_bytes.to_be_bytes());
        h.update(self.sandbox_caps.timeout_secs.to_be_bytes());
        hex::encode(&h.finalize()[..32])
    }

    /// Return a deterministic fingerprint of active test, probe, and sandbox verification policy
    /// (excluding live frontier) for invalidation checks on `LocalOnly` dry checks.
    pub fn verification_policy_only_fingerprint(&self) -> String {
        let mut h = Sha512::new();
        h.update(b"ket-verify-policy-only-v1:");
        h.update(candidate::tests_policy_fingerprint(&self.tests).as_bytes());
        h.update([0u8]);
        h.update([u8::from(self.unsafe_unsandboxed_witnesses)]);
        h.update([u8::from(self.sandbox_caps.require_isolation)]);
        h.update(self.sandbox_caps.max_memory_bytes.to_be_bytes());
        h.update(self.sandbox_caps.max_processes.to_be_bytes());
        h.update(self.sandbox_caps.max_cpu_secs.to_be_bytes());
        h.update(self.sandbox_caps.max_output_bytes.to_be_bytes());
        h.update(self.sandbox_caps.timeout_secs.to_be_bytes());
        hex::encode(&h.finalize()[..32])
    }

    /// Prewarm the non-authoritative in-memory search index from the live semantic graph
    /// without mutating `.ket/state.json`, `.ket/log.jsonl`, or working files.
    pub fn prewarm_search_index(&self) {
        self.search_index.prewarm_from_graph(&self.repo.graph);
    }

    /// Returns `true` when `.ket/config.json` configures any project test runner or probe.
    pub const fn has_configured_project_runners_or_probes(&self) -> bool {
        self.tests.has_configured_runners()
            || !self.tests.probes.is_empty()
            || !self.tests.behavioral_probes.is_empty()
    }

    /// Return the normalized names of all project test runners and probes configured for this
    /// workspace (`vitest`, `jest`, `pytest`, `cargo`, custom plugin IDs, `probe`, or behavioral probe IDs).
    pub fn configured_project_runner_names(&self) -> BTreeSet<String> {
        let mut names = BTreeSet::new();
        for name in self.tests.configured_suite_names() {
            names.insert(name);
        }
        if !self.tests.probes.is_empty() {
            names.insert("probe".to_owned());
        }
        for probe in &self.tests.behavioral_probes {
            let trimmed = probe.id.trim();
            if !trimmed.is_empty() {
                names.insert(trimmed.to_owned());
            }
        }
        names
    }

    /// Returns `true` when the live semantic graph declares network effects or other
    /// non-deterministic inputs that must not be executed speculatively.
    pub fn has_network_or_nondeterministic_graph(&self) -> bool {
        graph_nondeterminism_reason(&self.repo.graph).is_some()
    }

    /// Returns `true` when the live semantic graph contains confidential, opaque, or secret nodes.
    pub fn has_sensitive_graph_nodes(&self) -> bool {
        shared_verify::graph_has_sensitive_nodes(&self.repo.graph)
    }

    pub fn matches_preverified(&self, preverified: &PreverifiedSolve) -> bool {
        self.matches_snapshot_token(&preverified.snapshot)
            && self.repo.graph.merkle_root_hex() == preverified.base_merkle_root
            && candidate::tests_policy_fingerprint(&self.tests) == preverified.tests_fingerprint
            && self.unsafe_unsandboxed_witnesses == preverified.unsafe_unsandboxed
            && self.sandbox_caps == preverified.sandbox_caps
    }

    pub fn with_preverified_results<T>(
        &mut self,
        results: PreverifiedResults,
        operation: impl FnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<T, String> {
        self.preverified_solve.replace(Some(results));
        let outcome = operation(self);
        self.preverified_solve.replace(None);
        outcome
    }

    /// Revalidate `preverified` under `.ket/lock` and run `operation` + atomic publication in
    /// the same lock critical section (zero TOCTOU gap). Returns `Ok(None)` when concurrent
    /// state, authority, or verification policy changed so the caller can retry cleanly.
    pub fn commit_if_preverified<T>(
        &mut self,
        checkpoint: bool,
        preverified: PreverifiedSolve,
        operation: impl FnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<Option<T>, String> {
        self.commit_if_preverified_when(checkpoint, preverified, operation, |_| true)
    }

    /// Variant of [`Self::commit_if_preverified`] that only persists authoritative state when
    /// `should_persist(&value)` returns `true` (leaving `.ket/state.json` and `.ket/log.jsonl`
    /// byte-for-byte untouched on blocked verification or no-op outcomes).
    pub fn commit_if_preverified_when<T>(
        &mut self,
        checkpoint: bool,
        preverified: PreverifiedSolve,
        operation: impl FnOnce(&mut Self) -> Result<T, String>,
        should_persist: impl FnOnce(&T) -> bool,
    ) -> Result<Option<T>, String> {
        let (value, job) = {
            let _lock = self.lock_current()?;
            if !self.matches_preverified(&preverified) {
                return Ok(None);
            }
            let before = self.log.entries.len();
            let before_auth_fp = self.authority_fingerprint();
            let before_merkle = self.repo.graph.merkle_root_hex();
            let saved_disk_rev = self.disk_revision.get();
            self.clear_staged_webhooks();
            self.disk_revision.set(None);
            self.capture_legacy_proposals();
            let value = match self.with_preverified_results(preverified.results, operation) {
                Ok(v) => v,
                Err(err) => {
                    self.clear_staged_webhooks();
                    return Err(err);
                }
            };
            if !should_persist(&value) {
                self.disk_revision.set(saved_disk_rev);
                self.clear_staged_webhooks();
                return Ok(Some(value));
            }
            let job = self.reconcile(false)?;
            self.enforce_metrics_bounds();
            let storage_start = Instant::now();
            if let Err(err) = self.persist_metadata() {
                self.clear_staged_webhooks();
                return Err(err);
            }
            if checkpoint || self.log.entries.len() > before + 1 {
                self.persist_checkpoint()?;
            }
            self.last_phase_timings.storage_us += ket_core::PhaseTimings::elapsed_us(storage_start);
            if self.authority_fingerprint() != before_auth_fp {
                self.verified_certs.clear();
            }
            if self.repo.graph.merkle_root_hex() != before_merkle {
                self.enforce_frontier_snapshot_budget();
            }
            (value, job)
        };
        self.run_decisions(job)?;
        Ok(Some(value))
    }

    fn clone_speculative_repo_without_stale_pending(&self) -> KetRepo {
        let mut cloned = self.repo.clone();
        cloned.pending_patches.retain(|patch| {
            !self.paused(patch)
                && self.validate_pending_patch_authority(patch).is_ok()
        });
        cloned
    }

    /// Prepare an on-demand `ket_check` against the current live Frontier without proposing an
    /// edit or mutating `.ket/` state.
    fn prepare_on_demand_check_locked(&mut self, args: &Value) -> Result<PreparedCheck, String> {
        let diag_opts = ket_core::DiagnosticOptions::from_mcp_args(args)?;
        let opts = check::parse_on_demand_options(args)?;
        let raw_actor = args["actorId"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        let has_cert = !args["cert"].is_null();
        let (actor_id, actor_policy) = if raw_actor.is_some() || has_cert {
            let actor = raw_actor
                .or_else(|| {
                    args["cert"]["actorId"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                })
                .unwrap_or_else(|| "agent".to_string());
            let (_, effective) = match self.actor_credentials(&actor, args) {
                Ok(credentials) => credentials,
                Err(mut rejection) => {
                    let reason = rejection["reason"]
                        .as_str()
                        .unwrap_or("security_rejected")
                        .to_string();
                    rejection["dryRun"] = json!(true);
                    rejection["mode"] = json!("on_demand");
                    rejection["summary"] =
                        json!(diagnostics::format_rejection_summary(&reason, None));
                    return Ok(PreparedCheck::Immediate(rejection));
                }
            };
            (actor, Some(effective.policy))
        } else {
            ("operator".to_string(), None)
        };

        if args["injectSecrets"].as_bool() == Some(true)
            && actor_policy
                .as_ref()
                .is_none_or(|p| p.allowed_secret_scopes.is_empty())
        {
            let mut rejection = reject_read("secret_injection_denied", None);
            rejection["dryRun"] = json!(true);
            rejection["mode"] = json!("on_demand");
            rejection["summary"] = json!(diagnostics::format_rejection_summary(
                "secret_injection_denied",
                None
            ));
            return Ok(PreparedCheck::Immediate(rejection));
        }

        let target_track = opts
            .target_track
            .clone()
            .unwrap_or_else(|| self.default_landing_track());
        if !self.tracks.tracks.contains_key(&target_track) {
            return Err(format!("Unknown track: {target_track}"));
        }

        let scope = match check::resolve_on_demand_scope(
            &self.repo.graph,
            &opts,
            actor_policy.as_ref(),
            &actor_id,
        )? {
            Ok(scope) => scope,
            Err(reason) => {
                self.metrics.record("security_rejected", None, &actor_id);
                self.security.send(
                    Kind::CapabilityDenial,
                    &actor_id,
                    &self.security_context(&actor_id),
                    "check_denied",
                );
                let mut rejection = reject_read(&reason, None);
                rejection["dryRun"] = json!(true);
                rejection["mode"] = json!("on_demand");
                rejection["summary"] =
                    json!(diagnostics::format_rejection_summary(&reason, None));
                if !diag_opts.is_disabled() {
                    let redaction = self.redaction_snapshot();
                    explain::attach_mcp_tool_diagnostics(
                        "ket_check",
                        args,
                        &mut rejection,
                        diag_opts,
                        "standalone",
                        0.0,
                        &self.repo,
                        None,
                        &[],
                        actor_policy.as_ref(),
                        Some(&actor_id),
                        None,
                        &redaction,
                    );
                }
                return Ok(PreparedCheck::Immediate(rejection));
            }
        };

        let portable_reg = if self.tests.runner_plugins.is_empty() {
            None
        } else {
            crate::plugins::registry_for(&self.repo.graph, crate::plugins::Operation::Verify, &[], false)
                .ok()
                .flatten()
        };
        let active_reg = portable_reg.as_ref().unwrap_or(&self.registry);
        let selection = match check::select_on_demand_witnesses(
            &self.repo,
            active_reg,
            &self.tests,
            &opts,
            &scope,
            actor_policy.as_ref(),
            &actor_id,
        )? {
            Ok(selection) => selection,
            Err(reason) => {
                self.metrics.record("security_rejected", None, &actor_id);
                self.security.send(
                    Kind::CapabilityDenial,
                    &actor_id,
                    &self.security_context(&actor_id),
                    "check_denied",
                );
                let mut rejection = reject_read(&reason, None);
                rejection["dryRun"] = json!(true);
                rejection["mode"] = json!("on_demand");
                rejection["summary"] =
                    json!(diagnostics::format_rejection_summary(&reason, None));
                if !diag_opts.is_disabled() {
                    let redaction = self.redaction_snapshot();
                    explain::attach_mcp_tool_diagnostics(
                        "ket_check",
                        args,
                        &mut rejection,
                        diag_opts,
                        "standalone",
                        0.0,
                        &self.repo,
                        None,
                        &[],
                        actor_policy.as_ref(),
                        Some(&actor_id),
                        None,
                        &redaction,
                    );
                }
                return Ok(PreparedCheck::Immediate(rejection));
            }
        };

        let raw_superpositions = args["raw"].as_bool().unwrap_or(false);
        let allowed = actor_policy
            .as_ref()
            .is_some_and(|p| p.allow_new_network_effect);
        let mut verifier = self.detached_verifier("repo", Some(allowed), None);
        verifier.bypass_cache = opts.fresh;
        verifier.deps.signed = self.signed_dependency_check(&actor_id, args);
        Ok(PreparedCheck::NeedsVerification(Box::new(
            DetachedCheckJob::OnDemand(Box::new(DetachedOnDemandCheckJob {
                verifier,
                repo: self.repo.clone(),
                frontier: self.repo.frontier_id(),
                target_track: Some(target_track),
                tests_only: opts.tests_only,
                typecheck_only: opts.typecheck_only,
                fresh: opts.fresh,
                scope,
                selection,
                actor_policy,
                finality: self.finality.clone(),
                raw_superpositions,
                diagnostic_options: diag_opts,
            })),
        )))
    }

    /// Prepare a dry-run `ket_check` under the workspace lock, returning either an immediate
    /// response or a [`DetachedCheckJob`] that executes compiler/witness checks without locks.
    pub fn prepare_check_locked(&mut self, args: &Value) -> Result<PreparedCheck, String> {
        self.prepare_candidate_check_locked(args, false)
    }

    /// Preview a web review resolution using the same unsigned patch as the signing endpoint.
    pub fn prepare_ui_check_locked(&mut self, args: &Value) -> Result<PreparedCheck, String> {
        let resolving = args["nodeId"].as_str().is_some_and(|id| {
            self.repo.active_superpositions.iter().any(|sup| sup.node_id == id)
        });
        self.prepare_candidate_check_locked(args, resolving)
    }

    fn prepare_candidate_check_locked(&mut self, args: &Value, resolving: bool) -> Result<PreparedCheck, String> {
        if !check::has_edit_payload(args) {
            return self.prepare_on_demand_check_locked(args);
        }
        let diag_opts = ket_core::DiagnosticOptions::from_mcp_args(args)?;
        check::reject_on_demand_flags_in_edit_mode(args)?;
        let mut prepared = match self.prepare_mcp_edit_candidate(
            "ket_check",
            args,
            candidate::McpEditPlanMode::Check,
        )? {
            candidate::McpEditPlanOutcome::Rejected(mut rejection) => {
                if !diag_opts.is_disabled() {
                    let redaction = self.redaction_snapshot();
                    let caller = args["actorId"].as_str();
                    let actor_policy = caller.and_then(|a| {
                        self.resolve_actor_authority(a, &args["cert"])
                            .ok()
                            .map(|(_, eff)| eff.policy)
                    });
                    explain::attach_mcp_tool_diagnostics(
                        "ket_check",
                        args,
                        &mut rejection,
                        diag_opts,
                        "standalone",
                        0.0,
                        &self.repo,
                        None,
                        &[],
                        actor_policy.as_ref(),
                        caller,
                        None,
                        &redaction,
                    );
                }
                return Ok(PreparedCheck::Immediate(rejection));
            }
            candidate::McpEditPlanOutcome::Ready(prepared) => *prepared,
        };
        let live_frontier = self.repo.frontier_id();
        if resolving {
            let mut request = args.clone();
            request["prepareOnly"] = json!(true);
            let mut resolution = self.call_tool_locked("ket_resolve", &request)?;
            if resolution["ok"] != true {
                resolution["dryRun"] = json!(true);
                return Ok(PreparedCheck::Immediate(resolution));
            }
            prepared.patch = serde_json::from_value(resolution["unsignedPatch"].take())
                .map_err(|e| format!("Invalid resolution preview: {e}"))?;
            resolution["targetTrack"].as_str()
                .ok_or("Missing resolution track")?.clone_into(&mut prepared.target_track);
        }
        let raw_superpositions = args["raw"].as_bool().unwrap_or(false);
        let mut dry_repo = self.clone_speculative_repo_without_stale_pending();
        if prepared.patch.base_frontier != live_frontier {
            dry_repo
                .frontier_snapshots
                .entry(prepared.patch.base_frontier.clone())
                .or_insert_with(|| prepared.bind_graph.clone());
        }
        let dry_patch_id = prepared.patch.id.clone();
        let op_count = prepared.patch.mutates.len();
        let base_frontier = prepared.patch.base_frontier.clone();
        dry_repo.submit_patch(prepared.patch.clone());
        let solve_report = dry_repo.solve(None);
        let component = solve_report
            .components
            .iter()
            .find(|c| c.patch_ids.contains(&dry_patch_id));
        let advanced = solve_report
            .advanced_patch_ids
            .iter()
            .any(|id| id == &dry_patch_id);
        let auth_decision = Some(AuthDecision::Allowed);
        if !advanced {
            let structural_conflicts = component
                .map_or_default(|c| c.structural_conflicts.clone());
            let superpositions = component
                .filter(|c| !c.superpositions.is_empty())
                .map_or_else(
                    || solve_report.active_superpositions.clone(),
                    |c| c.superpositions.clone(),
                );
            let causal_conflicts = component
                .filter(|c| !c.causal_conflicts.is_empty())
                .map_or_else(
                    || solve_report.active_causal_conflicts.clone(),
                    |c| c.causal_conflicts.clone(),
                );
            let summary = diagnostics::format_verification_summary(
                false,
                None,
                &structural_conflicts,
                &superpositions,
                &causal_conflicts,
                diagnostics::SummaryOptions::default(),
            );
            let rendered_superpositions = superposition::format_superpositions_for_mcp(
                &superpositions,
                &self.repo.graph,
                Some(&prepared.effective_policy.policy),
                None,
                Some(&self.finality),
                raw_superpositions,
            );
            let mut immediate = json!({
                "ok": false,
                "dryRun": true,
                "fresh": prepared.fresh,
                "frontier": live_frontier,
                "baseFrontier": base_frontier,
                "opCount": op_count,
                "boundSymbols": prepared.bound_symbols,
                "authDecision": auth_decision,
                "structuralConflicts": structural_conflicts,
                "superpositions": rendered_superpositions,
                "causalConflicts": causal_conflicts,
                "resourceRelink": IncrementalRelinkReport::default(),
                "verification": Value::Null,
                "summary": summary,
            });
            if !diag_opts.is_disabled() {
                let redaction = self.redaction_snapshot();
                explain::attach_mcp_edit_check_diagnostics(
                    &mut immediate,
                    diag_opts,
                    "standalone",
                    0.0,
                    &self.repo,
                    &prepared.bind_graph,
                    &dry_repo.graph,
                    std::slice::from_ref(&prepared.patch),
                    &[],
                    None,
                    &structural_conflicts,
                    &superpositions,
                    &causal_conflicts,
                    None,
                    prepared.fresh,
                    Some(&prepared.effective_policy.policy),
                    Some(&prepared.actor_id),
                    Some(&prepared.target_track),
                    &redaction,
                );
            }
            return Ok(PreparedCheck::Immediate(immediate));
        }

        let advanced_ids: Vec<PatchId> = component
            .map(|c| c.advanced_patch_ids.clone())
            .filter(|ids| !ids.is_empty())
            .unwrap_or_else(|| vec![dry_patch_id.clone()]);
        let mut component_patches: Vec<CausalPatch> = Vec::with_capacity(advanced_ids.len());
        for pid in &advanced_ids {
            if pid == &dry_patch_id {
                component_patches.push(prepared.patch.clone());
            } else if let Some(existing) = dry_repo
                .landed_patches
                .iter()
                .rfind(|p| p.id == *pid)
                .cloned()
            {
                component_patches.push(existing);
            }
        }
        let mut candidate_graph = dry_repo.graph.clone();
        if let Some(ref preview_dir) = prepared.preview_dir {
            candidate::attach_preview_store_if_needed(
                &mut candidate_graph,
                self.object_store.chunk_store(),
                preview_dir.path(),
            )?;
        }
        let touched_ids: BTreeSet<NodeId> = component_patches
            .iter()
            .flat_map(|p| p.mutates.iter())
            .map(|op| op.target_node_id().to_string())
            .collect();
        let resource_relink = self
            .registry
            .relink_incremental(&mut candidate_graph, &touched_ids)?;
        let stale_conflicts = candidate_graph.collect_stale_assumption_conflicts(&advanced_ids);
        if !stale_conflicts.is_empty() {
            let summary = diagnostics::format_verification_summary(
                false,
                None,
                &[],
                &[],
                &stale_conflicts,
                diagnostics::SummaryOptions::default(),
            );
            let mut immediate = json!({
                "ok": false,
                "dryRun": true,
                "fresh": prepared.fresh,
                "frontier": live_frontier,
                "baseFrontier": base_frontier,
                "opCount": op_count,
                "boundSymbols": prepared.bound_symbols,
                "authDecision": auth_decision,
                "structuralConflicts": Vec::<ket_core::StructuralConflict>::new(),
                "superpositions": Vec::<Value>::new(),
                "causalConflicts": stale_conflicts,
                "resourceRelink": resource_relink,
                "verification": Value::Null,
                "summary": summary,
            });
            if !diag_opts.is_disabled() {
                let redaction = self.redaction_snapshot();
                explain::attach_mcp_edit_check_diagnostics(
                    &mut immediate,
                    diag_opts,
                    "standalone",
                    0.0,
                    &self.repo,
                    &prepared.bind_graph,
                    &candidate_graph,
                    &component_patches,
                    &[],
                    None,
                    &[],
                    &[],
                    &stale_conflicts,
                    None,
                    prepared.fresh,
                    Some(&prepared.effective_policy.policy),
                    Some(&prepared.actor_id),
                    Some(&prepared.target_track),
                    &redaction,
                );
            }
            return Ok(PreparedCheck::Immediate(immediate));
        }

        let targeted_witnesses = ket_lang::select_semantic_witnesses_for_patches(
            &self.registry,
            &self.repo.graph,
            &candidate_graph,
            &self.repo.registered_witnesses,
            &self.repo.active_superpositions,
            &component_patches,
        );
        let candidate_fp = self.candidate_fingerprint(
            base_frontier.clone(),
            live_frontier.clone(),
            prepared.target_track.clone(),
            prepared.actor_id.clone(),
            &candidate_graph,
            &component_patches,
            prepared.fresh,
        )?;
        let extra_pending_cert = prepared.effective_policy.cert.clone().map(|c| {
            (
                dry_patch_id,
                c,
                prepared.target_track.clone(),
            )
        });
        let mut verifier = self.detached_verifier(
            "repo",
            Some(prepared.effective_policy.policy.allow_new_network_effect),
            extra_pending_cert,
        );
        verifier.bypass_cache = prepared.fresh;
        verifier.deps.signed = self.signed_dependency_check(&prepared.actor_id, args);
        Ok(PreparedCheck::NeedsVerification(Box::new(
            DetachedCheckJob::Edit(Box::new(DetachedEditCheckJob {
                verifier,
                repo: self.repo.clone(),
                candidate_graph,
                targeted_witnesses,
                patches: component_patches,
                target_track: Some(prepared.target_track),
                op_count,
                bound_symbols: prepared.bound_symbols,
                auth_decision,
                structural_conflicts: Vec::new(),
                superpositions: Vec::new(),
                causal_conflicts: Vec::new(),
                resource_relink,
                actor_policy: Some(prepared.effective_policy.policy),
                caller_actor: Some(prepared.actor_id),
                finality: self.finality.clone(),
                raw_superpositions,
                candidate: candidate_fp,
                base_frontier,
                live_frontier,
                fresh: prepared.fresh,
                diagnostic_options: diag_opts,
                _preview_dir: prepared.preview_dir,
            })),
        )))
    }

    fn mcp_edit_patch_id(&self, actor: &str, correlation: &ket_core::PatchCorrelation) -> String {
        correlation
            .operation_patch_id(actor)
            .unwrap_or_else(|| format!("p_{}_{}", self.patch_counter + 1, actor))
    }

    /// Build a speculative solve job for slow verification tools (`ket_land`, `ket_edit`,
    /// `ket_solve`, `ket_resolve`, `ket_resolve_superposition`) so compiler/witness checks run
    /// outside both `Mutex<KetWorkspaceServer>` and `.ket/lock`. Returns `None` when the
    /// tool does not need detached verification or fails pre-checks (which then run inline).
    pub fn prepare_speculative_tool_locked(
        &self,
        name: &str,
        args: &Value,
    ) -> Option<SpeculativeSolveJob> {
        let snapshot = self.snapshot_token()?;
        if !self.unresolved_legacy_tentative_ids().is_empty() {
            return None;
        }
        if args["prepareOnly"].as_bool() == Some(true)
            || args["reconcileOnly"].as_bool() == Some(true)
        {
            return None;
        }
        match name {
            "ket_edit" | "ket_land" => {
                let solve_mode = args["solveMode"].as_str().unwrap_or_else(|| {
                    if args["solve"].as_bool() == Some(false) {
                        "queue"
                    } else {
                        "immediate"
                    }
                });
                if solve_mode != "immediate" {
                    return None;
                }
                let actor_id = args["actorId"]
                    .as_str()
                    .map(str::trim)
                    .filter(|id| !id.is_empty())
                    .map(String::from)?;
                let (key, effective_policy, _) = self
                    .resolve_actor_authority_from_args(&actor_id, args)
                    .ok()?;
                let specs = ket_lang::surgical::parse_change_specs(args, name).ok()?;
                let default_track = self.default_landing_track();
                let target_track = args["targetTrack"]
                    .as_str()
                    .unwrap_or(default_track.as_str());
                if !self.tracks.tracks.contains_key(target_track) {
                    return None;
                }
                let actor_reads = self.read_tracking.for_actor(&actor_id);
                let effective_base_frontier = edit::resolve_batch_base_frontier(
                    &self.repo,
                    &specs,
                    &actor_reads,
                    args["baseFrontier"].as_str(),
                );
                let bind_graph = self
                    .repo
                    .graph_at_frontier(&effective_base_frontier)
                    .unwrap_or(&self.repo.graph)
                    .clone();
                if edit::precheck_change_specs_policy(
                    &self.repo.graph,
                    &specs,
                    &effective_policy.policy,
                    &actor_id,
                )
                .is_err()
                    || edit::precheck_change_specs_policy(
                        &bind_graph,
                        &specs,
                        &effective_policy.policy,
                        &actor_id,
                    )
                    .is_err()
                {
                    return None;
                }
                let parents = parse_explicit_parents(args)
                    .map(|opt| {
                        opt.unwrap_or_else(|| self.repo.causal_heads_at(&effective_base_frontier))
                    })
                    .ok()?;
                let preserve_source = args["preserveSource"].as_bool().unwrap_or_else(|| {
                    args["projectionMode"]
                        .as_str()
                        .is_none_or(|mode| !mode.eq_ignore_ascii_case("personal"))
                });
                let compiled = ket_lang::surgical::compile_change_specs_with_mode(
                    &self.registry,
                    &bind_graph,
                    &specs,
                    Some(self.object_store.chunk_store()),
                    preserve_source,
                )
                .ok()?;
                if edit::postcheck_ops_policy(
                    &bind_graph,
                    &self.repo.graph,
                    &compiled.ops,
                    &effective_policy.policy,
                    &actor_id,
                )
                .is_err()
                {
                    return None;
                }
                let read_deps: Vec<NodeId> = actor_reads.into_keys().collect();
                let removed_witnesses: Vec<String> =
                    if let Some(arr) = args["removedWitnesses"].as_array() {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    } else {
                        Vec::new()
                    };
                let witnesses = parse_witnesses_arg(args).ok()?;
                let correlation = ket_core::PatchCorrelation::from_args(args).ok()?;
                let patch_id = self.mcp_edit_patch_id(&actor_id, &correlation);
                let mut patch = CausalPatch {
                    metadata: correlation.metadata,
                    id: patch_id.clone(),
                    author: actor_id.clone(),
                    intent: args["intent"]
                        .as_str()
                        .unwrap_or("Semantic edit")
                        .to_string(),
                    goal_id: correlation.goal_id,
                    base_frontier: effective_base_frontier,
                    parents,
                    assumes: compiled.assumes,
                    mutates: compiled.ops,
                    witnesses,
                    principal: Some(Principal {
                        actor_id: actor_id.clone(),
                        actor_type: if self.human_actors.contains(&actor_id) {
                            ActorType::Human
                        } else {
                            ActorType::Agent
                        },
                        delegated_by: "ket-operator".to_string(),
                        session_id: correlation.session_id,
                    }),
                    signature: args["clientSignature"].as_str().map(String::from),
                    read_deps,
                    removed_witnesses,
                    co_signed: false,
                    authorization: None,
                };
                if self.validate_patch_paths(&patch).is_err()
                    || self.validate_causal_parents(&patch).is_err()
                {
                    return None;
                }
                if self
                    .bind_landing_authorization(
                        &effective_policy,
                        &mut patch,
                        target_track,
                        solve_mode,
                        args,
                        false,
                    )
                    .is_err()
                {
                    return None;
                }
                if self
                    .tracks
                    .tracks
                    .get(target_track)
                    .is_some_and(|t| t.require_approval)
                    && !patch.co_signed
                {
                    return None;
                }
                if effective_policy.authorize(self, &patch, target_track) != AuthDecision::Allowed {
                    return None;
                }
                if !verify_patch_signature(&patch, &key) {
                    return None;
                }
                let extra_cert = effective_policy
                    .cert
                    .clone()
                    .map(|c| (patch_id, c, target_track.to_string()));
                let fresh = args["fresh"].as_bool().unwrap_or(false);
                let mut verifier = self.detached_verifier("repo", None, extra_cert);
                verifier.bypass_cache = fresh;
                let mut speculative_repo = self.clone_speculative_repo_without_stale_pending();
                speculative_repo.submit_patch(patch);
                Some(SpeculativeSolveJob {
                    snapshot,
                    base_merkle_root: self.repo.graph.merkle_root_hex(),
                    tests_fingerprint: candidate::tests_policy_fingerprint(&self.tests),
                    unsafe_unsandboxed: self.unsafe_unsandboxed_witnesses,
                    sandbox_caps: self.sandbox_caps,
                    target_track: Some(target_track.to_string()),
                    verifier,
                    repo: speculative_repo,
                })
            }
            "ket_solve" => {
                let actor_id = args["actorId"]
                    .as_str()
                    .or_else(|| args["requesterId"].as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())?;
                let (kp, _, _) = self.resolve_actor_authority_from_args(actor_id, args).ok()?;
                let sig = args["signature"]
                    .as_str()
                    .or_else(|| args["clientSignature"].as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())?;
                let nonce = args["nonce"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())?;
                let timestamp = args["timestamp"].as_u64()?;
                let payload = canonical_rpc_action_payload(
                    "ket_solve",
                    &self.workspace_id(),
                    &self.repo.frontier_id(),
                    actor_id,
                    &json!({}),
                    nonce,
                    timestamp,
                )
                .ok()?;
                if !kp.verify_bytes(&payload, sig) {
                    return None;
                }
                let speculative_repo = self.clone_speculative_repo_without_stale_pending();
                if speculative_repo.pending_patches.is_empty() {
                    return None;
                }
                Some(SpeculativeSolveJob {
                    snapshot,
                    base_merkle_root: self.repo.graph.merkle_root_hex(),
                    tests_fingerprint: candidate::tests_policy_fingerprint(&self.tests),
                    unsafe_unsandboxed: self.unsafe_unsandboxed_witnesses,
                    sandbox_caps: self.sandbox_caps,
                    target_track: None,
                    verifier: self.detached_verifier("repo", None, None),
                    repo: speculative_repo,
                })
            }
            "ket_resolve" | "ket_resolve_superposition" => {
                let synth_actor = args["actorId"].as_str().filter(|id| !id.is_empty())?;
                let (key, policy, _) = self
                    .resolve_actor_authority_from_args(synth_actor, args)
                    .ok()?;
                let node_id = args["nodeId"]
                    .as_str()
                    .or_else(|| args["symbol"].as_str())
                    .and_then(|s| self.resolve_symbol_alias(s))?;
                let resolve_payload =
                    ket_lang::surgical::parse_resolve_payload(args, name).ok()?;
                let sup = self
                    .repo
                    .active_superpositions
                    .iter()
                    .find(|s| s.node_id == node_id)
                    .cloned()?;
                if self.resolver_denied(&sup, synth_actor) {
                    return None;
                }
                let live_node = self.repo.graph.get_node(&node_id).unwrap_or(&sup.base);
                let access = classify_node_read_access(live_node, Some(&policy.policy));
                if access == NodeReadAccess::Denied
                    || (!matches!(
                        resolve_payload,
                        ket_lang::surgical::ResolvePayload::Code(_)
                    ) && access != NodeReadAccess::Full)
                {
                    return None;
                }
                let code = ket_lang::surgical::synthesize_resolve_code(
                    &resolve_payload,
                    &sup,
                    &self.repo.graph,
                )
                .ok()?;
                let adapter = self.registry.get_adapter(&sup.base.language).ok()?;
                let bound = adapter
                    .bind_edit(
                        &self.repo.graph,
                        &LanguageBindRequest {
                            module: sup.base.module.to_string(),
                            code,
                            target_node_id: Some(node_id.clone()),
                            behavior_tags: vec![],
                        },
                    )
                    .ok()?;
                let (
                    unified_body,
                    unified_edges,
                    unified_contract,
                    unified_symbol_spans,
                    unified_blob_ref,
                ) = bound.ops.iter().find_map(|op| match op {
                    GraphOp::MutateBody {
                        new_body,
                        new_edges,
                        new_symbol_spans,
                        new_blob_ref,
                        ..
                    } => Some((
                        new_body.clone(),
                        new_edges.clone(),
                        sup.base.contract.clone(),
                        new_symbol_spans.clone(),
                        new_blob_ref.clone(),
                    )),
                    GraphOp::ChangeContract {
                        new_contract,
                        new_body,
                        new_edges,
                        new_symbol_spans,
                        new_blob_ref,
                        ..
                    } => Some((
                        new_body.clone(),
                        new_edges.clone(),
                        new_contract.clone(),
                        new_symbol_spans.clone(),
                        new_blob_ref.clone(),
                    )),
                    _ => None,
                })?;
                let synth_id = format!("p_synth_{}", self.patch_counter + 1);
                let supersedes: Vec<String> =
                    sup.variants.iter().map(|v| v.patch_id.clone()).collect();
                let parents = parse_explicit_parents(args)
                    .map(|opt| opt.unwrap_or_else(|| supersedes.clone()))
                    .ok()?;
                if parents != supersedes {
                    return None;
                }
                let correlation = ket_core::PatchCorrelation::from_args(args).ok()?;
                let mut synth_patch = CausalPatch {
                    metadata: correlation.metadata,
                    id: synth_id.clone(),
                    author: synth_actor.to_string(),
                    intent: args["rationale"]
                        .as_str()
                        .unwrap_or("Synthesize superposition")
                        .to_string(),
                    goal_id: correlation.goal_id,
                    base_frontier: self.repo.frontier_id(),
                    parents,
                    assumes: bound.assumes,
                    mutates: vec![GraphOp::ResolveSuperposition {
                        node_id,
                        unified_contract,
                        unified_body,
                        unified_edges,
                        supersedes,
                        unified_symbol_spans,
                        unified_blob_ref,
                    }],
                    witnesses: vec![],
                    principal: Some(Principal {
                        actor_id: synth_actor.to_string(),
                        actor_type: ActorType::Synthesizer,
                        delegated_by: "ket-operator".to_string(),
                        session_id: correlation.session_id,
                    }),
                    signature: args["clientSignature"].as_str().map(String::from),
                    read_deps: vec![],
                    removed_witnesses: vec![],
                    co_signed: false,
                    authorization: None,
                };
                let default_track = sup
                    .resolution
                    .as_ref()
                    .map_or_else(|| self.default_landing_track(), |r| r.target_track.clone());
                if self.validate_patch_paths(&synth_patch).is_err()
                    || self.validate_causal_parents(&synth_patch).is_err()
                    || self
                        .bind_landing_authorization(
                            &policy,
                            &mut synth_patch,
                            &default_track,
                            "immediate",
                            args,
                            false,
                        )
                        .is_err()
                    || self
                        .tracks
                        .tracks
                        .get(&default_track)
                        .is_none_or(|track| track.require_approval && !synth_patch.co_signed)
                    || policy.authorize(self, &synth_patch, &default_track)
                        != AuthDecision::Allowed
                    || !verify_patch_signature(&synth_patch, &key)
                {
                    return None;
                }
                let extra_cert = policy
                    .cert
                    .clone()
                    .map(|c| (synth_id, c, default_track.clone()));
                let mut speculative_repo = self.clone_speculative_repo_without_stale_pending();
                speculative_repo.submit_patch(synth_patch);
                Some(SpeculativeSolveJob {
                    snapshot,
                    base_merkle_root: self.repo.graph.merkle_root_hex(),
                    tests_fingerprint: candidate::tests_policy_fingerprint(&self.tests),
                    unsafe_unsandboxed: self.unsafe_unsandboxed_witnesses,
                    sandbox_caps: self.sandbox_caps,
                    target_track: Some(default_track),
                    verifier: self.detached_verifier("repo", None, extra_cert),
                    repo: speculative_repo,
                })
            }
            _ => None,
        }
    }

    /// Build a speculative solve job for `/api/lens/land` and standalone lens landing so
    /// candidate verification runs completely outside workspace and `.ket/lock` locks.
    pub fn prepare_speculative_lens_locked_with_options(
        &self,
        patch: &CausalPatch,
        cert: Option<&ShortLivedCert>,
        fresh: bool,
    ) -> Option<SpeculativeSolveJob> {
        let snapshot = self.snapshot_token()?;
        if patch.mutates.is_empty() || !self.unresolved_legacy_tentative_ids().is_empty() {
            return None;
        }
        let default_track = self.default_landing_track();
        let patch_track = patch
            .authorization
            .as_ref()
            .map_or(default_track.as_str(), |a| a.target_track.as_str());
        let bind_graph = self
            .repo
            .graph_at_frontier(&patch.base_frontier)
            .cloned()
            .unwrap_or_else(|| self.repo.graph.clone());
        let (key, eff) = self
            .preflight_lens_patch(patch, cert, patch_track, &bind_graph, &self.repo)
            .ok()?;
        let mut expected = self
            .lens_patch_for_track(
                &patch.author,
                &patch.intent,
                patch.correlation(),
                patch.base_frontier.clone(),
                patch.assumes.clone(),
                patch.mutates.clone(),
                patch.read_deps.clone(),
                Some(patch_track),
            )
            .ok()?;
        if patch.id != expected.id
            || patch.parents != expected.parents
            || !verify_patch_signature(patch, &key)
        {
            return None;
        }
        expected.signature.clone_from(&patch.signature);
        if expected != *patch {
            return None;
        }
        let extra_cert = eff
            .cert
            .map(|c| (patch.id.clone(), c, patch_track.to_string()));
        let mut verifier = self.detached_verifier("repo", None, extra_cert);
        verifier.bypass_cache = fresh;
        let mut speculative_repo = self.clone_speculative_repo_without_stale_pending();
        speculative_repo.submit_patch(patch.clone());
        Some(SpeculativeSolveJob {
            snapshot,
            base_merkle_root: self.repo.graph.merkle_root_hex(),
            tests_fingerprint: candidate::tests_policy_fingerprint(&self.tests),
            unsafe_unsandboxed: self.unsafe_unsandboxed_witnesses,
            sandbox_caps: self.sandbox_caps,
            target_track: Some(patch_track.to_string()),
            verifier,
            repo: speculative_repo,
        })
    }

    pub fn set_custom_verifier(&mut self, verifier: Option<CustomVerifierFn>) {
        self.custom_verifier = verifier.map(VerifierHook);
    }

    pub(crate) fn run_custom_verifier_if_configured(
        &self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
    ) -> Option<VerificationResult> {
        self.custom_verifier
            .as_ref()
            .map(|hook| (hook.0)(graph, witnesses))
    }

    pub fn set_custom_verifier_fingerprint(&mut self, fingerprint: impl Into<String>) {
        self.custom_verifier_fingerprint = fingerprint.into();
    }

    fn sync_verification_cache_policy(&self) {
        let ws_salt = compute_workspace_policy_salt(&self.tests, self.deps.config.as_ref());
        self.verification_cache
            .set_workspace_policy_salt(Some(ws_salt));
        self.verification_cache
            .set_non_determinism_policy(self.tests.non_determinism_policy);
    }

    fn is_graph_known_clean(&self, graph: &SemanticGraph, policy: &SandboxPolicy) -> bool {
        if self.unsafe_unsandboxed_witnesses
            || !self.sandbox_caps.require_isolation
            || sandbox_policy_bypass_reason(policy).is_some()
        {
            return false;
        }
        self.sync_verification_cache_policy();
        let root = graph.merkle_root_hex();
        let policy_salt = self.verification_cache.effective_salt_for_policy(policy);
        let token = if self.custom_verifier.is_some() {
            custom_clean_root_token_for(&self.custom_verifier_fingerprint, graph, policy)
        } else {
            language_clean_root_token(&self.registry, graph, policy, &policy_salt)
        };
        let Some(token) = token else {
            return false;
        };
        if contains_verified_clean_root(
            &self.verified_clean_roots,
            &root,
            &policy_salt,
            Some(&token),
        ) {
            return true;
        }
        if self.custom_verifier.is_some() {
            if is_custom_graph_cached_clean(
                graph,
                &self.custom_verifier_fingerprint,
                &self.verification_cache,
                policy,
            ) {
                record_verified_clean_root(
                    &self.verified_clean_roots,
                    &root,
                    &policy_salt,
                    Some(&token),
                );
                return true;
            }
            return false;
        }
        if ket_lang::warm::is_graph_typecheck_cached_clean_for_policy(
            graph,
            &self.verification_cache,
            policy,
        ) {
            record_verified_clean_root(
                &self.verified_clean_roots,
                &root,
                &policy_salt,
                Some(&token),
            );
            return true;
        }
        false
    }

    pub fn set_key_home(&mut self, key_home: Option<PathBuf>) {
        self.key_home_override = key_home;
    }

    pub fn with_key_home(mut self, key_home: impl Into<PathBuf>) -> Self {
        self.key_home_override = Some(key_home.into());
        self
    }

    pub const fn with_unsafe_unsandboxed_witnesses(mut self, allow: bool) -> Self {
        self.unsafe_unsandboxed_witnesses = allow;
        self
    }

    pub const fn set_unsafe_unsandboxed_witnesses(&mut self, allow: bool) {
        self.unsafe_unsandboxed_witnesses = allow;
    }

    /// Attach a cooperative cancellation flag observed by pre-publication verification and probes.
    pub fn set_verification_cancel_flag(&mut self, cancel: Option<ket_lang::CancelFlag>) {
        self.verification_cancel = cancel;
    }

    /// Builder variant attaching a cooperative cancellation flag to this workspace server.
    pub fn with_verification_cancel_flag(mut self, cancel: ket_lang::CancelFlag) -> Self {
        self.verification_cancel = Some(cancel);
        self
    }

    /// A fresh ingest may assign different IDs to declarations added through a lens.
    /// Restore stable identities before computing the dirty cone or overlaying tests.
    pub fn check_project(&self) -> Result<VerificationResult, String> {
        let codecs = StorageCodecRegistry::default();
        let project = self.registry.ingest_polyglot_repo_with_store(
            &self.source_dir,
            Some(self.object_store.chunk_store()),
            &codecs,
        )?;
        let candidate = crate::git::align_with_registry(
            &self.repo.graph,
            &project.graph,
            &BTreeSet::new(),
            Some(&self.registry),
        )
        .with_project_root(&self.source_dir)
        .with_store_root(&self.store_root);
        let changed = self.repo.graph.diff_node_ids(&candidate);
        let raw_witnesses: Vec<_> = self
            .repo
            .select_affected_witnesses(&candidate, &changed)
            .witnesses
            .into_iter()
            .cloned()
            .collect();
        let witnesses = ket_lang::filter_witnesses_for_semantic_diff(
            &self.registry,
            &self.repo.graph,
            &candidate,
            &raw_witnesses,
            &BTreeSet::new(),
        );
        if !witnesses.is_empty() {
            let audit = self.log.verify_integrity(Some(&self.keys));
            if !audit.ok {
                return Err(audit.errors.join(", "));
            }
        }
        Ok(self.verify_with_options(&candidate, &witnesses, false, Some((self, None, None))))
    }

    /// Check without publishing chunks or verification results. An opted-in sync may cache dependencies.
    pub fn check_dir_readonly(&self, dir: &Path) -> Result<VerificationResult, String> {
        self.check_dir_for_actor_with_options(dir, None, None, true)
    }

    pub(crate) fn check_dir_for_actor_with_options(
        &self,
        dir: &Path,
        actor: Option<&str>,
        cert: Option<&ShortLivedCert>,
        bypass_cache: bool,
    ) -> Result<VerificationResult, String> {
        let _check_guard = ket_core::startup_profile_guard("verify.check_dir", String::new);
        let codecs = StorageCodecRegistry::default();
        let scratch = tempfile::tempdir().map_err(|e| e.to_string())?;
        let chunks = ket_lang::ChunkStore::open(scratch.path())?;
        let project = self
            .registry
            .ingest_polyglot_repo_with_store(dir, Some(&chunks), &codecs)?;
        let candidate = crate::git::align_with_registry(
            &self.repo.graph,
            &project.graph,
            &BTreeSet::new(),
            Some(&self.registry),
        )
        .with_project_root(dir)
        .with_store_root(scratch.path());
        let changed = self.repo.graph.diff_node_ids(&candidate);
        let raw_witnesses: Vec<_> = self
            .repo
            .select_affected_witnesses(&candidate, &changed)
            .witnesses
            .into_iter()
            .cloned()
            .collect();
        let witnesses = ket_lang::filter_witnesses_for_semantic_diff(
            &self.registry,
            &self.repo.graph,
            &candidate,
            &raw_witnesses,
            &BTreeSet::new(),
        );
        if !witnesses.is_empty() {
            let audit = self.log.verify_integrity(Some(&self.keys));
            if !audit.ok {
                return Err(audit.errors.join(", "));
            }
        }
        Ok(self.verify_with_options(
            &candidate,
            &witnesses,
            bypass_cache,
            Some((self, actor, cert)),
        ))
    }

    pub fn verify_graph(&self, graph: &SemanticGraph, witnesses: &[Witness]) -> VerificationResult {
        self.verify_with_options(graph, witnesses, false, None)
    }

    fn verify_witnesses_only(
        &self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
    ) -> VerificationResult {
        let empty_tests = TestPolicy::default();
        let redaction = self.redaction_snapshot();
        Checks {
            security: &self.security,
            registry: &self.registry,
            warm: &self.warm_verifiers,
            cache: &self.verification_cache,
            verified_clean_roots: &self.verified_clean_roots,
            scope: "repo",
            custom: self.custom_verifier.as_ref(),
            custom_fp: &self.custom_verifier_fingerprint,
            tests: &empty_tests,
            deps: &self.deps,
            local: None,
            policies: &self.policies,
            pending_certs: &self.pending_certs,
            override_allow_network: None,
            unsafe_unsandboxed: self.unsafe_unsandboxed_witnesses,
            sandbox_caps: self.sandbox_caps,
            bypass_cache: false,
            cancel: self.verification_cancel.as_ref(),
            injected_secrets: None,
            redaction: Some(&redaction),
        }
        .verify(&self.repo, graph, witnesses, &[])
    }

    fn verify_with_options(
        &self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        bypass_cache: bool,
        local: Option<(&Self, Option<&str>, Option<&ShortLivedCert>)>,
    ) -> VerificationResult {
        let redaction = self.redaction_snapshot();
        Checks {
            security: &self.security,
            registry: &self.registry,
            warm: &self.warm_verifiers,
            cache: &self.verification_cache,
            verified_clean_roots: &self.verified_clean_roots,
            scope: "repo",
            custom: self.custom_verifier.as_ref(),
            custom_fp: &self.custom_verifier_fingerprint,
            tests: &self.tests,
            deps: &self.deps,
            local,
            policies: &self.policies,
            pending_certs: &self.pending_certs,
            override_allow_network: None,
            unsafe_unsandboxed: self.unsafe_unsandboxed_witnesses,
            sandbox_caps: self.sandbox_caps,
            bypass_cache,
            cancel: self.verification_cancel.as_ref(),
            injected_secrets: None,
            redaction: Some(&redaction),
        }
        .verify(&self.repo, graph, witnesses, &[])
    }

    /// Verify a Proposal (including after auto-rebase) against its current base track.
    pub fn verify_proposal(&self, slug: &str) -> Result<VerificationResult, String> {
        self.evaluate_proposal(slug).map(|(result, _)| result)
    }

    fn evaluate_proposal(&self, slug: &str) -> Result<(VerificationResult, bool), String> {
        let (result, unavailable, _) = self.evaluate_proposal_with_scope(slug)?;
        Ok((result, unavailable))
    }

    pub(in crate::workspace) fn evaluate_proposal_with_scope(
        &self,
        slug: &str,
    ) -> Result<
        (
            VerificationResult,
            bool,
            proposal_change_sets::VerificationScopeAssessment,
        ),
        String,
    > {
        let prop = self
            .tracks
            .proposals
            .get(slug)
            .ok_or_else(|| format!("Unknown proposal: {slug}"))?;
        let base_track = self
            .tracks
            .tracks
            .get(&prop.base_track)
            .ok_or_else(|| format!("Unknown base track: {}", prop.base_track))?;
        let mut merged_ids = base_track.patch_ids.clone();
        for pid in &prop.patch_ids {
            if !merged_ids.contains(pid) {
                merged_ids.push(pid.clone());
            }
        }
        self.verify_track_transition_with_scope(
            &base_track.patch_ids,
            &merged_ids,
            Some(&prop.base_track),
        )
    }

    /// Speculatively evaluate refreshing active proposals against `candidate_patches` on `target_track`
    /// without mutating confirmed workspace tracks, proposals, approvals, or emitted events.
    pub fn preview_proposal_refresh(
        &self,
        target_track: &str,
        candidate_patches: &[CausalPatch],
    ) -> ket_core::SpeculativeRefreshReport {
        let mut candidate_track_patches = BTreeMap::new();
        if let Some(track) = self.tracks.tracks.get(target_track) {
            let mut next_ids = track.patch_ids.clone();
            for patch in candidate_patches {
                if !next_ids.contains(&patch.id) {
                    next_ids.push(patch.id.clone());
                }
            }
            candidate_track_patches.insert(target_track.to_string(), next_ids);
        }
        self.tracks.speculative_refresh_proposals(
            &candidate_track_patches,
            candidate_patches,
            ket_core::RefreshOptions::default(),
        )
    }

    fn verify_track_transition_for_track(
        &self,
        base_ids: &[String],
        merged_ids: &[String],
        target_track: Option<&str>,
    ) -> Result<(VerificationResult, bool), String> {
        let (result, unavailable, _) =
            self.verify_track_transition_with_scope(base_ids, merged_ids, target_track)?;
        Ok((result, unavailable))
    }

    fn verify_track_transition_with_scope(
        &self,
        base_ids: &[String],
        merged_ids: &[String],
        target_track: Option<&str>,
    ) -> Result<
        (
            VerificationResult,
            bool,
            proposal_change_sets::VerificationScopeAssessment,
        ),
        String,
    > {
        let relink_step = |graph: &mut SemanticGraph, patch: &CausalPatch| {
            let touched = ket_lang::collect_touched_node_ids(std::slice::from_ref(patch));
            self.registry.relink_incremental(graph, &touched).map(|_| ())
        };
        let base_graph = self.tracks.materialize_graph_with(base_ids, relink_step)?;
        let candidate_graph = if merged_ids.starts_with(base_ids) {
            let mut graph = base_graph.clone();
            for pid in &merged_ids[base_ids.len()..] {
                let Some(patch) = self.tracks.resolve_patch(pid)? else {
                    continue;
                };
                let res = ket_core::apply_patch_set(&graph, std::slice::from_ref(&patch));
                if !res.structural_conflicts.is_empty()
                    || !res.superpositions.is_empty()
                    || !res.causal_conflicts.is_empty()
                {
                    return Err(format!(
                        "Cannot materialize graph cleanly at patch {pid}: {} structural, {} superpositions, {} causal conflicts",
                        res.structural_conflicts.len(),
                        res.superpositions.len(),
                        res.causal_conflicts.len()
                    ));
                }
                graph = res.graph;
                relink_step(&mut graph, &patch)?;
            }
            graph
        } else {
            self.tracks
                .materialize_graph_with(merged_ids, relink_step)?
        };
        let scope =
            self.assess_verification_scope(&base_graph, &candidate_graph, base_ids, merged_ids);
        let (result, unavailable) = self.verify_selected_graph_with_scope(
            &base_graph,
            &candidate_graph,
            merged_ids,
            target_track,
            Some(&scope),
        )?;
        Ok((result, unavailable, scope))
    }

    pub(crate) fn check_release_gates(
        &self,
        snapshot: &crate::releases::Snapshot,
        graph: &SemanticGraph,
    ) -> Result<(), String> {
        let ids = snapshot
            .batches
            .iter()
            .flatten()
            .cloned()
            .collect::<Vec<_>>();
        let (result, unavailable) = self.verify_selected_graph(
            &self.genesis_graph,
            graph,
            &ids,
            snapshot.track.as_deref(),
        )?;
        if !result.ok || unavailable {
            return Err(format!(
                "Release verification failed: {:?}",
                result.type_errors
            ));
        }
        if let Some(track) = snapshot.track.as_deref() {
            self.attestation_gate(track, &ids, None, Some(&result))?;
        } else {
            self.check_frontier_release()?;
        }
        Ok(())
    }

    fn verify_selected_graph(
        &self,
        base_graph: &SemanticGraph,
        candidate_graph: &SemanticGraph,
        merged_ids: &[String],
        target_track: Option<&str>,
    ) -> Result<(VerificationResult, bool), String> {
        self.verify_selected_graph_with_scope(
            base_graph,
            candidate_graph,
            merged_ids,
            target_track,
            None,
        )
    }

    fn verify_selected_graph_with_scope(
        &self,
        base_graph: &SemanticGraph,
        candidate_graph: &SemanticGraph,
        merged_ids: &[String],
        target_track: Option<&str>,
        scope_override: Option<&proposal_change_sets::VerificationScopeAssessment>,
    ) -> Result<(VerificationResult, bool), String> {
        if candidate_graph
            .collect_stale_assumption_conflicts(merged_ids)
            .iter()
            .any(|conflict| {
                let scope_checked = match &conflict.assumption {
                    Assumption::Contract { node_id, .. }
                    | Assumption::BehaviorTag { node_id, .. } => base_graph
                        .get_node(node_id)
                        .is_some_and(|n| matches!(n.kind, NodeKind::Secret | NodeKind::EnvVar)),
                    Assumption::Query { .. } => false,
                };
                !scope_checked && base_graph.check_assumption(&conflict.assumption).is_ok()
            })
        {
            return Err("Resulting Track has stale assumptions".into());
        }
        let changed = base_graph.diff_node_ids(candidate_graph);
        let conservative_fallback = scope_override.is_some_and(|s| s.conservative_fallback);
        let mut removed = BTreeSet::new();
        let mut track_by_id: BTreeMap<String, Witness> = BTreeMap::new();
        for pid in merged_ids {
            if let Some(patch) = self.tracks.resolve_patch(pid)? {
                for r in &patch.removed_witnesses {
                    removed.insert(r.clone());
                }
                for w in &patch.witnesses {
                    track_by_id.insert(w.id.clone(), w.clone());
                }
            }
        }
        let mut by_id: BTreeMap<String, Witness> = BTreeMap::new();
        let affected: Vec<Witness> = if changed.is_empty() || conservative_fallback {
            for w in &self.repo.registered_witnesses {
                by_id.insert(w.id.clone(), w.clone());
            }
            by_id.extend(track_by_id);
            by_id
                .into_values()
                .filter(|w| !removed.contains(&w.id))
                .collect()
        } else {
            let selected_registered = self
                .repo
                .select_affected_witnesses(candidate_graph, &changed);
            for w in selected_registered.witnesses {
                if !removed.contains(&w.id) && !track_by_id.contains_key(&w.id) {
                    by_id.insert(w.id.clone(), w.clone());
                }
            }
            let track_only: Vec<Witness> = track_by_id
                .into_values()
                .filter(|w| !removed.contains(&w.id))
                .collect();
            for w in candidate_graph.select_affected_witnesses(&changed, &track_only) {
                by_id.insert(w.id.clone(), w.clone());
            }
            by_id.into_values().collect()
        };
        let mut track_patches = Vec::with_capacity(merged_ids.len());
        for pid in merged_ids {
            if let Some(patch) = self.tracks.resolve_patch(pid)? {
                track_patches.push(patch);
            }
        }
        if bundles::external(&track_patches)
            && (!self.external_plugins.is_empty()
                || self.custom_verifier.is_some()
                || !ket_lang::sandbox::probe_sandbox_capabilities().full_isolation())
        {
            return Ok((deps::failure("Verification failed (fail-closed): isolated runner unavailable".into()), true));
        }
        let policy = if bundles::external(&track_patches) {
            self.sandbox_caps
                .apply_external_strict(ket_lang::SandboxPolicy::default())
        } else {
            compute_sandbox_policy(
                candidate_graph,
                &track_patches,
                &self.policies,
                &self.pending_certs,
                None,
                self.unsafe_unsandboxed_witnesses,
                self.sandbox_caps,
            )
        };
        let base_known_clean = candidate_graph
            .find_asset_by_path(crate::plugins::FILE)
            .is_none()
            && self.is_graph_known_clean(base_graph, &policy);
        schema_change::check_pin_edit(base_graph, candidate_graph, &track_patches)?;
        let portable = match crate::plugins::verification_registry(base_graph, candidate_graph) {
            Ok(value) => value,
            Err(reason) => return Ok((deps::failure(reason), true)),
        };
        let registry = portable.as_ref().unwrap_or(&self.registry);
        self.sync_verification_cache_policy();
        let mut result = run_verifier(
            registry,
            &self.warm_verifiers,
            &self.verification_cache,
            &self.verified_clean_roots,
            "track",
            self.custom_verifier.as_ref(),
            &self.custom_verifier_fingerprint,
            Some(base_graph),
            base_known_clean,
            candidate_graph,
            &affected,
            &policy,
        );
        if result.ok
            && (!result.type_errors.is_empty() || result.witness_results.iter().any(|w| !w.passed))
        {
            result.ok = false;
        }
        if result.ok
            && affected.iter().any(|w| {
                !result
                    .witness_results
                    .iter()
                    .any(|r| r.witness_id == w.id && r.passed)
            })
        {
            result.ok = false;
            result
                .type_errors
                .push("Verification failed (fail-closed): missing witness evidence".into());
        }
        let mut unavailable = result
            .type_errors
            .iter()
            .any(|e| e.starts_with("Verification failed (fail-closed):"));
        let cache = (!policy.bypass_verification_cache).then_some(&self.verification_cache);
        if result.ok && self.tests.has_configured_runners() {
            if let Err(err) = self.tests.verify_suites_cached_with_sandbox(
                registry,
                base_graph,
                base_graph,
                candidate_graph,
                cache,
                &policy,
                &mut result,
            ) {
                result.ok = false;
                unavailable = true;
                result.type_errors.push(err);
            }
        }
        if let Some(track_name) = target_track {
            if result.ok && self.tests.has_integration_probes(track_name) {
                if let Err(err) = self.tests.verify_integration_probes_cached_with_sandbox(
                    registry,
                    candidate_graph,
                    track_name,
                    cache,
                    &policy,
                    &mut result,
                ) {
                    result.ok = false;
                    unavailable = true;
                    result.type_errors.push(err);
                }
            }
        }
        let secret_witnesses = if let Some(track_name) = target_track {
            let track_state = self.tracks.tracks.get(track_name);
            let resolved_scope = track_state.and_then(TrackState::resolved_secret_scope);
            let secret_scope_disabled =
                track_state.is_some_and(|t| t.secret_scope.is_disabled());
            let mut secret_check_graph = candidate_graph.clone();
            for (node_id, repo_node) in &self.repo.graph.nodes {
                if !repo_node.kind.is_secret() {
                    continue;
                }
                if let Some(mut existing) = secret_check_graph.nodes.get(node_id).cloned() {
                    if let (Some(dst_meta), Some(src_meta)) = (
                        existing.secret_metadata.as_mut(),
                        repo_node.secret_metadata.as_ref(),
                    ) {
                        for (env_k, env_v) in &src_meta.encrypted_values {
                            dst_meta
                                .encrypted_values
                                .entry(env_k.clone())
                                .or_insert_with(|| env_v.clone());
                        }
                    }
                    secret_check_graph
                        .nodes
                        .insert(node_id.to_string(), existing);
                } else {
                    secret_check_graph
                        .nodes
                        .insert(node_id.to_string(), repo_node.clone());
                }
            }
            let ctx = ket_lang::TrackSecretCheckContext {
                target_track: Some(track_name),
                enforce_referenced_secrets: true,
                secret_scope: resolved_scope.as_deref(),
                secret_scope_disabled,
            };
            ket_lang::evaluate_secret_and_env_witnesses_with_context(&secret_check_graph, &ctx)
        } else {
            ket_lang::evaluate_secret_and_env_witnesses(candidate_graph, None)
        };
        for w in secret_witnesses {
            if !w.passed {
                result.ok = false;
            }
            result.witness_results.push(w);
        }
        let resource_witnesses = registry.resources().verify_resources(candidate_graph);
        for w in resource_witnesses {
            if !result
                .witness_results
                .iter()
                .any(|existing| existing.witness_id == w.witness_id)
            {
                if !w.passed {
                    result.ok = false;
                }
                result.witness_results.push(w);
            }
        }
        if result.ok
            && sandbox_policy_bypass_reason(&policy).is_none()
            && graph_nondeterminism_reason(candidate_graph).is_none()
        {
            let policy_salt = self.verification_cache.effective_salt_for_policy(&policy);
            let token = if self.custom_verifier.is_some() {
                custom_clean_root_token_for(
                    &self.custom_verifier_fingerprint,
                    candidate_graph,
                    &policy,
                )
            } else {
                language_clean_root_token(registry, candidate_graph, &policy, &policy_salt)
            };
            record_verified_clean_root(
                &self.verified_clean_roots,
                &candidate_graph.merkle_root_hex(),
                &policy_salt,
                token.as_deref(),
            );
        }
        let mut redaction = self.redaction_snapshot();
        redaction.register_graph_opaque_nodes(candidate_graph);
        redaction.redact_verification_result(&mut result);
        Ok((result, unavailable))
    }

    fn validate_pending_patch_authority(&self, patch: &CausalPatch) -> Result<(), String> {
        let actor = patch.principal.as_ref().map_or(&patch.author, |p| &p.actor_id);
        if actor != &patch.author
            || !self
                .keys
                .get(actor)
                .is_some_and(|key| verify_patch_signature(patch, key))
        {
            return Err(format!(
                "Invalid pending patch signature for {}. Withdraw it with ket_withdraw and sign a fresh proposal.",
                patch.id
            ));
        }
        self.check_pending_authority(patch)?;
        self.check_pending_authorization(patch)?;
        self.validate_patch_info_flow_against(&self.repo.graph, patch)?;
        Ok(())
    }

    fn quarantine_stale_pending_patches(&mut self) -> Vec<QuarantinedPatch> {
        let mut newly_quarantined = Vec::new();
        loop {
            let mut failed: Vec<(PatchId, String, String)> = Vec::new();
            for patch in &self.repo.pending_patches {
                if self.paused(patch) {
                    continue;
                }
                if let Err(reason) = self.validate_pending_patch_authority(patch) {
                    failed.push((patch.id.clone(), patch.author.clone(), reason));
                }
            }
            if failed.is_empty() {
                break;
            }
            let now = unix_now_secs();
            for (patch_id, author, reason) in failed {
                self.withdraw_patch_locked(&patch_id);
                self.metrics.record("security_rejected", None, &patch_id);
                self.metrics
                    .record("pending_patch_quarantined", None, &patch_id);
                tracing::warn!(
                    target: "ket.telemetry",
                    event = "pending_patch_quarantined",
                    patch_id = %patch_id,
                    author = %author,
                    reason = %reason,
                );
                let record = QuarantinedPatch {
                    patch_id,
                    author,
                    reason,
                    quarantined_at: now,
                };
                self.quarantined_patches.push(record.clone());
                newly_quarantined.push(record);
            }
            if self.quarantined_patches.len() > MAX_QUARANTINED_PATCHES {
                let drain = self.quarantined_patches.len() - MAX_QUARANTINED_PATCHES;
                self.quarantined_patches.drain(0..drain);
            }
        }
        newly_quarantined
    }

    fn solve_repo_after_quarantine_with_options(
        &mut self,
        target_track: Option<&str>,
        bypass_cache: bool,
    ) -> Result<SolveReport, String> {
        let (held, ready): (Vec<_>, Vec<_>) = std::mem::take(&mut self.repo.pending_patches)
            .into_iter()
            .partition(|patch| self.paused(patch));
        self.repo.pending_patches = ready;
        let result = self.solve_unheld_with_options(target_track, bypass_cache);
        self.repo.pending_patches.extend(held);
        result
    }
    fn solve_unheld_with_options(
        &mut self,
        target_track: Option<&str>,
        bypass_cache: bool,
    ) -> Result<SolveReport, String> {
        for patch in &self.repo.pending_patches {
            if self.has_committed_patch(&patch.id) {
                return Err(format!("Duplicate committed patch ID {}", patch.id));
            }
            self.validate_patch_paths(patch)?;
            self.validate_causal_parents(patch)?;
        }
        let redaction = self.redaction_snapshot();
        let checks = Checks {
            security: &self.security,
            registry: &self.registry,
            warm: &self.warm_verifiers,
            cache: &self.verification_cache,
            verified_clean_roots: &self.verified_clean_roots,
            scope: "repo",
            custom: self.custom_verifier.as_ref(),
            custom_fp: &self.custom_verifier_fingerprint,
            tests: &self.tests,
            deps: &self.deps_for_patches(&self.pending_certs),
            local: None,
            policies: &self.policies,
            pending_certs: &self.pending_certs,
            override_allow_network: None,
            unsafe_unsandboxed: self.unsafe_unsandboxed_witnesses,
            sandbox_caps: self.sandbox_caps,
            bypass_cache,
            cancel: self.verification_cancel.as_ref(),
            injected_secrets: None,
            redaction: Some(&redaction),
        };
        let preverified = self.preverified_solve.borrow().clone();
        let mut report = self
            .repo
            .solve_with_context(Some(&|repo, graph, witnesses, patches| {
                if let Some(ref map) = preverified {
                    let key = preverified_key(repo, graph, witnesses, patches, target_track);
                    if let Some(res) = map.get(&key) {
                        return res.clone();
                    }
                }
                checks.verify_for_track(repo, graph, witnesses, patches, target_track)
            }));
        if !report.advanced_patch_ids.is_empty() {
            self.relink_after_patch_ids(&report.advanced_patch_ids)?;
            report
                .active_causal_conflicts
                .clone_from(&self.repo.active_causal_conflicts);
        }
        Ok(report)
    }

    fn solve_and_commit_repo(
        &mut self,
        default_env: &str,
        trigger_patch_id: Option<&str>,
        trigger_env: Option<&str>,
        remote: bool,
    ) -> Result<(SolveReport, Vec<QuarantinedPatch>), String> {
        self.solve_and_commit_repo_with_options(
            default_env,
            trigger_patch_id,
            trigger_env,
            remote,
            false,
        )
    }

    fn solve_and_commit_repo_with_options(
        &mut self,
        default_env: &str,
        trigger_patch_id: Option<&str>,
        trigger_env: Option<&str>,
        remote: bool,
        bypass_cache: bool,
    ) -> Result<(SolveReport, Vec<QuarantinedPatch>), String> {
        let quarantined = self.quarantine_stale_pending_patches();
        let repo_before = self.repo.clone();
        let migrations_before = self.migrations.clone();
        let mut report =
            match self.solve_repo_after_quarantine_with_options(trigger_env, bypass_cache) {
                Ok(report) => report,
                Err(err) => {
                self.repo = repo_before;
                self.migrations = migrations_before;
                return Err(err);
            }
        };
        if let Err(err) = self.commit_advanced_patches(
            &report,
            default_env,
            trigger_patch_id,
            trigger_env,
            &repo_before.graph,
        ) {
            self.repo = repo_before;
            self.migrations = migrations_before;
            return Err(err);
        }
        self.refresh_ownership(Some(&repo_before.active_superpositions), remote);
        report
            .active_superpositions
            .clone_from(&self.repo.active_superpositions);
        for component in &mut report.components {
            for sup in &mut component.superpositions {
                if let Some(active) = report
                    .active_superpositions
                    .iter()
                    .find(|s| s.node_id == sup.node_id)
                {
                    sup.resolution.clone_from(&active.resolution);
                }
            }
        }
        Ok((report, quarantined))
    }

    fn relink_after_patch_ids(
        &mut self,
        patch_ids: &[PatchId],
    ) -> Result<IncrementalRelinkReport, String> {
        let advanced_patches: Vec<CausalPatch> = patch_ids
            .iter()
            .filter_map(|pid| {
                self.repo
                    .landed_patches
                    .iter()
                    .rfind(|lp| lp.id == *pid)
                    .cloned()
            })
            .collect();
        let relink =
            relink_advanced_frontier_on_repo(&self.registry, &mut self.repo, &advanced_patches)?;
        self.refresh_plugins()?;
        if !self.migrations.nodes.is_empty() {
            self.migrations.sync_with_graph(&self.repo.graph);
        }

        let stale_conflicts = self
            .repo
            .graph
            .collect_stale_assumption_conflicts(patch_ids);
        self.repo
            .active_causal_conflicts
            .retain(|c| !c.patch_id.starts_with("stale_consumer:"));
        self.repo.active_causal_conflicts.extend(stale_conflicts);
        Ok(relink)
    }

    /// Read bytes for an asset node in this workspace (inline text, pointer-only [`ket_core::BlobRef`],
    /// or legacy `\0ket-blob:sha384:` asset).
    pub fn read_asset_bytes(&self, node: &ket_core::SemanticNode) -> Result<Vec<u8>, String> {
        self.object_store.read_asset_bytes(node)
    }

    fn bind_asset_edit(
        &self,
        graph: &SemanticGraph,
        target_node_id: Option<&str>,
        module: &str,
        code: &str,
    ) -> Result<LanguageBindResult, String> {
        let codecs = StorageCodecRegistry::default();
        if let Some(tid) = target_node_id {
            if let Some(existing) = graph.get_node(tid).filter(|n| n.kind == NodeKind::Asset) {
                ket_core::validate_node_paths(existing)?;
                let rel = existing.file_path.as_deref().unwrap_or(&existing.name);
                let updated = try_asset_node_with_store(
                    rel,
                    code.as_bytes(),
                    self.object_store.chunk_store(),
                    existing.blob_ref.as_deref(),
                    &codecs,
                )?;
                return Ok(LanguageBindResult {
                    ops: vec![GraphOp::MutateBody {
                        node_id: tid.to_string(),
                        new_body: updated.body,
                        new_edges: vec![],
                        new_symbol_spans: Some(vec![]),
                        new_blob_ref: updated.blob_ref.map(|b| *b),
                    }],
                    assumes: vec![],
                    bound_symbols: vec![],
                });
            }
        }
        let mut node = try_asset_node_with_store(
            module,
            code.as_bytes(),
            self.object_store.chunk_store(),
            None,
            &codecs,
        )?;
        if graph.is_tombstoned(&node.id) || graph.get_node(&node.id).is_some() {
            node.id = graph.allocate_deterministic_id("asset", &node.module, module);
        }
        Ok(LanguageBindResult {
            ops: vec![GraphOp::AddNode { node }],
            assumes: vec![],
            bound_symbols: vec![],
        })
    }

    fn bind_resource_edit(
        &self,
        graph: &SemanticGraph,
        target_node_id: Option<&str>,
        module: &str,
        code: &str,
    ) -> Result<LanguageBindResult, String> {
        let file_path = target_node_id
            .and_then(|id| graph.get_node(id))
            .and_then(|n| n.file_path.as_deref())
            .unwrap_or(module);
        let codecs = StorageCodecRegistry::default();
        let reg = self.registry.resources();
        let bound = reg.bind_edit(
            graph,
            file_path,
            code.as_bytes(),
            Some(self.object_store.chunk_store()),
            &codecs,
        )?;
        Ok(LanguageBindResult {
            ops: bound.ops,
            assumes: bound.assumes,
            bound_symbols: Vec::new(),
        })
    }

    pub(crate) fn validate_patch_paths(&self, patch: &CausalPatch) -> Result<(), String> {
        validate_patch_paths_on_graph(&self.repo.graph, patch)
    }

    /// Drop the weak registry reference before requesting exclusive plugin access.
    pub(crate) fn invalidate_relinked_tip(&mut self) {
        self.relinked_tip = None;
    }

    /// Only a complete, ordered, single-track log can attest the replay prefix.
    /// Sparse, mixed, diverged, or rewritten histories use ordinary validation.
    fn can_extend_track(&self, track: &str, patch: &CausalPatch) -> bool {
        let Some(state) = self.tracks.tracks.get(track) else {
            return false;
        };
        let log = &self.log.entries;
        !self.has_v2_audit_entries()
            && log.prefix_len() == 0
            && state.patch_ids.len() == log.len()
            && (!state.require_approval || patch.co_signed)
            && !state.patch_ids.contains(&patch.id)
            && !self.tracks.base_graph.has_tombstones()
            && !self.registry.has_portable_packages()
            && state.patch_ids.iter().zip(log.suffix()).all(|(id, entry)| {
                *id == entry.patch.id && self.tracks.patch_catalog.get(id) == Some(&entry.patch)
            })
    }

    fn matches_relinked_tip(&self, previous: &SemanticGraph) -> bool {
        self.relinked_tip.as_ref().is_some_and(|tip| {
            tip.registry.ptr_eq(&Arc::downgrade(&self.registry))
                && tip.base == self.tracks.base_graph.merkle_root_hex()
                && tip.tip == self.log.tip_hash()
                && tip.root == previous.merkle_root_hex()
                && !previous.has_tombstones()
        })
    }

    fn commit_advanced_patches(
        &mut self,
        report: &ket_core::SolveReport,
        default_env: &str,
        trigger_patch_id: Option<&str>,
        trigger_env: Option<&str>,
        previous: &SemanticGraph,
    ) -> Result<(), String> {
        if report
            .advanced_patch_ids
            .iter()
            .any(|id| self.restrictions.held.contains_key(id))
        {
            return Err("Quarantined patch".into());
        }
        let mut pending_commits: Vec<(String, CausalPatch)> = Vec::new();
        for pid in &report.advanced_patch_ids {
            if self.log.entries.suffix().iter().any(|e| e.patch.id == *pid) {
                continue;
            }
            let Some(landed_patch) = self
                .repo
                .landed_patches
                .iter()
                .rfind(|lp| lp.id == *pid)
                .cloned()
            else {
                continue;
            };
            let track_name = landed_patch
                .authorization
                .as_ref()
                .map(|auth| auth.target_track.as_str())
                .or_else(|| self.pending_certs.get(pid).map(|(_, track)| track.as_str()))
                .or_else(|| {
                    (trigger_patch_id == Some(pid.as_str()))
                        .then_some(trigger_env)
                        .flatten()
                })
                .unwrap_or(default_env)
                .to_string();
            pending_commits.push((track_name, landed_patch));
        }

        let validation_batch: Vec<(&str, &CausalPatch)> = pending_commits
            .iter()
            .map(|(track_name, patch)| (track_name.as_str(), patch))
            .collect();
        self.protect_landings(&validation_batch)?;
        let registry = &self.registry;
        let relink_step = |graph: &mut SemanticGraph, patch: &CausalPatch| {
            let touched = ket_lang::collect_touched_node_ids(std::slice::from_ref(patch));
            registry.relink_incremental(graph, &touched).map(|_| ())
        };
        let mut next_root = None;
        if let [(track, patch)] = validation_batch.as_slice() {
            if self.can_extend_track(track, patch) {
                let mut graph = if self.matches_relinked_tip(previous) {
                    previous.clone()
                } else {
                    self.tracks.materialize_graph_with(
                        &self.tracks.tracks[*track].patch_ids,
                        relink_step,
                    )?
                };
                let result = apply_patch_set(&graph, std::slice::from_ref(*patch));
                if result.structural_conflicts.is_empty()
                    && result.superpositions.is_empty()
                    && result.causal_conflicts.is_empty()
                {
                    graph = result.graph;
                    relink_step(&mut graph, patch)?;
                    if !graph.has_tombstones() {
                        next_root = Some(graph.merkle_root_hex());
                    }
                }
            }
        }
        if next_root.is_none() {
            self.tracks.validate_land_batch_with(&validation_batch, relink_step)?;
        }

        let mut landed_batch_for_reeval: Vec<CausalPatch> = Vec::with_capacity(pending_commits.len());
        for (track_name, landed_patch) in pending_commits {
            let pid = landed_patch.id.clone();
            landed_batch_for_reeval.push(landed_patch.clone());
            if next_root.is_some() {
                self.tracks
                    .land_preverified_in_track(&track_name, landed_patch.clone())?;
            } else {
                self.tracks
                    .land_in_track_with(&track_name, landed_patch.clone(), relink_step)?;
            }
            for op in &landed_patch.mutates {
                self.read_tracking.record(
                    &landed_patch.author,
                    op.target_node_id().to_string(),
                    report.new_frontier.clone(),
                );
            }
            if let Some(ref act) = self.format_activation {
                ket_crypto::change_set::verify_downgrade_guard(
                    act.payload.activation_log_index,
                    act.payload.min_write_protocol_version,
                    self.audit_entry_count() as u64,
                    1,
                )
                .map_err(|e| e.to_string())?;
            }
            if self.has_v2_audit_entries() {
                let index = self.mixed_audit_entries.len();
                let prev_hash = self.audit_tip_hash();
                let entry_hash =
                    PatchLogStore::compute_entry_hash(&prev_hash, &landed_patch)?;
                self.mixed_audit_entries.push(
                    ket_crypto::change_set::AuditLogEntry::V1(ket_crypto::LogEntry {
                        index,
                        prev_hash,
                        entry_hash,
                        patch: landed_patch.clone(),
                    }),
                );
            } else {
                self.log.stage(landed_patch.clone())?;
            }
            let verified_ms = report.components.iter().find_map(|cr| {
                if cr.advanced_patch_ids.contains(&pid) {
                    cr.verification
                        .as_ref()
                        .filter(|v| v.ok)
                        .map(|v| v.timings.total_ms)
                } else {
                    None
                }
            });
            let Some(ms) = verified_ms else {
                return Err(format!(
                    "Refusing to publish unverified patch {pid} to authoritative frontier"
                ));
            };
            let settle_reason = if self.tests.has_any_landing_probes(Some(&track_name)) {
                "All required checks and behavioral probes passed before publication"
            } else {
                "All required checks passed before publication"
            };
            self.finality.settle_with_reason(&pid, settle_reason);
            self.metrics.record("verify", Some(ms), &pid);
            self.pending_certs.remove(&pid);
            self.pending_cosigner_certs.remove(&pid);
            if let Some(ref gid) = landed_patch.goal_id {
                self.narrative.append(NarrativeEntry {
                    goal_id: gid.clone(),
                    session_id: landed_patch.session_id().map(str::to_owned),
                    metadata: landed_patch.metadata.clone(),
                    frontier: report.new_frontier.clone(),
                    actor_id: landed_patch.author.clone(),
                    patch_id: pid.clone(),
                    summary: landed_patch.intent.clone(),
                    kind: "edit_collapsed".to_string(),
                });
            }
            self.metrics.record("edit_collapsed", None, &pid);
        }
        self.relinked_tip = next_root.map(|root| RelinkedTip {
            base: self.tracks.base_graph.merkle_root_hex(),
            tip: self.log.tip_hash(),
            root,
            registry: Arc::downgrade(&self.registry),
        });
        if !landed_batch_for_reeval.is_empty() {
            self.reevaluate_open_proposals("landing", &landed_batch_for_reeval);
        }
        Ok(())
    }

    /// Submit and solve pre-computed semantic graph operations (used by per-node IDE lens landing).
    pub fn land_ops_patch(
        &mut self,
        actor_id: &str,
        intent: &str,
        base_frontier: FrontierId,
        assumes: Vec<Assumption>,
        mutates: Vec<GraphOp>,
    ) -> Result<Option<String>, String> {
        self.land_ops_patch_with_signer(actor_id, intent, base_frontier, assumes, mutates, None)
    }

    /// Submit and solve pre-computed semantic graph operations signed with an optional local client keypair.
    pub fn land_ops_patch_with_signer(
        &mut self,
        actor_id: &str,
        intent: &str,
        base_frontier: FrontierId,
        assumes: Vec<Assumption>,
        mutates: Vec<GraphOp>,
        local_signer: Option<&ActorKeyPair>,
    ) -> Result<Option<String>, String> {
        let outcome = self.mutate(false, |ws| {
            ws.land_ops_locked(actor_id, intent, base_frontier, assumes, mutates, local_signer)
        })?;
        match outcome {
            LensPatchOutcome::Landed { patch_id, .. } => Ok(Some(patch_id)),
            LensPatchOutcome::VerificationFailed {
                type_errors,
                witness_results,
                detail,
                ..
            } => {
                let vf = VerificationFailureDetail {
                    type_errors,
                    witness_results,
                    detail,
                };
                let lines = vf.format_lines();
                if lines.is_empty() {
                    Ok(None)
                } else {
                    Err(format!("Lens verification failed: {}", lines.join("\n")))
                }
            }
            LensPatchOutcome::NoOp { .. }
            | LensPatchOutcome::Superposition { .. }
            | LensPatchOutcome::CausalConflict { .. }
            | LensPatchOutcome::StructuralConflict { .. } => Ok(None),
        }
    }

    pub(crate) fn land_ops_locked(
        &mut self,
        actor_id: &str,
        intent: &str,
        base_frontier: FrontierId,
        assumes: Vec<Assumption>,
        mutates: Vec<GraphOp>,
        local_signer: Option<&ActorKeyPair>,
    ) -> Result<LensPatchOutcome, String> {
        self.land_ops_locked_with_options(
            actor_id,
            intent,
            ket_core::PatchCorrelation::default(),
            base_frontier,
            assumes,
            mutates,
            Vec::new(),
            local_signer,
            None,
            None,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn land_ops_locked_with_options(
        &mut self,
        actor_id: &str,
        intent: &str,
        correlation: ket_core::PatchCorrelation,
        base_frontier: FrontierId,
        assumes: Vec<Assumption>,
        mutates: Vec<GraphOp>,
        read_deps: Vec<NodeId>,
        local_signer: Option<&ActorKeyPair>,
        cert: Option<&ShortLivedCert>,
        target_track: Option<&str>,
        fresh: bool,
    ) -> Result<LensPatchOutcome, String> {
        self.land_ops_locked_with_evidence(
            actor_id,
            intent,
            correlation,
            base_frontier,
            assumes,
            mutates,
            read_deps,
            local_signer,
            cert,
            target_track,
            fresh,
        )
        .map(|(outcome, _)| outcome)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn land_ops_locked_with_evidence(
        &mut self,
        actor_id: &str,
        intent: &str,
        correlation: ket_core::PatchCorrelation,
        base_frontier: FrontierId,
        assumes: Vec<Assumption>,
        mutates: Vec<GraphOp>,
        read_deps: Vec<NodeId>,
        local_signer: Option<&ActorKeyPair>,
        cert: Option<&ShortLivedCert>,
        target_track: Option<&str>,
        fresh: bool,
    ) -> Result<(LensPatchOutcome, Option<ket_core::VerificationEvidenceSummary>), String> {
        if mutates.is_empty() {
            return Ok((
                LensPatchOutcome::NoOp {
                    frontier: self.repo.frontier_id(),
                },
                None,
            ));
        }
        let mut patch = self.lens_patch_for_track(
            actor_id,
            intent,
            correlation,
            base_frontier,
            assumes,
            mutates,
            read_deps,
            target_track,
        )?;
        let signer = local_signer
            .or_else(|| self.keys.get(actor_id))
            .ok_or_else(|| format!("Unknown actor {actor_id}: actor is not registered"))?;
        if signer.private_key_b64.is_none() {
            return Err(format!(
                "Actor {actor_id} is registered public-key-only and requires a signed patch"
            ));
        }
        sign_patch(&mut patch, signer)?;
        self.submit_lens_patch_with_evidence(patch, cert, fresh)
    }

    #[allow(clippy::too_many_arguments)]
    fn lens_patch(
        &self,
        actor_id: &str,
        intent: &str,
        correlation: ket_core::PatchCorrelation,
        base_frontier: FrontierId,
        assumes: Vec<Assumption>,
        mutates: Vec<GraphOp>,
        read_deps: Vec<NodeId>,
    ) -> Result<CausalPatch, String> {
        self.lens_patch_for_track(
            actor_id,
            intent,
            correlation,
            base_frontier,
            assumes,
            mutates,
            read_deps,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn lens_patch_for_track(
        &self,
        actor_id: &str,
        intent: &str,
        correlation: ket_core::PatchCorrelation,
        base_frontier: FrontierId,
        assumes: Vec<Assumption>,
        mutates: Vec<GraphOp>,
        read_deps: Vec<NodeId>,
        target_track: Option<&str>,
    ) -> Result<CausalPatch, String> {
        let patch_id = format!("p_{}_{}", self.patch_counter + 1, actor_id);
        let parents = self.repo.causal_heads_at(&base_frontier);
        let track = target_track
            .map_or_else(|| self.default_landing_track(), str::to_owned);

        let mut patch = CausalPatch {
            metadata: correlation.metadata,
            id: patch_id,
            author: actor_id.to_string(),
            intent: intent.to_string(),
            goal_id: correlation.goal_id,
            base_frontier,
            parents,
            assumes,
            mutates,
            witnesses: vec![],
            principal: Some(Principal {
                actor_id: actor_id.to_string(),
                actor_type: if self.human_actors.contains(actor_id) {
                    ActorType::Human
                } else {
                    ActorType::Agent
                },
                delegated_by: "ket-operator".to_string(),
                session_id: correlation.session_id,
            }),
            signature: None,
            read_deps,
            removed_witnesses: vec![],
            co_signed: false,
            authorization: None,
        };
        patch.authorization = Some(LandingAuthorization {
            version: 1,
            patch_digest_sha512: patch_digest_sha512(&patch)?,
            workspace_id: self.workspace_id(),
            target_track: track,
            solve_mode: "immediate".to_string(),
            cosigner_id: None,
            cosignature: None,
        });
        Ok(patch)
    }

    fn verify_lens_effect_edges(&self, patch: &CausalPatch) -> Result<(), String> {
        Self::verify_lens_effect_edges_on(&self.repo, &self.registry, patch)
    }

    pub(crate) fn verify_lens_effect_edges_on(
        repo: &KetRepo,
        registry: &LanguageRegistry,
        patch: &CausalPatch,
    ) -> Result<(), String> {
        let mut eval_graph = repo
            .graph_at_frontier(&patch.base_frontier)
            .cloned()
            .unwrap_or_else(|| repo.graph.clone());

        let effect_edge_set = |edges: &[ket_core::Edge]| -> BTreeSet<(String, String)> {
            edges
                .iter()
                .filter(|e| matches!(e.kind, EdgeKind::EffectNet | EdgeKind::EffectDb))
                .map(|e| (format!("{:?}", e.kind), e.to.to_string()))
                .collect()
        };

        for op in &patch.mutates {
            match op {
                GraphOp::MoveNode {
                    node_id,
                    target_module,
                    target_file_path,
                } => {
                    if let Some(mut node) = eval_graph.get_node(node_id).cloned() {
                        node.module = ket_core::SharedStr::new(target_module);
                        if let Some(fp) = target_file_path {
                            node.file_path = Some(ket_core::SharedStr::new(fp));
                        }
                        eval_graph.nodes.insert(node_id.clone(), node);
                    }
                }
                GraphOp::MutateBody {
                    node_id,
                    new_body,
                    new_edges,
                    new_symbol_spans,
                    ..
                }
                | GraphOp::ChangeContract {
                    node_id,
                    new_body,
                    new_edges,
                    new_symbol_spans,
                    ..
                }
                | GraphOp::ResolveSuperposition {
                    node_id,
                    unified_body: new_body,
                    unified_edges: new_edges,
                    unified_symbol_spans: new_symbol_spans,
                    ..
                } => {
                    let existing = eval_graph
                        .get_node(node_id)
                        .or_else(|| repo.graph.get_node(node_id))
                        .cloned()
                        .ok_or_else(|| {
                            format!("Cannot verify effect edges for unknown node {node_id}")
                        })?;
                    let submitted = effect_edge_set(new_edges);
                    if existing.kind == NodeKind::Asset
                        || existing.kind.is_polyglot_resource()
                        || existing.kind.is_resource_semantic()
                        || existing.kind.is_secret()
                    {
                        if !submitted.is_empty() {
                            return Err(format!(
                                "Unexpected effect edges on non-code node {node_id}"
                            ));
                        }
                        continue;
                    }
                    if matches!(
                        existing.name.as_str(),
                        "__svelte_imports__" | "__svelte_markup__" | "__svelte_style__"
                    ) {
                        if !submitted.is_empty() {
                            return Err(format!(
                                "Unexpected effect edges on svelte structural node {node_id}"
                            ));
                        }
                        continue;
                    }
                    if ket_core::ConfidentialityEnvelope::try_parse_from_body(new_body).is_some()
                        || existing.is_confidential()
                    {
                        continue;
                    }
                    let rendered = if let Some(spans) = new_symbol_spans.as_deref() {
                        ket_core::render_span_indexed(
                            new_body,
                            spans,
                            &eval_graph,
                            Some(&existing.name),
                        )?
                    } else {
                        let mut temp = existing.clone();
                        temp.body.clone_from(new_body);
                        temp.span_indexed = false;
                        temp.symbol_spans.clear();
                        ket_core::render_node_body(&temp, &eval_graph)?
                    };
                    let adapter = registry.get_adapter(&existing.language)?;
                    let bound = adapter.bind_edit(
                        &eval_graph,
                        &LanguageBindRequest {
                            module: existing.module.to_string(),
                            code: rendered.clone(),
                            target_node_id: Some(node_id.clone()),
                            behavior_tags: existing.contract.behavior_tags.clone(),
                        },
                    )?;
                    if bound.ops.is_empty() && !rendered.trim().is_empty() {
                        return Err(format!(
                            "Unable to re-derive semantic effect edges for node {node_id}"
                        ));
                    }
                    let mut derived = BTreeSet::new();
                    for bop in &bound.ops {
                        derived.extend(effect_edge_set(bop.edges()));
                    }
                    if submitted != derived {
                        return Err(format!(
                            "Semantic effect edge mismatch for node {node_id}: client declared {submitted:?}, server derived {derived:?}"
                        ));
                    }
                }
                GraphOp::AddNode { node } => {
                    let submitted = effect_edge_set(&node.edges);
                    if node.kind == NodeKind::Asset
                        || node.kind.is_polyglot_resource()
                        || node.kind.is_resource_semantic()
                        || node.kind.is_secret()
                        || node.is_opaque_scope()
                    {
                        if !submitted.is_empty() {
                            return Err(format!(
                                "Unexpected effect edges on added non-code node {}",
                                node.id
                            ));
                        }
                        eval_graph.nodes.insert(node.id.clone(), node.clone());
                        continue;
                    }
                    if node.is_confidential() {
                        eval_graph.nodes.insert(node.id.clone(), node.clone());
                        continue;
                    }
                    if matches!(
                        node.name.as_str(),
                        "__svelte_imports__" | "__svelte_markup__" | "__svelte_style__"
                    ) {
                        if !submitted.is_empty() {
                            return Err(format!(
                                "Unexpected effect edges on added svelte structural node {}",
                                node.id
                            ));
                        }
                        eval_graph.nodes.insert(node.id.clone(), node.clone());
                        continue;
                    }
                    let rendered = ket_core::render_node_body(node, &eval_graph)?;
                    let adapter = registry.get_adapter(&node.language)?;
                    let bound = adapter.bind_edit(
                        &eval_graph,
                        &LanguageBindRequest {
                            module: node.module.to_string(),
                            code: rendered.clone(),
                            target_node_id: None,
                            behavior_tags: node.contract.behavior_tags.clone(),
                        },
                    )?;
                    if bound.ops.is_empty() && !rendered.trim().is_empty() {
                        return Err(format!(
                            "Unable to re-derive semantic effect edges for added node {}",
                            node.id
                        ));
                    }
                    let mut derived = BTreeSet::new();
                    for bop in &bound.ops {
                        derived.extend(effect_edge_set(bop.edges()));
                    }
                    if submitted != derived {
                        return Err(format!(
                            "Semantic effect edge mismatch for added node {}: client declared {submitted:?}, server derived {derived:?}",
                            node.id
                        ));
                    }
                    eval_graph.nodes.insert(node.id.clone(), node.clone());
                }
                GraphOp::RemoveNode { .. }
                | GraphOp::RenameSymbol { .. }
                | GraphOp::SetProjection { .. } => {}
            }
        }
        Ok(())
    }

    /// Rebuild all server-controlled fields, including the next patch ID and
    /// parents, before verifying a locally signed lens edit. Reject stale IDs
    /// and re-derive semantic effect edges server-side before authorization.
    pub fn land_signed_lens_with_options(
        &mut self,
        patch: CausalPatch,
        cert: Option<&ShortLivedCert>,
        fresh: bool,
    ) -> Result<LensPatchOutcome, String> {
        self.land_signed_lens_with_evidence(patch, cert, fresh)
            .map(|sub| sub.outcome)
    }

    /// Rebuild all server-controlled fields before verifying a locally signed lens edit,
    /// returning both the solver outcome and any actual verification evidence summary.
    pub fn land_signed_lens_with_evidence(
        &mut self,
        patch: CausalPatch,
        cert: Option<&ShortLivedCert>,
        fresh: bool,
    ) -> Result<LensPatchSubmission, String> {
        self.ensure_legacy_tentative_resolved_before_land()?;
        let lock = self.lock_current()?;
        self.land_signed_lens_with_lock_and_evidence(lock, patch, cert, fresh)
    }

    /// Commit a locally signed lens edit under an already-held, refreshed
    /// [`WorkspaceLock`] so there is zero TOCTOU gap after snapshot recheck.
    /// Drops `lock` before running any asynchronous proposal decisions.
    pub fn land_signed_lens_with_lock(
        &mut self,
        lock: WorkspaceLock,
        patch: CausalPatch,
        cert: Option<&ShortLivedCert>,
        fresh: bool,
    ) -> Result<LensPatchOutcome, String> {
        self.land_signed_lens_with_lock_and_evidence(lock, patch, cert, fresh)
            .map(|sub| sub.outcome)
    }

    /// Commit a locally signed lens edit under an already-held, refreshed
    /// [`WorkspaceLock`] and return any actual verification evidence summary.
    pub fn land_signed_lens_with_lock_and_evidence(
        &mut self,
        lock: WorkspaceLock,
        patch: CausalPatch,
        cert: Option<&ShortLivedCert>,
        fresh: bool,
    ) -> Result<LensPatchSubmission, String> {
        let (value, job) = self.commit_with_decisions_locked_when(
            &lock,
            true,
            |ws| ws.land_signed_lens_inner(patch, cert, fresh),
            |sub| {
                !matches!(
                    sub.outcome,
                    LensPatchOutcome::NoOp { .. }
                        | LensPatchOutcome::VerificationFailed { .. }
                        | LensPatchOutcome::CausalConflict { .. }
                        | LensPatchOutcome::StructuralConflict { .. }
                )
            },
        )?;
        if matches!(value.outcome, LensPatchOutcome::VerificationFailed { .. }) {
            self.persist_metadata()?;
        }
        drop(lock);
        self.run_decisions(job)?;
        Ok(value)
    }

    /// Revalidate `preverified` under `.ket/lock` and commit a locally signed lens edit atomically.
    /// Returns `Ok(None)` if workspace state, authority, or verification policy changed during
    /// detached verification so the caller never advances the frontier using stale evidence.
    pub fn commit_preverified_lens_with_options(
        &mut self,
        preverified: PreverifiedSolve,
        patch: CausalPatch,
        cert: Option<&ShortLivedCert>,
        fresh: bool,
    ) -> Result<Option<LensPatchOutcome>, String> {
        self.commit_preverified_lens_with_evidence(preverified, patch, cert, fresh)
            .map(|opt| opt.map(|sub| sub.outcome))
    }

    /// Revalidate `preverified` under `.ket/lock`, commit a locally signed lens edit atomically,
    /// and return any actual verification evidence summary alongside the solver outcome.
    pub fn commit_preverified_lens_with_evidence(
        &mut self,
        preverified: PreverifiedSolve,
        patch: CausalPatch,
        cert: Option<&ShortLivedCert>,
        fresh: bool,
    ) -> Result<Option<LensPatchSubmission>, String> {
        self.ensure_legacy_tentative_resolved_before_land()?;
        let lock = self.lock_current()?;
        if !self.matches_preverified(&preverified) {
            return Ok(None);
        }
        let (value, job) = self.with_preverified_results(preverified.results, |ws| {
            ws.commit_with_decisions_locked_when(
                &lock,
                true,
                |ws| ws.land_signed_lens_inner(patch, cert, fresh),
                |sub| {
                    !matches!(
                        sub.outcome,
                        LensPatchOutcome::NoOp { .. }
                            | LensPatchOutcome::VerificationFailed { .. }
                            | LensPatchOutcome::CausalConflict { .. }
                            | LensPatchOutcome::StructuralConflict { .. }
                    )
                },
            )
        })?;
        if matches!(value.outcome, LensPatchOutcome::VerificationFailed { .. }) {
            self.persist_metadata()?;
        }
        drop(lock);
        self.run_decisions(job)?;
        Ok(Some(value))
    }

    fn land_signed_lens_inner(
        &mut self,
        patch: CausalPatch,
        cert: Option<&ShortLivedCert>,
        fresh: bool,
    ) -> Result<LensPatchSubmission, String> {
        if patch.mutates.is_empty() {
            return Err("Expected a signed lens edit from an authorized principal".into());
        }
        let cert_val = match cert {
            Some(c) => serde_json::to_value(c).map_err(|e| e.to_string())?,
            None => Value::Null,
        };
        let (key, eff) = self
            .resolve_actor_authority(&patch.author, &cert_val)
            .map_err(|(reason, decision)| match (reason.as_str(), decision) {
                (_, Some(d)) => format!("Certificate rejected: {}", d.as_oracle_str()),
                ("actor_revoked", _) => format!("Actor {} is revoked", patch.author),
                ("cert_actor_mismatch", _) => {
                    format!("Certificate does not match actor {}", patch.author)
                }
                _ => "Expected a signed lens edit from an authorized principal".to_string(),
            })?;
        if !eff.policy.can_land_lens {
            return Err("Expected a signed lens edit from an authorized principal".into());
        }
        let target_track = patch
            .authorization
            .as_ref()
            .map(|a| a.target_track.as_str());
        let mut expected = self.lens_patch_for_track(
            &patch.author,
            &patch.intent,
            patch.correlation(),
            patch.base_frontier.clone(),
            patch.assumes.clone(),
            patch.mutates.clone(),
            patch.read_deps.clone(),
            target_track,
        )?;
        if patch.id != expected.id || patch.parents != expected.parents {
            return Err("Stale or invalid lens patch. Sync and retry.".into());
        }
        if !verify_patch_signature(&patch, &key) {
            return Err("Invalid ML-DSA-87 signature from local client keypair".into());
        }
        expected.signature.clone_from(&patch.signature);
        if expected != patch {
            return Err("Stale or invalid lens patch. Sync and retry.".into());
        }
        if let Some(op_id) = patch
            .metadata
            .get(OPERATION_ID_METADATA_KEY)
            .map(String::as_str)
        {
            let expected_semantic = semantic_patch_payload_digest(&patch).ok();
            match self.inspect_submission_locked(
                &patch.author,
                op_id,
                None,
                expected_semantic.as_deref(),
            )? {
                SubmissionState::Committed {
                    patch_id, frontier, ..
                } => {
                    return Ok(LensPatchSubmission::without_evidence(
                        LensPatchOutcome::Landed { patch_id, frontier },
                    ));
                }
                SubmissionState::Superposition {
                    patch_id,
                    node_id,
                    frontier,
                } => {
                    let superpositions = self
                        .repo
                        .active_superpositions
                        .iter()
                        .filter(|s| s.node_id == node_id)
                        .map(SuperpositionDetail::from_node)
                        .collect();
                    return Ok(LensPatchSubmission::without_evidence(
                        LensPatchOutcome::Superposition {
                            patch_id,
                            frontier,
                            superpositions,
                        },
                    ));
                }
                SubmissionState::Conflict { reason, .. } => {
                    return Err(format!("operation_id_conflict: {reason}"));
                }
                SubmissionState::Queued { .. }
                | SubmissionState::Quarantined { .. }
                | SubmissionState::NotFound { .. } => {}
            }
        }
        let (outcome, evidence) = self.submit_lens_patch_with_evidence(patch, cert, fresh)?;
        Ok(LensPatchSubmission::new(outcome, evidence))
    }

    fn submit_lens_patch(
        &mut self,
        patch: CausalPatch,
        cert: Option<&ShortLivedCert>,
    ) -> Result<LensPatchOutcome, String> {
        self.submit_lens_patch_with_options(patch, cert, false)
    }

    pub(crate) fn submit_lens_patch_with_options(
        &mut self,
        patch: CausalPatch,
        cert: Option<&ShortLivedCert>,
        fresh: bool,
    ) -> Result<LensPatchOutcome, String> {
        self.submit_lens_patch_with_evidence(patch, cert, fresh)
            .map(|(outcome, _)| outcome)
    }

    fn submit_lens_patch_with_evidence(
        &mut self,
        patch: CausalPatch,
        cert: Option<&ShortLivedCert>,
        fresh: bool,
    ) -> Result<(LensPatchOutcome, Option<ket_core::VerificationEvidenceSummary>), String> {
        let unresolved_legacy = self.unresolved_legacy_tentative_ids();
        if !unresolved_legacy.is_empty() {
            let detail = unresolved_legacy
                .first()
                .and_then(|id| self.finality.records.get(id))
                .and_then(|rec| rec.reason.as_deref())
                .unwrap_or("legacy tentative verification did not complete");
            return Err(format!(
                "Cannot advance authoritative frontier while legacy tentative patch(es) remain unresolved ({}): {detail}",
                unresolved_legacy.join(", ")
            ));
        }
        let patch_id = patch.id.clone();
        self.ensure_frontier_snapshot(&patch.base_frontier)?;
        let default_track = self.default_landing_track();
        let target_track = patch
            .authorization
            .as_ref()
            .map_or_else(|| default_track.clone(), |a| a.target_track.clone());
        let bind_graph = self
            .repo
            .graph_at_frontier(&patch.base_frontier)
            .cloned()
            .unwrap_or_else(|| self.repo.graph.clone());
        let (key, eff) = match self.preflight_lens_patch(&patch, cert, &target_track, &bind_graph, &self.repo) {
            Ok(ok) => ok,
            Err(denial) => {
                let red = self.redaction_snapshot();
                self.metrics
                    .record_redacted("security_rejected", None, &patch_id, &red);
                return Err(denial.message);
            }
        };
        if !verify_patch_signature(&patch, &key) {
            return Err("Invalid ML-DSA-87 signature from local client keypair".into());
        }

        let submitted_patch = patch.clone();
        let repo_before = self.repo.clone();
        let counter_before = self.patch_counter;
        let had_track_patch = self.tracks.patch_catalog.contains_key(&patch_id);
        eff.record_cert(self, &patch_id, &target_track);
        self.patch_counter += 1;
        self.tracks.record_patch(patch.clone());
        self.repo.submit_patch(patch);
        let (report, _) = self.solve_and_commit_repo_with_options(
            &default_track,
            Some(patch_id.as_str()),
            Some(&target_track),
            false,
            fresh,
        )?;
        let evidence = report
            .components
            .iter()
            .find(|c| c.patch_ids.iter().any(|id| id == &patch_id))
            .and_then(|c| c.verification.as_ref())
            .map(|v| v.timings.evidence.clone())
            .filter(|ev| !ev.is_empty());
        let outcome = LensPatchOutcome::from_solve_report(&patch_id, &report, &self.repo.graph);
        if matches!(
            outcome,
            LensPatchOutcome::VerificationFailed { .. }
                | LensPatchOutcome::CausalConflict { .. }
                | LensPatchOutcome::StructuralConflict { .. }
        ) {
            if let Some(ver) = report
                .components
                .iter()
                .find(|c| c.patch_ids.contains(&patch_id))
                .and_then(|c| c.verification.as_ref())
                .filter(|v| !v.ok)
            {
                self.record_blocked_landing(&submitted_patch, &target_track, ver);
            }
            self.pending_certs.remove(&patch_id);
            if !had_track_patch {
                self.tracks.patch_catalog.remove(&patch_id);
            }
            if report.advanced_patch_ids.is_empty() {
                self.repo = repo_before;
                if !matches!(outcome, LensPatchOutcome::VerificationFailed { .. }) {
                    self.patch_counter = counter_before;
                }
            } else {
                self.repo.withdraw_patch(&patch_id);
            }
        }
        Ok((outcome, evidence))
    }

    pub fn has_committed_patch(&self, id: &str) -> bool {
        self.repo.dag.parents_by_patch.contains_key(id)
            || self.excised_patch_ids.contains(id)
            || self.change_set_index.lookup_patch(id).is_some()
            || self.log.entries.suffix().iter().any(|entry| entry.patch.id == id)
            || self
                .mixed_audit_entries
                .iter()
                .any(|entry| entry.patch_ids().iter().any(|pid| pid == id))
    }

    fn validate_causal_parents(&self, patch: &CausalPatch) -> Result<(), String> {
        self.validate_causal_parents_in(patch, &self.repo)
    }

    fn validate_causal_parents_in(&self, patch: &CausalPatch, candidate: &KetRepo) -> Result<(), String> {
        let mut seen = BTreeSet::new();
        for parent in &patch.parents {
            if parent.is_empty() {
                return Err(format!(
                    "Invalid causal parent of {}: parent ID cannot be empty",
                    patch.id
                ));
            }
            if parent == &patch.id {
                return Err(format!(
                    "Invalid causal parent {parent} of {}: self-reference is not permitted",
                    patch.id
                ));
            }
            if !seen.insert(parent.as_str()) {
                return Err(format!(
                    "Invalid causal parent {parent} of {}: duplicate parent ID",
                    patch.id
                ));
            }
            if self.has_committed_patch(parent) || candidate.dag.parents_by_patch.contains_key(parent) {
                continue;
            }
            let permitted_superseded = patch.mutates.iter().any(|op| {
                matches!(
                    op,
                    GraphOp::ResolveSuperposition { supersedes, .. }
                        if supersedes.iter().any(|sid| sid == parent)
                )
            }) && (self.tracks.patch_catalog.contains_key(parent)
                || self.superposition_change_sets.values().any(|cs| {
                    cs.members.iter().any(|m| m.patch_id == *parent)
                }))
                && self.repo.active_superpositions.iter().any(|sup| {
                    sup.variants.iter().any(|variant| variant.patch_id == *parent)
                });
            if !permitted_superseded {
                return Err(format!(
                    "Invalid causal parent {parent} of {}: unknown patch ID",
                    patch.id
                ));
            }
        }
        Ok(())
    }

    pub fn add_proposal_webhook(&mut self, url: impl Into<String>) {
        let u = url.into();
        let mut list = self
            .webhook_urls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !list.contains(&u) {
            list.push(u);
        }
    }

    /// Register an outbound proposal webhook URL with a runtime HMAC-SHA256 signing secret.
    /// Secrets remain in memory only and are never persisted into `.ket/config.json`.
    pub fn add_proposal_webhook_with_secret(
        &mut self,
        url: impl Into<String>,
        secret: impl Into<String>,
    ) {
        let u = url.into();
        self.add_proposal_webhook(u.clone());
        let s = secret.into();
        if !s.is_empty() {
            self.webhook_secrets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(u, s);
        }
    }

    pub fn register_public_key_agent(
        &mut self,
        actor_id: &str,
        public_key_b64: &str,
        policy: CapabilityPolicy,
    ) {
        self.keys.register_public_key(actor_id, public_key_b64);
        self.policies.insert(actor_id.to_string(), policy);
    }

    pub fn register_human_public_key(
        &mut self,
        actor_id: &str,
        public_key_b64: &str,
        mut policy: CapabilityPolicy,
    ) {
        policy.grant_operator_capabilities();
        self.keys.register_public_key(actor_id, public_key_b64);
        self.policies.insert(actor_id.to_string(), policy);
        self.human_actors.insert(actor_id.to_string());
    }

    pub fn set_track_require_approval(
        &mut self,
        track_name: &str,
        require_approval: bool,
    ) -> Result<TrackState, String> {
        self.mutate(false, |ws| {
            if let Some(ref cfg) = ws.tracks_config {
                if let Some(ref dl) = cfg.default_landing {
                    if ws.tracks.tracks.contains_key(dl) {
                        ws.tracks.default_landing = Some(dl.clone());
                    }
                }
                if let Some(ref dpb) = cfg.default_proposal_base {
                    if ws.tracks.tracks.contains_key(dpb) {
                        ws.tracks.default_proposal_base = Some(dpb.clone());
                    }
                }
            }
            let updated = ws.tracks.set_require_approval(track_name, require_approval)?;
            ws.tracks_config = Some(ws.tracks.to_config());
            Ok(updated)
        })
    }

    pub fn add_trusted_ca(&mut self, ca_public: &ActorKeyPair) {
        self.trusted_cas
            .insert(ca_public.actor_id.clone(), ca_public.public_only());
    }

    pub fn revoke_cert(&mut self, cert_id: impl Into<String>) {
        let id = cert_id.into();
        if !self.revoked_cert_ids.contains(&id) {
            if let Some(c) = self.access.issued_certs.get(&id) {
                self.security.send(
                    Kind::CertLifecycle,
                    &c.actor_id,
                    &self.security_context(&c.actor_id).certificate(Some(c)),
                    "revoked",
                );
            }
            self.revoked_cert_ids.push(id);
            self.verified_certs.clear();
        }
    }

    /// Verify and persist a CA-signed Certificate Revocation List offline.
    pub fn import_signed_crl(&mut self, crl: &SignedCrl) -> Result<(), String> {
        self.mutate(false, |ws| ws.import_signed_crl_locked(crl))
    }

    pub(crate) fn import_signed_crl_locked(&mut self, crl: &SignedCrl) -> Result<(), String> {
        verify_crl_offline(&self.trusted_cas, crl)?;
        if let Some(existing) = self
            .signed_crls
            .iter_mut()
            .find(|c| c.issuer_id == crl.issuer_id)
        {
            if crl.sequence < existing.sequence {
                return Err(format!(
                    "Refusing stale CRL sequence {} (current {}) for '{}'",
                    crl.sequence, existing.sequence, crl.issuer_id
                ));
            }
            existing.clone_from(crl);
        } else {
            self.signed_crls.push(crl.clone());
        }
        for entry in &crl.entries {
            self.revoke_cert(entry.cert_id.clone());
        }
        Ok(())
    }

    /// Fetch a signed CRL from an HTTP(S) CA endpoint (e.g. `GET /v1/ca/crl`), verify its
    /// ML-DSA-87 signature offline against trusted CAs, and install it locally.
    pub fn sync_crl_from_url(&mut self, crl_url: &str) -> Result<SignedCrl, String> {
        self.sync_crl_from_url_with_timeouts(
            crl_url,
            crate::remote::DEFAULT_CRL_CONNECT_TIMEOUT,
            crate::remote::DEFAULT_CRL_REQUEST_TIMEOUT,
        )
    }

    /// Fetch a signed CRL from an HTTP(S) CA endpoint using explicit connect and request timeouts,
    /// enforcing HTTPS for non-loopback hosts unless `KET_ALLOW_INSECURE_HTTP=1`.
    pub fn sync_crl_from_url_with_timeouts(
        &mut self,
        crl_url: &str,
        connect_timeout: std::time::Duration,
        request_timeout: std::time::Duration,
    ) -> Result<SignedCrl, String> {
        crate::remote::validate_remote_http_url(
            crl_url,
            crate::remote::allow_insecure_http_from_env(),
        )?;
        let agent = crate::remote::build_remote_http_agent(connect_timeout, request_timeout);
        let mut resp = agent
            .get(crl_url.trim())
            .call()
            .map_err(|e| format!("Failed to fetch CRL from {crl_url}: {e}"))?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            let body = resp.body_mut().read_to_string().unwrap_or_default();
            return Err(format!(
                "Failed to fetch CRL from {crl_url}: HTTP {status}: {body}"
            ));
        }
        let crl: SignedCrl = resp
            .body_mut()
            .read_json()
            .map_err(|e| format!("Invalid CRL response from {crl_url}: {e}"))?;
        self.import_signed_crl(&crl)?;
        Ok(crl)
    }

    /// Export a SLSA v1.0 / audit provenance bundle derived from this workspace's verified
    /// `SHA-512` audit log and optional RFC 8554 / SP 800-208 LMS/HSS release attestations.
    pub fn export_provenance_bundle(
        &self,
        builder_id: &str,
        repo_uri: &str,
        release_attestations: Vec<LmsReleaseAttestation>,
    ) -> Result<SlsaProvenanceBundle, String> {
        let entries = self.log.entries.try_as_slice()?;
        let integrity = self.log.verify_integrity(Some(&self.keys));
        if !integrity.ok {
            return Err(format!(
                "Refusing to export SLSA provenance bundle for unverified audit log: {}",
                integrity.errors.join("; ")
            ));
        }
        let generated_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let frontier_id = self.repo.frontier_id();
        let merkle_root_hex = self.repo.graph.merkle_root_hex();
        let signer = self.local_signer();
        if let Err(err) = &signer {
            if release_attestations.is_empty() {
                return Err(format!("Cannot export unsigned SLSA provenance bundle without a local signing key or release attestation: {err}"));
            }
        }
        let tip_attestation = signer
            .as_ref()
            .ok()
            .map(|s| self.log.sign_tip(s))
            .transpose()?;
        let mut bundle = build_slsa_provenance_bundle(ProvenanceBuildInput {
            builder_id,
            repo_uri,
            frontier_id: &frontier_id,
            frontier_index: self.repo.frontier_index,
            merkle_root_hex: &merkle_root_hex,
            node_count: self.repo.graph.nodes.len(),
            generated_at_unix,
            entries,
            registry: Some(&self.keys),
            tip_attestation,
            release_attestations,
        });
        if let Some(manifest) = self.load_verified_keyring()? {
            bundle.ket_audit.key_lifecycle = manifest.lifecycle;
        }
        if let Ok(signer) = signer {
            sign_slsa_provenance_bundle(&mut bundle, &signer)?;
        }
        Ok(bundle)
    }

    fn reject(&mut self, actor: &str, reason: &str) -> Value {
        self.metrics.record("security_rejected", None, actor);
        let category = if reason.contains("signature") || reason.contains("cert") {
            "invalid_signature"
        } else if reason.contains("revoked") {
            "revoked_crl"
        } else {
            "capability_escalation"
        };
        let kind = if category != "capability_escalation" || reason.contains("nonce") {
            Kind::AuthFailure
        } else if reason.contains("witness") {
            Kind::ProtectedWitnessAttempt
        } else {
            Kind::CapabilityDenial
        };
        let safe_actor = if self.keys.get(actor).is_some() {
            self.redaction_snapshot().redact_text(actor)
        } else {
            String::new()
        };
        self.security
            .send(kind, &safe_actor, &self.security_context(actor), category);
        tracing::warn!(
            target: "ket.telemetry",
            event = "security_denial",
            category = category,
            actor = actor,
            reason = reason,
        );
        json!({
            "ok": false,
            "status": "security_rejected",
            "errorCode": crate::error::WorkspaceErrorCode::PermissionDenied,
            "reason": reason
        })
    }

    /// Keep the public audit key without granting a certificate holder a permanent policy.
    fn remember_signer(&mut self, key: &ActorKeyPair) {
        if self.keys.get(&key.actor_id).is_none() {
            self.keys
                .register_public_key(&key.actor_id, &key.public_key_b64);
        }
    }

    fn check_pending_authorization(&self, patch: &CausalPatch) -> Result<(), String> {
        let Some(ref auth) = patch.authorization else {
            if patch.co_signed {
                return Err(format!(
                    "Pending patch {} sets co_signed without a LandingAuthorization envelope",
                    patch.id
                ));
            }
            return Ok(());
        };
        if auth.version != 1 || auth.workspace_id != self.workspace_id() {
            return Err(format!(
                "Invalid workspace or authorization version for pending patch {}",
                patch.id
            ));
        }
        if auth.patch_digest_sha512 != patch_digest_sha512(patch)? {
            return Err(format!(
                "Authorization digest mismatch for pending patch {}",
                patch.id
            ));
        }
        let track_requires_approval = self
            .tracks
            .tracks
            .get(&auth.target_track)
            .is_some_and(|t| t.require_approval);
        if patch.co_signed
            || auth.cosigner_id.is_some()
            || auth.cosignature.is_some()
        {
            let Some(cosigner_id) = auth.cosigner_id.as_deref() else {
                return Err(format!(
                    "Missing co-signer identity on pending patch {}",
                    patch.id
                ));
            };
            let cosigner_cert_val = self
                .pending_cosigner_certs
                .get(&patch.id)
                .map_or(Value::Null, |c| json!(c));
            let (cosigner_kp, cosigner_eff) = self
                .resolve_actor_authority(cosigner_id, &cosigner_cert_val)
                .map_err(|(reason, _)| {
                    format!(
                        "Co-signer {cosigner_id} is no longer authorized for pending patch {}: {reason}",
                        patch.id
                    )
                })?;
            if !cosigner_eff.covers_patch_modules(self, patch) {
                return Err(format!(
                    "Co-signer {cosigner_id} certificate module scope does not cover pending patch {}",
                    patch.id
                ));
            }
            let author_eff = if let Some((cert, _)) = self.pending_certs.get(&patch.id) {
                self.cert_policy(cert.clone())
            } else {
                access::EffectivePolicy {
                    policy: self
                        .policies
                        .get(&patch.author)
                        .cloned()
                        .unwrap_or_default(),
                    cert: None,
                }
            };
            let extra_protected = self.protected_spec_patterns();
            let touched_targets = self.patch_touched_witness_targets(patch);
            authorize_cosigner_with_context(
                &author_eff.policy,
                author_eff.requires_approval(self, &patch.author),
                cosigner_id,
                &cosigner_eff.policy,
                patch,
                &auth.target_track,
                track_requires_approval,
                &extra_protected,
                &touched_targets,
            )
            .map_err(|reason| {
                format!(
                    "Co-signer {cosigner_id} is no longer authorized for pending patch {}: {reason}",
                    patch.id
                )
            })?;
            if !verify_landing_approval(auth, &cosigner_kp) {
                return Err(format!(
                    "Invalid ML-DSA-87 landing authorization co-signature on pending patch {}",
                    patch.id
                ));
            }
        }
        if track_requires_approval && !patch.co_signed {
            return Err(format!(
                "Pending patch {} targeting {} requires independent approval",
                patch.id, auth.target_track
            ));
        }
        Ok(())
    }

    fn bind_landing_authorization(
        &self,
        author_policy: &access::EffectivePolicy,
        patch: &mut CausalPatch,
        target_track: &str,
        solve_mode: &str,
        args: &Value,
        prepare_only: bool,
    ) -> Result<BoundLandingAuth, String> {
        let actor_id = patch.author.clone();
        let cosigner_opt = args["cosignerId"]
            .as_str()
            .or_else(|| args["humanCoSignerId"].as_str());
        let cosig_opt = args["cosignature"]
            .as_str()
            .or_else(|| args["humanCoSignature"].as_str());
        let track_requires_approval = self
            .tracks
            .tracks
            .get(target_track)
            .is_some_and(|t| t.require_approval);
        let author_requires_approval = author_policy.requires_approval(self, &actor_id);
        match (cosigner_opt, cosig_opt) {
            (None, None) => {
                patch.co_signed = false;
                let auth = LandingAuthorization {
                    version: 1,
                    patch_digest_sha512: patch_digest_sha512(patch)?,
                    workspace_id: self.workspace_id(),
                    target_track: target_track.to_string(),
                    solve_mode: solve_mode.to_string(),
                    cosigner_id: None,
                    cosignature: None,
                };
                patch.authorization = Some(auth.clone());
                Ok((auth, None))
            }
            (Some(cosigner_id), None) if prepare_only => {
                let (cosigner_kp, cosigner_eff) = self
                    .resolve_actor_authority(cosigner_id, &args["cosignerCert"])
                    .map_err(|(reason, _)| {
                        format!("Co-signer {cosigner_id} is not an authorized principal ({reason})")
                    })?;
                if !cosigner_eff.covers_patch_modules(self, patch) {
                    return Err(format!(
                        "Co-signer {cosigner_id} certificate module scope does not cover this patch"
                    ));
                }
                let extra_protected = self.protected_spec_patterns();
                let touched_targets = self.patch_touched_witness_targets(patch);
                authorize_cosigner_with_context(
                    &author_policy.policy,
                    author_requires_approval,
                    cosigner_id,
                    &cosigner_eff.policy,
                    patch,
                    target_track,
                    track_requires_approval,
                    &extra_protected,
                    &touched_targets,
                )?;
                patch.co_signed = true;
                let auth = LandingAuthorization {
                    version: 1,
                    patch_digest_sha512: patch_digest_sha512(patch)?,
                    workspace_id: self.workspace_id(),
                    target_track: target_track.to_string(),
                    solve_mode: solve_mode.to_string(),
                    cosigner_id: Some(cosigner_id.to_string()),
                    cosignature: None,
                };
                patch.authorization = Some(auth.clone());
                Ok((auth, Some((cosigner_kp, cosigner_eff.cert))))
            }
            (Some(cosigner_id), Some(sig)) => {
                let (cosigner_kp, cosigner_eff) = self
                    .resolve_actor_authority(cosigner_id, &args["cosignerCert"])
                    .map_err(|(reason, _)| {
                        format!("Co-signer {cosigner_id} is not an authorized principal ({reason})")
                    })?;
                if !cosigner_eff.covers_patch_modules(self, patch) {
                    return Err(format!(
                        "Co-signer {cosigner_id} certificate module scope does not cover this patch"
                    ));
                }
                let extra_protected = self.protected_spec_patterns();
                let touched_targets = self.patch_touched_witness_targets(patch);
                authorize_cosigner_with_context(
                    &author_policy.policy,
                    author_requires_approval,
                    cosigner_id,
                    &cosigner_eff.policy,
                    patch,
                    target_track,
                    track_requires_approval,
                    &extra_protected,
                    &touched_targets,
                )?;
                patch.co_signed = true;
                let auth = LandingAuthorization {
                    version: 1,
                    patch_digest_sha512: patch_digest_sha512(patch)?,
                    workspace_id: self.workspace_id(),
                    target_track: target_track.to_string(),
                    solve_mode: solve_mode.to_string(),
                    cosigner_id: Some(cosigner_id.to_string()),
                    cosignature: Some(sig.to_string()),
                };
                if verify_landing_approval(&auth, &cosigner_kp) {
                    patch.authorization = Some(auth.clone());
                    Ok((auth, Some((cosigner_kp, cosigner_eff.cert))))
                } else {
                    Err("Invalid ML-DSA-87 co-signature".to_string())
                }
            }
            _ => Err("Co-sign requires both cosignerId and cosignature".to_string()),
        }
    }

    pub fn ensure_agent(&mut self, actor_id: &str) -> Result<(), String> {
        if self.keys.get(actor_id).is_none() {
            self.keys.generate_for(actor_id)?;
        }
        self.policies.entry(actor_id.to_string()).or_default();
        Ok(())
    }

    /// Refresh only after locking. A long-lived daemon must never solve a new
    /// edit on a snapshot taken before a concurrent CLI writer committed.
    pub fn lock_current(&mut self) -> Result<WorkspaceLock, String> {
        if self.read_only {
            return Err("Workspace opened read-only; cannot acquire write lock".into());
        }
        let dir = self.store_root.join(".ket");
        let lock =
            WorkspaceLock::acquire_with_timeout(&dir, self.commit_retry_policy.lock_timeout())?;
        Transaction::recover_with_key_home(&self.store_root, self.key_home_override.as_deref())?;
        if self.disk_revision.get() != Some(revision(&dir)?) {
            let mut fresh = Self::load_locked(
                self.source_dir.clone(),
                self.store_root.clone(),
                self.profile,
                self.key_home_override.as_deref(),
                &lock,
                self.webhook_auto_dispatch,
                WorkspaceLoadReason::Reload,
            )?;
            for (id, key) in &self.keys.keys {
                if let Some(public) = fresh.keys.keys.get_mut(id) {
                    if key.public_key_b64 == public.public_key_b64 {
                        if !self.hosted_mode {
                            public.private_key_b64.clone_from(&key.private_key_b64);
                        }
                    } else if key.private_key_b64.is_some() {
                        return Err(format!("Actor {id} key changed in another process"));
                    }
                } else if !self.persisted_actors.borrow().contains(id) {
                    let mut cloned = key.clone();
                    if self.hosted_mode {
                        cloned.private_key_b64 = None;
                    }
                    fresh.keys.keys.insert(id.clone(), cloned);
                    if let Some(policy) = self.policies.get(id) {
                        fresh.policies.insert(id.clone(), policy.clone());
                    }
                    if self.human_actors.contains(id) {
                        fresh.human_actors.insert(id.clone());
                    }
                }
            }
            for url in self
                .webhook_urls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
            {
                fresh.add_proposal_webhook(url);
            }
            for (url, secret) in self
                .webhook_secrets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
            {
                fresh.add_proposal_webhook_with_secret(url, secret);
            }
            fresh.webhook_config = self.webhook_config.clone();
            fresh.webhook_auto_dispatch = self.webhook_auto_dispatch;
            fresh.max_metrics_events = self.max_metrics_events;
            fresh.max_metrics_bytes = self.max_metrics_bytes;
            fresh.warm_verifiers = Arc::clone(&self.warm_verifiers);
            fresh.verification_cache = self.verification_cache.clone();
            fresh.verified_clean_roots = Arc::clone(&self.verified_clean_roots);
            fresh.custom_verifier = self.custom_verifier.take();
            fresh
                .custom_verifier_fingerprint
                .clone_from(&self.custom_verifier_fingerprint);
            fresh.key_home_override = self.key_home_override.take();
            if self.hosted_mode {
                fresh.enter_hosted_mode();
            }
            fresh.tracks.emitted_events = std::mem::take(&mut self.tracks.emitted_events);
            fresh.read_tracking = std::mem::take(&mut self.read_tracking);
            fresh.narrative = std::mem::take(&mut self.narrative);
            fresh.security = self.security.clone();
            fresh.commit_retry_policy = self.commit_retry_policy;
            fresh.unsafe_unsandboxed_witnesses = self.unsafe_unsandboxed_witnesses;
            fresh.verification_cancel.clone_from(&self.verification_cancel);
            let current_cache_cfg = ket_core::ResolvedWorkspaceCacheConfig {
                budgets: self.cache_budgets,
                hard_limits: self.cache_hard_limits,
                mode: self.cache_pool.mode(),
            };
            let fresh_cache_cfg = ket_core::ResolvedWorkspaceCacheConfig {
                budgets: fresh.cache_budgets,
                hard_limits: fresh.cache_hard_limits,
                mode: fresh.cache_pool.mode(),
            };
            if current_cache_cfg != fresh_cache_cfg {
                fresh.set_cache_policy(current_cache_cfg);
            }
            if !self.patch_catalog_needs_log_hydration.get() {
                fresh.ensure_patch_catalog_hydrated()?;
            }
            *self = fresh;
        }
        Ok(lock)
    }

    /// Refresh this server in place if another process advanced `.ket/` on disk.
    pub fn refresh_if_stale(&mut self) -> Result<(), String> {
        if self.read_only {
            let dir = self.store_root.join(".ket");
            if dir.join("transaction.json").exists() || self.disk_revision.get() != Some(revision(&dir)?) {
                *self = Self::load_readonly(
                    self.source_dir.clone(),
                    Some(self.store_root.clone()),
                    WorkspaceLoadReason::Reload,
                )?;
            }
            return Ok(());
        }
        let _lock = self.lock_current()?;
        Ok(())
    }

    /// Hold the workspace lock across an operation on a current immutable
    /// snapshot, including CLI projection or stateful release signing.
    pub fn with_snapshot<T>(
        &mut self,
        operation: impl FnOnce(&Self) -> Result<T, String>,
    ) -> Result<T, String> {
        if self.read_only {
            return operation(self);
        }
        let _lock = self.lock_current()?;
        operation(self)
    }

    fn clear_staged_webhooks(&self) {
        self.staged_webhook_events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    fn enforce_metrics_bounds(&mut self) {
        if self.metrics.events.is_empty() {
            return;
        }
        let max_events = self.max_metrics_events.max(1);
        let max_bytes = self.max_metrics_bytes.max(128);
        let estimated_exceeds_bytes = self
            .metrics_append_state
            .borrow()
            .as_ref()
            .is_some_and(|st| {
                let added = self.metrics.events.len().saturating_sub(st.entry_count);
                st.byte_len.saturating_add((added as u64).saturating_mul(64)) > max_bytes as u64
            });
        if self.metrics.events.len() <= max_events && !estimated_exceeds_bytes {
            return;
        }
        let target_events = if max_events <= 2 {
            max_events
        } else {
            (max_events * 3 / 4).max(1)
        };
        let target_bytes = (max_bytes * 3 / 4).max(128);

        let mut encoded_lens = Vec::with_capacity(self.metrics.events.len());
        let mut total_bytes = 0usize;
        for ev in &self.metrics.events {
            let line_len = schema::encode(ev).map_or(0, |s| s.len() + 1);
            encoded_lens.push(line_len);
            total_bytes = total_bytes.saturating_add(line_len);
        }
        if self.metrics.events.len() <= max_events && total_bytes <= max_bytes {
            return;
        }
        let mut keep_start = self.metrics.events.len().saturating_sub(1);
        let mut kept_bytes = encoded_lens[keep_start];
        let mut kept_count = 1usize;
        while keep_start > 0 && kept_count < target_events {
            let next_len = encoded_lens[keep_start - 1];
            if kept_bytes.saturating_add(next_len) > target_bytes {
                break;
            }
            keep_start -= 1;
            kept_bytes = kept_bytes.saturating_add(next_len);
            kept_count += 1;
        }
        if keep_start > 0 {
            self.metrics.events.drain(0..keep_start);
            self.metrics_append_state.replace(None);
        }
    }

    /// Invalidate the cached revision until publication finishes. On any error
    /// the next request reloads the last durable state.
    pub(crate) fn mutate<T>(
        &mut self,
        checkpoint: bool,
        operation: impl FnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<T, String> {
        let (value, job) = self.commit_with_decisions(checkpoint, operation)?;
        self.run_decisions(job)?;
        Ok(value)
    }

    fn commit_with_decisions<T>(
        &mut self,
        checkpoint: bool,
        operation: impl FnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<(T, Option<(Proposal, u64)>), String> {
        let lock = self.lock_current()?;
        self.commit_with_decisions_locked(&lock, checkpoint, operation)
    }

    pub(crate) fn commit_with_decisions_locked<T>(
        &mut self,
        lock: &WorkspaceLock,
        checkpoint: bool,
        operation: impl FnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<(T, Option<(Proposal, u64)>), String> {
        self.commit_with_decisions_locked_when(lock, checkpoint, operation, |_| true)
    }

    pub(crate) fn commit_with_decisions_locked_when<T>(
        &mut self,
        _lock: &WorkspaceLock,
        checkpoint: bool,
        operation: impl FnOnce(&mut Self) -> Result<T, String>,
        should_persist: impl FnOnce(&T) -> bool,
    ) -> Result<(T, Option<(Proposal, u64)>), String> {
        let before = self.log.entries.len();
        let before_auth_fp = self.authority_fingerprint();
        let before_merkle = self.repo.graph.merkle_root_hex();
        let saved_disk_rev = self.disk_revision.get();
        self.clear_staged_webhooks();
        self.disk_revision.set(None);
        self.capture_legacy_proposals();
        let value = match operation(self) {
            Ok(v) => v,
            Err(err) => {
                self.clear_staged_webhooks();
                return Err(err);
            }
        };
        if !should_persist(&value) {
            self.disk_revision.set(saved_disk_rev);
            self.clear_staged_webhooks();
            return Ok((value, None));
        }
        let job = self.reconcile(false)?;
        self.enforce_metrics_bounds();
        let storage_start = Instant::now();
        if let Err(err) = self.persist_metadata() {
            self.clear_staged_webhooks();
            return Err(err);
        }
        if checkpoint || self.log.entries.len() > before + 1 {
            self.persist_checkpoint()?;
        }
        self.last_phase_timings.storage_us += ket_core::PhaseTimings::elapsed_us(storage_start);
        if self.authority_fingerprint() != before_auth_fp {
            self.verified_certs.clear();
        }
        if self.repo.graph.merkle_root_hex() != before_merkle {
            self.enforce_frontier_snapshot_budget();
        }
        Ok((value, job))
    }

    pub(crate) fn refresh_plugins(&mut self) -> Result<(), String> {
        if let Some(contract) = crate::plugins::Contract::read(&self.repo.graph)? {
            let mut registry = contract.registry(false)?;
            registry.formatters.clone_from(&self.registry.formatters);
            registry.set_semantic_key_cache(Arc::clone(self.registry.semantic_key_cache()));
            registry.set_canonical_projection_cache(Arc::clone(
                self.registry.canonical_projection_cache(),
            ));
            registry.extend_opaque_paths(&self.superposition_policy.opaque_paths);
            self.registry = Arc::new(registry);
            self.invalidate_discovered_witnesses_cache();
        } else if self.registry.has_portable_packages() {
            let mut registry = create_default_language_registry();
            registry.formatters.clone_from(&self.registry.formatters);
            registry.set_semantic_key_cache(Arc::clone(self.registry.semantic_key_cache()));
            registry.set_canonical_projection_cache(Arc::clone(
                self.registry.canonical_projection_cache(),
            ));
            registry.set_opaque_paths(&self.superposition_policy.opaque_paths);
            self.registry = Arc::new(registry);
            self.invalidate_discovered_witnesses_cache();
        }
        Ok(())
    }

    pub fn persist_all(&self) -> Result<(), String> {
        let _lock = self.lock_snapshot()?;
        self.publish_locked()
    }

    /// Resolve only locally authenticated pins without allowing downloads.
    pub fn offline_language_registry(&self) -> Result<LanguageRegistry, String> {
        let mut registry = create_default_language_registry();
        registry.set_semantic_key_cache(Arc::clone(self.registry.semantic_key_cache()));
        registry.set_canonical_projection_cache(Arc::clone(
            self.registry.canonical_projection_cache(),
        ));
        crate::plugins::register(
            &mut registry,
            &self.store_root,
            &self.external_plugins,
            true,
        )?;
        Ok(registry)
    }

    pub fn revision_id(&self) -> Result<String, String> {
        self.disk_revision.get().map(hex::encode)
            .ok_or_else(|| "Uncommitted workspace state".into())
    }

    pub(crate) fn lock_snapshot(&self) -> Result<WorkspaceLock, String> {
        if self.read_only {
            return Err("Workspace opened read-only; cannot persist changes".into());
        }
        let dir = self.store_root.join(".ket");
        let lock = WorkspaceLock::acquire(&dir)?;
        Transaction::recover_with_key_home(&self.store_root, self.key_home_override.as_deref())?;
        if self.disk_revision.get() != Some(revision(&dir)?) {
            return Err("Stale workspace: refusing to persist over newer changes. Reopen and retry.".into());
        }
        Ok(lock)
    }

    pub(crate) fn publish_locked(&self) -> Result<(), String> {
        self.persist_metadata()?;
        self.persist_checkpoint()
    }

    /// Publish reviewed pins and their portable lock in the same recovery journal.
    pub fn persist_plugin_lock(&self, lock: &crate::plugins::Lock) -> Result<(), String> {
        let _guard = self.lock_snapshot()?;
        self.persist_metadata_with_lock(Some(lock.encode()?))
    }

    pub(crate) fn persist_metadata(&self) -> Result<(), String> {
        self.persist_metadata_with_lock(None)
    }

    fn persist_metadata_with_lock(&self, plugin_lock: Option<String>) -> Result<(), String> {
        if self.read_only {
            return Err("Workspace opened read-only; cannot persist metadata".into());
        }
        let _persist_guard =
            ket_core::startup_profile_guard("workspace.persist", || "part=metadata".to_owned());
        let ket_dir = self.store_root.join(".ket");
        let mut public_keys = BTreeMap::new();
        for (aid, kp) in &self.keys.keys {
            public_keys.insert(aid.clone(), kp.public_key_b64.clone());
        }
        let webhook_urls = self
            .webhook_urls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let mut cfg = PersistedKetConfig {
            remotes: self.remotes.clone(),
            superposition: self.superposition_policy.clone(),
            require_explicit_goals: self.require_explicit_goals,
            version: 1,
            domain: "ket.local".to_string(),
            policies: self.policies.clone(),
            public_keys,
            human_actors: self.human_actors.clone(),
            access: self.access.clone(),
            trusted_ca_keys: self
                .trusted_cas
                .iter()
                .map(|(id, k)| (id.clone(), k.public_key_b64.clone()))
                .collect(),
            revoked_cert_ids: self.revoked_cert_ids.clone(),
            signed_crls: self.signed_crls.clone(),
            release_trust_roots: self.release_trust_roots.clone(),
            webhook_urls: webhook_urls.clone(),
            tracks: self.tracks_config.clone(),
            tests: self.tests.clone(),
            deps: self.deps.config.clone(),
            key_id: self.key_id.clone(),
            policy_model_version: 1,
            external_plugins: self.external_plugins.clone(),
            git_export: self.git_export_policy.clone(),
            formatters: self.registry.formatters.clone(),
            canonical_projection: self.canonical_projection.clone(),
            format_activation: self.format_activation.clone(),
            trust_anchor_mac: None,
        };
        let mut track_state = self.tracks.export_persisted_state();
        track_state
            .excised_patch_ids
            .clone_from(&self.excised_patch_ids);
        if !track_state.patch_catalog.is_empty() && self.audit_entry_count() > 0 {
            let mut committed_ids: BTreeSet<String> = BTreeSet::new();
            if self.has_v2_audit_entries() {
                for entry in &self.mixed_audit_entries {
                    committed_ids.extend(entry.patch_ids());
                }
            } else if self.log.entries.prefix_len() == 0 {
                for entry in self.log.entries.suffix() {
                    committed_ids.insert(entry.patch.id.clone());
                }
            } else if !self.repo.frontier_tips.is_empty() {
                for tips in self.repo.frontier_tips.values() {
                    for pid in tips {
                        committed_ids.insert(pid.clone());
                    }
                }
                for pid in &self.excised_patch_ids {
                    committed_ids.insert(pid.clone());
                }
                for entry in self.log.entries.suffix() {
                    committed_ids.insert(entry.patch.id.clone());
                }
            } else {
                for entry in self.log.entries.try_as_slice()? {
                    committed_ids.insert(entry.patch.id.clone());
                }
            }
            track_state
                .patch_catalog
                .retain(|id, _| !committed_ids.contains(id));
        }
        let log_tip = self.audit_tip_hash();
        let log_count = self.audit_entry_count();
        let mut state = WorkspaceState {
            track: track_state,
            patch_counter: self.patch_counter,
            log_entry_count: log_count,
            log_tip: Some(log_tip.clone()),
            frontier_tips: self.repo.frontier_tips.clone(),
            finality: self.finality.clone(),
            pending: self.repo.pending_patches.clone(),
            pending_certs: self.pending_certs.clone(),
            pending_cosigner_certs: self.pending_cosigner_certs.clone(),
            pending_change_sets: self.pending_change_sets.clone(),
            superposition_change_sets: self.superposition_change_sets.clone(),
            quarantined_patches: self.quarantined_patches.clone(),
            restrictions: self.restrictions.clone(),
            superpositions: self.repo.active_superpositions.clone(),
            conflicts: self.repo.active_causal_conflicts.clone(),
            proposal_journal: self.proposal_journal.clone(),
            goals: self.goals.clone(),
            consumed_action_nonces: self.consumed_action_nonces.clone(),
            excision_records: self.excision_records.clone(),
            releases: self.releases.clone(),
            remote_sync_anchors: self.remote_sync_anchors.clone(),
            format_activation: self.format_activation.clone(),
            trust_anchor_mac: None,
        };
        if let Some(trust_key) = identity::load_trust_anchor_key(
            &self.store_root,
            self.key_id.as_deref(),
            self.key_home_override.as_deref(),
        )? {
            let cfg_mac = identity::compute_config_trust_anchor_mac(&trust_key, &cfg)?;
            let state_mac =
                identity::compute_state_trust_anchor_mac(&trust_key, &cfg_mac, &state)?;
            cfg.trust_anchor_mac = Some(cfg_mac);
            state.trust_anchor_mac = Some(state_mac);
        } else if !cfg.remotes.is_empty() {
            return Err("Cannot persist remotes without the workspace trust key".into());
        }

        let log_path = ket_dir.join("log.jsonl");
        let existing_log_len = fs::metadata(&log_path).ok().map(|m| m.len());
        let (log_update, next_log_state) = {
            let prev = self.log_append_state.borrow().clone();
            let can_append = prev.as_ref().is_some_and(|st| {
                let disk_matches = match existing_log_len {
                    Some(disk_len) => disk_len == st.byte_len,
                    None => st.byte_len == 0,
                };
                disk_matches
                    && log_count >= st.entry_count
                    && self
                        .audit_entry_hash_at(st.entry_count)
                        .ok()
                        .flatten()
                        .as_deref()
                        == st.tip_hash.as_deref()
            });
            if can_append {
                let st = prev.unwrap();
                let mut suffix = String::new();
                if self.has_v2_audit_entries() {
                    let mut indices = self.writer_patch_indices.borrow_mut();
                    for entry in &self.mixed_audit_entries[st.entry_count..] {
                        for pid in entry.patch_ids() {
                            indices.insert(pid, entry.index());
                        }
                        suffix.push_str(&entry.encode_jsonl_line()?);
                        suffix.push('\n');
                    }
                } else {
                    let new_entries = self.log.entries_from(st.entry_count)?;
                    let mut indices = self.writer_patch_indices.borrow_mut();
                    for entry in new_entries {
                        indices.insert(entry.patch.id.clone(), entry.index);
                        suffix.push_str(&schema::encode(entry)?);
                        suffix.push('\n');
                    }
                }
                let next_st = st.advanced(log_count, &suffix, Some(log_tip.clone()));
                (
                    JournalFileUpdate::Append {
                        prev_len: st.byte_len,
                        prev_sha512: st.sha512_hex,
                        new_sha512: Some(next_st.sha512_hex.clone()),
                        appended_suffix: suffix,
                    },
                    next_st,
                )
            } else {
                let tail_log = if self.has_v2_audit_entries() {
                    let mut out = String::new();
                    let mut indices = self.writer_patch_indices.borrow_mut();
                    for entry in &self.mixed_audit_entries[self.mixed_sealed_len..] {
                        for pid in entry.patch_ids() {
                            indices.insert(pid, entry.index());
                        }
                        out.push_str(&entry.encode_jsonl_line()?);
                        out.push('\n');
                    }
                    out
                } else {
                    let tail = self.log.encode_tail()?;
                    let mut indices = self.writer_patch_indices.borrow_mut();
                    for entry in self.log.entries.suffix() {
                        indices.insert(entry.patch.id.clone(), entry.index);
                    }
                    tail
                };
                let next_st = AppendFileState::from_bytes(
                    log_count,
                    tail_log.as_bytes(),
                    Some(log_tip.clone()),
                );
                (JournalFileUpdate::Replace(tail_log), next_st)
            }
        };

        let metrics_path = ket_dir.join("metrics.jsonl");
        let existing_metrics_len = fs::metadata(&metrics_path).ok().map(|m| m.len());
        let max_metrics_events = self.max_metrics_events.max(1);
        let max_metrics_bytes = self.max_metrics_bytes.max(128);
        let redaction = self.redaction_snapshot();
        let (metrics_update, next_metrics_state) = {
            let prev = self.metrics_append_state.borrow().clone();
            let can_append = prev.as_ref().is_some_and(|st| {
                let disk_matches = match existing_metrics_len {
                    Some(disk_len) => disk_len == st.byte_len,
                    None => st.byte_len == 0,
                };
                disk_matches
                    && self.metrics.events.len() >= st.entry_count
                    && self.metrics.events.len() <= max_metrics_events
            });
            if can_append {
                let st = prev.unwrap();
                let mut suffix = String::new();
                for ev in &self.metrics.events[st.entry_count..] {
                    let sanitized = redaction.redact_metric_event(ev);
                    suffix.push_str(&schema::encode(&sanitized)?);
                    suffix.push('\n');
                }
                let projected_len = st.byte_len.saturating_add(suffix.len() as u64);
                if projected_len <= max_metrics_bytes as u64 {
                    let next_st = st.advanced(self.metrics.events.len(), &suffix, None);
                    (
                        JournalFileUpdate::Append {
                            prev_len: st.byte_len,
                            prev_sha512: st.sha512_hex,
                            new_sha512: Some(next_st.sha512_hex.clone()),
                            appended_suffix: suffix,
                        },
                        next_st,
                    )
                } else {
                    let (bounded_text, kept_count) = Self::encode_bounded_metrics(
                        &self.metrics.events,
                        max_metrics_events,
                        max_metrics_bytes,
                        &redaction,
                    )?;
                    let next_st = AppendFileState::from_bytes(
                        kept_count,
                        bounded_text.as_bytes(),
                        None,
                    );
                    (JournalFileUpdate::Replace(bounded_text), next_st)
                }
            } else {
                let (bounded_text, kept_count) = Self::encode_bounded_metrics(
                    &self.metrics.events,
                    max_metrics_events,
                    max_metrics_bytes,
                    &redaction,
                )?;
                let next_st =
                    AppendFileState::from_bytes(kept_count, bounded_text.as_bytes(), None);
                (JournalFileUpdate::Replace(bounded_text), next_st)
            }
        };

        let migrations_path = ket_dir.join("migrations.json");
        let migrations_encoded =
            if !self.migrations.nodes.is_empty() || migrations_path.exists() {
                Some(schema::encode(&self.migrations)?)
            } else {
                None
            };

        let staged_events = self
            .staged_webhook_events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let escalations: Vec<_> = self
            .repo
            .active_superpositions
            .iter()
            .filter(|s| {
                self.staged_escalations.borrow().contains(&s.node_id)
                    && s.resolution.as_ref().is_some_and(|r| r.escalated)
            })
            .filter_map(|s| self.escalation_bundle(s))
            .collect();
        let staged_outbox = stage_outbox_for_transaction(
            &ket_dir,
            &staged_events,
            &webhook_urls,
            &escalations,
            &self.superposition_policy.webhook_urls,
            &self.webhook_config,
            &redaction,
        )?;
        let (outbox_lock, webhook_outbox_encoded, added_outbox_entries) = match staged_outbox {
            Some((lock, encoded, added)) => (Some(lock), Some(encoded), added),
            None => (None, None, 0),
        };

        let sealed_opt_for_index = if self.has_v2_audit_entries() && self.audit_sealed_len() > 0 {
            crate::log_pack::open_optional_audit_log_pack(&ket_dir)?
        } else {
            None
        };

        let tx = Transaction {
            plugin_lock,
            config: schema::encode(&cfg)?,
            state: schema::encode(&state)?,
            log: log_update,
            metrics: metrics_update,
            migrations: migrations_encoded,
            webhook_outbox: webhook_outbox_encoded,
        };
        tx.commit(&ket_dir)?;
        if self.audit_sealed_len() == 0 {
            let pack_path = crate::log_pack::log_pack_path(&ket_dir);
            if pack_path.exists() {
                let _ = fs::remove_file(&pack_path);
                let _ = ket_crypto::persistence::sync_directory(&ket_dir);
            }
            self.sealed_log_sha512.replace(None);
        }
        if self.has_v2_audit_entries() {
            let idx = crate::change_set_index::ChangeSetIndex::rebuild_from_entries(
                &self.mixed_audit_entries,
                sealed_opt_for_index.as_ref(),
            );
            idx.save(&self.store_root)?;
        }
        drop(outbox_lock);
        self.clear_staged_webhooks();

        let log_rev = file_tail_fingerprint(&log_path)?;
        let log_pack_rev = file_tail_fingerprint(&crate::log_pack::log_pack_path(&ket_dir))?;
        let metrics_rev = file_tail_fingerprint(&metrics_path)?;
        let mig_digest = tx.migrations.as_deref().map(|s| bytes_digest(s.as_bytes()));
        self.disk_revision.set(Some(combine_revision(&[
            Some(bytes_digest(tx.config.as_bytes())),
            log_rev,
            log_pack_rev,
            Some(bytes_digest(tx.state.as_bytes())),
            metrics_rev,
            mig_digest,
        ])));
        self.last_persisted_log.replace(Some(PersistedLogDigest {
            entry_count: next_log_state.entry_count,
            byte_len: usize::try_from(next_log_state.byte_len).unwrap_or(usize::MAX),
            raw_sha512: next_log_state.sha512_hex.clone(),
            tip_hash: log_tip,
        }));
        self.log_append_state.replace(Some(next_log_state));
        self.metrics_append_state.replace(Some(next_metrics_state));
        self.persisted_actors
            .replace(cfg.public_keys.into_keys().collect());
        self.staged_escalations.borrow_mut().clear();
        if added_outbox_entries > 0 && self.webhook_auto_dispatch {
            spawn_outbox_flush(
                ket_dir,
                self.webhook_secrets.clone(),
                self.webhook_config.clone(),
                self.redaction.clone(),
            );
        }
        Ok(())
    }

    fn encode_bounded_metrics(
        events: &[ket_core::MetricEvent],
        max_events: usize,
        max_bytes: usize,
        redaction: &RedactionRegistry,
    ) -> Result<(String, usize), String> {
        if events.is_empty() {
            return Ok((String::new(), 0));
        }
        let mut lines = Vec::with_capacity(events.len());
        let mut total_bytes = 0usize;
        for ev in events {
            let sanitized = redaction.redact_metric_event(ev);
            let mut line = schema::encode(&sanitized)?;
            line.push('\n');
            total_bytes = total_bytes.saturating_add(line.len());
            lines.push(line);
        }
        let start = if lines.len() <= max_events && total_bytes <= max_bytes {
            0
        } else {
            let target_events = if max_events <= 2 {
                max_events
            } else {
                (max_events * 3 / 4).max(1)
            };
            let target_bytes = (max_bytes * 3 / 4).max(128);
            let mut idx = lines.len().saturating_sub(1);
            let mut kept_bytes = lines[idx].len();
            let mut kept_count = 1usize;
            while idx > 0 && kept_count < target_events {
                let next_len = lines[idx - 1].len();
                if kept_bytes.saturating_add(next_len) > target_bytes {
                    break;
                }
                idx -= 1;
                kept_bytes = kept_bytes.saturating_add(next_len);
                kept_count += 1;
            }
            idx
        };
        let mut out = String::new();
        for line in &lines[start..] {
            out.push_str(line);
        }
        Ok((out, lines.len() - start))
    }

    fn persist_checkpoint(&self) -> Result<(), String> {
        let _persist_guard =
            ket_core::startup_profile_guard("workspace.persist", || "part=checkpoint".to_owned());
        let count = self.audit_entry_count();
        let history_hash = self.history_hash(count);
        let sealed_count = self.audit_sealed_len().min(count);
        let sealed_sha512 = if sealed_count > 0 {
            self.sealed_log_sha512.borrow().clone()
        } else {
            None
        };
        let prefix_cache = if count > 0 && !self.has_v2_audit_entries() {
            let tip_hash = self.log.tip_hash();
            let cached = self.last_persisted_log.borrow().clone().filter(|d| {
                d.entry_count == count
                    && d.tip_hash == tip_hash
                    && (d.byte_len > 0 || sealed_count > 0)
            });
            let (byte_len, raw_sha512) = if let Some(d) = cached {
                (d.byte_len, d.raw_sha512)
            } else if let Some((len, digest)) = file_digest(&self.log.path)? {
                (len, hex::encode(digest))
            } else if sealed_count > 0 {
                (0, hex::encode(Sha512::digest([])))
            } else {
                (0, String::new())
            };
            (byte_len > 0 || sealed_count > 0).then(|| {
                let mut indices = self.writer_patch_indices.borrow_mut();
                for entry in self.log.entries.suffix() {
                    indices.insert(entry.patch.id.clone(), entry.index);
                }
                CheckpointPrefixCache::from_state_with_indices(
                    self.repo.frontier_id(),
                    self.repo.frontier_index,
                    self.repo.graph.merkle_root_hex(),
                    count,
                    sealed_count,
                    sealed_sha512,
                    byte_len,
                    raw_sha512,
                    tip_hash,
                    history_hash.clone(),
                    &self.repo.dag,
                    &self.repo.last_writer_by_node,
                    &self.repo.registered_witnesses,
                    |pid| indices.get(pid).copied(),
                )
            })
        } else {
            None
        };
        let frontier_id = self.repo.frontier_id();
        let prev_state = self.last_checkpoint.borrow().clone();
        let (mut pinned_frontiers, _) =
            crate::gc::load_pinned_release_frontiers(&self.store_root).unwrap_or_default();
        for release in self.releases.values() {
            pinned_frontiers.insert(release.proof.attestation.manifest.frontier_id.clone());
            if let Some((_, fid)) = release
                .proof
                .attestation
                .manifest
                .frontier_id
                .rsplit_once('@')
            {
                pinned_frontiers.insert(fid.to_string());
            }
        }
        let prev_ref = prev_state
            .as_ref()
            .map(|s| (s.label.as_str(), &s.checkpoint));
        let base_holder: Option<(SemanticGraph, String)> = match prev_state.as_ref() {
            Some(prev) => match prev.checkpoint.base_checkpoint.as_deref() {
                Some("genesis") => Some((self.genesis_graph.clone(), "genesis".to_string())),
                Some(other_base) => self
                    .object_store
                    .load_checkpoint_meta(other_base)
                    .ok()
                    .flatten()
                    .and_then(|cp| {
                        self.object_store
                            .hydrate_graph_named(other_base, &cp)
                            .ok()
                    })
                    .map(|g| (g, other_base.to_string())),
                None => Some((prev.graph.clone(), prev.label.clone())),
            },
            None => Some((self.genesis_graph.clone(), "genesis".to_string())),
        };
        let base_ref = base_holder
            .as_ref()
            .map(|(g, label)| (g, label.as_str()));
        let (_, written_cp) = self.object_store.write_checkpoint_cumulative_delta_locked(
            &frontier_id,
            self.repo.frontier_index,
            count,
            &self.repo.graph,
            Some(history_hash),
            prefix_cache.as_ref(),
            base_ref,
            prev_ref,
            &pinned_frontiers,
        )?;
        self.last_checkpoint.replace(Some(LastCheckpointState::new(
            self.repo.graph.clone(),
            frontier_id,
            written_cp,
        )));
        witness_index::sync_loaded_index_on_checkpoint(
            &mut self.cached_discovered_witnesses.borrow_mut(),
            &self.store_root,
            &self.registry,
            &self.repo.graph,
        );
        Ok(())
    }

    fn apply_persisted_config(&mut self, cfg: PersistedKetConfig) -> Result<(), String> {
        self.remotes = cfg.remotes;
        self.key_id = cfg.key_id;
        self.persisted_actors.replace(cfg.public_keys.keys().cloned().collect());
        self.access = cfg.access;
        self.revoked_cert_ids = cfg.revoked_cert_ids;
        self.signed_crls = cfg.signed_crls;
        self.release_trust_roots = cfg.release_trust_roots;
        for (id, public_key_b64) in cfg.trusted_ca_keys {
            self.trusted_cas.insert(id.clone(), ActorKeyPair {
                actor_id: id, algorithm: "ML-DSA-87".into(), public_key_b64, private_key_b64: None,
            });
        }
        for (aid, pol) in cfg.policies {
            self.policies.insert(aid, pol);
        }
        for (aid, pk) in cfg.public_keys {
            if self.keys.get(&aid).is_none() {
                self.keys.register_public_key(&aid, &pk);
            }
        }
        for ha in cfg.human_actors {
            self.human_actors.insert(ha.clone());
            if cfg.policy_model_version == 0 {
                if let Some(pol) = self.policies.get_mut(&ha) {
                    pol.grant_operator_capabilities();
                }
            }
        }
        if cfg.policy_model_version == 0 {
            for pol in self.policies.values_mut() {
                pol.can_land_lens = true;
            }
        }
        *self
            .webhook_urls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = cfg.webhook_urls;
        if let Some(ref track_cfg) = cfg.tracks {
            self.tracks.apply_config(track_cfg)?;
        }
        self.superposition_policy = cfg.superposition;
        self.require_explicit_goals = cfg.require_explicit_goals;
        self.tracks_config = cfg.tracks;
        self.tests = cfg.tests;
        self.deps.config = cfg.deps;
        self.deps.reset_host_cache();
        self.external_plugins = cfg.external_plugins;
        self.git_export_policy = cfg.git_export;
        if let Some(ref canonical) = cfg.canonical_projection {
            canonical.validate()?;
        }
        self.canonical_projection = cfg.canonical_projection;
        if let Some(act) = cfg.format_activation {
            self.format_activation = Some(act);
        }
        Ok(())
    }

    fn apply_persisted_state(&mut self, st: WorkspaceState) -> Result<(), String> {
        if let Some(tip) = st.log_tip {
            let Some(actual) = self.audit_entry_hash_at(st.log_entry_count)? else {
                return Err("Workspace state is ahead of log.jsonl: possible audit log truncation".into());
            };
            if actual != tip {
                return Err("Workspace state and log.jsonl history disagree".into());
            }
        }
        if let Some(act) = st.format_activation {
            if let Some(ref existing) = self.format_activation {
                if existing != &act {
                    return Err("config.json and state.json formatActivation disagree".into());
                }
            }
            self.format_activation = Some(act);
        }
        self.excised_patch_ids.clone_from(&st.track.excised_patch_ids);
        self.pending_change_sets = st.pending_change_sets;
        self.superposition_change_sets = st.superposition_change_sets;
        self.excision_records = st.excision_records;
        self.releases = st.releases;
        self.remote_sync_anchors = st.remote_sync_anchors;
        self.tracks.restore_persisted_state(st.track);
        if self.has_v2_audit_entries() {
            for entry in &self.mixed_audit_entries {
                for patch in entry.causal_patches() {
                    self.tracks
                        .patch_catalog
                        .entry(patch.id.clone())
                        .or_insert(patch);
                }
            }
            self.patch_catalog_needs_log_hydration.set(false);
        } else if !self.log.entries.is_empty() {
            if self.log.entries.prefix_len() == 0 {
                for entry in self.log.entries.suffix() {
                    self.tracks
                        .patch_catalog
                        .entry(entry.patch.id.clone())
                        .or_insert_with(|| entry.patch.clone());
                }
                self.patch_catalog_needs_log_hydration.set(false);
            } else {
                for entry in self.log.entries.suffix() {
                    self.tracks
                        .patch_catalog
                        .entry(entry.patch.id.clone())
                        .or_insert_with(|| entry.patch.clone());
                }
                let ket_dir = self.store_root.join(".ket");
                self.tracks.set_lazy_patch_loader(Some(Arc::new(move || {
                    let entries = crate::log_pack::read_combined_log_entries_readonly(&ket_dir)?;
                    let mut map = BTreeMap::new();
                    for entry in entries {
                        map.entry(entry.patch.id.clone()).or_insert(entry.patch);
                    }
                    Ok(map)
                })));
                self.patch_catalog_needs_log_hydration.set(true);
            }
        }
        self.finality = st.finality;
        self.patch_counter = st.patch_counter;
        self.repo.frontier_tips.extend(st.frontier_tips);
        self.repo.pending_patches = st.pending;
        self.pending_certs = st.pending_certs;
        self.pending_cosigner_certs = st.pending_cosigner_certs;
        self.quarantined_patches = st.quarantined_patches;
        self.restrictions = st.restrictions;
        self.repo.active_superpositions = st.superpositions;
        self.repo.active_causal_conflicts = st.conflicts;
        self.proposal_journal = st.proposal_journal;
        self.goals = st.goals;
        self.consumed_action_nonces = st.consumed_action_nonces;
        if self.patch_catalog_needs_log_hydration.get()
            && (!self.tracks.proposals.is_empty()
                || !self.goals.is_empty()
                || !self.repo.active_superpositions.is_empty())
        {
            self.ensure_patch_catalog_hydrated()?;
        }
        Ok(())
    }

    /// Populate committed audit log entries into `self.tracks.patch_catalog` on demand
    /// when `state.json` omitted committed patches and startup used the lazy verified prefix.
    pub fn ensure_patch_catalog_hydrated(&mut self) -> Result<(), String> {
        if !self.patch_catalog_needs_log_hydration.get() {
            return Ok(());
        }
        for entry in self.log.entries.try_as_slice()? {
            self.tracks
                .patch_catalog
                .entry(entry.patch.id.clone())
                .or_insert_with(|| entry.patch.clone());
        }
        self.tracks.set_lazy_patch_loader(None);
        self.patch_catalog_needs_log_hydration.set(false);
        Ok(())
    }

    pub(crate) fn install_synced_history(&mut self, log: PatchLogStore, repo: KetRepo) {
        self.patch_counter = self.patch_counter.max(log.entries.len());
        self.last_persisted_log.replace(None);
        self.log_append_state.replace(None);
        self.sealed_log_sha512.replace(None);
        let mut indices = BTreeMap::new();
        if let Ok(entries) = log.entries.try_as_slice() {
            for entry in entries {
                indices.insert(entry.patch.id.clone(), entry.index);
            }
        }
        self.writer_patch_indices.replace(indices);
        self.tracks.set_lazy_patch_loader(None);
        self.patch_catalog_needs_log_hydration.set(false);
        self.mixed_audit_entries.clear();
        self.mixed_sealed_len = 0;
        self.log = log;
        let old = std::mem::replace(&mut self.repo, repo);
        self.refresh_ownership(Some(&old.active_superpositions), true);
    }

    pub(crate) fn install_synced_mixed_history(
        &mut self,
        entries: Vec<ket_crypto::change_set::AuditLogEntry>,
        format_activation: Option<ket_crypto::change_set::FormatActivationRecord>,
        repo: KetRepo,
    ) -> Result<(), String> {
        let total_patches: usize = entries
            .iter()
            .map(ket_crypto::change_set::AuditLogEntry::member_count)
            .sum();
        self.patch_counter = self.patch_counter.max(total_patches);
        self.last_persisted_log.replace(None);
        self.log_append_state.replace(None);
        self.sealed_log_sha512.replace(None);

        let mut indices = BTreeMap::new();
        for entry in &entries {
            for pid in entry.patch_ids() {
                indices.insert(pid, entry.index());
            }
            for patch in entry.causal_patches() {
                if !self.excised_patch_ids.contains(&patch.id) {
                    self.finality.settle_with_reason(
                        &patch.id,
                        "Verified signed change-set history synced from authenticated remote",
                    );
                }
            }
        }
        self.writer_patch_indices.replace(indices);
        self.tracks.set_lazy_patch_loader(None);
        self.patch_catalog_needs_log_hydration.set(false);

        let has_shredded = entries
            .iter()
            .any(ket_crypto::change_set::AuditLogEntry::is_shredded);
        let ket_dir = self.store_root.join(".ket");
        let pack_path = crate::log_pack::log_pack_path(&ket_dir);
        let sealed_opt = if has_shredded {
            let _ = crate::log_pack_v2::write_log_pack_v2(&pack_path, &entries)?;
            self.mixed_sealed_len = entries.len();
            crate::log_pack::open_optional_audit_log_pack(&ket_dir)?
        } else {
            if pack_path.exists() {
                fs::remove_file(&pack_path).map_err(|e| e.to_string())?;
            }
            self.mixed_sealed_len = 0;
            None
        };

        self.change_set_index =
            crate::change_set_index::ChangeSetIndex::rebuild_from_entries(&entries, sealed_opt.as_ref());
        self.change_set_index.save(&self.store_root)?;
        let replay_guard = ket_crypto::change_set::ChangeSetReplayGuard::default();
        for entry in &entries {
            match entry {
                ket_crypto::change_set::AuditLogEntry::V1(v1) => {
                    replay_guard.seed_committed_patch_ids(std::iter::once(v1.patch.id.clone()));
                }
                ket_crypto::change_set::AuditLogEntry::V2(v2) => {
                    let member_ids: Vec<PatchId> =
                        v2.members.iter().map(|m| m.patch_id.clone()).collect();
                    let op_id = v2
                        .envelope
                        .header
                        .metadata
                        .get("operationId")
                        .map(String::as_str);
                    replay_guard.record_committed_landing(
                        &v2.envelope.change_set_id,
                        &v2.envelope.header.author,
                        op_id,
                        &member_ids,
                    );
                }
                ket_crypto::change_set::AuditLogEntry::V2Shredded(s) => {
                    let member_ids: Vec<PatchId> = s
                        .retained_members
                        .iter()
                        .map(|(_, m)| m.patch_id.clone())
                        .collect();
                    let op_id = s
                        .envelope
                        .header
                        .metadata
                        .get("operationId")
                        .map(String::as_str);
                    replay_guard.record_committed_landing(
                        &s.envelope.change_set_id,
                        &s.envelope.header.author,
                        op_id,
                        &member_ids,
                    );
                }
            }
        }
        self.change_set_replay_guard = replay_guard;
        self.mixed_audit_entries = entries;
        if let Some(act) = format_activation {
            self.format_activation = Some(act);
        }
        let old = std::mem::replace(&mut self.repo, repo);
        self.refresh_ownership(Some(&old.active_superpositions), true);
        Ok(())
    }

    pub(crate) const fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub(crate) fn has_consumed_action_nonce(&self, nonce: &str) -> bool {
        self.consumed_action_nonces
            .iter()
            .any(|rec| rec.nonce == nonce)
    }
}

pub(crate) struct CommitRollbackSnapshot {
    repo: KetRepo,
    track_state: PersistedTrackState,
    finality: FinalityController,
    mixed_audit_entries: Vec<ket_crypto::change_set::AuditLogEntry>,
    mixed_sealed_len: usize,
    change_set_index: crate::change_set_index::ChangeSetIndex,
    patch_counter: usize,
    format_activation: Option<ket_crypto::change_set::FormatActivationRecord>,
    consumed_action_nonces: Vec<ConsumedActionNonce>,
    writer_patch_indices: BTreeMap<PatchId, usize>,
    last_persisted_log: Option<PersistedLogDigest>,
    log_append_state: Option<AppendFileState>,
    sealed_log_sha512: Option<String>,
    patch_catalog_needs_log_hydration: bool,
}

impl KetWorkspaceServer {
    pub(crate) fn snapshot_for_commit_rollback(&self) -> CommitRollbackSnapshot {
        CommitRollbackSnapshot {
            repo: self.repo.clone(),
            track_state: self.tracks.export_persisted_state(),
            finality: self.finality.clone(),
            mixed_audit_entries: self.mixed_audit_entries.clone(),
            mixed_sealed_len: self.mixed_sealed_len,
            change_set_index: self.change_set_index.clone(),
            patch_counter: self.patch_counter,
            format_activation: self.format_activation.clone(),
            consumed_action_nonces: self.consumed_action_nonces.clone(),
            writer_patch_indices: self.writer_patch_indices.borrow().clone(),
            last_persisted_log: self.last_persisted_log.borrow().clone(),
            log_append_state: self.log_append_state.borrow().clone(),
            sealed_log_sha512: self.sealed_log_sha512.borrow().clone(),
            patch_catalog_needs_log_hydration: self.patch_catalog_needs_log_hydration.get(),
        }
    }

    pub(crate) fn restore_from_commit_rollback(&mut self, snap: CommitRollbackSnapshot) {
        self.repo = snap.repo;
        self.tracks.restore_persisted_state(snap.track_state);
        self.finality = snap.finality;
        self.mixed_audit_entries = snap.mixed_audit_entries;
        self.mixed_sealed_len = snap.mixed_sealed_len;
        self.change_set_index = snap.change_set_index;
        self.patch_counter = snap.patch_counter;
        self.format_activation = snap.format_activation;
        self.consumed_action_nonces = snap.consumed_action_nonces;
        self.writer_patch_indices
            .replace(snap.writer_patch_indices);
        self.last_persisted_log.replace(snap.last_persisted_log);
        self.log_append_state.replace(snap.log_append_state);
        self.sealed_log_sha512.replace(snap.sealed_log_sha512);
        self.patch_catalog_needs_log_hydration
            .set(snap.patch_catalog_needs_log_hydration);
        self.refresh_ownership(None, true);
    }

    pub(crate) fn refresh_disk_revision_after_commit(&self) {
        let ket_dir = self.store_root.join(".ket");
        self.disk_revision.set(revision(&ket_dir).ok());
    }
}

impl KetWorkspaceServer {

    pub(crate) fn refresh_after_compaction_locked(
        &mut self,
        lock: &WorkspaceLock,
    ) -> Result<(), String> {
        let ket_dir = self.store_root.join(".ket");
        let sealed_audit = crate::log_pack::open_optional_audit_log_pack(&ket_dir)?;
        let sealed_sha = sealed_audit
            .as_ref()
            .map(|p| p.file_sha512_hex().to_string());
        let log_path = ket_dir.join("log.jsonl");
        let is_v2 = self.has_v2_audit_entries()
            || sealed_audit
                .as_ref()
                .is_some_and(crate::log_pack::SealedAuditLog::is_ketl2);
        if is_v2 {
            let (sealed_opt, _tail, all_entries) =
                crate::log_pack::open_combined_audit_log_locked(&ket_dir, lock)?;
            let tip = ket_crypto::change_set::mixed_log_tip_hash(&all_entries);
            let entry_count = all_entries.len();
            let sealed_len = sealed_opt
                .as_ref()
                .map_or(0, crate::log_pack::SealedAuditLog::entry_count);
            let tracker = match file_sha512_state(&log_path)? {
                Some((byte_len, hasher)) => {
                    AppendFileState::from_hasher(entry_count, byte_len, hasher, Some(tip.clone()))
                }
                None => AppendFileState::from_bytes(entry_count, b"", Some(tip.clone())),
            };
            self.last_persisted_log.replace(
                (tracker.byte_len > 0 || sealed_len > 0).then(|| PersistedLogDigest {
                    entry_count: tracker.entry_count,
                    byte_len: usize::try_from(tracker.byte_len).unwrap_or(usize::MAX),
                    raw_sha512: tracker.sha512_hex.clone(),
                    tip_hash: tip,
                }),
            );
            self.change_set_index =
                crate::change_set_index::ChangeSetIndex::rebuild_from_entries(
                    &all_entries,
                    sealed_opt.as_ref(),
                );
            let _ = self.change_set_index.save(&self.store_root);
            self.mixed_audit_entries = all_entries;
            self.mixed_sealed_len = sealed_len;
            self.log_append_state.replace(Some(tracker));
            self.sealed_log_sha512.replace(sealed_sha);
            self.disk_revision.set(Some(revision(&ket_dir)?));
            return Ok(());
        }
        let log = crate::log_pack::open_combined_log_locked(&ket_dir, lock)?;
        let tip = log.tip_hash();
        let entry_count = log.entries.len();
        let tracker = match file_sha512_state(&log_path)? {
            Some((byte_len, hasher)) => {
                AppendFileState::from_hasher(entry_count, byte_len, hasher, Some(tip.clone()))
            }
            None => AppendFileState::from_bytes(entry_count, b"", Some(tip.clone())),
        };
        self.last_persisted_log.replace(
            (tracker.byte_len > 0 || log.sealed_len() > 0).then(|| PersistedLogDigest {
                entry_count: tracker.entry_count,
                byte_len: usize::try_from(tracker.byte_len).unwrap_or(usize::MAX),
                raw_sha512: tracker.sha512_hex.clone(),
                tip_hash: tip,
            }),
        );
        self.log_append_state.replace(Some(tracker));
        self.sealed_log_sha512.replace(sealed_sha);
        self.log = log;
        self.disk_revision.set(Some(revision(&ket_dir)?));
        Ok(())
    }

    pub(crate) fn allocate_next_patch_id(&mut self, actor_id: &str) -> String {
        loop {
            self.patch_counter += 1;
            let candidate = format!("p_{}_{}", self.patch_counter, actor_id);
            let exists_in_log = self.has_committed_patch(&candidate)
                || self.log.entries.iter().any(|e| e.patch.id == candidate);
            let exists_in_pending = self
                .repo
                .pending_patches
                .iter()
                .any(|p| p.id == candidate);
            let exists_in_landed = self
                .repo
                .landed_patches
                .iter()
                .any(|p| p.id == candidate);
            if !exists_in_log && !exists_in_pending && !exists_in_landed {
                return candidate;
            }
        }
    }

    pub(crate) fn solve_and_commit_rebased_patch(
        &mut self,
        patch: CausalPatch,
    ) -> Result<ket_core::SolveReport, String> {
        let patch_id = patch.id.clone();
        let default_track = self.default_landing_track();
        let target_track = patch
            .authorization
            .as_ref()
            .map_or_else(|| default_track.clone(), |a| a.target_track.clone());
        self.tracks.record_patch(patch.clone());
        self.repo.submit_patch(patch);
        let (report, _quarantined) = self.solve_and_commit_repo(
            &default_track,
            Some(patch_id.as_str()),
            Some(target_track.as_str()),
            true,
        )?;
        Ok(report)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_remote_sync_anchor(
        &mut self,
        remote_key: &str,
        audit: Vec<String>,
        excision_epoch: u64,
        latest: String,
        frontier: Option<FrontierId>,
        synced_at_unix: Option<u64>,
        protocol_version: Option<u32>,
        format_activation: Option<ket_crypto::change_set::FormatActivationRecord>,
    ) {
        self.remote_sync_anchors.insert(
            remote_key.to_string(),
            RemoteSyncAnchor {
                audit,
                excision_epoch,
                latest,
                frontier,
                synced_at_unix,
                protocol_version,
                format_activation,
            },
        );
    }

    pub(crate) fn check_remote_sync_anchor(
        &self,
        remote_key: &str,
        inventory: &crate::remote::SyncInventory,
    ) -> Result<(), String> {
        let Some(anchor) = self.remote_sync_anchors.get(remote_key) else {
            return Ok(());
        };
        if let Some(prev_ver) = anchor.protocol_version {
            if inventory.version < prev_ver {
                return Err(format!(
                    "PROTOCOL_DOWNGRADE_FORBIDDEN: remote sync protocol downgraded from v{prev_ver} to v{}",
                    inventory.version
                ));
            }
        }
        if let Some(ref prev_act) = anchor.format_activation {
            let Some(ref new_act) = inventory.format_activation else {
                return Err(
                    "PROTOCOL_DOWNGRADE_FORBIDDEN: remote inventory omitted previously anchored FormatActivationRecord"
                        .into(),
                );
            };
            if new_act.payload.min_write_protocol_version
                < prev_act.payload.min_write_protocol_version
                || new_act.payload.activation_log_index > prev_act.payload.activation_log_index
            {
                return Err(
                    "PROTOCOL_DOWNGRADE_FORBIDDEN: remote inventory weakened previously anchored FormatActivationRecord"
                        .into(),
                );
            }
        }
        let authorized_excision = inventory.excision_epoch > anchor.excision_epoch
            && inventory
                .excision_records
                .starts_with(&self.excision_records);
        if inventory.excision_epoch < anchor.excision_epoch {
            return Err("remote would roll back previously synced excision epoch".into());
        }
        if !inventory.audit.starts_with(&anchor.audit) {
            return Err("remote rewrote previously synced history without authorized excision".into());
        }
        if inventory.audit == anchor.audit
            && inventory.latest != anchor.latest
            && !authorized_excision
        {
            return Err("remote rewrote previously synced Frontier checkpoint without authorized excision".into());
        }
        Ok(())
    }

    /// Read-only variant of [`Self::ensure_frontier_snapshot`] for non-mutating dry checks.
    pub fn load_frontier_snapshot_readonly(
        &self,
        frontier: &str,
    ) -> Result<Option<SemanticGraph>, String> {
        if let Some(graph) = self.repo.graph_at_frontier(frontier) {
            return Ok(Some(graph.clone()));
        }
        if frontier == self.repo.frontier_id() {
            return Ok(Some(self.repo.graph.clone()));
        }
        let Some(target_idx) = frontier
            .strip_prefix('F')
            .and_then(|s| s.parse::<usize>().ok())
        else {
            return Ok(None);
        };
        if target_idx > self.repo.frontier_index {
            return Ok(None);
        }
        if target_idx == 0 {
            return Ok(Some(
                self.genesis_graph.clone().with_store_root(&self.store_root),
            ));
        }
        let owned_patches: Vec<CausalPatch> = if self.has_v2_audit_entries() {
            self.mixed_audit_entries
                .iter()
                .flat_map(ket_crypto::change_set::AuditLogEntry::causal_patches)
                .filter(|patch| !self.excised_patch_ids.contains(&patch.id))
                .collect()
        } else {
            self.log
                .entries_from(0)?
                .iter()
                .map(|entry| entry.patch.clone())
                .filter(|patch| !self.excised_patch_ids.contains(&patch.id))
                .collect()
        };
        let mut patches = owned_patches.iter().peekable();
        let mut graph = self.genesis_graph.clone().with_store_root(&self.store_root);
        for step in 1..=target_idx {
            let Some(first) = patches.peek() else {
                return Ok(None);
            };
            let next = format!("F{step}");
            let mut tips = self.repo.tip_patch_ids_at(&next);
            if tips.is_empty() {
                tips.push(first.id.clone());
            }
            let mut batch = Vec::with_capacity(tips.len());
            for id in &tips {
                let Some(patch) = patches.next().filter(|patch| &patch.id == id) else {
                    return Ok(None);
                };
                batch.push(patch.clone());
            }
            let (next_graph, _) =
                ket_lang::replay_frontier_batch_on_graph(&self.registry, &graph, &batch)?;
            graph = next_graph.with_store_root(&self.store_root);
        }
        Ok(Some(graph))
    }

    /// Return the active evictable workspace cache byte budgets.
    /// Return the resolved sandbox numeric ceilings enforced for workspace verification.
    pub const fn sandbox_caps(&self) -> EffectiveSandboxCaps {
        self.sandbox_caps
    }

    /// Update sandbox numeric ceilings, invalidating in-memory clean roots and updating
    /// verification cache policy keys immediately.
    pub fn set_sandbox_caps(&mut self, caps: EffectiveSandboxCaps) {
        if self.sandbox_caps != caps {
            self.sandbox_caps = caps;
            self.verification_cache
                .set_policy_salt(Some(caps.policy_fingerprint()));
            if let Ok(mut roots) = self.verified_clean_roots.write() {
                roots.clear();
            }
        }
    }

    /// Compute the exact [`SandboxPolicy`] that workspace verification uses for `(graph, patches)`.
    pub fn effective_sandbox_policy(
        &self,
        graph: &SemanticGraph,
        patches: &[CausalPatch],
    ) -> SandboxPolicy {
        compute_sandbox_policy(
            graph,
            patches,
            &self.policies,
            &self.pending_certs,
            None,
            self.unsafe_unsandboxed_witnesses,
            self.sandbox_caps,
        )
    }

    /// Record per-invocation CLI/service flag overrides for parity in config inspection.
    pub fn set_config_flag_overrides(
        &mut self,
        overrides: Vec<(String, String, ket_core::ConfigValue)>,
    ) {
        self.config_flag_overrides = overrides;
    }

    /// Inspect effective configuration settings for this workspace without exposing secrets or restricted paths.
    pub fn inspect_config(
        &self,
        action: &str,
        key: Option<&str>,
        scope_filter: Option<&str>,
        lens_dir: Option<&Path>,
    ) -> Result<Value, String> {
        config_inspect::inspect_config_json(
            &self.store_root,
            lens_dir,
            &self.config_flag_overrides,
            action,
            key,
            scope_filter,
        )
    }

    pub const fn cache_budgets(&self) -> ket_core::WorkspaceCacheBudgets {
        self.cache_budgets
    }

    /// Return the isolated per-workspace [`ket_core::WorkspaceCachePool`] shared by all
    /// in-memory evictable caches belonging to this workspace.
    pub fn cache_pool(&self) -> Arc<ket_core::WorkspaceCachePool> {
        Arc::clone(&self.cache_pool)
    }

    /// Return the active workspace cache sharing mode (`adaptive` vs `static`).
    pub fn cache_mode(&self) -> ket_core::WorkspaceCacheMode {
        self.cache_pool.mode()
    }

    /// Dynamically switch the workspace cache sharing mode (`adaptive` vs `static`) without
    /// changing configured budgets or explicit hard limits.
    pub fn set_cache_mode(&mut self, mode: ket_core::WorkspaceCacheMode) {
        self.set_cache_policy(ket_core::ResolvedWorkspaceCacheConfig {
            budgets: self.cache_budgets,
            hard_limits: self.cache_hard_limits,
            mode,
        });
    }

    /// Dynamically apply an explicit [`ket_core::ResolvedWorkspaceCacheConfig`] (budgets,
    /// per-cache hard limits, and adaptive-vs-static sharing mode) across all workspace caches.
    pub fn set_cache_policy(&mut self, config: ket_core::ResolvedWorkspaceCacheConfig) {
        self.cache_budgets = config.budgets;
        self.cache_hard_limits = config.hard_limits;
        self.cache_pool
            .reconfigure(config.budgets, config.hard_limits, config.mode);
        self.genesis_graph.attach_cache_pool(&self.cache_pool);
        self.repo.graph.attach_cache_pool(&self.cache_pool);
        for snap in self.repo.frontier_snapshots.values() {
            snap.attach_cache_pool(&self.cache_pool);
        }
        self.search_index.set_budgets(config.budgets);
        self.search_index.attach_cache_pool(&self.cache_pool);
        if let Some(ref witness_state) = *self.cached_discovered_witnesses.borrow() {
            witness_state.attach_cache_pool(&self.cache_pool);
        }
        self.object_store.attach_cache_pool(&self.cache_pool);
        let frontier_limit = self
            .cache_pool
            .slot_effective_limit(ket_core::CacheSlotId::FrontierSnapshots);
        self.frontier_snapshot_cache
            .borrow_mut()
            .set_max_bytes(frontier_limit);
        let mut vc_cfg = self.verification_cache.config();
        vc_cfg.max_bytes = config.budgets.verification_cache_bytes;
        self.verification_cache.set_config(vc_cfg);
        self.enforce_frontier_snapshot_budget();
    }

    /// Dynamically update evictable cache byte budgets across all measured workspace caches
    /// and immediately evict non-authoritative entries above the new limits.
    pub fn set_cache_budgets(&mut self, budgets: ket_core::WorkspaceCacheBudgets) {
        let hard_limits = ket_core::CacheHardLimits::inferred_from_budgets(&budgets);
        let mode = self.cache_pool.mode();
        self.set_cache_policy(ket_core::ResolvedWorkspaceCacheConfig {
            budgets,
            hard_limits,
            mode,
        });
    }

    /// Invalidate all non-authoritative evictable caches without touching authoritative or unsaved state.
    pub fn invalidate_evictable_caches(&mut self) {
        self.invalidate_relinked_tip();
        self.genesis_graph.invalidate_backing_caches();
        self.repo.graph.invalidate_backing_caches();
        self.search_index.invalidate();
        if let Some(ref witness_state) = *self.cached_discovered_witnesses.borrow() {
            witness_state.invalidate_caches();
        }
        self.object_store.invalidate_pack_catalog();
        self.verified_certs.clear();
        self.frontier_snapshot_cache.borrow_mut().invalidate_all();
        let pinned = self.pinned_frontier_ids();
        self.repo
            .frontier_snapshots
            .retain(|fid, _| pinned.contains(fid));
        self.sync_frontier_snapshot_pool_usage(&pinned);
    }

    fn pinned_frontier_ids(&self) -> BTreeSet<FrontierId> {
        let mut pinned = BTreeSet::new();
        pinned.insert("F0".to_string());
        pinned.insert(self.repo.frontier_id());
        for patch in &self.repo.pending_patches {
            pinned.insert(patch.base_frontier.clone());
        }
        for sup in &self.repo.active_superpositions {
            for variant in &sup.variants {
                if let Some(ref bf) = variant.base_frontier {
                    pinned.insert(bf.clone());
                }
            }
        }
        let persisted_entries = self
            .last_persisted_log
            .borrow()
            .as_ref()
            .map_or(0, |d| d.entry_count);
        if persisted_entries < self.log.entries.len() {
            for fid in self.repo.frontier_snapshots.keys() {
                pinned.insert(fid.clone());
            }
        }
        pinned
    }

    fn approx_frontier_snapshot_cost(graph: &SemanticGraph) -> usize {
        let (_, overlay_bytes) = graph.baseline_memory_bytes();
        (overlay_bytes as usize).max(1024)
    }

    fn sync_frontier_snapshot_pool_usage(&self, pinned: &BTreeSet<FrontierId>) {
        let pinned_bytes: usize = self
            .repo
            .frontier_snapshots
            .iter()
            .filter(|(fid, _)| pinned.contains(*fid))
            .map(|(_, g)| Self::approx_frontier_snapshot_cost(g))
            .fold(0usize, usize::saturating_add);
        let (resident_bytes, _, pinned_evicted_bytes, reloads, reload_us) =
            self.frontier_snapshot_cache.borrow_mut().live_accounting();
        self.cache_pool.report_external_slot_usage(
            ket_core::CacheSlotId::FrontierSnapshots,
            resident_bytes,
            pinned_bytes,
            pinned_evicted_bytes,
            reloads,
            reload_us,
        );
    }

    pub(crate) fn enforce_frontier_snapshot_budget(&mut self) {
        let pinned = self.pinned_frontier_ids();
        let evictable_keys: Vec<(FrontierId, usize)> = self
            .repo
            .frontier_snapshots
            .iter()
            .filter(|(fid, _)| !pinned.contains(*fid))
            .map(|(fid, g)| (fid.clone(), Self::approx_frontier_snapshot_cost(g)))
            .collect();
        for (fid, cost) in &evictable_keys {
            let already_tracked = self.frontier_snapshot_cache.borrow().contains_key(fid);
            if !already_tracked {
                let decision = self.cache_pool.prepare_slot_budget(
                    ket_core::CacheSlotId::FrontierSnapshots,
                    0,
                    *cost,
                    *cost as u64,
                    0,
                    0,
                );
                let mut tracker = self.frontier_snapshot_cache.borrow_mut();
                match decision {
                    ket_core::AdmissionDecision::OversizedBypass => {
                        tracker.record_oversized_bypass(&Arc::new(()), *cost);
                    }
                    ket_core::AdmissionDecision::PressureBypass => {
                        tracker.record_pressure_bypass(&Arc::new(()), *cost);
                    }
                    ket_core::AdmissionDecision::Admit { effective_limit } => {
                        tracker.set_max_bytes_limit_only(effective_limit);
                        tracker.insert(fid.clone(), Arc::new(()), *cost);
                    }
                }
            }
        }
        let slot_limit = self
            .cache_pool
            .slot_effective_limit(ket_core::CacheSlotId::FrontierSnapshots);
        self.frontier_snapshot_cache
            .borrow_mut()
            .set_max_bytes(slot_limit);
        let tracker = self.frontier_snapshot_cache.borrow();
        let mut to_remove = Vec::new();
        for fid in self.repo.frontier_snapshots.keys() {
            if !pinned.contains(fid) && !tracker.contains_key(fid) {
                to_remove.push(fid.clone());
            }
        }
        drop(tracker);
        for fid in to_remove {
            self.repo.frontier_snapshots.remove(&fid);
        }
        self.sync_frontier_snapshot_pool_usage(&pinned);
    }

    /// Compute complete baseline-vs-evictable-cache memory attribution for this workspace.
    ///
    /// Deduplicates shared `Arc` backing stores across `genesis_graph`, `repo.graph`, and
    /// retained frontier snapshots, and never exposes source content or keys.
    pub fn memory_attribution(&self) -> ket_core::WorkspaceMemoryReport {
        let mut seen_graph_backings = BTreeSet::new();
        let mut graph_dir_bytes = 0u64;
        let mut caches: Vec<ket_core::CacheMetricsSnapshot> = Vec::new();

        let mut collect_graph = |graph: &SemanticGraph| {
            if let Some((id, _)) = graph.backing_identity() {
                if seen_graph_backings.insert(id) {
                    graph_dir_bytes =
                        graph_dir_bytes.saturating_add(graph.baseline_memory_bytes().0);
                    caches.extend(graph.backing_cache_metrics());
                }
            }
        };
        collect_graph(&self.repo.graph);
        collect_graph(&self.genesis_graph);
        for snap in self.repo.frontier_snapshots.values() {
            collect_graph(snap);
        }
        if caches.is_empty() {
            caches.push(
                self.cache_pool
                    .placeholder_snapshot(ket_core::CacheSlotId::GraphNodes, 1),
            );
            caches.push(
                self.cache_pool
                    .placeholder_snapshot(ket_core::CacheSlotId::GraphKpackBlocks, 1),
            );
            caches.push(
                self.cache_pool
                    .placeholder_snapshot(ket_core::CacheSlotId::GraphMetaBlocks, 1),
            );
            caches.push(
                self.cache_pool
                    .placeholder_snapshot(ket_core::CacheSlotId::GraphIndexBlocks, 1),
            );
        }

        let (_, graph_overlay_bytes) = self.repo.graph.baseline_memory_bytes();
        let search_directory_bytes = self.search_index.directory_bytes();
        caches.extend(self.search_index.cache_metrics());

        let witness_directory_bytes =
            if let Some(ref witness_state) = *self.cached_discovered_witnesses.borrow() {
                caches.extend(witness_state.cache_metrics(&self.cache_budgets));
                witness_state.directory_bytes()
            } else {
                caches.push(
                    self.cache_pool
                        .placeholder_snapshot(ket_core::CacheSlotId::WitnessBlocks, 1),
                );
                caches.push(
                    self.cache_pool
                        .placeholder_snapshot(ket_core::CacheSlotId::WitnessSnapshots, 1),
                );
                0
            };

        caches.push(self.object_store.pack_catalog_cache_metrics());
        caches.push(
            self.frontier_snapshot_cache
                .borrow_mut()
                .snapshot("frontier_snapshots", 1),
        );
        caches.push(
            self.cache_pool
                .placeholder_snapshot(ket_core::CacheSlotId::SnapshotViews, 1),
        );
        caches.push(self.verified_certs.cache_metrics());

        let vc_stats = self.verification_cache.stats();
        let vc_cfg = self.verification_cache.config();
        let vc_total = vc_stats.hits.saturating_add(vc_stats.misses);
        caches.push(ket_core::CacheMetricsSnapshot {
            name: "verification_cache".into(),
            budget_bytes: vc_cfg.max_bytes,
            baseline_budget_bytes: vc_cfg.max_bytes,
            hard_limit_bytes: Some(vc_cfg.max_bytes),
            resident_bytes: vc_stats.stored_bytes,
            pinned_resident_bytes: 0,
            pinned_evicted_bytes: 0,
            effective_live_bytes: vc_stats.stored_bytes,
            entry_count: vc_stats.stored_entries,
            pinned_entry_count: 0,
            shared_holders: 1,
            hits: vc_stats.hits,
            misses: vc_stats.misses,
            hit_rate: if vc_total > 0 {
                vc_stats.hits as f64 / vc_total as f64
            } else {
                0.0
            },
            evictions: vc_stats.evictions,
            pinned_evictions: 0,
            oversized_bypasses: 0,
            over_budget_events: u64::from(vc_stats.stored_bytes > vc_cfg.max_bytes),
            is_over_budget: vc_stats.stored_bytes > vc_cfg.max_bytes,
            reloads: 0,
            reload_bytes: 0,
            reload_us_sum: 0,
            invalidations: 0,
            ..ket_core::CacheMetricsSnapshot::default()
        });

        self.cache_pool.enrich_snapshots(&mut caches);

        let audit_log_and_dag_bytes = (self.log.entries.suffix().len() as u64)
            .saturating_mul(1024)
            .saturating_add((self.repo.dag.parents_by_patch.len() as u64).saturating_mul(128))
            .saturating_add((self.repo.last_writer_by_node.len() as u64).saturating_mul(256))
            .saturating_add((self.writer_patch_indices.borrow().len() as u64).saturating_mul(96));
        let workspace_state_bytes = 4096u64
            .saturating_add((self.policies.len() as u64).saturating_mul(256))
            .saturating_add((self.repo.pending_patches.len() as u64).saturating_mul(1024))
            .saturating_add((self.repo.active_superpositions.len() as u64).saturating_mul(1024))
            .saturating_add((self.tracks.proposals.len() as u64).saturating_mul(512))
            .saturating_add((self.finality.records.len() as u64).saturating_mul(256))
            .saturating_add((self.metrics.events.len() as u64).saturating_mul(128))
            .saturating_add((self.narrative.entries.len() as u64).saturating_mul(192))
            .saturating_add((self.goals.len() as u64).saturating_mul(256));

        let baseline = ket_core::BaselineMemoryBreakdown {
            graph_backing_directory_bytes: graph_dir_bytes,
            graph_overlay_bytes,
            search_directory_bytes,
            witness_directory_bytes,
            audit_log_and_dag_bytes,
            workspace_state_bytes,
            total_baseline_bytes: 0,
        };
        ket_core::WorkspaceMemoryReport::build_with_pool(
            self.cache_budgets,
            self.cache_pool.summary(),
            baseline,
            caches,
        )
    }

    /// Return structural reasons why this workspace has unsaved state or active background
    /// persistence work and must not be unloaded or exited yet.
    pub fn pending_persistence_reasons(&self) -> Vec<&'static str> {
        let mut reasons = Vec::new();
        let unpersisted_log = match self.last_persisted_log.borrow().as_ref() {
            None => !self.log.entries.is_empty(),
            Some(persisted) => {
                persisted.entry_count != self.log.entries.len()
                    || persisted.tip_hash != self.log.tip_hash()
            }
        };
        if unpersisted_log {
            reasons.push("unpersisted_log");
        }
        let persisted_actors = self.persisted_actors.borrow();
        if self
            .keys
            .keys
            .keys()
            .any(|id| !persisted_actors.contains(id))
        {
            reasons.push("unpersisted_actors");
        }
        drop(persisted_actors);
        if !self
            .staged_webhook_events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
        {
            reasons.push("staged_webhooks");
        }
        if !self.staged_escalations.borrow().is_empty() {
            reasons.push("staged_escalations");
        }
        let ket_dir = self.store_root.join(".ket");
        if self.webhook_auto_dispatch
            && load_webhook_outbox(&ket_dir).is_ok_and(|ob| ob.pending_count() > 0)
        {
            reasons.push("webhook_outbox");
        }
        let has_pending_probes = (self.tests.has_local_landing_probes()
            && self.tests.require_trust().is_ok()
            && !self.unresolved_legacy_tentative_ids().is_empty())
            || probe_lock_held(&ket_dir);
        if has_pending_probes {
            reasons.push("background_probes");
        }
        if ket_dir.join("transaction.json").exists() {
            reasons.push("pending_transaction");
        }
        reasons
    }

    /// Capture lightweight runtime configuration needed to reopen this workspace safely on wake.
    pub fn capture_open_spec(&self) -> WorkspaceOpenSpec {
        WorkspaceOpenSpec {
            source_dir: self.source_dir.clone(),
            store_root: self.store_root.clone(),
            profile: self.profile,
            key_home_override: self.key_home_override.clone(),
            hosted_mode: self.hosted_mode,
            cache_budgets: self.cache_budgets,
            cache_hard_limits: self.cache_hard_limits,
            cache_mode: self.cache_pool.mode(),
            unsafe_unsandboxed_witnesses: self.unsafe_unsandboxed_witnesses,
            sandbox_caps: self.sandbox_caps,
            config_flag_overrides: self.config_flag_overrides.clone(),
            webhook_urls: self
                .webhook_urls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
            webhook_secrets: self
                .webhook_secrets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
            webhook_config: self.webhook_config.clone(),
            webhook_auto_dispatch: self.webhook_auto_dispatch,
            max_metrics_events: self.max_metrics_events,
            max_metrics_bytes: self.max_metrics_bytes,
            custom_verifier: self.custom_verifier.clone(),
            custom_verifier_fingerprint: self.custom_verifier_fingerprint.clone(),
            verification_cancel: self.verification_cancel.clone(),
        }
    }

    /// Re-apply captured runtime configuration after reopening a dormant workspace from disk.
    pub fn apply_open_spec(&mut self, spec: &WorkspaceOpenSpec) {
        if spec.hosted_mode {
            self.enter_hosted_mode();
        }
        self.unsafe_unsandboxed_witnesses = spec.unsafe_unsandboxed_witnesses;
        self.set_sandbox_caps(spec.sandbox_caps);
        self.config_flag_overrides
            .clone_from(&spec.config_flag_overrides);
        self.set_cache_policy(ket_core::ResolvedWorkspaceCacheConfig {
            budgets: spec.cache_budgets,
            hard_limits: spec.cache_hard_limits,
            mode: spec.cache_mode,
        });
        self.webhook_config = spec.webhook_config.clone();
        self.webhook_auto_dispatch = spec.webhook_auto_dispatch;
        self.max_metrics_events = spec.max_metrics_events;
        self.max_metrics_bytes = spec.max_metrics_bytes;
        for url in &spec.webhook_urls {
            self.add_proposal_webhook(url);
        }
        for (url, secret) in &spec.webhook_secrets {
            self.add_proposal_webhook_with_secret(url, secret);
        }
        self.custom_verifier.clone_from(&spec.custom_verifier);
        self.custom_verifier_fingerprint
            .clone_from(&spec.custom_verifier_fingerprint);
        self.verification_cancel
            .clone_from(&spec.verification_cancel);
    }

    /// Clear pooled warm verifiers and retire any idle language worker processes owned by
    /// this workspace.
    pub fn release_idle_resources(&self) -> usize {
        self.warm_verifiers.clear();
        self.registry.retire_idle_workers()
    }

    /// Clear pooled warm verifiers for this workspace and retire ONLY idle language workers
    /// scoped to `store_key` (plus any workspace-local plugin adapters), leaving sibling
    /// active repositories' warm workers undisturbed.
    pub fn release_store_idle_resources(&self, store_key: &str) -> usize {
        self.warm_verifiers.clear();
        ket_lang::retire_store_workers(store_key)
    }

    /// Purge any warm verification sessions associated with `actor_id` (used on revocation).
    pub fn release_actor_warm_verifiers(&self, actor_id: &str) -> usize {
        self.warm_verifiers.clear_for_actor(actor_id)
    }

    /// Ensure `frontier` is materialized in `self.repo.frontier_snapshots`, replaying from
    /// genesis through the signed audit log on demand when an intermediate snapshot was not
    /// cached at startup or was evicted under budget pressure.
    pub(crate) fn ensure_frontier_snapshot(
        &mut self,
        frontier: &str,
    ) -> Result<Option<SemanticGraph>, String> {
        if let Some(graph) = self.repo.graph_at_frontier(frontier) {
            let fid = frontier.to_string();
            if !self.pinned_frontier_ids().contains(&fid)
                && self.frontier_snapshot_cache.borrow_mut().get(&fid).is_some()
            {
                self.cache_pool
                    .record_hit_fast(ket_core::CacheSlotId::FrontierSnapshots);
            }
            return Ok(Some(graph.clone()));
        }
        if frontier == self.repo.frontier_id() {
            self.repo
                .frontier_snapshots
                .insert(frontier.to_string(), self.repo.graph.clone());
            return Ok(Some(self.repo.graph.clone()));
        }
        let Some(target_idx) = frontier
            .strip_prefix('F')
            .and_then(|s| s.parse::<usize>().ok())
        else {
            return Ok(None);
        };
        if target_idx > self.repo.frontier_index {
            return Ok(None);
        }
        if target_idx == 0 {
            let graph = self.genesis_graph.clone().with_store_root(&self.store_root);
            self.repo
                .frontier_snapshots
                .insert("F0".to_string(), graph.clone());
            return Ok(Some(graph));
        }
        let t0 = Instant::now();
        let owned_patches: Vec<CausalPatch> = if self.has_v2_audit_entries() {
            self.mixed_audit_entries
                .iter()
                .flat_map(ket_crypto::change_set::AuditLogEntry::causal_patches)
                .filter(|patch| !self.excised_patch_ids.contains(&patch.id))
                .collect()
        } else {
            self.log
                .entries_from(0)?
                .iter()
                .map(|entry| entry.patch.clone())
                .filter(|patch| !self.excised_patch_ids.contains(&patch.id))
                .collect()
        };
        let mut patches = owned_patches.iter().peekable();
        let mut graph = self.genesis_graph.clone().with_store_root(&self.store_root);
        for step in 1..=target_idx {
            let Some(first) = patches.peek() else {
                return Ok(None);
            };
            let next = format!("F{step}");
            let mut tips = self.repo.tip_patch_ids_at(&next);
            if tips.is_empty() {
                tips.push(first.id.clone());
            }
            let mut batch = Vec::with_capacity(tips.len());
            for id in &tips {
                let Some(patch) = patches.next().filter(|patch| &patch.id == id) else {
                    return Ok(None);
                };
                batch.push(patch.clone());
            }
            let (next_graph, _) =
                ket_lang::replay_frontier_batch_on_graph(&self.registry, &graph, &batch)?;
            graph = next_graph.with_store_root(&self.store_root);
            if step == target_idx {
                let elapsed_us = t0.elapsed().as_micros() as u64;
                let cost = Self::approx_frontier_snapshot_cost(&graph);
                let decision = self.cache_pool.prepare_slot_budget(
                    ket_core::CacheSlotId::FrontierSnapshots,
                    0,
                    cost,
                    cost as u64,
                    elapsed_us,
                    0,
                );
                let mut tracker = self.frontier_snapshot_cache.borrow_mut();
                tracker.record_miss(&next, cost as u64, elapsed_us);
                match decision {
                    ket_core::AdmissionDecision::OversizedBypass => {
                        tracker.record_oversized_bypass(&Arc::new(()), cost);
                    }
                    ket_core::AdmissionDecision::PressureBypass => {
                        tracker.record_pressure_bypass(&Arc::new(()), cost);
                    }
                    ket_core::AdmissionDecision::Admit { effective_limit } => {
                        tracker.set_max_bytes_limit_only(effective_limit);
                        tracker.insert(next.clone(), Arc::new(()), cost);
                    }
                }
                drop(tracker);
                self.repo.frontier_snapshots.insert(next, graph.clone());
            }
        }
        self.enforce_frontier_snapshot_budget();
        Ok(Some(graph))
    }

    /// Reconstruct each solver advance as a single frontier even if it contains
    /// several patches and the process died before publishing its checkpoint.
    fn replay_log_from(&mut self, start_index: usize) -> Result<(), String> {
        self.patch_counter = self.patch_counter.max(self.audit_entry_count());
        let owned_patches: Vec<CausalPatch> = if self.has_v2_audit_entries() {
            self.mixed_audit_entries
                .get(start_index..)
                .unwrap_or(&[])
                .iter()
                .flat_map(ket_crypto::change_set::AuditLogEntry::causal_patches)
                .filter(|patch| !self.excised_patch_ids.contains(&patch.id))
                .collect()
        } else {
            self.log
                .entries_from(start_index)?
                .iter()
                .map(|entry| entry.patch.clone())
                .filter(|patch| !self.excised_patch_ids.contains(&patch.id))
                .collect()
        };
        let mut patches = owned_patches.iter().peekable();
        while let Some(first) = patches.peek() {
            let base = self.repo.frontier_index;
            let next = format!("F{}", base + 1);
            let mut tips = self.repo.tip_patch_ids_at(&next);
            if tips.is_empty() {
                tips.push(first.id.clone());
            }
            let mut batch = Vec::with_capacity(tips.len());
            for id in &tips {
                let patch = patches
                    .next()
                    .filter(|patch| &patch.id == id)
                    .ok_or_else(|| format!("Mismatched log batch at {next}"))?;
                batch.push(patch.clone());
            }
            replay_frontier_batch_on_repo(&self.registry, &mut self.repo, &batch)?;
        }
        Ok(())
    }

    pub fn resolve_symbol_alias(&self, symbol: &str) -> Option<NodeId> {
        read::resolve_symbol_alias(&self.repo.graph, symbol)
    }

    pub fn get_tool_definitions(&self) -> Vec<Value> {
        mcp_tools::tool_definitions(self.profile)
    }

    /// Configure bounded eviction limits for authenticated read tracking.
    pub fn set_read_tracking_limits(&mut self, max_actors: usize, max_nodes_per_actor: usize) {
        self.read_tracking = ReadTracking::with_limits(max_actors, max_nodes_per_actor);
    }

    /// Return the number of distinct actors currently tracked in read tracking.
    pub fn tracked_read_actor_count(&self) -> usize {
        self.read_tracking.tracked_actor_count()
    }

    /// Return the number of tracked node entries for `actor`.
    pub fn tracked_read_node_count(&self, actor: &str) -> usize {
        self.read_tracking.tracked_node_count(actor)
    }

    pub(crate) fn withdraw_patch_locked(&mut self, pid: &str) -> bool {
        if self.restrictions.held.contains_key(pid) {
            return false;
        }
        let removed = self.repo.withdraw_patch(pid);
        if removed {
            self.pending_certs.remove(pid);
            self.pending_cosigner_certs.remove(pid);
            self.repo.active_superpositions.retain_mut(|sup| {
                sup.variants.retain(|v| v.patch_id != pid);
                sup.variants.len() > 1
            });
            self.repo.active_causal_conflicts.retain(|c| {
                c.patch_id != pid && !c.caused_by_patch_ids.iter().any(|id| id == pid)
            });
            for proposal in self.tracks.proposals.values_mut() {
                if proposal.patch_ids.iter().any(|id| id == pid) {
                    proposal.patch_ids.retain(|id| id != pid);
                    proposal.clear_approvals();
                    proposal.base_frontier.clear();
                }
            }
            self.tracks.refresh_all_proposals();
            self.tracks.patch_catalog.remove(pid);
        }
        removed
    }

    fn derive_verified_patch_authors(&self, patch_ids: &[String]) -> Result<BTreeSet<String>, String> {
        let mut authors = BTreeSet::new();
        for pid in patch_ids {
            let verified = self.verify_committed_patch_authenticity(pid)?;
            authors.insert(verified.author);
        }
        Ok(authors)
    }

    fn verify_stored_proposal_approval(
        &self,
        prop: &Proposal,
        to_track: &str,
        rec: &ProposalApprovalRecord,
    ) -> bool {
        if self
            .revision_evidence(&prop.slug)
            .is_some_and(|(_, mut reviews)| !reviews.any(|review| review == rec))
        {
            return false;
        }
        if rec.workspace_id != self.workspace_id()
            || rec.slug != prop.slug
            || rec.target_track != to_track
            || (rec.base_frontier != prop.base_frontier && self.reviewed_base(prop, rec).is_none())
            || rec.patch_ids_digest != prop.patch_ids_digest()
            || rec
                .revision
                .is_some_and(|rev| rev != prop.revision.unwrap_or(1))
        {
            return false;
        }
        if let Some(ref stored_ctx) = rec.integration_context_digest_sha512 {
            let Ok(current_ctx) = self.integration_context_digest(prop, to_track) else {
                return false;
            };
            if stored_ctx != &current_ctx {
                return false;
            }
        }
        let Ok(mut authors) = self.derive_verified_patch_authors(&prop.patch_ids) else {
            return false;
        };
        authors.extend(prop.all_authors());
        if let Some(h) = self.proposal_journal.get(&prop.slug) {
            if !h.proposer.is_empty() {
                authors.insert(h.proposer.clone());
            }
        }
        if authors.contains(&rec.approver_id) {
            return false;
        }
        let cert_val = match &rec.cert_id {
            Some(cert_id) => {
                let Some(cert) = self.access.issued_certs.get(cert_id) else {
                    return false;
                };
                match serde_json::to_value(cert) {
                    Ok(v) => v,
                    Err(_) => return false,
                }
            }
            None => Value::Null,
        };
        let Ok((kp, eff)) = self.resolve_actor_authority(&rec.approver_id, &cert_val) else {
            return false;
        };
        if self.external_author(&prop.patch_ids, &kp)
            || self.has_key_alias_with_authors(&kp, &authors)
            || rec.cert_id.as_deref() != eff.cert.as_ref().map(|c| c.cert_id.as_str())
        {
            return false;
        }
        if !eff.policy.can_approve_proposals
            || !self.may_review_revision(prop, &eff)
            || !allows_pattern(&eff.policy.can_approve_tracks, to_track)
        {
            return false;
        }
        if let Some(scope) = eff.cert.as_ref().and_then(|c| c.scope.as_ref()) {
            if !allows_pattern(&scope.allowed_tracks, to_track) {
                return false;
            }
        }
        if rec.is_v3() {
            return self
                .verify_v3_proposal_approval_record(
                    prop,
                    to_track,
                    rec,
                    &kp,
                    eff.cert.as_ref(),
                    &authors,
                )
                .is_ok();
        }
        let Ok(payload) = canonical_proposal_approval_payload(
            &rec.workspace_id,
            &rec.slug,
            &rec.target_track,
            &rec.base_frontier,
            &rec.patch_ids_digest,
            &rec.approver_id,
            rec.cert_id.as_deref(),
            &rec.nonce,
            rec.timestamp,
        ) else {
            return false;
        };
        kp.verify_bytes(&payload, &rec.signature)
    }

    pub(crate) fn record_consumed_action_nonce(&mut self, nonce: &str, timestamp: u64, now_unix: u64) {
        let prune_before = now_unix.saturating_sub(DEFAULT_ACTION_MAX_AGE_SECS.saturating_mul(2));
        self.consumed_action_nonces
            .retain(|rec| rec.timestamp >= prune_before);
        self.consumed_action_nonces.push(ConsumedActionNonce {
            nonce: nonce.to_string(),
            timestamp,
        });
        if self.consumed_action_nonces.len() > MAX_CONSUMED_ACTION_NONCES {
            let drain = self.consumed_action_nonces.len() - MAX_CONSUMED_ACTION_NONCES;
            self.consumed_action_nonces.drain(0..drain);
        }
    }

    fn prepare_or_verify_rpc_action(
        &mut self,
        action: &str,
        actor_id: &str,
        kp: &ActorKeyPair,
        target: &Value,
        args: &Value,
        sig_opt: Option<&str>,
    ) -> Result<Option<Value>, Value> {
        let workspace_id = self.workspace_id();
        let frontier = self.repo.frontier_id();
        let now_unix = unix_now_secs();
        if args["prepareOnly"].as_bool() == Some(true) {
            let nonce = match args["nonce"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_graphic()))
            {
                Some(n) => n.to_string(),
                None => match generate_action_nonce() {
                    Ok(n) => n,
                    Err(e) => return Err(self.reject(actor_id, &e)),
                },
            };
            let timestamp = args["timestamp"].as_u64().unwrap_or(now_unix);
            let payload = match canonical_rpc_action_payload(
                action,
                &workspace_id,
                &frontier,
                actor_id,
                target,
                &nonce,
                timestamp,
            ) {
                Ok(p) => p,
                Err(e) => return Err(self.reject(actor_id, &e)),
            };
            return Ok(Some(json!({
                "ok": true,
                "action": action,
                "workspaceId": workspace_id,
                "frontier": frontier,
                "actorId": actor_id,
                "target": target,
                "nonce": nonce,
                "timestamp": timestamp,
                "canonicalPayload": String::from_utf8_lossy(&payload),
                "canonicalPayloadB64": B64.encode(&payload),
            })));
        }
        let Some(sig) = sig_opt.map(str::trim).filter(|s| !s.is_empty()) else {
            let mut rej = self.reject(
                actor_id,
                &format!("Missing ML-DSA-87 signature for {action}. Prepare with prepareOnly: true or sign canonical_rpc_action_payload client-side."),
            );
            rej["retryPreparation"] = json!(true);
            return Err(rej);
        };
        let Some(nonce) = args["nonce"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_graphic()))
        else {
            let mut rej = self.reject(
                actor_id,
                &format!("Missing or invalid replay-protection nonce for {action}"),
            );
            rej["retryPreparation"] = json!(true);
            return Err(rej);
        };
        let Some(timestamp) = args["timestamp"].as_u64() else {
            let mut rej = self.reject(
                actor_id,
                &format!("Missing Unix timestamp for {action}"),
            );
            rej["retryPreparation"] = json!(true);
            return Err(rej);
        };
        if timestamp.saturating_add(DEFAULT_ACTION_MAX_AGE_SECS) < now_unix
            || timestamp > now_unix.saturating_add(DEFAULT_ACTION_MAX_AGE_SECS)
        {
            let mut rej = self.reject(
                actor_id,
                &format!(
                    "Stale or out-of-window timestamp {timestamp} for {action} (allowed window +/-{DEFAULT_ACTION_MAX_AGE_SECS}s)"
                ),
            );
            rej["retryPreparation"] = json!(true);
            return Err(rej);
        }
        if self
            .consumed_action_nonces
            .iter()
            .any(|rec| rec.nonce == nonce)
        {
            return Err(self.reject(
                actor_id,
                &format!("Replay rejected: nonce '{nonce}' has already been consumed"),
            ));
        }
        let payload = match canonical_rpc_action_payload(
            action,
            &workspace_id,
            &frontier,
            actor_id,
            target,
            nonce,
            timestamp,
        ) {
            Ok(p) => p,
            Err(e) => return Err(self.reject(actor_id, &e)),
        };
        if !kp.verify_bytes(&payload, sig) {
            let mut rej = self.reject(
                actor_id,
                &format!("Invalid ML-DSA-87 signature for {action}"),
            );
            rej["retryPreparation"] = json!(true);
            return Err(rej);
        }
        if action == "ket_excise_actor" && target["dryRun"] == true {
            if let Err(reason) = self.consume_preview_nonce(nonce, timestamp, now_unix) {
                return Err(self.reject(actor_id, &reason));
            }
            return Ok(None);
        }
        self.record_consumed_action_nonce(nonce, timestamp, now_unix);
        self.remember_signer(kp);
        Ok(None)
    }

    /// Return cumulative file-backed node metadata and body I/O telemetry for the live graph.
    pub fn graph_read_telemetry(&self) -> ket_core::GraphReadTelemetry {
        self.repo.graph.read_telemetry()
    }

    /// Return cumulative file-backed search index block, byte, reload, and bypass telemetry.
    pub fn search_read_telemetry(&self) -> ket_core::SearchReadTelemetry {
        self.search_index.read_telemetry()
    }

    /// Attach opt-in `explanation` and `diagnostics` fields to a completed MCP tool payload
    /// when requested by `diag_opts`, preserving caller scope, redaction, and zero overhead
    /// when disabled.
    #[allow(clippy::too_many_arguments)]
    pub fn attach_mcp_diagnostics_if_requested(
        &self,
        name: &str,
        args: &Value,
        val: &mut Value,
        diag_opts: ket_core::DiagnosticOptions,
        execution_mode: &str,
        total_ms: f64,
        base_frontier_before: Option<&str>,
        landed_len_before: usize,
    ) {
        if diag_opts.is_disabled() {
            return;
        }
        let is_prepare_or_reconcile = args["prepareOnly"].as_bool() == Some(true)
            || args["reconcileOnly"].as_bool() == Some(true);
        if is_prepare_or_reconcile {
            return;
        }
        let caller_actor = args["actorId"]
            .as_str()
            .or_else(|| args["requesterId"].as_str())
            .or_else(|| args["cert"]["actorId"].as_str());
        let actor_policy = caller_actor.and_then(|actor| {
            self.resolve_actor_authority(actor, &args["cert"])
                .ok()
                .map(|(_, eff)| eff.policy)
        });
        let patches: Vec<CausalPatch> = if self.repo.landed_patches.len() > landed_len_before {
            self.repo.landed_patches[landed_len_before..].to_vec()
        } else {
            Vec::new()
        };
        let base_graph = base_frontier_before.and_then(|f| self.repo.frontier_snapshots.get(f));
        let redaction = self.redaction_snapshot();
        let timings_snap = self.last_phase_timings;
        explain::attach_mcp_tool_diagnostics(
            name,
            args,
            val,
            diag_opts,
            execution_mode,
            total_ms,
            &self.repo,
            base_graph,
            &patches,
            actor_policy.as_ref(),
            caller_actor,
            Some(&timings_snap),
            &redaction,
        );
    }

    pub fn call_tool(&mut self, name: &str, args: &Value) -> Result<Value, String> {
        let diag_opts = ket_core::DiagnosticOptions::from_mcp_args(args)?;
        let diag_start = (!diag_opts.is_disabled()).then(Instant::now);
        let base_frontier_before = diag_opts
            .wants_explain()
            .then(|| self.repo.frontier_id());
        let landed_len_before = if diag_opts.wants_explain() {
            self.repo.landed_patches.len()
        } else {
            0
        };
        self.last_phase_timings = ket_core::PhaseTimings::default();
        let before_io = self.repo.graph.read_telemetry();
        let mut res = self.call_tool_dispatch(name, args);
        let after_io = self.repo.graph.read_telemetry();
        self.last_phase_timings
            .node_io
            .add_assign(&after_io.delta_since(&before_io));
        if let (Some(start), Ok(val)) = (diag_start, res.as_mut()) {
            self.attach_mcp_diagnostics_if_requested(
                name,
                args,
                val,
                diag_opts,
                "standalone",
                start.elapsed().as_secs_f64() * 1000.0,
                base_frontier_before.as_deref(),
                landed_len_before,
            );
        }
        res
    }

    fn call_tool_dispatch(&mut self, name: &str, args: &Value) -> Result<Value, String> {
        check_tool_profile(self.profile, name)?;
        if !matches!(
            name,
            "ket_search" | "ket_read" | "ket_status" | "ket_explore" | "ket_check" | "ket_land" | "ket_edit"
        ) || !self.repo.active_superpositions.is_empty()
        {
            self.ensure_patch_catalog_hydrated()?;
        }
        if matches!(
            name,
            "ket_status" | "ket_explore" | "ket_resolve" | "ket_resolve_superposition"
        ) {
            self.refresh_superpositions()?;
        }
        if (args["prepareOnly"].as_bool() == Some(true)
            || args["reconcileOnly"].as_bool() == Some(true))
            && matches!(
                name,
                "ket_edit"
                    | "ket_land"
                    | "ket_resolve"
                    | "ket_resolve_superposition"
                    | "ket_pin_counterexample"
                    | "ket_solve"
                    | "ket_withdraw"
                    | "ket_track_create"
                    | "ket_track_update"
                    | "ket_track_set_default"
                    | "ket_track_delete"
                    | "ket_proposal_inspect"
                    | "ket_proposal_revise"
                    | "ket_proposal_review"
                    | "ket_proposal_withdraw"
                    | "ket_proposal_verify"
                    | "ket_goal_create"
                    | "ket_goal_complete"
                    | "ket_goal_revert"
                    | "ket_proposal_create"
                    | "ket_proposal_combine"
                    | "ket_proposal_approve"
                    | "ket_integrate"
                    | "ket_security_response"
                    | "ket_excise_actor"
                    | "ket_migration_register"
                    | "ket_migration_verify"
                    | "ket_migration_cutover"
            )
        {
            let _lock = self.lock_current()?;
            return self.call_tool_locked(name, args);
        }
        match name {
            "ket_excise_actor" if args["dryRun"] == true => {
                let _lock = self.lock_current()?;
                self.call_tool_locked(name, args)
            }
            "ket_proposal_verify" => self.verify_revision(args),
            "ket_check" => {
                let prep_start = Instant::now();
                let prepared = {
                    let lock_start = Instant::now();
                    let _lock = self.lock_current()?;
                    self.last_phase_timings.queue_us +=
                        ket_core::PhaseTimings::elapsed_us(lock_start);
                    self.prepare_check_locked(args)?
                };
                let prep_total_us = ket_core::PhaseTimings::elapsed_us(prep_start);
                self.last_phase_timings.preparation_us +=
                    (prep_total_us - self.last_phase_timings.queue_us).max(0.0);
                match prepared {
                    PreparedCheck::Immediate(val) => Ok(val),
                    PreparedCheck::NeedsVerification(job) => {
                        let ver_start = Instant::now();
                        let res = job.execute();
                        self.last_phase_timings.verification_us +=
                            ket_core::PhaseTimings::elapsed_us(ver_start);
                        Ok(res)
                    }
                }
            }
            "ket_status"
            | "ket_explore"
            | "ket_search"
            | "ket_read"
            | "ket_diff"
            | "ket_story"
            | "ket_releases"
            | "ket_tracks"
            | "ket_track_show"
            | "ket_metrics"
            | "ket_config"
            | "ket_list_nodes"
            | "ket_migration_status" => {
                let _lock = self.lock_current()?;
                self.call_tool_locked(name, args)
            }
            "ket_readiness" => {
                {
                    let _lock = self.lock_current()?;
                }
                self.tool_readiness(args)
            }
            "ket_edit"
            | "ket_land"
            | "ket_solve"
            | "ket_resolve"
            | "ket_resolve_superposition" => self.call_tool_optimistic_commit(name, args),
            "ket_excise_actor" => {
                let (value, job) = {
                    let lock = self.lock_current()?;
                    self.commit_with_decisions_locked_when(
                        &lock,
                        true,
                        |ws| ws.call_tool_locked(name, args),
                        |val| val["ok"] == true,
                    )?
                };
                self.run_decisions(job)?;
                Ok(value)
            }
            _ => self.mutate(false, |ws| ws.call_tool_locked(name, args)),
        }
    }

    /// Execute a verification-bearing tool (`ket_land`, `ket_edit`, `ket_solve`,
    /// `ket_resolve`, `ket_resolve_superposition`) with verification outside
    /// `.ket/lock`, rechecking snapshot, frontier, assumptions, and authority
    /// under lock with bounded retries and structured contention reporting.
    fn call_tool_optimistic_commit(&mut self, name: &str, args: &Value) -> Result<Value, String> {
        self.ensure_legacy_tentative_resolved_before_land()?;
        if matches!(
            name,
            "ket_edit" | "ket_land" | "ket_resolve" | "ket_resolve_superposition"
        ) && args["prepareOnly"].as_bool() != Some(true)
            && args["reconcileOnly"].as_bool() != Some(true)
            && !args["signedChangeSet"].is_null()
        {
            return self.handle_mcp_signed_change_set_tool(name, args);
        }
        if name == "ket_solve"
            && args["prepareOnly"].as_bool() != Some(true)
            && self.change_set_publication_active()
            && !self.pending_change_sets.is_empty()
        {
            return self.handle_mcp_solve_queued_change_sets(args);
        }
        let policy = self.commit_retry_policy;
        let max_attempts = policy.max_attempts();
        let mut initial_frontier: Option<FrontierId> = None;

        for attempt in 0..max_attempts {
            if attempt > 0 {
                self.last_phase_timings.retries =
                    self.last_phase_timings.retries.saturating_add(1);
            }
            let prep_start = Instant::now();
            let lock_start = Instant::now();
            let lock = self.lock_current()?;
            self.last_phase_timings.queue_us += ket_core::PhaseTimings::elapsed_us(lock_start);
            initial_frontier.get_or_insert_with(|| self.repo.frontier_id());

            let maybe_job = self.prepare_speculative_tool_locked(name, args);
            let prep_total_us = ket_core::PhaseTimings::elapsed_us(prep_start);
            self.last_phase_timings.preparation_us +=
                (prep_total_us - self.last_phase_timings.queue_us).max(0.0);

            let Some(job) = maybe_job else {
                let (value, decision_job) =
                    self.commit_with_decisions_locked(&lock, false, |ws| {
                        ws.call_tool_locked(name, args)
                    })?;
                drop(lock);
                self.run_decisions(decision_job)?;
                return Ok(value);
            };

            drop(lock);

            let ver_start = Instant::now();
            let preverified = job.execute();
            self.last_phase_timings.verification_us +=
                ket_core::PhaseTimings::elapsed_us(ver_start);

            let commit_lock_start = Instant::now();
            let lock = self.lock_current()?;
            self.last_phase_timings.queue_us +=
                ket_core::PhaseTimings::elapsed_us(commit_lock_start);

            if self.matches_preverified(&preverified) {
                let (value, decision_job) = self.with_preverified_results(
                    preverified.results,
                    |ws| ws.commit_with_decisions_locked(&lock, false, |ws| ws.call_tool_locked(name, args)),
                )?;
                drop(lock);
                self.run_decisions(decision_job)?;
                return Ok(value);
            }

            let latest_frontier = self.repo.frontier_id();
            drop(lock);

            if attempt + 1 < max_attempts {
                policy.sleep_backoff(attempt);
                continue;
            }

            let contention = CommitContention {
                attempts: attempt + 1,
                retries_exhausted: policy.max_retries,
                initial_frontier: initial_frontier.unwrap_or_else(|| latest_frontier.clone()),
                latest_frontier: latest_frontier.clone(),
                reason: "Concurrent workspace updates invalidated pre-verified snapshot before commit".to_owned(),
            };
            return Ok(json!({
                "ok": false,
                "status": "contention",
                "reason": "commit_contention",
                "retryable": true,
                "frontier": latest_frontier,
                "contention": contention,
                "summary": contention.to_string(),
            }));
        }

        unreachable!("max_attempts is always >= 1")
    }

    /// Commit a tool call under an already-held, refreshed [`WorkspaceLock`].
    /// Used by the HTTP daemon after checking `matches_preverified` so there is
    /// zero TOCTOU gap between snapshot recheck and commit publication.
    /// Drops `lock` before running any follow-up proposal decisions.
    pub fn call_tool_commit_with_lock(
        &mut self,
        lock: WorkspaceLock,
        name: &str,
        args: &Value,
    ) -> Result<Value, String> {
        self.last_phase_timings = ket_core::PhaseTimings::default();
        let before_io = self.repo.graph.read_telemetry();
        let (value, decision_job) = self.commit_with_decisions_locked(
            &lock,
            name == "ket_excise_actor",
            |ws| ws.call_tool_locked(name, args),
        )?;
        let after_io = self.repo.graph.read_telemetry();
        self.last_phase_timings
            .node_io
            .add_assign(&after_io.delta_since(&before_io));
        drop(lock);
        self.run_decisions(decision_job)?;
        Ok(value)
    }

    pub(crate) fn invalidate_discovered_witnesses_cache(&self) {
        self.cached_discovered_witnesses.replace(None);
    }

    pub(crate) fn discovered_witnesses_cached(&self) -> Result<Arc<DiscoveredWitnessIndex>, String> {
        let mut slot = self.cached_discovered_witnesses.borrow_mut();
        let was_empty = slot.is_none();
        let (index, _) = witness_index::resolve_live_index(
            &mut slot,
            &self.store_root,
            &self.registry,
            &self.repo.graph,
            &self.genesis_graph,
            &self.repo.frontier_snapshots,
        )?;
        if was_empty {
            if let Some(ref st) = *slot {
                st.attach_cache_pool(&self.cache_pool);
            }
        }
        Ok(index)
    }

    pub(crate) fn discovered_witnesses_for_graph(
        &self,
        target_graph: &SemanticGraph,
    ) -> Result<Arc<DiscoveredWitnessIndex>, String> {
        let mut slot = self.cached_discovered_witnesses.borrow_mut();
        let was_empty = slot.is_none();
        let idx = witness_index::resolve_for_graph(
            &mut slot,
            &self.store_root,
            &self.registry,
            &self.repo.graph,
            target_graph,
            &self.genesis_graph,
            &self.repo.frontier_snapshots,
        )?;
        if was_empty {
            if let Some(ref st) = *slot {
                st.attach_cache_pool(&self.cache_pool);
            }
        }
        Ok(idx)
    }

    fn handle_mcp_solve_queued_change_sets(&mut self, args: &Value) -> Result<Value, String> {
        let Some(actor_id) = args["actorId"]
            .as_str()
            .or_else(|| args["requesterId"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
        else {
            return Ok(self.reject("", "actorId is required for ket_solve"));
        };
        let (kp, _) = match self.actor_credentials(&actor_id, args) {
            Ok(ok) => ok,
            Err(rej) => return Ok(rej),
        };
        let target = json!({});
        let sig = args["signature"]
            .as_str()
            .or_else(|| args["clientSignature"].as_str());
        {
            let _lock = self.lock_current()?;
            if let Some(prep) = match self.prepare_or_verify_rpc_action(
                "ket_solve",
                &actor_id,
                &kp,
                &target,
                args,
                sig,
            ) {
                Ok(v) => v,
                Err(rej) => return Ok(rej),
            } {
                return Ok(prep);
            }
        }
        let cosigner_certs = BTreeMap::new();
        let outcomes = self
            .solve_queued_change_sets(&cosigner_certs)
            .map_err(|e| e.to_string())?;
        let mut change_set_ids = Vec::new();
        let mut landed_patch_ids = Vec::new();
        for outcome in outcomes {
            if let ChangeSetPublicationOutcome::Landed { report, .. } = outcome {
                change_set_ids.push(report.change_set_id);
                landed_patch_ids.extend(report.member_patch_ids);
            }
        }
        Ok(json!({
            "ok": true,
            "protocolFormat": ket_crypto::change_set::PROTOCOL_ID,
            "changeSetIds": change_set_ids,
            "memberPatchIds": landed_patch_ids,
            "frontier": self.repo.frontier_id(),
            "quarantinedPatches": [],
        }))
    }

    fn handle_mcp_signed_change_set_tool(
        &mut self,
        name: &str,
        args: &Value,
    ) -> Result<Value, String> {
        let is_resolve = matches!(name, "ket_resolve" | "ket_resolve_superposition");
        let Some(actor_id) = args["actorId"]
            .as_str()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .map(String::from)
        else {
            return Ok(self.reject("", "actorId is required"));
        };
        let operation_id = args["operationId"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let expected_cs_id = args["expectedChangeSetId"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let expected_patch_id = args["expectedPatchId"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let expected_patch_digest = args["expectedPatchDigest"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let (effective_policy, actor_policy, active_v2, existing_reconciled, stale_prep) = {
            let _lock = self.lock_current()?;
            let access_start = Instant::now();
            let (_key, effective_policy) = match self.actor_credentials(&actor_id, args) {
                Ok(credentials) => credentials,
                Err(rejection) => {
                    self.last_phase_timings.access_check_us +=
                        ket_core::PhaseTimings::elapsed_us(access_start);
                    return Ok(rejection);
                }
            };
            self.last_phase_timings.access_check_us +=
                ket_core::PhaseTimings::elapsed_us(access_start);
            let active_v2 = self.change_set_publication_active();
            let existing_reconciled = self.reconcile_submission_locked(
                &actor_id,
                expected_patch_id,
                expected_patch_digest,
                None,
                operation_id,
                expected_cs_id,
                is_resolve,
            );
            let stale_prep = if let Ok(signed) = serde_json::from_value::<
                ket_crypto::change_set::SignedChangeSet,
            >(args["signedChangeSet"].clone())
            {
                let already_committed_cs = self
                    .change_set_index
                    .lookup_change_set(&signed.envelope.change_set_id)
                    .is_some();
                if already_committed_cs {
                    false
                } else {
                    signed
                        .members
                        .iter()
                        .any(|m| self.has_committed_patch(&m.patch_id))
                }
            } else {
                false
            };
            let actor_policy = effective_policy.policy.clone();
            (
                effective_policy,
                actor_policy,
                active_v2,
                existing_reconciled,
                stale_prep,
            )
        };

        match existing_reconciled {
            Ok(Some(reconciled)) => return Ok(reconciled),
            Ok(None) => {}
            Err(conflict) => return Ok(conflict),
        }

        if !active_v2 {
            let mut rejection = self.reject(
                &actor_id,
                "ket-change-set-v1 writes are gated on this repository until signed format activation",
            );
            rejection["errorCode"] = json!(ket_crypto::change_set::ChangeSetErrorCode::WriteGated.as_code());
            return Ok(rejection);
        }

        let signed: ket_crypto::change_set::SignedChangeSet =
            match serde_json::from_value(args["signedChangeSet"].clone()) {
                Ok(cs) => cs,
                Err(err) => {
                    let mut rejection =
                        self.reject(&actor_id, &format!("Invalid signedChangeSet: {err}"));
                    rejection["errorCode"] = json!(
                        ket_crypto::change_set::ChangeSetErrorCode::NonCanonicalEncoding.as_code()
                    );
                    return Ok(rejection);
                }
            };

        if signed.envelope.header.author != actor_id {
            let mut rejection = self.reject(
                &actor_id,
                "signedChangeSet author does not match authenticated actorId",
            );
            rejection["errorCode"] = json!(
                ket_crypto::change_set::ChangeSetErrorCode::CrossAuthorMember.as_code()
            );
            return Ok(rejection);
        }

        if let Some(exp_cs) = expected_cs_id {
            if signed.envelope.change_set_id != exp_cs {
                let mut rejection = self.reject(
                    &actor_id,
                    "signedChangeSet changeSetId does not match expectedChangeSetId",
                );
                rejection["errorCode"] = json!(
                    ket_crypto::change_set::ChangeSetErrorCode::ChangeSetIdMismatch.as_code()
                );
                return Ok(rejection);
            }
        }

        if stale_prep {
            let mut rejection = self.reject(
                &actor_id,
                "Stale change-set preparation (member patchId already allocated); retry with prepareOnly: true",
            );
            rejection["retryPreparation"] = json!(true);
            return Ok(rejection);
        }

        let expected_binding: Option<ket_crypto::change_set::CandidateContentBinding> =
            if args["expectedCandidateBinding"].is_null() {
                None
            } else {
                match serde_json::from_value(args["expectedCandidateBinding"].clone()) {
                    Ok(b) => Some(b),
                    Err(err) => {
                        return Ok(self.reject(
                            &actor_id,
                            &format!("Invalid expectedCandidateBinding: {err}"),
                        ));
                    }
                }
            };

        let mut cosigner_certs: BTreeMap<String, ShortLivedCert> = BTreeMap::new();
        if let Some(cert_val) = args.get("cosignerCert").filter(|v| !v.is_null()) {
            if let Ok(cert) = serde_json::from_value::<ShortLivedCert>(cert_val.clone()) {
                cosigner_certs.insert(cert.actor_id.clone(), cert);
            }
        }
        if let Some(map_val) = args.get("cosignerCerts").and_then(Value::as_object) {
            for (cid, cert_val) in map_val {
                if let Ok(cert) = serde_json::from_value::<ShortLivedCert>(cert_val.clone()) {
                    cosigner_certs.insert(cid.clone(), cert);
                }
            }
        }

        let expected_track = args["targetTrack"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&signed.envelope.header.authorization_context.target_track)
            .to_owned();
        let fresh = args["fresh"].as_bool().unwrap_or(false);

        let mut pub_opts = ChangeSetPublicationOptions::new(&cosigner_certs);
        pub_opts.verify.expected_target_track = Some(&expected_track);
        pub_opts.verify.author_cert = effective_policy.cert.as_ref();
        pub_opts.verify.expected_candidate_binding = expected_binding.as_ref();
        pub_opts.retry_policy = self.commit_retry_policy;
        pub_opts.bypass_verification_cache = fresh;
        pub_opts.require_can_land_lens = false;

        let outcome = match self.land_signed_change_set_for_publication(&signed, &pub_opts) {
            Ok(outcome) => outcome,
            Err(err) => {
                let mut rejection = self.reject(&actor_id, &err.detail);
                rejection["errorCode"] = json!(err.code.as_code());
                if matches!(
                    err.code,
                    ket_crypto::change_set::ChangeSetErrorCode::DuplicatePatchId
                        | ket_crypto::change_set::ChangeSetErrorCode::MemberBaseFrontierMismatch
                        | ket_crypto::change_set::ChangeSetErrorCode::CandidateBindingMismatch
                ) {
                    rejection["retryPreparation"] = json!(true);
                }
                return Ok(rejection);
            }
        };

        let raw_superpositions = args["raw"].as_bool().unwrap_or(false);
        let response = match outcome {
            ChangeSetPublicationOutcome::Landed {
                report,
                goal_id,
                finality,
                verification,
                ..
            } => {
                let primary_patch_id = report
                    .member_patch_ids
                    .first()
                    .cloned()
                    .unwrap_or_default();
                let primary_finality = finality.get(&primary_patch_id).cloned();
                let raw_summary = diagnostics::format_verification_summary(
                    true,
                    verification.as_ref(),
                    &[],
                    &[],
                    &[],
                    diagnostics::SummaryOptions::default(),
                );
                let summary = self.redaction_snapshot().redact_text(&raw_summary);
                let resp = if is_resolve {
                    let supersedes: Vec<String> = signed
                        .members
                        .first()
                        .map_or_else(Vec::new, |m| m.parents.clone());
                    json!({
                        "ok": true,
                        "protocolFormat": ket_crypto::change_set::PROTOCOL_ID,
                        "changeSetId": report.change_set_id,
                        "memberPatchIds": report.member_patch_ids,
                        "resolutionPatchId": primary_patch_id,
                        "resolverActorId": actor_id,
                        "goalId": goal_id,
                        "status": "resolved",
                        "supersedes": supersedes,
                        "frontier": report.frontier,
                        "merkleRoot": report.merkle_root_hex,
                        "finality": primary_finality,
                        "memberFinality": finality,
                        "remainingSuperpositions": self.repo.active_superpositions.len(),
                        "verification": verification,
                        "summary": summary,
                        "reconciled": report.deduplicated,
                    })
                } else {
                    json!({
                        "ok": true,
                        "protocolFormat": ket_crypto::change_set::PROTOCOL_ID,
                        "changeSetId": report.change_set_id,
                        "memberPatchIds": report.member_patch_ids,
                        "patchId": primary_patch_id,
                        "goalId": goal_id,
                        "sessionId": args["sessionId"],
                        "metadata": signed.envelope.header.metadata,
                        "status": "collapsed",
                        "frontier": report.frontier,
                        "merkleRoot": report.merkle_root_hex,
                        "finality": primary_finality,
                        "memberFinality": finality,
                        "verification": verification,
                        "summary": summary,
                        "activeSuperpositions": [],
                        "activeCausalConflicts": [],
                        "quarantinedPatches": [],
                        "reconciled": report.deduplicated,
                    })
                };
                self.record_submission_outcome(
                    &actor_id,
                    &primary_patch_id,
                    &signed.envelope.change_set_id,
                    Some(&signed.envelope.author_signature.signature_b64),
                    operation_id,
                    &resp,
                );
                resp
            }
            ChangeSetPublicationOutcome::Queued {
                change_set_id,
                member_patch_ids,
                goal_id,
                frontier,
                deduplicated,
            } => {
                let primary_patch_id = member_patch_ids.first().cloned().unwrap_or_default();
                let resp = json!({
                    "ok": true,
                    "protocolFormat": ket_crypto::change_set::PROTOCOL_ID,
                    "changeSetId": change_set_id,
                    "memberPatchIds": member_patch_ids,
                    "patchId": primary_patch_id,
                    "goalId": goal_id,
                    "sessionId": args["sessionId"],
                    "metadata": signed.envelope.header.metadata,
                    "status": "queued",
                    "frontier": frontier,
                    "finality": Value::Null,
                    "memberFinality": {},
                    "reconciled": deduplicated,
                });
                self.record_submission_outcome(
                    &actor_id,
                    &primary_patch_id,
                    &signed.envelope.change_set_id,
                    Some(&signed.envelope.author_signature.signature_b64),
                    operation_id,
                    &resp,
                );
                resp
            }
            ChangeSetPublicationOutcome::Superposition {
                change_set_id,
                member_patch_ids,
                goal_id,
                frontier,
                superpositions,
                resolution_owner,
                can_self_resolve,
                deduplicated,
            } => {
                let primary_patch_id = member_patch_ids.first().cloned().unwrap_or_default();
                let rendered_superpositions = superposition::format_superpositions_for_mcp(
                    &superpositions,
                    &self.repo.graph,
                    Some(&actor_policy),
                    None,
                    Some(&self.finality),
                    raw_superpositions,
                );
                let raw_summary = diagnostics::format_verification_summary(
                    false,
                    None,
                    &[],
                    &superpositions,
                    &[],
                    diagnostics::SummaryOptions::default(),
                );
                let summary = self.redaction_snapshot().redact_text(&raw_summary);
                let mut resp = json!({
                    "ok": false,
                    "protocolFormat": ket_crypto::change_set::PROTOCOL_ID,
                    "changeSetId": change_set_id,
                    "memberPatchIds": member_patch_ids,
                    "patchId": primary_patch_id,
                    "goalId": goal_id,
                    "status": "superposition",
                    "frontier": frontier,
                    "finality": Value::Null,
                    "memberFinality": {},
                    "summary": summary,
                    "activeSuperpositions": rendered_superpositions,
                    "activeCausalConflicts": [],
                    "quarantinedPatches": [],
                    "reconciled": deduplicated,
                });
                if let Some(owner) = resolution_owner {
                    resp["resolutionOwner"] = json!(owner);
                }
                if let Some(can_self) = can_self_resolve {
                    resp["canSelfResolve"] = json!(can_self);
                }
                self.record_submission_outcome(
                    &actor_id,
                    &primary_patch_id,
                    &signed.envelope.change_set_id,
                    Some(&signed.envelope.author_signature.signature_b64),
                    operation_id,
                    &resp,
                );
                resp
            }
            ChangeSetPublicationOutcome::CausalConflict {
                change_set_id,
                member_patch_ids,
                goal_id,
                frontier,
                causal_conflicts,
            } => {
                let primary_patch_id = member_patch_ids.first().cloned().unwrap_or_default();
                let raw_summary = diagnostics::format_verification_summary(
                    false,
                    None,
                    &[],
                    &[],
                    &causal_conflicts,
                    diagnostics::SummaryOptions::default(),
                );
                let summary = self.redaction_snapshot().redact_text(&raw_summary);
                json!({
                    "ok": false,
                    "protocolFormat": ket_crypto::change_set::PROTOCOL_ID,
                    "changeSetId": change_set_id,
                    "memberPatchIds": member_patch_ids,
                    "patchId": primary_patch_id,
                    "goalId": goal_id,
                    "status": "held",
                    "frontier": frontier,
                    "finality": Value::Null,
                    "memberFinality": {},
                    "summary": summary,
                    "activeSuperpositions": [],
                    "activeCausalConflicts": causal_conflicts,
                    "quarantinedPatches": [],
                })
            }
            ChangeSetPublicationOutcome::StructuralConflict {
                change_set_id,
                member_patch_ids,
                goal_id,
                frontier,
                structural_conflicts,
            } => {
                let primary_patch_id = member_patch_ids.first().cloned().unwrap_or_default();
                let raw_summary = diagnostics::format_verification_summary(
                    false,
                    None,
                    &structural_conflicts,
                    &[],
                    &[],
                    diagnostics::SummaryOptions::default(),
                );
                let summary = self.redaction_snapshot().redact_text(&raw_summary);
                json!({
                    "ok": false,
                    "protocolFormat": ket_crypto::change_set::PROTOCOL_ID,
                    "changeSetId": change_set_id,
                    "memberPatchIds": member_patch_ids,
                    "patchId": primary_patch_id,
                    "goalId": goal_id,
                    "status": "held",
                    "frontier": frontier,
                    "finality": Value::Null,
                    "memberFinality": {},
                    "summary": summary,
                    "structuralConflicts": structural_conflicts,
                    "activeSuperpositions": [],
                    "activeCausalConflicts": [],
                    "quarantinedPatches": [],
                })
            }
            ChangeSetPublicationOutcome::VerificationFailed {
                change_set_id,
                member_patch_ids,
                goal_id,
                frontier,
                verification,
                ..
            } => {
                let primary_patch_id = member_patch_ids.first().cloned().unwrap_or_default();
                let raw_summary = diagnostics::format_verification_summary(
                    false,
                    Some(&verification),
                    &[],
                    &[],
                    &[],
                    diagnostics::SummaryOptions::default(),
                );
                let summary = self.redaction_snapshot().redact_text(&raw_summary);
                json!({
                    "ok": false,
                    "protocolFormat": ket_crypto::change_set::PROTOCOL_ID,
                    "changeSetId": change_set_id,
                    "memberPatchIds": member_patch_ids,
                    "patchId": primary_patch_id,
                    "goalId": goal_id,
                    "status": "held",
                    "frontier": frontier,
                    "finality": Value::Null,
                    "memberFinality": {},
                    "verification": verification,
                    "summary": summary,
                    "activeSuperpositions": [],
                    "activeCausalConflicts": [],
                    "quarantinedPatches": [],
                })
            }
            ChangeSetPublicationOutcome::Cancelled {
                change_set_id,
                member_patch_ids,
                goal_id,
                reason,
            } => {
                let primary_patch_id = member_patch_ids.first().cloned().unwrap_or_default();
                json!({
                    "ok": false,
                    "protocolFormat": ket_crypto::change_set::PROTOCOL_ID,
                    "changeSetId": change_set_id,
                    "memberPatchIds": member_patch_ids,
                    "patchId": primary_patch_id,
                    "goalId": goal_id,
                    "status": "cancelled",
                    "reason": reason,
                    "frontier": self.repo.frontier_id(),
                    "finality": Value::Null,
                    "memberFinality": {},
                })
            }
            ChangeSetPublicationOutcome::Contention {
                change_set_id,
                member_patch_ids,
                goal_id,
                contention,
            } => {
                let primary_patch_id = member_patch_ids.first().cloned().unwrap_or_default();
                json!({
                    "ok": false,
                    "protocolFormat": ket_crypto::change_set::PROTOCOL_ID,
                    "changeSetId": change_set_id,
                    "memberPatchIds": member_patch_ids,
                    "patchId": primary_patch_id,
                    "goalId": goal_id,
                    "status": "contention",
                    "reason": contention.to_string(),
                    "contention": contention,
                    "frontier": self.repo.frontier_id(),
                    "finality": Value::Null,
                    "memberFinality": {},
                    "retryPreparation": true,
                })
            }
        };

        Ok(response)
    }

    fn record_submission_outcome(
        &mut self,
        actor_id: &str,
        patch_id: &str,
        patch_digest_sha512: &str,
        signature: Option<&str>,
        operation_id: Option<&str>,
        response: &Value,
    ) {
        let Some(sig) = signature.filter(|s| !s.is_empty()) else {
            return;
        };
        if self.recent_submissions.len() >= MAX_RECENT_SUBMISSIONS {
            self.recent_submissions.pop_front();
        }
        self.recent_submissions.push_back(RecordedSubmission {
            actor_id: actor_id.to_owned(),
            patch_id: patch_id.to_owned(),
            patch_digest_sha512: patch_digest_sha512.to_owned(),
            signature: sig.to_owned(),
            operation_id: operation_id.map(str::to_owned),
            response: response.clone(),
        });
    }

    fn find_committed_log_entry<F>(&self, predicate: F) -> Result<Option<ket_crypto::LogEntry>, String>
    where
        F: Fn(&ket_crypto::LogEntry) -> bool,
    {
        if let Some(entry) = self.log.entries.suffix().iter().rev().find(|e| predicate(e)) {
            return Ok(Some(entry.clone()));
        }
        if self.log.entries.prefix_len() > 0 {
            let entries = crate::log_pack::read_combined_log_entries_readonly(
                &self.store_root.join(".ket"),
            )?;
            if let Some(entry) = entries.into_iter().rev().find(|e| predicate(e)) {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }

    /// Inspect authoritative store state (including sealed `log.klog`, `log.jsonl`,
    /// `active_superpositions`, `pending_patches`, and `quarantined_patches`) to
    /// determine the fate of an uncertain submission identified by `(actor_id, operation_id)`.
    pub fn inspect_submission(
        &mut self,
        actor_id: &str,
        operation_id: &str,
        expected_patch_digest: Option<&str>,
    ) -> Result<SubmissionState, String> {
        let _lock = self.lock_current()?;
        self.inspect_submission_locked(actor_id, operation_id, expected_patch_digest, None)
    }

    pub(crate) fn inspect_submission_locked(
        &self,
        actor_id: &str,
        operation_id: &str,
        expected_patch_digest: Option<&str>,
        expected_semantic_digest: Option<&str>,
    ) -> Result<SubmissionState, String> {
        validate_operation_id(operation_id)?;
        let frontier = self.repo.frontier_id();

        if let Some(loc) = self
            .change_set_index
            .find_by_operation_id(actor_id, operation_id)
        {
            let first_patch_id = loc
                .member_patch_ids
                .first()
                .cloned()
                .unwrap_or_else(|| loc.change_set_id.clone());
            if let Ok(Some(entry)) = self.lookup_change_set(&loc.change_set_id) {
                let patches = entry.causal_patches();
                if let Some(expected) = expected_patch_digest {
                    let any_match = patches.iter().any(|p| {
                        patch_digest_sha512(p).ok().as_deref() == Some(expected)
                    }) || loc.change_set_id == expected;
                    if !any_match {
                        return Ok(SubmissionState::Conflict {
                            operation_id: operation_id.to_owned(),
                            existing_patch_id: Some(first_patch_id),
                            reason: format!(
                                "operationId '{operation_id}' already committed as change set '{}' with a different digest",
                                loc.change_set_id
                            ),
                        });
                    }
                }
                if let Some(expected_sem) = expected_semantic_digest {
                    let any_sem_match = patches.iter().any(|p| {
                        semantic_patch_payload_digest(p).ok().as_deref() == Some(expected_sem)
                    });
                    if !any_sem_match {
                        return Ok(SubmissionState::Conflict {
                            operation_id: operation_id.to_owned(),
                            existing_patch_id: Some(first_patch_id),
                            reason: format!(
                                "operationId '{operation_id}' already committed as change set '{}' with a different semantic payload",
                                loc.change_set_id
                            ),
                        });
                    }
                }
            }
            return Ok(SubmissionState::Committed {
                patch_id: first_patch_id,
                frontier,
                log_index: loc.log_index,
                patch_digest_sha512: Some(loc.members_root_sha512.clone()),
                change_set_id: Some(loc.change_set_id.clone()),
                member_patch_ids: loc.member_patch_ids.clone(),
            });
        }

        if let Some(entry) = self.find_committed_log_entry(|e| {
            e.patch.author == actor_id
                && e.patch
                    .metadata
                    .get(OPERATION_ID_METADATA_KEY)
                    .map(String::as_str)
                    == Some(operation_id)
        })? {
            let recorded_digest = patch_digest_sha512(&entry.patch).ok();
            if let Some(expected) = expected_patch_digest {
                if recorded_digest.as_deref() != Some(expected) {
                    return Ok(SubmissionState::Conflict {
                        operation_id: operation_id.to_owned(),
                        existing_patch_id: Some(entry.patch.id),
                        reason: format!(
                            "operationId '{operation_id}' already committed with a different patch digest"
                        ),
                    });
                }
            }
            if let Some(expected_sem) = expected_semantic_digest {
                let recorded_sem = semantic_patch_payload_digest(&entry.patch).ok();
                if recorded_sem.as_deref() != Some(expected_sem) {
                    return Ok(SubmissionState::Conflict {
                        operation_id: operation_id.to_owned(),
                        existing_patch_id: Some(entry.patch.id),
                        reason: format!(
                            "operationId '{operation_id}' already committed with a different semantic payload"
                        ),
                    });
                }
            }
            return Ok(SubmissionState::Committed {
                patch_id: entry.patch.id,
                frontier,
                log_index: entry.index,
                patch_digest_sha512: recorded_digest,
                change_set_id: None,
                member_patch_ids: Vec::new(),
            });
        }

        if let Some((sup, variant)) = self.repo.active_superpositions.iter().find_map(|s| {
            s.variants
                .iter()
                .find(|v| {
                    v.author == actor_id
                        && v.metadata
                            .get(OPERATION_ID_METADATA_KEY)
                            .map(String::as_str)
                            == Some(operation_id)
                })
                .map(|v| (s, v))
        }) {
            if let Some(cat_patch) = self.tracks.patch_catalog.get(&variant.patch_id) {
                if let Some(expected) = expected_patch_digest {
                    if patch_digest_sha512(cat_patch).ok().as_deref() != Some(expected) {
                        return Ok(SubmissionState::Conflict {
                            operation_id: operation_id.to_owned(),
                            existing_patch_id: Some(variant.patch_id.clone()),
                            reason: format!(
                                "operationId '{operation_id}' already recorded in superposition with a different patch digest"
                            ),
                        });
                    }
                }
                if let Some(expected_sem) = expected_semantic_digest {
                    if semantic_patch_payload_digest(cat_patch).ok().as_deref()
                        != Some(expected_sem)
                    {
                        return Ok(SubmissionState::Conflict {
                            operation_id: operation_id.to_owned(),
                            existing_patch_id: Some(variant.patch_id.clone()),
                            reason: format!(
                                "operationId '{operation_id}' already recorded in superposition with a different semantic payload"
                            ),
                        });
                    }
                }
            }
            return Ok(SubmissionState::Superposition {
                patch_id: variant.patch_id.clone(),
                node_id: sup.node_id.clone(),
                frontier,
            });
        }

        if let Some(pending) = self.repo.pending_patches.iter().find(|p| {
            p.author == actor_id
                && p.metadata
                    .get(OPERATION_ID_METADATA_KEY)
                    .map(String::as_str)
                    == Some(operation_id)
        }) {
            if let Some(expected) = expected_patch_digest {
                if patch_digest_sha512(pending).ok().as_deref() != Some(expected) {
                    return Ok(SubmissionState::Conflict {
                        operation_id: operation_id.to_owned(),
                        existing_patch_id: Some(pending.id.clone()),
                        reason: format!(
                            "operationId '{operation_id}' already queued with a different patch digest"
                        ),
                    });
                }
            }
            if let Some(expected_sem) = expected_semantic_digest {
                if semantic_patch_payload_digest(pending).ok().as_deref() != Some(expected_sem) {
                    return Ok(SubmissionState::Conflict {
                        operation_id: operation_id.to_owned(),
                        existing_patch_id: Some(pending.id.clone()),
                        reason: format!(
                            "operationId '{operation_id}' already queued with a different semantic payload"
                        ),
                    });
                }
            }
            return Ok(SubmissionState::Queued {
                patch_id: pending.id.clone(),
                frontier,
            });
        }

        if let Some(q) = self.quarantined_patches.iter().find(|q| {
            q.author == actor_id
                && self
                    .tracks
                    .patch_catalog
                    .get(&q.patch_id)
                    .is_some_and(|p| {
                        p.metadata
                            .get(OPERATION_ID_METADATA_KEY)
                            .map(String::as_str)
                            == Some(operation_id)
                    })
        }) {
            return Ok(SubmissionState::Quarantined {
                patch_id: q.patch_id.clone(),
                reason: q.reason.clone(),
                frontier,
            });
        }

        Ok(SubmissionState::NotFound { frontier })
    }

    #[allow(clippy::too_many_arguments)]
    fn reconcile_submission_locked(
        &self,
        actor_id: &str,
        expected_patch_id: Option<&str>,
        expected_patch_digest: Option<&str>,
        client_sig: Option<&str>,
        operation_id: Option<&str>,
        expected_change_set_id: Option<&str>,
        resolve: bool,
    ) -> Result<Option<Value>, Value> {
        if let Some(cs_id) = expected_change_set_id {
            if let Some(loc) = self.change_set_index.lookup_change_set(cs_id) {
                if loc.author == actor_id {
                    let primary_patch_id = loc
                        .member_patch_ids
                        .first()
                        .cloned()
                        .unwrap_or_default();
                    let member_finality: BTreeMap<String, ket_core::FinalityRecord> = loc
                        .member_patch_ids
                        .iter()
                        .filter_map(|pid| {
                            self.finality
                                .records
                                .get(pid)
                                .map(|rec| (pid.clone(), rec.clone()))
                        })
                        .collect();
                    let goal_id = self
                        .lookup_change_set(cs_id)
                        .ok()
                        .flatten()
                        .and_then(|e| e.envelope().and_then(|env| env.header.goal_id.clone()));
                    let frontier = self.repo.frontier_id();
                    let mut out = if resolve {
                        let supersedes = self
                            .lookup_change_set(cs_id)
                            .ok()
                            .flatten()
                            .and_then(|e| e.causal_patches().into_iter().next())
                            .map_or_else(Vec::new, |p| p.parents);
                        json!({
                            "ok": true,
                            "protocolFormat": ket_crypto::change_set::PROTOCOL_ID,
                            "changeSetId": loc.change_set_id,
                            "memberPatchIds": loc.member_patch_ids,
                            "resolutionPatchId": primary_patch_id,
                            "resolverActorId": actor_id,
                            "status": "resolved",
                            "supersedes": supersedes,
                            "frontier": frontier,
                            "finality": member_finality.get(&primary_patch_id),
                            "memberFinality": member_finality,
                            "remainingSuperpositions": self.repo.active_superpositions.len(),
                            "reconciled": true,
                            "reconciledFrom": "authoritative_log",
                        })
                    } else {
                        json!({
                            "ok": true,
                            "protocolFormat": ket_crypto::change_set::PROTOCOL_ID,
                            "changeSetId": loc.change_set_id,
                            "memberPatchIds": loc.member_patch_ids,
                            "patchId": primary_patch_id,
                            "status": "collapsed",
                            "frontier": frontier,
                            "finality": member_finality.get(&primary_patch_id),
                            "memberFinality": member_finality,
                            "reconciled": true,
                            "reconciledFrom": "authoritative_log",
                        })
                    };
                    if let Some(gid) = goal_id {
                        out["goalId"] = json!(gid);
                    }
                    return Ok(Some(out));
                }
            }
        }
        if let Some(op_id) = operation_id {
            if let Some(rec) = self
                .recent_submissions
                .iter()
                .rev()
                .find(|r| r.actor_id == actor_id && r.operation_id.as_deref() == Some(op_id))
            {
                let matches_expected = match expected_change_set_id {
                    Some(cs) => cs == rec.patch_digest_sha512,
                    None => expected_patch_digest.is_none_or(|d| d == rec.patch_digest_sha512),
                };
                if !matches_expected {
                    return Err(json!({
                        "ok": false,
                        "status": "security_rejected",
                        "reason": "operation_id_conflict",
                        "operationId": op_id,
                    }));
                }
                let mut out = rec.response.clone();
                out["reconciled"] = json!(true);
                out["reconciledFrom"] = json!("recent_submissions");
                return Ok(Some(out));
            }
        }

        if let (Some(pid), Some(digest), Some(sig)) =
            (expected_patch_id, expected_patch_digest, client_sig)
        {
            if let Some(rec) = self.recent_submissions.iter().rev().find(|r| {
                r.actor_id == actor_id
                    && r.patch_id == pid
                    && r.patch_digest_sha512 == digest
                    && r.signature == sig
            }) {
                let mut out = rec.response.clone();
                out["reconciled"] = json!(true);
                out["reconciledFrom"] = json!("recent_submissions");
                return Ok(Some(out));
            }

            if let Ok(Some(entry)) = self.find_committed_log_entry(|e| {
                e.patch.author == actor_id
                    && e.patch.id == pid
                    && e.patch.signature.as_deref() == Some(sig)
                    && patch_digest_sha512(&e.patch).ok().as_deref() == Some(digest)
            }) {
                let frontier = self.repo.frontier_id();
                let mut out = if resolve {
                    json!({
                        "ok": true,
                        "resolutionPatchId": entry.patch.id,
                        "resolverActorId": actor_id,
                        "supersedes": entry.patch.parents,
                        "frontier": frontier,
                        "remainingSuperpositions": self.repo.active_superpositions.len(),
                        "reconciled": true,
                        "reconciledFrom": "authoritative_log",
                    })
                } else {
                    json!({
                        "ok": true,
                        "status": "collapsed",
                        "patchId": entry.patch.id,
                        "frontier": frontier,
                        "finality": self.finality.records.get(&entry.patch.id),
                        "reconciled": true,
                        "reconciledFrom": "authoritative_log",
                    })
                };
                if let Some(ref gid) = entry.patch.goal_id {
                    out["goalId"] = json!(gid);
                }
                return Ok(Some(out));
            }

            if let Some(sup) = self.repo.active_superpositions.iter().find(|s| {
                s.variants
                    .iter()
                    .any(|v| v.patch_id == pid && v.author == actor_id)
            }) {
                return Ok(Some(json!({
                    "ok": false,
                    "status": "superposition",
                    "patchId": pid,
                    "nodeId": sup.node_id,
                    "frontier": self.repo.frontier_id(),
                    "reconciled": true,
                    "reconciledFrom": "active_superpositions",
                })));
            }

            if let Some(pending) = self.repo.pending_patches.iter().find(|p| {
                p.id == pid
                    && p.author == actor_id
                    && p.signature.as_deref() == Some(sig)
                    && patch_digest_sha512(p).ok().as_deref() == Some(digest)
            }) {
                return Ok(Some(json!({
                    "ok": true,
                    "status": "queued",
                    "patchId": pending.id,
                    "frontier": self.repo.frontier_id(),
                    "reconciled": true,
                    "reconciledFrom": "pending_patches",
                })));
            }
        }

        if let Some(op_id) = operation_id {
            if let Ok(state) = self.inspect_submission_locked(
                actor_id,
                op_id,
                expected_change_set_id.or(expected_patch_digest),
                None,
            ) {
                match state {
                    SubmissionState::Committed {
                        patch_id,
                        frontier,
                        change_set_id,
                        member_patch_ids,
                        ..
                    } => {
                        let member_finality: BTreeMap<String, ket_core::FinalityRecord> =
                            member_patch_ids
                                .iter()
                                .filter_map(|pid| {
                                    self.finality
                                        .records
                                        .get(pid)
                                        .map(|rec| (pid.clone(), rec.clone()))
                                })
                                .collect();
                        let goal_id = change_set_id
                            .as_deref()
                            .and_then(|cs_id| self.lookup_change_set(cs_id).ok().flatten())
                            .and_then(|e| e.envelope().and_then(|env| env.header.goal_id.clone()));
                        let mut out = if resolve {
                            let supersedes = if let Some(ref cs_id) = change_set_id {
                                self.lookup_change_set(cs_id)
                                    .ok()
                                    .flatten()
                                    .and_then(|e| e.causal_patches().into_iter().next())
                                    .map_or_else(Vec::new, |p| p.parents)
                            } else {
                                self.find_committed_log_entry(|e| e.patch.id == patch_id)
                                    .ok()
                                    .flatten()
                                    .map_or_else(Vec::new, |e| e.patch.parents)
                            };
                            json!({
                                "ok": true,
                                "resolutionPatchId": patch_id,
                                "resolverActorId": actor_id,
                                "supersedes": supersedes,
                                "frontier": frontier,
                                "remainingSuperpositions": self.repo.active_superpositions.len(),
                                "reconciled": true,
                                "reconciledFrom": "authoritative_log",
                            })
                        } else {
                            json!({
                                "ok": true,
                                "status": "collapsed",
                                "patchId": patch_id,
                                "frontier": frontier,
                                "finality": self.finality.records.get(&patch_id),
                                "reconciled": true,
                                "reconciledFrom": "authoritative_log",
                            })
                        };
                        if let Some(cs_id) = change_set_id {
                            out["protocolFormat"] = json!(ket_crypto::change_set::PROTOCOL_ID);
                            out["changeSetId"] = json!(cs_id);
                            out["memberPatchIds"] = json!(member_patch_ids);
                            out["memberFinality"] = json!(member_finality);
                            if resolve {
                                out["status"] = json!("resolved");
                                out["finality"] = json!(self.finality.records.get(&patch_id));
                            }
                        }
                        if let Some(gid) = goal_id {
                            out["goalId"] = json!(gid);
                        }
                        return Ok(Some(out));
                    }
                    SubmissionState::Superposition {
                        patch_id,
                        node_id,
                        frontier,
                    } => {
                        return Ok(Some(json!({
                            "ok": false,
                            "status": "superposition",
                            "patchId": patch_id,
                            "nodeId": node_id,
                            "frontier": frontier,
                            "reconciled": true,
                            "reconciledFrom": "active_superpositions",
                        })));
                    }
                    SubmissionState::Queued { patch_id, frontier } => {
                        return Ok(Some(json!({
                            "ok": true,
                            "status": "queued",
                            "patchId": patch_id,
                            "frontier": frontier,
                            "reconciled": true,
                            "reconciledFrom": "pending_patches",
                        })));
                    }
                    SubmissionState::Quarantined {
                        patch_id,
                        reason,
                        frontier,
                    } => {
                        return Ok(Some(json!({
                            "ok": false,
                            "status": "quarantined",
                            "patchId": patch_id,
                            "reason": reason,
                            "frontier": frontier,
                            "reconciled": true,
                            "reconciledFrom": "quarantined_patches",
                        })));
                    }
                    SubmissionState::Conflict { operation_id, .. } => {
                        return Err(json!({
                            "ok": false,
                            "status": "security_rejected",
                            "reason": "operation_id_conflict",
                            "operationId": operation_id,
                        }));
                    }
                    SubmissionState::NotFound { .. } => {}
                }
            }
        }

        Ok(None)
    }

    pub fn build_read_context_data(&self) -> ReadContextData {
        let registered_witnesses: Vec<WitnessSummary> = self
            .repo
            .registered_witnesses
            .iter()
            .map(|w| WitnessSummary {
                id: w.id.clone(),
                description: w.description.clone(),
                target_nodes: w.target_nodes.clone(),
                kind: "registered",
                status: "verified",
            })
            .collect();
        let current_root = self.repo.graph.merkle_root_hex();
        let cached_witnesses = self
            .cached_discovered_witnesses
            .borrow()
            .as_ref()
            .filter(|c| c.merkle_root == current_root)
            .map(|c| Arc::clone(&c.index));
        ReadContextData::new(
            self.repo.active_superpositions.clone(),
            self.repo.active_causal_conflicts.clone(),
            registered_witnesses,
            cached_witnesses,
            self.finality.clone(),
        )
    }

    fn blocked_traces(&self) -> BTreeMap<String, CounterexampleTrace> {
        self.load_blocked_landings()
            .into_iter()
            .filter_map(|blocked| {
                let trace = blocked.counterexamples.into_iter().next()?;
                Some((blocked.patch_id, trace))
            })
            .collect()
    }

    pub fn call_tool_locked(&mut self, name: &str, args: &Value) -> Result<Value, String> {
        match name {
            "ket_status" => {
                let actor_policy = if let Some(actor_id) = args["actorId"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    match self.resolve_actor_authority_from_args(actor_id, args) {
                        Ok((_, eff, _)) => Some(eff.policy),
                        Err((reason, cert_decision)) => {
                            self.metrics.record("security_rejected", None, actor_id);
                            return Ok(reject_read(&reason, cert_decision));
                        }
                    }
                } else {
                    None
                };
                let frontier = self.repo.frontier_id();
                let pending_patch_ids: Vec<String> = self
                    .repo
                    .pending_patches
                    .iter()
                    .map(|p| p.id.clone())
                    .collect();
                let quarantined_patches = json!(self.quarantined_patches);
                let log_integrity = json!(self.log.verify_integrity(Some(&self.keys)));
                let secret_audit = self.audit_secrets().ok().map(|a| json!(a));
                let discovered = self.discovered_witnesses_cached()?;
                let input = discovery::DirectStatusInput {
                    frontier: &frontier,
                    graph: &self.repo.graph,
                    pending_patch_ids: &pending_patch_ids,
                    quarantined_patches: &quarantined_patches,
                    active_superpositions: &self.repo.active_superpositions,
                    active_causal_conflicts: &self.repo.active_causal_conflicts,
                    log_integrity: &log_integrity,
                    finality: &self.finality,
                    secret_audit: secret_audit.as_ref(),
                    registered_witnesses: RegisteredWitnesses::Index(
                        &self.repo.registered_witnesses,
                    ),
                    discovered_witnesses: Some(discovered.as_ref()),
                };
                let blocked = if actor_policy.is_none() {
                    self.blocked_traces()
                } else {
                    BTreeMap::new()
                };
                let mut status = discovery::build_status_with_blocked(
                    &input, actor_policy.as_ref(), args, &blocked,
                )?;
                if status.get("section").is_none() {
                    let include_details = args["includeDetails"].as_bool().unwrap_or(false);
                    discovery::merge_status_counterexamples(
                        &mut status,
                        blocked,
                        include_details,
                    );
                    let finality_filtered = self
                        .filter_status_finality_for_policy(&mut status, actor_policy.as_ref());
                    let (provenance, prov_filtered) = self
                        .build_status_provenance_summary(actor_policy.as_ref(), include_details);
                    if let (Some(dst), Some(src)) =
                        (status.as_object_mut(), provenance.as_object())
                    {
                        for (k, v) in src {
                            dst.insert(k.clone(), v.clone());
                        }
                        if prov_filtered || finality_filtered {
                            dst.insert("filtered".to_owned(), json!(true));
                        }
                    }
                }
                Ok(status)
            }
            "ket_explore" => {
                let actor_policy = if let Some(actor_id) = args["actorId"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    match self.resolve_actor_authority_from_args(actor_id, args) {
                        Ok((_, eff, _)) => Some(eff.policy),
                        Err((reason, cert_decision)) => {
                            self.metrics.record("security_rejected", None, actor_id);
                            return Ok(reject_read(&reason, cert_decision));
                        }
                    }
                } else {
                    None
                };
                if discovery::has_explore_options(args) {
                    let summary_only = args["summaryOnly"].as_bool().unwrap_or(false);
                    let discovered = if summary_only {
                        Some(self.discovered_witnesses_cached()?)
                    } else {
                        None
                    };
                    let secret_audit_filtered = actor_policy.as_ref().is_some_and(|pol| {
                        self.audit_secrets().is_ok_and(|audit| {
                            audit
                                .scopes
                                .iter()
                                .any(|s| !pol.allows_secret_scope(&s.scope_id))
                                || audit
                                    .secrets
                                    .iter()
                                    .any(|s| !pol.allows_secret_scope(&s.scope_id))
                                || audit
                                    .needs_rotation
                                    .iter()
                                    .any(|s| !pol.allows_secret_scope(&s.scope_id))
                                || audit
                                    .lifecycle
                                    .iter()
                                    .any(|e| !pol.allows_secret_scope(&e.scope_id))
                        })
                    });
                    let pending_patch_ids: Vec<String> = self
                        .repo
                        .pending_patches
                        .iter()
                        .map(|p| p.id.clone())
                        .collect();
                    let frontier = self.repo.frontier_id();
                    let input = discovery::DirectExploreInput {
                        frontier: &frontier,
                        graph: &self.repo.graph,
                        pending_patch_ids: &pending_patch_ids,
                        quarantined_patch_count: self.quarantined_patches.len(),
                        active_superpositions: &self.repo.active_superpositions,
                        active_causal_conflicts: &self.repo.active_causal_conflicts,
                        finality: &self.finality,
                        registered_witnesses: RegisteredWitnesses::Index(
                            &self.repo.registered_witnesses,
                        ),
                        discovered_witnesses: discovered.as_deref(),
                        secret_audit_filtered,
                    };
                    let mut result =
                        discovery::build_explore_direct(&input, actor_policy.as_ref(), args)?;
                    add_goals_bounded(
                        &mut result,
                        &json!(self.goal_views(None, None)),
                        actor_policy.as_ref(),
                        args,
                    )?;
                    return Ok(result);
                }
                let frontier = self.repo.frontier_id();
                let pending_patch_ids: Vec<String> = self
                    .repo
                    .pending_patches
                    .iter()
                    .map(|p| p.id.clone())
                    .collect();
                let quarantined_patches = json!(self.quarantined_patches);
                let log_integrity = json!(self.log.verify_integrity(Some(&self.keys)));
                let secret_audit = self.audit_secrets().ok().map(|a| json!(a));
                let discovered = self.discovered_witnesses_cached()?;
                let input = discovery::DirectStatusInput {
                    frontier: &frontier,
                    graph: &self.repo.graph,
                    pending_patch_ids: &pending_patch_ids,
                    quarantined_patches: &quarantined_patches,
                    active_superpositions: &self.repo.active_superpositions,
                    active_causal_conflicts: &self.repo.active_causal_conflicts,
                    log_integrity: &log_integrity,
                    finality: &self.finality,
                    secret_audit: secret_audit.as_ref(),
                    registered_witnesses: RegisteredWitnesses::Index(
                        &self.repo.registered_witnesses,
                    ),
                    discovered_witnesses: Some(discovered.as_ref()),
                };
                let mut result =
                    discovery::build_explore_unfiltered(&input, actor_policy.as_ref(), args)?;
                if actor_policy.is_none() {
                    discovery::merge_status_counterexamples(
                        &mut result,
                        self.blocked_traces(),
                        args["includeDetails"].as_bool().unwrap_or(false),
                    );
                }
                add_goals_bounded(
                    &mut result,
                    &json!(self.goal_views(None, None)),
                    actor_policy.as_ref(),
                    args,
                )?;
                Ok(result)
            }
            "ket_search" => {
                let access_start = Instant::now();
                let actor_policy = if let Some(actor_id) = args["actorId"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let cred_start = Instant::now();
                    let auth_res = self.resolve_actor_authority_from_args(actor_id, args);
                    self.last_phase_timings.credential_us +=
                        ket_core::PhaseTimings::elapsed_us(cred_start);
                    match auth_res {
                        Ok((_, eff, hit)) => {
                            if eff.cert.is_some() {
                                if hit {
                                    self.last_phase_timings.cache_hits =
                                        self.last_phase_timings.cache_hits.saturating_add(1);
                                } else {
                                    self.last_phase_timings.cache_misses =
                                        self.last_phase_timings.cache_misses.saturating_add(1);
                                }
                            }
                            Some(eff.policy)
                        }
                        Err((reason, cert_decision)) => {
                            self.last_phase_timings.access_check_us +=
                                ket_core::PhaseTimings::elapsed_us(access_start);
                            self.metrics.record("security_rejected", None, actor_id);
                            return Ok(reject_read(&reason, cert_decision));
                        }
                    }
                } else {
                    None
                };
                self.last_phase_timings.access_check_us +=
                    ket_core::PhaseTimings::elapsed_us(access_start);
                let frontier = self.repo.frontier_id();
                let res = discovery::execute_search_with_index(
                    &self.repo.graph,
                    &frontier,
                    actor_policy.as_ref(),
                    args,
                    Some(&self.search_index),
                    |fid| self.repo.graph_at_frontier(fid),
                    |merkle| {
                        if self.genesis_graph.merkle_root_hex() == merkle {
                            return Some(&self.genesis_graph);
                        }
                        self.repo
                            .frontier_snapshots
                            .values()
                            .find(|g| g.merkle_root_hex() == merkle)
                    },
                )?;
                if res["status"] == "security_rejected" {
                    let actor = args["actorId"].as_str().unwrap_or("");
                    self.security.send(
                        Kind::ReadProbe,
                        actor,
                        &self.security_context(actor),
                        "read_denied",
                    );
                    self.metrics.record("security_rejected", None, actor);
                }
                Ok(res)
            }
            "ket_list_nodes" => {
                let actor_policy = if let Some(actor_id) = args["actorId"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    match self.resolve_actor_authority_from_args(actor_id, args) {
                        Ok((_, eff, _)) => Some(eff.policy),
                        Err((reason, cert_decision)) => {
                            self.metrics.record("security_rejected", None, actor_id);
                            return Ok(reject_read(&reason, cert_decision));
                        }
                    }
                } else {
                    None
                };
                let frontier = self.repo.frontier_id();
                discovery::build_list_nodes_response(
                    &self.repo.graph,
                    &frontier,
                    actor_policy.as_ref(),
                    args,
                )
            }
            "ket_read" => {
                let frontier = self.repo.frontier_id();
                let context_ref = ReadContextRef {
                    active_superpositions: &self.repo.active_superpositions,
                    active_causal_conflicts: &self.repo.active_causal_conflicts,
                    registered_witnesses: RegisteredWitnesses::Index(
                        &self.repo.registered_witnesses,
                    ),
                    finality: &self.finality,
                };
                let access_start = Instant::now();
                let mut cred_us = 0.0;
                let mut cert_hit = None;
                let res = self.read_tracking.read_authenticated(
                    &self.repo.graph,
                    &frontier,
                    args,
                    unix_now_secs(),
                    context_ref,
                    |target_graph| self.discovered_witnesses_for_graph(target_graph),
                    |actor, req_args| {
                        let cred_start = Instant::now();
                        let r = self.resolve_actor_authority_from_args(actor, req_args);
                        cred_us += ket_core::PhaseTimings::elapsed_us(cred_start);
                        r.map(|(kp, eff, hit)| {
                            if eff.cert.is_some() {
                                cert_hit = Some(hit);
                            }
                            (kp, eff.policy)
                        })
                    },
                    |fid| self.repo.graph_at_frontier(fid),
                )?;
                self.last_phase_timings.credential_us += cred_us;
                if let Some(hit) = cert_hit {
                    if hit {
                        self.last_phase_timings.cache_hits =
                            self.last_phase_timings.cache_hits.saturating_add(1);
                    } else {
                        self.last_phase_timings.cache_misses =
                            self.last_phase_timings.cache_misses.saturating_add(1);
                    }
                }
                if args["actorId"].as_str().is_some_and(|s| !s.trim().is_empty()) {
                    self.last_phase_timings.access_check_us +=
                        ket_core::PhaseTimings::elapsed_us(access_start);
                }
                if res["status"] == "security_rejected" {
                    let actor = args["actorId"].as_str().unwrap_or("");
                    self.security.send(
                        Kind::ReadProbe,
                        actor,
                        &self.security_context(actor),
                        "read_denied",
                    );
                    self.metrics.record("security_rejected", None, actor);
                }
                Ok(res)
            }
            "ket_diff" => {
                let actor_policy = if let Some(actor_id) = args["actorId"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    match self.resolve_actor_authority_from_args(actor_id, args) {
                        Ok((_, eff, _)) => Some(eff.policy),
                        Err((reason, cert_decision)) => {
                            self.metrics.record("security_rejected", None, actor_id);
                            return Ok(reject_read(&reason, cert_decision));
                        }
                    }
                } else {
                    None
                };
                let to_frontier = args["toFrontier"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map_or_else(|| self.repo.frontier_id(), String::from);
                let from_frontier = args["fromFrontier"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map_or_else(|| "F0".to_string(), String::from);
                let from_graph = self
                    .ensure_frontier_snapshot(&from_frontier)?
                    .ok_or_else(|| format!("Unknown fromFrontier: {from_frontier}"))?;
                let to_graph = self
                    .ensure_frontier_snapshot(&to_frontier)?
                    .ok_or_else(|| format!("Unknown toFrontier: {to_frontier}"))?;

                let mut all_ids: BTreeSet<String> =
                    from_graph.nodes.iter().map(|(k, _)| k.to_string()).collect();
                all_ids.extend(to_graph.nodes.iter().map(|(k, _)| k.to_string()));
                let mut changes = Vec::new();
                let mut hidden_count = 0usize;

                for nid in &all_ids {
                    let before = from_graph.get_node(nid);
                    let after = to_graph.get_node(nid);
                    if before == after {
                        continue;
                    }
                    let primary = after.or(before).unwrap();
                    let access = classify_node_read_access(primary, actor_policy.as_ref());
                    if access == NodeReadAccess::Denied {
                        hidden_count += 1;
                        continue;
                    }
                    let before_code = before
                        .map(|n| render_safe_node_code(n, &from_graph))
                        .transpose()?;
                    let after_code = after
                        .map(|n| render_safe_node_code(n, &to_graph))
                        .transpose()?;
                    let status = match (before, after) {
                        (None, Some(_)) => "added",
                        (Some(_), None) => "removed",
                        (Some(_), Some(_)) => "modified",
                        (None, None) => continue,
                    };
                    changes.push(json!({
                        "nodeId": nid,
                        "symbol": format!("{}::{}", primary.module, primary.name),
                        "module": primary.module,
                        "kind": primary.kind,
                        "status": status,
                        "redacted": matches!(access, NodeReadAccess::ContractStub | NodeReadAccess::RedactedSecret),
                        "confidentialityMode": primary.confidentiality_mode().as_str(),
                        "beforeSignature": before.map(|n| &n.contract.signature),
                        "afterSignature": after.map(|n| &n.contract.signature),
                        "beforeCode": before_code,
                        "afterCode": after_code,
                    }));
                }

                Ok(json!({
                    "ok": true,
                    "fromFrontier": from_frontier,
                    "toFrontier": to_frontier,
                    "changes": changes,
                    "filtered": hidden_count > 0,
                    "hiddenCount": hidden_count,
                }))
            }
            "ket_check" => match self.prepare_check_locked(args)? {
                PreparedCheck::Immediate(val) => Ok(val),
                PreparedCheck::NeedsVerification(job) => Ok(job.execute()),
            },
            "ket_edit" | "ket_land" => {
                let expected_patch_id = args["expectedPatchId"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let expected_patch_digest = args["expectedPatchDigest"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let expected_change_set_id = args["expectedChangeSetId"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let operation_id = args["operationId"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let client_sig = args["clientSignature"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let prepare_only = args["prepareOnly"].as_bool() == Some(true);

                if args["reconcileOnly"].as_bool() == Some(true)
                    || (!prepare_only
                        && (operation_id.is_some()
                            || expected_change_set_id.is_some()
                            || (expected_patch_id.is_some()
                                && expected_patch_digest.is_some()
                                && client_sig.is_some())))
                {
                    let Some(actor_id) = args["actorId"]
                        .as_str()
                        .map(str::trim)
                        .filter(|id| !id.is_empty())
                        .map(String::from)
                    else {
                        return Ok(self.reject("", "actorId is required"));
                    };
                    let access_start = Instant::now();
                    if let Err(rejection) = self.actor_credentials(&actor_id, args) {
                        self.last_phase_timings.access_check_us +=
                            ket_core::PhaseTimings::elapsed_us(access_start);
                        return Ok(rejection);
                    }
                    self.last_phase_timings.access_check_us +=
                        ket_core::PhaseTimings::elapsed_us(access_start);
                    if args["reconcileOnly"].as_bool() == Some(true) {
                        return match self.reconcile_submission_locked(
                            &actor_id,
                            expected_patch_id,
                            expected_patch_digest,
                            client_sig,
                            operation_id,
                            expected_change_set_id,
                            false,
                        ) {
                            Ok(Some(reconciled)) => Ok(reconciled),
                            Ok(None) => Ok(json!({
                                "ok": true,
                                "reconciled": false,
                                "found": false,
                                "safeToRetry": true,
                                "frontier": self.repo.frontier_id(),
                            })),
                            Err(conflict) => Ok(conflict),
                        };
                    }
                    match self.reconcile_submission_locked(
                        &actor_id,
                        expected_patch_id,
                        expected_patch_digest,
                        client_sig,
                        operation_id,
                        expected_change_set_id,
                        false,
                    ) {
                        Ok(Some(reconciled)) => return Ok(reconciled),
                        Ok(None) => {}
                        Err(conflict) => return Ok(conflict),
                    }
                }

                let plan_mode = if prepare_only {
                    candidate::McpEditPlanMode::PrepareOnly
                } else {
                    candidate::McpEditPlanMode::Land
                };
                let prepared = match self.prepare_mcp_edit_candidate(name, args, plan_mode)? {
                    candidate::McpEditPlanOutcome::Rejected(rejection) => return Ok(rejection),
                    candidate::McpEditPlanOutcome::Ready(prepared) => *prepared,
                };
                let actor_id = prepared.actor_id;
                let key = prepared.key;
                let effective_policy = prepared.effective_policy;
                let target_track = prepared.target_track;
                let default_track = prepared.default_track;
                let solve_mode = prepared.solve_mode;
                let bind_graph = prepared.bind_graph;
                let mut patch = prepared.patch;
                let patch_id = patch.id.clone();
                let bound_symbols = prepared.bound_symbols;
                let touched_base_node_ids = prepared.touched_base_node_ids;
                let rendered_codes = prepared.rendered_codes;
                let auth = prepared.auth;
                let cosigner_grant = prepared.cosigner_grant;
                let fresh = prepared.fresh;

                if prepare_only {
                    patch.signature = None;
                    let workspace_id = self.workspace_id();
                    let unsigned_change_set = if self.change_set_publication_active() {
                        let mut header_meta = patch.metadata.clone();
                        if let Some(op_id) = operation_id {
                            header_meta.insert(
                                OPERATION_ID_METADATA_KEY.to_owned(),
                                op_id.to_owned(),
                            );
                        }
                        Some(
                            self.build_change_set_candidate(
                                &actor_id,
                                &patch.intent,
                                patch.goal_id.clone(),
                                header_meta,
                                &patch.base_frontier,
                                &target_track,
                                &solve_mode,
                                effective_policy.cert.as_ref(),
                                std::slice::from_ref(&patch),
                                patch.co_signed,
                            )
                            .map_err(|e| e.to_string())?,
                        )
                    } else {
                        None
                    };
                    if args["includeBindingContext"] == true {
                        let ctx_start = Instant::now();
                        let binding_context = binding::build_binding_context(
                            &bind_graph,
                            &workspace_id,
                            &patch.base_frontier,
                            &actor_id,
                            effective_policy.cert.as_ref().map(|c| c.cert_id.as_str()),
                            &effective_policy.policy,
                            &touched_base_node_ids,
                            &patch.mutates,
                            &patch.assumes,
                            &bound_symbols,
                            &rendered_codes,
                            args,
                        )?;
                        self.last_phase_timings.cache_hits = self
                            .last_phase_timings
                            .cache_hits
                            .saturating_add(
                                (binding_context.omitted_target_ids.len()
                                    + binding_context.omitted_stub_ids.len())
                                    as u64,
                            );
                        self.last_phase_timings.cache_misses = self
                            .last_phase_timings
                            .cache_misses
                            .saturating_add(
                                (binding_context.targets.len() + binding_context.stubs.len())
                                    as u64,
                            );
                        self.last_phase_timings.preparation_us +=
                            ket_core::PhaseTimings::elapsed_us(ctx_start);
                        let mut resp = json!({
                            "ok": true,
                            "unsignedPatch": patch,
                            "bindingContext": binding_context,
                            "baseFrontier": patch.base_frontier,
                            "tips": self.repo.causal_heads_at(&patch.base_frontier),
                            "reads": patch.read_deps,
                            "workspaceId": workspace_id,
                            "targetTrack": target_track,
                            "authorization": auth,
                        });
                        if let Some(cs_cand) = unsigned_change_set {
                            resp["protocolFormat"] = json!(ket_crypto::change_set::PROTOCOL_ID);
                            resp["unsignedChangeSet"] = json!(cs_cand);
                        }
                        return Ok(resp);
                    }
                    let mut resp = json!({
                        "ok": true,
                        "unsignedPatch": patch,
                        "workspaceId": workspace_id,
                        "targetTrack": target_track,
                        "authorization": auth,
                    });
                    if let Some(cs_cand) = unsigned_change_set {
                        resp["protocolFormat"] = json!(ket_crypto::change_set::PROTOCOL_ID);
                        resp["unsignedChangeSet"] = json!(cs_cand);
                    }
                    return Ok(resp);
                }
                if self.change_set_publication_active() {
                    let mut rejection = self.reject(
                        &actor_id,
                        "Repository has activated ket-change-set-v1; signedChangeSet is required (PROTOCOL_DOWNGRADE_FORBIDDEN)",
                    );
                    rejection["errorCode"] = json!(
                        ket_crypto::change_set::ChangeSetErrorCode::ProtocolDowngradeForbidden
                            .as_code()
                    );
                    rejection["retryPreparation"] = json!(true);
                    return Ok(rejection);
                }
                if expected_patch_id.is_some_and(|id| id != patch_id)
                    || expected_patch_digest.is_some_and(|d| d != auth.patch_digest_sha512)
                {
                    return Ok(json!({
                        "ok": false,
                        "status": "stale_preparation",
                        "errorCode": "STALE_PREPARATION",
                        "reason": "Prepared patch differs from the current candidate",
                        "retryPreparation": true,
                    }));
                }
                let sig_verify_start = Instant::now();
                let sig_ok = verify_patch_signature(&patch, &key);
                self.last_phase_timings.access_check_us +=
                    ket_core::PhaseTimings::elapsed_us(sig_verify_start);
                if !sig_ok {
                    let mut rejection = self.reject(
                        &actor_id,
                        "Missing or invalid ML-DSA-87 clientSignature. Retry with prepareOnly: true and sign the complete unsignedPatch using ket_crypto::sign_patch.",
                    );
                    rejection["retryPreparation"] = json!(expected_patch_digest.is_none());
                    return Ok(rejection);
                }
                if patch_id.starts_with("p_op_")
                    && (self.tracks.patch_catalog.contains_key(&patch_id)
                        || self.has_committed_patch(&patch_id)
                        || self.repo.pending_patches.iter().any(|p| p.id == patch_id))
                {
                    return Ok(self.reject(&actor_id, "operation_id_conflict"));
                }
                let unresolved_legacy = self.unresolved_legacy_tentative_ids();
                if !unresolved_legacy.is_empty() {
                    let detail = unresolved_legacy
                        .first()
                        .and_then(|id| self.finality.records.get(id))
                        .and_then(|rec| rec.reason.as_deref())
                        .unwrap_or("legacy tentative verification did not complete");
                    return Err(format!(
                        "Cannot advance authoritative frontier while legacy tentative patch(es) remain unresolved ({}): {detail}",
                        unresolved_legacy.join(", ")
                    ));
                }
                let repo_before = self.repo.clone();
                let submitted_patch = patch.clone();
                self.patch_counter += 1;
                self.remember_signer(&key);
                if let Some((cosigner_kp, cosigner_cert)) = cosigner_grant {
                    self.remember_signer(&cosigner_kp);
                    if let Some(cert) = cosigner_cert {
                        self.pending_cosigner_certs.insert(patch_id.clone(), cert);
                    }
                }
                let actor_policy = effective_policy.policy.clone();
                effective_policy.record_cert(self, &patch_id, &target_track);
                let submitted_digest = auth.patch_digest_sha512;
                let submitted_sig = patch.signature.clone();
                self.tracks.record_patch(patch.clone());

                if solve_mode == "queue" {
                    self.repo.submit_patch(patch);
                    let response = json!({
                        "ok": true,
                        "goalId": args["goalId"],
                        "sessionId": args["sessionId"],
                        "metadata": args.get("metadata").cloned().unwrap_or_else(|| json!({})),
                        "status": "queued",
                        "patchId": patch_id,
                        "frontier": self.repo.frontier_id(),
                        "boundSymbols": bound_symbols,
                    });
                    self.record_submission_outcome(
                        &actor_id,
                        &patch_id,
                        &submitted_digest,
                        submitted_sig.as_deref(),
                        operation_id,
                        &response,
                    );
                    return Ok(response);
                }

                self.repo.submit_patch(patch);
                let solve_start = Instant::now();
                let (report, quarantined) = self.solve_and_commit_repo_with_options(
                    &default_track,
                    Some(patch_id.as_str()),
                    Some(&target_track),
                    false,
                    fresh,
                )?;
                let solve_us = solve_start.elapsed().as_secs_f64() * 1e6;
                let landed = report.advanced_patch_ids.contains(&patch_id);
                if !landed && !report.active_superpositions.is_empty() {
                    self.metrics.record("superposition_created", None, &patch_id);
                }
                let component = report
                    .components
                    .iter()
                    .find(|cr| cr.patch_ids.contains(&patch_id));
                let verification = component.and_then(|cr| cr.verification.clone());
                let verification_failed = !landed
                    && (component
                        .is_some_and(|cr| cr.outcome == ket_core::ComponentOutcome::VerificationFailed)
                        || verification.as_ref().is_some_and(|v| !v.ok));
                if verification_failed {
                    if let Some(ref ver) = verification {
                        self.record_blocked_landing(&submitted_patch, &target_track, ver);
                    }
                    self.pending_certs.remove(&patch_id);
                    self.pending_cosigner_certs.remove(&patch_id);
                    if report.advanced_patch_ids.is_empty() {
                        self.repo = repo_before;
                    } else {
                        self.repo.withdraw_patch(&patch_id);
                    }
                }
                if let Some(ref ver) = verification {
                    if self.last_phase_timings.verification_us == 0.0 && ver.timings.total_ms > 0.0
                    {
                        let ver_us = ver.timings.total_ms * 1000.0;
                        self.last_phase_timings.verification_us += ver_us;
                    }
                } else if self.last_phase_timings.verification_us == 0.0 {
                    self.last_phase_timings.verification_us += solve_us;
                }
                let structural_conflicts = component
                    .map_or(&[][..], |cr| cr.structural_conflicts.as_slice());
                let raw_summary = diagnostics::format_verification_summary(
                    landed,
                    verification.as_ref(),
                    structural_conflicts,
                    &report.active_superpositions,
                    &report.active_causal_conflicts,
                    diagnostics::SummaryOptions::default(),
                );
                let summary = self.redaction_snapshot().redact_text(&raw_summary);

                let raw_superpositions = args["raw"].as_bool().unwrap_or(false);
                let rendered_superpositions = superposition::format_superpositions_for_mcp(
                    &report.active_superpositions,
                    &self.repo.graph,
                    Some(&actor_policy),
                    verification.as_ref(),
                    Some(&self.finality),
                    raw_superpositions,
                );

                let mut response = json!({
                    "ok": landed,
                    "goalId": args["goalId"],
                    "sessionId": args["sessionId"],
                    "metadata": args.get("metadata").cloned().unwrap_or_else(|| json!({})),
                    "status": if landed { "collapsed" } else if !report.active_superpositions.is_empty() { "superposition" } else { "held" },
                    "patchId": patch_id,
                    "frontier": report.new_frontier,
                    "finality": self.finality.records.get(&patch_id),
                    "boundSymbols": bound_symbols,
                    "verification": verification,
                    "summary": summary,
                    "activeSuperpositions": rendered_superpositions,
                    "activeCausalConflicts": report.active_causal_conflicts,
                    "quarantinedPatches": quarantined,
                });
                let owned: Vec<_> = report
                    .active_superpositions
                    .iter()
                    .filter(|s| s.variants.iter().any(|v| v.patch_id == patch_id))
                    .filter_map(|s| s.resolution.as_ref())
                    .collect();
                if !owned.is_empty() {
                    response["resolutionOwner"] = json!(owned[0].owner_actor_id);
                    response["canSelfResolve"] = json!(owned
                        .iter()
                        .all(|r| r.can_self_resolve && r.owner_actor_id == actor_id));
                }
                self.record_submission_outcome(
                    &actor_id,
                    &patch_id,
                    &submitted_digest,
                    submitted_sig.as_deref(),
                    operation_id,
                    &response,
                );
                Ok(response)
            }
            "ket_solve" => {
                let Some(actor_id) = args["actorId"]
                    .as_str()
                    .or_else(|| args["requesterId"].as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                else {
                    return Ok(self.reject("", "actorId is required for ket_solve"));
                };
                let (kp, _) = match self.actor_credentials(&actor_id, args) {
                    Ok(ok) => ok,
                    Err(rej) => return Ok(rej),
                };
                let target = json!({});
                let sig = args["signature"]
                    .as_str()
                    .or_else(|| args["clientSignature"].as_str());
                if let Some(prep) = match self.prepare_or_verify_rpc_action(
                    "ket_solve",
                    &actor_id,
                    &kp,
                    &target,
                    args,
                    sig,
                ) {
                    Ok(v) => v,
                    Err(rej) => return Ok(rej),
                } {
                    return Ok(prep);
                }
                let default_track = self.default_landing_track();
                let (report, quarantined) =
                    self.solve_and_commit_repo(&default_track, None, None, false)?;
                Ok(json!({
                    "ok": true,
                    "report": report,
                    "quarantinedPatches": quarantined,
                }))
            }
            "ket_resolve_superposition" | "ket_resolve" => {
                let Some(synth_actor) = args["actorId"].as_str().filter(|id| !id.is_empty()) else {
                    return Ok(self.reject("", "unknown_actor_not_registered"));
                };
                let (key, policy) = match self.actor_credentials(synth_actor, args) {
                    Ok(credentials) => credentials,
                    Err(rejection) => return Ok(rejection),
                };
                let expected_patch_id = args["expectedPatchId"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let expected_patch_digest = args["expectedPatchDigest"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let expected_change_set_id = args["expectedChangeSetId"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let operation_id = args["operationId"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let client_sig = args["clientSignature"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if args["reconcileOnly"].as_bool() == Some(true) {
                    return match self.reconcile_submission_locked(
                        synth_actor,
                        expected_patch_id,
                        expected_patch_digest,
                        client_sig,
                        operation_id,
                        expected_change_set_id,
                        true,
                    ) {
                        Ok(Some(reconciled)) => Ok(reconciled),
                        Ok(None) => Ok(json!({
                            "ok": true,
                            "reconciled": false,
                            "found": false,
                            "safeToRetry": true,
                            "frontier": self.repo.frontier_id(),
                        })),
                        Err(conflict) => Ok(conflict),
                    };
                }
                if args["prepareOnly"].as_bool() != Some(true)
                    && (operation_id.is_some()
                        || expected_change_set_id.is_some()
                        || (expected_patch_id.is_some()
                            && expected_patch_digest.is_some()
                            && client_sig.is_some()))
                {
                    match self.reconcile_submission_locked(
                        synth_actor,
                        expected_patch_id,
                        expected_patch_digest,
                        client_sig,
                        operation_id,
                        expected_change_set_id,
                        true,
                    ) {
                        Ok(Some(reconciled)) => return Ok(reconciled),
                        Ok(None) => {}
                        Err(conflict) => return Ok(conflict),
                    }
                }
                let node_id = args["nodeId"]
                    .as_str()
                    .or_else(|| args["symbol"].as_str())
                    .and_then(|s| self.resolve_symbol_alias(s))
                    .ok_or_else(|| "ket_resolve requires nodeId or symbol".to_string())?;
                let prepare_only = args["prepareOnly"].as_bool() == Some(true);
                if !prepare_only {
                    self.refresh_ownership(None, false);
                }

                let sup = self
                    .repo
                    .active_superpositions
                    .iter()
                    .find(|s| s.node_id == node_id)
                    .cloned()
                    .ok_or_else(|| format!("No active superposition on {node_id}"))?;
                let live_node = self.repo.graph.get_node(&node_id).unwrap_or(&sup.base);
                let access = classify_node_read_access(live_node, Some(&policy.policy));
                if access == NodeReadAccess::Denied {
                    return Ok(self.reject(
                        synth_actor,
                        "Actor lacks read access to resolve superposed node",
                    ));
                }
                if self.resolver_denied(&sup, synth_actor) {
                    return Ok(self.reject(synth_actor, "independent_resolver_required"));
                }
                if args["previewText"] == true {
                    if !prepare_only || access != NodeReadAccess::Full {
                        return Ok(self.reject(
                            synth_actor,
                            "text_preview_requires_full_read_and_prepare_only",
                        ));
                    }
                    return Ok(json!({
                        "ok":true,
                        "parents":sup.variants.iter().map(|v|&v.patch_id).collect::<Vec<_>>(),
                        "textMerge":self.text_merge(&sup)?,
                    }));
                }
                let text_request = args.get("textMerge");
                let source_merge = args["sourceMerge"] == true;
                let resolve_payload = if source_merge {
                    if access != NodeReadAccess::Full
                        || ["code", "take", "baseVariant", "edits", "textMerge"]
                            .iter()
                            .any(|k| !args[*k].is_null())
                        || args["parents"]
                            != json!(sup.variants.iter().map(|v| &v.patch_id).collect::<Vec<_>>())
                    {
                        return Err("sourceMerge requires full read access, exact active parents and no other resolution mode".into());
                    }
                    ket_lang::surgical::ResolvePayload::Code(self.source_merge(&sup)?)
                } else if let Some(request) = text_request {
                    if access != NodeReadAccess::Full
                        || ["code", "take", "baseVariant", "edits"]
                            .iter()
                            .any(|k| !args[*k].is_null())
                    {
                        return Err(
                            "textMerge requires full read access and no other resolution mode"
                                .into(),
                        );
                    }
                    let request: text::Request =
                        serde_json::from_value(request.clone()).map_err(|e| e.to_string())?;
                    if request.strategy != ket_lang::text_merge::STRATEGY
                        || request.parents
                            != sup
                                .variants
                                .iter()
                                .map(|v| v.patch_id.clone())
                                .collect::<Vec<_>>()
                    {
                        return Err("Stale variants or incompatible text strategy".into());
                    }
                    let plan = self.text_merge(&sup)?;
                    let merged = plan.resolve(&request.choices)?;
                    if self.registry.claims_path(
                        sup.base.file_path.as_deref().unwrap_or_default(),
                        merged.as_bytes(),
                    ) {
                        return Err("Merged bytes belong to another handler".into());
                    }
                    ket_lang::surgical::ResolvePayload::Code(merged)
                } else {
                    ket_lang::surgical::parse_resolve_payload(args, name)?
                };
                if !matches!(
                    resolve_payload,
                    ket_lang::surgical::ResolvePayload::Code(_)
                ) && access != NodeReadAccess::Full
                {
                    return Ok(self.reject(
                        synth_actor,
                        "Cannot resolve redacted or confidential node using take or baseVariant",
                    ));
                }
                let code = if sup.base.kind == NodeKind::Asset
                    && resolve_payload.variant_index().is_some()
                {
                    let mut hydrated = sup.clone();
                    for variant in &mut hydrated.variants {
                        let mut node = sup.base.clone();
                        node.body.clone_from(&variant.body);
                        node.blob_ref = variant.blob_ref.clone().map(Box::new);
                        variant.body = self.text_asset(&node)?;
                        variant.blob_ref = None;
                    }
                    ket_lang::surgical::synthesize_resolve_code(
                        &resolve_payload,
                        &hydrated,
                        &self.repo.graph,
                    )?
                } else {
                    ket_lang::surgical::synthesize_resolve_code(
                        &resolve_payload,
                        &sup,
                        &self.repo.graph,
                    )?
                };

                let lang = sup.base.language.clone();
                let bound = if let Some(bound) = self.media_variant(&sup, &resolve_payload)? {
                    bound
                } else if source_merge {
                    self.bind_source_merge(&sup, &code)?
                } else if lang == "asset" {
                    self.bind_asset_edit(
                        &self.repo.graph,
                        Some(node_id.as_str()),
                        &sup.base.module,
                        &code,
                    )?
                } else if lang.starts_with(ket_lang::RESOURCE_LANGUAGE_PREFIX) {
                    self.bind_resource_edit(
                        &self.repo.graph,
                        Some(node_id.as_str()),
                        &sup.base.module,
                        &code,
                    )?
                } else {
                    let adapter = self.registry.get_adapter(&lang)?;
                    adapter.bind_edit(
                        &self.repo.graph,
                        &LanguageBindRequest {
                            module: sup.base.module.to_string(),
                            code: code.clone(),
                            target_node_id: Some(node_id.clone()),
                            behavior_tags: vec![],
                        },
                    )?
                };

                let (
                    unified_body,
                    unified_edges,
                    unified_contract,
                    unified_symbol_spans,
                    unified_blob_ref,
                ) = bound
                    .ops
                    .iter()
                    .find_map(|op| match op {
                        GraphOp::MutateBody {
                            new_body,
                            new_edges,
                            new_symbol_spans,
                            new_blob_ref,
                            ..
                        } => Some((
                            new_body.clone(),
                            new_edges.clone(),
                            sup.base.contract.clone(),
                            new_symbol_spans.clone(),
                            new_blob_ref.clone(),
                        )),
                        GraphOp::ChangeContract {
                            new_contract,
                            new_body,
                            new_edges,
                            new_symbol_spans,
                            new_blob_ref,
                            ..
                        } => Some((
                            new_body.clone(),
                            new_edges.clone(),
                            new_contract.clone(),
                            new_symbol_spans.clone(),
                            new_blob_ref.clone(),
                        )),
                        _ => None,
                    })
                    .ok_or_else(|| "Could not extract unified body for resolution".to_string())?;

                let synth_id = format!("p_synth_{}", self.patch_counter + 1);
                let supersedes: Vec<String> =
                    sup.variants.iter().map(|v| v.patch_id.clone()).collect();
                let parents = match parse_explicit_parents(args)? {
                    Some(explicit) => {
                        if explicit != supersedes {
                            return Err(format!(
                                "Invalid causal parents for {synth_id}: resolution parents must match active superposition variants"
                            ));
                        }
                        explicit
                    }
                    None => supersedes.clone(),
                };
                let correlation = ket_core::PatchCorrelation::from_args(args)?;
                let rationale = args["rationale"]
                    .as_str()
                    .unwrap_or("Synthesize superposition");
                let mut synth_patch = CausalPatch {
                    metadata: correlation.metadata,
                    id: synth_id.clone(),
                    author: synth_actor.to_string(),
                    intent: if source_merge {
                        Self::source_intent(&sup.base, rationale)?
                    } else {
                        rationale.to_owned()
                    },
                    goal_id: correlation.goal_id,
                    base_frontier: self.repo.frontier_id(),
                    parents,
                    assumes: bound.assumes,
                    mutates: vec![GraphOp::ResolveSuperposition {
                        node_id: node_id.clone(),
                        unified_contract,
                        unified_body,
                        unified_edges,
                        supersedes,
                        unified_symbol_spans,
                        unified_blob_ref,
                    }],
                    witnesses: vec![],
                    principal: Some(Principal {
                        actor_id: synth_actor.to_string(),
                        actor_type: ActorType::Synthesizer,
                        delegated_by: "ket-operator".to_string(),
                        session_id: correlation.session_id,
                    }),
                    signature: args["clientSignature"].as_str().map(String::from),
                    read_deps: vec![],
                    removed_witnesses: vec![],
                    co_signed: false,
                    authorization: None,
                };
                self.validate_patch_paths(&synth_patch)?;
                self.validate_causal_parents(&synth_patch)?;
                let default_track = sup
                    .resolution
                    .as_ref()
                    .map_or_else(|| self.default_landing_track(), |r| r.target_track.clone());
                let (auth, cosigner_grant) = match self.bind_landing_authorization(
                    &policy,
                    &mut synth_patch,
                    &default_track,
                    "immediate",
                    args,
                    prepare_only,
                ) {
                    Ok(res) => res,
                    Err(reason) => return Ok(self.reject(synth_actor, &reason)),
                };
                if self
                    .tracks
                    .tracks
                    .get(&default_track)
                    .is_none_or(|track| track.require_approval && !synth_patch.co_signed)
                {
                    return Ok(
                        self.reject(synth_actor, "resolution_track_missing_or_requires_approval")
                    );
                }
                let decision = policy.authorize(self, &synth_patch, &default_track);
                if decision != AuthDecision::Allowed {
                    let mut rejection = self.reject(synth_actor, "policy_denied");
                    rejection["decision"] = json!(decision);
                    return Ok(rejection);
                }
                if prepare_only {
                    synth_patch.signature = None;
                    let workspace_id = self.workspace_id();
                    let unsigned_change_set = if self.change_set_publication_active() {
                        let mut header_meta = synth_patch.metadata.clone();
                        if let Some(op_id) = operation_id {
                            header_meta.insert(
                                OPERATION_ID_METADATA_KEY.to_owned(),
                                op_id.to_owned(),
                            );
                        }
                        Some(
                            self.build_change_set_candidate(
                                synth_actor,
                                &synth_patch.intent,
                                synth_patch.goal_id.clone(),
                                header_meta,
                                &synth_patch.base_frontier,
                                &default_track,
                                "immediate",
                                policy.cert.as_ref(),
                                std::slice::from_ref(&synth_patch),
                                synth_patch.co_signed,
                            )
                            .map_err(|e| e.to_string())?,
                        )
                    } else {
                        None
                    };
                    if args["includeBindingContext"] == true {
                        let frontier = self.repo.frontier_id();
                        let mut target_set = BTreeSet::new();
                        target_set.insert(node_id);
                        let extra_stubs = resolve_payload.variant_index().and_then(|idx| {
                            sup.variants.get(idx).map(|v| {
                                binding::collect_variant_stub_ids(
                                    &self.repo.graph,
                                    v,
                                    sup.base.is_span_indexed(),
                                )
                            })
                        });
                        let binding_context = binding::build_binding_context_with_extra_stubs(
                            &self.repo.graph,
                            &workspace_id,
                            &frontier,
                            synth_actor,
                            policy.cert.as_ref().map(|c| c.cert_id.as_str()),
                            &policy.policy,
                            &target_set,
                            &synth_patch.mutates,
                            &synth_patch.assumes,
                            &bound.bound_symbols,
                            std::slice::from_ref(&code),
                            args,
                            extra_stubs.as_ref(),
                        )?;
                        let mut resp = json!({
                            "ok": true,
                            "unsignedPatch": synth_patch,
                            "bindingContext": binding_context,
                            "baseFrontier": frontier,
                            "superposition": sup,
                            "workspaceId": workspace_id,
                            "targetTrack": default_track,
                            "authorization": auth,
                        });
                        if let Some(cs_cand) = unsigned_change_set {
                            resp["protocolFormat"] = json!(ket_crypto::change_set::PROTOCOL_ID);
                            resp["unsignedChangeSet"] = json!(cs_cand);
                        }
                        return Ok(resp);
                    }
                    let mut resp = json!({
                        "ok": true,
                        "unsignedPatch": synth_patch,
                        "workspaceId": workspace_id,
                        "targetTrack": default_track,
                        "authorization": auth,
                    });
                    if let Some(cs_cand) = unsigned_change_set {
                        resp["protocolFormat"] = json!(ket_crypto::change_set::PROTOCOL_ID);
                        resp["unsignedChangeSet"] = json!(cs_cand);
                    }
                    return Ok(resp);
                }
                if self.change_set_publication_active() {
                    let mut rejection = self.reject(
                        synth_actor,
                        "Repository has activated ket-change-set-v1; signedChangeSet is required (PROTOCOL_DOWNGRADE_FORBIDDEN)",
                    );
                    rejection["errorCode"] = json!(
                        ket_crypto::change_set::ChangeSetErrorCode::ProtocolDowngradeForbidden
                            .as_code()
                    );
                    rejection["retryPreparation"] = json!(true);
                    return Ok(rejection);
                }
                if !verify_patch_signature(&synth_patch, &key) {
                    let mut rejection = self.reject(
                        synth_actor,
                        "Missing or invalid ML-DSA-87 resolution signature",
                    );
                    rejection["retryPreparation"] = json!(true);
                    return Ok(rejection);
                }
                let repo_before = self.repo.clone();
                let counter_before = self.patch_counter;
                self.patch_counter += 1;
                self.remember_signer(&key);
                if let Some((cosigner_kp, cosigner_cert)) = cosigner_grant {
                    self.remember_signer(&cosigner_kp);
                    if let Some(cert) = cosigner_cert {
                        self.pending_cosigner_certs.insert(synth_id.clone(), cert);
                    }
                }
                policy.record_cert(self, &synth_id, &default_track);
                let synth_digest = auth.patch_digest_sha512;
                let synth_sig = synth_patch.signature.clone();
                let supersedes_for_response = synth_patch.parents.clone();
                self.repo.submit_patch(synth_patch);
                let (report, quarantined) = self.solve_and_commit_repo(
                    &default_track,
                    Some(synth_id.as_str()),
                    Some(&default_track),
                    false,
                )?;
                let ok = report.advanced_patch_ids.contains(&synth_id);
                if ok {
                    self.metrics.record("superposition_resolved", None, &synth_id);
                } else {
                    self.pending_certs.remove(&synth_id);
                    self.pending_cosigner_certs.remove(&synth_id);
                    if report.advanced_patch_ids.is_empty() {
                        self.repo = repo_before;
                        self.patch_counter = counter_before;
                    } else {
                        self.repo.withdraw_patch(&synth_id);
                        if !self
                            .repo
                            .active_superpositions
                            .iter()
                            .any(|s| s.node_id == node_id)
                        {
                            self.repo.active_superpositions.push(sup.clone());
                        }
                    }
                }
                let verification = report
                    .components
                    .iter()
                    .find(|c| c.patch_ids.contains(&synth_id))
                    .and_then(|c| c.verification.clone());
                if !ok && verification.as_ref().is_some_and(|v| !v.ok) {
                    if let Some(state) = self
                        .repo
                        .active_superpositions
                        .iter_mut()
                        .find(|s| s.node_id == node_id)
                        .and_then(|s| s.resolution.as_mut())
                        .filter(|r| r.owner_actor_id == synth_actor && !r.escalated)
                    {
                        state.attempt_count = state.attempt_count.saturating_add(1);
                    }
                    self.refresh_ownership(None, false);
                }
                let mut payload = json!({
                    "ok": ok,
                    "goalId": args["goalId"],
                    "sessionId": args["sessionId"],
                    "metadata": args.get("metadata").cloned().unwrap_or_else(|| json!({})),
                    "resolutionPatchId": synth_id,
                    "resolvedNodeId": if ok { Some(&node_id) } else { None },
                    "resolverActorId": synth_actor,
                    "supersedes": supersedes_for_response,
                    "frontier": self.repo.frontier_id(),
                    "remainingSuperpositions": self.repo.active_superpositions.len(),
                    "quarantinedPatches": quarantined,
                });
                let reviewed = self
                    .repo
                    .active_superpositions
                    .iter()
                    .find(|s| s.node_id == node_id)
                    .unwrap_or(&sup);
                add_ownership(&mut payload, reviewed);
                payload["witnessIds"] = json!(sup
                    .variants
                    .iter()
                    .flat_map(|v| v.witnesses.iter().map(|w| &w.id))
                    .collect::<BTreeSet<_>>());
                if let Some(ver) = verification {
                    payload["verification"] = json!(ver);
                }
                if ok {
                    self.record_submission_outcome(
                        synth_actor,
                        &synth_id,
                        &synth_digest,
                        synth_sig.as_deref(),
                        operation_id,
                        &payload,
                    );
                }
                Ok(payload)
            }
            "ket_withdraw" => {
                let pid = args["patchId"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "ket_withdraw requires patchId".to_string())?;
                let Some(actor_id) = args["actorId"]
                    .as_str()
                    .or_else(|| args["requesterId"].as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                else {
                    return Ok(self.reject("", "actorId is required for ket_withdraw"));
                };
                let (kp, eff) = match self.actor_credentials(&actor_id, args) {
                    Ok(ok) => ok,
                    Err(rej) => return Ok(rej),
                };
                if let Some(pending) = self.repo.pending_patches.iter().find(|p| p.id == pid) {
                    let is_owner = pending.author == actor_id;
                    if !is_owner && !eff.policy.can_excise_actors && !eff.policy.can_manage_policy {
                        return Ok(self.reject(
                            &actor_id,
                            &format!(
                                "Actor {actor_id} cannot withdraw patch {pid} authored by {} without excision or policy management capability",
                                pending.author
                            ),
                        ));
                    }
                } else if let Some(quarantined) =
                    self.quarantined_patches.iter().find(|q| q.patch_id == pid)
                {
                    let is_owner = quarantined.author == actor_id;
                    if !is_owner && !eff.policy.can_excise_actors && !eff.policy.can_manage_policy {
                        return Ok(self.reject(
                            &actor_id,
                            &format!(
                                "Actor {actor_id} cannot dismiss quarantined patch {pid} authored by {} without excision or policy management capability",
                                quarantined.author
                            ),
                        ));
                    }
                }
                let target = json!({ "patchId": pid });
                let sig = args["signature"]
                    .as_str()
                    .or_else(|| args["clientSignature"].as_str());
                if let Some(prep) = match self.prepare_or_verify_rpc_action(
                    "ket_withdraw",
                    &actor_id,
                    &kp,
                    &target,
                    args,
                    sig,
                ) {
                    Ok(v) => v,
                    Err(rej) => return Ok(rej),
                } {
                    return Ok(prep);
                }
                if self
                    .tracks
                    .tracks
                    .values()
                    .any(|track| track.patch_ids.iter().any(|id| id == pid))
                {
                    return Err("Cannot withdraw a patch already in a track".to_string());
                }
                let removed = self.withdraw_patch_locked(pid);
                let before_quarantined = self.quarantined_patches.len();
                self.quarantined_patches.retain(|q| q.patch_id != pid);
                let dismissed_quarantined = self.quarantined_patches.len() < before_quarantined;
                Ok(json!({
                    "ok": removed || dismissed_quarantined,
                    "patchId": pid,
                    "dismissedQuarantined": dismissed_quarantined,
                }))
            }
            "ket_story" => {
                let gid = args["goalId"]
                    .as_str()
                    .ok_or_else(|| "ket_story requires goalId".to_string())?;
                let actor_policy = if let Some(actor_id) = args["actorId"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    match self.resolve_actor_authority_from_args(actor_id, args) {
                        Ok((_, eff, _)) => Some(eff.policy),
                        Err((reason, cert_decision)) => {
                            self.metrics.record("security_rejected", None, actor_id);
                            return Ok(reject_read(&reason, cert_decision));
                        }
                    }
                } else {
                    None
                };
                let filters = ket_core::PatchCorrelation::from_args(args)?;
                let mut entries = self.narrative.story_for_goal(gid);
                entries.retain(|entry| {
                    (filters.session_id.is_none() || filters.session_id == entry.session_id)
                        && filters
                            .metadata
                            .iter()
                            .all(|(key, value)| entry.metadata.get(key) == Some(value))
                });
                let filtered = if let Some(ref pol) = actor_policy {
                    let before = entries.len();
                    let log_slice = self.log.entries.try_as_slice()?;
                    entries.retain(|entry| {
                        let patch_opt =
                            self.tracks.patch_catalog.get(&entry.patch_id).or_else(|| {
                            log_slice
                                .iter()
                                .find(|le| le.patch.id == entry.patch_id)
                                .map(|le| &le.patch)
                        });
                        patch_opt.is_none_or(|patch| {
                            patch.mutates.iter().all(|op| {
                                self.repo
                                    .graph
                                    .get_node(op.target_node_id())
                                    .is_none_or(|n| {
                                        classify_node_read_access(n, Some(pol))
                                            != NodeReadAccess::Denied
                                    })
                            })
                        })
                    });
                    entries.len() != before
                } else {
                    false
                };
                Ok(json!({
                    "ok": true,
                    "goalId": gid,
                    "entries": entries,
                    "filtered": filtered,
                }))
            }
            "ket_releases" => {
                crate::releases::discovery(&self.releases, &self.release_trust_roots, args)
            }
            "ket_tracks" => {
                let actor_policy = if let Some(actor_id) = args["actorId"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    match self.resolve_actor_authority_from_args(actor_id, args) {
                        Ok((_, eff, _)) => Some(eff.policy),
                        Err((reason, cert_decision)) => {
                            self.metrics.record("security_rejected", None, actor_id);
                            return Ok(reject_read(&reason, cert_decision));
                        }
                    }
                } else {
                    None
                };
                let raw = self.filter_tracks_snapshot_for_policy(
                    self.tracks_full_snapshot_json(),
                    actor_policy.as_ref(),
                );
                let mut bounded = discovery::bound_tracks_response(&raw, args)?;
                if raw["filtered"] == true {
                    bounded["filtered"] = json!(true);
                }
                Ok(bounded)
            }
            "ket_track_show" => {
                let name = args["name"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("name required for ket_track_show")?;
                let track = self
                    .tracks
                    .tracks
                    .get(name)
                    .ok_or_else(|| format!("Unknown track: {name}"))?;
                let default_landing = self.default_landing_track();
                let default_proposal_base = self.default_proposal_base();
                Ok(json!({
                    "ok": true,
                    "track": self.track_view_json(track, &default_landing, &default_proposal_base),
                    "defaultLanding": default_landing,
                    "defaultProposalBase": default_proposal_base,
                }))
            }
            "ket_track_create" => {
                let name = args["name"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("name required for ket_track_create")?;
                ket_core::validate_track_name(name)?;
                let Some(actor) = args["actorId"]
                    .as_str()
                    .or_else(|| args["requesterId"].as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                else {
                    return Ok(self.reject("", "actorId is required for ket_track_create"));
                };
                let (kp, eff) = match self.actor_credentials(&actor, args) {
                    Ok(ok) => ok,
                    Err(rej) => return Ok(rej),
                };
                if !eff.policy.can_manage_policy {
                    return Ok(self.reject(
                        &actor,
                        &format!("Principal {actor} lacks policy management capability (canManagePolicy)"),
                    ));
                }
                let from_track = args["fromTrack"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from);
                let integrate_from: Vec<String> = match args.get("integrateFrom") {
                    None | Some(Value::Null) => Vec::new(),
                    Some(Value::Array(arr)) => arr
                        .iter()
                        .filter_map(|v| {
                            v.as_str()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(String::from)
                        })
                        .collect(),
                    Some(_) => return Err("integrateFrom must be an array of track names".into()),
                };
                let require_approval = args["requireApproval"].as_bool().unwrap_or(false);
                let min_verification_tier = match args["minVerificationTier"].as_str() {
                    Some(raw) => VerificationTier::parse(raw)?,
                    None => VerificationTier::None,
                };
                let secret_scope = match args.get("secretScope") {
                    None => SecretScopeConfig::Default,
                    Some(Value::Null) => SecretScopeConfig::Disabled,
                    Some(Value::String(raw)) => SecretScopeConfig::parse_cli(raw)?,
                    Some(_) => return Err("secretScope must be a scope string or null".into()),
                };
                let protected = args["protected"].as_bool().unwrap_or(false);
                let init_secret_scope = args["initSecretScope"].as_bool().unwrap_or(false);
                let def = TrackDefinition {
                    allowed_builder_ids: vec![],
                    integrate_from,
                    require_approval,
                    min_verification_tier,
                    secret_scope,
                    protected,
                };
                let target = json!({
                    "name": name,
                    "fromTrack": from_track,
                    "definition": def,
                    "initSecretScope": init_secret_scope,
                });
                let sig = args["signature"]
                    .as_str()
                    .or_else(|| args["clientSignature"].as_str());
                if let Some(prep) = match self.prepare_or_verify_rpc_action(
                    "ket_track_create",
                    &actor,
                    &kp,
                    &target,
                    args,
                    sig,
                ) {
                    Ok(v) => v,
                    Err(rej) => return Ok(rej),
                } {
                    return Ok(prep);
                }
                self.remember_signer(&kp);
                let seed = from_track
                    .as_deref()
                    .map(|src| crate::releases::lookup(&self.releases, &self.tracks, src))
                    .transpose()?
                    .flatten();
                let created = if let Some(r) = seed {
                    let graph = self
                        .release_graph(from_track.as_deref().unwrap())?
                        .ok_or("Unknown release")?;
                    let ids = r
                        .snapshot
                        .batches
                        .iter()
                        .flatten()
                        .cloned()
                        .collect::<Vec<_>>();
                    let materialized = self.tracks.materialize_graph_with(&ids, |g, p| {
                        let touched = ket_lang::collect_touched_node_ids(std::slice::from_ref(p));
                        self.registry.relink_incremental(g, &touched).map(|_| ())
                    })?;
                    if materialized != graph {
                        return Err("Release cannot be reproduced by a Track".into());
                    }
                    let mut created = self.tracks.create_track(name, None, def)?;
                    created.frontier_index = ids.len();
                    created.patch_ids = ids;
                    self.tracks.tracks.insert(name.to_owned(), created.clone());
                    created
                } else {
                    self.tracks.create_track(
                        name,
                        from_track
                            .as_deref()
                            .map(|s| s.strip_prefix("track:").unwrap_or(s)),
                        def,
                    )?
                };
                self.tracks_config = Some(self.tracks.to_config());
                let scope_initialized = if let Some(ref scope_id) = created.resolved_secret_scope()
                {
                    self.maybe_init_track_secret_scope(scope_id, &actor, init_secret_scope)?
                } else {
                    false
                };
                self.metrics
                    .record("track_created", None, format!("{name}:{actor}"));
                let default_landing = self.default_landing_track();
                let default_proposal_base = self.default_proposal_base();
                Ok(json!({
                    "ok": true,
                    "track": self.track_view_json(&created, &default_landing, &default_proposal_base),
                    "secretScopeInitialized": scope_initialized,
                    "defaultLanding": default_landing,
                    "defaultProposalBase": default_proposal_base,
                }))
            }
            "ket_track_update" => {
                let name = args["name"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("name required for ket_track_update")?;
                let Some(actor) = args["actorId"]
                    .as_str()
                    .or_else(|| args["requesterId"].as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                else {
                    return Ok(self.reject("", "actorId is required for ket_track_update"));
                };
                let (kp, eff) = match self.actor_credentials(&actor, args) {
                    Ok(ok) => ok,
                    Err(rej) => return Ok(rej),
                };
                if !eff.policy.can_manage_policy {
                    return Ok(self.reject(
                        &actor,
                        &format!("Principal {actor} lacks policy management capability (canManagePolicy)"),
                    ));
                }
                let require_approval = args.get("requireApproval").and_then(Value::as_bool);
                let integrate_from = match args.get("integrateFrom") {
                    None => None,
                    Some(Value::Null) => Some(Vec::new()),
                    Some(Value::Array(arr)) => Some(
                        arr.iter()
                            .filter_map(|v| {
                                v.as_str()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(String::from)
                            })
                            .collect(),
                    ),
                    Some(_) => return Err("integrateFrom must be an array of track names".into()),
                };
                let min_verification_tier = match args.get("minVerificationTier") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(raw)) => Some(VerificationTier::parse(raw)?),
                    Some(_) => return Err("minVerificationTier must be a string".into()),
                };
                let secret_scope = match args.get("secretScope") {
                    None => None,
                    Some(Value::Null) => Some(SecretScopeConfig::Disabled),
                    Some(Value::String(raw)) => Some(SecretScopeConfig::parse_cli(raw)?),
                    Some(_) => return Err("secretScope must be a scope string or null".into()),
                };
                let protected = args.get("protected").and_then(Value::as_bool);
                let target = json!({
                    "name": name,
                    "requireApproval": require_approval,
                    "integrateFrom": integrate_from,
                    "minVerificationTier": min_verification_tier,
                    "secretScope": secret_scope,
                    "protected": protected,
                });
                let sig = args["signature"]
                    .as_str()
                    .or_else(|| args["clientSignature"].as_str());
                if let Some(prep) = match self.prepare_or_verify_rpc_action(
                    "ket_track_update",
                    &actor,
                    &kp,
                    &target,
                    args,
                    sig,
                ) {
                    Ok(v) => v,
                    Err(rej) => return Ok(rej),
                } {
                    return Ok(prep);
                }
                self.remember_signer(&kp);
                let updated = self.tracks.update_track(
                    name,
                    TrackUpdate {
                        require_approval,
                        integrate_from,
                        min_verification_tier,
                        secret_scope,
                        protected,
                    },
                )?;
                self.tracks_config = Some(self.tracks.to_config());
                if let Some(ref scope_id) = updated.resolved_secret_scope() {
                    let _ = self.maybe_init_track_secret_scope(scope_id, &actor, false)?;
                }
                self.reevaluate_open_proposals("track_policy_updated", &[]);
                let default_landing = self.default_landing_track();
                let default_proposal_base = self.default_proposal_base();
                Ok(json!({
                    "ok": true,
                    "track": self.track_view_json(&updated, &default_landing, &default_proposal_base),
                    "defaultLanding": default_landing,
                    "defaultProposalBase": default_proposal_base,
                }))
            }
            "ket_track_set_default" => {
                let Some(actor) = args["actorId"]
                    .as_str()
                    .or_else(|| args["requesterId"].as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                else {
                    return Ok(self.reject("", "actorId is required for ket_track_set_default"));
                };
                let (kp, eff) = match self.actor_credentials(&actor, args) {
                    Ok(ok) => ok,
                    Err(rej) => return Ok(rej),
                };
                if !eff.policy.can_manage_policy {
                    return Ok(self.reject(
                        &actor,
                        &format!("Principal {actor} lacks policy management capability (canManagePolicy)"),
                    ));
                }
                let default_landing = args["defaultLanding"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from);
                let default_proposal_base = args["defaultProposalBase"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from);
                if default_landing.is_none() && default_proposal_base.is_none() {
                    return Err(
                        "ket_track_set_default requires defaultLanding and/or defaultProposalBase"
                            .into(),
                    );
                }
                let target = json!({
                    "defaultLanding": default_landing,
                    "defaultProposalBase": default_proposal_base,
                });
                let sig = args["signature"]
                    .as_str()
                    .or_else(|| args["clientSignature"].as_str());
                if let Some(prep) = match self.prepare_or_verify_rpc_action(
                    "ket_track_set_default",
                    &actor,
                    &kp,
                    &target,
                    args,
                    sig,
                ) {
                    Ok(v) => v,
                    Err(rej) => return Ok(rej),
                } {
                    return Ok(prep);
                }
                self.remember_signer(&kp);
                let (dl, dpb) = self.tracks.set_defaults(
                    default_landing.as_deref(),
                    default_proposal_base.as_deref(),
                )?;
                self.tracks_config = Some(self.tracks.to_config());
                Ok(json!({
                    "ok": true,
                    "defaultLanding": dl,
                    "defaultProposalBase": dpb,
                }))
            }
            "ket_track_delete" => {
                let name = args["name"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("name required for ket_track_delete")?;
                let Some(actor) = args["actorId"]
                    .as_str()
                    .or_else(|| args["requesterId"].as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                else {
                    return Ok(self.reject("", "actorId is required for ket_track_delete"));
                };
                let (kp, eff) = match self.actor_credentials(&actor, args) {
                    Ok(ok) => ok,
                    Err(rej) => return Ok(rej),
                };
                if !eff.policy.can_manage_policy {
                    return Ok(self.reject(
                        &actor,
                        &format!("Principal {actor} lacks policy management capability (canManagePolicy)"),
                    ));
                }
                let target = json!({ "name": name });
                let sig = args["signature"]
                    .as_str()
                    .or_else(|| args["clientSignature"].as_str());
                if let Some(prep) = match self.prepare_or_verify_rpc_action(
                    "ket_track_delete",
                    &actor,
                    &kp,
                    &target,
                    args,
                    sig,
                ) {
                    Ok(v) => v,
                    Err(rej) => return Ok(rej),
                } {
                    return Ok(prep);
                }
                self.remember_signer(&kp);
                let deleted = self.tracks.delete_track(name)?;
                self.tracks_config = Some(self.tracks.to_config());
                self.metrics
                    .record("track_deleted", None, format!("{name}:{actor}"));
                Ok(json!({
                    "ok": true,
                    "deleted": deleted.name,
                    "defaultLanding": self.default_landing_track(),
                    "defaultProposalBase": self.default_proposal_base(),
                }))
            }
            "ket_proposal_inspect"
            | "ket_proposal_revise"
            | "ket_proposal_verify"
            | "ket_proposal_review"
            | "ket_proposal_withdraw" => self.proposal_action(name, args),
            "ket_goal_create" | "ket_goal_complete" | "ket_goal_revert" => {
                self.goal_action(name, args)
            }
            "ket_proposal_create" => {
                let slug = args["slug"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("slug required")?;
                if self.tracks.proposals.contains_key(slug)
                    || self.proposal_journal.contains_key(slug)
                {
                    return Err(format!("Proposal {slug} already exists"));
                }
                let actor_opt = args["actorId"].as_str().map(str::trim).filter(|s| !s.is_empty());
                let author_opt = args["author"].as_str().map(str::trim).filter(|s| !s.is_empty());
                if let (Some(a), Some(b)) = (author_opt, actor_opt) {
                    if a != b {
                        return Ok(self.reject(b, "author and actorId must match for ket_proposal_create"));
                    }
                }
                let Some(creator) = actor_opt.or(author_opt).map(String::from) else {
                    return Ok(self.reject("", "actorId is required for ket_proposal_create"));
                };
                let (kp, eff) = match self.actor_credentials(&creator, args) {
                    Ok(ok) => ok,
                    Err(rej) => return Ok(rej),
                };
                let base_track = args["baseTrack"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map_or_else(|| self.default_proposal_base(), String::from);
                if !self.tracks.tracks.contains_key(&base_track) {
                    return Err(format!("Unknown base track: {base_track}"));
                }
                if let Some(scope) = eff.cert.as_ref().and_then(|c| c.scope.as_ref()) {
                    if !allows_pattern(&scope.allowed_tracks, &base_track) {
                        return Ok(self.reject(
                            &creator,
                            &format!("Actor {creator} certificate scope does not cover baseTrack {base_track}"),
                        ));
                    }
                }
                let (patch_ids, goal) = self.submission_patches(args)?;
                let completing = if args["complete"] == true {
                    Some(goal.as_deref().ok_or("Specify --goal with --complete")?)
                } else {
                    None
                };
                if eff
                    .cert
                    .as_ref()
                    .and_then(|c| c.scope.as_ref()?.pinned_goal_id.as_deref())
                    .is_some_and(|pin| Some(pin) != goal.as_deref())
                {
                    return Err("Outside pinned Goal".into());
                }
                self.guard_goals(&patch_ids, &base_track, completing)?;
                let mut derived_authors = self.derive_verified_patch_authors(&patch_ids)?;
                if derived_authors.is_empty() {
                    derived_authors.insert(creator.clone());
                }
                let mut target = json!({
                    "slug": slug,
                    "baseTrack": base_track,
                    "patchIds": patch_ids,
                });
                if goal.is_some() {
                    target["goalId"] = json!(goal);
                    if let Some(id) = completing {
                        target["complete"] = json!(true);
                        self.signable_members(id, &mut target)?;
                    }
                }
                let sig = args["signature"]
                    .as_str()
                    .or_else(|| args["clientSignature"].as_str());
                if let Some(prep) = match self.prepare_or_verify_rpc_action(
                    "ket_proposal_create",
                    &creator,
                    &kp,
                    &target,
                    args,
                    sig,
                ) {
                    Ok(v) => v,
                    Err(rej) => return Ok(rej),
                } {
                    return Ok(prep);
                }
                let prop = self.tracks.create_proposal_with_authors(
                    slug,
                    derived_authors.into_iter().collect(),
                    &base_track,
                    patch_ids,
                )?;
                if let Some(id) = completing {
                    self.record_completion(id, name, &creator, target, args)?;
                }
                self.submit_revision(&prop, &creator, goal);
                self.request_integration(&prop, &eff);
                Ok(json!({ "ok": true, "proposal": prop, "revision": 1 }))
            }
            "ket_proposal_combine" => {
                let slug = args["slug"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("slug required")?;
                if self.tracks.proposals.contains_key(slug)
                    || self.proposal_journal.contains_key(slug)
                {
                    return Err(format!("Proposal {slug} already exists"));
                }
                let actor_opt = args["actorId"].as_str().map(str::trim).filter(|s| !s.is_empty());
                let author_opt = args["author"].as_str().map(str::trim).filter(|s| !s.is_empty());
                if let (Some(a), Some(b)) = (author_opt, actor_opt) {
                    if a != b {
                        return Ok(self.reject(b, "author and actorId must match for ket_proposal_combine"));
                    }
                }
                let Some(creator) = actor_opt.or(author_opt).map(String::from) else {
                    return Ok(self.reject("", "actorId is required for ket_proposal_combine"));
                };
                let (kp, eff) = match self.actor_credentials(&creator, args) {
                    Ok(ok) => ok,
                    Err(rej) => return Ok(rej),
                };
                let base_track = args["baseTrack"].as_str();
                if let (Some(bt), Some(scope)) = (base_track, eff.cert.as_ref().and_then(|c| c.scope.as_ref())) {
                    if !allows_pattern(&scope.allowed_tracks, bt) {
                        return Ok(self.reject(
                            &creator,
                            &format!("Actor {creator} certificate scope does not cover baseTrack {bt}"),
                        ));
                    }
                }
                let source_slugs: Vec<String> = args["sourceSlugs"]
                    .as_array()
                    .ok_or("sourceSlugs array required")?
                    .iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect();
                let mut combined_patch_ids = Vec::new();
                let mut seen_pids = BTreeSet::new();
                let mut source_fallback_authors = BTreeSet::new();
                for src in &source_slugs {
                    let prop = self
                        .tracks
                        .proposals
                        .get(src)
                        .ok_or_else(|| format!("Unknown source proposal: {src}"))?;
                    if prop.patch_ids.is_empty() {
                        source_fallback_authors.extend(prop.all_authors());
                    }
                    for pid in &prop.patch_ids {
                        if seen_pids.insert(pid.clone()) {
                            combined_patch_ids.push(pid.clone());
                        }
                    }
                }
                let mut derived_authors = self.derive_verified_patch_authors(&combined_patch_ids)?;
                derived_authors.extend(source_fallback_authors);
                if derived_authors.is_empty() {
                    derived_authors.insert(creator.clone());
                }
                let destination = base_track.or_else(|| {
                    source_slugs
                        .first()
                        .map(|src| self.tracks.proposals[src].base_track.as_str())
                });
                if let (Some(track), Some(scope)) = (
                    destination,
                    eff.cert.as_ref().and_then(|c| c.scope.as_ref()),
                ) {
                    if !allows_pattern(&scope.allowed_tracks, track) {
                        return Ok(self.reject(&creator, "Combined Proposal out of scope"));
                    }
                }
                if let Some(dest) = destination {
                    self.guard_goals(&combined_patch_ids, dest, None)?;
                }
                let target = json!({
                    "slug": slug,
                    "baseTrack": destination,
                    "patchIds": combined_patch_ids,
                    "sourceSlugs": source_slugs,
                });
                let sig = args["signature"]
                    .as_str()
                    .or_else(|| args["clientSignature"].as_str());
                if let Some(prep) = match self.prepare_or_verify_rpc_action(
                    "ket_proposal_combine",
                    &creator,
                    &kp,
                    &target,
                    args,
                    sig,
                ) {
                    Ok(v) => v,
                    Err(rej) => return Ok(rej),
                } {
                    return Ok(prep);
                }
                let composed = self.tracks.compose_proposals_with_authors(
                    slug,
                    Some(derived_authors.into_iter().collect()),
                    &creator,
                    &source_slugs,
                    base_track,
                )?;
                self.submit_revision(&composed.proposal, &creator, None);
                self.request_integration(&composed.proposal, &eff);
                Ok(json!({
                    "ok": true,
                    "proposal": composed.proposal,
                    "sourceSlugs": composed.source_slugs,
                    "structuralConflicts": composed.structural_conflicts,
                    "superpositions": composed.superpositions,
                    "causalConflicts": composed.causal_conflicts,
                }))
            }
            "ket_proposal_approve" => {
                let slug = args["slug"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("slug required")?;
                let Some(approver) = args["approverId"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                else {
                    return Ok(self.reject("", "approverId is required"));
                };
                let prop_snapshot = self
                    .tracks
                    .proposals
                    .get(slug)
                    .cloned()
                    .ok_or_else(|| format!("Unknown proposal: {slug}"))?;
                self.check_expected_revision(&prop_snapshot, args)?;
                let target_track = args["targetTrack"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&prop_snapshot.base_track)
                    .to_string();
                if !self.tracks.tracks.contains_key(&target_track) {
                    return Err(format!("Unknown target track: {target_track}"));
                }
                let mut all_authors = self.derive_verified_patch_authors(&prop_snapshot.patch_ids)?;
                all_authors.extend(prop_snapshot.all_authors());
                if let Some(h) = self.proposal_journal.get(slug) {
                    if !h.proposer.is_empty() {
                        all_authors.insert(h.proposer.clone());
                    }
                }
                if all_authors.contains(&approver) {
                    return Ok(self.reject(
                        &approver,
                        "Author cannot self-approve proposal (separation of duties)",
                    ));
                }
                let cert_val = if args["approverCert"].is_null() {
                    &args["cert"]
                } else {
                    &args["approverCert"]
                };
                let (kp, approver_eff) = match self.resolve_actor_authority(&approver, cert_val) {
                    Ok(ok) => ok,
                    Err((reason, cert_decision)) => {
                        let mut rej = self.reject(
                            &approver,
                            &format!("Approver {approver} is not an authorized principal ({reason})"),
                        );
                        if let Some(d) = cert_decision {
                            rej["certDecision"] = json!(d);
                        }
                        return Ok(rej);
                    }
                };
                if self.external_author(&prop_snapshot.patch_ids, &kp)
                    || self.has_key_alias_with_authors(&kp, &all_authors)
                {
                    return Ok(self.reject(
                        &approver,
                        "COSIGNER_KEY_ALIAS_FORBIDDEN: Approver cannot share a signing key with any proposal author or proposer",
                    ));
                }
                if !self.may_review_revision(&prop_snapshot, &approver_eff) {
                    return Ok(self.reject(&approver, "Proposal read access denied"));
                }
                if !approver_eff.policy.can_approve_proposals {
                    return Ok(self.reject(
                        &approver,
                        &format!("Approver {approver} lacks proposal approval capability (canApproveProposals)"),
                    ));
                }
                if !allows_pattern(&approver_eff.policy.can_approve_tracks, &target_track) {
                    return Ok(self.reject(
                        &approver,
                        &format!(
                            "Approver {approver} is not authorized to approve proposals targeting {target_track}"
                        ),
                    ));
                }
                if let Some(scope) = approver_eff.cert.as_ref().and_then(|c| c.scope.as_ref()) {
                    if !allows_pattern(&scope.allowed_tracks, &target_track) {
                        return Ok(self.reject(
                            &approver,
                            &format!(
                                "Approver {approver} certificate scope does not allow track {target_track}"
                            ),
                        ));
                    }
                }
                let workspace_id = self.workspace_id();
                let frontier = self.repo.frontier_id();
                let base_frontier = prop_snapshot.base_frontier.clone();
                let patch_ids_digest = prop_snapshot.patch_ids_digest();
                let cert_id = approver_eff.cert.as_ref().map(|c| c.cert_id.clone());
                let (_, has_v2) = self.build_proposal_selection(&prop_snapshot.patch_ids)?;
                let use_v3 = has_v2 || args["approvalVersion"].as_u64() == Some(3);
                let integration_context =
                    self.integration_context_json(&prop_snapshot, &target_track)?;
                let integration_context_digest =
                    self.integration_context_digest(&prop_snapshot, &target_track)?;
                if args.get("expectedRevision").is_some_and(|r| r.as_u64() != Some(prop_snapshot.revision.unwrap_or(1)))
                    || args.get("expectedIntegrationContextDigestSha512").is_some_and(|d| d != &integration_context_digest)
                {
                    return Ok(self.reject(&approver, "Proposal revision or integration context changed after preparation"));
                }
                let target = json!({
                    "slug": slug,
                    "targetTrack": target_track,
                    "baseFrontier": base_frontier,
                    "patchIdsDigest": patch_ids_digest,
                    "revision": prop_snapshot.revision.unwrap_or(1),
                    "certId": cert_id,
                    "approvalVersion": if use_v3 { 3 } else { 2 },
                    "integrationContextDigestSha512": integration_context_digest,
                });
                let now_unix = unix_now_secs();
                if args["prepareOnly"].as_bool() == Some(true) {
                    let nonce = match args["nonce"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| {
                            !s.is_empty()
                                && s.len() <= 128
                                && s.bytes().all(|b| b.is_ascii_graphic())
                        }) {
                        Some(n) => n.to_string(),
                        None => match generate_action_nonce() {
                            Ok(n) => n,
                            Err(e) => return Ok(self.reject(&approver, &e)),
                        },
                    };
                    let timestamp = args["timestamp"].as_u64().unwrap_or(now_unix);
                    if use_v3 {
                        let (selection, v3_payload, payload) = self
                            .build_proposal_approval_v3_payload(
                                &prop_snapshot,
                                &target_track,
                                &approver,
                                approver_eff.cert.as_ref(),
                                &nonce,
                                timestamp,
                            )?;
                        return Ok(json!({
                            "ok": true,
                            "action": "ket_proposal_approve",
                            "approvalVersion": 3,
                            "workspaceId": workspace_id,
                            "frontier": frontier,
                            "actorId": approver,
                            "target": target,
                            "nonce": nonce,
                            "timestamp": timestamp,
                            "proposalSelection": selection,
                            "selectionDigestSha512": v3_payload.selection_digest_sha512,
                            "approvalPayload": v3_payload,
                            "integrationContext": integration_context,
                            "integrationContextDigestSha512": integration_context_digest,
                            "canonicalPayload": String::from_utf8_lossy(&payload),
                            "canonicalPayloadB64": B64.encode(&payload),
                        }));
                    }
                    let payload = canonical_proposal_approval_payload(
                        &workspace_id,
                        slug,
                        &target_track,
                        &base_frontier,
                        &patch_ids_digest,
                        &approver,
                        cert_id.as_deref(),
                        &nonce,
                        timestamp,
                    )?;
                    return Ok(json!({
                        "ok": true,
                        "action": "ket_proposal_approve",
                        "approvalVersion": 2,
                        "workspaceId": workspace_id,
                        "frontier": frontier,
                        "actorId": approver,
                        "target": target,
                        "nonce": nonce,
                        "timestamp": timestamp,
                        "integrationContext": integration_context,
                        "integrationContextDigestSha512": integration_context_digest,
                        "canonicalPayload": String::from_utf8_lossy(&payload),
                        "canonicalPayloadB64": B64.encode(&payload),
                    }));
                }
                let sig = args["approverSignature"]
                    .as_str()
                    .or_else(|| args["signature"].as_str())
                    .or_else(|| args["clientSignature"].as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let Some(sig) = sig else {
                    let mut rej = self.reject(
                        &approver,
                        "Missing ML-DSA-87 signature for ket_proposal_approve. Prepare with prepareOnly: true or sign canonical_proposal_approval_payload client-side.",
                    );
                    rej["retryPreparation"] = json!(true);
                    return Ok(rej);
                };
                let Some(nonce) = args["nonce"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| {
                        !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_graphic())
                    })
                else {
                    let mut rej = self.reject(
                        &approver,
                        "Missing or invalid replay-protection nonce for ket_proposal_approve",
                    );
                    rej["retryPreparation"] = json!(true);
                    return Ok(rej);
                };
                let Some(timestamp) = args["timestamp"].as_u64() else {
                    let mut rej = self.reject(
                        &approver,
                        "Missing Unix timestamp for ket_proposal_approve",
                    );
                    rej["retryPreparation"] = json!(true);
                    return Ok(rej);
                };
                if timestamp.saturating_add(DEFAULT_ACTION_MAX_AGE_SECS) < now_unix
                    || timestamp > now_unix.saturating_add(DEFAULT_ACTION_MAX_AGE_SECS)
                {
                    let mut rej = self.reject(
                        &approver,
                        &format!(
                            "Stale or out-of-window timestamp {timestamp} for ket_proposal_approve (allowed window +/-{DEFAULT_ACTION_MAX_AGE_SECS}s)"
                        ),
                    );
                    rej["retryPreparation"] = json!(true);
                    return Ok(rej);
                }
                if self
                    .consumed_action_nonces
                    .iter()
                    .any(|rec| rec.nonce == nonce)
                {
                    return Ok(self.reject(
                        &approver,
                        &format!("Replay rejected: nonce '{nonce}' has already been consumed"),
                    ));
                }
                let record = if use_v3 {
                    let (_, v3_payload, _) = self.build_proposal_approval_v3_payload(
                        &prop_snapshot,
                        &target_track,
                        &approver,
                        approver_eff.cert.as_ref(),
                        nonce,
                        timestamp,
                    )?;
                    let pk_sha512 = ket_crypto::change_set::public_key_sha512_hex(&kp)
                        .map_err(|e| e.to_string())?;
                    let rec = ProposalApprovalRecord {
                        workspace_id,
                        slug: slug.to_string(),
                        target_track,
                        base_frontier,
                        patch_ids_digest,
                        approver_id: approver.clone(),
                        cert_id,
                        nonce: nonce.to_string(),
                        timestamp,
                        signature: sig.to_string(),
                        approval_version: Some(3),
                        revision: Some(v3_payload.revision),
                        genesis_merkle_root_sha512: Some(v3_payload.genesis_merkle_root_sha512),
                        selection_digest_sha512: Some(v3_payload.selection_digest_sha512),
                        approver_cert_digest_sha256: v3_payload.approver_cert_digest_sha256,
                        approver_public_key_sha512: Some(pk_sha512),
                        integration_context_digest_sha512: Some(integration_context_digest),
                    };
                    if let Err(err) = self.verify_v3_proposal_approval_record(
                        &prop_snapshot,
                        &rec.target_track,
                        &rec,
                        &kp,
                        approver_eff.cert.as_ref(),
                        &all_authors,
                    ) {
                        let mut rej = self.reject(
                            &approver,
                            &format!("Invalid ML-DSA-87 v3 signature for ket_proposal_approve: {err}"),
                        );
                        rej["retryPreparation"] = json!(true);
                        return Ok(rej);
                    }
                    rec
                } else {
                    let payload = canonical_proposal_approval_payload(
                        &workspace_id,
                        slug,
                        &target_track,
                        &base_frontier,
                        &patch_ids_digest,
                        &approver,
                        cert_id.as_deref(),
                        nonce,
                        timestamp,
                    )?;
                    if !kp.verify_bytes(&payload, sig) {
                        let mut rej = self.reject(
                            &approver,
                            "Invalid ML-DSA-87 signature for ket_proposal_approve",
                        );
                        rej["retryPreparation"] = json!(true);
                        return Ok(rej);
                    }
                    ProposalApprovalRecord {
                        workspace_id,
                        slug: slug.to_string(),
                        target_track,
                        base_frontier,
                        patch_ids_digest,
                        approver_id: approver,
                        cert_id,
                        nonce: nonce.to_string(),
                        timestamp,
                        signature: sig.to_string(),
                        approval_version: Some(2),
                        revision: prop_snapshot.revision,
                        genesis_merkle_root_sha512: None,
                        selection_digest_sha512: None,
                        approver_cert_digest_sha256: None,
                        approver_public_key_sha512: None,
                        integration_context_digest_sha512: Some(integration_context_digest),
                    }
                };
                self.record_consumed_action_nonce(nonce, timestamp, now_unix);
                self.remember_signer(&kp);
                if let Some(cert) = approver_eff.cert {
                    self.access
                        .issued_certs
                        .entry(cert.cert_id.clone())
                        .or_insert(cert);
                }
                let prop = self.tracks.record_proposal_approval(slug, record.clone())?;
                self.record_approval(slug, record);
                Ok(json!({ "ok": true, "proposal": prop }))
            }
            "ket_integrate" => {
                let proposal_slug = args["proposalSlug"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let to_track = args["toTrack"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .or_else(|| {
                        proposal_slug
                            .and_then(|slug| self.tracks.proposals.get(slug))
                            .map(|p| p.base_track.clone())
                    })
                    .unwrap_or_else(|| self.default_proposal_base());
                let Some(by) = args["integratedBy"]
                    .as_str()
                    .or_else(|| args["actorId"].as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                else {
                    return Ok(self.reject("", "integratedBy or actorId is required for ket_integrate"));
                };
                let (kp, eff) = match self.actor_credentials(&by, args) {
                    Ok(ok) => ok,
                    Err(rej) => return Ok(rej),
                };
                if !allows_pattern(&eff.policy.can_approve_tracks, &to_track) {
                    return Ok(self.reject(
                        &by,
                        &format!("Principal {by} lacks integration authorization for {to_track} (canApproveTracks)"),
                    ));
                }
                if let Some(scope) = eff.cert.as_ref().and_then(|c| c.scope.as_ref()) {
                    if !allows_pattern(&scope.allowed_tracks, &to_track) {
                        return Ok(self.reject(
                            &by,
                            &format!("Principal {by} certificate scope does not cover {to_track}"),
                        ));
                    }
                }
                let default_landing = self.default_landing_track();
                let from_track = args["fromTrack"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(default_landing.as_str());
                if !self.tracks.tracks.contains_key(&to_track) {
                    return Err(format!("Unknown target track: {to_track}"));
                }
                let target = if let Some(slug) = proposal_slug {
                    let prop = self
                        .tracks
                        .proposals
                        .get(slug)
                        .ok_or_else(|| format!("Unknown proposal: {slug}"))?;
                    if prop.base_track != to_track {
                        return Err("Destination changed. Revise the proposal first".into());
                    }
                    if let Err(reason) = self.check_integration_revision(prop, &to_track) {
                        return Ok(self.reject(&by, &reason));
                    }
                    json!({
                        "proposalSlug": slug,
                        "toTrack": to_track,
                        "baseFrontier": prop.base_frontier,
                        "patchIdsDigest": prop.patch_ids_digest(),
                    })
                } else {
                    let src = self
                        .tracks
                        .tracks
                        .get(from_track)
                        .ok_or_else(|| format!("Unknown source track: {from_track}"))?;
                    json!({
                        "fromTrack": from_track,
                        "toTrack": to_track,
                        "baseFrontier": src.frontier_label(),
                        "patchIdsDigest": proposal_patch_ids_digest(&src.patch_ids),
                    })
                };
                let sig = args["signature"]
                    .as_str()
                    .or_else(|| args["clientSignature"].as_str());
                if let Some(prep) = match self.prepare_or_verify_rpc_action(
                    "ket_integrate",
                    &by,
                    &kp,
                    &target,
                    args,
                    sig,
                ) {
                    Ok(v) => v,
                    Err(rej) => return Ok(rej),
                } {
                    return Ok(prep);
                }
                if let Some(slug) = proposal_slug {
                    let prop = self
                        .tracks
                        .proposals
                        .get(slug)
                        .ok_or_else(|| format!("Unknown proposal: {slug}"))?;
                    let constraints = self.evaluate_proposal_constraints(prop, &to_track);
                    if !constraints.violations.is_empty() {
                        return Ok(self.reject(
                            &by,
                            &format!(
                                "Integration into {to_track} blocked by application constraints: {}",
                                constraints.violations.join("; ")
                            ),
                        ));
                    }
                    let requires_approval = self
                        .tracks
                        .tracks
                        .get(&to_track)
                        .is_some_and(|t| t.require_approval)
                        || constraints.is_subset_of_change_set;
                    if requires_approval {
                        let has_valid_approver = prop
                            .approvals
                            .iter()
                            .any(|rec| self.verify_stored_proposal_approval(prop, &to_track, rec));
                        if !has_valid_approver {
                            return Ok(self.reject(
                                &by,
                                &format!(
                                    "Integration into {to_track} requires approval by an active independent approver with a valid cryptographic approval bound to {to_track} on proposal:{slug}"
                                ),
                            ));
                        }
                    }
                }
                let selected = proposal_slug.map_or_else(
                    || self.tracks.tracks[from_track].patch_ids.clone(),
                    |s| self.tracks.proposals[s].patch_ids.clone(),
                );
                self.guard_goals(&selected, &to_track, None)?;
                let (base_ids, merged_ids) = if let Some(slug) = proposal_slug {
                    self.tracks.proposal_integration_plan(slug, &to_track)?
                } else {
                    self.tracks.track_integration_plan(from_track, &to_track)?
                };
                if let Err(reason) =
                    self.protect_transition(&to_track, &merged_ids[base_ids.len()..], proposal_slug)
                {
                    return Ok(json!({"ok":false,"status":"protected","reason":reason}));
                }
                let (verification, unavailable, scope) = self.verify_track_transition_with_scope(
                    &base_ids,
                    &merged_ids,
                    Some(&to_track),
                )?;
                if let Some(slug) = proposal_slug {
                    let checked = self.tracks.proposals[slug].clone();
                    self.record_verification_with_scope(
                        &checked,
                        &verification,
                        unavailable,
                        Some(&scope),
                    )?;
                }
                if !verification.ok {
                    let mut reasons = verification.type_errors.clone();
                    let counterexample = verification
                        .witness_results
                        .iter()
                        .find_map(|w| (!w.passed).then_some(w.counterexample.as_ref()).flatten())
                        .cloned();
                    for wr in verification.witness_results.iter().filter(|w| !w.passed) {
                        reasons.push(format!(
                            "witness {} failed: {}",
                            wr.witness_id,
                            wr.error.as_deref().unwrap_or("failed")
                        ));
                    }
                    let reason = if reasons.is_empty() {
                        format!("Verification failed before integrating into {to_track}")
                    } else {
                        format!(
                            "Integration into {to_track} blocked by verification: {}",
                            reasons.join("; ")
                        )
                    };
                    let mut resp = json!({
                        "ok": false,
                        "status": if unavailable { "infrastructure_unavailable" } else { "verification_failed" },
                        "retryable": unavailable,
                        "reason": reason,
                        "verification": verification,
                        "verificationScope": scope.to_json(verification.witness_results.len()),
                    });
                    if let Some(ce) = counterexample {
                        resp["counterexample"] = json!(ce);
                    }
                    return Ok(resp);
                }
                if let Err(reason) = self.attestation_gate(
                    &to_track,
                    &merged_ids,
                    proposal_slug,
                    Some(&verification),
                ) {
                    return Ok(self.reject(&by, &reason));
                }
                let track_state = if let Some(slug) = proposal_slug {
                    if let Err(reason) = self.check_manual_gates(&self.tracks.proposals[slug]) {
                        return Ok(self.reject(&by, &reason));
                    }
                    let integrated = self.tracks.integrate_proposal(slug, &to_track, &by)?;
                    self.finish_proposal(slug, "integrated", &by, "");
                    integrated
                } else {
                    self.tracks.integrate_track(from_track, &to_track)?
                };
                self.record_integration(&to_track, &merged_ids[base_ids.len()..]);
                Ok(json!({
                    "ok": true,
                    "target": {
                        "name": track_state.name,
                        "frontierLabel": track_state.frontier_label(),
                        "patchIds": track_state.patch_ids,
                    },
                    "verification": verification,
                }))
            }
            "ket_security_response" => self.security_response(args),
            "ket_excise_actor" => self.tool_excise_actor(args),
            "ket_metrics" => Ok(json!({
                "ok": true,
                "summary": self.metrics.summarize(),
                "verificationCache": self.verification_cache.stats(),
                "memoryAttribution": self.memory_attribution(),
                "searchIndexTelemetry": self.search_read_telemetry(),
            })),
            "ket_config" => {
                let action = args
                    .get("action")
                    .and_then(Value::as_str)
                    .unwrap_or("list");
                let key = args.get("key").and_then(Value::as_str);
                let scope_filter = args.get("scope").and_then(Value::as_str);
                self.inspect_config(action, key, scope_filter, None)
            }
            "ket_readiness" => self.tool_readiness(args),
            "ket_migration_register" => self.tool_migration_register(args),
            "ket_migration_verify" => self.tool_migration_verify(args),
            "ket_migration_status" => self.tool_migration_status(args),
            "ket_migration_cutover" => self.tool_migration_cutover(args),
            "ket_pin_counterexample" => self.tool_pin_counterexample(args),
            other => Err(format!("Unknown ket tool: {other}")),
        }
    }

    fn resolve_counterexample_for_pin(
        &self,
        args: &Value,
    ) -> Result<(String, CounterexampleTrace), String> {
        if !args["counterexample"].is_null() {
            let trace: CounterexampleTrace = serde_json::from_value(args["counterexample"].clone())
                .map_err(|e| format!("Invalid counterexample payload: {e}"))?;
            let source_id = args["source"]
                .as_str()
                .or_else(|| args["patchId"].as_str())
                .or_else(|| args["witnessId"].as_str())
                .or(trace.probe_id.as_deref())
                .or(trace.property_name.as_deref())
                .unwrap_or("inline")
                .to_string();
            return Ok((source_id, trace));
        }

        let query = args["source"]
            .as_str()
            .or_else(|| args["patchId"].as_str())
            .or_else(|| args["witnessId"].as_str())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                "ket_pin_counterexample requires patchId, witnessId, source, or counterexample"
                    .to_string()
            })?;

        if let Some(rec) = self.finality.records.get(query) {
            if let Some(ref trace) = rec.counterexample {
                return Ok((query.to_string(), trace.clone()));
            }
        }
        let stripped = query.strip_prefix("probe:").unwrap_or(query);
        for (pid, rec) in self.finality.records.iter().rev() {
            if let Some(ref trace) = rec.counterexample {
                if trace.probe_id.as_deref() == Some(stripped)
                    || trace.property_name.as_deref() == Some(query)
                {
                    return Ok((pid.clone(), trace.clone()));
                }
            }
        }
        let blocked = self.load_blocked_landings();
        for rec in blocked.iter().rev() {
            if rec.patch_id == query {
                if let Some(trace) = rec.counterexamples.first() {
                    return Ok((rec.patch_id.clone(), trace.clone()));
                }
            }
        }
        for rec in blocked.iter().rev() {
            for trace in &rec.counterexamples {
                if trace.probe_id.as_deref() == Some(stripped)
                    || trace.property_name.as_deref() == Some(query)
                {
                    return Ok((rec.patch_id.clone(), trace.clone()));
                }
            }
        }
        Err(format!(
            "No captured counterexample trace found for '{query}'"
        ))
    }

    fn reconstruct_failing_graph_for_patch(&self, patch_id: &str) -> Option<SemanticGraph> {
        if let Some(target_idx) = self
            .log
            .entries
            .iter()
            .position(|entry| entry.patch.id == patch_id)
        {
            let try_replay = |include_all_excised: bool| -> Option<SemanticGraph> {
                let mut failing = KetRepo::new(self.genesis_graph.clone(), vec![]);
                for entry in &self.log.entries[..=target_idx] {
                    let is_target = entry.patch.id == patch_id;
                    if include_all_excised
                        || is_target
                        || !self.excised_patch_ids.contains(&entry.patch.id)
                    {
                        replay_frontier_batch_on_repo(
                            &self.registry,
                            &mut failing,
                            std::slice::from_ref(&entry.patch),
                        )
                        .ok()?;
                    }
                }
                Some(failing.graph)
            };
            let failing_graph = try_replay(false).or_else(|| try_replay(true))?;
            if failing_graph.merkle_root_hex() != self.repo.graph.merkle_root_hex() {
                return Some(failing_graph);
            }
        }
        let blocked = self.load_blocked_landings();
        let rec = blocked
            .into_iter()
            .rev()
            .find(|r| r.patch_id == patch_id)?;
        let patch = rec.patch?;
        let base_graph = self
            .repo
            .graph_at_frontier(&rec.base_frontier)
            .cloned()
            .or_else(|| self.load_frontier_snapshot_readonly(&rec.base_frontier).ok().flatten())
            .unwrap_or_else(|| self.repo.graph.clone());
        let applied = apply_patch_set(&base_graph, std::slice::from_ref(&patch));
        let mut failing_graph = applied.graph;
        let touched = ket_lang::collect_touched_node_ids(std::slice::from_ref(&patch));
        let _ = self.registry.relink_incremental(&mut failing_graph, &touched);
        if failing_graph.merkle_root_hex() == self.repo.graph.merkle_root_hex() {
            return None;
        }
        Some(failing_graph)
    }

    fn tool_pin_counterexample(&mut self, args: &Value) -> Result<Value, String> {
        let Some(actor_id) = args["actorId"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
        else {
            return Ok(self.reject("", "actorId is required for ket_pin_counterexample"));
        };
        let (key, effective_policy) = match self.actor_credentials(&actor_id, args) {
            Ok(credentials) => credentials,
            Err(rejection) => return Ok(rejection),
        };
        let allow_failing = args["allowFailing"].as_bool() == Some(true);
        if allow_failing
            && !effective_policy.policy.allow_protected_witness_edits
            && !effective_policy.policy.can_manage_policy
        {
            return Ok(self.reject(
                &actor_id,
                &format!(
                    "Actor {actor_id} lacks capability to pin failing witnesses (allowFailing)"
                ),
            ));
        }
        let (source_id, trace) = self.resolve_counterexample_for_pin(args)?;

        let mut target_nodes: Vec<NodeId> = Vec::new();
        if let Some(arr) = args["targetNodes"].as_array() {
            for item in arr {
                if let Some(raw) = item.as_str() {
                    let resolved = self
                        .resolve_symbol_alias(raw)
                        .unwrap_or_else(|| raw.to_string());
                    if !target_nodes.contains(&resolved) {
                        target_nodes.push(resolved);
                    }
                }
            }
        }
        if let Some(single) = args["targetNode"].as_str() {
            let resolved = self
                .resolve_symbol_alias(single)
                .unwrap_or_else(|| single.to_string());
            if !target_nodes.contains(&resolved) {
                target_nodes.push(resolved);
            }
        }
        if target_nodes.is_empty() {
            for nid in &trace.target_nodes {
                if self.repo.graph.get_node(nid).is_some() && !target_nodes.contains(nid) {
                    target_nodes.push(nid.clone());
                }
            }
        }

        let target_node_ref = target_nodes
            .iter()
            .filter_map(|id| self.repo.graph.get_node(id))
            .find(|n| n.kind != NodeKind::Asset && !n.kind.is_secret());
        let language = args["language"]
            .as_str()
            .map(String::from)
            .or_else(|| target_node_ref.map(|n| n.language.to_string()))
            .or_else(|| {
                self.repo
                    .graph
                    .nodes
                    .values()
                    .find(|n| n.kind != NodeKind::Asset && !n.kind.is_secret())
                    .map(|n| n.language.to_string())
            })
            .unwrap_or_else(|| "py".to_string());
        let target_symbol = target_node_ref.map(|n| n.name.as_str());
        let explicit_id = args["newWitnessId"]
            .as_str()
            .or_else(|| args["id"].as_str())
            .or_else(|| {
                (args["patchId"].is_string()
                    || args["source"].is_string()
                    || !args["counterexample"].is_null())
                .then(|| args["witnessId"].as_str())
                .flatten()
            });
        let custom_code = args["code"].as_str();
        let witness = match ket_lang::build_pinned_regression_witness(
            &source_id,
            &trace,
            &language,
            target_nodes,
            target_symbol,
            explicit_id,
            custom_code,
        ) {
            Ok(w) => w,
            Err(reason) => {
                return Ok(json!({
                    "ok": false,
                    "status": "verification_failed",
                    "reason": reason,
                }));
            }
        };

        if self.repo.registered_witnesses.contains_id(&witness.id) {
            return Err(format!(
                "Regression witness '{}' is already registered",
                witness.id
            ));
        }

        let verification =
            self.verify_witnesses_only(&self.repo.graph, std::slice::from_ref(&witness));
        if !verification.ok && !allow_failing {
            let mut reasons = verification.type_errors.clone();
            for wr in verification.witness_results.iter().filter(|w| !w.passed) {
                reasons.push(format!(
                    "{}: {}",
                    wr.witness_id,
                    wr.error.as_deref().unwrap_or("failed")
                ));
            }
            return Ok(json!({
                "ok": false,
                "status": "verification_failed",
                "reason": format!(
                    "Pinned counterexample witness failed on current Frontier: {}",
                    reasons.join("; ")
                ),
                "witness": witness,
                "verification": verification,
            }));
        }

        let failing_patch_id = args["failingPatchId"].as_str().unwrap_or(&source_id);
        let red_to_green_verified =
            if let Some(failing_graph) = self.reconstruct_failing_graph_for_patch(failing_patch_id)
            {
                let failing_verification =
                    self.verify_witnesses_only(&failing_graph, std::slice::from_ref(&witness));
                let witness_failed_on_failing = failing_verification
                    .witness_results
                    .iter()
                    .any(|w| w.witness_id == witness.id && !w.passed);
                if failing_verification.ok || !witness_failed_on_failing {
                    return Ok(json!({
                        "ok": false,
                        "status": "verification_failed",
                        "reason": format!(
                            "Pinned counterexample witness '{}' is vacuous or non-reproducing: it passed on the failing graph for '{}' instead of demonstrating red-to-green detection",
                            witness.id, failing_patch_id
                        ),
                        "witness": witness,
                        "verification": verification,
                        "failingVerification": failing_verification,
                    }));
                }
                verification.ok && witness_failed_on_failing
            } else {
                false
            };

        let default_track = self.default_landing_track();
        let target_track = args["targetTrack"]
            .as_str()
            .unwrap_or(default_track.as_str());
        if !self.tracks.tracks.contains_key(target_track) {
            return Err(format!("Unknown track: {target_track}"));
        }
        let prepare_only = args["prepareOnly"].as_bool() == Some(true);
        let patch_id = format!("p_{}_{}", self.patch_counter + 1, actor_id);
        let mut patch = CausalPatch {
            metadata: std::collections::BTreeMap::new(),
            id: patch_id.clone(),
            author: actor_id.clone(),
            intent: format!("Pin counterexample regression witness {}", witness.id),
            goal_id: args["goalId"].as_str().map(String::from),
            base_frontier: self.repo.frontier_id(),
            parents: self.repo.causal_heads_at(&self.repo.frontier_id()),
            assumes: vec![],
            mutates: vec![],
            witnesses: vec![witness.clone()],
            principal: Some(Principal {
                actor_id: actor_id.clone(),
                actor_type: if self.human_actors.contains(&actor_id) {
                    ActorType::Human
                } else {
                    ActorType::Agent
                },
                delegated_by: "ket-operator".to_string(),
                session_id: None,
            }),
            signature: args["clientSignature"].as_str().map(String::from),
            read_deps: vec![],
            removed_witnesses: vec![],
            co_signed: false,
            authorization: None,
        };

        let (auth, cosigner_grant) = match self.bind_landing_authorization(
            &effective_policy,
            &mut patch,
            target_track,
            "immediate",
            args,
            prepare_only,
        ) {
            Ok(res) => res,
            Err(reason) => {
                self.metrics.record("security_rejected", None, &actor_id);
                return Ok(json!({
                    "ok": false,
                    "status": "security_rejected",
                    "reason": reason,
                }));
            }
        };

        if self
            .tracks
            .tracks
            .get(target_track)
            .is_some_and(|t| t.require_approval)
            && !patch.co_signed
        {
            self.metrics.record("security_rejected", None, &actor_id);
            return Ok(json!({
                "ok": false,
                "status": "security_rejected",
                "reason": format!(
                    "Direct landing into {target_track} requires independent approval"
                ),
            }));
        }

        let decision = effective_policy.authorize(self, &patch, target_track);
        if decision != AuthDecision::Allowed {
            self.metrics.record("security_rejected", None, &patch_id);
            return Ok(json!({
                "ok": false,
                "status": "security_rejected",
                "patchId": patch_id,
                "decision": decision,
            }));
        }

        if prepare_only {
            patch.signature = None;
            return Ok(json!({
                "ok": true,
                "unsignedPatch": patch,
                "witness": witness,
                "workspaceId": self.workspace_id(),
                "authorization": auth,
            }));
        }

        if !verify_patch_signature(&patch, &key) {
            let mut rejection = self.reject(
                &actor_id,
                "Missing or invalid ML-DSA-87 clientSignature for ket_pin_counterexample. Retry with prepareOnly: true and sign unsignedPatch client-side.",
            );
            rejection["retryPreparation"] = json!(true);
            return Ok(rejection);
        }

        self.protect_landings(&[(target_track, &patch)])?;
        let registry = &self.registry;
        let relink_step = |graph: &mut SemanticGraph, patch: &CausalPatch| {
            let touched = ket_lang::collect_touched_node_ids(std::slice::from_ref(patch));
            registry.relink_incremental(graph, &touched).map(|_| ())
        };
        self.tracks
            .validate_land_in_track_with(target_track, &patch, relink_step)?;
        let repo_before = self.repo.clone();
        if let Err(err) = replay_frontier_batch_on_repo(
            &self.registry,
            &mut self.repo,
            std::slice::from_ref(&patch),
        ) {
            self.repo = repo_before;
            return Err(err);
        }
        if let Err(err) =
            self.tracks
                .land_in_track_with(target_track, patch.clone(), relink_step)
        {
            self.repo = repo_before;
            return Err(err);
        }
        self.patch_counter += 1;
        self.remember_signer(&key);
        if let Some((cosigner_kp, _)) = cosigner_grant {
            self.remember_signer(&cosigner_kp);
        }
        self.log.stage(patch)?;
        self.finality
            .settle_with_reason(&patch_id, "Pinned counterexample regression witness");
        self.metrics.record("edit_collapsed", None, &patch_id);

        Ok(json!({
            "ok": true,
            "patchId": patch_id,
            "frontier": self.repo.frontier_id(),
            "witness": witness,
            "sourceId": source_id,
            "verification": verification,
            "redToGreenVerified": red_to_green_verified,
        }))
    }

    fn tool_migration_register(&mut self, args: &Value) -> Result<Value, String> {
        let Some(actor_id) = args["actorId"]
            .as_str()
            .or_else(|| args["requesterId"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
        else {
            return Ok(self.reject("", "actorId is required for ket_migration_register"));
        };
        let (kp, eff) = match self.actor_credentials(&actor_id, args) {
            Ok(ok) => ok,
            Err(rej) => return Ok(rej),
        };
        if !eff.policy.can_manage_policy
            && !eff.policy.can_approve_protected_witnesses
            && !eff.policy.allow_protected_witness_edits
        {
            return Ok(self.reject(
                &actor_id,
                &format!("Actor {actor_id} lacks migration management capability"),
            ));
        }
        let target_lang = args["targetLang"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| "ket_migration_register requires targetLang".to_string())?;
        let sig = args["signature"]
            .as_str()
            .or_else(|| args["clientSignature"].as_str());
        if let Some(module) = args["module"]
            .as_str()
            .filter(|_| args["nodeId"].is_null() && args["symbol"].is_null())
        {
            let target_module = args["targetModule"].as_str();
            let target = json!({
                "module": module,
                "targetLang": target_lang,
                "targetModule": target_module,
            });
            if let Some(prep) = match self.prepare_or_verify_rpc_action(
                "ket_migration_register",
                &actor_id,
                &kp,
                &target,
                args,
                sig,
            ) {
                Ok(v) => v,
                Err(rej) => return Ok(rej),
            } {
                return Ok(prep);
            }
            let nodes = self.migration_register_module_locked(module, target_lang, target_module)?;
            return Ok(json!({
                "ok": true,
                "registeredCount": nodes.len(),
                "migrations": nodes,
            }));
        }
        let source_ref = args["nodeId"]
            .as_str()
            .or_else(|| args["symbol"].as_str())
            .ok_or_else(|| {
                "ket_migration_register requires nodeId, symbol, or module".to_string()
            })?;
        let resolved_source = self
            .resolve_symbol_alias(source_ref)
            .ok_or_else(|| format!("Unknown source node or symbol: {source_ref}"))?;
        let target_ref = args["targetNodeId"]
            .as_str()
            .or_else(|| args["targetSymbol"].as_str());
        let resolved_target = target_ref.map(|tr| {
            self.resolve_symbol_alias(tr)
                .unwrap_or_else(|| tr.to_string())
        });
        let data_witnesses: Vec<DataWitness> = if args["dataWitnesses"].is_null() {
            Vec::new()
        } else {
            let arr = args["dataWitnesses"]
                .as_array()
                .ok_or_else(|| "ket_migration_register dataWitnesses must be an array".to_string())?;
            let mut parsed = Vec::with_capacity(arr.len());
            let mut seen_ids = BTreeSet::new();
            for item in arr {
                let dw: DataWitness = serde_json::from_value(item.clone())
                    .map_err(|e| format!("Invalid dataWitness entry: {e}"))?;
                if dw.id.trim().is_empty() {
                    return Err("DataWitness id must not be empty".to_string());
                }
                if !seen_ids.insert(dw.id.clone()) {
                    return Err(format!("Duplicate DataWitness id '{}'", dw.id));
                }
                parsed.push(dw);
            }
            parsed
        };
        let target = json!({
            "nodeId": resolved_source,
            "targetLang": target_lang,
            "targetNodeId": resolved_target,
            "dataWitnesses": data_witnesses,
        });
        if let Some(prep) = match self.prepare_or_verify_rpc_action(
            "ket_migration_register",
            &actor_id,
            &kp,
            &target,
            args,
            sig,
        ) {
            Ok(v) => v,
            Err(rej) => return Ok(rej),
        } {
            return Ok(prep);
        }
        let entry = self.migration_register_node_locked(
            &resolved_source,
            target_lang,
            resolved_target.as_deref(),
            data_witnesses,
        )?;
        Ok(json!({
            "ok": true,
            "migration": entry,
        }))
    }

    fn tool_migration_verify(&mut self, args: &Value) -> Result<Value, String> {
        let Some(actor_id) = args["actorId"]
            .as_str()
            .or_else(|| args["requesterId"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
        else {
            return Ok(self.reject("", "actorId is required for ket_migration_verify"));
        };
        let (kp, eff) = match self.actor_credentials(&actor_id, args) {
            Ok(ok) => ok,
            Err(rej) => return Ok(rej),
        };
        let source_ref = args["nodeId"]
            .as_str()
            .or_else(|| args["symbol"].as_str())
            .ok_or_else(|| "ket_migration_verify requires nodeId or symbol".to_string())?;
        let resolved_source = self
            .resolve_symbol_alias(source_ref)
            .unwrap_or_else(|| source_ref.to_string());
        let passed_override = args["passed"].as_bool();
        let has_override_cap = eff.policy.can_manage_policy
            || eff.policy.can_approve_protected_witnesses
            || eff.policy.allow_protected_witness_edits;
        if passed_override.is_some() && !has_override_cap {
            return Ok(self.reject(
                &actor_id,
                &format!(
                    "Actor {actor_id} lacks capability to record manual migration verification override (passed)"
                ),
            ));
        }
        if !has_override_cap && !eff.policy.can_land_lens {
            return Ok(self.reject(
                &actor_id,
                &format!("Actor {actor_id} lacks migration verification capability"),
            ));
        }
        let note = args["note"].as_str().map(String::from);
        let witnesses = parse_witnesses_arg(args)?;
        let target = json!({
            "nodeId": resolved_source,
            "passed": passed_override,
            "note": note,
            "witnesses": witnesses,
        });
        let sig = args["signature"]
            .as_str()
            .or_else(|| args["clientSignature"].as_str());
        if let Some(prep) = match self.prepare_or_verify_rpc_action(
            "ket_migration_verify",
            &actor_id,
            &kp,
            &target,
            args,
            sig,
        ) {
            Ok(v) => v,
            Err(rej) => return Ok(rej),
        } {
            return Ok(prep);
        }
        let (entry, verification) =
            self.migration_verify_locked(&resolved_source, passed_override, &witnesses, note)?;
        let live = LivePairState::from_graph(
            &self.repo.graph,
            &entry.node_id,
            entry.target_node_id.as_deref(),
        );
        let equivalent = entry.is_freshly_equivalent(&live);
        Ok(json!({
            "ok": equivalent,
            "migration": entry,
            "verification": verification,
        }))
    }

    fn tool_migration_status(&self, args: &Value) -> Result<Value, String> {
        let filter_ref = args["nodeId"].as_str().or_else(|| args["symbol"].as_str());
        self.migration_status_locked(filter_ref)
    }

    fn tool_migration_cutover(&mut self, args: &Value) -> Result<Value, String> {
        let Some(actor_id) = args["actorId"]
            .as_str()
            .or_else(|| args["requesterId"].as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
        else {
            return Ok(self.reject("", "actorId is required for ket_migration_cutover"));
        };
        let (kp, eff) = match self.actor_credentials(&actor_id, args) {
            Ok(ok) => ok,
            Err(rej) => return Ok(rej),
        };
        if !eff.policy.can_manage_policy
            && !eff.policy.can_approve_protected_witnesses
            && !eff.policy.allow_protected_witness_edits
        {
            return Ok(self.reject(
                &actor_id,
                &format!("Actor {actor_id} lacks migration cutover capability"),
            ));
        }
        let sig = args["signature"]
            .as_str()
            .or_else(|| args["clientSignature"].as_str());
        if let Some(module) = args["module"]
            .as_str()
            .filter(|_| args["nodeId"].is_null() && args["symbol"].is_null())
        {
            let target = json!({ "module": module });
            if let Some(prep) = match self.prepare_or_verify_rpc_action(
                "ket_migration_cutover",
                &actor_id,
                &kp,
                &target,
                args,
                sig,
            ) {
                Ok(v) => v,
                Err(rej) => return Ok(rej),
            } {
                return Ok(prep);
            }
            let cut = self.migration_cutover_module_locked(module)?;
            return Ok(json!({
                "ok": true,
                "cutoverCount": cut.len(),
                "migrations": cut,
            }));
        }
        let source_ref = args["nodeId"]
            .as_str()
            .or_else(|| args["symbol"].as_str())
            .ok_or_else(|| {
                "ket_migration_cutover requires nodeId, symbol, or module".to_string()
            })?;
        let resolved_source = self
            .resolve_symbol_alias(source_ref)
            .unwrap_or_else(|| source_ref.to_string());
        let target = json!({ "nodeId": resolved_source });
        if let Some(prep) = match self.prepare_or_verify_rpc_action(
            "ket_migration_cutover",
            &actor_id,
            &kp,
            &target,
            args,
            sig,
        ) {
            Ok(v) => v,
            Err(rej) => return Ok(rej),
        } {
            return Ok(prep);
        }
        match self.migration_cutover_locked(&resolved_source) {
            Ok(entry) => Ok(json!({
                "ok": true,
                "migration": entry,
            })),
            Err(reason) => {
                let blockers = self
                    .migrations
                    .blocking_dependencies(&self.repo.graph, &resolved_source)
                    .unwrap_or_else(|_| vec![format!("missing:{resolved_source}")]);
                Ok(json!({
                    "ok": false,
                    "nodeId": resolved_source,
                    "reason": reason,
                    "blockingDependencies": blockers,
                }))
            }
        }
    }

    fn migration_register_node_locked(
        &mut self,
        source_ref: &str,
        target_lang: &str,
        target_ref: Option<&str>,
        data_witnesses: Vec<DataWitness>,
    ) -> Result<BilingualNode, String> {
        let node_id = self
            .resolve_symbol_alias(source_ref)
            .ok_or_else(|| format!("Unknown source node or symbol: {source_ref}"))?;
        let source_node = self
            .repo
            .graph
            .get_node(&node_id)
            .ok_or_else(|| format!("Source node not found: {node_id}"))?
            .clone();
        let mut seen_ids = BTreeSet::new();
        for dw in &data_witnesses {
            if dw.id.trim().is_empty() {
                return Err("DataWitness id must not be empty".to_string());
            }
            if !seen_ids.insert(dw.id.clone()) {
                return Err(format!("Duplicate DataWitness id '{}'", dw.id));
            }
        }
        let target_node_id = target_ref.map(|tr| {
            self.resolve_symbol_alias(tr)
                .unwrap_or_else(|| tr.to_string())
        });
        let target_node = target_node_id
            .as_deref()
            .and_then(|tid| self.repo.graph.get_node(tid));
        let entry = BilingualNode {
            node_id: source_node.id.clone(),
            source_lang: source_node.language.to_string(),
            target_lang: target_lang.to_string(),
            source_body_hash: hash_body(&source_node.body),
            target_body_hash: target_node.map(|t| hash_body(&t.body)),
            source_contract_hash: Some(hash_contract(&source_node.contract)),
            target_contract_hash: target_node.map(|t| hash_contract(&t.contract)),
            status: if target_node_id.is_some() {
                MigrationStatus::Draft
            } else {
                MigrationStatus::Unmigrated
            },
            target_node_id,
            data_witnesses,
            last_verification_note: None,
        };
        self.migrations.register(entry.clone());
        Ok(entry)
    }

    fn migration_register_module_locked(
        &mut self,
        module: &str,
        target_lang: &str,
        target_module: Option<&str>,
    ) -> Result<Vec<BilingualNode>, String> {
        let source_nodes: Vec<_> = self
            .repo
            .graph
            .get_nodes_by_module(module)
            .into_iter()
            .filter(|n| {
                n.kind != NodeKind::Asset
                    && !n.kind.is_polyglot_resource()
                    && !n.kind.is_secret()
            })
            .cloned()
            .collect();
        if source_nodes.is_empty() {
            return Err(format!("No source nodes found in module {module}"));
        }
        let mut registered = Vec::with_capacity(source_nodes.len());
        for src in source_nodes {
            let target_node = target_module.and_then(|tm| {
                self.repo
                    .graph
                    .find_by_module_and_name(tm, &src.name)
            });
            let target_id = target_node.map(|t| t.id.clone());
            let entry = BilingualNode {
                node_id: src.id.clone(),
                source_lang: src.language.to_string(),
                target_lang: target_lang.to_string(),
                source_body_hash: hash_body(&src.body),
                target_body_hash: target_node.map(|t| hash_body(&t.body)),
                source_contract_hash: Some(hash_contract(&src.contract)),
                target_contract_hash: target_node.map(|t| hash_contract(&t.contract)),
                status: if target_id.is_some() {
                    MigrationStatus::Draft
                } else {
                    MigrationStatus::Unmigrated
                },
                target_node_id: target_id,
                data_witnesses: vec![],
                last_verification_note: None,
            };
            self.migrations.register(entry.clone());
            registered.push(entry);
        }
        Ok(registered)
    }

    fn migration_verify_locked(
        &mut self,
        source_ref: &str,
        passed_override: Option<bool>,
        witnesses: &[Witness],
        note: Option<String>,
    ) -> Result<(BilingualNode, Option<VerificationResult>), String> {
        let node_id = self
            .resolve_symbol_alias(source_ref)
            .unwrap_or_else(|| source_ref.to_string());
        let Some(existing) = self.migrations.get(&node_id).cloned() else {
            return Err(format!("Node {node_id} is not registered for migration"));
        };
        let live = LivePairState::from_graph(
            &self.repo.graph,
            &node_id,
            existing.target_node_id.as_deref(),
        );
        if let Some(entry) = self.migrations.get_mut(&node_id) {
            entry.sync_with_live(&live);
        }
        if !live.source_exists {
            let msg = format!("Live source node {node_id} not found in semantic graph");
            let entry = self.migrations.get_mut(&node_id).unwrap();
            entry.verify_equivalence(&live, vec![], false);
            entry.last_verification_note = Some(msg);
            return Ok((entry.clone(), None));
        }
        let Some(ref tid) = existing.target_node_id else {
            let msg = format!("Migration for {node_id} has no paired target twin node");
            let entry = self.migrations.get_mut(&node_id).unwrap();
            entry.verify_equivalence(&live, vec![], false);
            entry.last_verification_note = Some(msg);
            return Ok((entry.clone(), None));
        };
        if !live.target_exists {
            let msg = format!("Target twin node {tid} not found in semantic graph");
            let entry = self.migrations.get_mut(&node_id).unwrap();
            entry.verify_equivalence(&live, vec![], false);
            entry.last_verification_note = Some(msg);
            return Ok((entry.clone(), None));
        }

        if passed_override == Some(false) {
            let entry = self.migrations.get_mut(&node_id).unwrap();
            entry.verify_equivalence(&live, vec![], false);
            entry.last_verification_note =
                note.or_else(|| Some("Verification marked failed".to_string()));
            return Ok((entry.clone(), None));
        }

        let source_node = self.repo.graph.get_node(&node_id).unwrap().clone();
        let target_node = self.repo.graph.get_node(tid).unwrap().clone();
        let mut compiled_data_witnesses: Vec<Witness> = Vec::new();
        let mut dw_pairs: Vec<(String, String, String)> = Vec::new();
        for dw in &existing.data_witnesses {
            let src_wid = format!("migration_dw:{}:source:{}", node_id, dw.id);
            let tgt_wid = format!("migration_dw:{}:target:{}", node_id, dw.id);
            let src_w = match ket_lang::compile_data_witness_for_node(
                &source_node,
                src_wid.clone(),
                dw,
            ) {
                Ok(w) => w,
                Err(err) => {
                    let entry = self.migrations.get_mut(&node_id).unwrap();
                    entry.verify_equivalence(&live, vec![], false);
                    entry.last_verification_note = Some(err);
                    return Ok((entry.clone(), None));
                }
            };
            let tgt_w = match ket_lang::compile_data_witness_for_node(
                &target_node,
                tgt_wid.clone(),
                dw,
            ) {
                Ok(w) => w,
                Err(err) => {
                    let entry = self.migrations.get_mut(&node_id).unwrap();
                    entry.verify_equivalence(&live, vec![], false);
                    entry.last_verification_note = Some(err);
                    return Ok((entry.clone(), None));
                }
            };
            compiled_data_witnesses.push(src_w);
            compiled_data_witnesses.push(tgt_w);
            dw_pairs.push((dw.id.clone(), src_wid, tgt_wid));
        }

        let must_execute = passed_override.is_none()
            || !compiled_data_witnesses.is_empty()
            || !witnesses.is_empty();

        let (passed, executed_data_witnesses, ver_opt, derived_note) = if must_execute {
            let mut all_witnesses: Vec<Witness> = witnesses.to_vec();
            all_witnesses.extend(compiled_data_witnesses);
            let ver = self.verify_graph(&self.repo.graph, &all_witnesses);
            let mut executed = Vec::new();
            let mut dw_failures = Vec::new();
            for (dw_id, src_wid, tgt_wid) in &dw_pairs {
                let src_res = ver
                    .witness_results
                    .iter()
                    .find(|r| r.witness_id == *src_wid);
                let tgt_res = ver
                    .witness_results
                    .iter()
                    .find(|r| r.witness_id == *tgt_wid);
                match (src_res, tgt_res) {
                    (Some(sr), Some(tr)) if sr.passed && tr.passed => {
                        executed.push(dw_id.clone());
                    }
                    (Some(sr), _) if !sr.passed => {
                        dw_failures.push(format!(
                            "DataWitness '{dw_id}' failed on source {}: {}",
                            node_id,
                            sr.error.as_deref().unwrap_or("failed")
                        ));
                    }
                    (_, Some(tr)) if !tr.passed => {
                        dw_failures.push(format!(
                            "DataWitness '{dw_id}' failed on target {tid}: {}",
                            tr.error.as_deref().unwrap_or("failed")
                        ));
                    }
                    _ => {
                        dw_failures.push(format!(
                            "DataWitness '{dw_id}' did not execute on both source ({node_id}) and target ({tid})"
                        ));
                    }
                }
            }
            let all_ok = ver.ok
                && dw_failures.is_empty()
                && executed.len() == existing.data_witnesses.len();
            let auto_note = note.or_else(|| {
                if all_ok {
                    Some("Differential verification passed".to_string())
                } else {
                    let mut errs = ver.type_errors.clone();
                    errs.extend(dw_failures);
                    for wr in ver.witness_results.iter().filter(|r| !r.passed) {
                        errs.push(format!(
                            "{}: {}",
                            wr.witness_id,
                            wr.error.as_deref().unwrap_or("failed")
                        ));
                    }
                    Some(format!("Verification failed: {}", errs.join("; ")))
                }
            });
            (all_ok, executed, Some(ver), auto_note)
        } else {
            (true, vec![], None, note)
        };

        let entry = self.migrations.get_mut(&node_id).unwrap();
        entry.verify_equivalence(&live, executed_data_witnesses, passed);
        if derived_note.is_some() {
            entry.last_verification_note = derived_note;
        }
        Ok((entry.clone(), ver_opt))
    }

    fn migration_status_locked(&self, filter_ref: Option<&str>) -> Result<Value, String> {
        let summary = self.migrations.status_summary(&self.repo.graph);
        if let Some(raw_ref) = filter_ref {
            let node_id = self
                .resolve_symbol_alias(raw_ref)
                .unwrap_or_else(|| raw_ref.to_string());
            let entry = summary
                .entries
                .into_iter()
                .find(|e| e.node_id == node_id)
                .ok_or_else(|| format!("Node {node_id} is not registered for migration"))?;
            return Ok(json!({
                "ok": true,
                "frontier": self.repo.frontier_id(),
                "migration": entry,
            }));
        }
        Ok(json!({
            "ok": true,
            "frontier": self.repo.frontier_id(),
            "summary": summary,
        }))
    }

    fn migration_cutover_locked(&mut self, source_ref: &str) -> Result<BilingualNode, String> {
        let node_id = self
            .resolve_symbol_alias(source_ref)
            .unwrap_or_else(|| source_ref.to_string());
        self.migrations.try_cutover(&self.repo.graph, &node_id)
    }

    fn migration_cutover_module_locked(&mut self, module: &str) -> Result<Vec<BilingualNode>, String> {
        let mut remaining: BTreeSet<NodeId> = self
            .repo
            .graph
            .get_nodes_by_module(module)
            .into_iter()
            .filter(|n| self.migrations.nodes.contains_key(&n.id))
            .map(|n| n.id.clone())
            .collect();
        if remaining.is_empty() {
            return Err(format!("No registered migrations found in module {module}"));
        }
        let mut cut = Vec::new();
        while !remaining.is_empty() {
            let mut ready = Vec::new();
            for id in &remaining {
                let deps = self.migrations.blocking_dependencies(&self.repo.graph, id)?;
                if deps.is_empty() {
                    ready.push(id.clone());
                }
            }
            if ready.is_empty() {
                let mut blocked = Vec::new();
                for id in &remaining {
                    let deps = self.migrations.blocking_dependencies(&self.repo.graph, id)?;
                    blocked.push(format!("{id} (blocked by {})", deps.join(", ")));
                }
                return Err(format!(
                    "Module {module} cutover blocked: {}",
                    blocked.join("; ")
                ));
            }
            for id in ready {
                let entry = self.migrations.try_cutover(&self.repo.graph, &id)?;
                cut.push(entry);
                remaining.remove(&id);
            }
        }
        Ok(cut)
    }

    /// Public API: register a single bilingual migration node pair and persist `.ket/migrations.json`.
    pub fn migration_register_node(
        &mut self,
        source_ref: &str,
        target_lang: &str,
        target_ref: Option<&str>,
        data_witnesses: Vec<DataWitness>,
    ) -> Result<BilingualNode, String> {
        self.mutate(false, |ws| {
            ws.migration_register_node_locked(source_ref, target_lang, target_ref, data_witnesses)
        })
    }

    /// Public API: register all source nodes in `module` for bilingual migration and persist.
    pub fn migration_register_module(
        &mut self,
        module: &str,
        target_lang: &str,
        target_module: Option<&str>,
    ) -> Result<Vec<BilingualNode>, String> {
        self.mutate(false, |ws| {
            ws.migration_register_module_locked(module, target_lang, target_module)
        })
    }

    /// Public API: verify differential equivalence for a migrating node and persist.
    pub fn migration_verify(
        &mut self,
        source_ref: &str,
        passed_override: Option<bool>,
        witnesses: &[Witness],
        note: Option<String>,
    ) -> Result<(BilingualNode, Option<VerificationResult>), String> {
        self.mutate(false, |ws| {
            ws.migration_verify_locked(source_ref, passed_override, witnesses, note)
        })
    }

    /// Public API: inspect live bilingual migration status and dependency blockers.
    pub fn migration_status(&mut self, filter_ref: Option<&str>) -> Result<Value, String> {
        self.with_snapshot(|ws| ws.migration_status_locked(filter_ref))
    }

    /// Public API: perform safe bottom-up cutover for a migrating node and persist.
    pub fn migration_cutover(&mut self, source_ref: &str) -> Result<BilingualNode, String> {
        self.mutate(false, |ws| ws.migration_cutover_locked(source_ref))
    }

    /// Public API: perform safe bottom-up cutover for all migrating nodes in `module` and persist.
    pub fn migration_cutover_module(&mut self, module: &str) -> Result<Vec<BilingualNode>, String> {
        self.mutate(false, |ws| ws.migration_cutover_module_locked(module))
    }

    /// Compute the `O(1)` `SHA-512` digest of the Frontier from its Merkle root hash.
    pub fn graph_sha512(&self) -> String {
        let mut h = Sha512::new();
        h.update(b"ket-merkle-frontier-v1:");
        h.update(self.repo.graph.merkle_root_hex().as_bytes());
        hex::encode(h.finalize())
    }

    /// Build a frozen `prod`/Frontier release manifest bound optionally to `SHA512SUMS`.
    pub fn release_manifest(
        &self,
        release_tag: &str,
        sha512_sums_sha512: Option<String>,
    ) -> ReleaseManifest {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        ReleaseManifest {
            release_tag: release_tag.to_string(),
            frontier_id: self.repo.frontier_id(),
            graph_sha512: self.graph_sha512(),
            log_tip_sha512: self.log.tip_hash(),
            issued_at_unix: now,
            sha512_sums_sha512,
        }
    }

    /// Sign a frozen `prod`/Frontier release snapshot with durable WAL-backed RFC 8554 / SP 800-208 LMS/HSS.
    pub fn sign_release_snapshot(
        &self,
        state_path: &Path,
        lms_keys: &mut LmsReleaseKeyPair,
        release_tag: &str,
    ) -> Result<LmsReleaseAttestation, String> {
        self.check_frontier_release()?;
        let manifest = self.release_manifest(release_tag, None);
        lms_keys.sign_release_persisted(state_path, manifest)
    }

    /// Pin an active RFC 8554 HSS release trust root in `.ket/config.json`.
    pub fn pin_release_trust_root(
        &mut self,
        public: &LmsReleasePublicKey,
        created_at_unix: u64,
    ) -> Result<ReleaseTrustRoot, String> {
        let root = ReleaseTrustRoot::active_from_public(public, created_at_unix, None)?;
        self.mutate(true, |ws| {
            if ws
                .release_trust_roots
                .iter()
                .any(|r| r.key_id == root.key_id || r.hss_public_key_hex == root.hss_public_key_hex)
            {
                return Err(format!(
                    "Release trust root '{}' (or its public key) is already pinned in .ket/config.json",
                    root.key_id
                ));
            }
            ws.release_trust_roots.push(root.clone());
            Ok(root)
        })
    }

    /// Archive active release trust root(s) for historical verification and pin a successor root.
    ///
    /// Fails closed when an active pinned root exists unless `rotation_attestation` is validly
    /// signed by that currently pinned active root.
    pub fn rotate_release_trust_root(
        &mut self,
        new_public: &LmsReleasePublicKey,
        rotated_at_unix: u64,
        rotation_attestation: Option<ReleaseRotationAttestation>,
    ) -> Result<ReleaseTrustRoot, String> {
        let next_root = ReleaseTrustRoot::active_from_public(
            new_public,
            rotated_at_unix,
            rotation_attestation,
        )?;
        self.mutate(true, |ws| {
            if ws.release_trust_roots.iter().any(|r| {
                r.key_id == next_root.key_id
                    || r.hss_public_key_hex == next_root.hss_public_key_hex
            }) {
                return Err(format!(
                    "Release trust root '{}' (or its public key) is already pinned in .ket/config.json",
                    next_root.key_id
                ));
            }
            let active_roots: Vec<&ReleaseTrustRoot> = ws
                .release_trust_roots
                .iter()
                .filter(|r| r.status == ReleaseTrustRootStatus::Active)
                .collect();
            match next_root.rotation_attestation.as_ref() {
                Some(att) => {
                    if att.payload.new_key_id != new_public.key_id
                        || att.payload.new_hss_public_key_hex != new_public.hss_public_key_hex
                    {
                        return Err(
                            "Rotation attestation successor does not match new public key".into(),
                        );
                    }
                    let pinned_predecessor = if active_roots.is_empty() {
                        ws.release_trust_roots.iter().find(|r| {
                            r.status != ReleaseTrustRootStatus::Revoked
                                && r.key_id == att.payload.previous_key_id
                                && r.hss_public_key_hex == att.payload.previous_hss_public_key_hex
                        })
                    } else {
                        active_roots.iter().copied().find(|r| {
                            r.key_id == att.payload.previous_key_id
                                && r.hss_public_key_hex == att.payload.previous_hss_public_key_hex
                        })
                    };
                    let Some(predecessor) = pinned_predecessor else {
                        return Err(format!(
                            "Rotation attestation predecessor '{}' does not match any currently pinned active release trust root",
                            att.payload.previous_key_id
                        ));
                    };
                    if !verify_release_rotation_attestation(&predecessor.hss_public_key_hex, att) {
                        return Err(
                            "Rotation attestation cryptographic verification against pinned active root failed"
                                .into(),
                        );
                    }
                }
                None => {
                    if !active_roots.is_empty() {
                        return Err(
                            "Cannot rotate active release trust root without a valid rotation attestation signed by the currently pinned active root; for exhausted or compromised keys use capability-authorized recovery rotation (approver != author)"
                                .into(),
                        );
                    }
                }
            }
            for existing in &mut ws.release_trust_roots {
                if existing.status == ReleaseTrustRootStatus::Active {
                    existing.status = ReleaseTrustRootStatus::Archived;
                    existing.rotated_at_unix = Some(rotated_at_unix);
                    existing.superseded_by = Some(next_root.key_id.clone());
                }
            }
            ws.release_trust_roots.push(next_root.clone());
            Ok(next_root)
        })
    }

    /// Emergency release trust-root recovery for exhausted or compromised LMS/HSS roots.
    ///
    /// Requires dual independent ML-DSA-87 signatures from enrolled, non-revoked principals
    /// (`approver_id != author_id`) where the author holds `can_manage_policy` and the independent
    /// approver holds `can_manage_policy` or `prod` track approval capability.
    pub fn recover_release_trust_root(
        &mut self,
        new_public: &LmsReleasePublicKey,
        recovery: &ReleaseRootRecoveryAuthorization,
    ) -> Result<ReleaseTrustRoot, String> {
        let payload = &recovery.payload;
        if payload.new_key_id != new_public.key_id
            || payload.new_hss_public_key_hex != new_public.hss_public_key_hex
        {
            return Err("Recovery authorization successor does not match new public key".into());
        }
        if payload.reason.trim().is_empty() {
            return Err("Recovery authorization must specify a non-empty reason".into());
        }
        if payload.author_id.trim().is_empty()
            || payload.approver_id.trim().is_empty()
            || payload.author_id == payload.approver_id
        {
            return Err(
                "Recovery authorization requires two distinct principals (approver != author)"
                    .into(),
            );
        }
        let canonical_bytes = canonical_release_root_recovery_bytes(payload)?;
        let next_root =
            ReleaseTrustRoot::active_from_public(new_public, payload.rotated_at_unix, None)?;
        self.mutate(true, |ws| {
            if ws.release_trust_roots.iter().any(|r| {
                r.key_id == next_root.key_id
                    || r.hss_public_key_hex == next_root.hss_public_key_hex
            }) {
                return Err(format!(
                    "Release trust root '{}' (or its public key) is already pinned in .ket/config.json",
                    next_root.key_id
                ));
            }
            let active_ids: BTreeSet<String> = ws
                .release_trust_roots
                .iter()
                .filter(|r| r.status == ReleaseTrustRootStatus::Active)
                .map(|r| r.key_id.clone())
                .collect();
            if active_ids.is_empty() {
                return Err(
                    "Recovery rotation is only applicable when an active pinned release trust root exists"
                        .into(),
                );
            }
            let declared_ids: BTreeSet<String> =
                payload.superseded_key_ids.iter().cloned().collect();
            if declared_ids != active_ids {
                return Err(
                    "Recovery authorization supersededKeyIds must exactly match currently active pinned trust roots"
                        .into(),
                );
            }
            for actor_id in [&payload.author_id, &payload.approver_id] {
                if ws.access.revoked_actors.contains_key(actor_id) {
                    return Err(format!(
                        "Recovery principal '{actor_id}' is revoked and cannot authorize root recovery"
                    ));
                }
                if ws.access.active_certs.contains_key(actor_id) {
                    return Err(format!(
                        "Recovery principal '{actor_id}' is certificate-scoped and cannot perform root recovery"
                    ));
                }
            }
            let author_key = ws.keys.get(&payload.author_id).ok_or_else(|| {
                format!("Recovery author '{}' is not enrolled", payload.author_id)
            })?;
            let author_policy = ws.policies.get(&payload.author_id).ok_or_else(|| {
                format!(
                    "No active policy for recovery author '{}'",
                    payload.author_id
                )
            })?;
            if !author_policy.can_manage_policy {
                return Err(format!(
                    "Recovery author '{}' lacks can_manage_policy capability",
                    payload.author_id
                ));
            }
            let approver_key = ws.keys.get(&payload.approver_id).ok_or_else(|| {
                format!("Recovery approver '{}' is not enrolled", payload.approver_id)
            })?;
            let approver_policy = ws.policies.get(&payload.approver_id).ok_or_else(|| {
                format!(
                    "No active policy for recovery approver '{}'",
                    payload.approver_id
                )
            })?;
            let base_track = ws.default_proposal_base();
            let approver_authorized = approver_policy.can_manage_policy
                || allows_pattern(&approver_policy.can_approve_tracks, &base_track);
            if !approver_authorized {
                return Err(format!(
                    "Recovery approver '{}' lacks policy management or '{base_track}' track approval capability",
                    payload.approver_id
                ));
            }
            if !author_key.verify_bytes(&canonical_bytes, &recovery.author_signature_b64) {
                return Err("Recovery authorization author ML-DSA-87 signature invalid".into());
            }
            if !approver_key.verify_bytes(&canonical_bytes, &recovery.approver_signature_b64) {
                return Err("Recovery authorization approver ML-DSA-87 signature invalid".into());
            }
            for existing in &mut ws.release_trust_roots {
                if existing.status == ReleaseTrustRootStatus::Active {
                    existing.status = ReleaseTrustRootStatus::Archived;
                    existing.rotated_at_unix = Some(payload.rotated_at_unix);
                    existing.superseded_by = Some(next_root.key_id.clone());
                }
            }
            ws.release_trust_roots.push(next_root.clone());
            Ok(next_root)
        })
    }

    /// Revoke a pinned release trust root in `.ket/config.json` so it fails closed during verification.
    pub fn revoke_release_trust_root(&mut self, key_id: &str) -> Result<ReleaseTrustRoot, String> {
        self.mutate(true, |ws| {
            let root = ws
                .release_trust_roots
                .iter_mut()
                .find(|r| r.key_id == key_id)
                .ok_or_else(|| {
                    format!("No pinned release trust root with keyId '{key_id}' in .ket/config.json")
                })?;
            root.status = ReleaseTrustRootStatus::Revoked;
            Ok(root.clone())
        })
    }
}

/// Read pinned release trust roots directly from `<repo_root>/.ket/config.json` without opening a daemon.
pub fn load_pinned_release_trust_roots(repo_root: &Path) -> Result<Vec<ReleaseTrustRoot>, String> {
    let config_path = repo_root.join(".ket/config.json");
    let cfg: PersistedKetConfig = schema::read(&config_path)?;
    cfg.validate_version()?;
    Ok(cfg.release_trust_roots)
}

pub mod maintenance;
mod access;
pub use access::{AccessControl, ActorRole};
pub(crate) mod identity;
pub use identity::{resolve_local_signer, InitKeyMode};
pub(crate) mod lens;
pub mod private_lens;
pub use deps::DependenciesSnapshot;
pub use lens::{
    build_next_lens_patch, capture_conflicts_sidecar_snapshot_locked,
    capture_lens_projection_snapshot, capture_lens_projection_snapshot_for_actor_id,
    check_lens_edit_offline, clear_lens_reads, compute_lens_drift, compute_node_provenance,
    compute_node_provenance_from_audit, compute_remote_freshness, compute_remote_freshness_multi, dry_check_human_lens,
    dry_check_human_lens_with_options, enrich_causal_conflicts_from_symbols, ensure_in_place_lens,
    evaluate_lens_check_edit, human_lens_status, hydrate_lens_asset,
    hydrate_lens_asset_with_options, hydrate_lens_cone, hydrate_lens_cone_with_options,
    land_human_lens, land_human_lens_detailed, land_human_lens_with_transport,
    load_lens_conflicts_sidecar, load_lens_reads, load_lens_registry, open_agent_lens,
    open_agent_lens_with_mode, open_agent_lens_with_options, open_human_lens,
    open_human_lens_with_mode, open_human_lens_with_options, open_lens_for_actor,
    open_lens_for_actor_with_options, open_raw_lens,
    prepare_clean_resolution, prepare_dry_check_human_lens, prepare_lens_land, reconcile_lens_land,
    reconcile_lens_land_snapshot, reconcile_lens_submission, record_lens_file_read,
    refresh_lens_after_resolve, refresh_lens_conflicts_sidecar,
    refresh_lens_conflicts_sidecar_from_snapshot, register_lens, save_lens_reads, sync_human_lens,
    sync_human_lens_with_mode, sync_human_lens_with_options, unregister_lens,
    update_lens_conflicts_sidecar,
    validate_external_key_path, verify_and_sign_clean_resolution, CausalConflictDetail,
    ConcurrentChangeKind, ConcurrentModificationWarning, ConflictsSidecarSnapshot,
    ContractDriftWarning, DaemonCleanResolutionCandidate, DaemonCleanResolutionRequest,
    DaemonCleanResolutionResponse, DaemonLandPatchRequest, DaemonLandPrepareRequest,
    DaemonLandPrepareResponse, DaemonLandReconcileRequest, DaemonLandReconcileResponse,
    DetachedLensDryCheckJob, FileStatFingerprint, LensBinding, LensCheckEditReport,
    verify_and_sign_clean_resolution_with_trust, verify_and_sign_prepared_lens_change_set,
    verify_pre_reconciled_lens_change_set, LocalLensLandTrust,
    LensCheckEditRequest, LensCheckReport, LensConflictsSidecar, LensDriftReport, LensDriftState,
    LensFileConflicts, LensLandOptions, LensLandReport, LensLandStatus, LensMaterializationMode,
    LensMaterializationSummary, LensMaterializeOptions, LensProjectionMode,
    LensPatchOutcome, LensPatchSubmission, LensProjectionSnapshot, LensReadEntry, LensReadsLog,
    LensRecordReadReport,
    LensRegistry, LensRegistryEntry, LocalLensManifest, NodeChangeProvenance,
    ObservedUpstreamFrontier, PreparedLandBatch, PreparedLensDryCheck, PreservedBase,
    RemoteEndpointFreshness, RemoteFreshnessReport, RemoteFreshnessState,
    StructuralConflictDetail, SuperpositionDetail, SuperpositionVariantSummary,
    VerificationFailureDetail, DEFAULT_MAX_LENS_READ_ENTRIES, LENS_BACKING_CACHE_REL,
    LENS_CONFLICTS_SCHEMA_VERSION, LENS_READS_SCHEMA_VERSION, MAX_PER_FILE_READ_ENTRIES,
};

pub fn init_ket_workspace(
    store_root: &Path,
    actor_id: &str,
) -> Result<(PathBuf, PathBuf, ActorKeyPair), String> {
    init_ket_workspace_in(store_root, actor_id, None)
}

pub fn init_ket_workspace_in(
    store_root: &Path,
    actor_id: &str,
    key_home: Option<&Path>,
) -> Result<(PathBuf, PathBuf, ActorKeyPair), String> {
    init_ket_workspace_with_mode(store_root, Some(actor_id), key_home, &InitKeyMode::Default)
}

pub fn init_ket_workspace_with_mode(
    store_root: &Path,
    actor_id: Option<&str>,
    key_home: Option<&Path>,
    mode: &InitKeyMode,
) -> Result<(PathBuf, PathBuf, ActorKeyPair), String> {
    init_ket_workspace_with_options(store_root, actor_id, key_home, mode, None)
}

/// Initialize a Ket workspace with an explicit optional declarative [`TracksConfig`].
pub fn init_ket_workspace_with_options(
    store_root: &Path,
    actor_id: Option<&str>,
    key_home: Option<&Path>,
    mode: &InitKeyMode,
    tracks_config: Option<TracksConfig>,
) -> Result<(PathBuf, PathBuf, ActorKeyPair), String> {
    init_with_plugins(store_root, actor_id, key_home, mode, tracks_config, vec![])
}

/// Enroll locally approved adapters before the first workspace ingestion.
pub fn init_with_plugins(
    store_root: &Path,
    actor_id: Option<&str>,
    key_home: Option<&Path>,
    mode: &InitKeyMode,
    tracks_config: Option<TracksConfig>,
    external_plugins: Vec<ExternalLanguagePluginPin>,
) -> Result<(PathBuf, PathBuf, ActorKeyPair), String> {
    let ket_dir = store_root.join(".ket");
    let _lock = WorkspaceLock::acquire(&ket_dir)?;
    Transaction::recover_with_key_home(store_root, key_home)?;
    let config_path = ket_dir.join("config.json");
    if config_path.try_exists().map_err(|e| e.to_string())? {
        return Err("Workspace already initialized. Refusing to replace existing keys.".into());
    }
    let resolved_tracks = match tracks_config {
        Some(cfg) => {
            cfg.validate()?;
            cfg
        }
        None => TracksConfig::standard_init_template(),
    };
    let (key_path, key_id, kp) = identity::init_signer(store_root, actor_id, key_home, mode)?;
    let enrolled_actor = kp.actor_id.clone();

    let mut policies = BTreeMap::new();
    policies.insert(enrolled_actor.clone(), CapabilityPolicy::operator_full());
    let mut public_keys = BTreeMap::new();
    public_keys.insert(enrolled_actor.clone(), kp.public_key_b64.clone());

    let mut human_actors = BTreeSet::new();
    human_actors.insert(enrolled_actor);

    let mut cfg = PersistedKetConfig {
        remotes: BTreeMap::new(),
        superposition: SuperpositionPolicy::default(),
        require_explicit_goals: false,
        version: 1,
        domain: "ket.local".to_string(),
        policies,
        public_keys,
        human_actors,
        access: AccessControl::default(),
        trusted_ca_keys: BTreeMap::new(),
        revoked_cert_ids: Vec::new(),
        signed_crls: Vec::new(),
        release_trust_roots: Vec::new(),
        webhook_urls: vec![],
        tracks: Some(resolved_tracks),
        tests: TestPolicy::default(),
        deps: None,
        key_id,
        policy_model_version: 1,
        external_plugins,
        git_export: GitExportPolicy::default(),
        formatters: None,
        canonical_projection: None,
        format_activation: None,
        trust_anchor_mac: None,
    };
    let trust_key = identity::ensure_trust_anchor_key(store_root, cfg.key_id.as_deref(), key_home)?;
    cfg.trust_anchor_mac = Some(identity::compute_config_trust_anchor_mac(&trust_key, &cfg)?);
    write_atomic(
        &config_path,
        schema::encode(&cfg)?.as_bytes(),
    )?;

    Ok((config_path, key_path, kp))
}

pub fn export_frontier_to_git(
    server: &KetWorkspaceServer,
    git_dir: &Path,
) -> Result<(String, usize, bool), String> {
    crate::git::export(server, git_dir)
}

/// Export the verified public-surface Frontier to a Git commit with explicit [`crate::git::GitExportOptions`].
pub fn export_frontier_to_git_with_options(
    server: &KetWorkspaceServer,
    git_dir: &Path,
    options: &crate::git::GitExportOptions,
) -> Result<(String, usize, bool), String> {
    crate::git::export_with_options(server, git_dir, options)
}

#[cfg(test)]
mod read_witness_cache_tests {
    use super::*;

    #[test]
    fn lazy_witness_discovery_skips_non_context_reads_and_reuses_indexed_cache() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/lib.rs"),
            "pub fn target_fn(x: i32) -> i32 { x + 1 }\n\
             pub fn other_fn(x: i32) -> i32 { x * 2 }\n\
             #[test]\n\
             fn test_target_fn() { assert_eq!(target_fn(1), 2); }\n",
        )
        .unwrap();

        let _initial = KetWorkspaceServer::new(dir.path(), None, McpProfile::Agent).unwrap();
        let mut reopened = KetWorkspaceServer::new(dir.path(), None, McpProfile::Agent).unwrap();

        assert!(
            reopened.cached_discovered_witnesses.borrow().is_none(),
            "reopen must not eagerly discover witnesses during startup"
        );

        let search = reopened
            .call_tool("ket_search", &json!({ "query": "target_fn", "limit": 5 }))
            .unwrap();
        assert_eq!(search["count"], 2);
        assert!(
            reopened.cached_discovered_witnesses.borrow().is_none(),
            "ket_search must not trigger witness discovery"
        );

        let no_ctx = reopened
            .call_tool(
                "ket_read",
                &json!({ "symbol": "lib::other_fn", "includeContext": false }),
            )
            .unwrap();
        assert_eq!(no_ctx["ok"], true);
        assert!(
            reopened.cached_discovered_witnesses.borrow().is_none(),
            "includeContext=false read must not trigger witness discovery"
        );

        let file_view = reopened
            .call_tool("ket_read", &json!({ "file": "src/lib.rs" }))
            .unwrap();
        assert_eq!(file_view["ok"], true);
        assert!(
            reopened.cached_discovered_witnesses.borrow().is_none(),
            "file view read must not trigger witness discovery"
        );

        let bob = ActorKeyPair::generate("bob").unwrap();
        reopened.register_public_key_agent(
            "bob",
            &bob.public_key_b64,
            CapabilityPolicy {
                allowed_read_modules: vec!["only_other".to_string()],
                ..CapabilityPolicy::default()
            },
        );
        let denied = reopened
            .call_tool(
                "ket_read",
                &json!({ "actorId": "bob", "symbol": "lib::target_fn" }),
            )
            .unwrap();
        assert_eq!(denied["status"], "security_rejected");
        assert!(
            reopened.cached_discovered_witnesses.borrow().is_none(),
            "denied read must not trigger witness discovery"
        );

        let ctx_read = reopened
            .call_tool("ket_read", &json!({ "symbol": "lib::target_fn" }))
            .unwrap();
        assert_eq!(ctx_read["ok"], true);
        let witnesses = ctx_read["context"]["witnesses"].as_array().unwrap();
        assert_eq!(witnesses.len(), 1);
        assert_eq!(witnesses[0]["id"], "suite:src/lib.rs:test_target_fn");

        let cached_first = reopened
            .cached_discovered_witnesses
            .borrow()
            .as_ref()
            .map(|st| Arc::clone(&st.index))
            .expect("cache populated after context read");

        let explore = reopened.call_tool("ket_explore", &json!({})).unwrap();
        assert_eq!(explore["ok"], true);
        let cached_after_explore = reopened
            .cached_discovered_witnesses
            .borrow()
            .as_ref()
            .map(|st| Arc::clone(&st.index))
            .expect("cache retained across explore");
        assert!(
            Arc::ptr_eq(&cached_first, &cached_after_explore),
            "ket_explore and subsequent reads must reuse the indexed witness cache"
        );

        let mut added_test = reopened
            .repo
            .graph
            .find_by_module_and_name("lib", "test_target_fn")
            .unwrap()
            .clone();
        added_test.id = "rs_fn_lib_test_other_fn".to_string();
        added_test.name = "test_other_fn".to_string();
        added_test.body = "fn test_other_fn() { assert_eq!(other_fn(2), 4); }".to_string();
        added_test.symbol_spans.clear();
        reopened.repo.graph.upsert_node(added_test);

        let after_mutation = reopened
            .call_tool("ket_read", &json!({ "symbol": "lib::other_fn" }))
            .unwrap();
        let other_witnesses = after_mutation["context"]["witnesses"].as_array().unwrap();
        assert!(
            other_witnesses
                .iter()
                .any(|w| w["id"] == "suite:src/lib.rs:test_other_fn"),
            "graph mutation must invalidate cached witnesses via Merkle root: {after_mutation}"
        );
        let cached_after_mutation = reopened
            .cached_discovered_witnesses
            .borrow()
            .as_ref()
            .map(|st| Arc::clone(&st.index))
            .unwrap();
        assert!(!Arc::ptr_eq(&cached_first, &cached_after_mutation));
    }
}

#[cfg(test)]
mod relinked_tip_tests {
    use super::*;

    #[test]
    fn only_reuse_an_exact_relinked_track_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("repo");
        let home = dir.path().join("home");
        fs::create_dir(&root).unwrap();
        let file = root.join("item.rs");
        fs::write(&file, "pub fn value() -> i32 { 0 }\n").unwrap();
        init_ket_workspace_in(&root, "author", Some(&home)).unwrap();
        let mut ws =
            KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home))
                .unwrap();
        open_human_lens(&ws.registry, &ws.repo.graph, &root, "F0").unwrap();
        let track = ws.default_landing_track();
        for n in 1..=3 {
            let before = ws.repo.graph.clone();
            fs::write(&file, format!("pub fn value() -> i32 {{ {n} }}\n")).unwrap();
            let report = land_human_lens_detailed(&root, &mut ws, "author", "edit").unwrap();
            assert!(report.ok);
            assert!(ws.matches_relinked_tip(&ws.repo.graph));
            assert!(!ws.matches_relinked_tip(&before));
            let ids = &ws.tracks.tracks[&track].patch_ids;
            let replay = ws
                .tracks
                .materialize_graph_with(ids, |graph, patch| {
                    let touched = ket_lang::collect_touched_node_ids(std::slice::from_ref(patch));
                    ws.registry.relink_incremental(graph, &touched).map(|_| ())
                })
                .unwrap();
            assert_eq!(replay.merkle_root_hex(), ws.repo.graph.merkle_root_hex());
        }
        let mut next = ws.log.entries.suffix()[0].patch.clone();
        next.id = "next".into();
        assert!(ws.can_extend_track(&track, &next));
        ws.tracks
            .tracks
            .get_mut(&track)
            .unwrap()
            .patch_ids
            .swap(0, 1);
        assert!(!ws.can_extend_track(&track, &next));
        ws.tracks
            .tracks
            .get_mut(&track)
            .unwrap()
            .patch_ids
            .swap(0, 1);
        let id = ws.log.entries.suffix()[0].patch.id.clone();
        ws.tracks
            .patch_catalog
            .get_mut(&id)
            .unwrap()
            .intent
            .push('!');
        assert!(!ws.can_extend_track(&track, &next));
        ws.invalidate_evictable_caches();
        assert!(!ws.matches_relinked_tip(&ws.repo.graph));
        assert!(Arc::get_mut(&mut ws.registry).is_some());
    }
}
