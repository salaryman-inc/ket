//! Partial change-set sync, authenticated restricted visibility, offline sync bundles,
//! partial clones, subset application authorization gates, and `#388` proof overhead
//! accounting (`salaryman-inc/ket#395`).
//!
//! Shared across explicit sync (`ket-workspace::remote`), `KetKeep` (`ket-server`), offline
//! bundles, and future background sync (`#416`) so identity, proof checks, visibility
//! filtering, header privacy hygiene, and denial semantics remain identical everywhere.

use super::{
    allow_insecure_http_from_env, ensure_settled_for_sync, is_actor_revoked_with_sets,
    is_http_remote, ready, sync_head_signing_payload, unix_now, verify_excision_sync_records_mixed,
    verify_format_activation_ratchet, ExcisionSyncRecord, FsStore, HttpStore, RemoteAuth,
    RemoteStore, SyncHead, SyncSigningMode, DEFAULT_REMOTE_CONNECT_TIMEOUT,
    DEFAULT_REMOTE_REQUEST_TIMEOUT,
};
use crate::workspace::change_set::{
    derive_member_read_scope_from_graphs, scope_permitted_by_policy,
};
use crate::{write_atomic, FrontierCheckpoint, KetWorkspaceServer};
use ket_core::{
    apply_patch_set, ActorId, Assumption, CausalPatch, FrontierId, GraphOp, NodeKind, PatchId,
    ProjectedModule, RedactionRegistry, SemanticGraph, SemanticNode,
};
use ket_crypto::change_set::{
    encode_audit_log_object, jcs_encode, parse_audit_log_object, parse_canonical_struct,
    reconstruct_root_with_tombstones, verify_downgrade_guard, verify_envelope_crypto,
    verify_format_activation_record, verify_inclusion_proof, verify_mixed_audit_log_integrity,
    verify_partial_change_set, verify_proposal_approval_v3, AuditLogEntry, ChangeSetEnvelope,
    ChangeSetError, ChangeSetErrorCode, ChangeSetHeader, ChangeSetReplayGuard, ChangeSetWriteGate,
    ExcisedLeafTombstone, FormatActivationRecord, LiveAuthorityContext, MemberInclusionProof,
    MemberPatchPayload, PartialVerificationAuthorization, ProposalApprovalV3, ProposalSelection,
    RepositoryBinding, RetainedMember, SignedChangeSet, AUDIT_LOG_SCHEMA_VERSION_V2,
    PROTOCOL_VERSION,
};
use ket_crypto::{
    authorize_cosigner_with_context, authorize_patch_with_context, verify_cert_chain_with_crl, verify_crl_offline, verify_patch_signature, ActorKeyPair,
    AuthDecision, CapabilityPolicy, KeyRegistry, LogEntry, PatchLogStore, ShortLivedCert,
    SignedCrl,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::Duration;

type Result<T> = std::result::Result<T, String>;

/// Wire protocol version for partial change-set sync responses (`#395`).
pub const PARTIAL_SYNC_PROTOCOL_VERSION: u32 = 1;

/// Wire protocol version for signed offline change-set sync bundles (`#395`).
pub const OFFLINE_BUNDLE_PROTOCOL_VERSION: u32 = 1;

/// Dedicated domain-separation prefix for ML-DSA-87 signatures over offline sync bundles.
pub const DOMAIN_OFFLINE_BUNDLE_V1: &[u8] = b"ket-offline-bundle-v1:";

/// Maximum permitted byte length of an offline change-set sync bundle file (32 MiB).
pub const MAX_OFFLINE_BUNDLE_BYTES: usize = 32 * 1024 * 1024;

/// Policy governing shared `ChangeSetHeader` disclosures during partial change-set sync
/// (`docs/change-sets/spec-v1.md` §8.3, `docs/change-sets/threat-model.md` §4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PartialSyncDisclosurePolicy {
    /// When `false`, the server/exporter fails closed rather than disclosing shared
    /// `ChangeSetHeader` fields (e.g. `memberCount`, `intent`, `goalId`) to a restricted
    /// reader who cannot read all members of a change set.
    #[serde(default = "default_true")]
    pub allow_partial_header_disclosure: bool,
    /// When `true` (default), fails closed if a mixed-sensitivity `ChangeSetHeader`
    /// embeds any restricted sibling's `patchId`, module name, file path, symbol name,
    /// secret scope, or redacted secret pattern in shared header fields.
    #[serde(default = "default_true")]
    pub forbid_restricted_names_in_header: bool,
    /// When `false`, fails closed if any `ExcisionSyncRecord` references restricted
    /// sibling `patchId`s outside the reader's authorized visibility scope.
    #[serde(default = "default_true")]
    pub allow_partial_excision_metadata: bool,
}

const fn default_true() -> bool {
    true
}

impl Default for PartialSyncDisclosurePolicy {
    fn default() -> Self {
        Self {
            allow_partial_header_disclosure: true,
            forbid_restricted_names_in_header: true,
            allow_partial_excision_metadata: true,
        }
    }
}

/// Fields unavoidably disclosed by `ChangeSetHeader` during partial offline verification.
///
/// Restricted sibling fields remain hidden cryptographically behind 64-byte `SHA-512`
/// Merkle sibling hashes (`spec-v1.md` §8.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnavoidableDisclosureManifest {
    pub disclosed_header_fields: Vec<String>,
    pub hidden_sibling_count: u32,
    pub hidden_cryptographically: Vec<String>,
}

impl UnavoidableDisclosureManifest {
    /// Build the normative disclosure manifest for a partial change set with `hidden_sibling_count`
    /// omitted siblings.
    pub fn for_partial(hidden_sibling_count: u32) -> Self {
        Self {
            disclosed_header_fields: vec![
                "author".into(),
                "principal".into(),
                "repository".into(),
                "baseFrontier".into(),
                "parents".into(),
                "intent".into(),
                "goalId".into(),
                "metadata".into(),
                "memberCount".into(),
                "membersRootSha512".into(),
                "authorizationContext".into(),
                "applicationConstraints".into(),
                "visibleMemberIndices".into(),
                "merkleSiblingHashesSha512".into(),
            ],
            hidden_sibling_count,
            hidden_cryptographically: vec![
                "restrictedSiblingPatchIds".into(),
                "restrictedSiblingPayloads".into(),
                "restrictedSiblingGraphOps".into(),
                "restrictedSiblingModulesAndSymbols".into(),
                "restrictedSiblingWitnessesAndAssumptions".into(),
                "restrictedSiblingReadDeps".into(),
                "restrictedSiblingIntentsAndMetadata".into(),
            ],
        }
    }
}

/// Distinguishes locally absent or policy-omitted change-set members from excised,
/// crypto-shredded, or corrupt ones (coordinating with `#386` bounded local history).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OmittedMemberReason {
    RestrictedByPolicy,
    Excised,
    CryptoShredded,
    AbsentRemote,
}

/// Privacy-preserving slot status for an omitted member in a partial change set.
/// Never carries the omitted sibling's `patchId`, module name, symbol name, or payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OmittedMemberSlot {
    pub index: u32,
    pub reason: OmittedMemberReason,
}

/// Explicit completeness status for a partial sync response, partial clone, or offline bundle.
/// Coordinates with `#386` so an incomplete checkout is never reported as complete verified history.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PartialHistoryStatus {
    pub complete_history: bool,
    pub omitted_v1_entries: usize,
    pub omitted_change_sets: usize,
    pub omitted_members_restricted: usize,
    pub omitted_members_excised: usize,
    pub omitted_members_shredded: usize,
    pub omitted_members_absent: usize,
    pub omitted_restricted_nodes: usize,
    pub contract_stub_nodes: usize,
}

/// One verified history entry transmitted during partial change-set sync or offline bundle transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PartialSyncEntry {
    /// Authorized legacy v1 signed patch entry.
    V1 { entry: LogEntry },
    /// Complete v2 signed change-set entry where every member is authorized for the caller.
    V2Full {
        index: usize,
        prev_hash: String,
        entry_hash: String,
        envelope: ChangeSetEnvelope,
        members: Vec<MemberPatchPayload>,
    },
    /// Authorized partial v2 signed change-set entry carrying the unmodified `ChangeSetEnvelope`,
    /// only authorized `RetainedMember`s with RFC 9162 `MemberInclusionProof`s, optional
    /// crypto-shredding tombstones, slot omission reasons, and explicit unavoidable disclosures.
    V2Partial {
        index: usize,
        prev_hash: String,
        entry_hash: String,
        envelope: ChangeSetEnvelope,
        retained_members: Vec<RetainedMember>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        tombstones: Vec<ExcisedLeafTombstone>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        omitted_slots: Vec<OmittedMemberSlot>,
        unavoidable_disclosures: UnavoidableDisclosureManifest,
    },
}

impl PartialSyncEntry {
    /// Return the sequential audit log index of this entry.
    pub const fn index(&self) -> usize {
        match self {
            Self::V1 { entry } => entry.index,
            Self::V2Full { index, .. } | Self::V2Partial { index, .. } => *index,
        }
    }

    /// Return the protocol version (`1` for legacy v1, `2` for `ket-change-set-v1`).
    pub const fn protocol_version(&self) -> u32 {
        match self {
            Self::V1 { .. } => 1,
            Self::V2Full { .. } | Self::V2Partial { .. } => 2,
        }
    }

    /// Return the unmodified [`ChangeSetEnvelope`] when this is a v2 entry.
    pub const fn envelope(&self) -> Option<&ChangeSetEnvelope> {
        match self {
            Self::V1 { .. } => None,
            Self::V2Full { envelope, .. } | Self::V2Partial { envelope, .. } => Some(envelope),
        }
    }

    /// Return `true` when this entry carries a strict subset of its declared `memberCount`.
    pub const fn is_strict_subset(&self) -> bool {
        match self {
            Self::V1 { .. } | Self::V2Full { .. } => false,
            Self::V2Partial {
                envelope,
                retained_members,
                ..
            } => retained_members.len() < envelope.header.member_count as usize,
        }
    }

    /// Return all authorized [`CausalPatch`] payloads carried in this entry.
    pub fn authorized_patches(&self) -> Vec<CausalPatch> {
        match self {
            Self::V1 { entry } => vec![entry.patch.clone()],
            Self::V2Full { members, .. } => members
                .iter()
                .map(MemberPatchPayload::to_causal_patch)
                .collect(),
            Self::V2Partial {
                retained_members, ..
            } => retained_members
                .iter()
                .map(|r| r.member.to_causal_patch())
                .collect(),
        }
    }
}

/// Deterministic proof overhead and wire-size metrics for `#388` accounting.
///
/// Uses integer-only fields for strict `JCS-Ket-v1` canonical encoding compatibility.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PartialSyncProofMetrics {
    pub change_sets_total: usize,
    pub change_sets_partial: usize,
    pub total_members_across_sets: usize,
    pub retained_members_total: usize,
    pub omitted_members_total: usize,
    pub full_wire_bytes: u64,
    pub partial_wire_bytes: u64,
    pub envelope_wire_bytes: u64,
    pub retained_member_payload_bytes: u64,
    pub merkle_proof_json_bytes: u64,
    pub merkle_sibling_hash_count: usize,
    pub merkle_sibling_raw_bytes: u64,
    pub bytes_saved_vs_full: i64,
    pub proof_overhead_bytes_per_retained_member: u64,
}

/// Request payload for `POST /v1/repos/{org}/{repo}/sync/partial`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PartialChangeSetSyncRequest {
    /// Expected protocol version (`1`; omitted defaults to `1`).
    #[serde(default = "default_partial_sync_version")]
    pub protocol_version: u32,
    /// Optional change-set IDs to restrict the response to; empty returns all authorized entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub change_set_ids: Vec<String>,
    /// Optional caller-side stricter disclosure policy (can only narrow server policy, never widen).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disclosure_policy: Option<PartialSyncDisclosurePolicy>,
}

impl Default for PartialChangeSetSyncRequest {
    fn default() -> Self {
        Self {
            protocol_version: PARTIAL_SYNC_PROTOCOL_VERSION,
            change_set_ids: Vec::new(),
            disclosure_policy: None,
        }
    }
}

const fn default_partial_sync_version() -> u32 {
    PARTIAL_SYNC_PROTOCOL_VERSION
}

/// Authenticated partial change-set sync response served by `KetKeep` (`ket-server`) and
/// local filesystem remotes (`#395`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PartialChangeSetSyncResponse {
    pub protocol_version: u32,
    pub repository: RepositoryBinding,
    pub head: SyncHead,
    pub sync_protocol_version: u32,
    pub frontier: FrontierId,
    pub history_status: PartialHistoryStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format_activation: Option<FormatActivationRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crl: Option<SignedCrl>,
    pub public_keys: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certs: Vec<ShortLivedCert>,
    pub entries: Vec<PartialSyncEntry>,
    pub authorized_nodes: Vec<SemanticNode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contract_stubs: Vec<ProjectedModule>,
    #[serde(default)]
    pub excision_epoch: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excision_records: Vec<ExcisionSyncRecord>,
    pub proof_metrics: PartialSyncProofMetrics,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_seq: Option<u64>,
}

/// Explicit independent authorization permitting application of a strict change-set subset
/// (`spec-v1.md` §7.2). Membership proof alone never authorizes subset application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SubsetApplyAuthorization {
    pub slug: String,
    pub revision: u64,
    pub target_track: String,
    pub base_frontier: FrontierId,
    pub selection: ProposalSelection,
    pub approval: ProposalApprovalV3,
}

/// Canonical unsigned body of an [`OfflineChangeSetSyncBundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OfflineChangeSetBundleBody {
    pub protocol_version: u32,
    pub repository: RepositoryBinding,
    pub frontier: FrontierId,
    pub history_status: PartialHistoryStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format_activation: Option<FormatActivationRecord>,
    pub entries: Vec<PartialSyncEntry>,
    pub authorized_nodes: Vec<SemanticNode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contract_stubs: Vec<ProjectedModule>,
    #[serde(default)]
    pub excision_epoch: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excision_records: Vec<ExcisionSyncRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subset_approvals: Vec<SubsetApplyAuthorization>,
    pub public_keys: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certs: Vec<ShortLivedCert>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crls: Vec<SignedCrl>,
    pub exported_by: ActorId,
    pub exported_at: u64,
    pub proof_metrics: PartialSyncProofMetrics,
}

/// Self-contained, ML-DSA-87 signed offline change-set sync bundle (`#395`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OfflineChangeSetSyncBundle {
    pub body: OfflineChangeSetBundleBody,
    pub manifest_sha384: String,
    pub signature: String,
}

/// Materialized, independently verified partial replica / partial clone state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifiedPartialReplicaState {
    pub repository: RepositoryBinding,
    pub frontier: FrontierId,
    pub history_status: PartialHistoryStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format_activation: Option<FormatActivationRecord>,
    pub verified_entries: Vec<PartialSyncEntry>,
    pub authorized_nodes: BTreeMap<String, SemanticNode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contract_stubs: Vec<ProjectedModule>,
    #[serde(default)]
    pub excision_epoch: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excision_records: Vec<ExcisionSyncRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verified_subset_approvals: Vec<SubsetApplyAuthorization>,
    pub proof_metrics: PartialSyncProofMetrics,
    pub duplicate_entries_ignored: usize,
}

/// Explicit authorization mode required when applying a change-set entry onto a live workspace.
///
/// Enforces the `#395` / `spec-v1.md` §6 rule that membership proves provenance only and
/// NEVER authorizes applying a strict subset on its own.
#[derive(Debug, Clone, Copy)]
pub enum SubsetApplyMode<'a> {
    /// Initial atomic landing (`atomic_all`): requires ALL `header.memberCount` members present.
    FullAtomicLanding,
    /// Explicit independent `ket-proposal-approve-v3:` authorization for a strict subset.
    AuthorizedProposalSubset {
        authorization: &'a SubsetApplyAuthorization,
        replay_guard: Option<&'a ChangeSetReplayGuard>,
    },
    /// Surviving clean siblings after a verified signed excision (`ExcisionSyncRecord` + tombstones).
    AuthorizedExcisionSurvivors {
        excised_actor: &'a str,
        excision_authorized_by: &'a str,
        excision_records: &'a [ExcisionSyncRecord],
    },
}

/// Report returned after atomically applying a verified change-set or authorized subset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubsetApplyReport {
    pub change_set_id: String,
    pub applied_patch_ids: Vec<PatchId>,
    pub frontier: FrontierId,
    pub merkle_root_hex: String,
    pub was_strict_subset: bool,
}

/// Report comparing a full-sync replica (filtered to a reader's scope) against a partial-sync
/// replica for equivalent authorized state and proof overhead (`#395`, `#388`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizedStateParityReport {
    pub equivalent: bool,
    pub mismatches: Vec<String>,
    pub authorized_node_count: usize,
    pub contract_stub_count: usize,
    pub authorized_patch_count: usize,
    pub verified_envelope_count: usize,
    pub proof_metrics: PartialSyncProofMetrics,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeVisibilityClass {
    Full,
    ContractStub,
    Denied,
}

/// Classify a [`SemanticNode`]'s visibility under `policy` identically across workspace,
/// offline bundles, and `KetKeep` (`ket-server`).
pub fn classify_node_visibility(
    node: &SemanticNode,
    policy: &CapabilityPolicy,
) -> NodeVisibilityClass {
    if let Some(scope_id) = node.confidentiality_scope() {
        if node.is_opaque_scope() {
            return if policy.allows_secret_scope(scope_id) {
                NodeVisibilityClass::Full
            } else {
                NodeVisibilityClass::Denied
            };
        }
        if node.is_body_only() {
            if !policy.allows_read_module(&node.module) {
                return NodeVisibilityClass::Denied;
            }
            return if policy.allows_secret_scope(scope_id) {
                NodeVisibilityClass::Full
            } else {
                NodeVisibilityClass::ContractStub
            };
        }
    }
    if node.kind.is_secret() {
        if let Some(ref meta) = node.secret_metadata {
            if !policy.allows_secret_scope(&meta.scope_id) {
                return NodeVisibilityClass::Denied;
            }
        }
        return NodeVisibilityClass::Full;
    }
    if node.kind == NodeKind::Asset
        || node.kind.is_polyglot_resource()
        || policy.allows_read_module(&node.module)
    {
        NodeVisibilityClass::Full
    } else {
        NodeVisibilityClass::Denied
    }
}

/// Filter a [`SemanticGraph`] to the exact authorized nodes and `BodyOnly` contract stubs
/// permitted by `policy`, returning `(authorized_nodes, contract_stubs, omitted_node_count, stub_count)`.
pub fn filter_graph_for_policy(
    graph: &SemanticGraph,
    policy: &CapabilityPolicy,
) -> Result<(Vec<SemanticNode>, Vec<ProjectedModule>, usize, usize)> {
    let mut authorized_nodes = Vec::new();
    let mut stub_groups: BTreeSet<(String, String)> = BTreeSet::new();
    let mut omitted_nodes = 0usize;
    let mut stub_count = 0usize;

    for node in graph.nodes.values() {
        match classify_node_visibility(node, policy) {
            NodeVisibilityClass::Full => authorized_nodes.push(node.clone()),
            NodeVisibilityClass::ContractStub => {
                stub_count += 1;
                stub_groups.insert((node.module.to_string(), node.language.to_string()));
                let stub_body = ket_lang::render_node_contract_stub(node, graph)
                    .unwrap_or_else(|_| node.contract.signature.clone());
                let mut stub_node = node.clone();
                stub_node.body = stub_body;
                stub_node.symbol_spans.clear();
                stub_node.leading_trivia = None;
                stub_node.confidentiality = None;
                stub_node.source_layout = None;
                authorized_nodes.push(stub_node);
            }
            NodeVisibilityClass::Denied => {
                omitted_nodes += 1;
            }
        }
    }

    let mut contract_stubs = Vec::new();
    for (module, language) in stub_groups {
        if let Some(projected) = ket_lang::project_contract_stub_module(graph, &module, &language)?
        {
            contract_stubs.push(projected);
        }
    }
    Ok((authorized_nodes, contract_stubs, omitted_nodes, stub_count))
}

fn member_fully_permitted_for_policy(
    member: &MemberPatchPayload,
    historical_graph: Option<&SemanticGraph>,
    live_graph: &SemanticGraph,
    policy: &CapabilityPolicy,
) -> bool {
    let Ok(scope) = derive_member_read_scope_from_graphs(member, historical_graph, live_graph)
    else {
        // Fail closed without echoing unresolved target node or patch IDs in error strings.
        return false;
    };
    if !scope_permitted_by_policy(policy, &scope) {
        return false;
    }
    for op in &member.mutates {
        match op {
            GraphOp::AddNode { node } => {
                if classify_node_visibility(node, policy) != NodeVisibilityClass::Full {
                    return false;
                }
            }
            GraphOp::MoveNode {
                node_id,
                target_module,
                ..
            } => {
                if !policy.allows_read_module(target_module) {
                    return false;
                }
                if let Some(n) = historical_graph
                    .and_then(|g| g.get_node(node_id))
                    .or_else(|| live_graph.get_node(node_id))
                {
                    if classify_node_visibility(n, policy) != NodeVisibilityClass::Full {
                        return false;
                    }
                }
            }
            _ => {
                let target_id = op.target_node_id();
                if let Some(n) = historical_graph
                    .and_then(|g| g.get_node(target_id))
                    .or_else(|| live_graph.get_node(target_id))
                {
                    if classify_node_visibility(n, policy) != NodeVisibilityClass::Full {
                        return false;
                    }
                }
            }
        }
    }
    true
}

fn v1_entry_permitted_for_policy(
    entry: &LogEntry,
    graph: &SemanticGraph,
    policy: &CapabilityPolicy,
) -> bool {
    for op in &entry.patch.mutates {
        match op {
            GraphOp::AddNode { node } => {
                if classify_node_visibility(node, policy) != NodeVisibilityClass::Full {
                    return false;
                }
            }
            GraphOp::MoveNode {
                node_id,
                target_module,
                ..
            } => {
                if !policy.allows_read_module(target_module) {
                    return false;
                }
                if let Some(n) = graph.get_node(node_id) {
                    if classify_node_visibility(n, policy) != NodeVisibilityClass::Full {
                        return false;
                    }
                }
            }
            _ => {
                if let Some(n) = graph.get_node(op.target_node_id()) {
                    if classify_node_visibility(n, policy) != NodeVisibilityClass::Full {
                        return false;
                    }
                }
            }
        }
    }
    true
}

fn insert_path_tokens(tokens: &mut BTreeSet<String>, path: &str) {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return;
    }
    tokens.insert(trimmed.to_string());
    let p = Path::new(trimmed);
    if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
        let name = name.trim();
        if !name.is_empty() {
            tokens.insert(name.to_string());
        }
    }
    if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
        let stem = stem.trim();
        if !stem.is_empty() {
            tokens.insert(stem.to_string());
        }
    }
}

fn insert_trimmed_token(tokens: &mut BTreeSet<String>, s: &str) {
    let trimmed = s.trim();
    if !trimmed.is_empty() {
        tokens.insert(trimmed.to_string());
    }
}

fn insert_restricted_node_tokens(
    tokens: &mut BTreeSet<String>,
    node: &SemanticNode,
    reader_policy: &CapabilityPolicy,
) {
    insert_trimmed_token(tokens, &node.id);
    if !reader_policy.allows_read_module(&node.module) {
        insert_trimmed_token(tokens, &node.module);
    }
    insert_trimmed_token(tokens, &node.name);
    for prev in &node.previous_names {
        insert_trimmed_token(tokens, prev);
    }
    if let Some(ref fp) = node.file_path {
        insert_path_tokens(tokens, fp);
    }
    if let Some(scope) = node.confidentiality_scope() {
        if !reader_policy.allows_secret_scope(scope) {
            insert_trimmed_token(tokens, scope);
        }
    }
    if let Some(ref sm) = node.secret_metadata {
        insert_trimmed_token(tokens, &sm.key_name);
        if !reader_policy.allows_secret_scope(&sm.scope_id) {
            insert_trimmed_token(tokens, &sm.scope_id);
        }
    }
}

fn collect_restricted_sibling_tokens(
    restricted_members: &[&MemberPatchPayload],
    historical_graph: Option<&SemanticGraph>,
    live_graph: &SemanticGraph,
    reader_policy: &CapabilityPolicy,
) -> BTreeSet<String> {
    let mut tokens = BTreeSet::new();
    for member in restricted_members {
        insert_trimmed_token(&mut tokens, &member.patch_id);
        for w in &member.witnesses {
            insert_trimmed_token(&mut tokens, &w.id);
            for tid in &w.target_nodes {
                if historical_graph
                    .and_then(|g| g.get_node(tid))
                    .or_else(|| live_graph.get_node(tid))
                    .is_none_or(|n| classify_node_visibility(n, reader_policy) != NodeVisibilityClass::Full)
                {
                    insert_trimmed_token(&mut tokens, tid);
                }
            }
        }
        for dep in &member.read_deps {
            if historical_graph
                .and_then(|g| g.get_node(dep))
                .or_else(|| live_graph.get_node(dep))
                .is_none_or(|n| classify_node_visibility(n, reader_policy) != NodeVisibilityClass::Full)
            {
                insert_trimmed_token(&mut tokens, dep);
            }
        }
        for op in &member.mutates {
            let target_id = op.target_node_id();
            insert_trimmed_token(&mut tokens, target_id);
            match op {
                GraphOp::AddNode { node } => {
                    insert_restricted_node_tokens(&mut tokens, node, reader_policy);
                }
                GraphOp::MoveNode { target_module, .. } => {
                    if !reader_policy.allows_read_module(target_module) {
                        insert_trimmed_token(&mut tokens, target_module);
                    }
                }
                GraphOp::RenameSymbol { new_name, .. } => {
                    insert_trimmed_token(&mut tokens, new_name);
                }
                _ => {}
            }
            if let Some(node) = historical_graph
                .and_then(|g| g.get_node(target_id))
                .or_else(|| live_graph.get_node(target_id))
            {
                insert_restricted_node_tokens(&mut tokens, node, reader_policy);
            }
        }
    }
    tokens
}

fn extract_identifier_segments(text: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut raw_run = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() {
            raw_run.push(ch);
        } else if !raw_run.is_empty() {
            push_camel_segments(&mut segments, &raw_run);
            raw_run.clear();
        }
    }
    if !raw_run.is_empty() {
        push_camel_segments(&mut segments, &raw_run);
    }
    segments
}

fn push_camel_segments(out: &mut Vec<String>, run: &str) {
    out.push(run.to_ascii_lowercase());
    let chars: Vec<char> = run.chars().collect();
    let mut start = 0usize;
    for i in 1..chars.len() {
        let prev = chars[i - 1];
        let curr = chars[i];
        let next = chars.get(i + 1).copied();
        let boundary = (prev.is_ascii_lowercase() && curr.is_ascii_uppercase())
            || (prev.is_ascii_uppercase()
                && curr.is_ascii_uppercase()
                && next.is_some_and(|n| n.is_ascii_lowercase()));
        if boundary {
            let part: String = chars[start..i].iter().collect();
            if !part.is_empty() {
                out.push(part.to_ascii_lowercase());
            }
            start = i;
        }
    }
    if start > 0 && start < chars.len() {
        let tail: String = chars[start..].iter().collect();
        if !tail.is_empty() {
            out.push(tail.to_ascii_lowercase());
        }
    }
}

fn contains_boundary_delimited_match(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    let hay_lower = haystack.to_ascii_lowercase();
    let needle_lower = needle.to_ascii_lowercase();
    let mut search_from = 0usize;
    while let Some(rel) = hay_lower[search_from..].find(&needle_lower) {
        let start = search_from + rel;
        let end = start + needle_lower.len();
        let left_ok = hay_lower[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_ascii_alphanumeric());
        let right_ok = hay_lower[end..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_ascii_alphanumeric());
        if left_ok && right_ok {
            return true;
        }
        search_from = start + 1;
        while search_from < hay_lower.len() && !hay_lower.is_char_boundary(search_from) {
            search_from += 1;
        }
    }
    false
}

fn text_leaks_sensitive_token(
    text: &str,
    restricted_tokens: &BTreeSet<String>,
    redaction: &RedactionRegistry,
) -> Option<&'static str> {
    if text.is_empty() {
        return None;
    }
    if redaction.redact_text(text) != text || ket_core::redact_secret_patterns(text) != text {
        return Some("sensitive or secret pattern");
    }
    let text_lower = text.to_ascii_lowercase();
    let segments = extract_identifier_segments(text);
    for tok in restricted_tokens {
        if tok.is_empty() {
            continue;
        }
        let tok_lower = tok.to_ascii_lowercase();
        if text == tok.as_str() || text_lower == tok_lower {
            return Some("restricted sibling identifier");
        }
        if tok.len() >= 3 && (text.contains(tok.as_str()) || text_lower.contains(&tok_lower)) {
            return Some("restricted sibling identifier");
        }
        if contains_boundary_delimited_match(text, tok) {
            return Some("restricted sibling identifier");
        }
        if tok.chars().all(|c| c.is_ascii_alphanumeric())
            && segments.iter().any(|seg| seg == &tok_lower)
        {
            return Some("restricted sibling identifier");
        }
    }
    None
}

fn collect_restricted_graph_tokens(
    live_graph: &SemanticGraph,
    reader_policy: &CapabilityPolicy,
) -> BTreeSet<String> {
    let mut tokens = BTreeSet::new();
    for node in live_graph.nodes.values() {
        if classify_node_visibility(node, reader_policy) == NodeVisibilityClass::Denied {
            insert_restricted_node_tokens(&mut tokens, node, reader_policy);
        }
    }
    tokens
}

fn check_header_against_tokens(
    header: &ChangeSetHeader,
    tokens: &BTreeSet<String>,
    historical_graph: Option<&SemanticGraph>,
    live_graph: Option<&SemanticGraph>,
    reader_policy: Option<&CapabilityPolicy>,
    redaction: &RedactionRegistry,
) -> Result<()> {
    if let Some(reason) = text_leaks_sensitive_token(&header.intent, tokens, redaction) {
        return Err(format!(
            "UNAUTHORIZED_PARTIAL_READ: shared ChangeSetHeader.intent exposes {reason}; reject partial sync rather than stripping signed header"
        ));
    }
    if let Some(ref gid) = header.goal_id {
        if let Some(reason) = text_leaks_sensitive_token(gid, tokens, redaction) {
            return Err(format!(
                "UNAUTHORIZED_PARTIAL_READ: shared ChangeSetHeader.goalId exposes {reason}; reject partial sync"
            ));
        }
    }
    for (k, v) in &header.metadata {
        if let Some(reason) = text_leaks_sensitive_token(k, tokens, redaction)
            .or_else(|| text_leaks_sensitive_token(v, tokens, redaction))
        {
            return Err(format!(
                "UNAUTHORIZED_PARTIAL_READ: shared ChangeSetHeader.metadata exposes {reason}; reject partial sync"
            ));
        }
    }
    for parent in &header.parents {
        if let Some(reason) = text_leaks_sensitive_token(parent, tokens, redaction) {
            return Err(format!(
                "UNAUTHORIZED_PARTIAL_READ: shared ChangeSetHeader.parents exposes {reason}; reject partial sync"
            ));
        }
    }
    if let Some(ref principal) = header.principal {
        if let Some(ref sid) = principal.session_id {
            if let Some(reason) = text_leaks_sensitive_token(sid, tokens, redaction) {
                return Err(format!(
                    "UNAUTHORIZED_PARTIAL_READ: shared ChangeSetHeader.principal.sessionId exposes {reason}; reject partial sync"
                ));
            }
        }
        if let Some(reason) =
            text_leaks_sensitive_token(&principal.delegated_by, tokens, redaction)
        {
            return Err(format!(
                "UNAUTHORIZED_PARTIAL_READ: shared ChangeSetHeader.principal.delegatedBy exposes {reason}; reject partial sync"
            ));
        }
    }
    if let Some(reason) = text_leaks_sensitive_token(
        &header.authorization_context.target_track,
        tokens,
        redaction,
    ) {
        return Err(format!(
            "UNAUTHORIZED_PARTIAL_READ: shared ChangeSetHeader.authorizationContext.targetTrack exposes {reason}; reject partial sync"
        ));
    }
    if let Some(ref cid) = header.authorization_context.cert_id {
        if let Some(reason) = text_leaks_sensitive_token(cid, tokens, redaction) {
            return Err(format!(
                "UNAUTHORIZED_PARTIAL_READ: shared ChangeSetHeader.authorizationContext.certId exposes {reason}; reject partial sync"
            ));
        }
    }
    for inv in &header.application_constraints.persistent_invariants {
        if let Some(reason) = text_leaks_sensitive_token(&inv.id, tokens, redaction) {
            return Err(format!(
                "UNAUTHORIZED_PARTIAL_READ: shared ChangeSetHeader.applicationConstraints.persistentInvariants.id exposes {reason}; reject partial sync"
            ));
        }
        if let Some(ref desc) = inv.description {
            if let Some(reason) = text_leaks_sensitive_token(desc, tokens, redaction) {
                return Err(format!(
                    "UNAUTHORIZED_PARTIAL_READ: shared ChangeSetHeader.applicationConstraints.persistentInvariants.description exposes {reason}; reject partial sync"
                ));
            }
        }
        for target_node in &inv.target_nodes {
            if let Some(reason) = text_leaks_sensitive_token(target_node, tokens, redaction) {
                return Err(format!(
                    "UNAUTHORIZED_PARTIAL_READ: shared ChangeSetHeader.applicationConstraints.persistentInvariants.targetNodes exposes {reason}; reject partial sync"
                ));
            }
            if let Some(pol) = reader_policy {
                let target_obj = historical_graph
                    .and_then(|g| g.get_node(target_node))
                    .or_else(|| live_graph.and_then(|g| g.get_node(target_node)));
                if let Some(node) = target_obj {
                    if classify_node_visibility(node, pol) != NodeVisibilityClass::Full {
                        return Err(
                            "UNAUTHORIZED_PARTIAL_READ: shared ChangeSetHeader.applicationConstraints.persistentInvariants.targetNodes references a restricted node; reject partial sync"
                                .into(),
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

fn check_envelope_against_tokens(
    envelope: &ChangeSetEnvelope,
    tokens: &BTreeSet<String>,
    historical_graph: Option<&SemanticGraph>,
    live_graph: Option<&SemanticGraph>,
    reader_policy: Option<&CapabilityPolicy>,
    redaction: &RedactionRegistry,
) -> Result<()> {
    check_header_against_tokens(
        &envelope.header,
        tokens,
        historical_graph,
        live_graph,
        reader_policy,
        redaction,
    )?;
    for cosig in &envelope.cosignatures {
        if let Some(reason) =
            text_leaks_sensitive_token(&cosig.payload.target_track, tokens, redaction)
        {
            return Err(format!(
                "UNAUTHORIZED_PARTIAL_READ: shared ChangeSetEnvelope.cosignatures.targetTrack exposes {reason}; reject partial sync"
            ));
        }
        if let Some(ref cid) = cosig.payload.cosigner_cert_id {
            if let Some(reason) = text_leaks_sensitive_token(cid, tokens, redaction) {
                return Err(format!(
                    "UNAUTHORIZED_PARTIAL_READ: shared ChangeSetEnvelope.cosignatures.cosignerCertId exposes {reason}; reject partial sync"
                ));
            }
        }
        for cap in &cosig.payload.approved_capabilities {
            if let Some(reason) = text_leaks_sensitive_token(cap, tokens, redaction) {
                return Err(format!(
                    "UNAUTHORIZED_PARTIAL_READ: shared ChangeSetEnvelope.cosignatures.approvedCapabilities exposes {reason}; reject partial sync"
                ));
            }
        }
    }
    Ok(())
}

/// Enforce header privacy hygiene and unavoidable disclosure policy (`spec-v1.md` §8.3,
/// `threat-model.md` §4) before serving a partial view of a mixed-sensitivity change set.
///
/// Fails closed if policy forbids disclosing shared `ChangeSetHeader` fields to a restricted
/// reader OR if `header.intent`, `header.goalId`, `header.metadata`, `header.parents`,
/// `principal`, `authorizationContext`, or `applicationConstraints.persistentInvariants`
/// embed restricted sibling names (including short identifiers), paths, `patchId`s,
/// node IDs, secret scopes, or secret patterns.
pub fn check_header_privacy_hygiene(
    header: &ChangeSetHeader,
    restricted_members: &[&MemberPatchPayload],
    historical_graph: Option<&SemanticGraph>,
    live_graph: &SemanticGraph,
    reader_policy: &CapabilityPolicy,
    disclosure_policy: &PartialSyncDisclosurePolicy,
    redaction: &RedactionRegistry,
) -> Result<()> {
    if restricted_members.is_empty() {
        return Ok(());
    }
    if !disclosure_policy.allow_partial_header_disclosure {
        return Err(
            "UNAUTHORIZED_PARTIAL_READ: policy forbids disclosing shared ChangeSetHeader fields (memberCount/intent/goalId) to a restricted reader"
                .into(),
        );
    }
    if !disclosure_policy.forbid_restricted_names_in_header {
        return Ok(());
    }
    let tokens = collect_restricted_sibling_tokens(
        restricted_members,
        historical_graph,
        live_graph,
        reader_policy,
    );
    check_header_against_tokens(
        header,
        &tokens,
        historical_graph,
        Some(live_graph),
        Some(reader_policy),
        redaction,
    )
}

/// Filter `excision_records` for a partial sync response without forging signatures or
/// leaking restricted sibling `patchId`s when policy forbids disclosing them.
pub fn filter_excision_records_for_partial(
    records: &[ExcisionSyncRecord],
    visible_patch_ids: &BTreeSet<String>,
    restricted_patch_ids: &BTreeSet<String>,
    disclosure_policy: &PartialSyncDisclosurePolicy,
) -> Result<Vec<ExcisionSyncRecord>> {
    let mut out = Vec::new();
    for rec in records {
        let touches_restricted = rec
            .excised_patch_ids
            .iter()
            .any(|pid| restricted_patch_ids.contains(pid));
        let touches_visible = rec
            .excised_patch_ids
            .iter()
            .any(|pid| visible_patch_ids.contains(pid));
        if touches_restricted {
            if touches_visible && !disclosure_policy.allow_partial_excision_metadata {
                return Err(
                    "UNAUTHORIZED_PARTIAL_READ: ExcisionSyncRecord references restricted sibling patchIds forbidden by disclosure policy"
                        .into(),
                );
            }
            if !touches_visible {
                // Purely restricted excision record — omit so restricted patchIds do not leak.
                continue;
            }
            if disclosure_policy.forbid_restricted_names_in_header
                && !disclosure_policy.allow_partial_excision_metadata
            {
                return Err(
                    "UNAUTHORIZED_PARTIAL_READ: cannot disclose ExcisionSyncRecord containing restricted sibling patchIds"
                        .into(),
                );
            }
        }
        out.push(rec.clone());
    }
    Ok(out)
}

/// Compute exact partial-sync proof overhead and wire-size metrics for `#388` accounting.
pub fn compute_proof_metrics(
    source_entries: &[AuditLogEntry],
    partial_entries: &[PartialSyncEntry],
) -> Result<PartialSyncProofMetrics> {
    let mut metrics = PartialSyncProofMetrics::default();
    let source_by_index: BTreeMap<usize, &AuditLogEntry> =
        source_entries.iter().map(|e| (e.index(), e)).collect();

    for entry in partial_entries {
        match entry {
            PartialSyncEntry::V1 { entry: v1 } => {
                let bytes = serde_json::to_vec(v1).map_err(|e| e.to_string())?.len() as u64;
                metrics.full_wire_bytes = metrics.full_wire_bytes.saturating_add(bytes);
                metrics.partial_wire_bytes = metrics.partial_wire_bytes.saturating_add(bytes);
            }
            PartialSyncEntry::V2Full {
                index,
                envelope,
                members,
                ..
            } => {
                metrics.change_sets_total += 1;
                metrics.total_members_across_sets += envelope.header.member_count as usize;
                metrics.retained_members_total += members.len();
                let env_bytes = jcs_encode(envelope)
                    .map_err(|e| e.to_string())?
                    .len() as u64;
                let mut payload_bytes = 0u64;
                for m in members {
                    payload_bytes = payload_bytes
                        .saturating_add(jcs_encode(m).map_err(|e| e.to_string())?.len() as u64);
                }
                let partial_bytes = jcs_encode(entry).map_err(|e| e.to_string())?.len() as u64;
                let full_bytes = source_by_index
                    .get(index)
                    .map(|src| encode_audit_log_object(src).map(|b| b.len() as u64))
                    .transpose()?
                    .unwrap_or(partial_bytes);
                metrics.full_wire_bytes = metrics.full_wire_bytes.saturating_add(full_bytes);
                metrics.partial_wire_bytes = metrics.partial_wire_bytes.saturating_add(partial_bytes);
                metrics.envelope_wire_bytes = metrics.envelope_wire_bytes.saturating_add(env_bytes);
                metrics.retained_member_payload_bytes = metrics
                    .retained_member_payload_bytes
                    .saturating_add(payload_bytes);
            }
            PartialSyncEntry::V2Partial {
                index,
                envelope,
                retained_members,
                ..
            } => {
                metrics.change_sets_total += 1;
                metrics.change_sets_partial += 1;
                let total_m = envelope.header.member_count as usize;
                metrics.total_members_across_sets += total_m;
                metrics.retained_members_total += retained_members.len();
                metrics.omitted_members_total += total_m.saturating_sub(retained_members.len());
                let env_bytes = jcs_encode(envelope)
                    .map_err(|e| e.to_string())?
                    .len() as u64;
                let mut payload_bytes = 0u64;
                let mut proof_json_bytes = 0u64;
                let mut sibling_count = 0usize;
                for r in retained_members {
                    payload_bytes = payload_bytes.saturating_add(
                        jcs_encode(&r.member).map_err(|e| e.to_string())?.len() as u64,
                    );
                    proof_json_bytes = proof_json_bytes.saturating_add(
                        jcs_encode(&r.inclusion_proof)
                            .map_err(|e| e.to_string())?
                            .len() as u64,
                    );
                    sibling_count += r.inclusion_proof.siblings.len();
                }
                let partial_bytes = jcs_encode(entry).map_err(|e| e.to_string())?.len() as u64;
                let full_bytes = source_by_index
                    .get(index)
                    .map(|src| encode_audit_log_object(src).map(|b| b.len() as u64))
                    .transpose()?
                    .unwrap_or(partial_bytes);
                metrics.full_wire_bytes = metrics.full_wire_bytes.saturating_add(full_bytes);
                metrics.partial_wire_bytes = metrics.partial_wire_bytes.saturating_add(partial_bytes);
                metrics.envelope_wire_bytes = metrics.envelope_wire_bytes.saturating_add(env_bytes);
                metrics.retained_member_payload_bytes = metrics
                    .retained_member_payload_bytes
                    .saturating_add(payload_bytes);
                metrics.merkle_proof_json_bytes = metrics
                    .merkle_proof_json_bytes
                    .saturating_add(proof_json_bytes);
                metrics.merkle_sibling_hash_count += sibling_count;
                metrics.merkle_sibling_raw_bytes = metrics
                    .merkle_sibling_raw_bytes
                    .saturating_add((sibling_count as u64).saturating_mul(64));
            }
        }
    }

    metrics.bytes_saved_vs_full =
        metrics.full_wire_bytes as i64 - metrics.partial_wire_bytes as i64;
    metrics.proof_overhead_bytes_per_retained_member = if metrics.retained_members_total > 0 {
        metrics.merkle_proof_json_bytes / (metrics.retained_members_total as u64)
    } else {
        0
    };
    Ok(metrics)
}

/// Output of [`build_partial_sync_entries`]: filtered entries, completeness status,
/// visible patch IDs, and restricted patch IDs.
pub type BuiltPartialSyncEntries = (
    Vec<PartialSyncEntry>,
    PartialHistoryStatus,
    BTreeSet<String>,
    BTreeSet<String>,
);

/// Shared partial change-set filtering & on-demand Merkle proof builder used identically by
/// `ket-workspace`, `ket-server`, offline bundles, and `#416` background sync.
#[allow(clippy::too_many_arguments)]
pub fn build_partial_sync_entries<F>(
    entries: &[AuditLogEntry],
    live_graph: &SemanticGraph,
    historical_graph_for_frontier: F,
    reader_policy: &CapabilityPolicy,
    disclosure_policy: &PartialSyncDisclosurePolicy,
    redaction: &RedactionRegistry,
    excised_patch_ids: &BTreeSet<String>,
    filter_change_set_ids: &[String],
) -> Result<BuiltPartialSyncEntries>
where
    F: Fn(&str) -> Option<SemanticGraph>,
{
    let cs_filter: BTreeSet<&str> = filter_change_set_ids.iter().map(String::as_str).collect();
    let mut out = Vec::new();
    let mut status = PartialHistoryStatus {
        complete_history: true,
        ..PartialHistoryStatus::default()
    };
    let mut visible_patch_ids = BTreeSet::new();
    let mut restricted_patch_ids = BTreeSet::new();

    for entry in entries {
        if !cs_filter.is_empty() {
            let matches_filter = entry
                .change_set_id()
                .is_some_and(|id| cs_filter.contains(id));
            if !matches_filter {
                status.complete_history = false;
                continue;
            }
        }
        match entry {
            AuditLogEntry::V1(v1) => {
                if v1_entry_permitted_for_policy(v1, live_graph, reader_policy) {
                    visible_patch_ids.insert(v1.patch.id.clone());
                    out.push(PartialSyncEntry::V1 { entry: v1.clone() });
                } else {
                    restricted_patch_ids.insert(v1.patch.id.clone());
                    status.omitted_v1_entries += 1;
                    status.complete_history = false;
                }
            }
            AuditLogEntry::V2(v2) => {
                let hist = historical_graph_for_frontier(&v2.envelope.header.base_frontier);
                let mut retained = Vec::new();
                let mut restricted_members = Vec::new();
                let mut omitted_slots = Vec::new();

                for (idx, member) in v2.members.iter().enumerate() {
                    let slot = idx as u32;
                    let permitted = member_fully_permitted_for_policy(
                        member,
                        hist.as_ref(),
                        live_graph,
                        reader_policy,
                    );
                    if permitted {
                        visible_patch_ids.insert(member.patch_id.clone());
                        let proof = entry
                            .generate_inclusion_proof(slot)
                            .map_err(|e| e.to_string())?;
                        retained.push(RetainedMember {
                            inclusion_proof: proof,
                            index: slot,
                            member: member.clone(),
                        });
                    } else {
                        restricted_patch_ids.insert(member.patch_id.clone());
                        restricted_members.push(member);
                        let reason = if excised_patch_ids.contains(&member.patch_id) {
                            status.omitted_members_excised += 1;
                            OmittedMemberReason::Excised
                        } else {
                            status.omitted_members_restricted += 1;
                            OmittedMemberReason::RestrictedByPolicy
                        };
                        omitted_slots.push(OmittedMemberSlot {
                            index: slot,
                            reason,
                        });
                    }
                }

                if retained.is_empty() {
                    status.omitted_change_sets += 1;
                    status.complete_history = false;
                    continue;
                }

                if restricted_members.is_empty() {
                    out.push(PartialSyncEntry::V2Full {
                        index: v2.index,
                        prev_hash: v2.prev_hash.clone(),
                        entry_hash: v2.entry_hash.clone(),
                        envelope: v2.envelope.clone(),
                        members: v2.members.clone(),
                    });
                } else {
                    status.complete_history = false;
                    check_header_privacy_hygiene(
                        &v2.envelope.header,
                        &restricted_members,
                        hist.as_ref(),
                        live_graph,
                        reader_policy,
                        disclosure_policy,
                        redaction,
                    )?;
                    out.push(PartialSyncEntry::V2Partial {
                        index: v2.index,
                        prev_hash: v2.prev_hash.clone(),
                        entry_hash: v2.entry_hash.clone(),
                        envelope: v2.envelope.clone(),
                        retained_members: retained,
                        tombstones: Vec::new(),
                        omitted_slots,
                        unavoidable_disclosures: UnavoidableDisclosureManifest::for_partial(
                            restricted_members.len() as u32,
                        ),
                    });
                }
            }
            AuditLogEntry::V2Shredded(shredded) => {
                status.complete_history = false;
                let hist = historical_graph_for_frontier(&shredded.envelope.header.base_frontier);
                let mut retained = Vec::new();
                let mut restricted_members = Vec::new();
                let mut omitted_slots = Vec::new();

                for tomb in &shredded.tombstones {
                    status.omitted_members_shredded += 1;
                    omitted_slots.push(OmittedMemberSlot {
                        index: tomb.index,
                        reason: OmittedMemberReason::CryptoShredded,
                    });
                }

                for (slot, member) in &shredded.retained_members {
                    let permitted = member_fully_permitted_for_policy(
                        member,
                        hist.as_ref(),
                        live_graph,
                        reader_policy,
                    );
                    if permitted {
                        visible_patch_ids.insert(member.patch_id.clone());
                        let proof = entry
                            .generate_inclusion_proof(*slot)
                            .map_err(|e| e.to_string())?;
                        retained.push(RetainedMember {
                            inclusion_proof: proof,
                            index: *slot,
                            member: member.clone(),
                        });
                    } else {
                        restricted_patch_ids.insert(member.patch_id.clone());
                        restricted_members.push(member);
                        status.omitted_members_restricted += 1;
                        omitted_slots.push(OmittedMemberSlot {
                            index: *slot,
                            reason: OmittedMemberReason::RestrictedByPolicy,
                        });
                    }
                }
                omitted_slots.sort_by_key(|s| s.index);

                if retained.is_empty() {
                    status.omitted_change_sets += 1;
                    continue;
                }
                check_header_privacy_hygiene(
                    &shredded.envelope.header,
                    &restricted_members,
                    hist.as_ref(),
                    live_graph,
                    reader_policy,
                    disclosure_policy,
                    redaction,
                )?;
                let hidden_total = shredded
                    .envelope
                    .header
                    .member_count
                    .saturating_sub(retained.len() as u32);
                out.push(PartialSyncEntry::V2Partial {
                    index: shredded.index,
                    prev_hash: shredded.prev_hash.clone(),
                    entry_hash: shredded.entry_hash.clone(),
                    envelope: shredded.envelope.clone(),
                    retained_members: retained,
                    tombstones: shredded.tombstones.clone(),
                    omitted_slots,
                    unavoidable_disclosures: UnavoidableDisclosureManifest::for_partial(
                        hidden_total,
                    ),
                });
            }
        }
    }

    // Defense-in-depth cross-entry envelope hygiene: ensure no emitted ChangeSetEnvelope (even on
    // a later V2Full entry) leaks restricted sibling patchIds, persistent invariant targets,
    // cosignature labels, or restricted graph identifiers accumulated across the repository!
    if disclosure_policy.forbid_restricted_names_in_header {
        let mut repo_restricted_tokens = collect_restricted_graph_tokens(live_graph, reader_policy);
        for pid in &restricted_patch_ids {
            repo_restricted_tokens.insert(pid.clone());
        }
        for emitted in &out {
            if let Some(env) = emitted.envelope() {
                let hist = historical_graph_for_frontier(&env.header.base_frontier);
                check_envelope_against_tokens(
                    env,
                    &repo_restricted_tokens,
                    hist.as_ref(),
                    Some(live_graph),
                    Some(reader_policy),
                    redaction,
                )?;
            }
        }
    }

    Ok((out, status, visible_patch_ids, restricted_patch_ids))
}

#[allow(clippy::too_many_arguments)]
fn verify_trust_keys_and_certs(
    trusted_keys: &BTreeMap<String, String>,
    trusted_cas: &BTreeMap<String, ActorKeyPair>,
    revoked_actors: &BTreeSet<String>,
    revoked_cert_ids: &[String],
    local_crls: &[SignedCrl],
    extra_crls: &[SignedCrl],
    remote_public_keys: &BTreeMap<String, String>,
    remote_certs: &[ShortLivedCert],
    now: u64,
) -> Result<(KeyRegistry, BTreeMap<String, ShortLivedCert>, Vec<SignedCrl>)> {
    if trusted_keys.is_empty() && trusted_cas.is_empty() {
        return Err(
            "Refusing untrusted partial sync: no trusted public keys or CAs enrolled locally"
                .into(),
        );
    }
    let mut combined_crls = local_crls.to_vec();
    for crl in extra_crls {
        if trusted_cas.contains_key(&crl.issuer_id) {
            verify_crl_offline(trusted_cas, crl)?;
        }
        combined_crls.push(crl.clone());
    }

    let mut verified_certs = BTreeMap::new();
    if !trusted_cas.is_empty() {
        for cert in remote_certs {
            let check = ActorKeyPair {
                actor_id: cert.actor_id.clone(),
                algorithm: "ML-DSA-87".to_string(),
                public_key_b64: cert.subject_public_key_b64.clone(),
                private_key_b64: None,
            };
            if check.validate_public().is_err() {
                continue;
            }
            if revoked_actors.contains(&cert.actor_id) || revoked_actors.contains(&cert.issuer_id) {
                continue;
            }
            if trusted_keys
                .get(&cert.actor_id)
                .is_some_and(|old| old != &cert.subject_public_key_b64)
            {
                return Err(format!("Public key mismatch for actor '{}'", cert.actor_id));
            }
            if verify_cert_chain_with_crl(
                trusted_cas,
                revoked_cert_ids,
                &combined_crls,
                now,
                cert,
                remote_certs,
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

    for (id, pk) in remote_public_keys {
        let check = ActorKeyPair {
            actor_id: id.clone(),
            algorithm: "ML-DSA-87".to_string(),
            public_key_b64: pk.clone(),
            private_key_b64: None,
        };
        check
            .validate_public()
            .map_err(|e| format!("Invalid ML-DSA-87 public key for '{id}': {e}"))?;
        if let Some(trusted) = registry.get(id) {
            if trusted.public_key_b64 != *pk {
                return Err(format!("Key substitution detected for actor '{id}'"));
            }
        } else {
            return Err(format!(
                "Untrusted actor '{id}' in partial sync payload: not locally enrolled or CA-certified"
            ));
        }
    }

    Ok((registry, verified_certs, combined_crls))
}

#[allow(clippy::too_many_arguments)]
fn verify_partial_entries_and_nodes(
    repository: &RepositoryBinding,
    entries: &[PartialSyncEntry],
    authorized_nodes: &[SemanticNode],
    format_activation: Option<&FormatActivationRecord>,
    anchored_activation: Option<&FormatActivationRecord>,
    excision_epoch: u64,
    excision_records: &[ExcisionSyncRecord],
    subset_approvals: &[SubsetApplyAuthorization],
    keys: &KeyRegistry,
    verified_certs: &BTreeMap<String, ShortLivedCert>,
    revoked_actors: &BTreeSet<String>,
    combined_crls: &[SignedCrl],
    reader_policy: &CapabilityPolicy,
    now: u64,
) -> Result<(Vec<PartialSyncEntry>, BTreeMap<String, SemanticNode>, usize)> {
    repository.validate().map_err(|e| e.to_string())?;

    if let Some(prev_act) = anchored_activation {
        let Some(new_act) = format_activation else {
            return Err(
                "PROTOCOL_DOWNGRADE_FORBIDDEN: partial sync omitted anchored FormatActivationRecord"
                    .into(),
            );
        };
        if new_act.payload.min_write_protocol_version
            < prev_act.payload.min_write_protocol_version
            || new_act.payload.activation_log_index > prev_act.payload.activation_log_index
        {
            return Err(
                "PROTOCOL_DOWNGRADE_FORBIDDEN: partial sync weakened anchored FormatActivationRecord"
                    .into(),
            );
        }
    }
    if let Some(act) = format_activation {
        verify_format_activation_record(act, repository, keys, None).map_err(|e| e.to_string())?;
        if is_actor_revoked_with_sets(revoked_actors, combined_crls, &act.payload.authorized_by) {
            return Err(format!(
                "FormatActivationRecord signer '{}' is revoked",
                act.payload.authorized_by
            ));
        }
    }

    // Verify all authorized nodes obey reader's live visibility policy (fail-closed if leaked).
    let mut nodes_map = BTreeMap::new();
    for node in authorized_nodes {
        ket_core::validate_node_paths(node)?;
        match classify_node_visibility(node, reader_policy) {
            NodeVisibilityClass::Full | NodeVisibilityClass::ContractStub => {
                nodes_map.insert(node.id.clone(), node.clone());
            }
            NodeVisibilityClass::Denied => {
                return Err(
                    "UNAUTHORIZED_PARTIAL_READ: received restricted node outside caller read policy"
                        .into(),
                );
            }
        }
    }
    let mut known_nodes_graph = SemanticGraph::new(nodes_map.values().cloned());
    for entry in entries {
        for patch in entry.authorized_patches() {
            for op in &patch.mutates {
                if let GraphOp::AddNode { node } = op {
                    if classify_node_visibility(node, reader_policy) == NodeVisibilityClass::Full
                        && !known_nodes_graph.nodes.contains_key(&node.id)
                    {
                        known_nodes_graph
                            .nodes
                            .insert(node.id.clone(), node.clone());
                    }
                }
            }
        }
    }
    let verified_graph = known_nodes_graph;

    let mut certs_by_id: BTreeMap<String, ShortLivedCert> = BTreeMap::new();
    for cert in verified_certs.values() {
        certs_by_id.insert(cert.cert_id.clone(), cert.clone());
    }

    let mut seen_entry_indices = BTreeSet::new();
    let mut seen_change_sets = BTreeSet::new();
    let mut seen_patch_ids = BTreeSet::new();
    let mut deduped = Vec::new();
    let mut duplicates_ignored = 0usize;

    for entry in entries {
        if !seen_entry_indices.insert(entry.index()) {
            // Idempotent duplicate delivery check: identical entry at same index is deduplicated;
            // conflicting entry at same index fails closed.
            if deduped.iter().any(|existing| existing == entry) {
                duplicates_ignored += 1;
                continue;
            }
            return Err(format!(
                "Conflicting duplicate partial sync entry at audit index {}",
                entry.index()
            ));
        }

        if let Some(act) = format_activation {
            verify_downgrade_guard(
                act.payload.activation_log_index,
                act.payload.min_write_protocol_version,
                entry.index() as u64,
                entry.protocol_version(),
            )
            .map_err(|e| e.to_string())?;
        }

        match entry {
            PartialSyncEntry::V1 { entry: v1 } => {
                if is_actor_revoked_with_sets(revoked_actors, combined_crls, &v1.patch.author) {
                    return Err(format!(
                        "Incoming v1 patch '{}' authored by revoked actor '{}'",
                        v1.patch.id, v1.patch.author
                    ));
                }
                let kp = keys.get(&v1.patch.author).ok_or_else(|| {
                    format!("Unknown v1 patch author '{}'", v1.patch.author)
                })?;
                if !verify_patch_signature(&v1.patch, kp) {
                    return Err(format!(
                        "Invalid ML-DSA-87 signature on v1 patch '{}'",
                        v1.patch.id
                    ));
                }
                let computed = PatchLogStore::compute_entry_hash(&v1.prev_hash, &v1.patch)?;
                if computed != v1.entry_hash {
                    return Err(format!(
                        "Tampered SHA-512 chain hash on v1 entry {}",
                        v1.index
                    ));
                }
                if !v1_entry_permitted_for_policy(v1, &verified_graph, reader_policy) {
                    return Err(
                        "UNAUTHORIZED_PARTIAL_READ: received v1 patch outside reader visibility"
                            .into(),
                    );
                }
                if !seen_patch_ids.insert(v1.patch.id.clone()) {
                    return Err(format!("DUPLICATE_PATCH_ID: '{}'", v1.patch.id));
                }
                deduped.push(entry.clone());
            }
            PartialSyncEntry::V2Full {
                index,
                prev_hash,
                entry_hash,
                envelope,
                members,
            } => {
                if !seen_change_sets.insert(envelope.change_set_id.clone()) {
                    return Err(format!(
                        "Duplicate changeSetId '{}' in partial sync stream",
                        envelope.change_set_id
                    ));
                }
                check_envelope_revocations(envelope, revoked_actors, combined_crls)?;
                let (author_cert, cosigner_certs) =
                    resolve_envelope_certs(envelope, &certs_by_id, verified_certs, now)?;
                let signed = SignedChangeSet {
                    envelope: envelope.clone(),
                    members: members.clone(),
                };
                ket_crypto::change_set::verify_atomic_change_set_crypto(
                    &signed,
                    repository,
                    keys,
                    author_cert,
                    &cosigner_certs,
                    false,
                    None,
                )
                .map_err(|e| e.to_string())?;
                let body = ket_crypto::change_set::LogEntryV2Body {
                    envelope: envelope.clone(),
                    index: *index,
                    members: members.clone(),
                };
                let computed = ket_crypto::change_set::log_entry_v2_hash(prev_hash, &body)
                    .map_err(|e| e.to_string())?;
                if computed != *entry_hash {
                    return Err(format!(
                        "Tampered SHA-512 ket-log-entry-v2 hash at index {index}"
                    ));
                }
                for m in members {
                    if !member_fully_permitted_for_policy(m, None, &verified_graph, reader_policy) {
                        return Err(
                            "UNAUTHORIZED_PARTIAL_READ: received member outside reader visibility"
                                .into(),
                        );
                    }
                    if !seen_patch_ids.insert(m.patch_id.clone()) {
                        return Err(format!("DUPLICATE_PATCH_ID: '{}'", m.patch_id));
                    }
                }
                deduped.push(entry.clone());
            }
            PartialSyncEntry::V2Partial {
                envelope,
                retained_members,
                tombstones,
                omitted_slots,
                ..
            } => {
                if !seen_change_sets.insert(envelope.change_set_id.clone()) {
                    return Err(format!(
                        "Duplicate changeSetId '{}' in partial sync stream",
                        envelope.change_set_id
                    ));
                }
                check_envelope_revocations(envelope, revoked_actors, combined_crls)?;
                let (author_cert, cosigner_certs) =
                    resolve_envelope_certs(envelope, &certs_by_id, verified_certs, now)?;

                let mut scopes = Vec::with_capacity(retained_members.len());
                for item in retained_members {
                    if !seen_patch_ids.insert(item.member.patch_id.clone()) {
                        return Err(format!("DUPLICATE_PATCH_ID: '{}'", item.member.patch_id));
                    }
                    let scope = derive_member_read_scope_from_graphs(
                        &item.member,
                        None,
                        &verified_graph,
                    )
                    .map_err(|e| e.to_string())?;
                    if !member_fully_permitted_for_policy(
                        &item.member,
                        None,
                        &verified_graph,
                        reader_policy,
                    ) {
                        return Err(
                            "UNAUTHORIZED_PARTIAL_READ: received member outside reader visibility"
                                .into(),
                        );
                    }
                    scopes.push(scope);
                }

                let auth = PartialVerificationAuthorization::AuthorizedRead {
                    reader_policy,
                    member_scopes: &scopes,
                };
                verify_partial_change_set(
                    envelope,
                    retained_members,
                    repository,
                    keys,
                    author_cert,
                    &cosigner_certs,
                    &auth,
                    None,
                )
                .map_err(|e| e.to_string())?;

                if !tombstones.is_empty()
                    && retained_members.len() + tombstones.len()
                        == envelope.header.member_count as usize
                {
                    let reconstructed = reconstruct_root_with_tombstones(
                        envelope.header.member_count,
                        retained_members,
                        tombstones,
                    )
                    .map_err(|e| e.to_string())?;
                    if reconstructed != envelope.header.members_root_sha512 {
                        return Err(
                            "MEMBERS_ROOT_MISMATCH: tombstone Merkle root disagrees with envelope"
                                .into(),
                        );
                    }
                }

                // Validate slot accounting has zero overlap between retained and omitted slots.
                let retained_slots: BTreeSet<u32> =
                    retained_members.iter().map(|r| r.index).collect();
                let mut seen_omitted = BTreeSet::new();
                for om in omitted_slots {
                    if om.index >= envelope.header.member_count
                        || retained_slots.contains(&om.index)
                        || !seen_omitted.insert(om.index)
                    {
                        return Err(format!(
                            "INVALID_MERKLE_PROOF: invalid omitted slot {} for changeSet '{}'",
                            om.index, envelope.change_set_id
                        ));
                    }
                }
                deduped.push(entry.clone());
            }
        }
    }

    // Verify signed ExcisionSyncRecord signatures and separation of duties.
    if excision_epoch < excision_records.len() as u64 {
        return Err("Invalid excision_epoch smaller than excision_records length".into());
    }
    for rec in excision_records {
        if rec.workspace_id != repository.workspace_id {
            return Err(format!(
                "ExcisionSyncRecord epoch {} workspaceId mismatch",
                rec.epoch
            ));
        }
        if rec.signer_id == rec.excised_actor {
            return Err(format!(
                "SELF_COSIGN_FORBIDDEN: ExcisionSyncRecord epoch {} signer equals excised actor",
                rec.epoch
            ));
        }
        if is_actor_revoked_with_sets(revoked_actors, combined_crls, &rec.signer_id) {
            return Err(format!(
                "ExcisionSyncRecord epoch {} signer '{}' is revoked",
                rec.epoch, rec.signer_id
            ));
        }
        let signer_kp = keys.get(&rec.signer_id).ok_or_else(|| {
            format!(
                "ExcisionSyncRecord epoch {} signer '{}' not in trusted keys",
                rec.epoch, rec.signer_id
            )
        })?;
        if let Some(excised_kp) = keys.get(&rec.excised_actor) {
            if excised_kp.public_key_b64 == signer_kp.public_key_b64 {
                return Err(format!(
                    "COSIGNER_KEY_ALIAS_FORBIDDEN: ExcisionSyncRecord epoch {} key alias",
                    rec.epoch
                ));
            }
        }
        let mut target = serde_json::json!({ "actorId": rec.excised_actor });
        if let Some(id) = &rec.goal_id {
            target["goalId"] = serde_json::json!(id);
        }
        if rec.whole_goals {
            target["wholeGoals"] = serde_json::json!(true);
        }
        let payload = ket_crypto::canonical_rpc_action_payload(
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
                "Invalid ML-DSA-87 signature on ExcisionSyncRecord epoch {}",
                rec.epoch
            ));
        }
    }

    // Verify any attached independent ProposalApprovalV3 subset authorizations.
    let mut authors_by_cs: BTreeMap<String, ActorId> = BTreeMap::new();
    for entry in &deduped {
        if let Some(env) = entry.envelope() {
            authors_by_cs.insert(env.change_set_id.clone(), env.header.author.clone());
        }
    }
    for sub in subset_approvals {
        let mut forbidden_authors = BTreeSet::new();
        for sel_member in &sub.selection.members {
            if let Some(author) = authors_by_cs.get(&sel_member.change_set_id) {
                forbidden_authors.insert(author.clone());
            }
        }
        if is_actor_revoked_with_sets(
            revoked_actors,
            combined_crls,
            &sub.approval.payload.approver_id,
        ) {
            return Err(format!(
                "Subset approval approver '{}' is revoked",
                sub.approval.payload.approver_id
            ));
        }
        verify_proposal_approval_v3(
            &sub.selection,
            &sub.approval,
            repository,
            &sub.slug,
            sub.revision,
            &sub.target_track,
            &sub.base_frontier,
            &forbidden_authors,
            keys,
            verified_certs.get(&sub.approval.payload.approver_id),
            None,
            None,
        )
        .map_err(|e| e.to_string())?;
    }

    Ok((deduped, nodes_map, duplicates_ignored))
}

fn check_envelope_revocations(
    envelope: &ChangeSetEnvelope,
    revoked_actors: &BTreeSet<String>,
    combined_crls: &[SignedCrl],
) -> Result<()> {
    if is_actor_revoked_with_sets(revoked_actors, combined_crls, &envelope.header.author) {
        return Err(format!(
            "Change set '{}' author '{}' is revoked",
            envelope.change_set_id, envelope.header.author
        ));
    }
    if let Some(ref principal) = envelope.header.principal {
        if is_actor_revoked_with_sets(revoked_actors, combined_crls, &principal.actor_id)
            || (!principal.delegated_by.is_empty()
                && is_actor_revoked_with_sets(
                    revoked_actors,
                    combined_crls,
                    &principal.delegated_by,
                ))
        {
            return Err(format!(
                "Change set '{}' principal or delegator is revoked",
                envelope.change_set_id
            ));
        }
    }
    for cosig in &envelope.cosignatures {
        if is_actor_revoked_with_sets(revoked_actors, combined_crls, &cosig.payload.cosigner_id) {
            return Err(format!(
                "Change set '{}' co-signer '{}' is revoked",
                envelope.change_set_id, cosig.payload.cosigner_id
            ));
        }
    }
    Ok(())
}

fn resolve_envelope_certs<'a>(
    envelope: &ChangeSetEnvelope,
    certs_by_id: &'a BTreeMap<String, ShortLivedCert>,
    verified_certs: &BTreeMap<String, ShortLivedCert>,
    now: u64,
) -> Result<(Option<&'a ShortLivedCert>, BTreeMap<ActorId, ShortLivedCert>)> {
    let author_cert = if let Some(cid) = envelope.header.authorization_context.cert_id.as_deref() {
        let cert = certs_by_id.get(cid).ok_or_else(|| {
            format!(
                "CREDENTIAL_REJECTED: missing or unverified author certificate '{cid}' for change set '{}'",
                envelope.change_set_id
            )
        })?;
        if now < cert.not_before || now > cert.not_after {
            return Err(format!(
                "CREDENTIAL_REJECTED: author certificate '{cid}' is expired or not yet valid"
            ));
        }
        Some(cert)
    } else {
        None
    };

    let mut cosigner_certs = BTreeMap::new();
    for cosig in &envelope.cosignatures {
        if let Some(cid) = cosig.payload.cosigner_cert_id.as_deref() {
            let cert = certs_by_id.get(cid).ok_or_else(|| {
                format!(
                    "CREDENTIAL_REJECTED: missing or unverified co-signer certificate '{cid}'"
                )
            })?;
            if now < cert.not_before || now > cert.not_after {
                return Err(format!(
                    "CREDENTIAL_REJECTED: co-signer certificate '{cid}' is expired or not yet valid"
                ));
            }
            cosigner_certs.insert(cosig.payload.cosigner_id.clone(), cert.clone());
        } else if let Some(cert) = verified_certs.get(&cosig.payload.cosigner_id) {
            cosigner_certs.insert(cosig.payload.cosigner_id.clone(), cert.clone());
        }
    }

    Ok((author_cert, cosigner_certs))
}

/// Independently verify a [`PartialChangeSetSyncResponse`] against trusted local keys/CAs/CRLs,
/// monotonic format activation, and the caller's live effective visibility policy.
#[allow(clippy::too_many_arguments)]
pub fn verify_partial_sync_response(
    response: &PartialChangeSetSyncResponse,
    expected_repository: &RepositoryBinding,
    trusted_keys: &BTreeMap<String, String>,
    trusted_cas: &BTreeMap<String, ActorKeyPair>,
    revoked_actors: &BTreeSet<String>,
    revoked_cert_ids: &[String],
    local_crls: &[SignedCrl],
    reader_policy: &CapabilityPolicy,
    anchored_activation: Option<&FormatActivationRecord>,
    now_unix: Option<u64>,
) -> Result<VerifiedPartialReplicaState> {
    if response.protocol_version != PARTIAL_SYNC_PROTOCOL_VERSION {
        return Err(format!(
            "UNSUPPORTED_PROTOCOL_VERSION: unsupported partial sync protocolVersion {}",
            response.protocol_version
        ));
    }
    if !matches!(response.sync_protocol_version, 1 | 2) {
        return Err(format!(
            "UNSUPPORTED_PROTOCOL_VERSION: unsupported sync protocol version {}",
            response.sync_protocol_version
        ));
    }
    if response.repository != *expected_repository {
        return Err("REPOSITORY_MISMATCH: partial sync repository disagrees with local workspace".into());
    }
    let now = now_unix.unwrap_or_else(unix_now);
    let extra_crls: Vec<SignedCrl> = response.crl.iter().cloned().collect();
    let (keys, verified_certs, combined_crls) = verify_trust_keys_and_certs(
        trusted_keys,
        trusted_cas,
        revoked_actors,
        revoked_cert_ids,
        local_crls,
        &extra_crls,
        &response.public_keys,
        &response.certs,
        now,
    )?;

    // Verify HEAD signature against trusted signer.
    if is_actor_revoked_with_sets(revoked_actors, &combined_crls, &response.head.signer) {
        return Err(format!(
            "Remote HEAD signer '{}' is revoked",
            response.head.signer
        ));
    }
    let head_signer = keys.get(&response.head.signer).ok_or_else(|| {
        format!(
            "Untrusted remote HEAD signer '{}' in partial sync response",
            response.head.signer
        )
    })?;
    let head_payload =
        sync_head_signing_payload(response.sync_protocol_version, &response.head.manifest)?;
    if !head_signer.verify_bytes(&head_payload, &response.head.signature) {
        return Err("Invalid ML-DSA-87 remote HEAD signature in partial sync response".into());
    }

    let (verified_entries, authorized_nodes, duplicate_entries_ignored) =
        verify_partial_entries_and_nodes(
            &response.repository,
            &response.entries,
            &response.authorized_nodes,
            response.format_activation.as_ref(),
            anchored_activation,
            response.excision_epoch,
            &response.excision_records,
            &[],
            &keys,
            &verified_certs,
            revoked_actors,
            &combined_crls,
            reader_policy,
            now,
        )?;

    Ok(VerifiedPartialReplicaState {
        repository: response.repository.clone(),
        frontier: response.frontier.clone(),
        history_status: response.history_status.clone(),
        format_activation: response.format_activation.clone(),
        verified_entries,
        authorized_nodes,
        contract_stubs: response.contract_stubs.clone(),
        excision_epoch: response.excision_epoch,
        excision_records: response.excision_records.clone(),
        verified_subset_approvals: Vec::new(),
        proof_metrics: response.proof_metrics.clone(),
        duplicate_entries_ignored,
    })
}

/// Export a self-contained, ML-DSA-87 signed [`OfflineChangeSetSyncBundle`] from a settled
/// local workspace (`#403`), filtered to `reader_policy` under `disclosure_policy`.
pub fn export_offline_change_set_bundle(
    ws: &KetWorkspaceServer,
    exporter_signer: &ActorKeyPair,
    reader_policy: &CapabilityPolicy,
    disclosure_policy: &PartialSyncDisclosurePolicy,
    subset_approvals: Vec<SubsetApplyAuthorization>,
) -> Result<OfflineChangeSetSyncBundle> {
    ready(ws)?;
    let _ = ws
        .resolve_actor_authority(&exporter_signer.actor_id, &serde_json::Value::Null)
        .map_err(|(reason, _)| {
            format!(
                "Exporter '{}' is not authorized ({reason})",
                exporter_signer.actor_id
            )
        })?;
    let repository = ws.repository_binding().map_err(|e| e.to_string())?;
    let source_entries = ws.audit_entries()?;
    let redaction = ws.redaction_snapshot();

    let (entries, mut history_status, visible_patch_ids, restricted_patch_ids) =
        build_partial_sync_entries(
            &source_entries,
            &ws.repo.graph,
            |fid| ws.load_frontier_snapshot_readonly(fid).ok().flatten(),
            reader_policy,
            disclosure_policy,
            &redaction,
            &ws.excised_patch_ids,
            &[],
        )?;

    let (authorized_nodes, contract_stubs, omitted_nodes, stub_count) =
        filter_graph_for_policy(&ws.repo.graph, reader_policy)?;
    history_status.omitted_restricted_nodes = omitted_nodes;
    history_status.contract_stub_nodes = stub_count;
    if omitted_nodes > 0 || stub_count > 0 {
        history_status.complete_history = false;
    }

    let excision_records = filter_excision_records_for_partial(
        &ws.excision_records,
        &visible_patch_ids,
        &restricted_patch_ids,
        disclosure_policy,
    )?;

    let proof_metrics = compute_proof_metrics(&source_entries, &entries)?;

    let mut needed_actors: BTreeSet<String> = BTreeSet::new();
    needed_actors.insert(exporter_signer.actor_id.clone());
    if let Some(ref act) = ws.format_activation {
        needed_actors.insert(act.payload.authorized_by.clone());
    }
    for e in &entries {
        match e {
            PartialSyncEntry::V1 { entry } => {
                needed_actors.insert(entry.patch.author.clone());
            }
            PartialSyncEntry::V2Full { envelope, .. }
            | PartialSyncEntry::V2Partial { envelope, .. } => {
                needed_actors.insert(envelope.header.author.clone());
                for c in &envelope.cosignatures {
                    needed_actors.insert(c.payload.cosigner_id.clone());
                }
            }
        }
    }
    for rec in &excision_records {
        needed_actors.insert(rec.signer_id.clone());
    }
    for sub in &subset_approvals {
        needed_actors.insert(sub.approval.payload.approver_id.clone());
    }

    let mut public_keys = BTreeMap::new();
    let mut certs_by_id = BTreeMap::new();
    for actor in needed_actors {
        if let Some(kp) = ws.keys.get(&actor) {
            public_keys.insert(actor.clone(), kp.public_key_b64.clone());
        } else if actor == exporter_signer.actor_id {
            public_keys.insert(actor.clone(), exporter_signer.public_key_b64.clone());
        }
        if let Some(cert_id) = ws.access.active_certs.get(&actor) {
            let mut cursor = Some(cert_id.as_str());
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
    }

    let body = OfflineChangeSetBundleBody {
        protocol_version: OFFLINE_BUNDLE_PROTOCOL_VERSION,
        repository,
        frontier: ws.repo.frontier_id(),
        history_status,
        format_activation: ws.format_activation.clone(),
        entries,
        authorized_nodes,
        contract_stubs,
        excision_epoch: ws.excision_records.last().map_or(0, |r| r.epoch),
        excision_records,
        subset_approvals,
        public_keys,
        certs: certs_by_id.into_values().collect(),
        crls: ws.signed_crls.clone(),
        exported_by: exporter_signer.actor_id.clone(),
        exported_at: unix_now(),
        proof_metrics,
    };

    let body_bytes = jcs_encode(&body).map_err(|e| e.to_string())?;
    let manifest_sha384 = hex::encode(Sha384::digest(&body_bytes));
    let mut sign_payload = Vec::with_capacity(DOMAIN_OFFLINE_BUNDLE_V1.len() + manifest_sha384.len());
    sign_payload.extend_from_slice(DOMAIN_OFFLINE_BUNDLE_V1);
    sign_payload.extend_from_slice(manifest_sha384.as_bytes());
    let signature = exporter_signer.sign_bytes(&sign_payload)?;

    Ok(OfflineChangeSetSyncBundle {
        body,
        manifest_sha384,
        signature,
    })
}

/// Serialize an [`OfflineChangeSetSyncBundle`] canonically and write it atomically to `path`.
pub fn write_offline_change_set_bundle(
    path: &Path,
    bundle: &OfflineChangeSetSyncBundle,
) -> Result<Vec<u8>> {
    let bytes = jcs_encode(bundle).map_err(|e| e.to_string())?;
    if bytes.len() > MAX_OFFLINE_BUNDLE_BYTES {
        return Err("Offline change-set bundle exceeds 32 MiB limit".into());
    }
    write_atomic(path, &bytes)?;
    Ok(bytes)
}

/// Read raw bytes of an offline change-set bundle file with a strict size cap.
pub fn read_offline_change_set_bundle_bytes(path: &Path) -> Result<Vec<u8>> {
    let file = fs::File::open(path).map_err(|e| format!("Read {}: {e}", path.display()))?;
    let mut out = Vec::new();
    file.take(MAX_OFFLINE_BUNDLE_BYTES as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("Read {}: {e}", path.display()))?;
    if out.len() > MAX_OFFLINE_BUNDLE_BYTES {
        return Err("Offline change-set bundle exceeds 32 MiB limit".into());
    }
    Ok(out)
}

/// Verify canonical raw bytes of an [`OfflineChangeSetSyncBundle`] completely offline.
///
/// Rechecks reader visibility, credentials, revocations, CRLs, ML-DSA-87 signatures,
/// RFC 9162 Merkle inclusion proofs, monotonic format activation, and subset approvals.
#[allow(clippy::too_many_arguments)]
pub fn verify_offline_change_set_bundle_bytes(
    raw_bytes: &[u8],
    expected_repository: &RepositoryBinding,
    trusted_keys: &BTreeMap<String, String>,
    trusted_cas: &BTreeMap<String, ActorKeyPair>,
    revoked_actors: &BTreeSet<String>,
    revoked_cert_ids: &[String],
    local_crls: &[SignedCrl],
    reader_policy: &CapabilityPolicy,
    anchored_activation: Option<&FormatActivationRecord>,
    now_unix: Option<u64>,
) -> Result<VerifiedPartialReplicaState> {
    if raw_bytes.len() > MAX_OFFLINE_BUNDLE_BYTES {
        return Err("Offline change-set bundle exceeds 32 MiB limit".into());
    }
    let text = std::str::from_utf8(raw_bytes)
        .map_err(|e| format!("NON_CANONICAL_ENCODING: invalid UTF-8 bundle: {e}"))?;
    let bundle: OfflineChangeSetSyncBundle =
        parse_canonical_struct(text).map_err(|e| e.to_string())?;
    let body = &bundle.body;
    if body.protocol_version != OFFLINE_BUNDLE_PROTOCOL_VERSION {
        return Err(format!(
            "UNSUPPORTED_PROTOCOL_VERSION: unsupported offline bundle protocolVersion {}",
            body.protocol_version
        ));
    }
    if body.repository != *expected_repository {
        return Err("REPOSITORY_MISMATCH: offline bundle repository disagrees with workspace".into());
    }

    let body_bytes = jcs_encode(body).map_err(|e| e.to_string())?;
    let expected_manifest = hex::encode(Sha384::digest(&body_bytes));
    if expected_manifest != bundle.manifest_sha384 {
        return Err("Corrupt offline bundle: manifestSha384 mismatch".into());
    }

    let now = now_unix.unwrap_or_else(unix_now);
    let (keys, verified_certs, combined_crls) = verify_trust_keys_and_certs(
        trusted_keys,
        trusted_cas,
        revoked_actors,
        revoked_cert_ids,
        local_crls,
        &body.crls,
        &body.public_keys,
        &body.certs,
        now,
    )?;

    if is_actor_revoked_with_sets(revoked_actors, &combined_crls, &body.exported_by) {
        return Err(format!(
            "Offline bundle exporter '{}' is revoked",
            body.exported_by
        ));
    }
    let exporter_kp = keys.get(&body.exported_by).ok_or_else(|| {
        format!(
            "Untrusted offline bundle exporter '{}'",
            body.exported_by
        )
    })?;
    let mut sign_payload =
        Vec::with_capacity(DOMAIN_OFFLINE_BUNDLE_V1.len() + bundle.manifest_sha384.len());
    sign_payload.extend_from_slice(DOMAIN_OFFLINE_BUNDLE_V1);
    sign_payload.extend_from_slice(bundle.manifest_sha384.as_bytes());
    if !exporter_kp.verify_bytes(&sign_payload, &bundle.signature) {
        return Err("Invalid ML-DSA-87 signature on offline change-set bundle".into());
    }

    let (verified_entries, authorized_nodes, duplicate_entries_ignored) =
        verify_partial_entries_and_nodes(
            &body.repository,
            &body.entries,
            &body.authorized_nodes,
            body.format_activation.as_ref(),
            anchored_activation,
            body.excision_epoch,
            &body.excision_records,
            &body.subset_approvals,
            &keys,
            &verified_certs,
            revoked_actors,
            &combined_crls,
            reader_policy,
            now,
        )?;

    Ok(VerifiedPartialReplicaState {
        repository: body.repository.clone(),
        frontier: body.frontier.clone(),
        history_status: body.history_status.clone(),
        format_activation: body.format_activation.clone(),
        verified_entries,
        authorized_nodes,
        contract_stubs: body.contract_stubs.clone(),
        excision_epoch: body.excision_epoch,
        excision_records: body.excision_records.clone(),
        verified_subset_approvals: body.subset_approvals.clone(),
        proof_metrics: body.proof_metrics.clone(),
        duplicate_entries_ignored,
    })
}

/// Pull an authenticated partial change-set view from a local filesystem remote and verify
/// every envelope, inclusion proof, disclosure constraint, and visibility check locally.
pub fn pull_partial_fs(
    ws: &KetWorkspaceServer,
    remote: &Path,
    reader_actor_id: &str,
    reader_cert: Option<&ShortLivedCert>,
    disclosure_policy: &PartialSyncDisclosurePolicy,
) -> Result<(PartialChangeSetSyncResponse, VerifiedPartialReplicaState)> {
    let cert_val = match reader_cert {
        Some(c) => serde_json::to_value(c).map_err(|e| e.to_string())?,
        None => serde_json::Value::Null,
    };
    let (_kp, eff) = ws
        .resolve_actor_authority(reader_actor_id, &cert_val)
        .map_err(|(reason, _)| format!("Reader '{reader_actor_id}' unauthorized ({reason})"))?;

    let store = FsStore(remote);
    let (head, inventory, keys, verified_certs) = store.read_head_with_raw(ws)?;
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

    let genesis: FrontierCheckpoint = store.get_json(&inventory.genesis)?;
    let latest: FrontierCheckpoint = store.get_json(&inventory.latest)?;
    let expected_repo = RepositoryBinding::from_genesis_root(genesis.merkle_root_hex.clone())
        .map_err(|e| e.to_string())?;
    let local_repo = ws.repository_binding().map_err(|e| e.to_string())?;
    if !ws.genesis_graph.nodes.is_empty() && expected_repo != local_repo {
        return Err("REPOSITORY_MISMATCH: filesystem remote belongs to a different repository".into());
    }

    let mut source_entries = Vec::with_capacity(inventory.audit.len());
    for hash in &inventory.audit {
        let raw = store.get_bytes(hash, "json")?;
        source_entries.push(parse_audit_log_object(&raw)?);
    }

    // Hydrate genesis and latest graphs directly from filesystem remote objects.
    let mut genesis_nodes = Vec::new();
    for header in genesis.node_headers.values() {
        let n: SemanticNode = store.get_json(&header.blob_hash)?;
        genesis_nodes.push(n);
    }
    let genesis_graph = SemanticGraph::new(genesis_nodes);
    let mut latest_nodes = Vec::new();
    for header in latest.node_headers.values() {
        let n: SemanticNode = store.get_json(&header.blob_hash)?;
        latest_nodes.push(n);
    }
    let latest_graph = SemanticGraph::new(latest_nodes);
    if latest_graph.merkle_root_hex() != latest.merkle_root_hex {
        return Err("Corrupt remote latest checkpoint Merkle root".into());
    }

    let verified_excised = verify_excision_sync_records_mixed(
        &genesis_graph,
        &source_entries,
        inventory.excision_epoch,
        &inventory.excision_records,
        &keys,
        |signer_id| {
            !ws.access.revoked_actors.contains_key(signer_id)
                && ws
                    .policies
                    .get(signer_id)
                    .is_some_and(|p| p.can_excise_actors)
        },
    )?;

    let mut frontier_graphs: BTreeMap<String, SemanticGraph> = BTreeMap::new();
    frontier_graphs.insert("F0".into(), genesis_graph.clone());
    let mut replay_graph = genesis_graph;
    let mut patch_stream = source_entries
        .iter()
        .flat_map(AuditLogEntry::causal_patches)
        .filter(|p| !verified_excised.contains(&p.id));
    for idx in 1..=latest.frontier_index {
        let fid = format!("F{idx}");
        let tips = inventory
            .frontier_tips
            .get(&fid)
            .ok_or_else(|| format!("Missing remote frontier tips for {fid}"))?;
        let mut batch = Vec::with_capacity(tips.len());
        for pid in tips {
            let p = patch_stream
                .next()
                .filter(|p| p.id == *pid)
                .ok_or_else(|| format!("Inconsistent remote frontier {fid}"))?;
            batch.push(p);
        }
        let (next_g, _) =
            ket_lang::replay_frontier_batch_on_graph(&ws.registry, &replay_graph, &batch)?;
        frontier_graphs.insert(fid, next_g.clone());
        replay_graph = next_g;
    }

    let mut redaction = ws.redaction_snapshot();
    redaction.register_graph_opaque_nodes(&latest_graph);
    let (entries, mut history_status, visible_patch_ids, restricted_patch_ids) =
        build_partial_sync_entries(
            &source_entries,
            &latest_graph,
            |fid| frontier_graphs.get(fid).cloned(),
            &eff.policy,
            disclosure_policy,
            &redaction,
            &verified_excised,
            &[],
        )?;

    let (authorized_nodes, contract_stubs, omitted_nodes, stub_count) =
        filter_graph_for_policy(&latest_graph, &eff.policy)?;
    history_status.omitted_restricted_nodes = omitted_nodes;
    history_status.contract_stub_nodes = stub_count;
    if omitted_nodes > 0 || stub_count > 0 {
        history_status.complete_history = false;
    }

    let excision_records = filter_excision_records_for_partial(
        &inventory.excision_records,
        &visible_patch_ids,
        &restricted_patch_ids,
        disclosure_policy,
    )?;
    let proof_metrics = compute_proof_metrics(&source_entries, &entries)?;

    let response = PartialChangeSetSyncResponse {
        protocol_version: PARTIAL_SYNC_PROTOCOL_VERSION,
        repository: expected_repo.clone(),
        head,
        sync_protocol_version: inventory.version,
        frontier: latest.frontier_id,
        history_status,
        format_activation: inventory.format_activation,
        crl: None,
        public_keys: inventory.public_keys,
        certs: verified_certs.into_values().collect(),
        entries,
        authorized_nodes,
        contract_stubs,
        excision_epoch: inventory.excision_epoch,
        excision_records,
        proof_metrics,
        event_seq: None,
    };

    let trusted_keys: BTreeMap<String, String> = ws
        .keys
        .keys
        .iter()
        .map(|(id, kp)| (id.clone(), kp.public_key_b64.clone()))
        .collect();
    let revoked_actors: BTreeSet<String> = ws.access.revoked_actors.keys().cloned().collect();
    let verified = verify_partial_sync_response(
        &response,
        &expected_repo,
        &trusted_keys,
        &ws.trusted_cas,
        &revoked_actors,
        &ws.revoked_cert_ids,
        &ws.signed_crls,
        &eff.policy,
        ws.format_activation.as_ref(),
        None,
    )?;

    Ok((response, verified))
}

/// Fetch and independently verify a partial change-set sync view from `KetKeep` (`ket-server`)
/// over authenticated HTTP(S) (`POST /v1/repos/{org}/{repo}/sync/partial`).
#[allow(clippy::too_many_arguments)]
pub fn pull_partial_url(
    remote_url: &str,
    auth: Option<&RemoteAuth>,
    request: &PartialChangeSetSyncRequest,
    expected_repository: &RepositoryBinding,
    trusted_keys: &BTreeMap<String, String>,
    trusted_cas: &BTreeMap<String, ActorKeyPair>,
    revoked_actors: &BTreeSet<String>,
    revoked_cert_ids: &[String],
    local_crls: &[SignedCrl],
    reader_policy: &CapabilityPolicy,
    anchored_activation: Option<&FormatActivationRecord>,
) -> Result<(PartialChangeSetSyncResponse, VerifiedPartialReplicaState)> {
    pull_partial_url_with_timeouts(
        remote_url,
        auth,
        request,
        expected_repository,
        trusted_keys,
        trusted_cas,
        revoked_actors,
        revoked_cert_ids,
        local_crls,
        reader_policy,
        anchored_activation,
        DEFAULT_REMOTE_CONNECT_TIMEOUT,
        DEFAULT_REMOTE_REQUEST_TIMEOUT,
    )
}

/// Timeout-configurable variant of [`pull_partial_url`].
#[allow(clippy::too_many_arguments)]
pub fn pull_partial_url_with_timeouts(
    remote_url: &str,
    auth: Option<&RemoteAuth>,
    request: &PartialChangeSetSyncRequest,
    expected_repository: &RepositoryBinding,
    trusted_keys: &BTreeMap<String, String>,
    trusted_cas: &BTreeMap<String, ActorKeyPair>,
    revoked_actors: &BTreeSet<String>,
    revoked_cert_ids: &[String],
    local_crls: &[SignedCrl],
    reader_policy: &CapabilityPolicy,
    anchored_activation: Option<&FormatActivationRecord>,
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<(PartialChangeSetSyncResponse, VerifiedPartialReplicaState)> {
    if !is_http_remote(remote_url) {
        return Err(format!(
            "Expected http:// or https:// remote URL, got '{remote_url}'"
        ));
    }
    let store = HttpStore::new_with_timeouts_and_signer(
        remote_url,
        auth,
        &SyncSigningMode::Local,
        allow_insecure_http_from_env(),
        connect_timeout,
        request_timeout,
    )?;
    let url = format!("{}/sync/partial", store.base_url);
    let body = serde_json::to_vec(request).map_err(|e| e.to_string())?;
    let req = store
        .apply_auth("POST", &url, &body, store.agent.post(&url))?
        .header("Content-Type", "application/json");
    let mut resp = req
        .send(&body[..])
        .map_err(|e| format!("POST {url}: {e}"))?;
    HttpStore::check_status(&mut resp, "POST sync/partial")?;
    let response: PartialChangeSetSyncResponse = resp
        .body_mut()
        .read_json()
        .map_err(|e| format!("Invalid sync/partial JSON: {e}"))?;
    let verified = verify_partial_sync_response(
        &response,
        expected_repository,
        trusted_keys,
        trusted_cas,
        revoked_actors,
        revoked_cert_ids,
        local_crls,
        reader_policy,
        anchored_activation,
        None,
    )?;
    Ok((response, verified))
}

/// Materialize or idempotently update an offline-verifiable partial clone directory at
/// `target_dir/.ket/partial-replica.json`.
///
/// Explicitly preserves `history_status.complete_history == false` when restricted members or
/// nodes were omitted so an incomplete partial clone is never reported as full verified history.
pub fn materialize_partial_clone(
    target_dir: &Path,
    incoming: &VerifiedPartialReplicaState,
) -> Result<VerifiedPartialReplicaState> {
    let ket_dir = target_dir.join(".ket");
    fs::create_dir_all(&ket_dir).map_err(|e| e.to_string())?;
    let replica_path = ket_dir.join("partial-replica.json");

    let merged = if replica_path.exists() {
        let raw = fs::read(&replica_path).map_err(|e| e.to_string())?;
        let existing: VerifiedPartialReplicaState = serde_json::from_slice(&raw)
            .map_err(|e| format!("Corrupt existing partial replica: {e}"))?;
        if existing.repository != incoming.repository {
            return Err("REPOSITORY_MISMATCH: partial clone belongs to a different repository".into());
        }
        if let Some(ref prev_act) = existing.format_activation {
            let Some(ref next_act) = incoming.format_activation else {
                return Err(
                    "PROTOCOL_DOWNGRADE_FORBIDDEN: partial clone update omitted FormatActivationRecord"
                        .into(),
                );
            };
            if next_act.payload.min_write_protocol_version
                < prev_act.payload.min_write_protocol_version
                || next_act.payload.activation_log_index > prev_act.payload.activation_log_index
            {
                return Err(
                    "PROTOCOL_DOWNGRADE_FORBIDDEN: partial clone update weakened FormatActivationRecord"
                        .into(),
                );
            }
        }
        let mut by_index: BTreeMap<usize, PartialSyncEntry> = existing
            .verified_entries
            .into_iter()
            .map(|e| (e.index(), e))
            .collect();
        let mut duplicates = incoming.duplicate_entries_ignored;
        for entry in &incoming.verified_entries {
            if let Some(prev) = by_index.get(&entry.index()) {
                if prev == entry {
                    duplicates += 1;
                } else {
                    return Err(format!(
                        "Conflicting partial clone entry at index {}",
                        entry.index()
                    ));
                }
            } else {
                by_index.insert(entry.index(), entry.clone());
            }
        }
        VerifiedPartialReplicaState {
            repository: incoming.repository.clone(),
            frontier: incoming.frontier.clone(),
            history_status: incoming.history_status.clone(),
            format_activation: incoming
                .format_activation
                .clone()
                .or(existing.format_activation),
            verified_entries: by_index.into_values().collect(),
            authorized_nodes: incoming.authorized_nodes.clone(),
            contract_stubs: incoming.contract_stubs.clone(),
            excision_epoch: incoming.excision_epoch.max(existing.excision_epoch),
            excision_records: if incoming.excision_records.len() >= existing.excision_records.len()
            {
                incoming.excision_records.clone()
            } else {
                existing.excision_records
            },
            verified_subset_approvals: incoming.verified_subset_approvals.clone(),
            proof_metrics: incoming.proof_metrics.clone(),
            duplicate_entries_ignored: duplicates,
        }
    } else {
        incoming.clone()
    };

    let bytes = jcs_encode(&merged).map_err(|e| e.to_string())?;
    write_atomic(&replica_path, &bytes)?;
    Ok(merged)
}

/// Verify causal dependency closure for a candidate batch of patches against `ws` (`#395`).
///
/// Rejects any subset that references a missing causal parent, missing `readDep`, missing
/// `Assumption` target, or missing `GraphOp` target node (e.g. a node created only by an
/// omitted/restricted sibling).
pub fn verify_subset_dependency_closure(
    ws: &KetWorkspaceServer,
    members: &[MemberPatchPayload],
) -> Result<()> {
    let mut known_patches: BTreeSet<String> = ws
        .repo
        .dag
        .parents_by_patch
        .keys()
        .cloned()
        .collect();
    for entry in ws.audit_entries()? {
        for pid in entry.patch_ids() {
            known_patches.insert(pid);
        }
    }
    let mut available_nodes: BTreeSet<String> = ws
        .repo
        .graph
        .nodes
        .values()
        .map(|n| n.id.clone())
        .collect();

    for member in members {
        for parent in &member.parents {
            if !known_patches.contains(parent) {
                return Err(format!(
                    "DEPENDENCY_CLOSURE_MISSING: member '{}' depends on absent causal parent '{parent}'",
                    member.patch_id
                ));
            }
        }
        for dep in &member.read_deps {
            if !available_nodes.contains(dep) {
                return Err(format!(
                    "DEPENDENCY_CLOSURE_MISSING: member '{}' depends on absent readDep node '{dep}'",
                    member.patch_id
                ));
            }
        }
        for assumption in &member.assumes {
            match assumption {
                Assumption::Contract { node_id, .. } | Assumption::BehaviorTag { node_id, .. } => {
                    if !available_nodes.contains(node_id) {
                        return Err(format!(
                            "DEPENDENCY_CLOSURE_MISSING: member '{}' assumes absent node '{node_id}'",
                            member.patch_id
                        ));
                    }
                }
                Assumption::Query {
                    expected_node_ids, ..
                } => {
                    for nid in expected_node_ids {
                        if !available_nodes.contains(nid) {
                            return Err(format!(
                                "DEPENDENCY_CLOSURE_MISSING: member '{}' query assumes absent node '{nid}'",
                                member.patch_id
                            ));
                        }
                    }
                }
            }
        }
        for op in &member.mutates {
            match op {
                GraphOp::AddNode { node } => {
                    available_nodes.insert(node.id.clone());
                }
                GraphOp::RemoveNode { node_id } => {
                    if !available_nodes.remove(node_id) {
                        return Err(format!(
                            "DEPENDENCY_CLOSURE_MISSING: member '{}' removes absent node '{node_id}'",
                            member.patch_id
                        ));
                    }
                }
                _ => {
                    let target_id = op.target_node_id();
                    if !available_nodes.contains(target_id) {
                        return Err(format!(
                            "DEPENDENCY_CLOSURE_MISSING: member '{}' mutates absent target node '{target_id}'",
                            member.patch_id
                        ));
                    }
                }
            }
        }
        known_patches.insert(member.patch_id.clone());
    }
    Ok(())
}

fn parse_frontier_index(frontier: &str) -> Option<usize> {
    frontier.strip_prefix('F')?.parse::<usize>().ok()
}

fn verify_excision_record_for_subset(
    rec: &ExcisionSyncRecord,
    expected_repo: &RepositoryBinding,
    ws: &KetWorkspaceServer,
    revoked_actors: &BTreeSet<ActorId>,
) -> std::result::Result<(), ChangeSetError> {
    if rec.workspace_id != expected_repo.workspace_id {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::RepositoryMismatch,
            format!("ExcisionSyncRecord epoch {} workspaceId mismatch", rec.epoch),
        ));
    }
    if rec.signer_id == rec.excised_actor {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::SelfCosignForbidden,
            format!(
                "ExcisionSyncRecord epoch {} signer equals excised actor",
                rec.epoch
            ),
        ));
    }
    if is_actor_revoked_with_sets(revoked_actors, &ws.signed_crls, &rec.signer_id) {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::CredentialRejected,
            format!(
                "ExcisionSyncRecord epoch {} signer '{}' is revoked",
                rec.epoch, rec.signer_id
            ),
        ));
    }
    if !ws
        .policies
        .get(&rec.signer_id)
        .is_some_and(|p| p.can_excise_actors)
    {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::PolicyViolation,
            format!(
                "ExcisionSyncRecord epoch {} signer '{}' lacks canExciseActors",
                rec.epoch, rec.signer_id
            ),
        ));
    }
    let signer_kp = ws.keys.get(&rec.signer_id).ok_or_else(|| {
        ChangeSetError::new(
            ChangeSetErrorCode::MissingOrInvalidSignature,
            format!(
                "ExcisionSyncRecord epoch {} signer '{}' not in trusted keys",
                rec.epoch, rec.signer_id
            ),
        )
    })?;
    if let Some(excised_kp) = ws.keys.get(&rec.excised_actor) {
        if excised_kp.public_key_b64 == signer_kp.public_key_b64 {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::CosignerKeyAliasForbidden,
                format!("ExcisionSyncRecord epoch {} key alias forbidden", rec.epoch),
            ));
        }
    }
    let mut target = serde_json::json!({ "actorId": rec.excised_actor });
    if let Some(id) = &rec.goal_id {
        target["goalId"] = serde_json::json!(id);
    }
    if rec.whole_goals {
        target["wholeGoals"] = serde_json::json!(true);
    }
    let payload = ket_crypto::canonical_rpc_action_payload(
        "ket_excise_actor",
        &rec.workspace_id,
        &rec.pre_excision_frontier,
        &rec.signer_id,
        &target,
        &rec.nonce,
        rec.timestamp,
    )
    .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::NonCanonicalEncoding, e))?;
    if !signer_kp.verify_bytes(&payload, &rec.signature) {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::MissingOrInvalidSignature,
            format!(
                "Invalid ML-DSA-87 signature on ExcisionSyncRecord epoch {}",
                rec.epoch
            ),
        ));
    }
    Ok(())
}

/// Apply a verified change-set or explicitly authorized strict subset to `ws` atomically
/// under an explicit [`ChangeSetWriteGate`].
///
/// Acquires the exclusive workspace lock and refreshes from disk BEFORE evaluating live
/// authority, revocations, activation, replay/duplicates, pinned frontier, dependency closure,
/// or candidate state. Never publishes unaudited state (strict subsets must carry complete
/// authenticated leaf-hash tombstones that reconstruct `membersRootSha512` and pass mixed audit
/// integrity across reopen), and rolls back all resident and auxiliary on-disk state if any
/// commit or persistence step fails.
pub fn apply_verified_change_set_entry_with_gate(
    ws: &mut KetWorkspaceServer,
    gate: ChangeSetWriteGate,
    entry: &PartialSyncEntry,
    mode: SubsetApplyMode<'_>,
    now_unix: Option<u64>,
) -> std::result::Result<SubsetApplyReport, ChangeSetError> {
    gate.require_writes_enabled()?;
    if ws.is_read_only() {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::PolicyViolation,
            "Workspace opened read-only; cannot apply change set",
        ));
    }

    // Acquire exclusive workspace lock and reload latest on-disk state FIRST so all checks
    // (settlement, activation, pinned revision/frontier, live authority, revocations, CRLs,
    // duplicates, replay, closure, and candidate replay) run against authoritative locked state.
    let lock = ws
        .lock_current()
        .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e))?;

    ensure_settled_for_sync(ws)
        .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e))?;
    let next_index = ws.audit_entry_count();
    let _ = ws.verify_active_format_activation_for_v2_write(next_index)?;

    let expected_repo = ws.repository_binding()?;
    let now = now_unix.unwrap_or_else(unix_now);
    let revoked_actors: BTreeSet<ActorId> = ws.access.revoked_actors.keys().cloned().collect();
    let extra_protected = ws.protected_spec_patterns();

    let (envelope, retained_members, tombstones) = match entry {
        PartialSyncEntry::V1 { .. } => {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                "apply_verified_change_set_entry_with_gate requires a v2 change-set entry",
            ));
        }
        PartialSyncEntry::V2Full {
            envelope, members, ..
        } => {
            let mut retained = Vec::with_capacity(members.len());
            for (idx, m) in members.iter().enumerate() {
                let proof = ket_crypto::change_set::generate_inclusion_proof(members, idx)?;
                retained.push(RetainedMember {
                    inclusion_proof: proof,
                    index: idx as u32,
                    member: m.clone(),
                });
            }
            (envelope, retained, Vec::new())
        }
        PartialSyncEntry::V2Partial {
            envelope,
            retained_members,
            tombstones,
            ..
        } => (envelope, retained_members.clone(), tombstones.clone()),
    };

    if ws
        .lookup_change_set(&envelope.change_set_id)
        .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e))?
        .is_some()
    {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::ReplayRejected,
            format!(
                "Change set '{}' is already committed in workspace history",
                envelope.change_set_id
            ),
        ));
    }
    if let Some(op_id) = envelope
        .header
        .metadata
        .get(ket_core::OPERATION_ID_METADATA_KEY)
    {
        if ws
            .change_set_index
            .find_by_operation_id(&envelope.header.author, op_id)
            .is_some()
        {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ReplayRejected,
                format!(
                    "Operation ID '{op_id}' for actor '{}' is already committed",
                    envelope.header.author
                ),
            ));
        }
    }

    let Some(base_idx) = parse_frontier_index(&envelope.header.base_frontier) else {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::MemberBaseFrontierMismatch,
            format!("Invalid baseFrontier '{}'", envelope.header.base_frontier),
        ));
    };
    if base_idx > ws.repo.frontier_index {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::MemberBaseFrontierMismatch,
            format!(
                "baseFrontier '{}' is ahead of locked live frontier '{}'",
                envelope.header.base_frontier,
                ws.repo.frontier_id()
            ),
        ));
    }

    let is_strict_subset = retained_members.len() < envelope.header.member_count as usize;
    let target_track = match &mode {
        SubsetApplyMode::AuthorizedProposalSubset { authorization, .. } => {
            authorization.target_track.as_str()
        }
        _ => envelope.header.authorization_context.target_track.as_str(),
    };
    let track_requires_approval = ws
        .tracks
        .tracks
        .get(target_track)
        .ok_or_else(|| {
            ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                format!("Unknown target track '{target_track}'"),
            )
        })?
        .require_approval;

    let authority = LiveAuthorityContext {
        keys: &ws.keys,
        policies: &ws.policies,
        trusted_cas: &ws.trusted_cas,
        revoked_actors: &revoked_actors,
        revoked_cert_ids: &ws.revoked_cert_ids,
        active_certs: &ws.access.active_certs,
        issued_certs: &ws.access.issued_certs,
        signed_crls: &ws.signed_crls,
        require_approval_actors: &ws.access.require_approval,
        track_requires_approval,
        extra_protected_patterns: &extra_protected,
        expected_policy_context_digest_sha512: None,
        repo_name: None,
        now_unix: now,
    };

    let author_cert = envelope
        .header
        .authorization_context
        .cert_id
        .as_deref()
        .and_then(|cid| ws.access.issued_certs.get(cid));
    let mut cosigner_certs = BTreeMap::new();
    for cosig in &envelope.cosignatures {
        if let Some(cid) = cosig.payload.cosigner_cert_id.as_deref() {
            if let Some(cert) = ws.access.issued_certs.get(cid) {
                cosigner_certs.insert(cosig.payload.cosigner_id.clone(), cert.clone());
            }
        }
    }

    let mut pending_proposal_nonce: Option<(String, u64)> = None;
    match mode {
        SubsetApplyMode::FullAtomicLanding => {
            if is_strict_subset {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::AtomicLandingIncomplete,
                    format!(
                        "Membership proof does not authorize applying strict subset ({}/{}) of change set '{}' without explicit subset approval or signed excision",
                        retained_members.len(),
                        envelope.header.member_count,
                        envelope.change_set_id
                    ),
                ));
            }
            let members: Vec<MemberPatchPayload> =
                retained_members.iter().map(|r| r.member.clone()).collect();
            let signed = SignedChangeSet {
                envelope: envelope.clone(),
                members,
            };
            ket_crypto::change_set::verify_atomic_change_set_crypto(
                &signed,
                &expected_repo,
                &ws.keys,
                author_cert,
                &cosigner_certs,
                false,
                None,
            )?;
        }
        SubsetApplyMode::AuthorizedProposalSubset { authorization, .. } => {
            // Revalidate pinned base frontier against locked refreshed workspace frontier.
            let live_frontier = ws.repo.frontier_id();
            if authorization.base_frontier != live_frontier {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::MemberBaseFrontierMismatch,
                    format!(
                        "Stale subset approval: pinned baseFrontier '{}' != locked live frontier '{live_frontier}'",
                        authorization.base_frontier
                    ),
                ));
            }
            let nonce_key = format!(
                "proposal-approve:{}:r{}:{}",
                authorization.slug, authorization.revision, authorization.approval.payload.nonce
            );
            if ws.has_consumed_action_nonce(&nonce_key) {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::ReplayRejected,
                    "Proposal approval nonce was already consumed in workspace history",
                ));
            }
            let auth = PartialVerificationAuthorization::ProposalApproval {
                selection: &authorization.selection,
                approval: &authorization.approval,
                expected_slug: &authorization.slug,
                expected_revision: authorization.revision,
                expected_target_track: &authorization.target_track,
                expected_base_frontier: &authorization.base_frontier,
                authority: Some(&authority),
                replay_guard: None,
            };
            verify_partial_change_set(
                envelope,
                &retained_members,
                &expected_repo,
                &ws.keys,
                author_cert,
                &cosigner_certs,
                &auth,
                None,
            )?;
            // Enforce exact selection atomicity: every member authorized in this selection for
            // this changeSetId must be present (no cherry-picking a sub-subset of an approval).
            let selected_for_cs: BTreeSet<u32> = authorization
                .selection
                .members
                .iter()
                .filter(|m| m.change_set_id == envelope.change_set_id)
                .map(|m| m.member_index)
                .collect();
            let presented_indices: BTreeSet<u32> =
                retained_members.iter().map(|r| r.index).collect();
            if selected_for_cs != presented_indices {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::AtomicLandingIncomplete,
                    "Presented subset disagrees with exact ProposalSelection authorized by approval",
                ));
            }
            pending_proposal_nonce = Some((nonce_key, authorization.approval.payload.timestamp));
        }
        SubsetApplyMode::AuthorizedExcisionSurvivors {
            excised_actor,
            excision_authorized_by,
            excision_records,
        } => {
            if excision_records.is_empty() {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::PolicyViolation,
                    "AuthorizedExcisionSurvivors requires signed ExcisionSyncRecord evidence",
                ));
            }
            let mut matched_record = false;
            for rec in excision_records {
                verify_excision_record_for_subset(rec, &expected_repo, ws, &revoked_actors)?;
                if rec.excised_actor == excised_actor && rec.signer_id == excision_authorized_by {
                    matched_record = true;
                }
            }
            if !matched_record {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::PolicyViolation,
                    "No verified ExcisionSyncRecord authorizes this excised actor and operator",
                ));
            }
            let auth = PartialVerificationAuthorization::ExcisionRetention {
                tombstones: &tombstones,
                excised_actor,
                excision_authorized_by,
                authority: Some(&authority),
            };
            verify_partial_change_set(
                envelope,
                &retained_members,
                &expected_repo,
                &ws.keys,
                author_cert,
                &cosigner_certs,
                &auth,
                None,
            )?;
        }
    }

    // Recheck live author/principal/cosigner revocations and per-member policies against locked state.
    check_envelope_revocations(envelope, &revoked_actors, &ws.signed_crls)
        .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::CredentialRejected, e))?;

    let member_payloads: Vec<MemberPatchPayload> =
        retained_members.iter().map(|r| r.member.clone()).collect();
    for m in &member_payloads {
        if ws.has_committed_patch(&m.patch_id) {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::DuplicatePatchId,
                format!("Patch '{}' already exists in workspace history", m.patch_id),
            ));
        }
    }

    // Enforce strict causal dependency closure against locked refreshed workspace state.
    verify_subset_dependency_closure(ws, &member_payloads)
        .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e))?;

    let author_policy = ws
        .policies
        .get(&envelope.header.author)
        .cloned()
        .unwrap_or_default();
    let author_requires_approval = ws.access.require_approval.contains(&envelope.header.author);
    let patches: Vec<CausalPatch> = member_payloads
        .iter()
        .map(MemberPatchPayload::to_causal_patch)
        .collect();

    if base_idx < ws.repo.frontier_index {
        let touched_nodes: BTreeSet<String> = patches
            .iter()
            .flat_map(|p| p.mutates.iter().map(|op| op.target_node_id().to_string()))
            .collect();
        let existing_entries = ws
            .audit_entries()
            .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e))?;
        let patch_map: BTreeMap<String, CausalPatch> = existing_entries
            .into_iter()
            .flat_map(|e| e.causal_patches())
            .map(|p| (p.id.clone(), p))
            .collect();
        let mut concurrent_nodes = BTreeSet::new();
        for step in (base_idx + 1)..=ws.repo.frontier_index {
            for pid in ws.repo.tip_patch_ids_at(&format!("F{step}")) {
                if let Some(p) = patch_map.get(&pid) {
                    for op in &p.mutates {
                        concurrent_nodes.insert(op.target_node_id().to_string());
                    }
                }
            }
        }
        if let Some(conflict_node) = touched_nodes
            .iter()
            .find(|nid| concurrent_nodes.contains(*nid))
        {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                format!(
                    "Concurrent modification conflict on node '{conflict_node}' since baseFrontier '{}'",
                    envelope.header.base_frontier
                ),
            ));
        }
    }

    for patch in &patches {
        ws.validate_patch_paths(patch)
            .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::PolicyViolation, e))?;
        let touched = super::touched_targets_in_graph(&ws.repo.graph, patch);
        let decision =
            authorize_patch_with_context(&author_policy, patch, &extra_protected, &touched);
        if decision != AuthDecision::Allowed {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::PolicyViolation,
                format!(
                    "Capability policy rejected member '{}': {decision:?}",
                    patch.id
                ),
            ));
        }
        if patch.co_signed
            || envelope
                .header
                .application_constraints
                .requires_independent_cosign
            || author_requires_approval
        {
            let cosigned_ok = envelope.cosignatures.iter().any(|c| {
                let c_pol = ws
                    .policies
                    .get(&c.payload.cosigner_id)
                    .cloned()
                    .unwrap_or_default();
                authorize_cosigner_with_context(
                    &author_policy,
                    author_requires_approval,
                    &c.payload.cosigner_id,
                    &c_pol,
                    patch,
                    target_track,
                    track_requires_approval,
                    &extra_protected,
                    &touched,
                )
                .is_ok()
            });
            if !cosigned_ok && !is_strict_subset {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::PolicyViolation,
                    format!(
                        "Member '{}' requires authorized independent co-signer",
                        patch.id
                    ),
                ));
            }
        }
        if let Err(violations) = ket_core::validate_patch_info_flow(&ws.repo.graph, patch, None) {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::PolicyViolation,
                ket_core::format_info_flow_violations(&violations),
            ));
        }
    }

    // Construct and verify the authenticated AuditLogEntry BEFORE any workspace mutation.
    // Never publish unaudited state: strict subsets MUST carry complete leaf-hash tombstones
    // that reconstruct `envelope.header.members_root_sha512` and pass mixed audit integrity!
    let prev_hash = ws.audit_tip_hash();
    let audit_entry = if is_strict_subset {
        let mut resolved_tombstones = tombstones;
        if resolved_tombstones.is_empty()
            && envelope.header.member_count == 2
            && retained_members.len() == 1
            && retained_members[0].inclusion_proof.siblings.len() == 1
        {
            let missing_slot = 1 - retained_members[0].index;
            resolved_tombstones.push(ExcisedLeafTombstone {
                index: missing_slot,
                leaf_hash_sha512: retained_members[0].inclusion_proof.siblings[0]
                    .hash_sha512
                    .clone(),
                reason: Some("proposal_subset_omitted".into()),
                shredded_scope_id: Some("proposal-subset-omitted".into()),
            });
        }
        if resolved_tombstones.is_empty()
            || retained_members.len() + resolved_tombstones.len()
                != envelope.header.member_count as usize
        {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::InvalidMerkleProof,
                format!(
                    "Insufficient tombstone evidence to persist authenticated subset audit history for '{}' (retained={}, tombstones={}, memberCount={})",
                    envelope.change_set_id,
                    retained_members.len(),
                    resolved_tombstones.len(),
                    envelope.header.member_count
                ),
            ));
        }
        resolved_tombstones.sort_by_key(|t| t.index);
        let reconstructed = reconstruct_root_with_tombstones(
            envelope.header.member_count,
            &retained_members,
            &resolved_tombstones,
        )?;
        if reconstructed != envelope.header.members_root_sha512 {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::MembersRootMismatch,
                format!(
                    "Tombstone Merkle root mismatch for change set '{}': refusing to publish unaudited subset",
                    envelope.change_set_id
                ),
            ));
        }
        let mut retained_pairs: Vec<(u32, MemberPatchPayload)> = retained_members
            .iter()
            .map(|r| (r.index, r.member.clone()))
            .collect();
        retained_pairs.sort_by_key(|(idx, _)| *idx);
        let body_jcs = jcs_encode(&(next_index, envelope, &retained_pairs, &resolved_tombstones))?;
        let mut hash_input =
            Vec::with_capacity(b"ket-log-entry-v2-shredded:".len() + prev_hash.len() + body_jcs.len());
        hash_input.extend_from_slice(b"ket-log-entry-v2-shredded:");
        hash_input.extend_from_slice(prev_hash.as_bytes());
        hash_input.extend_from_slice(&body_jcs);
        let entry_hash = ket_lang::sha512_hex(&hash_input);
        AuditLogEntry::V2Shredded(ket_crypto::change_set::ShreddedLogEntryV2 {
            schema_version: AUDIT_LOG_SCHEMA_VERSION_V2,
            index: next_index,
            prev_hash,
            entry_hash,
            envelope: envelope.clone(),
            retained_members: retained_pairs,
            tombstones: resolved_tombstones,
        })
    } else {
        AuditLogEntry::from_signed_change_set(
            next_index,
            prev_hash,
            SignedChangeSet {
                envelope: envelope.clone(),
                members: member_payloads,
            },
        )?
    };

    let mut all_entries = ws
        .audit_entries()
        .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e))?;
    all_entries.push(audit_entry);
    let integrity = verify_mixed_audit_log_integrity(
        &all_entries,
        Some(&expected_repo),
        Some(&ws.keys),
        Some(&ws.access.issued_certs),
        ws.format_activation.as_ref(),
    );
    if !integrity.ok {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::InvalidMerkleProof,
            format!(
                "Pre-commit mixed audit log integrity failed for '{}': {}",
                envelope.change_set_id,
                integrity.errors.join("; ")
            ),
        ));
    }

    // Isolated atomic candidate replay — zero mutations to `ws` if ANY member fails!
    let mut candidate_repo = ws.repo.clone();
    let applied = apply_patch_set(&candidate_repo.graph, &patches);
    if !applied.superpositions.is_empty()
        || !applied.causal_conflicts.is_empty()
        || !applied.structural_conflicts.is_empty()
    {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::ConstraintViolation,
            format!(
                "Subset application for '{}' failed atomically with conflicts",
                envelope.change_set_id
            ),
        ));
    }
    ket_lang::replay_frontier_batch_on_repo(&ws.registry, &mut candidate_repo, &patches)
        .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e))?;
    let tip_ids = candidate_repo.tip_patch_ids_at(&candidate_repo.frontier_id());
    let stale_conflicts = candidate_repo
        .graph
        .collect_stale_assumption_conflicts(&tip_ids);
    if !stale_conflicts.is_empty() {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::ConstraintViolation,
            format!(
                "Subset application for '{}' failed assumption checks ({} stale conflict(s))",
                envelope.change_set_id,
                stale_conflicts.len()
            ),
        ));
    }

    // Snapshot ALL mutable resident and auxiliary on-disk state so ANY mid-commit failure
    // restores `ws` and disk artifacts cleanly to their exact pre-commit state.
    let ket_dir = ws.store_root.join(".ket");
    let pack_path = crate::log_pack::log_pack_path(&ket_dir);
    let idx_path = crate::change_set_index::change_set_index_path(&ws.store_root);
    let snapshot_file = |path: &Path| match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(ChangeSetError::new(
            ChangeSetErrorCode::ConstraintViolation,
            format!("Cannot snapshot sync state for rollback: {e}"),
        )),
    };
    let old_pack_bytes = snapshot_file(&pack_path)?;
    let old_idx_bytes = snapshot_file(&idx_path)?;

    // Validate caller-provided in-memory replay guard only after all verification & replay checks pass.
    if let SubsetApplyMode::AuthorizedProposalSubset {
        authorization,
        replay_guard: Some(guard),
    } = mode
    {
        guard.check_and_record_nonce(
            &format!(
                "proposal-approve:{}:r{}",
                authorization.slug, authorization.revision
            ),
            &authorization.approval.payload.nonce,
            authorization.approval.payload.timestamp,
            now,
        )?;
    }

    let applied_patch_ids: Vec<PatchId> = patches.iter().map(|p| p.id.clone()).collect();
    let new_frontier = candidate_repo.frontier_id();
    let new_merkle_root = candidate_repo.graph.merkle_root_hex();

    let rollback_snap = ws.snapshot_for_commit_rollback();

    let commit_result: std::result::Result<(), ChangeSetError> = (|| {
        for node in candidate_repo.graph.nodes.values() {
            ws.object_store
                .put_node_blob_locked(node)
                .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e))?;
        }
        let relink_registry = &ws.registry;
        for patch in &patches {
            ws.tracks
                .land_in_track_with(target_track, patch.clone(), |graph, p| {
                    let touched = ket_lang::collect_touched_node_ids(std::slice::from_ref(p));
                    relink_registry
                        .relink_incremental(graph, &touched)
                        .map(|_| ())
                })
                .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e))?;
            ws.finality.settle_with_reason(
                &patch.id,
                if is_strict_subset {
                    "Verified authorized change-set subset applied atomically"
                } else {
                    "Verified signed change set applied atomically"
                },
            );
        }
        if let Some((nonce_key, nonce_ts)) = pending_proposal_nonce.as_ref() {
            ws.record_consumed_action_nonce(nonce_key, *nonce_ts, now);
        }
        ws.install_synced_mixed_history(all_entries, ws.format_activation.clone(), candidate_repo)
            .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e))?;
        ws.publish_locked()
            .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e))?;
        Ok(())
    })();

    if let Err(err) = commit_result {
        ws.restore_from_commit_rollback(rollback_snap);

        let restore_file = |path: &Path, saved: Option<Vec<u8>>| match saved {
            Some(bytes) => write_atomic(path, &bytes),
            None => match fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e.to_string()),
            },
        };
        let results = [
            restore_file(&pack_path, old_pack_bytes),
            restore_file(&idx_path, old_idx_bytes),
            ws.persist_metadata(),
        ];
        if let Some(failure) = results.into_iter().find_map(Result::err) {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                format!("Sync commit failed ({err}) and rollback was incomplete: {failure}"),
            ));
        }
        ws.refresh_disk_revision_after_commit();
        drop(lock);
        return Err(err);
    }

    ws.refresh_disk_revision_after_commit();
    drop(lock);

    Ok(SubsetApplyReport {
        change_set_id: envelope.change_set_id.clone(),
        applied_patch_ids,
        frontier: new_frontier,
        merkle_root_hex: new_merkle_root,
        was_strict_subset: is_strict_subset,
    })
}

/// Compare a full-sync workspace/graph (projected through `reader_policy`) against a
/// [`VerifiedPartialReplicaState`] for exact authorized state equivalence (`#395`).
pub fn compare_full_and_partial_authorized_state(
    full_graph: &SemanticGraph,
    full_entries: &[AuditLogEntry],
    partial_state: &VerifiedPartialReplicaState,
    reader_policy: &CapabilityPolicy,
    disclosure_policy: &PartialSyncDisclosurePolicy,
    excised_patch_ids: &BTreeSet<String>,
) -> Result<AuthorizedStateParityReport> {
    let mut mismatches = Vec::new();
    let (expected_nodes_vec, expected_stubs, _, _) =
        filter_graph_for_policy(full_graph, reader_policy)?;
    let expected_nodes: BTreeMap<String, SemanticNode> = expected_nodes_vec
        .into_iter()
        .map(|n| (n.id.clone(), n))
        .collect();

    if expected_nodes.len() != partial_state.authorized_nodes.len() {
        mismatches.push(format!(
            "Authorized node count mismatch: full-filtered={} vs partial={}",
            expected_nodes.len(),
            partial_state.authorized_nodes.len()
        ));
    }
    for (id, expected_node) in &expected_nodes {
        match partial_state.authorized_nodes.get(id) {
            Some(actual) if actual == expected_node => {}
            Some(_) => mismatches.push(format!("Authorized node '{id}' content diverged")),
            None => mismatches.push(format!("Authorized node '{id}' missing from partial state")),
        }
    }
    for id in partial_state.authorized_nodes.keys() {
        if !expected_nodes.contains_key(id) {
            mismatches.push(format!(
                "Unexpected unauthorized node '{id}' present in partial state"
            ));
        }
    }
    if expected_stubs != partial_state.contract_stubs {
        mismatches.push("Contract stubs diverged between full-filtered and partial state".into());
    }

    let redaction = RedactionRegistry::default();
    let (expected_entries, _, _, _) = build_partial_sync_entries(
        full_entries,
        full_graph,
        |_| None,
        reader_policy,
        disclosure_policy,
        &redaction,
        excised_patch_ids,
        &[],
    )?;

    let expected_patches: BTreeMap<String, CausalPatch> = expected_entries
        .iter()
        .flat_map(PartialSyncEntry::authorized_patches)
        .map(|p| (p.id.clone(), p))
        .collect();
    let actual_patches: BTreeMap<String, CausalPatch> = partial_state
        .verified_entries
        .iter()
        .flat_map(PartialSyncEntry::authorized_patches)
        .map(|p| (p.id.clone(), p))
        .collect();

    if expected_patches != actual_patches {
        mismatches.push(format!(
            "Authorized patch set diverged: full-filtered={} vs partial={}",
            expected_patches.len(),
            actual_patches.len()
        ));
    }

    let expected_envelopes: BTreeMap<String, ChangeSetEnvelope> = expected_entries
        .iter()
        .filter_map(|e| e.envelope().map(|env| (env.change_set_id.clone(), env.clone())))
        .collect();
    let actual_envelopes: BTreeMap<String, ChangeSetEnvelope> = partial_state
        .verified_entries
        .iter()
        .filter_map(|e| e.envelope().map(|env| (env.change_set_id.clone(), env.clone())))
        .collect();

    if expected_envelopes != actual_envelopes {
        mismatches.push("Verified ChangeSetEnvelope commitments diverged".into());
    }

    let metrics = compute_proof_metrics(full_entries, &partial_state.verified_entries)?;
    Ok(AuthorizedStateParityReport {
        equivalent: mismatches.is_empty(),
        mismatches,
        authorized_node_count: partial_state.authorized_nodes.len(),
        contract_stub_count: partial_state.contract_stubs.len(),
        authorized_patch_count: actual_patches.len(),
        verified_envelope_count: actual_envelopes.len(),
        proof_metrics: metrics,
    })
}

/// Verify that a `MemberInclusionProof` for a single change-set member is strictly valid
/// against its envelope (convenience re-export for external callers and `#416` sync).
pub fn verify_single_member_proof(
    envelope: &ChangeSetEnvelope,
    member: &MemberPatchPayload,
    proof: &MemberInclusionProof,
    expected_repository: &RepositoryBinding,
    keys: &KeyRegistry,
) -> std::result::Result<String, ChangeSetError> {
    let _ = verify_envelope_crypto(envelope, expected_repository, keys, None, &BTreeMap::new(), true, None)?;
    if member.protocol_version != PROTOCOL_VERSION {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::UnsupportedProtocolVersion,
            format!("Unsupported member protocolVersion {}", member.protocol_version),
        ));
    }
    verify_inclusion_proof(
        member,
        proof,
        envelope.header.member_count,
        &envelope.header.members_root_sha512,
    )
}
