//! Live workspace verification bridge, write gate, atomic verified persistence,
//! bidirectional lookup, historical checkout, and authenticated partial read derivation
//! for `ket-change-set-v1` (`#389`, `#390`).
//!
//! Production writes remain strictly gated (`ChangeSetWriteGate::disabled()`) until all
//! rollout gates in `docs/change-sets/rollout-checklist.md` pass.

use super::{
    edit, unix_now_secs, Checks, CommitContention, CommitRetryPolicy, KetWorkspaceServer,
    NarrativeEntry,
};
use crate::change_set_index::{
    compute_change_set_storage_accounting, ChangeSetIndex, ChangeSetStorageAccounting,
    PatchMembershipLocation,
};
use crate::log_pack::{open_optional_audit_log_pack, SealedAuditLog};
use crate::transaction::revision;
use ket_core::{
    apply_patch_set, ActorId, ActorType, Assumption, CausalConflict, CausalPatch, FinalityRecord,
    FrontierId, GraphOp, NodeKind, PatchId, Principal, SemanticGraph, SemanticNode,
    StructuralConflict, SuperpositionNode, VerificationEvidenceSummary, VerificationResult,
    VerificationTimings,
};
use ket_crypto::change_set::{
    generate_authorized_partial_read, log_entry_v2_hash, verify_change_set_for_landing,
    verify_downgrade_guard, verify_format_activation_record, verify_mixed_audit_log_integrity,
    verify_partial_change_set, ApplicationConstraints, AuditLogEntry, AuthorizationContext,
    AuthorizedPartialReadBundle, BoundedChangeSetVerificationCache, CandidateContentBinding,
    ChangeSetEnvelope, ChangeSetError, ChangeSetErrorCode, ChangeSetReplayGuard,
    ChangeSetWriteGate, ExcisedLeafTombstone, FormatActivationRecord, LiveAuthorityContext,
    LogEntryV2Body, MemberInclusionProof, MemberPatchPayload, MemberReadScope,
    MemberVerificationContext, PartialVerificationAuthorization, PreparedChangeSetCandidate,
    ReplayPolicy, RepositoryBinding, RetainedMember, SignedChangeSet, VerificationOptions,
    VerifiedChangeSet, VerifiedPartialChangeSet, MIN_WRITE_PROTOCOL_VERSION_V2,
};
use ket_crypto::{cert_digest_sha256, AuthDecision, PatchLogStore, ShortLivedCert};
use ket_lang::replay_frontier_batch_on_repo;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Options passed to [`KetWorkspaceServer::verify_change_set_for_landing`].
#[derive(Debug, Clone)]
pub struct WorkspaceChangeSetVerifyOptions<'a> {
    pub expected_target_track: Option<&'a str>,
    pub expected_base_frontier: Option<&'a str>,
    pub require_pre_publication_verified: bool,
    pub author_cert: Option<&'a ShortLivedCert>,
    pub cosigner_certs: &'a BTreeMap<ActorId, ShortLivedCert>,
    pub expected_candidate_binding: Option<&'a CandidateContentBinding>,
    pub expected_policy_context_digest_sha512: Option<&'a str>,
    pub repo_name: Option<&'a str>,
    pub replay_policy: ReplayPolicy,
    pub now_unix: Option<u64>,
}

impl<'a> WorkspaceChangeSetVerifyOptions<'a> {
    /// Construct strict default workspace verification options.
    pub const fn new(cosigner_certs: &'a BTreeMap<ActorId, ShortLivedCert>) -> Self {
        Self {
            expected_target_track: None,
            expected_base_frontier: None,
            require_pre_publication_verified: true,
            author_cert: None,
            cosigner_certs,
            expected_candidate_binding: None,
            expected_policy_context_digest_sha512: None,
            repo_name: None,
            replay_policy: ReplayPolicy::RejectDuplicate,
            now_unix: None,
        }
    }
}

/// Options controlling atomic verified change-set publication (`#390`).
#[derive(Debug, Clone)]
pub struct WorkspaceChangeSetPublishOptions<'a> {
    pub verify: WorkspaceChangeSetVerifyOptions<'a>,
    pub retry_policy: CommitRetryPolicy,
    pub bypass_verification_cache: bool,
}

impl<'a> WorkspaceChangeSetPublishOptions<'a> {
    /// Construct strict publication options with default retry policy.
    pub fn new(cosigner_certs: &'a BTreeMap<ActorId, ShortLivedCert>) -> Self {
        Self {
            verify: WorkspaceChangeSetVerifyOptions::new(cosigner_certs),
            retry_policy: CommitRetryPolicy::default(),
            bypass_verification_cache: false,
        }
    }
}

/// Options controlling unified MCP and lens change-set publication (`#391`).
#[derive(Debug, Clone)]
pub struct ChangeSetPublicationOptions<'a> {
    pub verify: WorkspaceChangeSetVerifyOptions<'a>,
    pub retry_policy: CommitRetryPolicy,
    pub bypass_verification_cache: bool,
    pub require_can_land_lens: bool,
    pub remote: bool,
}

impl<'a> ChangeSetPublicationOptions<'a> {
    /// Construct strict default publication options for unified MCP/lens landing.
    pub fn new(cosigner_certs: &'a BTreeMap<ActorId, ShortLivedCert>) -> Self {
        let mut verify = WorkspaceChangeSetVerifyOptions::new(cosigner_certs);
        verify.replay_policy = ReplayPolicy::AllowIdempotentSameChangeSet;
        Self {
            verify,
            retry_policy: CommitRetryPolicy::default(),
            bypass_verification_cache: false,
            require_can_land_lens: false,
            remote: false,
        }
    }
}

/// Unified typed publication outcome returned by both MCP and lens change-set landings (`#391`).
#[derive(Debug, Clone)]
pub enum ChangeSetPublicationOutcome {
    /// All members passed authorization and pre-publication checks and committed atomically.
    Landed {
        report: PublishedChangeSetReport,
        goal_id: Option<String>,
        finality: BTreeMap<PatchId, FinalityRecord>,
        verification: Option<VerificationResult>,
        evidence: Option<VerificationEvidenceSummary>,
    },
    /// Change set was verified and queued (`solveMode == "queue"`) without advancing the frontier.
    Queued {
        change_set_id: String,
        member_patch_ids: Vec<PatchId>,
        goal_id: Option<String>,
        frontier: FrontierId,
        deduplicated: bool,
    },
    /// At least one member collided with a concurrent edit on the same symbol; zero members
    /// committed to the audit log (`atomic_all`), and active superpositions await resolution.
    Superposition {
        change_set_id: String,
        member_patch_ids: Vec<PatchId>,
        goal_id: Option<String>,
        frontier: FrontierId,
        superpositions: Vec<SuperpositionNode>,
        resolution_owner: Option<String>,
        can_self_resolve: Option<bool>,
        deduplicated: bool,
    },
    /// At least one member invalidated causal assumptions; zero members committed.
    CausalConflict {
        change_set_id: String,
        member_patch_ids: Vec<PatchId>,
        goal_id: Option<String>,
        frontier: FrontierId,
        causal_conflicts: Vec<CausalConflict>,
    },
    /// At least one member encountered a structural conflict; zero members committed.
    StructuralConflict {
        change_set_id: String,
        member_patch_ids: Vec<PatchId>,
        goal_id: Option<String>,
        frontier: FrontierId,
        structural_conflicts: Vec<StructuralConflict>,
    },
    /// Required pre-publication checks failed; zero members committed and private recovery saved.
    VerificationFailed {
        change_set_id: String,
        member_patch_ids: Vec<PatchId>,
        goal_id: Option<String>,
        frontier: FrontierId,
        verification: VerificationResult,
        is_deps_changed: bool,
    },
    /// Verification or commit was cancelled before publication; zero members committed.
    Cancelled {
        change_set_id: String,
        member_patch_ids: Vec<PatchId>,
        goal_id: Option<String>,
        reason: String,
    },
    /// Concurrent store updates exhausted the bounded retry budget; zero members committed.
    Contention {
        change_set_id: String,
        member_patch_ids: Vec<PatchId>,
        goal_id: Option<String>,
        contention: CommitContention,
    },
}

/// Authoritative report returned after durable atomic change-set publication or idempotent
/// lost-response deduplication (`#390`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishedChangeSetReport {
    pub change_set_id: String,
    pub log_index: usize,
    pub entry_hash: String,
    pub frontier: FrontierId,
    pub merkle_root_hex: String,
    pub member_patch_ids: Vec<PatchId>,
    pub deduplicated: bool,
    pub attempts: usize,
}

/// Signed provenance evidence preserved for one v2 change set during historical checkout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoricalChangeSetEvidence {
    pub log_index: usize,
    pub change_set_id: String,
    pub envelope: ChangeSetEnvelope,
    pub active_members: Vec<RetainedMember>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excised_patch_ids: Vec<PatchId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tombstones: Vec<ExcisedLeafTombstone>,
    /// `true` only when every member of the original change set is intact and active;
    /// `false` whenever any member has been excised or shredded so surviving subsets are
    /// never misrepresented as independently authorized by the original author.
    #[serde(default)]
    pub surviving_subset_independently_authorized_by_original_author: bool,
    /// Signed `ExcisionSyncRecord` epochs authorizing missing excised siblings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorizing_excision_epochs: Vec<u64>,
}

/// Result of a verified historical checkout across mixed v1/v2 history (`#390`).
#[derive(Debug, Clone)]
pub struct VerifiedFrontierCheckout {
    pub frontier: FrontierId,
    pub frontier_index: usize,
    pub merkle_root_hex: String,
    pub graph: SemanticGraph,
    pub projected_files: BTreeMap<String, String>,
    pub v1_entries_verified: usize,
    pub v2_envelopes_verified: usize,
    pub v2_shredded_entries_verified: usize,
    pub change_set_evidence: Vec<HistoricalChangeSetEvidence>,
}

fn collect_member_target_ids(member: &MemberPatchPayload) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for op in &member.mutates {
        ids.insert(op.target_node_id().to_string());
    }
    for assumption in &member.assumes {
        match assumption {
            Assumption::Contract { node_id, .. } | Assumption::BehaviorTag { node_id, .. } => {
                ids.insert(node_id.clone());
            }
            Assumption::Query {
                expected_node_ids, ..
            } => {
                for id in expected_node_ids {
                    ids.insert(id.clone());
                }
            }
        }
    }
    for id in &member.read_deps {
        ids.insert(id.clone());
    }
    for witness in &member.witnesses {
        for id in &witness.target_nodes {
            ids.insert(id.clone());
        }
    }
    ids
}

pub(crate) fn derive_member_read_scope_from_graphs(
    member: &MemberPatchPayload,
    historical_graph: Option<&SemanticGraph>,
    live_graph: &SemanticGraph,
) -> Result<MemberReadScope, ChangeSetError> {
    let mut modules = BTreeSet::new();
    let mut secret_scopes = BTreeSet::new();
    let mut added_nodes: BTreeMap<&str, &SemanticNode> = BTreeMap::new();

    for op in &member.mutates {
        match op {
            GraphOp::AddNode { node } => {
                modules.insert(node.module.to_string());
                if let Some(scope) = node.confidentiality_scope() {
                    secret_scopes.insert(scope.to_string());
                }
                added_nodes.insert(node.id.as_str(), node);
            }
            GraphOp::MoveNode { target_module, .. } => {
                modules.insert(target_module.clone());
            }
            _ => {}
        }
    }

    for id in collect_member_target_ids(member) {
        let mut resolved_any = false;
        if let Some(node) = historical_graph.and_then(|g| g.get_node(&id)) {
            resolved_any = true;
            modules.insert(node.module.to_string());
            if let Some(scope) = node.confidentiality_scope() {
                secret_scopes.insert(scope.to_string());
            }
        }
        if let Some(node) = live_graph.get_node(&id) {
            resolved_any = true;
            modules.insert(node.module.to_string());
            if let Some(scope) = node.confidentiality_scope() {
                secret_scopes.insert(scope.to_string());
            }
        }
        if let Some(node) = added_nodes.get(id.as_str()) {
            resolved_any = true;
            modules.insert(node.module.to_string());
            if let Some(scope) = node.confidentiality_scope() {
                secret_scopes.insert(scope.to_string());
            }
        }
        if !resolved_any {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::UnauthorizedPartialRead,
                format!(
                    "Cannot authenticate read scope for unresolved target node '{id}' in patch '{}'",
                    member.patch_id
                ),
            ));
        }
    }

    Ok(MemberReadScope {
        modules: modules.into_iter().collect(),
        secret_scopes: secret_scopes.into_iter().collect(),
    })
}

pub(crate) fn scope_permitted_by_policy(
    policy: &ket_crypto::CapabilityPolicy,
    scope: &MemberReadScope,
) -> bool {
    let modules_ok = if policy.allowed_read_modules.is_empty() {
        true
    } else {
        !scope.modules.is_empty()
            && scope
                .modules
                .iter()
                .all(|m| policy.allowed_read_modules.iter().any(|allowed| allowed == m))
    };
    let secrets_ok = scope
        .secret_scopes
        .iter()
        .all(|s| policy.allowed_secret_scopes.iter().any(|allowed| allowed == s));
    modules_ok && secrets_ok
}

fn parse_frontier_number(frontier: &str) -> Option<usize> {
    frontier.strip_prefix('F')?.parse::<usize>().ok()
}

fn project_graph_files(
    registry: &ket_lang::LanguageRegistry,
    graph: &SemanticGraph,
) -> Result<BTreeMap<String, String>, String> {
    let mut langs = BTreeSet::new();
    for node in graph.nodes.values() {
        if !matches!(node.kind, NodeKind::Asset | NodeKind::TauriCommand)
            && !node.kind.is_resource_semantic()
            && !node.kind.is_polyglot_resource()
            && !node.kind.is_secret()
            && !node.is_opaque_scope()
        {
            langs.insert(node.language.clone());
        }
    }
    let mut files = BTreeMap::new();
    for lang in langs {
        let adapter = registry.get_adapter(&lang)?;
        let projected = adapter.project(graph)?;
        for module in projected {
            files.insert(module.file_path.unwrap_or(module.file_name), module.code);
        }
    }
    Ok(files)
}

impl KetWorkspaceServer {
    /// Return the active `ket-change-set-v1` production write gate.
    ///
    /// Strictly disabled until all rollout gates in `docs/change-sets/rollout-checklist.md`
    /// complete; default production writes continue using `ket-patch-v1:`.
    pub const fn change_set_write_gate(&self) -> ChangeSetWriteGate {
        ChangeSetWriteGate::disabled()
    }

    /// Returns `true` when this repository has explicitly activated `ket-change-set-v1` writes
    /// via a persisted [`FormatActivationRecord`] (`minWriteProtocolVersion >= 2`) whose
    /// activation index has been reached (`#391`).
    ///
    /// Default repositories have `format_activation == None` and stay on `ket-patch-v1:`.
    pub fn change_set_publication_active(&self) -> bool {
        self.format_activation.as_ref().is_some_and(|act| {
            act.payload.min_write_protocol_version >= MIN_WRITE_PROTOCOL_VERSION_V2
                && (self.audit_entry_count() as u64) >= act.payload.activation_log_index
        })
    }

    /// Construct an unsigned [`PreparedChangeSetCandidate`] from one or more independent
    /// member [`CausalPatch`]es prepared against `base_frontier` (`#391`).
    #[allow(clippy::too_many_arguments)]
    pub fn build_change_set_candidate(
        &self,
        author: &str,
        intent: &str,
        goal_id: Option<String>,
        metadata: BTreeMap<String, String>,
        base_frontier: &str,
        target_track: &str,
        solve_mode: &str,
        author_cert: Option<&ShortLivedCert>,
        member_patches: &[CausalPatch],
        requires_independent_cosign: bool,
    ) -> Result<PreparedChangeSetCandidate, ChangeSetError> {
        if member_patches.is_empty() {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::EmptyChangeSet,
                "Cannot build a change-set candidate with zero members",
            ));
        }
        let repository = self.repository_binding()?;
        let members: Vec<MemberPatchPayload> = member_patches
            .iter()
            .map(MemberPatchPayload::from_causal_patch)
            .collect::<Result<Vec<_>, _>>()?;
        let member_id_set: BTreeSet<&str> =
            members.iter().map(|m| m.patch_id.as_str()).collect();
        let mut header_parents_set: BTreeSet<PatchId> = BTreeSet::new();
        for member in &members {
            for parent in &member.parents {
                if !member_id_set.contains(parent.as_str()) {
                    header_parents_set.insert(parent.clone());
                }
            }
        }
        let header_parents: Vec<PatchId> = header_parents_set.into_iter().collect();
        let principal = member_patches[0].principal.clone().or_else(|| {
            Some(Principal {
                actor_id: author.to_owned(),
                actor_type: if self.human_actors.contains(author) {
                    ActorType::Human
                } else {
                    ActorType::Agent
                },
                delegated_by: "ket-operator".to_owned(),
                session_id: None,
            })
        });
        let (cert_id, cert_digest_sha256_val) = match author_cert {
            Some(cert) => (Some(cert.cert_id.clone()), Some(cert_digest_sha256(cert))),
            None => (None, None),
        };
        let track_requires_approval = self
            .tracks
            .tracks
            .get(target_track)
            .is_some_and(|t| t.require_approval);
        let any_member_cosigned = members.iter().any(|m| m.co_signed);
        let actor_requires_approval = self.access.require_approval.contains(author);
        let needs_cosign = requires_independent_cosign
            || any_member_cosigned
            || track_requires_approval
            || actor_requires_approval;
        let authorization_context = AuthorizationContext {
            cert_digest_sha256: cert_digest_sha256_val,
            cert_id,
            policy_context_digest_sha512: None,
            solve_mode: solve_mode.to_owned(),
            target_track: target_track.to_owned(),
        };
        let application_constraints = ApplicationConstraints::atomic_default(needs_cosign);
        PreparedChangeSetCandidate::build(
            repository,
            author.to_owned(),
            principal,
            base_frontier.to_owned(),
            header_parents,
            intent.to_owned(),
            goal_id,
            metadata,
            authorization_context,
            application_constraints,
            members,
        )
    }

    fn is_verification_cancelled(&self) -> bool {
        ket_lang::is_cancelled()
            || self
                .verification_cancel
                .as_ref()
                .is_some_and(ket_lang::CancelFlag::is_cancelled)
    }

    fn collect_member_finality(
        &self,
        member_patch_ids: &[PatchId],
    ) -> BTreeMap<PatchId, FinalityRecord> {
        let mut map = BTreeMap::new();
        for pid in member_patch_ids {
            if let Some(rec) = self.finality.records.get(pid) {
                map.insert(pid.clone(), rec.clone());
            }
        }
        map
    }

    fn verify_workspace_member_policies(
        &self,
        signed: &SignedChangeSet,
        target_track: &str,
        author_cert: Option<&ShortLivedCert>,
        require_can_land_lens: bool,
    ) -> Result<(), ChangeSetError> {
        let author = &signed.envelope.header.author;
        let cert_val = match author_cert {
            Some(c) => serde_json::to_value(c).map_err(|e| {
                ChangeSetError::new(ChangeSetErrorCode::CredentialRejected, e.to_string())
            })?,
            None => Value::Null,
        };
        let (_key, eff) = self
            .resolve_actor_authority(author, &cert_val)
            .map_err(|(reason, decision)| {
                let detail = decision.map_or(reason, |d| d.as_oracle_str());
                ChangeSetError::new(ChangeSetErrorCode::CredentialRejected, detail)
            })?;
        if require_can_land_lens && !eff.policy.can_land_lens {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::PolicyViolation,
                format!("Actor {author} lacks local lens landing capability (canLandLens)"),
            ));
        }
        let base_graph = self
            .load_frontier_snapshot_readonly(&signed.envelope.header.base_frontier)
            .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e))?
            .unwrap_or_else(|| self.repo.graph.clone());

        let mut seen_member_ids = BTreeSet::new();
        for member in &signed.members {
            let mut patch = member.to_causal_patch();
            if signed.envelope.header.application_constraints.requires_independent_cosign
                && !signed.envelope.cosignatures.is_empty()
            {
                patch.co_signed = true;
            }
            self.validate_patch_paths(&patch).map_err(|e| {
                ChangeSetError::new(ChangeSetErrorCode::PolicyViolation, e)
            })?;
            for parent in &patch.parents {
                if !self.repo.dag.parents_by_patch.contains_key(parent)
                    && !seen_member_ids.contains(parent.as_str())
                    && !self.repo.active_superpositions.iter().any(|s| {
                        s.variants.iter().any(|v| v.patch_id == *parent)
                    })
                {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::NonTopologicalIntraParent,
                        format!(
                            "Member '{}' references unknown causal parent '{parent}'",
                            patch.id
                        ),
                    ));
                }
            }
            edit::postcheck_ops_policy(
                &base_graph,
                &self.repo.graph,
                &patch.mutates,
                &eff.policy,
                author,
            )
            .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::PolicyViolation, e))?;
            if let Err(detail) = self
                .validate_patch_info_flow_against(&base_graph, &patch)
                .and_then(|()| self.validate_patch_info_flow_against(&self.repo.graph, &patch))
            {
                let red = self.redaction_snapshot();
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::PolicyViolation,
                    format!(
                        "Information-flow violation rejected change set member '{}': {}",
                        patch.id,
                        red.redact_text(&detail)
                    ),
                ));
            }
            if require_can_land_lens {
                self.verify_lens_effect_edges(&patch).map_err(|e| {
                    ChangeSetError::new(ChangeSetErrorCode::PolicyViolation, e)
                })?;
            } else {
                self.inspect_effects(&patch, author_cert).map_err(|e| {
                    ChangeSetError::new(ChangeSetErrorCode::PolicyViolation, e)
                })?;
            }
            for op in &patch.mutates {
                if let GraphOp::ResolveSuperposition {
                    node_id,
                    supersedes,
                    ..
                } = op
                {
                    let Some(sup) = self
                        .repo
                        .active_superpositions
                        .iter()
                        .find(|s| s.node_id == *node_id)
                    else {
                        return Err(ChangeSetError::new(
                            ChangeSetErrorCode::ConstraintViolation,
                            format!(
                                "No active superposition on node '{node_id}' for resolution member '{}'",
                                patch.id
                            ),
                        ));
                    };
                    if self.resolver_denied(sup, author) {
                        return Err(ChangeSetError::new(
                            ChangeSetErrorCode::PolicyViolation,
                            format!(
                                "Actor {author} is not authorized to resolve superposition on '{node_id}'"
                            ),
                        ));
                    }
                    let expected_supersedes: Vec<&str> =
                        sup.variants.iter().map(|v| v.patch_id.as_str()).collect();
                    let actual_supersedes: Vec<&str> =
                        supersedes.iter().map(String::as_str).collect();
                    if expected_supersedes != actual_supersedes {
                        return Err(ChangeSetError::new(
                            ChangeSetErrorCode::ConstraintViolation,
                            format!(
                                "Resolution member '{}' supersedes list does not match active superposition variants",
                                patch.id
                            ),
                        ));
                    }
                }
            }
            let decision = eff.authorize(self, &patch, target_track);
            if decision != AuthDecision::Allowed {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::PolicyViolation,
                    format!(
                        "Security policy rejected change set member '{}': {decision:?}",
                        patch.id
                    ),
                ));
            }
            seen_member_ids.insert(member.patch_id.as_str());
        }
        Ok(())
    }

    fn check_non_committed_idempotency(
        &self,
        signed: &SignedChangeSet,
        options: &WorkspaceChangeSetVerifyOptions<'_>,
    ) -> Result<Option<ChangeSetPublicationOutcome>, ChangeSetError> {
        let cs_id = &signed.envelope.change_set_id;
        let author = &signed.envelope.header.author;
        let op_id = signed
            .envelope
            .header
            .metadata
            .get(ket_core::OPERATION_ID_METADATA_KEY)
            .map(String::as_str);
        let member_patch_ids: Vec<PatchId> =
            signed.members.iter().map(|m| m.patch_id.clone()).collect();
        let goal_id = signed.envelope.header.goal_id.clone();

        if let Some(existing_queued) = self.pending_change_sets.get(cs_id) {
            if options.replay_policy != ReplayPolicy::AllowIdempotentSameChangeSet {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::ReplayRejected,
                    format!("Change set '{cs_id}' is already queued"),
                ));
            }
            if existing_queued.envelope != signed.envelope
                || existing_queued.members != signed.members
            {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::ReplayRejected,
                    format!("Queued change set '{cs_id}' disagrees with submitted payload"),
                ));
            }
            return Ok(Some(ChangeSetPublicationOutcome::Queued {
                change_set_id: cs_id.clone(),
                member_patch_ids,
                goal_id,
                frontier: self.repo.frontier_id(),
                deduplicated: true,
            }));
        }

        if let Some(op_id) = op_id {
            if let Some(existing_queued) = self.pending_change_sets.values().find(|cs| {
                cs.envelope.header.author == *author
                    && cs
                        .envelope
                        .header
                        .metadata
                        .get(ket_core::OPERATION_ID_METADATA_KEY)
                        .map(String::as_str)
                        == Some(op_id)
            }) {
                if existing_queued.envelope.change_set_id != *cs_id {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::ReplayRejected,
                        format!(
                            "Conflicting reuse of ket.operationId '{op_id}' for actor '{author}' (already queued as '{}')",
                            existing_queued.envelope.change_set_id
                        ),
                    ));
                }
            }

            let sup_matches: Vec<SuperpositionNode> = self
                .repo
                .active_superpositions
                .iter()
                .filter(|s| {
                    s.variants.iter().any(|v| {
                        v.author == *author
                            && (v
                                .metadata
                                .get(ket_core::OPERATION_ID_METADATA_KEY)
                                .map(String::as_str)
                                == Some(op_id)
                                || member_patch_ids.contains(&v.patch_id))
                    })
                })
                .cloned()
                .collect();
            if !sup_matches.is_empty() {
                let any_matching_member = sup_matches.iter().any(|s| {
                    s.variants
                        .iter()
                        .any(|v| member_patch_ids.contains(&v.patch_id))
                });
                if !any_matching_member {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::ReplayRejected,
                        format!(
                            "Conflicting reuse of ket.operationId '{op_id}' for actor '{author}' (already in active superposition)"
                        ),
                    ));
                }
                if options.replay_policy != ReplayPolicy::AllowIdempotentSameChangeSet {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::ReplayRejected,
                        format!("Change set '{cs_id}' already opened an active superposition"),
                    ));
                }
                let resolution_owner = sup_matches
                    .iter()
                    .find_map(|s| s.resolution.as_ref().map(|r| r.owner_actor_id.clone()));
                let can_self_resolve = (!sup_matches.is_empty()).then(|| {
                    sup_matches.iter().all(|s| {
                        s.resolution.as_ref().is_some_and(|r| {
                            r.can_self_resolve && r.owner_actor_id == *author
                        })
                    })
                });
                return Ok(Some(ChangeSetPublicationOutcome::Superposition {
                    change_set_id: cs_id.clone(),
                    member_patch_ids,
                    goal_id,
                    frontier: self.repo.frontier_id(),
                    superpositions: sup_matches,
                    resolution_owner,
                    can_self_resolve,
                    deduplicated: true,
                }));
            }
        }

        Ok(None)
    }

    /// Unified MCP and lens change-set landing entrypoint (`#391`, `#401`, `#403`).
    ///
    /// Keeps default writes strictly gated: fails closed with [`ChangeSetErrorCode::WriteGated`]
    /// unless this repository has an active verified [`FormatActivationRecord`]
    /// (`minWriteProtocolVersion >= 2`).
    pub fn land_signed_change_set_for_publication(
        &mut self,
        signed: &SignedChangeSet,
        options: &ChangeSetPublicationOptions<'_>,
    ) -> Result<ChangeSetPublicationOutcome, ChangeSetError> {
        let gate = if self.change_set_publication_active() {
            ChangeSetWriteGate::with_writes_enabled(true)
        } else {
            self.change_set_write_gate()
        };
        self.land_signed_change_set_for_publication_with_gate(gate, signed, options)
    }

    /// Unified MCP and lens change-set landing under an explicit [`ChangeSetWriteGate`].
    pub fn land_signed_change_set_for_publication_with_gate(
        &mut self,
        gate: ChangeSetWriteGate,
        signed: &SignedChangeSet,
        options: &ChangeSetPublicationOptions<'_>,
    ) -> Result<ChangeSetPublicationOutcome, ChangeSetError> {
        gate.require_writes_enabled()?;
        if self.read_only {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::PolicyViolation,
                "Workspace opened read-only; cannot publish change set",
            ));
        }
        self.ensure_legacy_tentative_resolved_before_land()
            .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e))?;

        let cs_id = signed.envelope.change_set_id.clone();
        let member_patch_ids: Vec<PatchId> =
            signed.members.iter().map(|m| m.patch_id.clone()).collect();
        let goal_id = signed.envelope.header.goal_id.clone();
        let target_track = options
            .verify
            .expected_target_track
            .unwrap_or(&signed.envelope.header.authorization_context.target_track)
            .to_string();
        let solve_mode = signed.envelope.header.authorization_context.solve_mode.clone();
        let base_frontier = signed.envelope.header.base_frontier.clone();
        let max_attempts = options.retry_policy.max_attempts();
        let mut initial_frontier: Option<FrontierId> = None;
        let mut last_contention: Option<String> = None;

        if self.is_verification_cancelled() {
            return Ok(ChangeSetPublicationOutcome::Cancelled {
                change_set_id: cs_id,
                member_patch_ids,
                goal_id,
                reason: "Command cancelled by signal".to_owned(),
            });
        }

        for attempt in 0..max_attempts {
            let prev_retry = self.commit_retry_policy;
            self.commit_retry_policy = options.retry_policy;
            let pre_lock = self.lock_current();
            self.commit_retry_policy = prev_retry;
            let pre_lock = match pre_lock {
                Ok(l) => l,
                Err(err) => {
                    if attempt + 1 < max_attempts {
                        last_contention = Some(err);
                        options.retry_policy.sleep_backoff(attempt);
                        continue;
                    }
                    let latest = self.repo.frontier_id();
                    return Ok(ChangeSetPublicationOutcome::Contention {
                        change_set_id: cs_id,
                        member_patch_ids,
                        goal_id,
                        contention: CommitContention {
                            attempts: attempt + 1,
                            retries_exhausted: options.retry_policy.max_retries,
                            initial_frontier: initial_frontier.unwrap_or_else(|| latest.clone()),
                            latest_frontier: latest,
                            reason: format!("Failed to acquire commit lock: {err}"),
                        },
                    });
                }
            };
            initial_frontier.get_or_insert_with(|| self.repo.frontier_id());

            let _ = self.verify_active_format_activation_for_v2_write(self.audit_entry_count())?;
            if let Some(dedup) = self.check_committed_idempotency(
                signed,
                &options.verify,
                Some(&self.change_set_verification_cache),
            )? {
                let finality = self.collect_member_finality(&dedup.member_patch_ids);
                drop(pre_lock);
                return Ok(ChangeSetPublicationOutcome::Landed {
                    report: PublishedChangeSetReport {
                        attempts: attempt + 1,
                        ..dedup
                    },
                    goal_id,
                    finality,
                    verification: None,
                    evidence: None,
                });
            }
            if let Some(non_committed) =
                self.check_non_committed_idempotency(signed, &options.verify)?
            {
                drop(pre_lock);
                return Ok(non_committed);
            }

            let _ = self.verify_change_set_for_landing(
                signed,
                &options.verify,
                &self.change_set_replay_guard,
                Some(&self.change_set_verification_cache),
            )?;
            self.verify_workspace_member_policies(
                signed,
                &target_track,
                options.verify.author_cert,
                options.require_can_land_lens,
            )?;

            let member_patches: Vec<CausalPatch> = signed
                .members
                .iter()
                .map(MemberPatchPayload::to_causal_patch)
                .collect();

            if solve_mode == "queue" {
                self.pending_change_sets
                    .insert(cs_id.clone(), signed.clone());
                self.patch_counter = self.patch_counter.saturating_add(member_patches.len());
                if let Err(err) = self.publish_locked() {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::ConstraintViolation,
                        format!("Failed to persist queued change set: {err}"),
                    ));
                }
                let frontier = self.repo.frontier_id();
                drop(pre_lock);
                return Ok(ChangeSetPublicationOutcome::Queued {
                    change_set_id: cs_id,
                    member_patch_ids,
                    goal_id,
                    frontier,
                    deduplicated: false,
                });
            }

            let Some(base_idx) = parse_frontier_number(&base_frontier) else {
                drop(pre_lock);
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::MemberBaseFrontierMismatch,
                    format!("Invalid baseFrontier '{base_frontier}'"),
                ));
            };
            if base_idx > self.repo.frontier_index {
                drop(pre_lock);
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::MemberBaseFrontierMismatch,
                    format!(
                        "baseFrontier '{base_frontier}' is ahead of live frontier '{}'",
                        self.repo.frontier_id()
                    ),
                ));
            }
            let _ = self.ensure_frontier_snapshot(&base_frontier).map_err(|e| {
                ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e)
            })?;

            let pre_snapshot = self.snapshot_token();
            let live_frontier_before = self.repo.frontier_id();
            let base_repo_snapshot = self.repo.clone();
            let mut speculative_repo = self.clone_speculative_repo_without_stale_pending();
            if let Some(bg) = self.repo.graph_at_frontier(&base_frontier) {
                speculative_repo
                    .frontier_snapshots
                    .entry(base_frontier.clone())
                    .or_insert_with(|| bg.clone());
            }
            let redaction = self.redaction_snapshot();
            let extra_author_cert = options.verify.author_cert.cloned();
            drop(pre_lock);

            if self.is_verification_cancelled() {
                return Ok(ChangeSetPublicationOutcome::Cancelled {
                    change_set_id: cs_id,
                    member_patch_ids,
                    goal_id,
                    reason: "Command cancelled by signal".to_owned(),
                });
            }

            for patch in &member_patches {
                speculative_repo.submit_patch(patch.clone());
            }
            let conflict_report = speculative_repo.solve_with_context(Some(&|_, _, _, _| {
                VerificationResult {
                    ok: true,
                    type_errors: Vec::new(),
                    witness_results: Vec::new(),
                    timings: VerificationTimings::default(),
                    sandbox: None,
                }
            }));

            let mut structural_conflicts: Vec<StructuralConflict> = Vec::new();
            let mut causal_conflicts: Vec<CausalConflict> = Vec::new();
            let mut member_superpositions: Vec<SuperpositionNode> = Vec::new();
            for comp in &conflict_report.components {
                if !comp
                    .patch_ids
                    .iter()
                    .any(|pid| member_patch_ids.contains(pid))
                {
                    continue;
                }
                structural_conflicts.extend(comp.structural_conflicts.iter().cloned());
                causal_conflicts.extend(comp.causal_conflicts.iter().cloned());
                member_superpositions.extend(comp.superpositions.iter().cloned());
            }
            if !structural_conflicts.is_empty() {
                return Ok(ChangeSetPublicationOutcome::StructuralConflict {
                    change_set_id: cs_id,
                    member_patch_ids,
                    goal_id,
                    frontier: live_frontier_before,
                    structural_conflicts,
                });
            }
            if !causal_conflicts.is_empty() {
                return Ok(ChangeSetPublicationOutcome::CausalConflict {
                    change_set_id: cs_id,
                    member_patch_ids,
                    goal_id,
                    frontier: live_frontier_before,
                    causal_conflicts,
                });
            }
            if !member_superpositions.is_empty()
                || conflict_report.advanced_patch_ids.len() != member_patches.len()
            {
                let mut sups_to_record = member_superpositions;
                if sups_to_record.is_empty() {
                    sups_to_record = conflict_report
                        .active_superpositions
                        .iter()
                        .filter(|s| {
                            s.variants
                                .iter()
                                .any(|v| member_patch_ids.contains(&v.patch_id))
                        })
                        .cloned()
                        .collect();
                }
                if sups_to_record.is_empty() {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::ConstraintViolation,
                        format!(
                            "Atomic change set '{cs_id}' could not advance all {} member(s) cleanly",
                            member_patches.len()
                        ),
                    ));
                }

                let lock = self.lock_current().map_err(|e| {
                    ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e)
                })?;
                let snapshot_matches = pre_snapshot
                    .as_ref()
                    .is_some_and(|tok| self.matches_snapshot_token(tok));
                if !snapshot_matches {
                    drop(lock);
                    if attempt + 1 < max_attempts {
                        last_contention = Some(format!(
                            "Store advanced to {} while opening superposition",
                            self.repo.frontier_id()
                        ));
                        options.retry_policy.sleep_backoff(attempt);
                        continue;
                    }
                    let latest = self.repo.frontier_id();
                    return Ok(ChangeSetPublicationOutcome::Contention {
                        change_set_id: cs_id,
                        member_patch_ids,
                        goal_id,
                        contention: CommitContention {
                            attempts: attempt + 1,
                            retries_exhausted: options.retry_policy.max_retries,
                            initial_frontier: initial_frontier.unwrap_or_else(|| latest.clone()),
                            latest_frontier: latest,
                            reason: last_contention.unwrap_or_else(|| {
                                "Concurrent updates prevented recording superposition".to_owned()
                            }),
                        },
                    });
                }

                let prev_sups = self.repo.active_superpositions.clone();
                for sup in &sups_to_record {
                    if let Some(existing) = self
                        .repo
                        .active_superpositions
                        .iter_mut()
                        .find(|s| s.node_id == sup.node_id)
                    {
                        for v in &sup.variants {
                            if !existing.variants.iter().any(|ev| ev.patch_id == v.patch_id) {
                                existing.variants.push(v.clone());
                            }
                        }
                    } else {
                        self.repo.active_superpositions.push(sup.clone());
                    }
                }
                self.superposition_change_sets
                    .insert(cs_id.clone(), signed.clone());
                self.patch_counter = self.patch_counter.saturating_add(member_patches.len());
                self.refresh_ownership(Some(&prev_sups), options.remote);
                for pid in &member_patch_ids {
                    self.metrics.record("superposition_created", None, pid);
                }
                if let Err(err) = self.publish_locked() {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::ConstraintViolation,
                        format!("Failed to persist superposition state: {err}"),
                    ));
                }
                let updated_sups: Vec<SuperpositionNode> = self
                    .repo
                    .active_superpositions
                    .iter()
                    .filter(|s| {
                        sups_to_record.iter().any(|rec| rec.node_id == s.node_id)
                    })
                    .cloned()
                    .collect();
                let author = &signed.envelope.header.author;
                let resolution_owner = updated_sups
                    .iter()
                    .find_map(|s| s.resolution.as_ref().map(|r| r.owner_actor_id.clone()));
                let can_self_resolve = (!updated_sups.is_empty()).then(|| {
                    updated_sups.iter().all(|s| {
                        s.resolution.as_ref().is_some_and(|r| {
                            r.can_self_resolve && r.owner_actor_id == *author
                        })
                    })
                });
                let frontier = self.repo.frontier_id();
                drop(lock);
                return Ok(ChangeSetPublicationOutcome::Superposition {
                    change_set_id: cs_id,
                    member_patch_ids,
                    goal_id,
                    frontier,
                    superpositions: updated_sups,
                    resolution_owner,
                    can_self_resolve,
                    deduplicated: false,
                });
            }

            let mut candidate_repo = base_repo_snapshot;
            let mut resolved_sup_nodes = BTreeSet::new();
            for patch in &member_patches {
                for op in &patch.mutates {
                    if let GraphOp::ResolveSuperposition { node_id, .. } = op {
                        resolved_sup_nodes.insert(node_id.clone());
                    }
                }
            }
            if !resolved_sup_nodes.is_empty() {
                candidate_repo
                    .active_superpositions
                    .retain(|s| !resolved_sup_nodes.contains(&s.node_id));
            }
            replay_frontier_batch_on_repo(&self.registry, &mut candidate_repo, &member_patches)
                .map_err(|e| {
                    ChangeSetError::new(
                        ChangeSetErrorCode::ConstraintViolation,
                        format!("Candidate replay failed: {e}"),
                    )
                })?;

            let tip_ids = candidate_repo.tip_patch_ids_at(&candidate_repo.frontier_id());
            let stale_conflicts = candidate_repo
                .graph
                .collect_stale_assumption_conflicts(&tip_ids);
            if !stale_conflicts.is_empty() {
                return Ok(ChangeSetPublicationOutcome::CausalConflict {
                    change_set_id: cs_id,
                    member_patch_ids,
                    goal_id,
                    frontier: live_frontier_before,
                    causal_conflicts: stale_conflicts,
                });
            }

            let removed_witness_ids: BTreeSet<&str> = member_patches
                .iter()
                .flat_map(|p| p.removed_witnesses.iter().map(String::as_str))
                .collect();
            let mut witnesses: Vec<ket_core::Witness> = candidate_repo
                .registered_witnesses
                .iter()
                .filter(|w| !removed_witness_ids.contains(w.id.as_str()))
                .cloned()
                .collect();
            for patch in &member_patches {
                for w in &patch.witnesses {
                    if !witnesses.iter().any(|existing| existing.id == w.id) {
                        witnesses.push(w.clone());
                    }
                }
            }

            let mut pending_certs_for_checks = self.pending_certs.clone();
            if let Some(ref cert) = extra_author_cert {
                for pid in &member_patch_ids {
                    pending_certs_for_checks
                        .insert(pid.clone(), (cert.clone(), target_track.clone()));
                }
            }
            let verification = Checks {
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
                local: None,
                policies: &self.policies,
                pending_certs: &pending_certs_for_checks,
                override_allow_network: None,
                unsafe_unsandboxed: self.unsafe_unsandboxed_witnesses,
                sandbox_caps: self.sandbox_caps,
                bypass_cache: options.bypass_verification_cache,
                cancel: self.verification_cancel.as_ref(),
                injected_secrets: None,
                redaction: Some(&redaction),
            }
            .verify_for_track(
                &candidate_repo,
                &candidate_repo.graph,
                &witnesses,
                &member_patches,
                Some(&target_track),
            );

            if self.is_verification_cancelled() {
                return Ok(ChangeSetPublicationOutcome::Cancelled {
                    change_set_id: cs_id,
                    member_patch_ids,
                    goal_id,
                    reason: "Command cancelled by signal".to_owned(),
                });
            }

            if !verification.ok {
                if let Some(first_patch) = member_patches.first() {
                    self.record_blocked_landing(first_patch, &target_track, &verification);
                }
                let is_deps_changed =
                    super::deps::diagnostic(&verification.type_errors).is_some();
                return Ok(ChangeSetPublicationOutcome::VerificationFailed {
                    change_set_id: cs_id,
                    member_patch_ids,
                    goal_id,
                    frontier: live_frontier_before,
                    verification,
                    is_deps_changed,
                });
            }

            let prev_retry = self.commit_retry_policy;
            self.commit_retry_policy = options.retry_policy;
            let lock_res = self.lock_current();
            self.commit_retry_policy = prev_retry;
            let lock = match lock_res {
                Ok(l) => l,
                Err(err) => {
                    if attempt + 1 < max_attempts {
                        last_contention = Some(err);
                        options.retry_policy.sleep_backoff(attempt);
                        continue;
                    }
                    let latest = self.repo.frontier_id();
                    return Ok(ChangeSetPublicationOutcome::Contention {
                        change_set_id: cs_id,
                        member_patch_ids,
                        goal_id,
                        contention: CommitContention {
                            attempts: attempt + 1,
                            retries_exhausted: options.retry_policy.max_retries,
                            initial_frontier: initial_frontier.unwrap_or_else(|| latest.clone()),
                            latest_frontier: latest,
                            reason: format!("Failed to acquire commit lock: {err}"),
                        },
                    });
                }
            };

            let _ = self.verify_active_format_activation_for_v2_write(self.audit_entry_count())?;
            if let Some(dedup) = self.check_committed_idempotency(
                signed,
                &options.verify,
                Some(&self.change_set_verification_cache),
            )? {
                let finality = self.collect_member_finality(&dedup.member_patch_ids);
                drop(lock);
                return Ok(ChangeSetPublicationOutcome::Landed {
                    report: PublishedChangeSetReport {
                        attempts: attempt + 1,
                        ..dedup
                    },
                    goal_id,
                    finality,
                    verification: None,
                    evidence: None,
                });
            }

            let snapshot_still_matches = pre_snapshot
                .as_ref()
                .is_some_and(|tok| self.matches_snapshot_token(tok));
            if !snapshot_still_matches {
                drop(lock);
                if attempt + 1 < max_attempts {
                    last_contention = Some(format!(
                        "Store advanced to {} during isolated verification",
                        self.repo.frontier_id()
                    ));
                    options.retry_policy.sleep_backoff(attempt);
                    continue;
                }
                let latest = self.repo.frontier_id();
                return Ok(ChangeSetPublicationOutcome::Contention {
                    change_set_id: cs_id,
                    member_patch_ids,
                    goal_id,
                    contention: CommitContention {
                        attempts: attempt + 1,
                        retries_exhausted: options.retry_policy.max_retries,
                        initial_frontier: initial_frontier.unwrap_or_else(|| latest.clone()),
                        latest_frontier: latest,
                        reason: last_contention.unwrap_or_else(|| {
                            "Commit contention exhausted retries after concurrent store updates"
                                .to_owned()
                        }),
                    },
                });
            }

            let unresolved_legacy = self.unresolved_legacy_tentative_ids();
            if !unresolved_legacy.is_empty() {
                drop(lock);
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::ConstraintViolation,
                    format!(
                        "Cannot advance authoritative frontier while legacy tentative patch(es) remain unresolved ({})",
                        unresolved_legacy.join(", ")
                    ),
                ));
            }

            let verified = self.verify_change_set_for_landing(
                signed,
                &options.verify,
                &self.change_set_replay_guard,
                Some(&self.change_set_verification_cache),
            )?;
            self.verify_workspace_member_policies(
                signed,
                &target_track,
                options.verify.author_cert,
                options.require_can_land_lens,
            )?;

            let next_index = self.audit_entry_count();
            let _ = self.verify_active_format_activation_for_v2_write(next_index)?;

            let ket_dir = self.store_root.join(".ket");
            let sealed_opt = open_optional_audit_log_pack(&ket_dir)
                .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e))?;

            for node in candidate_repo.graph.nodes.values() {
                self.object_store
                    .put_node_blob_locked(node)
                    .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e))?;
            }

            let prev_hash = self.audit_tip_hash();
            let audit_entry =
                AuditLogEntry::from_signed_change_set(next_index, prev_hash, signed.clone())?;
            let entry_hash = audit_entry.entry_hash().to_string();

            let old_repo = self.repo.clone();
            let old_track_state = self.tracks.export_persisted_state();
            let old_finality = self.finality.clone();
            let old_metrics = self.metrics.clone();
            let old_narrative = self.narrative.clone();
            let old_goals = self.goals.clone();
            let old_journal = self.proposal_journal.clone();
            let old_mixed = self.mixed_audit_entries.clone();
            let old_mixed_sealed = self.mixed_sealed_len;
            let old_index = self.change_set_index.clone();
            let old_counter = self.patch_counter;

            if self.mixed_audit_entries.is_empty() && !self.log.entries.is_empty() {
                let v1_slice = self.log.entries.try_as_slice().map_err(|e| {
                    ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e)
                })?;
                self.mixed_audit_entries = v1_slice
                    .iter()
                    .cloned()
                    .map(AuditLogEntry::V1)
                    .collect();
                self.mixed_sealed_len = self.log.sealed_len();
            }

            let relink_registry = &self.registry;
            let relink_step = |graph: &mut SemanticGraph, patch: &CausalPatch| {
                let touched = ket_lang::collect_touched_node_ids(std::slice::from_ref(patch));
                relink_registry
                    .relink_incremental(graph, &touched)
                    .map(|_| ())
            };
            let settle_reason = if self.tests.has_any_landing_probes(Some(&target_track)) {
                "All required checks and behavioral probes passed before change-set publication"
            } else {
                "All required checks passed before change-set publication"
            };

            let mut track_land_err = None;
            for patch in &member_patches {
                self.tracks.record_patch(patch.clone());
                if let Err(err) = self.tracks.land_in_track_with(
                    &target_track,
                    patch.clone(),
                    relink_step,
                ) {
                    track_land_err = Some(err);
                    break;
                }
            }
            if let Some(err) = track_land_err {
                self.repo = old_repo;
                self.tracks.restore_persisted_state(old_track_state);
                self.finality = old_finality;
                self.metrics = old_metrics;
                self.narrative = old_narrative;
                self.goals = old_goals;
                self.mixed_audit_entries = old_mixed;
                self.mixed_sealed_len = old_mixed_sealed;
                self.change_set_index = old_index;
                self.patch_counter = old_counter;
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::ConstraintViolation,
                    format!("Failed to record change set on track '{target_track}': {err}"),
                ));
            }

            let new_frontier = candidate_repo.frontier_id();
            let new_merkle_root = candidate_repo.graph.merkle_root_hex();
            self.repo = candidate_repo;
            self.patch_counter = self
                .patch_counter
                .saturating_add(member_patches.len());
            for patch in &member_patches {
                self.finality.settle_with_reason(&patch.id, settle_reason);
                if let Some(ref gid) = patch.goal_id {
                    self.narrative.append(NarrativeEntry {
                        goal_id: gid.clone(),
                        session_id: patch.session_id().map(str::to_owned),
                        metadata: patch.metadata.clone(),
                        frontier: new_frontier.clone(),
                        actor_id: patch.author.clone(),
                        patch_id: patch.id.clone(),
                        summary: patch.intent.clone(),
                        kind: "edit_collapsed".to_owned(),
                    });
                }
                self.metrics.record("edit_collapsed", None, &patch.id);
            }
            self.metrics.record(
                "verify",
                Some(verification.timings.total_ms),
                &signed.envelope.change_set_id,
            );
            self.mixed_audit_entries.push(audit_entry);
            self.change_set_index =
                ChangeSetIndex::rebuild_from_entries(&self.mixed_audit_entries, sealed_opt.as_ref());
            self.refresh_goals();
            self.record_proposal_refreshes();
            self.reevaluate_open_proposals("landing", &member_patches);

            if let Err(err) = self.publish_locked() {
                self.repo = old_repo;
                self.tracks.restore_persisted_state(old_track_state);
                self.finality = old_finality;
                self.metrics = old_metrics;
                self.narrative = old_narrative;
                self.goals = old_goals;
                self.proposal_journal = old_journal;
                self.mixed_audit_entries = old_mixed;
                self.mixed_sealed_len = old_mixed_sealed;
                self.change_set_index = old_index;
                self.patch_counter = old_counter;
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::ConstraintViolation,
                    format!("Atomic change-set persistence failed: {err}"),
                ));
            }

            for patch in &member_patches {
                for op in &patch.mutates {
                    self.read_tracking.record(
                        &patch.author,
                        op.target_node_id().to_string(),
                        new_frontier.clone(),
                    );
                }
            }

            let finality = self.collect_member_finality(&member_patch_ids);
            self.disk_revision.set(revision(&ket_dir).ok());
            drop(lock);

            let op_id = signed
                .envelope
                .header
                .metadata
                .get(ket_core::OPERATION_ID_METADATA_KEY)
                .map(String::as_str);
            self.change_set_replay_guard.record_committed_landing(
                &verified.change_set_id,
                &signed.envelope.header.author,
                op_id,
                &member_patch_ids,
            );

            let evidence = (!verification.timings.evidence.is_empty())
                .then(|| verification.timings.evidence.clone());
            return Ok(ChangeSetPublicationOutcome::Landed {
                report: PublishedChangeSetReport {
                    change_set_id: verified.change_set_id,
                    log_index: next_index,
                    entry_hash,
                    frontier: new_frontier,
                    merkle_root_hex: new_merkle_root,
                    member_patch_ids,
                    deduplicated: false,
                    attempts: attempt + 1,
                },
                goal_id,
                finality,
                verification: Some(verification),
                evidence,
            });
        }

        let latest = self.repo.frontier_id();
        Ok(ChangeSetPublicationOutcome::Contention {
            change_set_id: cs_id,
            member_patch_ids,
            goal_id,
            contention: CommitContention {
                attempts: max_attempts,
                retries_exhausted: options.retry_policy.max_retries,
                initial_frontier: initial_frontier.unwrap_or_else(|| latest.clone()),
                latest_frontier: latest,
                reason: last_contention
                    .unwrap_or_else(|| "Change-set publish failed after retries".to_owned()),
            },
        })
    }
}

/// Prepared detached v2 change-set landing.
///
/// Either already resolved under lock (idempotent replay, queue, conflict, or superposition)
/// or ready to execute isolated candidate verification outside `.ket/lock` and workspace mutexes.
#[derive(Debug)]
pub enum PreparedChangeSetLanding {
    Immediate(Box<ChangeSetPublicationOutcome>),
    NeedsVerification(Box<DetachedChangeSetVerifyJob>),
}

/// Immutable change-set verification job executed outside `.ket/lock` and workspace mutexes.
pub struct DetachedChangeSetVerifyJob {
    snapshot: super::SnapshotToken,
    base_merkle_root: String,
    tests_fingerprint: String,
    unsafe_unsandboxed: bool,
    sandbox_caps: super::EffectiveSandboxCaps,
    change_set_id: String,
    member_patch_ids: Vec<PatchId>,
    goal_id: Option<String>,
    target_track: String,
    live_frontier_before: FrontierId,
    candidate_repo: ket_core::KetRepo,
    witnesses: Vec<ket_core::Witness>,
    member_patches: Vec<CausalPatch>,
    verifier: super::DetachedVerifier,
}

impl std::fmt::Debug for DetachedChangeSetVerifyJob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DetachedChangeSetVerifyJob")
            .field("change_set_id", &self.change_set_id)
            .field("target_track", &self.target_track)
            .field("live_frontier_before", &self.live_frontier_before)
            .finish_non_exhaustive()
    }
}

/// Result of detached change-set verification ready for lock-protected revalidation and commit.
#[derive(Debug)]
pub struct PreverifiedChangeSet {
    pub snapshot: super::SnapshotToken,
    pub base_merkle_root: String,
    pub tests_fingerprint: String,
    pub unsafe_unsandboxed: bool,
    pub sandbox_caps: super::EffectiveSandboxCaps,
    pub change_set_id: String,
    pub member_patch_ids: Vec<PatchId>,
    pub goal_id: Option<String>,
    pub target_track: String,
    pub live_frontier_before: FrontierId,
    candidate_repo: ket_core::KetRepo,
    member_patches: Vec<CausalPatch>,
    pub verification: VerificationResult,
}

impl DetachedChangeSetVerifyJob {
    /// Attach a cooperative cancellation flag to this detached change-set verification job.
    pub fn with_cancel(mut self, cancel: ket_lang::CancelFlag) -> Self {
        self.verifier.cancel = Some(cancel);
        self
    }

    /// Run isolated candidate verification outside `.ket/lock` and workspace mutexes.
    pub fn execute(self) -> PreverifiedChangeSet {
        let verification = self.verifier.verify_for_track(
            &self.candidate_repo,
            &self.candidate_repo.graph,
            &self.witnesses,
            &self.member_patches,
            Some(&self.target_track),
        );
        PreverifiedChangeSet {
            snapshot: self.snapshot,
            base_merkle_root: self.base_merkle_root,
            tests_fingerprint: self.tests_fingerprint,
            unsafe_unsandboxed: self.unsafe_unsandboxed,
            sandbox_caps: self.sandbox_caps,
            change_set_id: self.change_set_id,
            member_patch_ids: self.member_patch_ids,
            goal_id: self.goal_id,
            target_track: self.target_track,
            live_frontier_before: self.live_frontier_before,
            candidate_repo: self.candidate_repo,
            member_patches: self.member_patches,
            verification,
        }
    }
}

impl KetWorkspaceServer {
    /// Prepare a signed v2 change set under brief `.ket/lock` so slow candidate verification
    /// can execute outside both `.ket/lock` and daemon/service workspace mutexes.
    ///
    /// Preserves the production v2 write gate: fails closed with [`ChangeSetErrorCode::WriteGated`]
    /// unless an active signed [`FormatActivationRecord`] (`minWriteProtocolVersion >= 2`) is present.
    pub fn prepare_speculative_change_set_for_publication(
        &mut self,
        signed: &SignedChangeSet,
        options: &ChangeSetPublicationOptions<'_>,
    ) -> Result<PreparedChangeSetLanding, ChangeSetError> {
        let gate = if self.change_set_publication_active() {
            ChangeSetWriteGate::with_writes_enabled(true)
        } else {
            self.change_set_write_gate()
        };
        gate.require_writes_enabled()?;
        if self.read_only {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::PolicyViolation,
                "Workspace opened read-only; cannot publish change set",
            ));
        }
        self.ensure_legacy_tentative_resolved_before_land()
            .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e))?;

        let cs_id = signed.envelope.change_set_id.clone();
        let member_patch_ids: Vec<PatchId> =
            signed.members.iter().map(|m| m.patch_id.clone()).collect();
        let goal_id = signed.envelope.header.goal_id.clone();
        let target_track = options
            .verify
            .expected_target_track
            .unwrap_or(&signed.envelope.header.authorization_context.target_track)
            .to_string();
        let solve_mode = signed.envelope.header.authorization_context.solve_mode.clone();
        let base_frontier = signed.envelope.header.base_frontier.clone();

        let pre_lock = self.lock_current().map_err(|e| {
            ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e)
        })?;
        let _ = self.verify_active_format_activation_for_v2_write(self.audit_entry_count())?;
        if let Some(dedup) = self.check_committed_idempotency(
            signed,
            &options.verify,
            Some(&self.change_set_verification_cache),
        )? {
            let finality = self.collect_member_finality(&dedup.member_patch_ids);
            drop(pre_lock);
            return Ok(PreparedChangeSetLanding::Immediate(Box::new(
                ChangeSetPublicationOutcome::Landed {
                    report: PublishedChangeSetReport {
                        attempts: 1,
                        ..dedup
                    },
                    goal_id,
                    finality,
                    verification: None,
                    evidence: None,
                },
            )));
        }
        if let Some(non_committed) =
            self.check_non_committed_idempotency(signed, &options.verify)?
        {
            drop(pre_lock);
            return Ok(PreparedChangeSetLanding::Immediate(Box::new(non_committed)));
        }
        let _ = self.verify_change_set_for_landing(
            signed,
            &options.verify,
            &self.change_set_replay_guard,
            Some(&self.change_set_verification_cache),
        )?;
        self.verify_workspace_member_policies(
            signed,
            &target_track,
            options.verify.author_cert,
            options.require_can_land_lens,
        )?;
        let member_patches: Vec<CausalPatch> = signed
            .members
            .iter()
            .map(MemberPatchPayload::to_causal_patch)
            .collect();
        if solve_mode == "queue" {
            self.pending_change_sets
                .insert(cs_id.clone(), signed.clone());
            self.patch_counter = self.patch_counter.saturating_add(member_patches.len());
            if let Err(err) = self.publish_locked() {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::ConstraintViolation,
                    format!("Failed to persist queued change set: {err}"),
                ));
            }
            let frontier = self.repo.frontier_id();
            drop(pre_lock);
            return Ok(PreparedChangeSetLanding::Immediate(Box::new(
                ChangeSetPublicationOutcome::Queued {
                    change_set_id: cs_id,
                    member_patch_ids,
                    goal_id,
                    frontier,
                    deduplicated: false,
                },
            )));
        }
        let Some(base_idx) = parse_frontier_number(&base_frontier) else {
            drop(pre_lock);
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::MemberBaseFrontierMismatch,
                format!("Invalid baseFrontier '{base_frontier}'"),
            ));
        };
        if base_idx > self.repo.frontier_index {
            drop(pre_lock);
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::MemberBaseFrontierMismatch,
                format!(
                    "baseFrontier '{base_frontier}' is ahead of live frontier '{}'",
                    self.repo.frontier_id()
                ),
            ));
        }
        let _ = self.ensure_frontier_snapshot(&base_frontier).map_err(|e| {
            ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e)
        })?;
        let Some(snapshot) = self.snapshot_token() else {
            drop(pre_lock);
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                "Failed to capture workspace snapshot token for detached change-set verification",
            ));
        };
        let base_merkle_root = self.repo.graph.merkle_root_hex();
        let tests_fingerprint = super::candidate::tests_policy_fingerprint(&self.tests);
        let unsafe_unsandboxed = self.unsafe_unsandboxed_witnesses;
        let sandbox_caps = self.sandbox_caps;
        let live_frontier_before = self.repo.frontier_id();
        let base_repo_snapshot = self.repo.clone();
        let mut speculative_repo = self.clone_speculative_repo_without_stale_pending();
        if let Some(bg) = self.repo.graph_at_frontier(&base_frontier) {
            speculative_repo
                .frontier_snapshots
                .entry(base_frontier.clone())
                .or_insert_with(|| bg.clone());
        }
        let mut verifier = self
            .detached_verifier("repo", None, None)
            .with_bypass_cache(options.bypass_verification_cache)
            .with_lens_patch_certs(&member_patches, options.verify.author_cert, &target_track);
        verifier.injected_secrets.clear();
        drop(pre_lock);

        for patch in &member_patches {
            speculative_repo.submit_patch(patch.clone());
        }
        let conflict_report = speculative_repo.solve_with_context(Some(&|_, _, _, _| {
            VerificationResult {
                ok: true,
                type_errors: Vec::new(),
                witness_results: Vec::new(),
                timings: VerificationTimings::default(),
                sandbox: None,
            }
        }));
        let mut structural_conflicts: Vec<StructuralConflict> = Vec::new();
        let mut causal_conflicts: Vec<CausalConflict> = Vec::new();
        let mut member_superpositions: Vec<SuperpositionNode> = Vec::new();
        for comp in &conflict_report.components {
            if !comp
                .patch_ids
                .iter()
                .any(|pid| member_patch_ids.contains(pid))
            {
                continue;
            }
            structural_conflicts.extend(comp.structural_conflicts.iter().cloned());
            causal_conflicts.extend(comp.causal_conflicts.iter().cloned());
            member_superpositions.extend(comp.superpositions.iter().cloned());
        }
        if !structural_conflicts.is_empty() {
            return Ok(PreparedChangeSetLanding::Immediate(Box::new(
                ChangeSetPublicationOutcome::StructuralConflict {
                    change_set_id: cs_id,
                    member_patch_ids,
                    goal_id,
                    frontier: live_frontier_before,
                    structural_conflicts,
                },
            )));
        }
        if !causal_conflicts.is_empty() {
            return Ok(PreparedChangeSetLanding::Immediate(Box::new(
                ChangeSetPublicationOutcome::CausalConflict {
                    change_set_id: cs_id,
                    member_patch_ids,
                    goal_id,
                    frontier: live_frontier_before,
                    causal_conflicts,
                },
            )));
        }
        if !member_superpositions.is_empty()
            || conflict_report.advanced_patch_ids.len() != member_patches.len()
        {
            let outcome = self.land_signed_change_set_for_publication(signed, options)?;
            return Ok(PreparedChangeSetLanding::Immediate(Box::new(outcome)));
        }

        let mut candidate_repo = base_repo_snapshot;
        let mut resolved_sup_nodes = BTreeSet::new();
        for patch in &member_patches {
            for op in &patch.mutates {
                if let GraphOp::ResolveSuperposition { node_id, .. } = op {
                    resolved_sup_nodes.insert(node_id.clone());
                }
            }
        }
        if !resolved_sup_nodes.is_empty() {
            candidate_repo
                .active_superpositions
                .retain(|s| !resolved_sup_nodes.contains(&s.node_id));
        }
        replay_frontier_batch_on_repo(&self.registry, &mut candidate_repo, &member_patches)
            .map_err(|e| {
                ChangeSetError::new(
                    ChangeSetErrorCode::ConstraintViolation,
                    format!("Candidate replay failed: {e}"),
                )
            })?;
        let tip_ids = candidate_repo.tip_patch_ids_at(&candidate_repo.frontier_id());
        let stale_conflicts = candidate_repo
            .graph
            .collect_stale_assumption_conflicts(&tip_ids);
        if !stale_conflicts.is_empty() {
            return Ok(PreparedChangeSetLanding::Immediate(Box::new(
                ChangeSetPublicationOutcome::CausalConflict {
                    change_set_id: cs_id,
                    member_patch_ids,
                    goal_id,
                    frontier: live_frontier_before,
                    causal_conflicts: stale_conflicts,
                },
            )));
        }
        let removed_witness_ids: BTreeSet<&str> = member_patches
            .iter()
            .flat_map(|p| p.removed_witnesses.iter().map(String::as_str))
            .collect();
        let mut witnesses: Vec<ket_core::Witness> = candidate_repo
            .registered_witnesses
            .iter()
            .filter(|w| !removed_witness_ids.contains(w.id.as_str()))
            .cloned()
            .collect();
        for patch in &member_patches {
            for w in &patch.witnesses {
                if !witnesses.iter().any(|existing| existing.id == w.id) {
                    witnesses.push(w.clone());
                }
            }
        }

        Ok(PreparedChangeSetLanding::NeedsVerification(Box::new(
            DetachedChangeSetVerifyJob {
                snapshot,
                base_merkle_root,
                tests_fingerprint,
                unsafe_unsandboxed,
                sandbox_caps,
                change_set_id: cs_id,
                member_patch_ids,
                goal_id,
                target_track,
                live_frontier_before,
                candidate_repo,
                witnesses,
                member_patches,
                verifier,
            },
        )))
    }

    /// Revalidate `preverified` under `.ket/lock` (including production v2 write gate, active
    /// `FormatActivationRecord`, live authority, snapshot, and verification policy) and commit
    /// atomically as `LogEntryV2`. Returns `Ok(None)` if workspace state or policy changed during
    /// detached verification so the caller never advances the frontier using stale evidence.
    pub fn commit_preverified_change_set_for_publication(
        &mut self,
        signed: &SignedChangeSet,
        options: &ChangeSetPublicationOptions<'_>,
        preverified: PreverifiedChangeSet,
    ) -> Result<Option<ChangeSetPublicationOutcome>, ChangeSetError> {
        let gate = if self.change_set_publication_active() {
            ChangeSetWriteGate::with_writes_enabled(true)
        } else {
            self.change_set_write_gate()
        };
        gate.require_writes_enabled()?;

        let PreverifiedChangeSet {
            snapshot,
            base_merkle_root,
            tests_fingerprint,
            unsafe_unsandboxed,
            sandbox_caps,
            change_set_id,
            member_patch_ids,
            goal_id,
            target_track,
            live_frontier_before,
            candidate_repo,
            member_patches,
            verification,
        } = preverified;

        if !verification.ok {
            if let Some(first_patch) = member_patches.first() {
                self.record_blocked_landing(first_patch, &target_track, &verification);
            }
            let is_deps_changed = super::deps::diagnostic(&verification.type_errors).is_some();
            return Ok(Some(ChangeSetPublicationOutcome::VerificationFailed {
                change_set_id,
                member_patch_ids,
                goal_id,
                frontier: live_frontier_before,
                verification,
                is_deps_changed,
            }));
        }

        let lock = self.lock_current().map_err(|e| {
            ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e)
        })?;
        let _ = self.verify_active_format_activation_for_v2_write(self.audit_entry_count())?;
        if let Some(dedup) = self.check_committed_idempotency(
            signed,
            &options.verify,
            Some(&self.change_set_verification_cache),
        )? {
            let finality = self.collect_member_finality(&dedup.member_patch_ids);
            drop(lock);
            return Ok(Some(ChangeSetPublicationOutcome::Landed {
                report: PublishedChangeSetReport {
                    attempts: 1,
                    ..dedup
                },
                goal_id,
                finality,
                verification: None,
                evidence: None,
            }));
        }

        let snapshot_matches = self.matches_snapshot_token(&snapshot)
            && self.repo.graph.merkle_root_hex() == base_merkle_root
            && super::candidate::tests_policy_fingerprint(&self.tests) == tests_fingerprint
            && self.unsafe_unsandboxed_witnesses == unsafe_unsandboxed
            && self.sandbox_caps == sandbox_caps;
        if !snapshot_matches {
            drop(lock);
            return Ok(None);
        }

        let unresolved_legacy = self.unresolved_legacy_tentative_ids();
        if !unresolved_legacy.is_empty() {
            drop(lock);
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                format!(
                    "Cannot advance authoritative frontier while legacy tentative patch(es) remain unresolved ({})",
                    unresolved_legacy.join(", ")
                ),
            ));
        }

        let verified = self.verify_change_set_for_landing(
            signed,
            &options.verify,
            &self.change_set_replay_guard,
            Some(&self.change_set_verification_cache),
        )?;
        self.verify_workspace_member_policies(
            signed,
            &target_track,
            options.verify.author_cert,
            options.require_can_land_lens,
        )?;

        let next_index = self.audit_entry_count();
        let _ = self.verify_active_format_activation_for_v2_write(next_index)?;

        let ket_dir = self.store_root.join(".ket");
        let sealed_opt = open_optional_audit_log_pack(&ket_dir)
            .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e))?;

        for node in candidate_repo.graph.nodes.values() {
            self.object_store
                .put_node_blob_locked(node)
                .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e))?;
        }

        let prev_hash = self.audit_tip_hash();
        let audit_entry =
            AuditLogEntry::from_signed_change_set(next_index, prev_hash, signed.clone())?;
        let entry_hash = audit_entry.entry_hash().to_string();

        let old_repo = self.repo.clone();
        let old_track_state = self.tracks.export_persisted_state();
        let old_finality = self.finality.clone();
        let old_metrics = self.metrics.clone();
        let old_narrative = self.narrative.clone();
        let old_goals = self.goals.clone();
        let old_mixed = self.mixed_audit_entries.clone();
        let old_mixed_sealed = self.mixed_sealed_len;
        let old_index = self.change_set_index.clone();
        let old_counter = self.patch_counter;

        if self.mixed_audit_entries.is_empty() && !self.log.entries.is_empty() {
            let v1_slice = self.log.entries.try_as_slice().map_err(|e| {
                ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e)
            })?;
            self.mixed_audit_entries = v1_slice
                .iter()
                .cloned()
                .map(AuditLogEntry::V1)
                .collect();
            self.mixed_sealed_len = self.log.sealed_len();
        }

        let relink_registry = &self.registry;
        let relink_step = |graph: &mut SemanticGraph, patch: &CausalPatch| {
            let touched = ket_lang::collect_touched_node_ids(std::slice::from_ref(patch));
            relink_registry
                .relink_incremental(graph, &touched)
                .map(|_| ())
        };
        let settle_reason = if self.tests.has_any_landing_probes(Some(&target_track)) {
            "All required checks and behavioral probes passed before change-set publication"
        } else {
            "All required checks passed before change-set publication"
        };

        let mut track_land_err = None;
        for patch in &member_patches {
            self.tracks.record_patch(patch.clone());
            if let Err(err) =
                self.tracks
                    .land_in_track_with(&target_track, patch.clone(), relink_step)
            {
                track_land_err = Some(err);
                break;
            }
        }
        if let Some(err) = track_land_err {
            self.repo = old_repo;
            self.tracks.restore_persisted_state(old_track_state);
            self.finality = old_finality;
            self.metrics = old_metrics;
            self.narrative = old_narrative;
            self.goals = old_goals;
            self.mixed_audit_entries = old_mixed;
            self.mixed_sealed_len = old_mixed_sealed;
            self.change_set_index = old_index;
            self.patch_counter = old_counter;
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                format!("Failed to record change set on track '{target_track}': {err}"),
            ));
        }

        let new_frontier = candidate_repo.frontier_id();
        let new_merkle_root = candidate_repo.graph.merkle_root_hex();
        self.repo = candidate_repo;
        self.patch_counter = self.patch_counter.saturating_add(member_patches.len());
        for patch in &member_patches {
            self.finality.settle_with_reason(&patch.id, settle_reason);
            if let Some(ref gid) = patch.goal_id {
                self.narrative.append(NarrativeEntry {
                    goal_id: gid.clone(),
                    session_id: patch.session_id().map(str::to_owned),
                    metadata: patch.metadata.clone(),
                    frontier: new_frontier.clone(),
                    actor_id: patch.author.clone(),
                    patch_id: patch.id.clone(),
                    summary: patch.intent.clone(),
                    kind: "edit_collapsed".to_owned(),
                });
            }
            self.metrics.record("edit_collapsed", None, &patch.id);
        }
        self.metrics.record(
            "verify",
            Some(verification.timings.total_ms),
            &signed.envelope.change_set_id,
        );
        self.mixed_audit_entries.push(audit_entry);
        self.change_set_index =
            ChangeSetIndex::rebuild_from_entries(&self.mixed_audit_entries, sealed_opt.as_ref());
        self.refresh_goals();

        if let Err(err) = self.publish_locked() {
            self.repo = old_repo;
            self.tracks.restore_persisted_state(old_track_state);
            self.finality = old_finality;
            self.metrics = old_metrics;
            self.narrative = old_narrative;
            self.goals = old_goals;
            self.mixed_audit_entries = old_mixed;
            self.mixed_sealed_len = old_mixed_sealed;
            self.change_set_index = old_index;
            self.patch_counter = old_counter;
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                format!("Atomic change-set persistence failed: {err}"),
            ));
        }

        for patch in &member_patches {
            for op in &patch.mutates {
                self.read_tracking.record(
                    &patch.author,
                    op.target_node_id().to_string(),
                    new_frontier.clone(),
                );
            }
        }

        let finality = self.collect_member_finality(&member_patch_ids);
        self.disk_revision.set(revision(&ket_dir).ok());
        drop(lock);

        let op_id = signed
            .envelope
            .header
            .metadata
            .get(ket_core::OPERATION_ID_METADATA_KEY)
            .map(String::as_str);
        self.change_set_replay_guard.record_committed_landing(
            &verified.change_set_id,
            &signed.envelope.header.author,
            op_id,
            &member_patch_ids,
        );

        let evidence = (!verification.timings.evidence.is_empty())
            .then(|| verification.timings.evidence.clone());
        Ok(Some(ChangeSetPublicationOutcome::Landed {
            report: PublishedChangeSetReport {
                change_set_id: verified.change_set_id,
                log_index: next_index,
                entry_hash,
                frontier: new_frontier,
                merkle_root_hex: new_merkle_root,
                member_patch_ids,
                deduplicated: false,
                attempts: 1,
            },
            goal_id,
            finality,
            verification: Some(verification),
            evidence,
        }))
    }

    /// Solve all queued single-author [`SignedChangeSet`]s individually (never combining
    /// distinct authors or unrelated tasks into one change set), publishing each verified
    /// change set atomically as its own `LogEntryV2` (`#391`).
    pub fn solve_queued_change_sets(
        &mut self,
        cosigner_certs: &BTreeMap<ActorId, ShortLivedCert>,
    ) -> Result<Vec<ChangeSetPublicationOutcome>, ChangeSetError> {
        let queued: Vec<(String, SignedChangeSet)> = self
            .pending_change_sets
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let mut outcomes = Vec::with_capacity(queued.len());
        for (cs_id, signed) in queued {
            self.pending_change_sets.remove(&cs_id);
            let member_ids: BTreeSet<&str> =
                signed.members.iter().map(|m| m.patch_id.as_str()).collect();
            self.repo
                .pending_patches
                .retain(|p| !member_ids.contains(p.id.as_str()));

            let author_cert = signed
                .envelope
                .header
                .authorization_context
                .cert_id
                .as_deref()
                .and_then(|cid| self.access.issued_certs.get(cid))
                .cloned();
            let mut opts = ChangeSetPublicationOptions::new(cosigner_certs);
            opts.verify.author_cert = author_cert.as_ref();
            opts.verify.expected_target_track =
                Some(&signed.envelope.header.authorization_context.target_track);
            let outcome = self.land_queued_change_set_individually(&signed, &opts)?;
            outcomes.push(outcome);
        }
        Ok(outcomes)
    }

    fn land_queued_change_set_individually(
        &mut self,
        signed: &SignedChangeSet,
        options: &ChangeSetPublicationOptions<'_>,
    ) -> Result<ChangeSetPublicationOutcome, ChangeSetError> {
        let mut effective = signed.clone();
        let gate = if self.change_set_publication_active() {
            ChangeSetWriteGate::with_writes_enabled(true)
        } else {
            self.change_set_write_gate()
        };
        let pub_opts = WorkspaceChangeSetPublishOptions {
            verify: options.verify.clone(),
            retry_policy: options.retry_policy,
            bypass_verification_cache: options.bypass_verification_cache,
        };
        let replay_guard = std::mem::take(&mut self.change_set_replay_guard);
        let res = self.publish_signed_change_set_with_gate(
            gate,
            &effective,
            &pub_opts,
            &replay_guard,
            None,
        );
        self.change_set_replay_guard = replay_guard;
        let report = res?;
        let finality = self.collect_member_finality(&report.member_patch_ids);
        let goal_id = effective.envelope.header.goal_id.take();
        Ok(ChangeSetPublicationOutcome::Landed {
            report,
            goal_id,
            finality,
            verification: None,
            evidence: None,
        })
    }

    /// Derive the normative `ket-change-set-v1` [`RepositoryBinding`] for this workspace.
    pub fn repository_binding(&self) -> Result<RepositoryBinding, ChangeSetError> {
        RepositoryBinding::from_genesis_root(self.genesis_graph.merkle_root_hex())
    }

    fn build_member_verification_contexts(
        &self,
        signed: &SignedChangeSet,
    ) -> Result<Vec<MemberVerificationContext>, ChangeSetError> {
        let historical_graph = self
            .load_frontier_snapshot_readonly(&signed.envelope.header.base_frontier)
            .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e))?;
        Ok(signed
            .members
            .iter()
            .map(|member| {
                let patch = member.to_causal_patch();
                let mut modules = BTreeSet::new();
                for op in &member.mutates {
                    match op {
                        GraphOp::AddNode { node } => {
                            modules.insert(node.module.to_string());
                        }
                        GraphOp::MoveNode {
                            node_id,
                            target_module,
                            ..
                        } => {
                            if let Some(existing) =
                                historical_graph.as_ref().and_then(|g| g.get_node(node_id))
                            {
                                modules.insert(existing.module.to_string());
                            }
                            if let Some(existing) = self.repo.graph.get_node(node_id) {
                                modules.insert(existing.module.to_string());
                            }
                            modules.insert(target_module.clone());
                        }
                        _ => {
                            let target_id = op.target_node_id();
                            if let Some(existing) =
                                historical_graph.as_ref().and_then(|g| g.get_node(target_id))
                            {
                                modules.insert(existing.module.to_string());
                            }
                            if let Some(existing) = self.repo.graph.get_node(target_id) {
                                modules.insert(existing.module.to_string());
                            }
                        }
                    }
                }
                MemberVerificationContext {
                    touched_modules: modules.into_iter().collect(),
                    touched_witness_targets: self.patch_touched_witness_targets(&patch),
                }
            })
            .collect())
    }

    fn verify_change_set_inner(
        &self,
        signed: &SignedChangeSet,
        options: &WorkspaceChangeSetVerifyOptions<'_>,
        replay_guard: &ChangeSetReplayGuard,
        cache: Option<&BoundedChangeSetVerificationCache>,
        reject_committed_patches: bool,
    ) -> Result<VerifiedChangeSet, ChangeSetError> {
        let expected_repository = self.repository_binding()?;
        let target_track = options
            .expected_target_track
            .unwrap_or(&signed.envelope.header.authorization_context.target_track);
        let Some(track) = self.tracks.tracks.get(target_track) else {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                format!("Unknown target track '{target_track}'"),
            ));
        };

        if reject_committed_patches {
            for member in &signed.members {
                if self.has_committed_patch(&member.patch_id) {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::DuplicatePatchId,
                        format!(
                            "Member patchId '{}' already exists in committed workspace history",
                            member.patch_id
                        ),
                    ));
                }
            }
        }

        let member_contexts = self.build_member_verification_contexts(signed)?;
        let revoked_actors: BTreeSet<ActorId> = self.access.revoked_actors.keys().cloned().collect();
        let extra_protected = self.protected_spec_patterns();
        let now_unix = options.now_unix.unwrap_or_else(unix_now_secs);

        let authority = LiveAuthorityContext {
            keys: &self.keys,
            policies: &self.policies,
            trusted_cas: &self.trusted_cas,
            revoked_actors: &revoked_actors,
            revoked_cert_ids: &self.revoked_cert_ids,
            active_certs: &self.access.active_certs,
            issued_certs: &self.access.issued_certs,
            signed_crls: &self.signed_crls,
            require_approval_actors: &self.access.require_approval,
            track_requires_approval: track.require_approval,
            extra_protected_patterns: &extra_protected,
            expected_policy_context_digest_sha512: options.expected_policy_context_digest_sha512,
            repo_name: options.repo_name,
            now_unix,
        };

        let verify_opts = VerificationOptions {
            expected_repository: &expected_repository,
            expected_target_track: options.expected_target_track,
            expected_base_frontier: options.expected_base_frontier,
            require_pre_publication_verified: options.require_pre_publication_verified,
            author_cert: options.author_cert,
            cosigner_certs: options.cosigner_certs,
            member_contexts: &member_contexts,
            expected_candidate_binding: options.expected_candidate_binding,
            replay_policy: options.replay_policy,
        };

        verify_change_set_for_landing(signed, &verify_opts, &authority, replay_guard, cache)
    }

    /// Verify a signed change set against this workspace's live authority, tracks, revocations,
    /// CRLs, per-member capability policies, committed patch history, and replay guard.
    ///
    /// Even on a verification cache hit, every live authority, policy, revocation, CRL,
    /// certificate, candidate binding, Merkle root, and replay check runs in full.
    pub fn verify_change_set_for_landing(
        &self,
        signed: &SignedChangeSet,
        options: &WorkspaceChangeSetVerifyOptions<'_>,
        replay_guard: &ChangeSetReplayGuard,
        cache: Option<&BoundedChangeSetVerificationCache>,
    ) -> Result<VerifiedChangeSet, ChangeSetError> {
        self.verify_change_set_inner(signed, options, replay_guard, cache, true)
    }

    fn verify_change_set_without_readmission(
        &self,
        signed: &SignedChangeSet,
        options: &WorkspaceChangeSetVerifyOptions<'_>,
        cache: Option<&BoundedChangeSetVerificationCache>,
    ) -> Result<VerifiedChangeSet, ChangeSetError> {
        let ephemeral_guard = ChangeSetReplayGuard::default();
        self.verify_change_set_inner(signed, options, &ephemeral_guard, cache, false)
    }

    pub(crate) fn verify_active_format_activation_for_v2_write(
        &self,
        next_index: usize,
    ) -> Result<&FormatActivationRecord, ChangeSetError> {
        let Some(act) = self.format_activation.as_ref() else {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ProtocolDowngradeForbidden,
                "Signed FormatActivationRecord is required before publishing ket-change-set-v1 entries",
            ));
        };
        let expected_repo = self.repository_binding()?;
        verify_format_activation_record(act, &expected_repo, &self.keys, None)?;
        let act_idx = act.payload.activation_log_index as usize;
        if act_idx > next_index {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ProtocolDowngradeForbidden,
                format!(
                    "FormatActivationRecord activationLogIndex {act_idx} exceeds next audit log index {next_index}"
                ),
            ));
        }
        let expected_prev = if act_idx == 0 {
            PatchLogStore::genesis_hash()
        } else {
            let entries = self.audit_entries().map_err(|e| {
                ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e)
            })?;
            entries
                .get(act_idx - 1)
                .ok_or_else(|| {
                    ChangeSetError::new(
                        ChangeSetErrorCode::ProtocolDowngradeForbidden,
                        format!(
                            "Audit entry {} required by FormatActivationRecord is missing",
                            act_idx - 1
                        ),
                    )
                })?
                .entry_hash()
                .to_string()
        };
        if act.payload.prev_tip_hash_sha512 != expected_prev {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ProtocolDowngradeForbidden,
                format!(
                    "FormatActivationRecord prevTipHashSha512 disagrees with audit chain boundary at index {act_idx}"
                ),
            ));
        }
        verify_downgrade_guard(
            act.payload.activation_log_index,
            act.payload.min_write_protocol_version,
            next_index as u64,
            2,
        )?;
        Ok(act)
    }

    pub(super) fn check_committed_idempotency_public(
        &self,
        signed: &SignedChangeSet,
        options: &ChangeSetPublicationOptions<'_>,
    ) -> Result<Option<PublishedChangeSetReport>, ChangeSetError> {
        self.check_committed_idempotency(
            signed,
            &options.verify,
            Some(&self.change_set_verification_cache),
        )
    }

    fn check_committed_idempotency(
        &self,
        signed: &SignedChangeSet,
        options: &WorkspaceChangeSetVerifyOptions<'_>,
        cache: Option<&BoundedChangeSetVerificationCache>,
    ) -> Result<Option<PublishedChangeSetReport>, ChangeSetError> {
        let cs_id = &signed.envelope.change_set_id;
        let author = &signed.envelope.header.author;
        let op_id = signed
            .envelope
            .header
            .metadata
            .get(ket_core::OPERATION_ID_METADATA_KEY)
            .map(String::as_str);

        if let Some(op_id) = op_id {
            if let Some(loc) = self.change_set_index.find_by_operation_id(author, op_id) {
                if loc.change_set_id != *cs_id {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::ReplayRejected,
                        format!(
                            "Conflicting reuse of ket.operationId '{op_id}' for actor '{author}' (already committed as '{}')",
                            loc.change_set_id
                        ),
                    ));
                }
            }
        }

        let committed_entry = self
            .lookup_change_set(cs_id)
            .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e))?;

        if let Some(existing_entry) = committed_entry {
            if options.replay_policy != ReplayPolicy::AllowIdempotentSameChangeSet {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::ReplayRejected,
                    format!("Change set '{cs_id}' is already committed"),
                ));
            }
            let AuditLogEntry::V2(existing_v2) = &existing_entry else {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::ReplayRejected,
                    format!(
                        "Committed audit entry for '{cs_id}' is not an intact full v2 change set"
                    ),
                ));
            };

            let _ = self.verify_change_set_without_readmission(signed, options, cache)?;

            if existing_v2.envelope != signed.envelope || existing_v2.members != signed.members {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::ReplayRejected,
                    format!(
                        "Submitted change set '{cs_id}' disagrees with committed envelope or member payloads"
                    ),
                ));
            }

            let committed_body = LogEntryV2Body {
                envelope: existing_v2.envelope.clone(),
                index: existing_v2.index,
                members: existing_v2.members.clone(),
            };
            let recomputed_hash = log_entry_v2_hash(&existing_v2.prev_hash, &committed_body)?;
            if recomputed_hash != existing_v2.entry_hash {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::ConstraintViolation,
                    format!("Committed audit entry hash for '{cs_id}' is corrupted"),
                ));
            }

            let member_patch_ids: Vec<PatchId> = existing_v2
                .members
                .iter()
                .map(|m| m.patch_id.clone())
                .collect();
            for pid in &member_patch_ids {
                if self.excised_patch_ids.contains(pid)
                    || self
                        .finality
                        .records
                        .get(pid)
                        .is_none_or(|r| r.state != ket_core::FinalityState::Settled)
                {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::ConstraintViolation,
                        format!(
                            "Committed change set '{cs_id}' member '{pid}' is no longer settled"
                        ),
                    ));
                }
            }

            let mut matching_frontiers: Vec<String> = self
                .repo
                .frontier_tips
                .iter()
                .filter(|(_, tips)| {
                    !member_patch_ids.is_empty()
                        && tips.len() == member_patch_ids.len()
                        && member_patch_ids.iter().all(|pid| tips.contains(pid))
                })
                .map(|(f, _)| f.clone())
                .collect();
            matching_frontiers.sort();
            if matching_frontiers.len() != 1 {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::ConstraintViolation,
                    format!(
                        "Original committed frontier for change set '{cs_id}' is missing or ambiguous (matched {})",
                        matching_frontiers.len()
                    ),
                ));
            }
            let frontier = matching_frontiers.remove(0);

            let historical_graph = self
                .load_frontier_snapshot_readonly(&frontier)
                .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e))?
                .ok_or_else(|| {
                    ChangeSetError::new(
                        ChangeSetErrorCode::ConstraintViolation,
                        format!(
                            "Original historical frontier '{frontier}' for change set '{cs_id}' is missing or cannot be reconstructed"
                        ),
                    )
                })?;
            let merkle_root_hex = historical_graph.merkle_root_hex();

            let mut checkpoints_to_verify = vec![frontier.as_str()];
            if frontier == self.repo.frontier_id() {
                checkpoints_to_verify.push("latest");
            }
            for cp_label in checkpoints_to_verify {
                if let Some(cp) = self
                    .object_store
                    .load_named_checkpoint(cp_label)
                    .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e))?
                {
                    if cp.frontier_id != frontier || cp.merkle_root_hex != merkle_root_hex {
                        return Err(ChangeSetError::new(
                            ChangeSetErrorCode::ConstraintViolation,
                            format!(
                                "Persisted checkpoint '{cp_label}' root for historical frontier '{frontier}' disagrees with authenticated replay"
                            ),
                        ));
                    }
                    let hydrated = self.object_store.hydrate_graph(&cp).map_err(|e| {
                        ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e)
                    })?;
                    if hydrated.merkle_root_hex() != merkle_root_hex {
                        return Err(ChangeSetError::new(
                            ChangeSetErrorCode::ConstraintViolation,
                            format!(
                                "Hydrated checkpoint '{cp_label}' graph for historical frontier '{frontier}' disagrees with authenticated replay"
                            ),
                        ));
                    }
                }
            }

            return Ok(Some(PublishedChangeSetReport {
                change_set_id: cs_id.clone(),
                log_index: existing_v2.index,
                entry_hash: existing_v2.entry_hash.clone(),
                frontier,
                merkle_root_hex,
                member_patch_ids,
                deduplicated: true,
                attempts: 1,
            }));
        }

        if let Some(loc) = self.change_set_index.lookup_change_set(cs_id) {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                format!(
                    "Indexed changeSetId '{}' at log index {} is missing from audit log",
                    loc.change_set_id, loc.log_index
                ),
            ));
        }

        Ok(None)
    }

    fn verify_candidate_isolated_for_change_set(
        &self,
        signed: &SignedChangeSet,
        target_track: &str,
        bypass_cache: bool,
    ) -> Result<(ket_core::KetRepo, Vec<CausalPatch>, VerificationResult), ChangeSetError> {
        let base_frontier = &signed.envelope.header.base_frontier;
        let Some(base_idx) = parse_frontier_number(base_frontier) else {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::MemberBaseFrontierMismatch,
                format!("Invalid baseFrontier '{base_frontier}'"),
            ));
        };
        if base_idx > self.repo.frontier_index {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::MemberBaseFrontierMismatch,
                format!(
                    "baseFrontier '{base_frontier}' is ahead of live frontier '{}'",
                    self.repo.frontier_id()
                ),
            ));
        }

        let member_patches: Vec<CausalPatch> = signed
            .members
            .iter()
            .map(MemberPatchPayload::to_causal_patch)
            .collect();

        let touched_nodes: BTreeSet<String> = member_patches
            .iter()
            .flat_map(|p| p.mutates.iter().map(|op| op.target_node_id().to_string()))
            .collect();

        if base_idx < self.repo.frontier_index {
            let mut concurrent_nodes = BTreeSet::new();
            let all_entries = self.audit_entries().map_err(|e| {
                ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e)
            })?;
            let patch_map: BTreeMap<String, CausalPatch> = all_entries
                .into_iter()
                .flat_map(|e| e.causal_patches())
                .map(|p| (p.id.clone(), p))
                .collect();
            for step in (base_idx + 1)..=self.repo.frontier_index {
                for pid in self.repo.tip_patch_ids_at(&format!("F{step}")) {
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
                        "Concurrent modification conflict on node '{conflict_node}' since baseFrontier '{base_frontier}'"
                    ),
                ));
            }
        }

        let mut candidate_repo = self.repo.clone();
        let mut seen_batch_ids: BTreeSet<String> = BTreeSet::new();
        for patch in &member_patches {
            self.validate_patch_paths(patch).map_err(|e| {
                ChangeSetError::new(ChangeSetErrorCode::PolicyViolation, e)
            })?;
            for parent in &patch.parents {
                if !candidate_repo.dag.parents_by_patch.contains_key(parent)
                    && !seen_batch_ids.contains(parent)
                {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::NonTopologicalIntraParent,
                        format!(
                            "Member '{}' references unknown causal parent '{parent}'",
                            patch.id
                        ),
                    ));
                }
            }
            seen_batch_ids.insert(patch.id.clone());
        }

        let applied = apply_patch_set(&candidate_repo.graph, &member_patches);
        if !applied.structural_conflicts.is_empty() {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                format!(
                    "Atomic change set '{}' has {} structural conflict(s)",
                    signed.envelope.change_set_id,
                    applied.structural_conflicts.len()
                ),
            ));
        }
        if !applied.superpositions.is_empty() || !applied.causal_conflicts.is_empty() {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                format!(
                    "Atomic change set '{}' has {} superposition(s) and {} causal conflict(s)",
                    signed.envelope.change_set_id,
                    applied.superpositions.len(),
                    applied.causal_conflicts.len()
                ),
            ));
        }

        replay_frontier_batch_on_repo(&self.registry, &mut candidate_repo, &member_patches)
            .map_err(|e| {
                ChangeSetError::new(
                    ChangeSetErrorCode::ConstraintViolation,
                    format!("Candidate replay failed: {e}"),
                )
            })?;

        let tip_ids = candidate_repo.tip_patch_ids_at(&candidate_repo.frontier_id());
        let stale_conflicts = candidate_repo
            .graph
            .collect_stale_assumption_conflicts(&tip_ids);
        if !stale_conflicts.is_empty() {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                format!(
                    "Change set '{}' failed assumption checks ({} stale conflict(s))",
                    signed.envelope.change_set_id,
                    stale_conflicts.len()
                ),
            ));
        }

        let mut witnesses: Vec<ket_core::Witness> =
            candidate_repo.registered_witnesses.iter().cloned().collect();
        for patch in &member_patches {
            for w in &patch.witnesses {
                if !witnesses.iter().any(|existing| existing.id == w.id) {
                    witnesses.push(w.clone());
                }
            }
        }
        let redaction = self.redaction_snapshot();
        let verification = Checks {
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
        }
        .verify_for_track(
            &candidate_repo,
            &candidate_repo.graph,
            &witnesses,
            &member_patches,
            Some(target_track),
        );

        if !verification.ok {
            if let Some(first_patch) = member_patches.first() {
                self.record_blocked_landing(first_patch, target_track, &verification);
            }
            let detail = if verification.type_errors.is_empty() {
                verification
                    .witness_results
                    .iter()
                    .filter(|w| !w.passed)
                    .map(|w| {
                        format!(
                            "{}: {}",
                            w.witness_id,
                            w.error.as_deref().unwrap_or("failed")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("; ")
            } else {
                verification.type_errors.join("; ")
            };
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                format!(
                    "Pre-publication verification failed for '{}': {}",
                    signed.envelope.change_set_id,
                    if detail.is_empty() {
                        "required check failed".to_string()
                    } else {
                        detail
                    }
                ),
            ));
        }

        Ok((candidate_repo, member_patches, verification))
    }

    /// Publish a signed `ket-change-set-v1` change set using the default workspace write gate.
    ///
    /// Fails closed with [`ChangeSetErrorCode::WriteGated`] while default production writes
    /// remain gated on `ket-patch-v1:`.
    pub fn publish_signed_change_set(
        &mut self,
        signed: &SignedChangeSet,
        options: &WorkspaceChangeSetPublishOptions<'_>,
        replay_guard: &ChangeSetReplayGuard,
        cache: Option<&BoundedChangeSetVerificationCache>,
    ) -> Result<PublishedChangeSetReport, ChangeSetError> {
        self.publish_signed_change_set_with_gate(
            self.change_set_write_gate(),
            signed,
            options,
            replay_guard,
            cache,
        )
    }

    /// Atomically verify and durably publish a [`SignedChangeSet`] across objects, audit log,
    /// frontier, finality, tracks, checkpoints, and bidirectional indexes under an explicit
    /// [`ChangeSetWriteGate`] (`#390`, `#403`, `#405`).
    pub fn publish_signed_change_set_with_gate(
        &mut self,
        gate: ChangeSetWriteGate,
        signed: &SignedChangeSet,
        options: &WorkspaceChangeSetPublishOptions<'_>,
        replay_guard: &ChangeSetReplayGuard,
        cache: Option<&BoundedChangeSetVerificationCache>,
    ) -> Result<PublishedChangeSetReport, ChangeSetError> {
        gate.require_writes_enabled()?;
        if self.read_only {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::PolicyViolation,
                "Workspace opened read-only; cannot publish change set",
            ));
        }
        self.ensure_legacy_tentative_resolved_before_land()
            .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e))?;

        let target_track = options
            .verify
            .expected_target_track
            .unwrap_or(&signed.envelope.header.authorization_context.target_track)
            .to_string();
        let max_attempts = options.retry_policy.max_attempts();
        let mut last_contention: Option<String> = None;

        for attempt in 0..max_attempts {
            if options.verify.replay_policy == ReplayPolicy::AllowIdempotentSameChangeSet {
                let _lock = self.lock_current().map_err(|err| {
                    ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, err)
                })?;
                self.verify_active_format_activation_for_v2_write(self.audit_entry_count())?;
                if let Some(dedup) =
                    self.check_committed_idempotency(signed, &options.verify, cache)?
                {
                    return Ok(PublishedChangeSetReport {
                        attempts: attempt + 1,
                        ..dedup
                    });
                }
            } else {
                self.verify_active_format_activation_for_v2_write(self.audit_entry_count())?;
            }

            let pre_snapshot = self.snapshot_token();
            let _ = self.verify_change_set_for_landing(signed, &options.verify, replay_guard, cache)?;
            let (candidate_repo, member_patches, verification) = self
                .verify_candidate_isolated_for_change_set(
                    signed,
                    &target_track,
                    options.bypass_verification_cache,
                )?;

            let prev_retry = self.commit_retry_policy;
            self.commit_retry_policy = options.retry_policy;
            let lock_res = self.lock_current();
            self.commit_retry_policy = prev_retry;
            let lock = match lock_res {
                Ok(l) => l,
                Err(err) => {
                    if attempt + 1 < max_attempts {
                        last_contention = Some(err);
                        options.retry_policy.sleep_backoff(attempt);
                        continue;
                    }
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::ConstraintViolation,
                        format!("Failed to acquire commit lock: {err}"),
                    ));
                }
            };

            let _ = self.verify_active_format_activation_for_v2_write(self.audit_entry_count())?;
            if let Some(dedup) =
                self.check_committed_idempotency(signed, &options.verify, cache)?
            {
                drop(lock);
                return Ok(PublishedChangeSetReport {
                    attempts: attempt + 1,
                    ..dedup
                });
            }

            let snapshot_still_matches = pre_snapshot
                .as_ref()
                .is_some_and(|tok| self.matches_snapshot_token(tok));
            if !snapshot_still_matches {
                drop(lock);
                if attempt + 1 < max_attempts {
                    last_contention = Some(format!(
                        "Store advanced to {} during isolated verification",
                        self.repo.frontier_id()
                    ));
                    options.retry_policy.sleep_backoff(attempt);
                    continue;
                }
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::ConstraintViolation,
                    last_contention.unwrap_or_else(|| {
                        "Commit contention exhausted retries after concurrent store updates"
                            .to_string()
                    }),
                ));
            }

            let unresolved_legacy = self.unresolved_legacy_tentative_ids();
            if !unresolved_legacy.is_empty() {
                drop(lock);
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::ConstraintViolation,
                    format!(
                        "Cannot advance authoritative frontier while legacy tentative patch(es) remain unresolved ({})",
                        unresolved_legacy.join(", ")
                    ),
                ));
            }

            let verified =
                self.verify_change_set_for_landing(signed, &options.verify, replay_guard, cache)?;

            let next_index = self.audit_entry_count();
            let _ = self.verify_active_format_activation_for_v2_write(next_index)?;

            let ket_dir = self.store_root.join(".ket");
            let sealed_opt = open_optional_audit_log_pack(&ket_dir)
                .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e))?;

            for node in candidate_repo.graph.nodes.values() {
                self.object_store
                    .put_node_blob_locked(node)
                    .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e))?;
            }

            let prev_hash = self.audit_tip_hash();
            let audit_entry =
                AuditLogEntry::from_signed_change_set(next_index, prev_hash, signed.clone())?;
            let entry_hash = audit_entry.entry_hash().to_string();

            let old_repo = self.repo.clone();
            let old_track_state = self.tracks.export_persisted_state();
            let old_finality = self.finality.clone();
            let old_metrics = self.metrics.clone();
            let old_journal = self.proposal_journal.clone();
            let old_mixed = self.mixed_audit_entries.clone();
            let old_mixed_sealed = self.mixed_sealed_len;
            let old_index = self.change_set_index.clone();
            let old_counter = self.patch_counter;

            if self.mixed_audit_entries.is_empty() && !self.log.entries.is_empty() {
                let v1_slice = self.log.entries.try_as_slice().map_err(|e| {
                    ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e)
                })?;
                self.mixed_audit_entries = v1_slice
                    .iter()
                    .cloned()
                    .map(AuditLogEntry::V1)
                    .collect();
                self.mixed_sealed_len = self.log.sealed_len();
            }

            let relink_registry = &self.registry;
            let relink_step = |graph: &mut SemanticGraph, patch: &CausalPatch| {
                let touched = ket_lang::collect_touched_node_ids(std::slice::from_ref(patch));
                relink_registry
                    .relink_incremental(graph, &touched)
                    .map(|_| ())
            };
            let settle_reason = if self.tests.has_any_landing_probes(Some(&target_track)) {
                "All required checks and behavioral probes passed before change-set publication"
            } else {
                "All required checks passed before change-set publication"
            };

            let mut track_land_err = None;
            for patch in &member_patches {
                if let Err(err) = self.tracks.land_in_track_with(
                    &target_track,
                    patch.clone(),
                    relink_step,
                ) {
                    track_land_err = Some(err);
                    break;
                }
            }
            if let Some(err) = track_land_err {
                self.repo = old_repo;
                self.tracks.restore_persisted_state(old_track_state);
                self.finality = old_finality;
                self.metrics = old_metrics;
                self.mixed_audit_entries = old_mixed;
                self.mixed_sealed_len = old_mixed_sealed;
                self.change_set_index = old_index;
                self.patch_counter = old_counter;
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::ConstraintViolation,
                    format!("Failed to record change set on track '{target_track}': {err}"),
                ));
            }

            let new_frontier = candidate_repo.frontier_id();
            let new_merkle_root = candidate_repo.graph.merkle_root_hex();
            self.repo = candidate_repo;
            self.patch_counter = self
                .patch_counter
                .saturating_add(member_patches.len());
            for patch in &member_patches {
                self.finality.settle_with_reason(&patch.id, settle_reason);
            }
            self.metrics.record(
                "verify",
                Some(verification.timings.total_ms),
                &signed.envelope.change_set_id,
            );
            self.mixed_audit_entries.push(audit_entry);
            self.change_set_index =
                ChangeSetIndex::rebuild_from_entries(&self.mixed_audit_entries, sealed_opt.as_ref());
            self.record_proposal_refreshes();
            self.reevaluate_open_proposals("landing", &member_patches);

            if let Err(err) = self.publish_locked() {
                self.repo = old_repo;
                self.tracks.restore_persisted_state(old_track_state);
                self.finality = old_finality;
                self.metrics = old_metrics;
                self.proposal_journal = old_journal;
                self.mixed_audit_entries = old_mixed;
                self.mixed_sealed_len = old_mixed_sealed;
                self.change_set_index = old_index;
                self.patch_counter = old_counter;
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::ConstraintViolation,
                    format!("Atomic change-set persistence failed: {err}"),
                ));
            }

            for patch in &member_patches {
                for op in &patch.mutates {
                    self.read_tracking.record(
                        &patch.author,
                        op.target_node_id().to_string(),
                        new_frontier.clone(),
                    );
                }
            }

            self.disk_revision.set(revision(&ket_dir).ok());
            drop(lock);

            let member_patch_ids: Vec<PatchId> =
                signed.members.iter().map(|m| m.patch_id.clone()).collect();
            let op_id = signed
                .envelope
                .header
                .metadata
                .get(ket_core::OPERATION_ID_METADATA_KEY)
                .map(String::as_str);
            replay_guard.record_committed_landing(
                &verified.change_set_id,
                &signed.envelope.header.author,
                op_id,
                &member_patch_ids,
            );

            return Ok(PublishedChangeSetReport {
                change_set_id: verified.change_set_id,
                log_index: next_index,
                entry_hash,
                frontier: new_frontier,
                merkle_root_hex: new_merkle_root,
                member_patch_ids,
                deduplicated: false,
                attempts: attempt + 1,
            });
        }

        Err(ChangeSetError::new(
            ChangeSetErrorCode::ConstraintViolation,
            last_contention.unwrap_or_else(|| "Change-set publish failed after retries".to_string()),
        ))
    }

    /// Persist a verified [`FormatActivationRecord`] atomically into `.ket/config.json` and
    /// `.ket/state.json` under an explicit [`ChangeSetWriteGate`], enforcing monotonic ratchet
    /// rules (`spec-v1.md` §10.1–10.2).
    pub fn activate_change_set_format_with_gate(
        &mut self,
        gate: ChangeSetWriteGate,
        record: FormatActivationRecord,
        now_unix: Option<u64>,
    ) -> Result<(), ChangeSetError> {
        gate.require_writes_enabled()?;
        let _lock = self
            .lock_current()
            .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::ConstraintViolation, e))?;

        let expected_repo = self.repository_binding()?;
        let revoked_actors: BTreeSet<ActorId> = self.access.revoked_actors.keys().cloned().collect();
        let extra_protected = self.protected_spec_patterns();
        let authority = LiveAuthorityContext {
            keys: &self.keys,
            policies: &self.policies,
            trusted_cas: &self.trusted_cas,
            revoked_actors: &revoked_actors,
            revoked_cert_ids: &self.revoked_cert_ids,
            active_certs: &self.access.active_certs,
            issued_certs: &self.access.issued_certs,
            signed_crls: &self.signed_crls,
            require_approval_actors: &self.access.require_approval,
            track_requires_approval: false,
            extra_protected_patterns: &extra_protected,
            expected_policy_context_digest_sha512: None,
            repo_name: None,
            now_unix: now_unix.unwrap_or_else(unix_now_secs),
        };

        verify_format_activation_record(&record, &expected_repo, &self.keys, Some(&authority))?;

        if let Some(ref existing) = self.format_activation {
            if record.payload.min_write_protocol_version
                < existing.payload.min_write_protocol_version
                || record.payload.activation_log_index > existing.payload.activation_log_index
            {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::ProtocolDowngradeForbidden,
                    "Cannot lower minWriteProtocolVersion or move activationLogIndex forward retroactively",
                ));
            }
        }

        let current_count = self.audit_entry_count() as u64;
        if record.payload.activation_log_index != current_count {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                format!(
                    "FormatActivationRecord activationLogIndex {} != current audit entry count {current_count}",
                    record.payload.activation_log_index
                ),
            ));
        }
        let current_tip = self.audit_tip_hash();
        if record.payload.prev_tip_hash_sha512 != current_tip {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                "FormatActivationRecord prevTipHashSha512 disagrees with current audit log tip",
            ));
        }

        let old = self.format_activation.replace(record);
        if let Err(err) = self.publish_locked() {
            self.format_activation = old;
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                format!("Failed to persist FormatActivationRecord: {err}"),
            ));
        }
        Ok(())
    }

    /// Look up a committed change set by `changeSetId` via the bidirectional index (decoding
    /// only the single containing `KETL2` block when compacted).
    pub fn lookup_change_set(&self, change_set_id: &str) -> Result<Option<AuditLogEntry>, String> {
        let ket_dir = self.store_root.join(".ket");
        if let Some(SealedAuditLog::Ketl2(pack)) = open_optional_audit_log_pack(&ket_dir)? {
            if let Some(entry) = pack.lookup_by_change_set_id(change_set_id)? {
                return Ok(Some(entry));
            }
        }
        if let Some(loc) = self.change_set_index.lookup_change_set(change_set_id) {
            if let Some(entry) = self.mixed_audit_entries.get(loc.log_index) {
                if entry.change_set_id() == Some(change_set_id) {
                    return Ok(Some(entry.clone()));
                }
            }
        }
        Ok(self
            .mixed_audit_entries
            .iter()
            .find(|e| e.change_set_id() == Some(change_set_id))
            .cloned())
    }

    /// Look up a committed patch (v1 or v2 member) by `patchId` via the bidirectional index.
    pub fn lookup_patch_membership(
        &self,
        patch_id: &str,
    ) -> Result<Option<(PatchMembershipLocation, AuditLogEntry)>, String> {
        let ket_dir = self.store_root.join(".ket");
        if let Some(SealedAuditLog::Ketl2(pack)) = open_optional_audit_log_pack(&ket_dir)? {
            if let Some((entry, member_index)) = pack.lookup_by_patch_id(patch_id)? {
                let loc = self
                    .change_set_index
                    .lookup_patch(patch_id)
                    .cloned()
                    .unwrap_or_else(|| {
                        let (sealed_block, entry_offset_in_block) = pack
                            .block_location_for_log_index(entry.index())
                            .map_or((None, None), |(b, o)| (Some(b), Some(o)));
                        PatchMembershipLocation {
                            patch_id: patch_id.to_string(),
                            change_set_id: entry.change_set_id().map(str::to_owned),
                            log_index: entry.index(),
                            member_index,
                            member_count: entry.member_count() as u32,
                            sealed_block,
                            entry_offset_in_block,
                        }
                    });
                return Ok(Some((loc, entry)));
            }
        }
        if let Some(loc) = self.change_set_index.lookup_patch(patch_id) {
            if let Some(entry) = self.mixed_audit_entries.get(loc.log_index) {
                return Ok(Some((loc.clone(), entry.clone())));
            }
        }
        for entry in self.audit_entries()? {
            if let Some((member_index, _)) = entry.find_member(patch_id) {
                let loc = PatchMembershipLocation {
                    patch_id: patch_id.to_string(),
                    change_set_id: entry.change_set_id().map(str::to_owned),
                    log_index: entry.index(),
                    member_index,
                    member_count: entry.member_count() as u32,
                    sealed_block: None,
                    entry_offset_in_block: None,
                };
                return Ok(Some((loc, entry)));
            }
            if let AuditLogEntry::V1(ref v1) = entry {
                if v1.patch.id == patch_id {
                    let loc = PatchMembershipLocation {
                        patch_id: patch_id.to_string(),
                        change_set_id: None,
                        log_index: v1.index,
                        member_index: 0,
                        member_count: 1,
                        sealed_block: None,
                        entry_offset_in_block: None,
                    };
                    return Ok(Some((loc, entry)));
                }
            }
        }
        Ok(None)
    }

    /// Reconstruct an `O(log N)` RFC 9162 [`MemberInclusionProof`] for `patch_id` on demand
    /// from its single stored change set without duplicating proof paths on disk.
    pub fn generate_member_inclusion_proof(
        &self,
        patch_id: &str,
    ) -> Result<(ChangeSetEnvelope, MemberPatchPayload, MemberInclusionProof), String> {
        let ket_dir = self.store_root.join(".ket");
        if let Some(SealedAuditLog::Ketl2(pack)) = open_optional_audit_log_pack(&ket_dir)? {
            if let Some(found) = pack.generate_inclusion_proof_for_patch(patch_id)? {
                return Ok(found);
            }
        }
        let Some((loc, entry)) = self.lookup_patch_membership(patch_id)? else {
            return Err(format!("Patch '{patch_id}' not found in committed audit log"));
        };
        let Some(envelope) = entry.envelope().cloned() else {
            return Err(format!(
                "Patch '{patch_id}' belongs to a legacy v1 entry without a change-set envelope"
            ));
        };
        let Some(member) = entry.member_at(loc.member_index).cloned() else {
            return Err(format!(
                "Member patch '{patch_id}' at slot {} was crypto-shredded",
                loc.member_index
            ));
        };
        let proof = entry
            .generate_inclusion_proof(loc.member_index)
            .map_err(|e| e.to_string())?;
        Ok((envelope, member, proof))
    }

    /// Deterministically rebuild `.ket/history/change-sets.idx` from authoritative `.ket/log.klog`
    /// and `.ket/log.jsonl`.
    pub fn rebuild_change_set_index(&mut self) -> Result<ChangeSetIndex, String> {
        let ket_dir = self.store_root.join(".ket");
        let sealed = open_optional_audit_log_pack(&ket_dir)?;
        let entries = self.audit_entries()?;
        let rebuilt = ChangeSetIndex::rebuild_from_entries(&entries, sealed.as_ref());
        rebuilt.save(&self.store_root)?;
        self.change_set_index = rebuilt.clone();
        Ok(rebuilt)
    }

    /// Compute `#388`/`#390` storage byte accounting across active JSONL, sealed `KETL2`
    /// archive, derived index, and on-demand Merkle proofs.
    pub fn change_set_storage_accounting(&self) -> Result<ChangeSetStorageAccounting, String> {
        compute_change_set_storage_accounting(&self.store_root)
    }

    /// Perform an offline-verified historical checkout of any retained `frontier` (`F0..Fn`),
    /// verifying all v1 and v2 signatures/chains/downgrade rules and returning exact projected
    /// source files, Merkle root, and unmodified signed provenance evidence with on-demand
    /// inclusion proofs (`#390`).
    pub fn checkout_verified_historical_frontier(
        &self,
        frontier: &str,
    ) -> Result<VerifiedFrontierCheckout, String> {
        let target_idx = parse_frontier_number(frontier)
            .ok_or_else(|| format!("Invalid historical frontier '{frontier}'"))?;
        if target_idx > self.repo.frontier_index {
            return Err(format!(
                "Frontier '{frontier}' exceeds latest retained frontier '{}'",
                self.repo.frontier_id()
            ));
        }

        let entries = self.audit_entries()?;
        let expected_repo = self.repository_binding().map_err(|e| e.to_string())?;
        let integrity = verify_mixed_audit_log_integrity(
            &entries,
            Some(&expected_repo),
            Some(&self.keys),
            Some(&self.access.issued_certs),
            self.format_activation.as_ref(),
        );
        if !integrity.ok {
            return Err(format!(
                "Historical checkout aborted: audit verification failed: {}",
                integrity.errors.join(", ")
            ));
        }

        let graph = self
            .load_frontier_snapshot_readonly(frontier)?
            .ok_or_else(|| format!("Unable to reconstruct historical frontier '{frontier}'"))?;
        let projected_files = project_graph_files(&self.registry, &graph)?;

        let mut active_up_to_frontier = BTreeSet::new();
        for step in 1..=target_idx {
            for pid in self.repo.tip_patch_ids_at(&format!("F{step}")) {
                active_up_to_frontier.insert(pid);
            }
        }

        let mut v1_entries_verified = 0usize;
        let mut v2_envelopes_verified = 0usize;
        let mut v2_shredded_entries_verified = 0usize;
        let mut change_set_evidence = Vec::new();

        for entry in &entries {
            match entry {
                AuditLogEntry::V1(v1) => {
                    if active_up_to_frontier.contains(&v1.patch.id) {
                        v1_entries_verified += 1;
                    }
                }
                AuditLogEntry::V2(v2) => {
                    let mut active_members = Vec::new();
                    let mut excised_in_cs = Vec::new();
                    for (idx, member) in v2.members.iter().enumerate() {
                        if self.excised_patch_ids.contains(&member.patch_id) {
                            excised_in_cs.push(member.patch_id.clone());
                        } else if active_up_to_frontier.contains(&member.patch_id) {
                            let proof = entry
                                .generate_inclusion_proof(idx as u32)
                                .map_err(|e| e.to_string())?;
                            active_members.push(RetainedMember {
                                inclusion_proof: proof,
                                index: idx as u32,
                                member: member.clone(),
                            });
                        }
                    }
                    if !active_members.is_empty() {
                        v2_envelopes_verified += 1;
                        let authorizing_excision_epochs: Vec<u64> = self
                            .excision_records
                            .iter()
                            .filter(|rec| excised_in_cs.iter().any(|pid| rec.removes_patch(pid)))
                            .map(|rec| rec.epoch)
                            .collect();
                        let intact = excised_in_cs.is_empty()
                            && active_members.len() == v2.envelope.header.member_count as usize;
                        change_set_evidence.push(HistoricalChangeSetEvidence {
                            log_index: v2.index,
                            change_set_id: v2.envelope.change_set_id.clone(),
                            envelope: v2.envelope.clone(),
                            active_members,
                            excised_patch_ids: excised_in_cs,
                            tombstones: Vec::new(),
                            surviving_subset_independently_authorized_by_original_author: intact,
                            authorizing_excision_epochs,
                        });
                    }
                }
                AuditLogEntry::V2Shredded(shredded) => {
                    let mut active_members = Vec::new();
                    let mut excised_in_cs = Vec::new();
                    for (slot, member) in &shredded.retained_members {
                        if self.excised_patch_ids.contains(&member.patch_id) {
                            excised_in_cs.push(member.patch_id.clone());
                        } else if active_up_to_frontier.contains(&member.patch_id) {
                            let proof = entry
                                .generate_inclusion_proof(*slot)
                                .map_err(|e| e.to_string())?;
                            active_members.push(RetainedMember {
                                inclusion_proof: proof,
                                index: *slot,
                                member: member.clone(),
                            });
                        }
                    }
                    if !active_members.is_empty() {
                        v2_envelopes_verified += 1;
                        v2_shredded_entries_verified += 1;
                        let authorizing_excision_epochs: Vec<u64> = self
                            .excision_records
                            .iter()
                            .filter(|rec| excised_in_cs.iter().any(|pid| rec.removes_patch(pid)))
                            .map(|rec| rec.epoch)
                            .collect();
                        let intact = excised_in_cs.is_empty()
                            && shredded.tombstones.is_empty()
                            && active_members.len()
                                == shredded.envelope.header.member_count as usize;
                        change_set_evidence.push(HistoricalChangeSetEvidence {
                            log_index: shredded.index,
                            change_set_id: shredded.envelope.change_set_id.clone(),
                            envelope: shredded.envelope.clone(),
                            active_members,
                            excised_patch_ids: excised_in_cs,
                            tombstones: shredded.tombstones.clone(),
                            surviving_subset_independently_authorized_by_original_author: intact,
                            authorizing_excision_epochs,
                        });
                    }
                }
            }
        }

        Ok(VerifiedFrontierCheckout {
            frontier: frontier.to_string(),
            frontier_index: target_idx,
            merkle_root_hex: graph.merkle_root_hex(),
            graph,
            projected_files,
            v1_entries_verified,
            v2_envelopes_verified,
            v2_shredded_entries_verified,
            change_set_evidence,
        })
    }

    /// Derive authoritative [`MemberReadScope`] values strictly from the authenticated
    /// historical graph at `envelope.header.base_frontier`, signed member ops, and the live
    /// graph — never trusting caller-supplied scope labels.
    pub fn derive_historical_member_read_scopes(
        &self,
        envelope: &ChangeSetEnvelope,
        members: &[MemberPatchPayload],
    ) -> Result<Vec<MemberReadScope>, ChangeSetError> {
        let expected_repo = self.repository_binding()?;
        if envelope.header.repository != expected_repo {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::UnauthorizedPartialRead,
                "Historical read scope derivation requires the workspace repository binding",
            ));
        }
        let historical_graph = self
            .load_frontier_snapshot_readonly(&envelope.header.base_frontier)
            .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::UnauthorizedPartialRead, e))?
            .ok_or_else(|| {
                ChangeSetError::new(
                    ChangeSetErrorCode::UnauthorizedPartialRead,
                    format!(
                        "Cannot authenticate historical baseFrontier '{}'",
                        envelope.header.base_frontier
                    ),
                )
            })?;
        members
            .iter()
            .map(|member| {
                derive_member_read_scope_from_graphs(member, Some(&historical_graph), &self.repo.graph)
            })
            .collect()
    }

    /// Generate an [`AuthorizedPartialReadBundle`] for committed change set `change_set_id`
    /// deriving every member's read scope strictly from authenticated historical graph data
    /// and enforcing `reader_actor_id`'s live effective permissions (`#390`).
    pub fn generate_historical_partial_change_set_read(
        &self,
        change_set_id: &str,
        reader_actor_id: &str,
        reader_cert: Option<&ShortLivedCert>,
    ) -> Result<AuthorizedPartialReadBundle, ChangeSetError> {
        let cert_val = match reader_cert {
            Some(c) => serde_json::to_value(c).map_err(|e| {
                ChangeSetError::new(ChangeSetErrorCode::CredentialRejected, e.to_string())
            })?,
            None => Value::Null,
        };
        let (_key, eff) = self
            .resolve_actor_authority(reader_actor_id, &cert_val)
            .map_err(|(reason, decision)| {
                let detail = decision.map_or(reason, |d| d.as_oracle_str());
                ChangeSetError::new(ChangeSetErrorCode::CredentialRejected, detail)
            })?;
        let entry = self
            .lookup_change_set(change_set_id)
            .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::UnauthorizedPartialRead, e))?
            .ok_or_else(|| {
                ChangeSetError::new(
                    ChangeSetErrorCode::UnauthorizedPartialRead,
                    format!("Unknown changeSetId '{change_set_id}'"),
                )
            })?;
        let Some(envelope) = entry.envelope().cloned() else {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::UnauthorizedPartialRead,
                format!("Entry '{change_set_id}' does not carry a change-set envelope"),
            ));
        };
        if envelope.header.repository != self.repository_binding()? {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::UnauthorizedPartialRead,
                "Historical partial read requires the workspace repository binding",
            ));
        }
        let historical_graph = self
            .load_frontier_snapshot_readonly(&envelope.header.base_frontier)
            .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::UnauthorizedPartialRead, e))?
            .ok_or_else(|| {
                ChangeSetError::new(
                    ChangeSetErrorCode::UnauthorizedPartialRead,
                    format!(
                        "Cannot authenticate historical baseFrontier '{}'",
                        envelope.header.base_frontier
                    ),
                )
            })?;

        let mut retained_members = Vec::new();
        let total = envelope.header.member_count;
        for slot in 0..total {
            let Some(member) = entry.member_at(slot) else {
                continue;
            };
            let derived_scope = derive_member_read_scope_from_graphs(
                member,
                Some(&historical_graph),
                &self.repo.graph,
            )?;
            if scope_permitted_by_policy(&eff.policy, &derived_scope) {
                let proof = entry.generate_inclusion_proof(slot)?;
                retained_members.push(RetainedMember {
                    inclusion_proof: proof,
                    index: slot,
                    member: member.clone(),
                });
            }
        }
        let omitted = total.saturating_sub(retained_members.len() as u32);
        Ok(AuthorizedPartialReadBundle {
            envelope,
            retained_members,
            total_member_count: total,
            omitted_member_count: omitted,
        })
    }

    /// Verify a historical [`AuthorizedPartialReadBundle`] by deriving member scopes directly
    /// from authenticated historical graph data and evaluating `reader_actor_id`'s live
    /// permissions (never trusting caller-supplied scope labels).
    pub fn verify_historical_partial_change_set_read(
        &self,
        bundle: &AuthorizedPartialReadBundle,
        reader_actor_id: &str,
        reader_cert: Option<&ShortLivedCert>,
        author_cert: Option<&ShortLivedCert>,
        cosigner_certs: &BTreeMap<ActorId, ShortLivedCert>,
        cache: Option<&BoundedChangeSetVerificationCache>,
    ) -> Result<VerifiedPartialChangeSet, ChangeSetError> {
        let expected_repository = self.repository_binding()?;
        let cert_val = match reader_cert {
            Some(c) => serde_json::to_value(c).map_err(|e| {
                ChangeSetError::new(ChangeSetErrorCode::CredentialRejected, e.to_string())
            })?,
            None => Value::Null,
        };
        let (_key, eff) = self
            .resolve_actor_authority(reader_actor_id, &cert_val)
            .map_err(|(reason, decision)| {
                let detail = decision.map_or(reason, |d| d.as_oracle_str());
                ChangeSetError::new(ChangeSetErrorCode::CredentialRejected, detail)
            })?;
        let members: Vec<MemberPatchPayload> = bundle
            .retained_members
            .iter()
            .map(|r| r.member.clone())
            .collect();
        let derived_scopes =
            self.derive_historical_member_read_scopes(&bundle.envelope, &members)?;
        let auth = PartialVerificationAuthorization::AuthorizedRead {
            reader_policy: &eff.policy,
            member_scopes: &derived_scopes,
        };
        verify_partial_change_set(
            &bundle.envelope,
            &bundle.retained_members,
            &expected_repository,
            &self.keys,
            author_cert,
            cosigner_certs,
            &auth,
            cache,
        )
    }

    /// Caller-provided restrictions may narrow access but cannot relabel a signed target
    /// in either the authenticated historical graph at `member.base_frontier` or the live graph.
    fn validate_read_scope(
        &self,
        member: &MemberPatchPayload,
        scope: &MemberReadScope,
    ) -> Result<(), ChangeSetError> {
        let denied = || {
            ChangeSetError::new(
                ChangeSetErrorCode::UnauthorizedPartialRead,
                "Member scope does not cover the signed workspace targets",
            )
        };
        let historical_graph = self
            .load_frontier_snapshot_readonly(&member.base_frontier)
            .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::UnauthorizedPartialRead, e))?;
        let derived = derive_member_read_scope_from_graphs(
            member,
            historical_graph.as_ref(),
            &self.repo.graph,
        )?;
        let covers_all_modules = derived
            .modules
            .iter()
            .all(|m| scope.modules.iter().any(|s| s == m));
        let covers_all_secrets = derived
            .secret_scopes
            .iter()
            .all(|sec| scope.secret_scopes.iter().any(|s| s == sec));
        if !covers_all_modules || !covers_all_secrets {
            return Err(denied());
        }
        Ok(())
    }

    /// Generate on-demand Merkle inclusion evidence for an authorized partial read using
    /// `reader_actor_id`'s live effective workspace read policy.
    pub fn generate_authorized_partial_change_set_read(
        &self,
        signed: &SignedChangeSet,
        reader_actor_id: &str,
        reader_cert: Option<&ShortLivedCert>,
        member_scopes: &[MemberReadScope],
    ) -> Result<AuthorizedPartialReadBundle, ChangeSetError> {
        let cert_val = match reader_cert {
            Some(c) => serde_json::to_value(c).map_err(|e| {
                ChangeSetError::new(ChangeSetErrorCode::CredentialRejected, e.to_string())
            })?,
            None => Value::Null,
        };
        let (_key, eff) = self
            .resolve_actor_authority(reader_actor_id, &cert_val)
            .map_err(|(reason, decision)| {
                let detail = decision.map_or(reason, |d| d.as_oracle_str());
                ChangeSetError::new(ChangeSetErrorCode::CredentialRejected, detail)
            })?;
        if signed.envelope.header.repository != self.repository_binding()? {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::UnauthorizedPartialRead,
                "Partial read requires the workspace repository binding",
            ));
        }
        for (member, scope) in signed.members.iter().zip(member_scopes) {
            self.validate_read_scope(member, scope)?;
        }
        generate_authorized_partial_read(signed, &eff.policy, member_scopes)
    }

    /// Verify an [`AuthorizedPartialReadBundle`] against this workspace's repository binding,
    /// live reader policy, unmodified envelope signatures, and per-member Merkle inclusion proofs.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_authorized_partial_change_set_read(
        &self,
        bundle: &AuthorizedPartialReadBundle,
        reader_actor_id: &str,
        reader_cert: Option<&ShortLivedCert>,
        retained_member_scopes: &[MemberReadScope],
        author_cert: Option<&ShortLivedCert>,
        cosigner_certs: &BTreeMap<ActorId, ShortLivedCert>,
        cache: Option<&BoundedChangeSetVerificationCache>,
    ) -> Result<VerifiedPartialChangeSet, ChangeSetError> {
        let expected_repository = self.repository_binding()?;
        let cert_val = match reader_cert {
            Some(c) => serde_json::to_value(c).map_err(|e| {
                ChangeSetError::new(ChangeSetErrorCode::CredentialRejected, e.to_string())
            })?,
            None => Value::Null,
        };
        let (_key, eff) = self
            .resolve_actor_authority(reader_actor_id, &cert_val)
            .map_err(|(reason, decision)| {
                let detail = decision.map_or(reason, |d| d.as_oracle_str());
                ChangeSetError::new(ChangeSetErrorCode::CredentialRejected, detail)
            })?;
        for (retained, scope) in bundle.retained_members.iter().zip(retained_member_scopes) {
            self.validate_read_scope(&retained.member, scope)?;
        }
        let auth = PartialVerificationAuthorization::AuthorizedRead {
            reader_policy: &eff.policy,
            member_scopes: retained_member_scopes,
        };
        verify_partial_change_set(
            &bundle.envelope,
            &bundle.retained_members,
            &expected_repository,
            &self.keys,
            author_cert,
            cosigner_certs,
            &auth,
            cache,
        )
    }
}
