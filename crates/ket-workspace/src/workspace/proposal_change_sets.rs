//! Proposal authorship, change-set provenance, approval binding, gate reevaluation,
//! and multi-level finality reporting for `ket-change-set-v1` (`#394`).

use super::{
    classify_node_read_access, json, patch_digest_sha512, verify_patch_signature, ActorKeyPair,
    BTreeMap, BTreeSet, CapabilityPolicy, CausalPatch, Digest, GraphOp,
    KetWorkspaceServer, NodeKind, NodeReadAccess, PatchId, Proposal, ProposalApprovalRecord,
    SemanticGraph, Sha512, TrackManager, Value,
};
use ket_core::{Assumption, FinalityState};
use ket_crypto::change_set::{
    member_patch_digest_hex, proposal_approval_v3_signing_payload, proposal_selection_digest,
    public_key_sha512_hex, verify_atomic_change_set_crypto, verify_envelope_crypto,
    verify_inclusion_proof, verify_proposal_approval_v3, ApplicationConstraints, AuditLogEntry,
    ChangeSetEnvelope, MemberPatchPayload, ProposalApprovalV3, ProposalApprovalV3Payload,
    ProposalSelection, ProposalSelectionMember, RepositoryBinding, SignedChangeSet,
    ML_DSA_ALGORITHM, ML_DSA_CONTEXT, PROPOSAL_APPROVAL_V3_VERSION, PROTOCOL_VERSION,
};
use ket_crypto::{cert_digest_sha256, ShortLivedCert};

const STATUS_PROVENANCE_LIMIT: usize = 4;

/// Cryptographically verified membership and authorship record for one committed patch.
#[derive(Debug, Clone)]
pub(crate) struct VerifiedPatchMembership {
    pub(crate) patch_id: PatchId,
    pub(crate) author: String,
    pub(crate) principal: Option<ket_core::Principal>,
    pub(crate) format_version: &'static str,
    pub(crate) change_set_id: Option<String>,
    pub(crate) member_index: Option<u32>,
    pub(crate) member_count: u32,
    pub(crate) patch_digest_sha512: String,
    pub(crate) envelope: Option<ChangeSetEnvelope>,
}

/// Evaluation of atomic application constraints, subset authorization, and dependency closure.
#[derive(Debug, Clone, Default)]
pub(crate) struct ProposalConstraintReport {
    pub(crate) is_subset_of_change_set: bool,
    pub(crate) subset_change_set_ids: Vec<String>,
    pub(crate) excised_sibling_change_set_ids: Vec<String>,
    pub(crate) reverted_patch_ids: Vec<PatchId>,
    pub(crate) violations: Vec<String>,
}

/// Assessment of whether proposal verification uses fine-grained affected witnesses or
/// conservative full-witness fallback for uncertain dependencies.
#[derive(Debug, Clone)]
pub(crate) struct VerificationScopeAssessment {
    pub(crate) conservative_fallback: bool,
    pub(crate) reasons: Vec<String>,
    pub(crate) affected_nodes: BTreeSet<String>,
}

impl VerificationScopeAssessment {
    /// Structured JSON representation surfaced in verification feedback and proposal inspection.
    pub(crate) fn to_json(&self, selected_witness_count: usize) -> Value {
        json!({
            "mode": if self.conservative_fallback {
                "conservative_fallback"
            } else {
                "fine_grained_affected"
            },
            "conservativeFallback": self.conservative_fallback,
            "conservativeFallbackReasons": self.reasons,
            "affectedNodeCount": self.affected_nodes.len(),
            "selectedWitnessCount": selected_witness_count,
        })
    }
}

fn is_config_or_manifest_path(path: &str) -> bool {
    let file_name = path.rsplit('/').next().unwrap_or(path);
    matches!(
        file_name,
        "Cargo.toml"
            | "Cargo.lock"
            | "tsconfig.json"
            | "package.json"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "pyproject.toml"
            | "requirements.txt"
            | "ket.plugins.json"
    )
}

fn patch_role(patch: &CausalPatch, is_revision_addition: bool) -> &'static str {
    if patch
        .mutates
        .iter()
        .any(|op| matches!(op, GraphOp::ResolveSuperposition { .. }))
    {
        "resolution"
    } else if !TrackManager::patch_revert_targets(patch).is_empty() {
        "revert"
    } else if is_revision_addition {
        "correction"
    } else {
        "primary"
    }
}

pub(super) fn patch_visible_for_policy(
    ws: &KetWorkspaceServer,
    patch: &CausalPatch,
    policy: Option<&CapabilityPolicy>,
) -> bool {
    let Some(pol) = policy else {
        return true;
    };
    if pol.allowed_read_modules.is_empty() {
        return false;
    }
    let eff = super::access::EffectivePolicy {
        policy: pol.clone(),
        cert: None,
    };
    if !eff.covers_patch_modules(ws, patch) {
        return false;
    }
    let mut added_node_ids = BTreeSet::new();
    let ops_visible = patch.mutates.iter().all(|op| match op {
        GraphOp::AddNode { node } => {
            added_node_ids.insert(node.id.as_str());
            classify_node_read_access(node, Some(pol)) == NodeReadAccess::Full
        }
        GraphOp::MoveNode { target_module, .. } => pol.allows_read_module(target_module),
        _ => true,
    });
    if !ops_visible {
        return false;
    }
    let touched = ket_lang::collect_touched_node_ids(std::slice::from_ref(patch));
    if touched.is_empty() && patch.read_deps.is_empty() && added_node_ids.is_empty() {
        return false;
    }
    touched.iter().chain(&patch.read_deps).all(|nid| {
        if let Some(n) = ws
            .repo
            .graph
            .get_node(nid)
            .or_else(|| ws.genesis_graph.get_node(nid))
        {
            classify_node_read_access(n, Some(pol)) == NodeReadAccess::Full
        } else {
            added_node_ids.contains(nid.as_str())
        }
    })
}

const fn local_finality_label(state: Option<&FinalityState>) -> &'static str {
    match state {
        Some(FinalityState::Tentative) => "tentative",
        Some(FinalityState::Settled) => "settled",
        Some(FinalityState::Excised) => "excised",
        Some(FinalityState::RolledBack) => "rolled_back",
        None => "untracked",
    }
}

impl KetWorkspaceServer {
    /// Returns `true` when `patch_id` is committed in active (non-excised) v1 or v2 audit history
    /// and matches the workspace's patch catalog.
    pub fn has_active_committed_patch(&self, patch_id: &str) -> bool {
        if self.excised_patch_ids.contains(patch_id) {
            return false;
        }
        let Some(catalog_patch) = self.tracks.patch_catalog.get(patch_id) else {
            return false;
        };
        if let Ok(Some((loc, entry))) = self.lookup_patch_membership(patch_id) {
            return match entry {
                AuditLogEntry::V1(v1) => &v1.patch == catalog_patch,
                AuditLogEntry::V2(v2) => v2
                    .members
                    .get(loc.member_index as usize)
                    .is_some_and(|m| &m.to_causal_patch() == catalog_patch),
                AuditLogEntry::V2Shredded(shredded) => shredded
                    .retained_members
                    .iter()
                    .find(|(idx, _)| *idx == loc.member_index)
                    .is_some_and(|(_, m)| &m.to_causal_patch() == catalog_patch),
            };
        }
        self.log
            .entries
            .iter()
            .any(|e| e.patch.id == patch_id && &e.patch == catalog_patch)
    }

    /// Return all non-excised committed patch IDs belonging to `goal_id` in audit log order across
    /// both legacy v1 entries and `ket-change-set-v1` change sets.
    pub(super) fn committed_patches_for_goal(&self, goal_id: &str) -> Vec<PatchId> {
        if self.has_v2_audit_entries() {
            let mut out = Vec::new();
            for entry in &self.mixed_audit_entries {
                for patch in entry.causal_patches() {
                    if patch.goal_id.as_deref() == Some(goal_id)
                        && !self.excised_patch_ids.contains(&patch.id)
                    {
                        out.push(patch.id);
                    }
                }
            }
            return out;
        }
        self.log
            .entries
            .iter()
            .filter(|e| {
                e.patch.goal_id.as_deref() == Some(goal_id)
                    && !self.excised_patch_ids.contains(&e.patch.id)
            })
            .map(|e| e.patch.id.clone())
            .collect()
    }

    /// Expand ordered `changeSetIds` into their non-excised member `patchId`s without consolidating
    /// signatures across independent change sets.
    pub(super) fn expand_change_set_ids_to_patch_ids(
        &self,
        change_set_ids: &[String],
    ) -> Result<Vec<PatchId>, String> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for cs_id in change_set_ids {
            let Some(entry) = self.lookup_change_set(cs_id)? else {
                return Err(format!("Unknown changeSetId: {cs_id}"));
            };
            let member_ids: Vec<PatchId> = entry
                .causal_patches()
                .into_iter()
                .map(|p| p.id)
                .filter(|pid| !self.excised_patch_ids.contains(pid))
                .collect();
            if member_ids.is_empty() {
                return Err(format!(
                    "Change set '{cs_id}' has no active non-excised member patches"
                ));
            }
            for pid in member_ids {
                if seen.insert(pid.clone()) {
                    out.push(pid);
                }
            }
        }
        Ok(out)
    }

    /// Verify cryptographic authenticity of one committed patch across mixed v1 and v2 history
    /// without consolidating or modifying immutable `ChangeSetEnvelope`s.
    pub(super) fn verify_committed_patch_authenticity(
        &self,
        patch_id: &str,
    ) -> Result<VerifiedPatchMembership, String> {
        if self.excised_patch_ids.contains(patch_id) {
            return Err(format!("Patch {patch_id} has been excised"));
        }
        let patch = self
            .tracks
            .patch_catalog
            .get(patch_id)
            .ok_or_else(|| format!("Unknown patch: {patch_id}"))?;
        let signer_id = patch
            .principal
            .as_ref()
            .map_or(&patch.author, |p| &p.actor_id);
        if signer_id != &patch.author {
            return Err(format!("Signer and author disagree for patch {patch_id}"));
        }

        if let Some((loc, entry)) = self.lookup_patch_membership(patch_id)? {
            match entry {
                AuditLogEntry::V2(v2) => {
                    let repo_binding = self.repository_binding().map_err(|e| e.to_string())?;
                    let signed = SignedChangeSet {
                        envelope: v2.envelope.clone(),
                        members: v2.members.clone(),
                    };
                    let empty_cosigners = BTreeMap::new();
                    verify_atomic_change_set_crypto(
                        &signed,
                        &repo_binding,
                        &self.keys,
                        None,
                        &empty_cosigners,
                        false,
                        Some(&self.change_set_verification_cache),
                    )
                    .map_err(|e| {
                        format!(
                            "Invalid ML-DSA-87 change-set envelope '{}' for patch {patch_id}: {e}",
                            v2.envelope.change_set_id
                        )
                    })?;
                    let member = v2.members.get(loc.member_index as usize).ok_or_else(|| {
                        format!(
                            "Missing member index {} in change set '{}'",
                            loc.member_index, v2.envelope.change_set_id
                        )
                    })?;
                    if member.patch_id != patch_id
                        || member.author != v2.envelope.header.author
                        || &member.to_causal_patch() != patch
                    {
                        return Err(format!(
                            "Catalog patch {patch_id} disagrees with signed change-set member"
                        ));
                    }
                    let digest_hex = member_patch_digest_hex(member).map_err(|e| e.to_string())?;
                    return Ok(VerifiedPatchMembership {
                        patch_id: patch_id.to_owned(),
                        author: v2.envelope.header.author.clone(),
                        principal: v2.envelope.header.principal.clone(),
                        format_version: "ket-change-set-v1",
                        change_set_id: Some(v2.envelope.change_set_id.clone()),
                        member_index: Some(loc.member_index),
                        member_count: v2.envelope.header.member_count,
                        patch_digest_sha512: digest_hex,
                        envelope: Some(v2.envelope),
                    });
                }
                AuditLogEntry::V2Shredded(shredded) => {
                    let repo_binding = self.repository_binding().map_err(|e| e.to_string())?;
                    let empty_cosigners = BTreeMap::new();
                    verify_envelope_crypto(
                        &shredded.envelope,
                        &repo_binding,
                        &self.keys,
                        None,
                        &empty_cosigners,
                        false,
                        Some(&self.change_set_verification_cache),
                    )
                    .map_err(|e| {
                        format!(
                            "Invalid ML-DSA-87 shredded change-set envelope '{}' for patch {patch_id}: {e}",
                            shredded.envelope.change_set_id
                        )
                    })?;
                    let (_, member) = shredded
                        .retained_members
                        .iter()
                        .find(|(idx, _)| *idx == loc.member_index)
                        .ok_or_else(|| {
                            format!(
                                "Shredded change set '{}' does not retain patch {patch_id}",
                                shredded.envelope.change_set_id
                            )
                        })?;
                    if member.patch_id != patch_id
                        || member.author != shredded.envelope.header.author
                        || &member.to_causal_patch() != patch
                    {
                        return Err(format!(
                            "Catalog patch {patch_id} disagrees with retained change-set member"
                        ));
                    }
                    let proof = AuditLogEntry::V2Shredded(shredded.clone())
                        .generate_inclusion_proof(loc.member_index)
                        .map_err(|e| e.to_string())?;
                    verify_inclusion_proof(
                        member,
                        &proof,
                        shredded.envelope.header.member_count,
                        &shredded.envelope.header.members_root_sha512,
                    )
                    .map_err(|e| {
                        format!(
                            "Invalid Merkle inclusion proof for patch {patch_id} in '{}': {e}",
                            shredded.envelope.change_set_id
                        )
                    })?;
                    let digest_hex = member_patch_digest_hex(member).map_err(|e| e.to_string())?;
                    return Ok(VerifiedPatchMembership {
                        patch_id: patch_id.to_owned(),
                        author: shredded.envelope.header.author.clone(),
                        principal: shredded.envelope.header.principal.clone(),
                        format_version: "ket-change-set-v1",
                        change_set_id: Some(shredded.envelope.change_set_id.clone()),
                        member_index: Some(loc.member_index),
                        member_count: shredded.envelope.header.member_count,
                        patch_digest_sha512: digest_hex,
                        envelope: Some(shredded.envelope),
                    });
                }
                AuditLogEntry::V1(_) => {}
            }
        }

        let key = self.keys.get(signer_id).ok_or_else(|| {
            format!("Missing audit public key for signer '{signer_id}' of patch {patch_id}")
        })?;
        if !verify_patch_signature(patch, key) {
            return Err(format!("Invalid ML-DSA-87 signature on patch {patch_id}"));
        }
        let digest_hex = patch_digest_sha512(patch)?;
        Ok(VerifiedPatchMembership {
            patch_id: patch_id.to_owned(),
            author: patch.author.clone(),
            principal: patch.principal.clone(),
            format_version: "ket-patch-v1",
            change_set_id: None,
            member_index: None,
            member_count: 1,
            patch_digest_sha512: digest_hex,
            envelope: None,
        })
    }

    /// Build the canonical ordered [`ProposalSelection`] (`spec-v1.md` §7.2) for `patch_ids`,
    /// returning `(selection, references_v2_change_sets)`.
    pub(super) fn build_proposal_selection(
        &self,
        patch_ids: &[String],
    ) -> Result<(ProposalSelection, bool), String> {
        let mut members = Vec::with_capacity(patch_ids.len());
        let mut has_v2 = false;
        for pid in patch_ids {
            let verified = self.verify_committed_patch_authenticity(pid)?;
            let (change_set_id, member_index) = match (verified.change_set_id, verified.member_index)
            {
                (Some(cs_id), Some(idx)) => {
                    has_v2 = true;
                    (cs_id, idx)
                }
                _ => (format!("v1:{pid}"), 0),
            };
            members.push(ProposalSelectionMember {
                change_set_id,
                member_index,
                patch_digest_sha512: verified.patch_digest_sha512,
                patch_id: pid.clone(),
            });
        }
        Ok((
            ProposalSelection {
                members,
                protocol_version: PROTOCOL_VERSION,
            },
            has_v2,
        ))
    }

    /// Return `true` when `approver_kp` shares the exact ML-DSA-87 public key of any actor in
    /// `authors`, blocking key-alias self-approval (`COSIGNER_KEY_ALIAS_FORBIDDEN`).
    pub(super) fn has_key_alias_with_authors(
        &self,
        approver_kp: &ActorKeyPair,
        authors: &BTreeSet<String>,
    ) -> bool {
        authors.iter().any(|author| {
            self.keys
                .get(author)
                .is_some_and(|k| k.public_key_b64 == approver_kp.public_key_b64)
        })
    }

    /// Return active committed revert patches targeting any patch in `patch_ids` or their causal
    /// ancestors that are not already incorporated into `patch_ids`.
    pub(super) fn active_reverts_affecting(&self, patch_ids: &[String]) -> Vec<(PatchId, PatchId)> {
        let mut protected: BTreeSet<String> = patch_ids.iter().cloned().collect();
        let mut stack: Vec<String> = patch_ids.to_vec();
        while let Some(cur) = stack.pop() {
            if let Some(patch) = self.tracks.patch_catalog.get(&cur) {
                for parent in &patch.parents {
                    if protected.insert(parent.clone()) {
                        stack.push(parent.clone());
                    }
                }
            }
        }
        let selected_set: BTreeSet<&str> = patch_ids.iter().map(String::as_str).collect();
        let mut hits = Vec::new();
        for (rev_id, patch) in &self.tracks.patch_catalog {
            if self.excised_patch_ids.contains(rev_id) || selected_set.contains(rev_id.as_str()) {
                continue;
            }
            for target in TrackManager::patch_revert_targets(patch) {
                if protected.contains(&target) {
                    hits.push((rev_id.clone(), target));
                }
            }
        }
        hits.sort();
        hits.dedup();
        hits
    }

    /// Evaluate atomic application constraints, persistent invariants, subset authorization
    /// requirements, causal parent closure, and active reverts for `prop` against `target_track`.
    pub(super) fn evaluate_proposal_constraints(
        &self,
        prop: &Proposal,
        target_track: &str,
    ) -> ProposalConstraintReport {
        let mut report = ProposalConstraintReport::default();
        let base_ids: BTreeSet<&str> = self
            .tracks
            .tracks
            .get(target_track)
            .map_or_default(|t| t.patch_ids.iter().map(String::as_str).collect());
        let selected_set: BTreeSet<&str> = prop.patch_ids.iter().map(String::as_str).collect();

        let mut seen_prior: BTreeSet<&str> = base_ids.clone();
        let mut superseded_in_prop: BTreeSet<&str> = BTreeSet::new();
        for pid in &prop.patch_ids {
            if let Some(patch) = self.tracks.patch_catalog.get(pid) {
                for op in &patch.mutates {
                    if let GraphOp::ResolveSuperposition { supersedes, .. } = op {
                        for sup in supersedes {
                            superseded_in_prop.insert(sup.as_str());
                        }
                    }
                }
            }
        }

        let mut referenced_cs: BTreeMap<String, AuditLogEntry> = BTreeMap::new();
        for pid in &prop.patch_ids {
            if self.excised_patch_ids.contains(pid) {
                report
                    .violations
                    .push(format!("Selected patch '{pid}' has been excised"));
                continue;
            }
            let patch_cs_id = self
                .lookup_patch_membership(pid)
                .ok()
                .flatten()
                .and_then(|(_, entry)| {
                    let cs_id = entry.change_set_id().map(str::to_owned);
                    if let Some(ref cid) = cs_id {
                        referenced_cs.entry(cid.clone()).or_insert(entry);
                    }
                    cs_id
                });
            if let Some(patch) = self.tracks.patch_catalog.get(pid) {
                let patch_mutated_nodes: BTreeSet<String> =
                    ket_lang::collect_touched_node_ids(std::slice::from_ref(patch))
                        .into_iter()
                        .collect();
                let mut patch_read_or_assumed: BTreeSet<String> =
                    patch.read_deps.iter().cloned().collect();
                for assumption in &patch.assumes {
                    match assumption {
                        Assumption::Contract { node_id, .. }
                        | Assumption::BehaviorTag { node_id, .. } => {
                            patch_read_or_assumed.insert(node_id.clone());
                        }
                        Assumption::Query {
                            expected_node_ids, ..
                        } => {
                            patch_read_or_assumed.extend(expected_node_ids.iter().cloned());
                        }
                    }
                }
                let mut patch_nodes = patch_mutated_nodes.clone();
                patch_nodes.extend(patch_read_or_assumed.iter().cloned());
                for parent in &patch.parents {
                    let same_cs = patch_cs_id.as_deref().is_some_and(|cid| {
                        self.lookup_patch_membership(parent)
                            .ok()
                            .flatten()
                            .and_then(|(_, e)| e.change_set_id().map(str::to_owned))
                            .as_deref()
                            == Some(cid)
                    });
                    let hard_causal_dep = same_cs
                        || self.tracks.patch_catalog.get(parent).is_some_and(|pp| {
                            pp.mutates.iter().any(|op| match op {
                                GraphOp::AddNode { node } => patch_nodes.contains(&node.id),
                                GraphOp::ChangeContract { node_id, .. }
                                | GraphOp::RenameSymbol { node_id, .. }
                                | GraphOp::MoveNode { node_id, .. } => {
                                    patch_read_or_assumed.contains(node_id)
                                        && !patch_mutated_nodes.contains(node_id)
                                }
                                _ => false,
                            })
                        });
                    if self.excised_patch_ids.contains(parent) {
                        if hard_causal_dep || !self.tracks.patch_catalog.contains_key(parent) {
                            report.violations.push(format!(
                                "Causal parent '{parent}' of selected patch '{pid}' was excised"
                            ));
                        }
                    } else if hard_causal_dep
                        && !seen_prior.contains(parent.as_str())
                        && !superseded_in_prop.contains(parent.as_str())
                    {
                        report.violations.push(format!(
                            "Selected patch '{pid}' is missing causal parent '{parent}' on '{target_track}'"
                        ));
                    }
                }
            }
            seen_prior.insert(pid.as_str());
        }

        for (cs_id, entry) in referenced_cs {
            let Some(envelope) = entry.envelope() else {
                continue;
            };
            let members = entry.causal_patches();
            let mut excised_in_cs = Vec::new();
            let mut omitted_active = Vec::new();
            let mut selected_in_cs = Vec::new();
            for member in &members {
                if self.excised_patch_ids.contains(&member.id) {
                    excised_in_cs.push(member.id.clone());
                } else if selected_set.contains(member.id.as_str()) {
                    selected_in_cs.push(member);
                } else if !base_ids.contains(member.id.as_str()) {
                    omitted_active.push(member);
                }
            }
            if !excised_in_cs.is_empty() {
                report.excised_sibling_change_set_ids.push(cs_id.clone());
            }
            if !omitted_active.is_empty() {
                report.is_subset_of_change_set = true;
                report.subset_change_set_ids.push(cs_id.clone());
                let selected_targets: BTreeSet<String> = selected_in_cs
                    .iter()
                    .flat_map(|p| ket_lang::collect_touched_node_ids(std::slice::from_ref(*p)))
                    .collect();
                let omitted_targets: BTreeSet<String> = omitted_active
                    .iter()
                    .flat_map(|p| ket_lang::collect_touched_node_ids(std::slice::from_ref(*p)))
                    .collect();
                for inv in &envelope.header.application_constraints.persistent_invariants {
                    let touches_selected = inv.target_nodes.is_empty()
                        || inv
                            .target_nodes
                            .iter()
                            .any(|n| selected_targets.contains(n));
                    let touches_omitted = inv.target_nodes.is_empty()
                        || inv
                            .target_nodes
                            .iter()
                            .any(|n| omitted_targets.contains(n));
                    if touches_selected && touches_omitted {
                        report.violations.push(format!(
                            "Persistent invariant '{}' ({:?}) on change set '{cs_id}' forbids omitting co-dependent members",
                            inv.id, inv.kind
                        ));
                    }
                }
            }
        }

        for (rev_id, target_id) in self.active_reverts_affecting(&prop.patch_ids) {
            report.reverted_patch_ids.push(target_id.clone());
            report.violations.push(format!(
                "Selected or upstream patch '{target_id}' was reverted by '{rev_id}'; revise proposal before integrating"
            ));
        }

        report
    }

    /// Compute the structured required integration context bound by proposal approvals.
    pub(super) fn integration_context_json(
        &self,
        prop: &Proposal,
        target_track: &str,
    ) -> Result<Value, String> {
        let track = self
            .tracks
            .tracks
            .get(target_track)
            .ok_or_else(|| format!("Unknown target track: {target_track}"))?;
        let probes: Vec<&ket_lang::BehavioralProbeConfig> = self
            .tests
            .behavioral_probes
            .iter()
            .filter(|probe| {
                probe.run_as_background_probe
                    || probe
                        .require_on_integrate_tracks
                        .iter()
                        .any(|t| t == target_track)
            })
            .collect();
        let constraints = self.evaluate_proposal_constraints(prop, target_track);
        let mut persistent_invariants = Vec::new();
        let mut seen_cs = BTreeSet::new();
        for pid in &prop.patch_ids {
            if let Ok(Some((_, entry))) = self.lookup_patch_membership(pid) {
                if let Some(env) = entry.envelope() {
                    if seen_cs.insert(env.change_set_id.clone()) {
                        persistent_invariants.push(json!({
                            "changeSetId": env.change_set_id,
                            "constraints": env.header.application_constraints,
                        }));
                    }
                }
            }
        }
        Ok(json!({
            "targetTrack": track.name,
            "requireApproval": track.require_approval,
            "integrateFrom": track.integrate_from,
            "minVerificationTier": track.min_verification_tier,
            "allowedBuilderIds": track.allowed_builder_ids,
            "secretScope": track.secret_scope,
            "protected": track.protected,
            "redToGreen": self.tests.red_to_green,
            "runnerCount": self.tests.runners.len(),
            "requiredBehavioralProbes": probes,
            "subsetOfChangeSet": constraints.is_subset_of_change_set,
            "subsetChangeSetIds": constraints.subset_change_set_ids,
            "excisedSiblingChangeSetIds": constraints.excised_sibling_change_set_ids,
            "revertedPatchIds": constraints.reverted_patch_ids,
            "persistentInvariants": persistent_invariants,
        }))
    }

    /// Compute the canonical SHA-512 digest of the required integration context for `(prop, target_track)`.
    pub(super) fn integration_context_digest(
        &self,
        prop: &Proposal,
        target_track: &str,
    ) -> Result<String, String> {
        let ctx = self.integration_context_json(prop, target_track)?;
        let bytes = serde_json::to_vec(&ctx).map_err(|e| e.to_string())?;
        let mut h = Sha512::new();
        h.update(b"ket-proposal-integration-context-v1:");
        h.update(&bytes);
        Ok(hex::encode(h.finalize()))
    }

    /// Assess whether verifying `merged_ids` over `base_ids` can safely use fine-grained affected
    /// witnesses or must fall back conservatively to all active witnesses due to uncertain
    /// dependencies.
    pub(super) fn assess_verification_scope(
        &self,
        base_graph: &SemanticGraph,
        candidate_graph: &SemanticGraph,
        base_ids: &[String],
        merged_ids: &[String],
    ) -> VerificationScopeAssessment {
        let affected_nodes = base_graph.diff_node_ids(candidate_graph);
        let base_set: BTreeSet<&str> = base_ids.iter().map(String::as_str).collect();
        let mut reasons = BTreeSet::new();

        for pid in merged_ids {
            if base_set.contains(pid.as_str()) {
                continue;
            }
            let Some(patch) = self.tracks.patch_catalog.get(pid) else {
                reasons.insert(format!("unresolved_patch:{pid}"));
                continue;
            };
            if patch.intent.starts_with(ket_core::schema_change::PREFIX) {
                reasons.insert("schema_change".to_owned());
            }
            for dep in &patch.read_deps {
                if candidate_graph.get_node(dep).is_none() && base_graph.get_node(dep).is_none() {
                    reasons.insert("unresolved_read_dependency".to_owned());
                }
            }
            for assumption in &patch.assumes {
                if matches!(assumption, Assumption::Query { .. }) {
                    reasons.insert("query_assumption".to_owned());
                }
            }
            for op in &patch.mutates {
                let target = op.target_node_id();
                if matches!(
                    op,
                    GraphOp::RemoveNode { .. }
                        | GraphOp::MoveNode { .. }
                        | GraphOp::RenameSymbol { .. }
                ) {
                    reasons.insert("structural_graph_mutation".to_owned());
                }
                let node_opt = candidate_graph
                    .get_node(target)
                    .or_else(|| base_graph.get_node(target));
                match node_opt {
                    None => {
                        reasons.insert("unresolved_mutation_target".to_owned());
                    }
                    Some(node) => {
                        if matches!(node.kind, NodeKind::Asset) || node.is_confidential() {
                            reasons.insert("asset_or_opaque_dependency".to_owned());
                        }
                        if node
                            .file_path
                            .as_deref()
                            .is_some_and(is_config_or_manifest_path)
                        {
                            reasons.insert("config_manifest_changed".to_owned());
                        }
                    }
                }
            }
            if let Ok(Some((_, entry))) = self.lookup_patch_membership(pid) {
                if let Some(env) = entry.envelope() {
                    for inv in &env.header.application_constraints.persistent_invariants {
                        if inv.target_nodes.is_empty()
                            || inv.target_nodes.iter().any(|n| {
                                candidate_graph.get_node(n).is_none()
                                    && base_graph.get_node(n).is_none()
                            })
                        {
                            reasons.insert("uncertain_persistent_invariant".to_owned());
                        }
                    }
                }
            }
        }

        VerificationScopeAssessment {
            conservative_fallback: !reasons.is_empty(),
            reasons: reasons.into_iter().collect(),
            affected_nodes,
        }
    }

    /// Construct a `ProposalApprovalV3Payload` for `ket_proposal_approve` (`spec-v1.md` §7.2).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn build_proposal_approval_v3_payload(
        &self,
        prop: &Proposal,
        target_track: &str,
        approver_id: &str,
        approver_cert: Option<&ShortLivedCert>,
        nonce: &str,
        timestamp: u64,
    ) -> Result<(ProposalSelection, ProposalApprovalV3Payload, Vec<u8>), String> {
        let (selection, _) = self.build_proposal_selection(&prop.patch_ids)?;
        let selection_digest_sha512 =
            proposal_selection_digest(&selection).map_err(|e| e.to_string())?;
        let repo_binding = self.repository_binding().map_err(|e| e.to_string())?;
        let (approver_cert_id, approver_cert_digest_sha256) = match approver_cert {
            Some(cert) => (Some(cert.cert_id.clone()), Some(cert_digest_sha256(cert))),
            None => (None, None),
        };
        let payload = ProposalApprovalV3Payload {
            approver_cert_digest_sha256,
            approver_cert_id,
            approver_id: approver_id.to_owned(),
            base_frontier: prop.base_frontier.clone(),
            genesis_merkle_root_sha512: repo_binding.genesis_merkle_root_sha512,
            nonce: nonce.to_owned(),
            protocol_version: PROPOSAL_APPROVAL_V3_VERSION,
            revision: prop.revision.unwrap_or(1),
            selection_digest_sha512,
            slug: prop.slug.clone(),
            target_track: target_track.to_owned(),
            timestamp,
            workspace_id: repo_binding.workspace_id,
        };
        let signing_bytes =
            proposal_approval_v3_signing_payload(&payload).map_err(|e| e.to_string())?;
        Ok((selection, payload, signing_bytes))
    }

    /// Verify a `ket-proposal-approve-v3:` [`ProposalApprovalRecord`] against the current
    /// proposal, repository binding, verified patch authors, and approver key/certificate.
    pub(super) fn verify_v3_proposal_approval_record(
        &self,
        prop: &Proposal,
        to_track: &str,
        rec: &ProposalApprovalRecord,
        approver_kp: &ActorKeyPair,
        approver_cert: Option<&ShortLivedCert>,
        forbidden_authors: &BTreeSet<String>,
    ) -> Result<String, String> {
        let (selection, _) = self.build_proposal_selection(&prop.patch_ids)?;
        let repo_binding = self.repository_binding().map_err(|e| e.to_string())?;
        let pk_sha512 = public_key_sha512_hex(approver_kp).map_err(|e| e.to_string())?;
        if let Some(ref stored_pk) = rec.approver_public_key_sha512 {
            if stored_pk != &pk_sha512 {
                return Err("ProposalApprovalV3 approver public key fingerprint mismatch".into());
            }
        }
        let payload = ProposalApprovalV3Payload {
            approver_cert_digest_sha256: rec.approver_cert_digest_sha256.clone(),
            approver_cert_id: rec.cert_id.clone(),
            approver_id: rec.approver_id.clone(),
            base_frontier: rec.base_frontier.clone(),
            genesis_merkle_root_sha512: rec
                .genesis_merkle_root_sha512
                .clone()
                .unwrap_or_else(|| repo_binding.genesis_merkle_root_sha512.clone()),
            nonce: rec.nonce.clone(),
            protocol_version: PROPOSAL_APPROVAL_V3_VERSION,
            revision: rec.revision.unwrap_or_else(|| prop.revision.unwrap_or(1)),
            selection_digest_sha512: rec
                .selection_digest_sha512
                .clone()
                .ok_or("Missing selectionDigestSha512 on v3 proposal approval")?,
            slug: rec.slug.clone(),
            target_track: rec.target_track.clone(),
            timestamp: rec.timestamp,
            workspace_id: rec.workspace_id.clone(),
        };
        let approval = ProposalApprovalV3 {
            algorithm: ML_DSA_ALGORITHM.to_owned(),
            approver_public_key_sha512: pk_sha512,
            ml_dsa_context: ML_DSA_CONTEXT.to_owned(),
            payload,
            signature_b64: rec.signature.clone(),
        };
        verify_proposal_approval_v3(
            &selection,
            &approval,
            &repo_binding,
            &prop.slug,
            prop.revision.unwrap_or(1),
            to_track,
            &rec.base_frontier,
            forbidden_authors,
            &self.keys,
            approver_cert,
            None,
            None,
        )
        .map_err(|e| e.to_string())
    }

    /// Reevaluate open proposals after a mutation (conflict resolution, revert, excision, or track
    /// policy change), invalidating stale approvals and recording durable gate reevaluation events.
    pub(super) fn reevaluate_open_proposals(&mut self, trigger: &str, new_patches: &[CausalPatch]) {
        let new_reverts: BTreeSet<String> = new_patches
            .iter()
            .flat_map(TrackManager::patch_revert_targets)
            .collect();
        let new_superseded: BTreeSet<String> = new_patches
            .iter()
            .flat_map(|p| p.mutates.iter())
            .filter_map(|op| match op {
                GraphOp::ResolveSuperposition { supersedes, .. } => Some(supersedes.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        let new_resolved_nodes: BTreeSet<String> = new_patches
            .iter()
            .flat_map(|p| p.mutates.iter())
            .filter_map(|op| match op {
                GraphOp::ResolveSuperposition { node_id, .. } => Some(node_id.clone()),
                _ => None,
            })
            .collect();

        let slugs: Vec<String> = self.tracks.proposals.keys().cloned().collect();
        for slug in slugs {
            let Some(prop) = self.tracks.proposals.get(&slug).cloned() else {
                continue;
            };
            let mut reasons = Vec::new();
            let mut affected_ancestors: BTreeSet<String> = prop.patch_ids.iter().cloned().collect();
            let mut stack: Vec<String> = prop.patch_ids.clone();
            while let Some(cur) = stack.pop() {
                if let Some(patch) = self.tracks.patch_catalog.get(&cur) {
                    for parent in &patch.parents {
                        if affected_ancestors.insert(parent.clone()) {
                            stack.push(parent.clone());
                        }
                    }
                }
            }
            if new_reverts.iter().any(|r| affected_ancestors.contains(r)) {
                reasons.push("reverted_patch".to_owned());
            }
            if new_superseded
                .iter()
                .any(|s| affected_ancestors.contains(s))
            {
                reasons.push("conflict_resolution_superseded".to_owned());
            }
            if !new_resolved_nodes.is_empty() {
                let prop_nodes: BTreeSet<String> = prop
                    .patch_ids
                    .iter()
                    .filter_map(|id| self.tracks.patch_catalog.get(id))
                    .flat_map(|p| ket_lang::collect_touched_node_ids(std::slice::from_ref(p)))
                    .collect();
                if new_resolved_nodes.iter().any(|n| prop_nodes.contains(n)) {
                    reasons.push("conflict_resolution_node_overlap".to_owned());
                }
            }
            let current_ctx_digest = self
                .integration_context_digest(&prop, &prop.base_track)
                .ok();
            let had_stale_context = prop.approvals.iter().any(|rec| {
                rec.integration_context_digest_sha512.is_some()
                    && rec.integration_context_digest_sha512 != current_ctx_digest
            }) || self.proposal_journal.get(&slug).is_some_and(|h| {
                h.has_stale_integration_context(current_ctx_digest.as_deref())
            });
            if had_stale_context {
                reasons.push("integration_context_changed".to_owned());
            }
            let constraints = self.evaluate_proposal_constraints(&prop, &prop.base_track);
            if !constraints.violations.is_empty() && !prop.approvals.is_empty() {
                reasons.push("constraint_violation".to_owned());
            }
            if trigger == "excision" {
                let lost_members = self
                    .proposal_journal
                    .get(&slug)
                    .is_some_and(|h| h.current().patch_ids != prop.patch_ids);
                let base_moved = self
                    .proposal_journal
                    .get(&slug)
                    .is_some_and(|h| h.frontier_str() != prop.base_frontier);
                if lost_members || base_moved || !constraints.excised_sibling_change_set_ids.is_empty()
                {
                    reasons.push("excision".to_owned());
                }
            }
            if !reasons.is_empty() {
                if let Some(live) = self.tracks.proposals.get_mut(&slug) {
                    live.clear_approvals();
                }
                if let Some(h) = self.proposal_journal.get_mut(&slug) {
                    h.invalidate_gates_for_reevaluation(&prop.base_frontier);
                }
                self.record_gate_reevaluation_feedback(&slug, trigger, &reasons);
            }
        }
    }

    /// Build the capability-filtered, multi-level (proposal, change-set, patch) provenance and
    /// finality view for proposal `slug`, separating verified local outcomes, excisions, and
    /// hosted gate status.
    pub(super) fn build_proposal_review_levels(
        &self,
        slug: &str,
        policy: Option<&CapabilityPolicy>,
    ) -> Value {
        let Some(h) = self.proposal_journal.get(slug) else {
            return Value::Null;
        };
        let current = h.current();
        let live_prop = self.tracks.proposals.get(slug);
        let patch_ids = live_prop.map_or(&current.patch_ids, |p| &p.patch_ids);
        let base_track_name = live_prop.map_or(current.base_track.as_str(), |p| p.base_track.as_str());
        let base_ids: BTreeSet<&str> = self
            .tracks
            .tracks
            .get(base_track_name)
            .map_or_default(|t| t.patch_ids.iter().map(String::as_str).collect());

        let revision_one_ids: BTreeSet<&str> = h
            .first_revision_patch_ids()
            .into_iter()
            .collect();
        let constraints = live_prop
            .map_or_default(|p| self.evaluate_proposal_constraints(p, &p.base_track));
        let integration_ctx_digest = live_prop
            .and_then(|p| self.integration_context_digest(p, &p.base_track).ok());

        let mut patch_views = Vec::new();
        let mut cs_groups: BTreeMap<String, Vec<(usize, VerifiedPatchMembership, &CausalPatch)>> =
            BTreeMap::new();
        let mut cs_order: Vec<String> = Vec::new();
        let mut patch_to_cs: BTreeMap<String, Option<String>> = BTreeMap::new();
        let mut all_actors = BTreeSet::new();
        let mut proposal_intents = Vec::new();
        let mut correction_history = Vec::new();
        let mut resolution_history = Vec::new();

        let mut local_settled = 0usize;
        let mut local_tentative = 0usize;
        let mut local_excised = 0usize;
        let mut local_rolled_back = 0usize;
        let mut excised_patch_ids_in_prop: Vec<String> = Vec::new();

        for pid in &current.patch_ids {
            if self.excised_patch_ids.contains(pid) {
                excised_patch_ids_in_prop.push(pid.clone());
                local_excised += 1;
            }
        }

        let selected_set: BTreeSet<&str> = patch_ids.iter().map(String::as_str).collect();
        for (idx, pid) in patch_ids.iter().enumerate() {
            let Some(patch) = self.tracks.patch_catalog.get(pid) else {
                continue;
            };
            if !patch_visible_for_policy(self, patch, policy) {
                continue;
            }
            let verified = self.verify_committed_patch_authenticity(pid);
            let (sig_ok, membership_opt) = match verified {
                Ok(m) => (true, Some(m)),
                Err(_) => (false, None),
            };
            let cs_id = membership_opt
                .as_ref()
                .and_then(|m| m.change_set_id.clone());
            let member_index = membership_opt.as_ref().and_then(|m| m.member_index);
            let format_version = membership_opt
                .as_ref()
                .map_or("ket-patch-v1", |m| m.format_version);
            patch_to_cs.insert(pid.clone(), cs_id.clone());
            all_actors.insert(patch.author.clone());
            if !proposal_intents.contains(&patch.intent) {
                proposal_intents.push(patch.intent.clone());
            }

            let is_rev_addition =
                current.revision > 1 && !revision_one_ids.contains(pid.as_str());
            let role = patch_role(patch, is_rev_addition);
            let touched_nodes: Vec<String> =
                ket_lang::collect_touched_node_ids(std::slice::from_ref(patch))
                    .into_iter()
                    .collect();
            let active_sups: Vec<String> = self
                .repo
                .active_superpositions
                .iter()
                .filter(|s| touched_nodes.iter().any(|n| n == &s.node_id))
                .map(|s| s.node_id.clone())
                .collect();
            let causal_confs: Vec<String> = self
                .repo
                .active_causal_conflicts
                .iter()
                .filter(|c| c.patch_id == *pid || c.caused_by_patch_ids.contains(pid))
                .map(|c| c.patch_id.clone())
                .collect();

            let finality_rec = self.finality.records.get(pid);
            let local_state = local_finality_label(finality_rec.map(|r| &r.state));
            match finality_rec.map(|r| &r.state) {
                Some(FinalityState::Settled) => local_settled += 1,
                Some(FinalityState::Tentative) => local_tentative += 1,
                Some(FinalityState::Excised) => local_excised += 1,
                Some(FinalityState::RolledBack) => local_rolled_back += 1,
                None => {}
            }
            let uncertain_dep = patch.intent.starts_with(ket_core::schema_change::PREFIX)
                || patch
                    .assumes
                    .iter()
                    .any(|a| matches!(a, Assumption::Query { .. }))
                || patch.read_deps.iter().any(|d| {
                    self.repo.graph.get_node(d).is_none()
                        && self.genesis_graph.get_node(d).is_none()
                });
            let external_parents: Vec<&String> = patch
                .parents
                .iter()
                .filter(|p| !selected_set.contains(p.as_str()))
                .collect();

            if role == "resolution" {
                let supersedes: Vec<String> = patch
                    .mutates
                    .iter()
                    .filter_map(|op| match op {
                        GraphOp::ResolveSuperposition { supersedes, .. } => {
                            Some(supersedes.clone())
                        }
                        _ => None,
                    })
                    .flatten()
                    .collect();
                resolution_history.push(json!({
                    "kind": "resolution",
                    "patchId": pid,
                    "changeSetId": cs_id,
                    "actor": patch.author,
                    "intent": patch.intent,
                    "supersedes": supersedes,
                    "signatureVerified": sig_ok,
                    "independentlySigned": true,
                }));
            } else if role == "revert" || role == "correction" {
                let reverts: Vec<String> =
                    TrackManager::patch_revert_targets(patch).into_iter().collect();
                correction_history.push(json!({
                    "kind": role,
                    "patchId": pid,
                    "changeSetId": cs_id,
                    "actor": patch.author,
                    "intent": patch.intent,
                    "reverts": reverts,
                    "parents": patch.parents,
                    "signatureVerified": sig_ok,
                    "independentlySigned": true,
                }));
            }

            let hosted_patch_status = live_prop.map_or_else(
                || h.outcome_str(),
                |p| {
                    if p.clean {
                        h.verification_str()
                    } else {
                        "conflict"
                    }
                },
            );

            patch_views.push(json!({
                "patchId": pid,
                "changeSetId": cs_id,
                "memberIndex": member_index,
                "formatVersion": format_version,
                "intent": patch.intent,
                "actor": patch.author,
                "principal": patch.principal,
                "role": role,
                "dependencies": {
                    "parents": patch.parents,
                    "externalParents": external_parents,
                    "readDeps": patch.read_deps,
                    "targetNodes": touched_nodes,
                    "uncertainDependencies": uncertain_dep,
                },
                "conflicts": {
                    "hasConflict": !active_sups.is_empty() || !causal_confs.is_empty(),
                    "activeSuperpositions": active_sups,
                    "causalConflicts": causal_confs,
                },
                "signatureVerified": sig_ok,
                "finality": {
                    "localState": local_state,
                    "localReason": finality_rec.and_then(|r| r.reason.as_deref()),
                    "excised": self.excised_patch_ids.contains(pid),
                    "rolledBack": finality_rec.is_some_and(|r| r.state == FinalityState::RolledBack),
                    "legacyTentative": finality_rec.is_some_and(|r| r.state == FinalityState::Tentative),
                    "hostedGateStatus": hosted_patch_status,
                },
            }));

            if let Some(m) = membership_opt {
                let group_key = m
                    .change_set_id
                    .clone()
                    .unwrap_or_else(|| format!("v1:{pid}"));
                if !cs_groups.contains_key(&group_key) {
                    cs_order.push(group_key.clone());
                }
                cs_groups.entry(group_key).or_default().push((idx, m, patch));
            }
        }

        let mut handoff_edges = Vec::new();
        for pid in patch_ids {
            let Some(patch) = self.tracks.patch_catalog.get(pid) else {
                continue;
            };
            if !patch_visible_for_policy(self, patch, policy) {
                continue;
            }
            for parent in &patch.parents {
                if let Some(parent_patch) = self.tracks.patch_catalog.get(parent) {
                    if parent_patch.author != patch.author
                        && patch_visible_for_policy(self, parent_patch, policy)
                    {
                        handoff_edges.push(json!({
                            "fromActor": parent_patch.author,
                            "fromPatchId": parent,
                            "fromChangeSetId": patch_to_cs.get(parent).cloned().flatten(),
                            "toActor": patch.author,
                            "toPatchId": pid,
                            "toChangeSetId": patch_to_cs.get(pid).cloned().flatten(),
                        }));
                    }
                }
            }
        }

        let mut change_set_views = Vec::new();
        let mut change_set_ids = Vec::new();
        for group_key in cs_order {
            let Some(items) = cs_groups.get(&group_key) else {
                continue;
            };
            let first_m = &items[0].1;
            let first_patch = items[0].2;
            let member_ids: Vec<String> = items.iter().map(|(_, m, _)| m.patch_id.clone()).collect();
            let cs_member_set: BTreeSet<&str> = member_ids.iter().map(String::as_str).collect();
            let mut cs_settled = 0usize;
            let mut cs_tentative = 0usize;
            let mut cs_excised = 0usize;
            let mut cs_rolled_back = 0usize;
            let mut intra_deps = Vec::new();
            let mut ext_deps = BTreeSet::new();
            let mut cs_conflict_nodes = BTreeSet::new();
            let mut cs_uncertain = false;

            for (_, m, p) in items {
                match self.finality.records.get(&m.patch_id).map(|r| &r.state) {
                    Some(FinalityState::Settled) => cs_settled += 1,
                    Some(FinalityState::Tentative) => cs_tentative += 1,
                    Some(FinalityState::Excised) => cs_excised += 1,
                    Some(FinalityState::RolledBack) => cs_rolled_back += 1,
                    None => {}
                }
                for par in &p.parents {
                    if cs_member_set.contains(par.as_str()) {
                        intra_deps.push(json!({"from": par, "to": m.patch_id}));
                    } else {
                        ext_deps.insert(par.clone());
                    }
                }
                for nid in ket_lang::collect_touched_node_ids(std::slice::from_ref(*p)) {
                    if self
                        .repo
                        .active_superpositions
                        .iter()
                        .any(|s| s.node_id == nid)
                    {
                        cs_conflict_nodes.insert(nid);
                    }
                }
                if p.intent.starts_with(ket_core::schema_change::PREFIX)
                    || p.assumes
                        .iter()
                        .any(|a| matches!(a, Assumption::Query { .. }))
                {
                    cs_uncertain = true;
                }
            }

            let mut excised_siblings = Vec::new();
            let mut is_subset = false;
            if let Some(ref cs_id) = first_m.change_set_id {
                change_set_ids.push(cs_id.clone());
                if let Ok(Some(entry)) = self.lookup_change_set(cs_id) {
                    for pid in entry.patch_ids() {
                        if self.excised_patch_ids.contains(&pid) {
                            excised_siblings.push(pid);
                        } else if !selected_set.contains(pid.as_str())
                            && !base_ids.contains(pid.as_str())
                        {
                            is_subset = true;
                        }
                    }
                }
            }
            let envelope = first_m.envelope.as_ref();
            let intent = envelope
                .map_or(first_patch.intent.as_str(), |e| e.header.intent.as_str())
                .to_owned();
            let cosigners: Vec<String> = envelope.map_or_default(|e| {
                e.cosignatures
                    .iter()
                    .map(|c| c.payload.cosigner_id.clone())
                    .collect()
            });
            let header_parents: Vec<String> = envelope.map_or_else(
                || first_patch.parents.clone(),
                |e| e.header.parents.clone(),
            );
            let app_constraints: Option<&ApplicationConstraints> =
                envelope.map(|e| &e.header.application_constraints);
            let surviving_notice = (!excised_siblings.is_empty()).then_some(
                "Surviving members after excision are not represented as independently authorized without excised siblings",
            );

            change_set_views.push(json!({
                "changeSetId": first_m.change_set_id,
                "formatVersion": first_m.format_version,
                "intent": intent,
                "actor": first_m.author,
                "principal": first_m.principal,
                "memberIds": member_ids,
                "selectedMemberCount": member_ids.len(),
                "totalMemberCount": first_m.member_count,
                "isSubset": is_subset,
                "dependencies": {
                    "headerParents": header_parents,
                    "intraSetDependencies": intra_deps,
                    "externalDependencies": ext_deps.into_iter().collect::<Vec<_>>(),
                    "uncertainDependencies": cs_uncertain,
                },
                "conflicts": {
                    "count": cs_conflict_nodes.len(),
                    "conflictNodeIds": cs_conflict_nodes.into_iter().collect::<Vec<_>>(),
                },
                "applicationConstraints": app_constraints,
                "signatureVerified": true,
                "cosigners": cosigners,
                "envelopePreserved": true,
                "finality": {
                    "local": {
                        "state": if cs_tentative > 0 {
                            "tentative"
                        } else if cs_excised > 0 && cs_settled == 0 {
                            "excised"
                        } else if cs_rolled_back > 0 && cs_settled == 0 {
                            "rolled_back"
                        } else if cs_settled > 0 {
                            "settled"
                        } else {
                            "untracked"
                        },
                        "settledCount": cs_settled,
                        "tentativeCount": cs_tentative,
                        "excisedCount": cs_excised,
                        "rolledBackCount": cs_rolled_back,
                    },
                    "excisions": {
                        "excisedMemberIds": excised_siblings,
                        "survivingSubsetNotice": surviving_notice,
                    },
                    "hostedGates": {
                        "targetTrack": base_track_name,
                        "verification": h.verification_str(),
                        "subsetAuthorizationRequired": is_subset,
                    },
                },
            }));
        }

        let eligible_review = live_prop.and_then(|p| self.eligible_review(p));
        let track_opt = self.tracks.tracks.get(base_track_name);
        let review_status = if live_prop.is_none() {
            h.outcome_str()
        } else if h.is_changes_requested() {
            "changes_requested"
        } else if eligible_review.is_some() {
            "approved"
        } else if track_opt.is_some_and(|t| t.require_approval)
            || constraints.is_subset_of_change_set
        {
            "pending_review"
        } else {
            "approval_optional"
        };

        let mut out = json!({
            "proposal": {
                "slug": slug,
                "revision": current.revision,
                "outcome": h.outcome_str(),
                "intent": proposal_intents.join("; "),
                "proposer": h.proposer,
                "actors": all_actors.into_iter().collect::<Vec<_>>(),
                "memberIds": patch_ids,
                "changeSetIds": change_set_ids,
                "baseTrack": base_track_name,
                "baseFrontier": live_prop.map_or_else(|| h.frontier_str(), |p| p.base_frontier.as_str()),
                "goalId": current.goal_id,
                "dependencies": {
                    "handoffEdges": handoff_edges,
                    "revertedPatchIds": constraints.reverted_patch_ids,
                },
                "conflicts": {
                    "clean": live_prop.is_none_or(|p| p.clean) && constraints.violations.is_empty(),
                    "conflictCount": live_prop.map_or(0, |p| p.conflict_count),
                    "constraintViolations": constraints.violations,
                },
                "subsetAuthorizationRequired": constraints.is_subset_of_change_set,
                "subsetChangeSetIds": constraints.subset_change_set_ids,
                "integrationContextDigestSha512": integration_ctx_digest,
                "correctionHistory": correction_history,
                "resolutionHistory": resolution_history,
                "finality": {
                    "local": {
                        "verifiedLocalOutcome": if local_tentative > 0 {
                            "legacy_tentative"
                        } else if local_rolled_back > 0 {
                            "rolled_back"
                        } else if local_excised > 0 && local_settled == 0 {
                            "excised"
                        } else if local_settled > 0 {
                            "settled"
                        } else {
                            "none"
                        },
                        "settledCount": local_settled,
                        "tentativeCount": local_tentative,
                        "excisedCount": local_excised,
                        "rolledBackCount": local_rolled_back,
                        "legacyTentativePresent": local_tentative > 0,
                    },
                    "excisions": {
                        "excisedPatchIds": excised_patch_ids_in_prop,
                        "excisedSiblingChangeSetIds": constraints.excised_sibling_change_set_ids,
                        "survivingSubsetRequiresReapproval": !constraints.excised_sibling_change_set_ids.is_empty()
                            || !excised_patch_ids_in_prop.is_empty(),
                    },
                    "hostedGates": {
                        "reviewStatus": review_status,
                        "verificationStatus": h.verification_str(),
                        "approvalRequired": track_opt.is_some_and(|t| t.require_approval)
                            || constraints.is_subset_of_change_set,
                        "approved": eligible_review.is_some(),
                        "approverId": eligible_review.as_ref().map(|r| r.approver_id.as_str()),
                        "approvalVersion": eligible_review.as_ref().map(|r| r.approval_version.unwrap_or(2)),
                        "minVerificationTier": track_opt.map(|t| t.min_verification_tier.as_str()),
                        "integrationContextDigestSha512": integration_ctx_digest,
                    },
                },
            },
            "changeSets": change_set_views,
            "patches": patch_views,
        });
        self.redaction_snapshot().redact_json_value(&mut out);
        out
    }

    /// Build a bounded, capability-filtered multi-level (proposal, change-set, patch) provenance
    /// and separated finality summary for `ket_status` (local workspace and daemon snapshots).
    pub fn build_status_provenance_summary(
        &self,
        policy: Option<&CapabilityPolicy>,
        include_details: bool,
    ) -> (Value, bool) {
        let mut acl_filtered = false;
        let limit = if include_details {
            usize::MAX
        } else {
            STATUS_PROVENANCE_LIMIT
        };

        let mut visible_change_sets = Vec::new();
        let mut visible_patches = Vec::new();
        let mut local_settled = 0usize;
        let mut local_tentative = 0usize;
        let mut local_excised = 0usize;
        let mut local_rolled_back = 0usize;
        let mut visible_excised_ids = Vec::new();

        let entries: Vec<AuditLogEntry> = self.audit_entries().unwrap_or_default();
        for entry in entries.iter().rev() {
            let patches = entry.causal_patches();
            let mut cs_visible_member_ids = Vec::new();
            let mut cs_settled = 0usize;
            let mut cs_tentative = 0usize;
            let mut cs_excised = 0usize;
            let mut cs_rolled_back = 0usize;
            let mut cs_hidden = 0usize;
            let mut cs_conflict_nodes = BTreeSet::new();
            let mut cs_parents = BTreeSet::new();

            for patch in &patches {
                if !patch_visible_for_policy(self, patch, policy) {
                    cs_hidden += 1;
                    acl_filtered = true;
                    continue;
                }
                let excised = self.excised_patch_ids.contains(&patch.id);
                let rec = self.finality.records.get(&patch.id);
                match rec.map(|r| &r.state) {
                    Some(FinalityState::Settled) => {
                        local_settled += 1;
                        cs_settled += 1;
                    }
                    Some(FinalityState::Tentative) => {
                        local_tentative += 1;
                        cs_tentative += 1;
                    }
                    Some(FinalityState::Excised) => {
                        local_excised += 1;
                        cs_excised += 1;
                        visible_excised_ids.push(patch.id.clone());
                    }
                    Some(FinalityState::RolledBack) => {
                        local_rolled_back += 1;
                        cs_rolled_back += 1;
                    }
                    None => {
                        if excised {
                            local_excised += 1;
                            cs_excised += 1;
                            visible_excised_ids.push(patch.id.clone());
                        }
                    }
                }
                let touched = ket_lang::collect_touched_node_ids(std::slice::from_ref(patch));
                let has_conflict = touched.iter().any(|nid| {
                    self.repo
                        .active_superpositions
                        .iter()
                        .any(|s| s.node_id == *nid)
                }) || self
                    .repo
                    .active_causal_conflicts
                    .iter()
                    .any(|c| c.patch_id == patch.id);
                for nid in &touched {
                    if self
                        .repo
                        .active_superpositions
                        .iter()
                        .any(|s| s.node_id == *nid)
                    {
                        cs_conflict_nodes.insert(nid.clone());
                    }
                }
                for par in &patch.parents {
                    cs_parents.insert(par.clone());
                }
                cs_visible_member_ids.push(patch.id.clone());
                if visible_patches.len() < limit {
                    let compact_intent: String = if include_details {
                        patch.intent.clone()
                    } else {
                        patch.intent.chars().take(120).collect()
                    };
                    let compact_parents: Vec<&String> = if include_details {
                        patch.parents.iter().collect()
                    } else {
                        patch.parents.iter().take(STATUS_PROVENANCE_LIMIT).collect()
                    };
                    let compact_read_deps: Vec<&String> = if include_details {
                        patch.read_deps.iter().collect()
                    } else {
                        patch.read_deps.iter().take(STATUS_PROVENANCE_LIMIT).collect()
                    };
                    visible_patches.push(json!({
                        "patchId": patch.id,
                        "changeSetId": entry.change_set_id(),
                        "formatVersion": if entry.is_v2() { "ket-change-set-v1" } else { "ket-patch-v1" },
                        "intent": compact_intent,
                        "actor": patch.author,
                        "dependencies": {
                            "parents": compact_parents,
                            "readDeps": compact_read_deps,
                        },
                        "conflicts": {
                            "hasConflict": has_conflict,
                        },
                        "finality": {
                            "localState": local_finality_label(rec.map(|r| &r.state)),
                            "excised": excised,
                            "legacyTentative": rec.is_some_and(|r| r.state == FinalityState::Tentative),
                        },
                    }));
                }
            }

            if !cs_visible_member_ids.is_empty() && visible_change_sets.len() < limit {
                let env = entry.envelope();
                let intent_raw = env
                    .map(|e| e.header.intent.as_str())
                    .or_else(|| patches.first().map(|p| p.intent.as_str()))
                    .unwrap_or_default();
                let intent: String = if include_details {
                    intent_raw.to_owned()
                } else {
                    intent_raw.chars().take(120).collect()
                };
                let actor = env
                    .map(|e| e.header.author.as_str())
                    .or_else(|| patches.first().map(|p| p.author.as_str()))
                    .unwrap_or_default();
                let compact_members: Vec<&String> = if include_details {
                    cs_visible_member_ids.iter().collect()
                } else {
                    cs_visible_member_ids
                        .iter()
                        .take(STATUS_PROVENANCE_LIMIT)
                        .collect()
                };
                let compact_cs_parents: Vec<String> = if include_details {
                    cs_parents.into_iter().collect()
                } else {
                    cs_parents
                        .into_iter()
                        .take(STATUS_PROVENANCE_LIMIT)
                        .collect()
                };
                let mut cs_item = json!({
                    "changeSetId": entry.change_set_id(),
                    "formatVersion": if entry.is_v2() { "ket-change-set-v1" } else { "ket-patch-v1" },
                    "intent": intent,
                    "actor": actor,
                    "memberIds": compact_members,
                    "dependencies": {
                        "parents": compact_cs_parents,
                    },
                    "conflicts": {
                        "count": cs_conflict_nodes.len(),
                    },
                    "finality": {
                        "local": {
                            "settledCount": cs_settled,
                            "tentativeCount": cs_tentative,
                            "excisedCount": cs_excised,
                            "rolledBackCount": cs_rolled_back,
                        },
                        "excised": cs_excised > 0,
                    },
                });
                if policy.is_none() {
                    cs_item["totalMemberCount"] = json!(entry.member_count());
                } else if cs_hidden > 0 {
                    cs_item["filtered"] = json!(true);
                }
                visible_change_sets.push(cs_item);
            }
        }

        let mut visible_proposals = Vec::new();
        let mut open_count = 0usize;
        let mut pending_review_count = 0usize;
        let mut checks_failed_count = 0usize;
        let mut ready_count = 0usize;
        let mut blocked_count = 0usize;

        for (slug, prop) in &self.tracks.proposals {
            if let Some(pol) = policy {
                let eff = super::access::EffectivePolicy {
                    policy: pol.clone(),
                    cert: None,
                };
                if !self.may_review_revision(prop, &eff) {
                    acl_filtered = true;
                    continue;
                }
            }
            open_count += 1;
            let levels = self.build_proposal_review_levels(slug, policy);
            let pview = &levels["proposal"];
            if pview["finality"]["hostedGates"]["reviewStatus"].as_str() == Some("pending_review") {
                pending_review_count += 1;
            }
            match pview["finality"]["hostedGates"]["verificationStatus"].as_str() {
                Some("checks_failed") => checks_failed_count += 1,
                Some("passed")
                    if pview["conflicts"]["clean"] == true
                        && (pview["finality"]["hostedGates"]["approvalRequired"] == false
                            || pview["finality"]["hostedGates"]["approved"] == true) =>
                {
                    ready_count += 1;
                }
                _ => {}
            }
            if pview["conflicts"]["clean"] == false {
                blocked_count += 1;
            }
            if visible_proposals.len() < limit {
                visible_proposals.push(pview.clone());
            }
        }

        let mut out = json!({
            "changeSetSummaries": visible_change_sets,
            "patchSummaries": visible_patches,
            "proposalSummaries": visible_proposals,
            "finalitySeparation": {
                "local": {
                    "settledCount": local_settled,
                    "tentativeCount": local_tentative,
                    "excisedCount": local_excised,
                    "rolledBackCount": local_rolled_back,
                    "legacyTentativePresent": local_tentative > 0,
                },
                "excisions": {
                    "count": visible_excised_ids.len(),
                    "excisedPatchIds": if include_details {
                        visible_excised_ids
                    } else {
                        visible_excised_ids.into_iter().take(STATUS_PROVENANCE_LIMIT).collect()
                    },
                },
                "hostedGates": {
                    "openProposals": open_count,
                    "pendingReview": pending_review_count,
                    "checksFailed": checks_failed_count,
                    "ready": ready_count,
                    "blocked": blocked_count,
                },
            },
        });
        self.redaction_snapshot().redact_json_value(&mut out);
        (out, acl_filtered)
    }

    /// Filter top-level `finality` entries in a `ket_status` response so restricted policies
    /// never observe finality records or counts for hidden patches.
    pub(super) fn filter_status_finality_for_policy(
        &self,
        status: &mut Value,
        policy: Option<&CapabilityPolicy>,
    ) -> bool {
        let Some(pol) = policy else {
            return false;
        };
        let mut filtered = false;
        let mut settled = 0usize;
        let mut tentative = 0usize;
        let mut excised = 0usize;
        let mut rolled_back = 0usize;
        if let Some(map) = status.get_mut("finality").and_then(Value::as_object_mut) {
            let before = map.len();
            map.retain(|pid, _| {
                self.tracks
                    .patch_catalog
                    .get(pid)
                    .is_some_and(|p| patch_visible_for_policy(self, p, Some(pol)))
            });
            if map.len() < before {
                filtered = true;
            }
            let mut total_visible = 0usize;
            for (pid, rec) in &self.finality.records {
                let visible = self
                    .tracks
                    .patch_catalog
                    .get(pid)
                    .is_some_and(|p| patch_visible_for_policy(self, p, Some(pol)));
                if !visible {
                    filtered = true;
                    continue;
                }
                total_visible += 1;
                match rec.state {
                    FinalityState::Settled => settled += 1,
                    FinalityState::Tentative => tentative += 1,
                    FinalityState::Excised => excised += 1,
                    FinalityState::RolledBack => rolled_back += 1,
                }
            }
            status["finalityCount"] = json!(total_visible);
            status["finalityByState"] = json!({
                "tentative": tentative,
                "settled": settled,
                "excised": excised,
                "rolled_back": rolled_back,
            });
        }
        filtered
    }

    /// Filter a `tracks_full_snapshot_json` proposals list for `policy`, enriching each visible
    /// proposal with its multi-level provenance summary without exposing restricted proposals.
    pub fn filter_tracks_snapshot_for_policy(
        &self,
        mut raw: Value,
        policy: Option<&CapabilityPolicy>,
    ) -> Value {
        let mut acl_filtered = false;
        if let Some(arr) = raw["proposals"].as_array_mut() {
            let mut filtered_items = Vec::with_capacity(arr.len());
            for mut item in std::mem::take(arr) {
                let Some(slug) = item["slug"].as_str().map(str::to_owned) else {
                    continue;
                };
                if let Some(pol) = policy {
                    let eff = super::access::EffectivePolicy {
                        policy: pol.clone(),
                        cert: None,
                    };
                    if !self
                        .tracks
                        .proposals
                        .get(&slug)
                        .is_some_and(|p| self.may_review_revision(p, &eff))
                    {
                        acl_filtered = true;
                        continue;
                    }
                }
                let levels = self.build_proposal_review_levels(&slug, policy);
                if !levels.is_null() {
                    item["reviewLevels"] = levels;
                }
                filtered_items.push(item);
            }
            *arr = filtered_items;
        }
        if acl_filtered {
            raw["filtered"] = json!(true);
        }
        raw
    }

    /// Helper to verify a v2 change-set patch inside `MemberPatchPayload` against a standalone
    /// `ChangeSetEnvelope` and `MemberInclusionProof` (used by offline bundles and hosted intake).
    pub(crate) fn verify_external_change_set_member(
        patch: &CausalPatch,
        envelope: &ChangeSetEnvelope,
        proof: &ket_crypto::change_set::MemberInclusionProof,
        expected_repository: &RepositoryBinding,
        keys: &ket_crypto::KeyRegistry,
    ) -> Result<(), String> {
        let empty_cosigners = BTreeMap::new();
        verify_envelope_crypto(
            envelope,
            expected_repository,
            keys,
            None,
            &empty_cosigners,
            false,
            None,
        )
        .map_err(|e| format!("Invalid change-set envelope '{}': {e}", envelope.change_set_id))?;
        let member = MemberPatchPayload::from_causal_patch(patch).map_err(|e| e.to_string())?;
        if member.author != envelope.header.author
            || member.principal != envelope.header.principal
            || member.base_frontier != envelope.header.base_frontier
        {
            return Err(format!(
                "Member '{}' disagrees with immutable change-set header '{}'",
                patch.id, envelope.change_set_id
            ));
        }
        verify_inclusion_proof(
            &member,
            proof,
            envelope.header.member_count,
            &envelope.header.members_root_sha512,
        )
        .map(|_| ())
        .map_err(|e| {
            format!(
                "Invalid Merkle inclusion proof for '{}' in '{}': {e}",
                patch.id, envelope.change_set_id
            )
        })
    }
}
