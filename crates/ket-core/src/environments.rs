use crate::algebra::apply_patch_set;
use crate::graph::SemanticGraph;
use crate::types::{
    CausalConflict, CausalPatch, FrontierId, PatchId, StructuralConflict, SuperpositionNode,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalEventKind {
    Created,
    Refreshed,
    Approved,
    Promoted,
    Deleted,
}

impl ProposalEventKind {
    pub const fn as_event_name(&self) -> &'static str {
        match self {
            Self::Created => "proposal.created",
            Self::Refreshed => "proposal.refreshed",
            Self::Approved => "proposal.approved",
            Self::Promoted => "proposal.promoted",
            Self::Deleted => "proposal.deleted",
        }
    }
}

/// Vendor-neutral Proposal lifecycle event emitted by `ket`.
///
/// Fired whenever a Proposal is created, algebraically refreshed onto a new base Frontier,
/// approved, promoted, or deleted. External consumers (`KetHub`, Vercel, Cloudflare, CI)
/// subscribe via SSE or webhooks and track any deployment URLs or build status externally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProposalEvent {
    pub kind: ProposalEventKind,
    pub slug: String,
    pub base_env: String,
    pub base_frontier: FrontierId,
    pub patch_ids: Vec<PatchId>,
    pub rebase_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_ref: Option<String>,
}

pub trait ProposalHook: Send + Sync {
    fn on_proposal_event(&self, event: &ProposalEvent);
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvironmentState {
    pub name: String,
    pub frontier_index: usize,
    pub patch_ids: Vec<PatchId>,
    #[serde(default, alias = "requireHumanApproval")]
    pub require_approval: bool,
}

impl EnvironmentState {
    pub fn frontier_label(&self) -> String {
        format!("{}@F{}", self.name, self.frontier_index)
    }
}

/// Compute a canonical SHA-512 digest over a proposal's ordered `patch_ids`.
pub fn proposal_patch_ids_digest(patch_ids: &[PatchId]) -> String {
    let mut h = Sha512::new();
    h.update(b"ket-proposal-patches-v1:");
    let encoded = serde_json::to_vec(patch_ids).unwrap_or_default();
    h.update(&encoded);
    hex::encode(h.finalize())
}

/// Cryptographically bound approval record attached to a [`Proposal`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProposalApprovalRecord {
    pub workspace_id: String,
    pub slug: String,
    pub target_env: String,
    pub base_frontier: FrontierId,
    pub patch_ids_digest: String,
    pub approver_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_id: Option<String>,
    pub nonce: String,
    pub timestamp: u64,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Proposal {
    pub slug: String,
    pub author: String,
    #[serde(default)]
    pub authors: Vec<String>,
    pub base_env: String,
    pub base_frontier: FrontierId,
    pub patch_ids: Vec<PatchId>,
    pub rebase_count: u32,
    pub approved_by: Vec<String>,
    #[serde(default)]
    pub approvals: Vec<ProposalApprovalRecord>,
    pub clean: bool,
    pub conflict_count: usize,
}

impl Proposal {
    /// Return the canonical SHA-512 digest of this proposal's ordered patch list.
    pub fn patch_ids_digest(&self) -> String {
        proposal_patch_ids_digest(&self.patch_ids)
    }

    /// Return the deduplicated set of all authors associated with this proposal.
    pub fn all_authors(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for author in &self.authors {
            if !author.is_empty() {
                out.insert(author.clone());
            }
        }
        if !self.author.is_empty() {
            out.insert(self.author.clone());
        }
        out
    }

    /// Clear all stored proposal approvals (e.g. after rebase or patch excision).
    pub fn clear_approvals(&mut self) {
        self.approved_by.clear();
        self.approvals.clear();
    }

    /// Remove all approvals authored by `actor_id` (e.g. on actor revocation).
    pub fn remove_approvals_for(&mut self, actor_id: &str) {
        self.approved_by.retain(|actor| actor != actor_id);
        self.approvals.retain(|rec| rec.approver_id != actor_id);
    }

    /// Check whether this proposal has an approval valid for promoting to `to_env`.
    pub fn has_approval_for(&self, to_env: &str) -> bool {
        let authors = self.all_authors();
        if !self.approvals.is_empty() {
            let digest = self.patch_ids_digest();
            return self.approvals.iter().any(|rec| {
                rec.slug == self.slug
                    && rec.target_env == to_env
                    && rec.base_frontier == self.base_frontier
                    && rec.patch_ids_digest == digest
                    && !authors.contains(&rec.approver_id)
            });
        }
        self.approved_by
            .iter()
            .any(|approver| !authors.contains(approver))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComposedProposalResult {
    pub proposal: Proposal,
    pub source_slugs: Vec<String>,
    pub structural_conflicts: Vec<StructuralConflict>,
    pub superpositions: Vec<SuperpositionNode>,
    pub causal_conflicts: Vec<CausalConflict>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedEnvState {
    pub environments: BTreeMap<String, EnvironmentState>,
    pub proposals: BTreeMap<String, Proposal>,
    pub patch_catalog: BTreeMap<PatchId, CausalPatch>,
    #[serde(default)]
    pub excised_patch_ids: BTreeSet<PatchId>,
}

pub struct EnvironmentManager {
    pub base_graph: SemanticGraph,
    pub environments: BTreeMap<String, EnvironmentState>,
    pub proposals: BTreeMap<String, Proposal>,
    pub patch_catalog: BTreeMap<PatchId, CausalPatch>,
    proposal_hooks: Vec<Box<dyn ProposalHook>>,
    pub emitted_events: Vec<ProposalEvent>,
}

impl std::fmt::Debug for EnvironmentManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvironmentManager")
            .field("environments", &self.environments)
            .field("proposals", &self.proposals)
            .field("emitted_events", &self.emitted_events.len())
            .finish_non_exhaustive()
    }
}

impl EnvironmentManager {
    pub fn new(base_graph: SemanticGraph) -> Self {
        let mut environments = BTreeMap::new();
        environments.insert(
            "dev".to_string(),
            EnvironmentState {
                name: "dev".to_string(),
                frontier_index: 0,
                patch_ids: vec![],
                require_approval: false,
            },
        );
        environments.insert(
            "staging".to_string(),
            EnvironmentState {
                name: "staging".to_string(),
                frontier_index: 0,
                patch_ids: vec![],
                require_approval: false,
            },
        );
        environments.insert(
            "prod".to_string(),
            EnvironmentState {
                name: "prod".to_string(),
                frontier_index: 0,
                patch_ids: vec![],
                require_approval: true,
            },
        );
        Self {
            base_graph,
            environments,
            proposals: BTreeMap::new(),
            patch_catalog: BTreeMap::new(),
            proposal_hooks: Vec::new(),
            emitted_events: Vec::new(),
        }
    }

    /// Resolve the default base environment for a new proposal using an optional configured
    /// `environments.defaultProposalBase` value, falling back to an approval-gated or configured environment.
    pub fn default_proposal_base(&self, configured: Option<&str>) -> String {
        if let Some(name) = configured.map(str::trim).filter(|s| !s.is_empty()) {
            return name.to_string();
        }
        if let Some(gated) = self
            .environments
            .values()
            .find(|env| env.require_approval)
        {
            return gated.name.clone();
        }
        self.environments
            .keys()
            .next()
            .cloned()
            .unwrap_or_else(|| "prod".to_string())
    }

    pub fn register_proposal_hook(&mut self, hook: Box<dyn ProposalHook>) {
        self.proposal_hooks.push(hook);
    }

    fn emit_event(&mut self, event: ProposalEvent) {
        for hook in &self.proposal_hooks {
            hook.on_proposal_event(&event);
        }
        self.emitted_events.push(event);
    }

    pub fn record_patch(&mut self, patch: CausalPatch) {
        self.patch_catalog.insert(patch.id.clone(), patch);
    }

    pub fn set_require_approval(
        &mut self,
        env_name: &str,
        require_approval: bool,
    ) -> Result<EnvironmentState, String> {
        let env = self
            .environments
            .get_mut(env_name)
            .ok_or_else(|| format!("Unknown environment: {env_name}"))?;
        env.require_approval = require_approval;
        Ok(env.clone())
    }

    /// Validate that a single patch can land cleanly into `env_name` without mutating state.
    pub fn validate_land_in_env(
        &self,
        env_name: &str,
        patch: &CausalPatch,
    ) -> Result<(), String> {
        self.validate_land_batch(&[(env_name, patch)])
    }

    /// Validate that a batch of `(env_name, patch)` landings can all be applied cleanly
    /// without mutating environment state.
    pub fn validate_land_batch(&self, lands: &[(&str, &CausalPatch)]) -> Result<(), String> {
        let mut staged_ids: BTreeMap<&str, Vec<PatchId>> = BTreeMap::new();
        let mut temp_catalog: BTreeMap<PatchId, &CausalPatch> = BTreeMap::new();
        for &(env_name, patch) in lands {
            let env_ref = self
                .environments
                .get(env_name)
                .ok_or_else(|| format!("Unknown environment: {env_name}"))?;
            if env_ref.require_approval && !patch.co_signed {
                return Err(format!(
                    "Direct landing into {env_name} requires independent approval; use proposal promotion or a verified co-signature"
                ));
            }
            temp_catalog.insert(patch.id.clone(), patch);
            let ids = staged_ids
                .entry(env_name)
                .or_insert_with(|| env_ref.patch_ids.clone());
            if !ids.contains(&patch.id) {
                ids.push(patch.id.clone());
                let mut graph = self.base_graph.clone();
                for pid in ids.iter() {
                    let Some(p) = temp_catalog
                        .get(pid)
                        .copied()
                        .or_else(|| self.patch_catalog.get(pid))
                    else {
                        continue;
                    };
                    let res = apply_patch_set(&graph, std::slice::from_ref(p));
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
                }
            }
        }
        Ok(())
    }

    pub fn land_in_env(&mut self, env_name: &str, patch: CausalPatch) -> Result<String, String> {
        let env_ref = self
            .environments
            .get(env_name)
            .ok_or_else(|| format!("Unknown environment: {env_name}"))?;
        if env_ref.require_approval && !patch.co_signed {
            return Err(format!(
                "Direct landing into {env_name} requires independent approval; use proposal promotion or a verified co-signature"
            ));
        }
        let existing_ids = env_ref.patch_ids.clone();
        let patch_id = patch.id.clone();
        self.record_patch(patch);
        if !existing_ids.contains(&patch_id) {
            let mut candidate_ids = existing_ids;
            candidate_ids.push(patch_id);
            let _ = self.materialize_graph(&candidate_ids)?;
            let env = self
                .environments
                .get_mut(env_name)
                .ok_or_else(|| format!("Unknown environment: {env_name}"))?;
            env.patch_ids = candidate_ids;
            env.frontier_index += 1;
        }
        let label = self
            .environments
            .get(env_name)
            .ok_or_else(|| format!("Unknown environment: {env_name}"))?
            .frontier_label();
        self.refresh_all_proposals();
        Ok(label)
    }

    /// Append a patch into `env_name` whose clean materialization over the prior environment
    /// graph has already been verified incrementally (`O(1)` instead of `O(total_history)`).
    pub fn land_preverified_in_env(
        &mut self,
        env_name: &str,
        patch: CausalPatch,
    ) -> Result<String, String> {
        let env_ref = self
            .environments
            .get(env_name)
            .ok_or_else(|| format!("Unknown environment: {env_name}"))?;
        if env_ref.require_approval && !patch.co_signed {
            return Err(format!(
                "Direct landing into {env_name} requires independent approval; use proposal promotion or a verified co-signature"
            ));
        }
        let patch_id = patch.id.clone();
        let already_present = env_ref.patch_ids.contains(&patch_id);
        self.record_patch(patch);
        if !already_present {
            let env = self
                .environments
                .get_mut(env_name)
                .ok_or_else(|| format!("Unknown environment: {env_name}"))?;
            env.patch_ids.push(patch_id);
            env.frontier_index += 1;
        }
        let label = self
            .environments
            .get(env_name)
            .ok_or_else(|| format!("Unknown environment: {env_name}"))?
            .frontier_label();
        if !self.proposals.is_empty() {
            self.refresh_all_proposals();
        }
        Ok(label)
    }

    /// Materialize an environment graph by applying its ordered patch history sequentially.
    pub fn materialize_graph(&self, patch_ids: &[PatchId]) -> Result<SemanticGraph, String> {
        let mut graph = self.base_graph.clone();
        for pid in patch_ids {
            let Some(p) = self.patch_catalog.get(pid) else {
                continue;
            };
            let res = apply_patch_set(&graph, std::slice::from_ref(p));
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
        }
        Ok(graph)
    }

    fn derive_authors_from_catalog(&self, patch_ids: &[PatchId], fallback: &str) -> Vec<String> {
        let mut derived = BTreeSet::new();
        for pid in patch_ids {
            if let Some(patch) = self.patch_catalog.get(pid) {
                if !patch.author.is_empty() {
                    derived.insert(patch.author.clone());
                }
                if let Some(ref principal) = patch.principal {
                    if !principal.actor_id.is_empty() {
                        derived.insert(principal.actor_id.clone());
                    }
                }
            }
        }
        if derived.is_empty() && !fallback.is_empty() {
            derived.insert(fallback.to_string());
        }
        derived.into_iter().collect()
    }

    pub fn create_proposal(
        &mut self,
        slug: &str,
        author: &str,
        base_env: &str,
        patch_ids: Vec<PatchId>,
    ) -> Result<Proposal, String> {
        let authors = self.derive_authors_from_catalog(&patch_ids, author);
        self.create_proposal_with_authors(slug, authors, base_env, patch_ids)
    }

    /// Create a new proposal with explicitly verified authors, rejecting duplicate slugs.
    pub fn create_proposal_with_authors(
        &mut self,
        slug: &str,
        authors: Vec<String>,
        base_env: &str,
        patch_ids: Vec<PatchId>,
    ) -> Result<Proposal, String> {
        if slug.trim().is_empty() {
            return Err("Proposal slug cannot be empty".into());
        }
        if self.proposals.contains_key(slug) {
            return Err(format!("Proposal {slug} already exists"));
        }
        let env = self
            .environments
            .get(base_env)
            .ok_or_else(|| format!("Unknown base environment: {base_env}"))?
            .clone();

        let base_env_graph = self.materialize_graph(&env.patch_ids)?;
        let base_set: BTreeSet<&str> = env.patch_ids.iter().map(String::as_str).collect();
        let proposal_patches: Vec<CausalPatch> = patch_ids
            .iter()
            .filter(|id| !base_set.contains(id.as_str()))
            .filter_map(|id| self.patch_catalog.get(id).cloned())
            .collect();
        let res = apply_patch_set(&base_env_graph, &proposal_patches);
        let conflicts = res.structural_conflicts.len()
            + res.superpositions.len()
            + res.causal_conflicts.len();

        let normalized_authors: Vec<String> = authors
            .into_iter()
            .filter(|a| !a.trim().is_empty())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let primary_author = normalized_authors.first().cloned().unwrap_or_default();

        let prop = Proposal {
            slug: slug.to_string(),
            author: primary_author,
            authors: normalized_authors,
            base_env: base_env.to_string(),
            base_frontier: env.frontier_label(),
            patch_ids: patch_ids.clone(),
            rebase_count: 0,
            approved_by: vec![],
            approvals: vec![],
            clean: conflicts == 0,
            conflict_count: conflicts,
        };
        self.proposals.insert(slug.to_string(), prop.clone());
        self.emit_event(ProposalEvent {
            kind: ProposalEventKind::Created,
            slug: prop.slug.clone(),
            base_env: prop.base_env.clone(),
            base_frontier: prop.base_frontier.clone(),
            patch_ids,
            rebase_count: 0,
            git_ref: Some(format!("refs/ket/proposals/{slug}")),
        });
        Ok(prop)
    }

    /// Algebraically combine two or more proposals onto a shared base environment,
    /// surfacing any cross-proposal superpositions or causal/structural conflicts.
    pub fn compose_proposals(
        &mut self,
        slug: &str,
        author: &str,
        source_slugs: &[String],
        base_env_override: Option<&str>,
    ) -> Result<ComposedProposalResult, String> {
        self.compose_proposals_with_authors(slug, None, author, source_slugs, base_env_override)
    }

    /// Algebraically combine two or more proposals with optional explicitly verified authors.
    pub fn compose_proposals_with_authors(
        &mut self,
        slug: &str,
        verified_authors: Option<Vec<String>>,
        fallback_author: &str,
        source_slugs: &[String],
        base_env_override: Option<&str>,
    ) -> Result<ComposedProposalResult, String> {
        if slug.trim().is_empty() {
            return Err("Composed proposal slug cannot be empty".into());
        }
        if self.proposals.contains_key(slug) {
            return Err(format!("Proposal {slug} already exists"));
        }
        if source_slugs.len() < 2 {
            return Err("Combining proposals requires at least two source proposal slugs".into());
        }
        let mut unique_sources = BTreeSet::new();
        let mut sources = Vec::with_capacity(source_slugs.len());
        for src in source_slugs {
            if !unique_sources.insert(src.as_str()) {
                return Err(format!("Duplicate source proposal slug: {src}"));
            }
            let prop = self
                .proposals
                .get(src)
                .cloned()
                .ok_or_else(|| format!("Unknown source proposal: {src}"))?;
            sources.push(prop);
        }

        let base_env_name = if let Some(name) = base_env_override {
            name.to_string()
        } else {
            let first = sources[0].base_env.clone();
            if sources.iter().any(|p| p.base_env != first) {
                return Err(
                    "Source proposals have different base environments; specify --base / baseEnv explicitly"
                        .into(),
                );
            }
            first
        };
        let env = self
            .environments
            .get(&base_env_name)
            .ok_or_else(|| format!("Unknown base environment: {base_env_name}"))?
            .clone();

        let mut combined_ids = Vec::new();
        let mut seen_ids = BTreeSet::new();
        for prop in &sources {
            for pid in &prop.patch_ids {
                if seen_ids.insert(pid.clone()) {
                    combined_ids.push(pid.clone());
                }
            }
        }

        let base_env_graph = self.materialize_graph(&env.patch_ids)?;
        let base_set: BTreeSet<&str> = env.patch_ids.iter().map(String::as_str).collect();
        let combined_patches: Vec<CausalPatch> = combined_ids
            .iter()
            .filter(|id| !base_set.contains(id.as_str()))
            .filter_map(|id| self.patch_catalog.get(id).cloned())
            .collect();
        let res = apply_patch_set(&base_env_graph, &combined_patches);
        let conflicts = res.structural_conflicts.len()
            + res.superpositions.len()
            + res.causal_conflicts.len();

        let derived_authors: Vec<String> = if let Some(explicit) = verified_authors {
            explicit
                .into_iter()
                .filter(|a| !a.trim().is_empty())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        } else {
            let mut set: BTreeSet<String> = self
                .derive_authors_from_catalog(&combined_ids, "")
                .into_iter()
                .collect();
            for prop in &sources {
                set.extend(prop.all_authors());
            }
            if set.is_empty() && !fallback_author.is_empty() {
                set.insert(fallback_author.to_string());
            }
            set.into_iter().collect()
        };
        let primary_author = derived_authors.first().cloned().unwrap_or_default();

        let prop = Proposal {
            slug: slug.to_string(),
            author: primary_author,
            authors: derived_authors,
            base_env: base_env_name,
            base_frontier: env.frontier_label(),
            patch_ids: combined_ids.clone(),
            rebase_count: 0,
            approved_by: vec![],
            approvals: vec![],
            clean: conflicts == 0,
            conflict_count: conflicts,
        };
        self.proposals.insert(slug.to_string(), prop.clone());
        self.emit_event(ProposalEvent {
            kind: ProposalEventKind::Created,
            slug: prop.slug.clone(),
            base_env: prop.base_env.clone(),
            base_frontier: prop.base_frontier.clone(),
            patch_ids: combined_ids,
            rebase_count: 0,
            git_ref: Some(format!("refs/ket/proposals/{slug}")),
        });
        Ok(ComposedProposalResult {
            proposal: prop,
            source_slugs: source_slugs.to_vec(),
            structural_conflicts: res.structural_conflicts,
            superpositions: res.superpositions,
            causal_conflicts: res.causal_conflicts,
        })
    }

    /// Compute the merged patch list for promoting a proposal without mutating environment state.
    pub fn proposal_promotion_plan(
        &self,
        slug: &str,
        to_env: &str,
    ) -> Result<(Vec<PatchId>, Vec<PatchId>), String> {
        let prop = self
            .proposals
            .get(slug)
            .ok_or_else(|| format!("Unknown proposal: {slug}"))?;
        let target = self
            .environments
            .get(to_env)
            .ok_or_else(|| format!("Unknown target environment: {to_env}"))?;
        if !prop.clean || prop.conflict_count > 0 {
            return Err(format!(
                "Cannot promote proposal:{slug} with {} unresolved conflict(s)",
                prop.conflict_count
            ));
        }
        if target.require_approval && !prop.has_approval_for(to_env) {
            return Err(format!(
                "Promotion to {to_env} requires approval on proposal:{slug}"
            ));
        }
        let mut merged_ids = target.patch_ids.clone();
        for pid in &prop.patch_ids {
            if !merged_ids.contains(pid) {
                merged_ids.push(pid.clone());
            }
        }
        Ok((target.patch_ids.clone(), merged_ids))
    }

    /// Compute the merged patch list for promoting an environment without mutating state.
    pub fn env_promotion_plan(
        &self,
        from_env: &str,
        to_env: &str,
    ) -> Result<(Vec<PatchId>, Vec<PatchId>), String> {
        let src = self
            .environments
            .get(from_env)
            .ok_or_else(|| format!("Unknown source environment: {from_env}"))?;
        let dst = self
            .environments
            .get(to_env)
            .ok_or_else(|| format!("Unknown target environment: {to_env}"))?;
        if dst.require_approval {
            return Err(format!(
                "Promoting {from_env} -> {to_env} requires approval; use approved proposal promotion"
            ));
        }
        let mut merged_ids = dst.patch_ids.clone();
        for pid in &src.patch_ids {
            if !merged_ids.contains(pid) {
                merged_ids.push(pid.clone());
            }
        }
        Ok((dst.patch_ids.clone(), merged_ids))
    }

    pub fn approve_proposal(&mut self, slug: &str, approver_id: &str) -> Result<Proposal, String> {
        let prop = {
            let prop = self
                .proposals
                .get_mut(slug)
                .ok_or_else(|| format!("Unknown proposal: {slug}"))?;
            if prop.all_authors().contains(approver_id) {
                return Err(format!(
                    "Proposal author {approver_id} cannot self-approve proposal:{slug}"
                ));
            }
            if !prop.approved_by.contains(&approver_id.to_string()) {
                prop.approved_by.push(approver_id.to_string());
            }
            prop.clone()
        };
        self.emit_event(ProposalEvent {
            kind: ProposalEventKind::Approved,
            slug: prop.slug.clone(),
            base_env: prop.base_env.clone(),
            base_frontier: prop.base_frontier.clone(),
            patch_ids: prop.patch_ids.clone(),
            rebase_count: prop.rebase_count,
            git_ref: Some(format!("refs/ket/proposals/{slug}")),
        });
        Ok(prop)
    }

    /// Record a cryptographically verified structured approval bound to this proposal's
    /// workspace, slug, target environment, base frontier, and patch set digest.
    pub fn record_proposal_approval(
        &mut self,
        slug: &str,
        record: ProposalApprovalRecord,
    ) -> Result<Proposal, String> {
        if !self.environments.contains_key(&record.target_env) {
            return Err(format!("Unknown target environment: {}", record.target_env));
        }
        let target_env = record.target_env.clone();
        let prop = {
            let prop = self
                .proposals
                .get_mut(slug)
                .ok_or_else(|| format!("Unknown proposal: {slug}"))?;
            if record.slug != prop.slug {
                return Err(format!(
                    "Approval slug mismatch: expected '{}', got '{}'",
                    prop.slug, record.slug
                ));
            }
            if record.base_frontier != prop.base_frontier {
                return Err(format!(
                    "Approval baseFrontier mismatch: expected '{}', got '{}'",
                    prop.base_frontier, record.base_frontier
                ));
            }
            let expected_digest = prop.patch_ids_digest();
            if record.patch_ids_digest != expected_digest {
                return Err("Approval patchIdsDigest does not match current proposal patches".into());
            }
            if prop.all_authors().contains(&record.approver_id) {
                return Err(format!(
                    "Proposal author {} cannot self-approve proposal:{slug}",
                    record.approver_id
                ));
            }
            prop.approvals.retain(|existing| {
                !(existing.approver_id == record.approver_id
                    && existing.target_env == record.target_env)
            });
            if !prop.approved_by.contains(&record.approver_id) {
                prop.approved_by.push(record.approver_id.clone());
            }
            prop.approvals.push(record);
            prop.clone()
        };
        self.emit_event(ProposalEvent {
            kind: ProposalEventKind::Approved,
            slug: prop.slug.clone(),
            base_env: target_env,
            base_frontier: prop.base_frontier.clone(),
            patch_ids: prop.patch_ids.clone(),
            rebase_count: prop.rebase_count,
            git_ref: Some(format!("refs/ket/proposals/{slug}")),
        });
        Ok(prop)
    }

    pub fn promote_proposal(
        &mut self,
        slug: &str,
        to_env: &str,
        promoted_by: &str,
    ) -> Result<EnvironmentState, String> {
        let prop = self
            .proposals
            .get(slug)
            .ok_or_else(|| format!("Unknown proposal: {slug}"))?
            .clone();
        let target = self
            .environments
            .get(to_env)
            .ok_or_else(|| format!("Unknown target environment: {to_env}"))?
            .clone();

        if !prop.clean || prop.conflict_count > 0 {
            return Err(format!(
                "Cannot promote proposal:{slug} with {} unresolved conflict(s)",
                prop.conflict_count
            ));
        }
        if target.require_approval && !prop.has_approval_for(to_env) {
            return Err(format!(
                "Promotion to {to_env} requires approval on proposal:{slug}"
            ));
        }

        let mut merged_ids = target.patch_ids;
        for pid in &prop.patch_ids {
            if !merged_ids.contains(pid) {
                merged_ids.push(pid.clone());
            }
        }
        let _ = self.materialize_graph(&merged_ids)?;

        let updated = {
            let env = self.environments.get_mut(to_env).unwrap();
            env.patch_ids = merged_ids;
            env.frontier_index += 1;
            env.clone()
        };

        self.proposals.remove(slug);
        self.emit_event(ProposalEvent {
            kind: ProposalEventKind::Promoted,
            slug: slug.to_string(),
            base_env: to_env.to_string(),
            base_frontier: updated.frontier_label(),
            patch_ids: prop.patch_ids,
            rebase_count: prop.rebase_count,
            git_ref: Some(format!("refs/ket/envs/{to_env}/F{}", updated.frontier_index)),
        });

        let _ = promoted_by;
        self.refresh_all_proposals();
        Ok(updated)
    }

    pub fn promote_env(&mut self, from_env: &str, to_env: &str) -> Result<EnvironmentState, String> {
        let src = self
            .environments
            .get(from_env)
            .ok_or_else(|| format!("Unknown source environment: {from_env}"))?
            .clone();
        let dst = self
            .environments
            .get(to_env)
            .ok_or_else(|| format!("Unknown target environment: {to_env}"))?
            .clone();
        if dst.require_approval {
            return Err(format!(
                "Promoting {from_env} -> {to_env} requires approval; use approved proposal promotion"
            ));
        }

        let mut merged_ids = dst.patch_ids;
        for pid in &src.patch_ids {
            if !merged_ids.contains(pid) {
                merged_ids.push(pid.clone());
            }
        }
        let _ = self.materialize_graph(&merged_ids)?;

        let updated = {
            let env = self.environments.get_mut(to_env).unwrap();
            env.patch_ids = merged_ids;
            env.frontier_index += 1;
            env.clone()
        };
        self.refresh_all_proposals();
        Ok(updated)
    }

    /// Algebraically rebase all active proposals onto the latest `base_env` Frontier.
    pub fn refresh_all_proposals(&mut self) {
        let slugs: Vec<String> = self.proposals.keys().cloned().collect();
        let mut events = Vec::new();
        for slug in slugs {
            let Some(prop) = self.proposals.get(&slug).cloned() else {
                continue;
            };
            let Some(base_env) = self.environments.get(&prop.base_env).cloned() else {
                continue;
            };
            if prop.base_frontier == base_env.frontier_label() {
                continue;
            }
            let Ok(base_env_graph) = self.materialize_graph(&base_env.patch_ids) else {
                continue;
            };
            let base_set: BTreeSet<&str> = base_env.patch_ids.iter().map(String::as_str).collect();
            let proposal_patches: Vec<CausalPatch> = prop
                .patch_ids
                .iter()
                .filter(|id| !base_set.contains(id.as_str()))
                .filter_map(|id| self.patch_catalog.get(id).cloned())
                .collect();
            let res = apply_patch_set(&base_env_graph, &proposal_patches);
            let conflicts = res.structural_conflicts.len()
                + res.superpositions.len()
                + res.causal_conflicts.len();

            if let Some(entry) = self.proposals.get_mut(&slug) {
                entry.base_frontier = base_env.frontier_label();
                entry.rebase_count += 1;
                entry.clear_approvals();
                entry.clean = conflicts == 0;
                entry.conflict_count = conflicts;
                events.push(ProposalEvent {
                    kind: ProposalEventKind::Refreshed,
                    slug: entry.slug.clone(),
                    base_env: entry.base_env.clone(),
                    base_frontier: entry.base_frontier.clone(),
                    patch_ids: entry.patch_ids.clone(),
                    rebase_count: entry.rebase_count,
                    git_ref: Some(format!("refs/ket/proposals/{}", entry.slug)),
                });
            }
        }
        for ev in events {
            self.emit_event(ev);
        }
    }

    pub fn excise_patches(&mut self, excised: &BTreeSet<PatchId>) {
        for env in self.environments.values_mut() {
            let before = env.patch_ids.len();
            env.patch_ids.retain(|pid| !excised.contains(pid));
            if env.patch_ids.len() != before {
                env.frontier_index += 1;
            }
        }
        let mut modified_slugs = Vec::new();
        for (slug, prop) in &mut self.proposals {
            let before = prop.patch_ids.len();
            prop.patch_ids.retain(|pid| !excised.contains(pid));
            if prop.patch_ids.len() != before {
                prop.clear_approvals();
                modified_slugs.push(slug.clone());
            }
        }
        for slug in modified_slugs {
            if let Some(prop) = self.proposals.get(&slug).cloned() {
                if let Some(base_env) = self.environments.get(&prop.base_env).cloned() {
                    if let Ok(base_env_graph) = self.materialize_graph(&base_env.patch_ids) {
                        let base_set: BTreeSet<&str> =
                            base_env.patch_ids.iter().map(String::as_str).collect();
                        let proposal_patches: Vec<CausalPatch> = prop
                            .patch_ids
                            .iter()
                            .filter(|id| !base_set.contains(id.as_str()))
                            .filter_map(|id| self.patch_catalog.get(id).cloned())
                            .collect();
                        let res = apply_patch_set(&base_env_graph, &proposal_patches);
                        let conflicts = res.structural_conflicts.len()
                            + res.superpositions.len()
                            + res.causal_conflicts.len();
                        let updated_authors =
                            self.derive_authors_from_catalog(&prop.patch_ids, &prop.author);
                        if let Some(entry) = self.proposals.get_mut(&slug) {
                            entry.authors = updated_authors;
                            if let Some(first) = entry.authors.first() {
                                entry.author.clone_from(first);
                            }
                            entry.clean = conflicts == 0;
                            entry.conflict_count = conflicts;
                        }
                    }
                }
            }
        }
        self.refresh_all_proposals();
    }

    pub fn export_persisted_state(&self) -> PersistedEnvState {
        PersistedEnvState {
            environments: self.environments.clone(),
            proposals: self.proposals.clone(),
            patch_catalog: self.patch_catalog.clone(),
            excised_patch_ids: BTreeSet::new(),
        }
    }

    pub fn restore_persisted_state(&mut self, state: PersistedEnvState) {
        self.environments = state.environments;
        self.proposals = state.proposals;
        self.patch_catalog = state.patch_catalog;
    }
}
