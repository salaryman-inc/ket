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
pub enum PreviewDeployStatus {
    Pending,
    Building,
    Ready,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreviewDeployEventKind {
    Created,
    Refreshed,
    Promoted,
    Deleted,
}

/// Vendor-neutral Preview Deploy Webhook payload emitted by `ket`.
///
/// Fired whenever a Preview Lens is created, algebraically refreshed onto a new `prod` Frontier,
/// promoted, or deleted. External deployers (`KetHub`, Vercel, Cloudflare, CI) subscribe
/// to this event and call back via `set_preview_deployment(...)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewDeployEvent {
    pub kind: PreviewDeployEventKind,
    pub slug: String,
    pub base_env: String,
    pub base_frontier: FrontierId,
    pub patch_ids: Vec<PatchId>,
    pub rebase_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_url: Option<String>,
}

pub trait PreviewDeployHook: Send + Sync {
    fn on_preview_event(&self, event: &PreviewDeployEvent);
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

/// Compute a canonical SHA-512 digest over a preview's ordered `patch_ids`.
pub fn preview_patch_ids_digest(patch_ids: &[PatchId]) -> String {
    let mut h = Sha512::new();
    h.update(b"ket-preview-patches-v1:");
    let encoded = serde_json::to_vec(patch_ids).unwrap_or_default();
    h.update(&encoded);
    hex::encode(h.finalize())
}

/// Cryptographically bound approval record attached to a [`PreviewEnvironment`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewApprovalRecord {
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
pub struct PreviewEnvironment {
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
    pub approvals: Vec<PreviewApprovalRecord>,
    pub deploy_status: PreviewDeployStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deploy_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deploy_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deploy_timestamp: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deploy_rebase_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deploy_delivery_id: Option<String>,
    pub clean: bool,
    pub conflict_count: usize,
}

impl PreviewEnvironment {
    /// Return the canonical SHA-512 digest of this preview's ordered patch list.
    pub fn patch_ids_digest(&self) -> String {
        preview_patch_ids_digest(&self.patch_ids)
    }

    /// Return the deduplicated set of all authors associated with this preview.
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

    /// Clear all stored preview approvals (e.g. after rebase or patch excision).
    pub fn clear_approvals(&mut self) {
        self.approved_by.clear();
        self.approvals.clear();
    }

    /// Remove all approvals authored by `actor_id` (e.g. on actor revocation).
    pub fn remove_approvals_for(&mut self, actor_id: &str) {
        self.approved_by.retain(|actor| actor != actor_id);
        self.approvals.retain(|rec| rec.approver_id != actor_id);
    }

    /// Check whether this preview has an approval valid for promoting to `to_env`.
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
pub struct ComposedPreviewResult {
    pub preview: PreviewEnvironment,
    pub source_slugs: Vec<String>,
    pub structural_conflicts: Vec<StructuralConflict>,
    pub superpositions: Vec<SuperpositionNode>,
    pub causal_conflicts: Vec<CausalConflict>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedEnvState {
    pub environments: BTreeMap<String, EnvironmentState>,
    pub previews: BTreeMap<String, PreviewEnvironment>,
    pub patch_catalog: BTreeMap<PatchId, CausalPatch>,
    #[serde(default)]
    pub excised_patch_ids: BTreeSet<PatchId>,
}

pub struct EnvironmentManager {
    pub base_graph: SemanticGraph,
    pub environments: BTreeMap<String, EnvironmentState>,
    pub previews: BTreeMap<String, PreviewEnvironment>,
    pub patch_catalog: BTreeMap<PatchId, CausalPatch>,
    deploy_hooks: Vec<Box<dyn PreviewDeployHook>>,
    pub emitted_events: Vec<PreviewDeployEvent>,
}

impl std::fmt::Debug for EnvironmentManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvironmentManager")
            .field("environments", &self.environments)
            .field("previews", &self.previews)
            .field("emitted_events", &self.emitted_events.len())
            .finish_non_exhaustive()
    }
}

const MAX_PREVIEW_URL_LEN: usize = 2048;

/// Validate that a preview deployment URL uses `http://` or `https://` with a valid host
/// and contains no control characters, whitespace, or HTML-breaking characters.
pub fn validate_preview_url(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.len() > MAX_PREVIEW_URL_LEN {
        return Err(
            "Invalid previewUrl: must be a non-empty http:// or https:// URL (max 2048 bytes)"
                .into(),
        );
    }
    if raw.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c, '<' | '>' | '"' | '\'' | '`' | '\\' | '{' | '}' | '|')
    }) {
        return Err(
            "Invalid previewUrl: contains disallowed whitespace, control, or HTML characters"
                .into(),
        );
    }

    let (scheme, rest) = if let Some((_, rest)) = raw
        .split_at_checked(7)
        .filter(|(prefix, _)| prefix.eq_ignore_ascii_case("http://"))
    {
        ("http", rest)
    } else if let Some((_, rest)) = raw
        .split_at_checked(8)
        .filter(|(prefix, _)| prefix.eq_ignore_ascii_case("https://"))
    {
        ("https", rest)
    } else {
        return Err("Invalid previewUrl: only http:// and https:// URLs are allowed".into());
    };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("Invalid previewUrl: missing host or disallowed userinfo".into());
    }

    let port_opt = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, trailing)) = after_open.split_once(']') else {
            return Err("Invalid previewUrl: malformed IPv6 host".into());
        };
        if ipv6.is_empty()
            || !ipv6
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'))
        {
            return Err("Invalid previewUrl: invalid IPv6 host".into());
        }
        if trailing.is_empty() {
            None
        } else if let Some(p) = trailing.strip_prefix(':') {
            Some(p)
        } else {
            return Err("Invalid previewUrl: invalid authority after IPv6 host".into());
        }
    } else {
        let mut parts = authority.split(':');
        let host = parts.next().unwrap_or("");
        let port_opt = parts.next();
        if parts.next().is_some() {
            return Err("Invalid previewUrl: invalid host:port authority".into());
        }
        if host.is_empty()
            || host.starts_with('.')
            || host.ends_with('.')
            || host.starts_with('-')
            || host.ends_with('-')
            || host.contains("..")
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        {
            return Err("Invalid previewUrl: invalid host".into());
        }
        port_opt
    };

    if let Some(port_str) = port_opt {
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err("Invalid previewUrl: invalid port".into());
        }
        let port: u16 = port_str
            .parse()
            .map_err(|_| "Invalid previewUrl: port out of range".to_string())?;
        if port == 0 {
            return Err("Invalid previewUrl: port must be non-zero".into());
        }
    }

    Ok(format!("{scheme}://{rest}"))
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
            previews: BTreeMap::new(),
            patch_catalog: BTreeMap::new(),
            deploy_hooks: Vec::new(),
            emitted_events: Vec::new(),
        }
    }

    pub fn register_deploy_hook(&mut self, hook: Box<dyn PreviewDeployHook>) {
        self.deploy_hooks.push(hook);
    }

    fn emit_event(&mut self, event: PreviewDeployEvent) {
        for hook in &self.deploy_hooks {
            hook.on_preview_event(&event);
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
                    "Direct landing into {env_name} requires independent approval; use preview promotion or a verified co-signature"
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
                "Direct landing into {env_name} requires independent approval; use preview promotion or a verified co-signature"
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
        self.refresh_all_previews();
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
                "Direct landing into {env_name} requires independent approval; use preview promotion or a verified co-signature"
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
        if !self.previews.is_empty() {
            self.refresh_all_previews();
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

    pub fn create_preview(
        &mut self,
        slug: &str,
        author: &str,
        base_env: &str,
        patch_ids: Vec<PatchId>,
    ) -> Result<PreviewEnvironment, String> {
        let authors = self.derive_authors_from_catalog(&patch_ids, author);
        self.create_preview_with_authors(slug, authors, base_env, patch_ids)
    }

    /// Create a new preview environment with explicitly verified authors, rejecting duplicate slugs.
    pub fn create_preview_with_authors(
        &mut self,
        slug: &str,
        authors: Vec<String>,
        base_env: &str,
        patch_ids: Vec<PatchId>,
    ) -> Result<PreviewEnvironment, String> {
        if slug.trim().is_empty() {
            return Err("Preview slug cannot be empty".into());
        }
        if self.previews.contains_key(slug) {
            return Err(format!("Preview {slug} already exists"));
        }
        let env = self
            .environments
            .get(base_env)
            .ok_or_else(|| format!("Unknown base environment: {base_env}"))?
            .clone();

        let base_env_graph = self.materialize_graph(&env.patch_ids)?;
        let base_set: BTreeSet<&str> = env.patch_ids.iter().map(String::as_str).collect();
        let preview_patches: Vec<CausalPatch> = patch_ids
            .iter()
            .filter(|id| !base_set.contains(id.as_str()))
            .filter_map(|id| self.patch_catalog.get(id).cloned())
            .collect();
        let res = apply_patch_set(&base_env_graph, &preview_patches);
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

        let pv = PreviewEnvironment {
            slug: slug.to_string(),
            author: primary_author,
            authors: normalized_authors,
            base_env: base_env.to_string(),
            base_frontier: env.frontier_label(),
            patch_ids: patch_ids.clone(),
            rebase_count: 0,
            approved_by: vec![],
            approvals: vec![],
            deploy_status: PreviewDeployStatus::Pending,
            preview_url: None,
            deploy_message: None,
            deploy_id: None,
            deploy_timestamp: None,
            deploy_rebase_count: None,
            deploy_delivery_id: None,
            clean: conflicts == 0,
            conflict_count: conflicts,
        };
        self.previews.insert(slug.to_string(), pv.clone());
        self.emit_event(PreviewDeployEvent {
            kind: PreviewDeployEventKind::Created,
            slug: pv.slug.clone(),
            base_env: pv.base_env.clone(),
            base_frontier: pv.base_frontier.clone(),
            patch_ids,
            rebase_count: 0,
            git_ref: Some(format!("refs/ket/previews/{slug}")),
            preview_url: None,
        });
        Ok(pv)
    }

    /// Algebraically combine two or more previews onto a shared base environment,
    /// surfacing any cross-preview superpositions or causal/structural conflicts.
    pub fn compose_previews(
        &mut self,
        slug: &str,
        author: &str,
        source_slugs: &[String],
        base_env_override: Option<&str>,
    ) -> Result<ComposedPreviewResult, String> {
        self.compose_previews_with_authors(slug, None, author, source_slugs, base_env_override)
    }

    /// Algebraically combine two or more previews with optional explicitly verified authors.
    pub fn compose_previews_with_authors(
        &mut self,
        slug: &str,
        verified_authors: Option<Vec<String>>,
        fallback_author: &str,
        source_slugs: &[String],
        base_env_override: Option<&str>,
    ) -> Result<ComposedPreviewResult, String> {
        if slug.trim().is_empty() {
            return Err("Composed preview slug cannot be empty".into());
        }
        if self.previews.contains_key(slug) {
            return Err(format!("Preview {slug} already exists"));
        }
        if source_slugs.len() < 2 {
            return Err("Combining previews requires at least two source preview slugs".into());
        }
        let mut unique_sources = BTreeSet::new();
        let mut sources = Vec::with_capacity(source_slugs.len());
        for src in source_slugs {
            if !unique_sources.insert(src.as_str()) {
                return Err(format!("Duplicate source preview slug: {src}"));
            }
            let pv = self
                .previews
                .get(src)
                .cloned()
                .ok_or_else(|| format!("Unknown source preview: {src}"))?;
            sources.push(pv);
        }

        let base_env_name = if let Some(name) = base_env_override {
            name.to_string()
        } else {
            let first = sources[0].base_env.clone();
            if sources.iter().any(|pv| pv.base_env != first) {
                return Err(
                    "Source previews have different base environments; specify --base / baseEnv explicitly"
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
        for pv in &sources {
            for pid in &pv.patch_ids {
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
            for pv in &sources {
                set.extend(pv.all_authors());
            }
            if set.is_empty() && !fallback_author.is_empty() {
                set.insert(fallback_author.to_string());
            }
            set.into_iter().collect()
        };
        let primary_author = derived_authors.first().cloned().unwrap_or_default();

        let pv = PreviewEnvironment {
            slug: slug.to_string(),
            author: primary_author,
            authors: derived_authors,
            base_env: base_env_name,
            base_frontier: env.frontier_label(),
            patch_ids: combined_ids.clone(),
            rebase_count: 0,
            approved_by: vec![],
            approvals: vec![],
            deploy_status: PreviewDeployStatus::Pending,
            preview_url: None,
            deploy_message: None,
            deploy_id: None,
            deploy_timestamp: None,
            deploy_rebase_count: None,
            deploy_delivery_id: None,
            clean: conflicts == 0,
            conflict_count: conflicts,
        };
        self.previews.insert(slug.to_string(), pv.clone());
        self.emit_event(PreviewDeployEvent {
            kind: PreviewDeployEventKind::Created,
            slug: pv.slug.clone(),
            base_env: pv.base_env.clone(),
            base_frontier: pv.base_frontier.clone(),
            patch_ids: combined_ids,
            rebase_count: 0,
            git_ref: Some(format!("refs/ket/previews/{slug}")),
            preview_url: None,
        });
        Ok(ComposedPreviewResult {
            preview: pv,
            source_slugs: source_slugs.to_vec(),
            structural_conflicts: res.structural_conflicts,
            superpositions: res.superpositions,
            causal_conflicts: res.causal_conflicts,
        })
    }

    /// Compute the merged patch list for promoting a preview without mutating environment state.
    pub fn preview_promotion_plan(
        &self,
        slug: &str,
        to_env: &str,
    ) -> Result<(Vec<PatchId>, Vec<PatchId>), String> {
        let pv = self
            .previews
            .get(slug)
            .ok_or_else(|| format!("Unknown preview: {slug}"))?;
        let target = self
            .environments
            .get(to_env)
            .ok_or_else(|| format!("Unknown target environment: {to_env}"))?;
        if !pv.clean || pv.conflict_count > 0 {
            return Err(format!(
                "Cannot promote preview:{slug} with {} unresolved conflict(s)",
                pv.conflict_count
            ));
        }
        if target.require_approval && !pv.has_approval_for(to_env) {
            return Err(format!(
                "Promotion to {to_env} requires approval on preview:{slug}"
            ));
        }
        let mut merged_ids = target.patch_ids.clone();
        for pid in &pv.patch_ids {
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
                "Promoting {from_env} -> {to_env} requires approval; use approved preview promotion"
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

    /// Record live deployment URL and health status reported by `KetHub` or CI.
    pub fn set_preview_deployment(
        &mut self,
        slug: &str,
        preview_url: Option<String>,
        status: PreviewDeployStatus,
        message: Option<String>,
    ) -> Result<PreviewEnvironment, String> {
        let validated_url = preview_url
            .map(|u| validate_preview_url(&u))
            .transpose()?;
        let pv = self
            .previews
            .get_mut(slug)
            .ok_or_else(|| format!("Unknown preview: {slug}"))?;
        pv.preview_url = validated_url;
        pv.deploy_status = status;
        pv.deploy_message = message;
        Ok(pv.clone())
    }

    pub fn approve_preview(&mut self, slug: &str, approver_id: &str) -> Result<PreviewEnvironment, String> {
        let pv = self
            .previews
            .get_mut(slug)
            .ok_or_else(|| format!("Unknown preview: {slug}"))?;
        if pv.all_authors().contains(approver_id) {
            return Err(format!(
                "Preview author {approver_id} cannot self-approve preview:{slug}"
            ));
        }
        if !pv.approved_by.contains(&approver_id.to_string()) {
            pv.approved_by.push(approver_id.to_string());
        }
        Ok(pv.clone())
    }

    /// Record a cryptographically verified structured approval bound to this preview's
    /// workspace, slug, target environment, base frontier, and patch set digest.
    pub fn record_preview_approval(
        &mut self,
        slug: &str,
        record: PreviewApprovalRecord,
    ) -> Result<PreviewEnvironment, String> {
        if !self.environments.contains_key(&record.target_env) {
            return Err(format!("Unknown target environment: {}", record.target_env));
        }
        let pv = self
            .previews
            .get_mut(slug)
            .ok_or_else(|| format!("Unknown preview: {slug}"))?;
        if record.slug != pv.slug {
            return Err(format!(
                "Approval slug mismatch: expected '{}', got '{}'",
                pv.slug, record.slug
            ));
        }
        if record.base_frontier != pv.base_frontier {
            return Err(format!(
                "Approval baseFrontier mismatch: expected '{}', got '{}'",
                pv.base_frontier, record.base_frontier
            ));
        }
        let expected_digest = pv.patch_ids_digest();
        if record.patch_ids_digest != expected_digest {
            return Err("Approval patchIdsDigest does not match current preview patches".into());
        }
        if pv.all_authors().contains(&record.approver_id) {
            return Err(format!(
                "Preview author {} cannot self-approve preview:{slug}",
                record.approver_id
            ));
        }
        pv.approvals.retain(|existing| {
            !(existing.approver_id == record.approver_id && existing.target_env == record.target_env)
        });
        if !pv.approved_by.contains(&record.approver_id) {
            pv.approved_by.push(record.approver_id.clone());
        }
        pv.approvals.push(record);
        Ok(pv.clone())
    }

    pub fn promote_preview(
        &mut self,
        slug: &str,
        to_env: &str,
        promoted_by: &str,
    ) -> Result<EnvironmentState, String> {
        let pv = self
            .previews
            .get(slug)
            .ok_or_else(|| format!("Unknown preview: {slug}"))?
            .clone();
        let target = self
            .environments
            .get(to_env)
            .ok_or_else(|| format!("Unknown target environment: {to_env}"))?
            .clone();

        if !pv.clean || pv.conflict_count > 0 {
            return Err(format!(
                "Cannot promote preview:{slug} with {} unresolved conflict(s)",
                pv.conflict_count
            ));
        }
        if target.require_approval && !pv.has_approval_for(to_env) {
            return Err(format!(
                "Promotion to {to_env} requires approval on preview:{slug}"
            ));
        }

        let mut merged_ids = target.patch_ids;
        for pid in &pv.patch_ids {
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

        let promoted_url = pv.preview_url.clone();
        self.previews.remove(slug);
        self.emit_event(PreviewDeployEvent {
            kind: PreviewDeployEventKind::Promoted,
            slug: slug.to_string(),
            base_env: to_env.to_string(),
            base_frontier: updated.frontier_label(),
            patch_ids: pv.patch_ids,
            rebase_count: pv.rebase_count,
            git_ref: Some(format!("refs/ket/envs/{to_env}/F{}", updated.frontier_index)),
            preview_url: promoted_url,
        });

        let _ = promoted_by;
        self.refresh_all_previews();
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
                "Promoting {from_env} -> {to_env} requires approval; use approved preview promotion"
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
        self.refresh_all_previews();
        Ok(updated)
    }

    /// Algebraically rebase all active previews onto the latest `base_env` Frontier!
    pub fn refresh_all_previews(&mut self) {
        let slugs: Vec<String> = self.previews.keys().cloned().collect();
        let mut events = Vec::new();
        for slug in slugs {
            let Some(pv) = self.previews.get(&slug).cloned() else {
                continue;
            };
            let Some(base_env) = self.environments.get(&pv.base_env).cloned() else {
                continue;
            };
            if pv.base_frontier == base_env.frontier_label() {
                continue;
            }
            let Ok(base_env_graph) = self.materialize_graph(&base_env.patch_ids) else {
                continue;
            };
            let base_set: BTreeSet<&str> = base_env.patch_ids.iter().map(String::as_str).collect();
            let preview_patches: Vec<CausalPatch> = pv
                .patch_ids
                .iter()
                .filter(|id| !base_set.contains(id.as_str()))
                .filter_map(|id| self.patch_catalog.get(id).cloned())
                .collect();
            let res = apply_patch_set(&base_env_graph, &preview_patches);
            let conflicts = res.structural_conflicts.len()
                + res.superpositions.len()
                + res.causal_conflicts.len();

            if let Some(entry) = self.previews.get_mut(&slug) {
                entry.base_frontier = base_env.frontier_label();
                entry.rebase_count += 1;
                entry.clear_approvals();
                entry.clean = conflicts == 0;
                entry.conflict_count = conflicts;
                entry.deploy_status = PreviewDeployStatus::Pending;
                events.push(PreviewDeployEvent {
                    kind: PreviewDeployEventKind::Refreshed,
                    slug: entry.slug.clone(),
                    base_env: entry.base_env.clone(),
                    base_frontier: entry.base_frontier.clone(),
                    patch_ids: entry.patch_ids.clone(),
                    rebase_count: entry.rebase_count,
                    git_ref: Some(format!("refs/ket/previews/{}", entry.slug)),
                    preview_url: entry.preview_url.clone(),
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
        for (slug, pv) in &mut self.previews {
            let before = pv.patch_ids.len();
            pv.patch_ids.retain(|pid| !excised.contains(pid));
            if pv.patch_ids.len() != before {
                pv.clear_approvals();
                pv.deploy_status = PreviewDeployStatus::Pending;
                modified_slugs.push(slug.clone());
            }
        }
        for slug in modified_slugs {
            if let Some(pv) = self.previews.get(&slug).cloned() {
                if let Some(base_env) = self.environments.get(&pv.base_env).cloned() {
                    if let Ok(base_env_graph) = self.materialize_graph(&base_env.patch_ids) {
                        let base_set: BTreeSet<&str> =
                            base_env.patch_ids.iter().map(String::as_str).collect();
                        let preview_patches: Vec<CausalPatch> = pv
                            .patch_ids
                            .iter()
                            .filter(|id| !base_set.contains(id.as_str()))
                            .filter_map(|id| self.patch_catalog.get(id).cloned())
                            .collect();
                        let res = apply_patch_set(&base_env_graph, &preview_patches);
                        let conflicts = res.structural_conflicts.len()
                            + res.superpositions.len()
                            + res.causal_conflicts.len();
                        let updated_authors = self.derive_authors_from_catalog(
                            &pv.patch_ids,
                            &pv.author,
                        );
                        if let Some(entry) = self.previews.get_mut(&slug) {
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
        self.refresh_all_previews();
    }

    pub fn export_persisted_state(&self) -> PersistedEnvState {
        PersistedEnvState {
            environments: self.environments.clone(),
            previews: self.previews.clone(),
            patch_catalog: self.patch_catalog.clone(),
            excised_patch_ids: BTreeSet::new(),
        }
    }

    pub fn restore_persisted_state(&mut self, mut state: PersistedEnvState) {
        for pv in state.previews.values_mut() {
            pv.preview_url = pv
                .preview_url
                .take()
                .and_then(|u| validate_preview_url(&u).ok());
        }
        self.environments = state.environments;
        self.previews = state.previews;
        self.patch_catalog = state.patch_catalog;
    }
}
