use crate::algebra::{apply_patch_set, apply_patch_set_conflicts_only};
use crate::graph::{visit_contract_refs, visit_graph_op_refs, visit_node_refs, SemanticGraph};
use crate::secrets::validate_scope_id;
use crate::types::{
    Assumption, CausalConflict, CausalPatch, FrontierId, GraphOp, NodeId, PatchId, QueryKind,
    StructuralConflict, SuperpositionNode,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::thread;

const MAX_TRACK_SNAPSHOT_CACHE_ENTRIES: usize = 64;
const PARALLEL_REFRESH_THRESHOLD: usize = 256;
const MIN_PARALLEL_PROPOSALS_PER_WORKER: usize = 128;
const DEFAULT_MAX_REFRESH_PARALLELISM: usize = 8;

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(v: &bool) -> bool {
    !*v
}

/// Minimum verification attestation tier required by a track gate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationTier {
    #[default]
    None,
    SelfAttested,
    RunnerAttested,
}

impl VerificationTier {
    /// Parse a verification tier name, failing closed on invalid values.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "self_attested" => Ok(Self::SelfAttested),
            "runner_attested" => Ok(Self::RunnerAttested),
            other => Err(format!(
                "Invalid minVerificationTier '{other}'; expected one of: none, self_attested, runner_attested"
            )),
        }
    }

    /// Canonical `snake_case` string representation.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::SelfAttested => "self_attested",
            Self::RunnerAttested => "runner_attested",
        }
    }

    /// Returns `true` when no minimum attestation tier is required.
    #[allow(clippy::trivially_copy_pass_by_ref)]
    pub const fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }
}

/// Declarative secret-scope binding for a track.
///
/// - Omitted in JSON -> [`SecretScopeConfig::Default`] (resolves to `secrets/<track>`).
/// - Explicit `null` in JSON -> [`SecretScopeConfig::Disabled`] (secret checks disabled).
/// - Explicit string -> [`SecretScopeConfig::Custom`] (e.g., `"secrets/qa"` or `"vault/eu"`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum SecretScopeConfig {
    #[default]
    Default,
    Disabled,
    Custom(String),
}

impl SecretScopeConfig {
    /// Returns `true` when using the implicit `secrets/<track>` default binding.
    pub const fn is_default(&self) -> bool {
        matches!(self, Self::Default)
    }

    /// Returns `true` when secret-scope binding is explicitly disabled (`null`).
    pub const fn is_disabled(&self) -> bool {
        matches!(self, Self::Disabled)
    }

    /// Resolve the effective confidentiality scope ID for `track_name`, or `None` when disabled.
    pub fn resolve(&self, track_name: &str) -> Option<String> {
        match self {
            Self::Default => Some(format!("secrets/{track_name}")),
            Self::Disabled => None,
            Self::Custom(scope) => Some(scope.clone()),
        }
    }

    /// Parse a CLI/API secret-scope argument (`"none"` / `"null"` disables, `"default"` resets).
    pub fn parse_cli(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("null")
        {
            return Ok(Self::Disabled);
        }
        if trimmed.eq_ignore_ascii_case("default") {
            return Ok(Self::Default);
        }
        validate_scope_id(trimmed)?;
        Ok(Self::Custom(trimmed.to_string()))
    }
}

impl Serialize for SecretScopeConfig {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Default | Self::Disabled => serializer.serialize_none(),
            Self::Custom(scope) => serializer.serialize_str(scope),
        }
    }
}

impl<'de> Deserialize<'de> for SecretScopeConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            None => Ok(Self::Disabled),
            Some(scope) => {
                validate_scope_id(&scope).map_err(serde::de::Error::custom)?;
                Ok(Self::Custom(scope))
            }
        }
    }
}

/// Validate a project track name (ASCII alphanumeric, `-`, `_`, non-empty, not `proposal:*`).
pub fn validate_track_name(name: &str) -> Result<(), String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed != name {
        return Err(format!("Invalid track name '{name}'"));
    }
    if trimmed.starts_with("proposal:") {
        return Err(format!(
            "Track name '{name}' cannot start with reserved prefix 'proposal:'"
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(format!(
            "Track name '{name}' may contain only ASCII letters, digits, '-', and '_'"
        ));
    }
    Ok(())
}

/// Declarative per-track definition stored under `.ket/config.json`'s `tracks.definitions`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrackDefinition {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub integrate_from: Vec<String>,
    #[serde(default, alias = "requireHumanApproval")]
    pub require_approval: bool,
    #[serde(default, skip_serializing_if = "VerificationTier::is_none")]
    pub min_verification_tier: VerificationTier,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_builder_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "SecretScopeConfig::is_default")]
    pub secret_scope: SecretScopeConfig,
    #[serde(default, skip_serializing_if = "is_false")]
    pub protected: bool,
}

impl TrackDefinition {
    /// Resolve the effective confidentiality scope for `track_name`, or `None` when disabled.
    pub fn resolved_secret_scope(&self, track_name: &str) -> Option<String> {
        self.secret_scope.resolve(track_name)
    }
}

/// Declarative project track topology stored in `.ket/config.json` and synced across remotes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TracksConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_landing: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_proposal_base: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub definitions: BTreeMap<String, TrackDefinition>,
}

impl TracksConfig {
    /// Standard starter template seeded on zero-boilerplate `ket init` when `--tracks` is omitted.
    pub fn standard_init_template() -> Self {
        Self::from_track_names(&["dev", "staging", "prod"], false)
            .expect("standard init track template must be valid")
    }

    /// Construct a validated topology from an ordered slice of track names.
    ///
    /// - Single track (`["main"]`): `defaultLanding = defaultProposalBase = "main"`,
    ///   `requireApproval = false`, `protected = true`.
    /// - Multi-track (`["dev", "staging", "prod"]`): `defaultLanding = first`,
    ///   `defaultProposalBase = last`, last track has `requireApproval = true` and
    ///   `protected = true`. When `linear_integrate_from` is `true`, each track after
    ///   the first restricts `integrateFrom` to its immediate predecessor.
    pub fn from_track_names<S: AsRef<str>>(
        names: &[S],
        linear_integrate_from: bool,
    ) -> Result<Self, String> {
        if names.is_empty() {
            return Err("At least one track name is required".into());
        }
        let mut ordered = Vec::with_capacity(names.len());
        let mut seen = BTreeSet::new();
        for raw in names {
            let name = raw.as_ref().trim();
            validate_track_name(name)?;
            if !seen.insert(name.to_string()) {
                return Err(format!("Duplicate track name '{name}'"));
            }
            ordered.push(name.to_string());
        }
        let mut definitions = BTreeMap::new();
        let last_idx = ordered.len() - 1;
        for (idx, name) in ordered.iter().enumerate() {
            let is_last = idx == last_idx;
            let integrate_from = if linear_integrate_from && idx > 0 {
                vec![ordered[idx - 1].clone()]
            } else {
                Vec::new()
            };
            definitions.insert(
                name.clone(),
                TrackDefinition {
                    integrate_from,
                    require_approval: ordered.len() > 1 && is_last,
                    min_verification_tier: VerificationTier::None,
                    allowed_builder_ids: vec![],
                    secret_scope: SecretScopeConfig::Default,
                    protected: is_last,
                },
            );
        }
        let cfg = Self {
            default_landing: Some(ordered[0].clone()),
            default_proposal_base: Some(ordered[last_idx].clone()),
            definitions,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate track names, defaults, secret scopes, `integrateFrom` references, and acyclicity.
    pub fn validate(&self) -> Result<(), String> {
        if self.definitions.is_empty() {
            return Ok(());
        }
        for (name, def) in &self.definitions {
            validate_track_name(name)?;
            if let SecretScopeConfig::Custom(ref scope) = def.secret_scope {
                validate_scope_id(scope)?;
            }
            let mut seen_upstreams = BTreeSet::new();
            for upstream in &def.integrate_from {
                validate_track_name(upstream)?;
                if upstream == name {
                    return Err(format!(
                        "Track '{name}' cannot list itself in integrateFrom"
                    ));
                }
                if !self.definitions.contains_key(upstream) {
                    return Err(format!(
                        "Track '{name}' integrateFrom references unknown track '{upstream}'"
                    ));
                }
                if !seen_upstreams.insert(upstream.as_str()) {
                    return Err(format!(
                        "Track '{name}' integrateFrom contains duplicate entry '{upstream}'"
                    ));
                }
            }
        }
        if let Some(ref dl) = self.default_landing {
            if !self.definitions.contains_key(dl) {
                return Err(format!(
                    "tracks.defaultLanding references unknown track '{dl}'"
                ));
            }
        }
        if let Some(ref dpb) = self.default_proposal_base {
            if !self.definitions.contains_key(dpb) {
                return Err(format!(
                    "tracks.defaultProposalBase references unknown track '{dpb}'"
                ));
            }
        }
        validate_integrate_from_acyclic(&self.definitions)?;
        Ok(())
    }
}

fn validate_integrate_from_acyclic(
    definitions: &BTreeMap<String, TrackDefinition>,
) -> Result<(), String> {
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    for name in definitions.keys() {
        if state.get(name.as_str()).copied().unwrap_or(0) == 0 {
            dfs_check_cycle(name.as_str(), definitions, &mut state)?;
        }
    }
    Ok(())
}

fn dfs_check_cycle<'a>(
    node: &'a str,
    definitions: &'a BTreeMap<String, TrackDefinition>,
    state: &mut BTreeMap<&'a str, u8>,
) -> Result<(), String> {
    state.insert(node, 1);
    if let Some(def) = definitions.get(node) {
        for upstream in &def.integrate_from {
            match state.get(upstream.as_str()).copied().unwrap_or(0) {
                1 => {
                    return Err(format!(
                        "Cyclic integrateFrom graph detected involving '{node}' -> '{upstream}'"
                    ));
                }
                0 => dfs_check_cycle(upstream.as_str(), definitions, state)?,
                _ => {}
            }
        }
    }
    state.insert(node, 2);
    Ok(())
}

/// Mutable fields supported by [`TrackManager::update_track`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrackUpdate {
    pub require_approval: Option<bool>,
    pub integrate_from: Option<Vec<String>>,
    pub min_verification_tier: Option<VerificationTier>,
    pub secret_scope: Option<SecretScopeConfig>,
    pub protected: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalEventKind {
    Created,
    Revised,
    Refreshed,
    Approved,
    Integrated,
    Deleted,
}

impl ProposalEventKind {
    pub const fn as_event_name(&self) -> &'static str {
        match self {
            Self::Created => "proposal.created",
            Self::Revised => "proposal.revised",
            Self::Refreshed => "proposal.refreshed",
            Self::Approved => "proposal.approved",
            Self::Integrated => "proposal.integrated",
            Self::Deleted => "proposal.deleted",
        }
    }
}

/// Vendor-neutral Proposal lifecycle event emitted by `ket`.
///
/// Fired whenever a Proposal is created, algebraically refreshed onto a new base Frontier,
/// approved, integrated, or deleted. External consumers (`KetHub`, Vercel, Cloudflare, CI)
/// subscribe via SSE or webhooks and track any deployment URLs or build status externally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProposalEvent {
    pub kind: ProposalEventKind,
    pub slug: String,
    pub base_track: String,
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
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrackState {
    pub name: String,
    pub frontier_index: usize,
    pub patch_ids: Vec<PatchId>,
    #[serde(default, alias = "requireHumanApproval")]
    pub require_approval: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub integrate_from: Vec<String>,
    #[serde(default, skip_serializing_if = "VerificationTier::is_none")]
    pub min_verification_tier: VerificationTier,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_builder_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "SecretScopeConfig::is_default")]
    pub secret_scope: SecretScopeConfig,
    #[serde(default, skip_serializing_if = "is_false")]
    pub protected: bool,
}

impl TrackState {
    pub fn frontier_label(&self) -> String {
        format!("{}@F{}", self.name, self.frontier_index)
    }

    /// Construct a [`TrackState`] from a name and declarative [`TrackDefinition`].
    pub fn from_definition(name: impl Into<String>, def: &TrackDefinition) -> Self {
        Self {
            name: name.into(),
            frontier_index: 0,
            patch_ids: Vec::new(),
            require_approval: def.require_approval,
            integrate_from: def.integrate_from.clone(),
            min_verification_tier: def.min_verification_tier,
            allowed_builder_ids: def.allowed_builder_ids.clone(),
            secret_scope: def.secret_scope.clone(),
            protected: def.protected,
        }
    }

    /// Export this track's declarative [`TrackDefinition`].
    pub fn definition(&self) -> TrackDefinition {
        TrackDefinition {
            integrate_from: self.integrate_from.clone(),
            require_approval: self.require_approval,
            min_verification_tier: self.min_verification_tier,
            allowed_builder_ids: self.allowed_builder_ids.clone(),
            secret_scope: self.secret_scope.clone(),
            protected: self.protected,
        }
    }

    /// Apply declarative gate fields from `def` while preserving `frontier_index` and `patch_ids`.
    pub fn apply_definition(&mut self, def: &TrackDefinition) {
        self.integrate_from.clone_from(&def.integrate_from);
        self.require_approval = def.require_approval;
        self.min_verification_tier = def.min_verification_tier;
        self.allowed_builder_ids
            .clone_from(&def.allowed_builder_ids);
        self.secret_scope = def.secret_scope.clone();
        self.protected = def.protected;
    }

    /// Resolve the effective confidentiality scope for this track, or `None` when disabled.
    pub fn resolved_secret_scope(&self) -> Option<String> {
        self.secret_scope.resolve(&self.name)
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

/// Digest the required integration context shared by approval producers and clients.
pub fn proposal_integration_context_digest(ctx: &serde_json::Value) -> Result<String, String> {
    let bytes = serde_json::to_vec(ctx).map_err(|e| e.to_string())?;
    let mut h = Sha512::new();
    h.update(b"ket-proposal-integration-context-v1:");
    h.update(&bytes);
    Ok(hex::encode(h.finalize()))
}

/// Cryptographically bound approval record attached to a [`Proposal`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProposalApprovalRecord {
    pub workspace_id: String,
    pub slug: String,
    pub target_track: String,
    pub base_frontier: FrontierId,
    pub patch_ids_digest: String,
    pub approver_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_id: Option<String>,
    pub nonce: String,
    pub timestamp: u64,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub genesis_merkle_root_sha512: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection_digest_sha512: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_cert_digest_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_public_key_sha512: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integration_context_digest_sha512: Option<String>,
}

impl ProposalApprovalRecord {
    /// Returns `true` when this record carries a `ket-proposal-approve-v3:` signature.
    pub const fn is_v3(&self) -> bool {
        matches!(self.approval_version, Some(3))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Proposal {
    /// Hosted admission binds the signed bundle and full target state to this review.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    pub slug: String,
    pub author: String,
    #[serde(default)]
    pub authors: Vec<String>,
    pub base_track: String,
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
        let digest = proposal_patch_ids_digest(&self.patch_ids);
        match self.revision {
            None => digest,
            Some(number) => {
                let mut hash = Sha512::new();
                hash.update(b"ket-proposal-revision-v1:");
                hash.update(number.to_le_bytes());
                hash.update(digest.as_bytes());
                if let Some(admission) = &self.admission_digest {
                    hash.update(b"ket-hosted-admission-v1:");
                    hash.update(admission.as_bytes());
                }
                hex::encode(hash.finalize())
            }
        }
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

    /// Check whether this proposal has an approval valid for integrating into `to_track`.
    pub fn has_approval_for(&self, to_track: &str) -> bool {
        let authors = self.all_authors();
        if !self.approvals.is_empty() {
            let digest = self.patch_ids_digest();
            let current_rev = self.revision.unwrap_or(1);
            return self.approvals.iter().any(|rec| {
                rec.slug == self.slug
                    && rec.target_track == to_track
                    && rec.base_frontier == self.base_frontier
                    && rec.patch_ids_digest == digest
                    && rec.revision.is_none_or(|rev| rev == current_rev)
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
pub struct PersistedTrackState {
    pub tracks: BTreeMap<String, TrackState>,
    pub proposals: BTreeMap<String, Proposal>,
    pub patch_catalog: BTreeMap<PatchId, CausalPatch>,
    #[serde(default)]
    pub excised_patch_ids: BTreeSet<PatchId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_landing: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_proposal_base: Option<String>,
}

impl PersistedTrackState {
    /// Export the declarative [`TracksConfig`] represented by this persisted state.
    pub fn to_config(&self) -> TracksConfig {
        let definitions: BTreeMap<String, TrackDefinition> = self
            .tracks
            .iter()
            .map(|(name, track)| (name.clone(), track.definition()))
            .collect();
        let default_landing = self
            .default_landing
            .clone()
            .filter(|n| definitions.contains_key(n))
            .or_else(|| {
                self.tracks
                    .values()
                    .find(|t| !t.require_approval && t.integrate_from.is_empty())
                    .or_else(|| self.tracks.values().find(|t| !t.require_approval))
                    .or_else(|| self.tracks.values().next())
                    .map(|t| t.name.clone())
            });
        let default_proposal_base = self
            .default_proposal_base
            .clone()
            .filter(|n| definitions.contains_key(n))
            .or_else(|| {
                self.tracks
                    .values()
                    .find(|t| t.require_approval)
                    .or_else(|| self.tracks.values().next_back())
                    .map(|t| t.name.clone())
            });
        TracksConfig {
            default_landing,
            default_proposal_base,
            definitions,
        }
    }
}

/// Whether a proposal refresh result reflects confirmed Track state or a local speculative preview.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefreshStateKind {
    #[default]
    Confirmed,
    Speculative,
}

/// Execution strategy and safety bounds for [`TrackManager::refresh_all_proposals_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshOptions {
    pub reuse_shared_base: bool,
    pub dependency_scoped: bool,
    pub max_parallelism: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_proposals_budget: Option<usize>,
}

impl Default for RefreshOptions {
    fn default() -> Self {
        Self {
            reuse_shared_base: true,
            dependency_scoped: true,
            max_parallelism: DEFAULT_MAX_REFRESH_PARALLELISM,
            max_proposals_budget: None,
        }
    }
}

impl RefreshOptions {
    /// Reference strategy without shared-base caching, dependency skipping, or parallelism.
    pub const fn reference() -> Self {
        Self {
            reuse_shared_base: false,
            dependency_scoped: false,
            max_parallelism: 1,
            max_proposals_budget: None,
        }
    }

    /// Strategy reusing a shared base per identical snapshot while evaluating all proposals sequentially.
    pub const fn shared_base_only() -> Self {
        Self {
            reuse_shared_base: true,
            dependency_scoped: false,
            max_parallelism: 1,
            max_proposals_budget: None,
        }
    }

    /// Strategy combining shared base reuse and dependency-scoped skipping sequentially.
    pub const fn dependency_scoped_serial() -> Self {
        Self {
            reuse_shared_base: true,
            dependency_scoped: true,
            max_parallelism: 1,
            max_proposals_budget: None,
        }
    }
}

/// Reason a proposal could not be refreshed to its target Track frontier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "detail")]
pub enum IncompleteRefreshReason {
    UnknownBaseTrack,
    BaseMaterializationFailed(String),
    BudgetExceeded,
}

/// Explicit record for a proposal whose refresh did not complete to the current Track frontier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IncompleteProposalRefresh {
    pub slug: String,
    pub base_track: String,
    pub current_base_frontier: FrontierId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_base_frontier: Option<FrontierId>,
    pub reason: IncompleteRefreshReason,
}

/// Structured telemetry and completeness report emitted by a proposal refresh pass.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshReport {
    pub state_kind: RefreshStateKind,
    pub complete: bool,
    pub total_proposals: usize,
    pub refreshed_count: usize,
    pub unchanged_count: usize,
    pub dependency_reused_count: usize,
    pub recomputed_count: usize,
    pub base_materializations: usize,
    pub base_cache_hits: usize,
    pub proposal_evaluations: usize,
    pub parallel_workers_used: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incomplete_proposals: Vec<IncompleteProposalRefresh>,
}

/// Speculative per-proposal evaluation preview against a candidate Track state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeculativeProposalResult {
    pub slug: String,
    pub base_track: String,
    pub confirmed_base_frontier: FrontierId,
    pub speculative_base_frontier: FrontierId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    pub patch_ids_digest: String,
    pub clean: bool,
    pub conflict_count: usize,
    pub structural_conflicts: usize,
    pub superpositions: usize,
    pub causal_conflicts: usize,
    pub would_invalidate_approvals: bool,
    pub dependency_reused: bool,
    pub state_kind: RefreshStateKind,
}

/// Speculative refresh report computed without mutating confirmed [`TrackManager`] state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeculativeRefreshReport {
    pub state_kind: RefreshStateKind,
    pub complete: bool,
    pub candidate_frontiers: BTreeMap<String, FrontierId>,
    pub results: Vec<SpeculativeProposalResult>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incomplete_proposals: Vec<IncompleteProposalRefresh>,
    pub base_materializations: usize,
    pub base_cache_hits: usize,
    pub dependency_reused_count: usize,
    pub recomputed_count: usize,
    pub proposal_evaluations: usize,
    pub parallel_workers_used: usize,
}

#[derive(Debug, Clone)]
struct ProposalDependencyFootprint {
    force_recompute: bool,
    has_query_assumption: bool,
    has_remove: bool,
    dep_nodes: Vec<NodeId>,
    dep_modules: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct TrackDeltaImpact {
    force_recompute_all: bool,
    delta_patch_ids: HashSet<PatchId>,
    mutated_nodes: HashSet<NodeId>,
    referenced_nodes: HashSet<NodeId>,
    touched_modules: HashSet<String>,
}

#[derive(Debug, Clone)]
struct ProposalEvalCache {
    base_track: String,
    evaluated_frontier: FrontierId,
    evaluated_patch_ids: Vec<PatchId>,
    catalog_epoch: u64,
    clean: bool,
    conflict_count: usize,
    footprint: ProposalDependencyFootprint,
}

#[derive(Debug, Clone)]
struct CachedSnapshot {
    hash: [u8; 64],
    patch_ids: Vec<PatchId>,
    graph: SemanticGraph,
}

/// Lazy fallback loader for committed patches omitted from sparse persisted `state.json`.
pub type LazyPatchLoader =
    std::sync::Arc<dyn Fn() -> Result<BTreeMap<PatchId, CausalPatch>, String> + Send + Sync>;

#[derive(Debug, Default)]
struct TrackRuntimeCache {
    catalog_epoch: u64,
    snapshots: Vec<CachedSnapshot>,
    last_known_tracks: BTreeMap<String, (FrontierId, Vec<PatchId>)>,
    eval_cache: HashMap<String, ProposalEvalCache>,
    missing_proposal_patches: BTreeSet<PatchId>,
    last_refresh_report: Option<RefreshReport>,
    lazy_patches: Option<BTreeMap<PatchId, CausalPatch>>,
}

fn patch_ids_digest_bytes(patch_ids: &[PatchId]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(b"ket-track-snapshot-v1:");
    h.update((patch_ids.len() as u64).to_be_bytes());
    for pid in patch_ids {
        h.update((pid.len() as u64).to_be_bytes());
        h.update(pid.as_bytes());
    }
    h.finalize().into()
}

impl TrackRuntimeCache {
    fn invalidate_all(&mut self) {
        self.catalog_epoch = self.catalog_epoch.saturating_add(1);
        self.snapshots.clear();
        self.last_known_tracks.clear();
        self.eval_cache.clear();
        self.missing_proposal_patches.clear();
    }

    fn get_exact(&mut self, patch_ids: &[PatchId]) -> Option<SemanticGraph> {
        let hash = patch_ids_digest_bytes(patch_ids);
        let idx = self
            .snapshots
            .iter()
            .position(|entry| entry.hash == hash && entry.patch_ids == patch_ids)?;
        let entry = self.snapshots.remove(idx);
        let graph = entry.graph.clone();
        self.snapshots.push(entry);
        Some(graph)
    }

    fn peek_exact(&self, patch_ids: &[PatchId]) -> Option<SemanticGraph> {
        let hash = patch_ids_digest_bytes(patch_ids);
        self.snapshots
            .iter()
            .find(|entry| entry.hash == hash && entry.patch_ids == patch_ids)
            .map(|entry| entry.graph.clone())
    }

    fn longest_prefix(&self, patch_ids: &[PatchId]) -> Option<(usize, SemanticGraph)> {
        let mut best: Option<(usize, &SemanticGraph)> = None;
        for entry in &self.snapshots {
            let len = entry.patch_ids.len();
            if len < patch_ids.len()
                && best.is_none_or(|(best_len, _)| len > best_len)
                && patch_ids.starts_with(&entry.patch_ids)
            {
                best = Some((len, &entry.graph));
            }
        }
        best.map(|(len, g)| (len, g.clone()))
    }

    fn put_snapshot(&mut self, patch_ids: &[PatchId], graph: SemanticGraph) {
        let hash = patch_ids_digest_bytes(patch_ids);
        if let Some(idx) = self
            .snapshots
            .iter()
            .position(|entry| entry.hash == hash && entry.patch_ids == patch_ids)
        {
            self.snapshots.remove(idx);
        } else if self.snapshots.len() >= MAX_TRACK_SNAPSHOT_CACHE_ENTRIES {
            self.snapshots.remove(0);
        }
        self.snapshots.push(CachedSnapshot {
            hash,
            patch_ids: patch_ids.to_vec(),
            graph,
        });
    }
}

fn compute_proposal_footprint(
    prop_patch_ids: &[PatchId],
    base_set: &HashSet<PatchId>,
    catalog: &BTreeMap<PatchId, CausalPatch>,
    base_graph: Option<&SemanticGraph>,
) -> (ProposalDependencyFootprint, Vec<PatchId>) {
    let mut dep_nodes = BTreeSet::new();
    let mut dep_modules = BTreeSet::new();
    let mut missing_patches = Vec::new();
    let mut force_recompute = false;
    let mut has_query_assumption = false;
    let mut has_remove = false;

    for pid in prop_patch_ids {
        if base_set.contains(pid) {
            continue;
        }
        let Some(patch) = catalog.get(pid) else {
            force_recompute = true;
            missing_patches.push(pid.clone());
            continue;
        };
        if patch.intent.starts_with(crate::schema_change::PREFIX) {
            force_recompute = true;
        }
        for op in &patch.mutates {
            let target = op.target_node_id();
            dep_nodes.insert(target.to_string());
            visit_graph_op_refs(op, |ref_id| {
                dep_nodes.insert(ref_id.to_string());
            });
            match op {
                GraphOp::AddNode { node } => {
                    dep_modules.insert(node.module.as_str().to_owned());
                }
                GraphOp::MoveNode { target_module, .. } => {
                    dep_modules.insert(target_module.clone());
                }
                GraphOp::RenameSymbol { node_id, .. } => {
                    if let Some(node) = base_graph.and_then(|g| g.get_node(node_id)) {
                        dep_modules.insert(node.module.as_str().to_owned());
                    } else if base_graph.is_none() {
                        force_recompute = true;
                    }
                }
                GraphOp::RemoveNode { .. } => {
                    has_remove = true;
                }
                GraphOp::MutateBody { .. }
                | GraphOp::ChangeContract { .. }
                | GraphOp::SetProjection { .. }
                | GraphOp::ResolveSuperposition { .. } => {}
            }
        }
        for assumption in &patch.assumes {
            match assumption {
                Assumption::Contract { node_id, .. } | Assumption::BehaviorTag { node_id, .. } => {
                    dep_nodes.insert(node_id.clone());
                }
                Assumption::Query { query, target, .. } => {
                    has_query_assumption = true;
                    match query {
                        QueryKind::ModuleNodes => {
                            dep_modules.insert(target.clone());
                        }
                        QueryKind::Implementors | QueryKind::Callers => {
                            dep_nodes.insert(target.clone());
                        }
                    }
                }
            }
        }
    }

    (
        ProposalDependencyFootprint {
            force_recompute,
            has_query_assumption,
            has_remove,
            dep_nodes: dep_nodes.into_iter().collect(),
            dep_modules: dep_modules.into_iter().collect(),
        },
        missing_patches,
    )
}

fn record_patch_delta_impact(
    impact: &mut TrackDeltaImpact,
    current_graph: &SemanticGraph,
    patch: &CausalPatch,
) {
    impact.delta_patch_ids.insert(patch.id.clone());
    if patch.intent.starts_with(crate::schema_change::PREFIX) {
        impact.force_recompute_all = true;
        return;
    }
    for op in &patch.mutates {
        let target = op.target_node_id();
        impact.mutated_nodes.insert(target.to_string());
        if let Some(old_node) = current_graph.get_node(target) {
            if matches!(
                op,
                GraphOp::RemoveNode { .. }
                    | GraphOp::RenameSymbol { .. }
                    | GraphOp::MoveNode { .. }
            ) {
                impact.touched_modules.insert(old_node.module.as_str().to_owned());
            }
            for edge in &old_node.edges {
                impact.referenced_nodes.insert(edge.to.as_str().to_owned());
            }
            visit_node_refs(old_node, |r| {
                impact.referenced_nodes.insert(r.to_string());
            });
            visit_contract_refs(&old_node.contract, old_node.is_span_indexed(), |r| {
                impact.referenced_nodes.insert(r.to_string());
            });
        }
        visit_graph_op_refs(op, |r| {
            impact.referenced_nodes.insert(r.to_string());
        });
        match op {
            GraphOp::AddNode { node } => {
                impact.touched_modules.insert(node.module.as_str().to_owned());
            }
            GraphOp::MoveNode { target_module, .. } => {
                impact.touched_modules.insert(target_module.clone());
            }
            GraphOp::RemoveNode { .. }
            | GraphOp::MutateBody { .. }
            | GraphOp::ChangeContract { .. }
            | GraphOp::RenameSymbol { .. }
            | GraphOp::SetProjection { .. }
            | GraphOp::ResolveSuperposition { .. } => {}
        }
    }
}

fn patch_reverts_any(patch: &CausalPatch, protected_ids: &BTreeSet<&str>) -> bool {
    TrackManager::patch_revert_targets(patch)
        .iter()
        .any(|target| protected_ids.contains(target.as_str()))
}

fn assumption_touched_by_op(assumes: &[Assumption], op: &GraphOp) -> bool {
    let op_target = op.target_node_id();
    let mut op_refs = BTreeSet::new();
    visit_graph_op_refs(op, |r| {
        op_refs.insert(r.to_owned());
    });
    assumes.iter().any(|assumption| match assumption {
        Assumption::Contract { node_id, .. } | Assumption::BehaviorTag { node_id, .. } => {
            node_id == op_target
        }
        Assumption::Query {
            query,
            target,
            expected_node_ids,
        } => {
            if target == op_target || expected_node_ids.iter().any(|id| id == op_target) {
                return true;
            }
            match query {
                QueryKind::ModuleNodes => match op {
                    GraphOp::AddNode { node } => node.module.as_str() == target.as_str(),
                    GraphOp::MoveNode { target_module, .. } => target_module == target,
                    GraphOp::RemoveNode { .. } | GraphOp::RenameSymbol { .. } => true,
                    GraphOp::MutateBody { .. }
                    | GraphOp::ChangeContract { .. }
                    | GraphOp::SetProjection { .. }
                    | GraphOp::ResolveSuperposition { .. } => false,
                },
                QueryKind::Implementors | QueryKind::Callers => {
                    op_refs.contains(target)
                        || matches!(op, GraphOp::RemoveNode { .. } | GraphOp::AddNode { .. })
                }
            }
        }
    })
}

fn evaluate_proposal_patches_conflicts(
    base_graph: &SemanticGraph,
    patches: &[CausalPatch],
) -> crate::algebra::ApplyPatchSetResult {
    let patch_ids: HashSet<&str> = patches.iter().map(|p| p.id.as_str()).collect();
    let has_intra_parent = patches
        .iter()
        .any(|p| p.parents.iter().any(|par| patch_ids.contains(par.as_str())));
    if !has_intra_parent {
        return apply_patch_set_conflicts_only(base_graph, patches);
    }

    let mut placed: HashSet<&str> = HashSet::new();
    let mut remaining: Vec<usize> = (0..patches.len()).collect();
    let mut current_graph = base_graph.clone();
    let mut all_structural = Vec::new();
    let mut all_superpositions = Vec::new();
    let mut all_causal = Vec::new();

    while !remaining.is_empty() {
        let mut layer_indices = Vec::new();
        let mut next_remaining = Vec::new();
        for idx in remaining {
            let ready = patches[idx]
                .parents
                .iter()
                .all(|par| !patch_ids.contains(par.as_str()) || placed.contains(par.as_str()));
            if ready {
                layer_indices.push(idx);
            } else {
                next_remaining.push(idx);
            }
        }
        if layer_indices.is_empty() {
            layer_indices = std::mem::take(&mut next_remaining);
        }
        let layer: Vec<CausalPatch> = layer_indices
            .iter()
            .map(|&idx| patches[idx].clone())
            .collect();
        for &idx in &layer_indices {
            placed.insert(patches[idx].id.as_str());
        }
        let res = apply_patch_set(&current_graph, &layer);
        all_structural.extend(res.structural_conflicts);
        all_superpositions.extend(res.superpositions);
        all_causal.extend(res.causal_conflicts);
        current_graph = res.graph;
        remaining = next_remaining;
    }

    crate::algebra::ApplyPatchSetResult {
        graph: current_graph,
        structural_conflicts: all_structural,
        superpositions: all_superpositions,
        causal_conflicts: all_causal,
    }
}

fn footprint_affected_by_delta(
    prop_patch_ids: &[PatchId],
    footprint: &ProposalDependencyFootprint,
    delta: &TrackDeltaImpact,
) -> bool {
    if delta.force_recompute_all || footprint.force_recompute {
        return true;
    }
    if prop_patch_ids
        .iter()
        .any(|pid| delta.delta_patch_ids.contains(pid))
    {
        return true;
    }
    if footprint
        .dep_nodes
        .iter()
        .any(|nid| delta.mutated_nodes.contains(nid))
    {
        return true;
    }
    if footprint
        .dep_modules
        .iter()
        .any(|m| delta.touched_modules.contains(m))
    {
        return true;
    }
    if (footprint.has_remove || footprint.has_query_assumption)
        && footprint
            .dep_nodes
            .iter()
            .any(|nid| delta.referenced_nodes.contains(nid))
    {
        return true;
    }
    false
}

pub struct TrackManager {
    pub base_graph: SemanticGraph,
    pub tracks: BTreeMap<String, TrackState>,
    pub proposals: BTreeMap<String, Proposal>,
    pub patch_catalog: BTreeMap<PatchId, CausalPatch>,
    pub default_landing: Option<String>,
    pub default_proposal_base: Option<String>,
    proposal_hooks: Vec<Box<dyn ProposalHook>>,
    pub emitted_events: Vec<ProposalEvent>,
    runtime_cache: RwLock<TrackRuntimeCache>,
    lazy_patch_loader: Option<LazyPatchLoader>,
}

impl std::fmt::Debug for TrackManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrackManager")
            .field("tracks", &self.tracks)
            .field("proposals", &self.proposals)
            .field("default_landing", &self.default_landing)
            .field("default_proposal_base", &self.default_proposal_base)
            .field("emitted_events", &self.emitted_events.len())
            .finish_non_exhaustive()
    }
}

impl TrackManager {
    pub fn new(base_graph: SemanticGraph) -> Self {
        Self::from_config(base_graph, &TracksConfig::standard_init_template())
            .expect("standard init track template must build a valid TrackManager")
    }

    /// Construct a [`TrackManager`] directly from a declarative [`TracksConfig`].
    pub fn from_config(base_graph: SemanticGraph, config: &TracksConfig) -> Result<Self, String> {
        let effective = if config.definitions.is_empty() {
            let mut template = TracksConfig::standard_init_template();
            if let Some(ref dl) = config.default_landing {
                template.default_landing = Some(dl.clone());
            }
            if let Some(ref dpb) = config.default_proposal_base {
                template.default_proposal_base = Some(dpb.clone());
            }
            template
        } else {
            config.clone()
        };
        effective.validate()?;
        let mut tracks = BTreeMap::new();
        for (name, def) in &effective.definitions {
            tracks.insert(name.clone(), TrackState::from_definition(name, def));
        }
        let mut last_known_tracks = BTreeMap::new();
        for (name, state) in &tracks {
            last_known_tracks.insert(
                name.clone(),
                (state.frontier_label(), state.patch_ids.clone()),
            );
        }
        let mut mgr = Self {
            base_graph,
            tracks,
            proposals: BTreeMap::new(),
            patch_catalog: BTreeMap::new(),
            default_landing: effective.default_landing,
            default_proposal_base: effective.default_proposal_base,
            proposal_hooks: Vec::new(),
            emitted_events: Vec::new(),
            runtime_cache: RwLock::new(TrackRuntimeCache {
                last_known_tracks,
                ..TrackRuntimeCache::default()
            }),
            lazy_patch_loader: None,
        };
        mgr.normalize_defaults();
        Ok(mgr)
    }

    fn normalize_defaults(&mut self) {
        if self
            .default_landing
            .as_ref()
            .is_none_or(|n| !self.tracks.contains_key(n))
        {
            self.default_landing = self
                .tracks
                .values()
                .find(|t| !t.require_approval && t.integrate_from.is_empty())
                .or_else(|| self.tracks.values().find(|t| !t.require_approval))
                .or_else(|| self.tracks.values().next())
                .map(|t| t.name.clone());
        }
        if self
            .default_proposal_base
            .as_ref()
            .is_none_or(|n| !self.tracks.contains_key(n))
        {
            self.default_proposal_base = self
                .tracks
                .values()
                .find(|t| t.require_approval)
                .or_else(|| self.tracks.values().next_back())
                .map(|t| t.name.clone());
        }
    }

    /// Export the active declarative [`TracksConfig`] from this manager.
    pub fn to_config(&self) -> TracksConfig {
        let definitions: BTreeMap<String, TrackDefinition> = self
            .tracks
            .iter()
            .map(|(name, track)| (name.clone(), track.definition()))
            .collect();
        TracksConfig {
            default_landing: Some(self.default_landing(None)).filter(|s| !s.is_empty()),
            default_proposal_base: Some(self.default_proposal_base(None)).filter(|s| !s.is_empty()),
            definitions,
        }
    }

    /// Apply a declarative [`TracksConfig`] onto this manager, creating newly defined
    /// tracks, updating gate definitions, and removing tracks dropped from config.
    pub fn apply_config(&mut self, config: &TracksConfig) -> Result<(), String> {
        config.validate()?;
        if !config.definitions.is_empty() {
            let mut updated = BTreeMap::new();
            for (name, def) in &config.definitions {
                let mut state = self
                    .tracks
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| TrackState::from_definition(name, def));
                state.name.clone_from(name);
                state.apply_definition(def);
                updated.insert(name.clone(), state);
            }
            self.tracks = updated;
        }
        if let Some(ref dl) = config.default_landing {
            if !self.tracks.contains_key(dl) {
                return Err(format!(
                    "tracks.defaultLanding references unknown track '{dl}'"
                ));
            }
            self.default_landing = Some(dl.clone());
        }
        if let Some(ref dpb) = config.default_proposal_base {
            if !self.tracks.contains_key(dpb) {
                return Err(format!(
                    "tracks.defaultProposalBase references unknown track '{dpb}'"
                ));
            }
            self.default_proposal_base = Some(dpb.clone());
        }
        self.normalize_defaults();
        self.validate_topology()
    }

    /// Validate that the current track map forms a valid, acyclic topology.
    pub fn validate_topology(&self) -> Result<(), String> {
        if self.tracks.is_empty() {
            return Err("Track topology cannot be empty".into());
        }
        for (key, track) in &self.tracks {
            if key != &track.name {
                return Err(format!(
                    "Track key '{key}' does not match TrackState name '{}'",
                    track.name
                ));
            }
        }
        self.to_config().validate()
    }

    /// Resolve the default landing track using an optional override, configured
    /// `tracks.defaultLanding`, or an ungated root track.
    pub fn default_landing(&self, configured: Option<&str>) -> String {
        if let Some(name) = configured
            .map(str::trim)
            .filter(|s| !s.is_empty() && self.tracks.contains_key(*s))
        {
            return name.to_string();
        }
        if let Some(ref name) = self.default_landing {
            if self.tracks.contains_key(name) {
                return name.clone();
            }
        }
        self.tracks
            .values()
            .find(|t| !t.require_approval && t.integrate_from.is_empty())
            .or_else(|| self.tracks.values().find(|t| !t.require_approval))
            .or_else(|| self.tracks.values().next())
            .map_or_default(|t| t.name.clone())
    }

    /// Resolve the default base track for a new proposal using an optional configured
    /// `tracks.defaultProposalBase` value, falling back to an approval-gated or configured track.
    pub fn default_proposal_base(&self, configured: Option<&str>) -> String {
        if let Some(name) = configured
            .map(str::trim)
            .filter(|s| !s.is_empty() && self.tracks.contains_key(*s))
        {
            return name.to_string();
        }
        if let Some(ref name) = self.default_proposal_base {
            if self.tracks.contains_key(name) {
                return name.clone();
            }
        }
        if let Some(gated) = self.tracks.values().find(|t| t.require_approval) {
            return gated.name.clone();
        }
        self.tracks.keys().next_back().cloned().unwrap_or_default()
    }

    /// Return the tracks whose `integrateFrom` references `name`.
    pub fn downstream_tracks(&self, name: &str) -> Vec<String> {
        self.tracks
            .values()
            .filter(|t| t.integrate_from.iter().any(|u| u == name))
            .map(|t| t.name.clone())
            .collect()
    }

    /// Create a new track, optionally seeded from `from_track`'s current patches.
    pub fn create_track(
        &mut self,
        name: &str,
        from_track: Option<&str>,
        def: TrackDefinition,
    ) -> Result<TrackState, String> {
        validate_track_name(name)?;
        if self.tracks.contains_key(name) {
            return Err(format!("Track '{name}' already exists"));
        }
        let seed_patches = if let Some(src_name) = from_track {
            let src = self
                .tracks
                .get(src_name)
                .ok_or_else(|| format!("Unknown source track: {src_name}"))?;
            src.patch_ids.clone()
        } else {
            Vec::new()
        };
        let mut state = TrackState::from_definition(name, &def);
        let mut candidate_cfg = self.to_config();
        candidate_cfg.definitions.insert(name.to_string(), def);
        candidate_cfg.validate()?;
        if !seed_patches.is_empty() {
            let _ = self.materialize_graph(&seed_patches)?;
            state.patch_ids = seed_patches;
            state.frontier_index = state.patch_ids.len();
        }
        self.tracks.insert(name.to_string(), state.clone());
        if let Ok(cache) = self.runtime_cache.get_mut() {
            cache.last_known_tracks.insert(
                name.to_string(),
                (state.frontier_label(), state.patch_ids.clone()),
            );
        }
        self.normalize_defaults();
        Ok(state)
    }

    /// Update declarative gate fields on an existing track, failing closed on cycles or bad refs.
    pub fn update_track(&mut self, name: &str, update: TrackUpdate) -> Result<TrackState, String> {
        let existing = self
            .tracks
            .get(name)
            .ok_or_else(|| format!("Unknown track: {name}"))?;
        let mut next_def = existing.definition();
        if let Some(req) = update.require_approval {
            next_def.require_approval = req;
        }
        if let Some(integrate_from) = update.integrate_from {
            next_def.integrate_from = integrate_from;
        }
        if let Some(tier) = update.min_verification_tier {
            next_def.min_verification_tier = tier;
        }
        if let Some(scope) = update.secret_scope {
            next_def.secret_scope = scope;
        }
        if let Some(protected) = update.protected {
            next_def.protected = protected;
        }
        let mut candidate_cfg = self.to_config();
        candidate_cfg
            .definitions
            .insert(name.to_string(), next_def.clone());
        candidate_cfg.validate()?;

        let track = self
            .tracks
            .get_mut(name)
            .ok_or_else(|| format!("Unknown track: {name}"))?;
        track.apply_definition(&next_def);
        Ok(track.clone())
    }

    /// Update `defaultLanding` and/or `defaultProposalBase`, validating both exist.
    pub fn set_defaults(
        &mut self,
        default_landing: Option<&str>,
        default_proposal_base: Option<&str>,
    ) -> Result<(String, String), String> {
        if let Some(dl) = default_landing {
            if !self.tracks.contains_key(dl) {
                return Err(format!("Unknown track for defaultLanding: {dl}"));
            }
        }
        if let Some(dpb) = default_proposal_base {
            if !self.tracks.contains_key(dpb) {
                return Err(format!("Unknown track for defaultProposalBase: {dpb}"));
            }
        }
        if let Some(dl) = default_landing {
            self.default_landing = Some(dl.to_string());
        }
        if let Some(dpb) = default_proposal_base {
            self.default_proposal_base = Some(dpb.to_string());
        }
        self.normalize_defaults();
        Ok((self.default_landing(None), self.default_proposal_base(None)))
    }

    /// Delete a track, refusing if protected, default, referenced by `integrateFrom`,
    /// or targeted by active open proposals.
    pub fn delete_track(&mut self, name: &str) -> Result<TrackState, String> {
        let track = self
            .tracks
            .get(name)
            .ok_or_else(|| format!("Unknown track: {name}"))?;
        if self.tracks.len() <= 1 {
            return Err(format!("Cannot delete the last remaining track '{name}'"));
        }
        if track.protected {
            return Err(format!(
                "Cannot delete protected track '{name}'; unset protected first"
            ));
        }
        if self.default_landing(None) == name {
            return Err(format!(
                "Cannot delete track '{name}' because it is defaultLanding"
            ));
        }
        if self.default_proposal_base(None) == name {
            return Err(format!(
                "Cannot delete track '{name}' because it is defaultProposalBase"
            ));
        }
        let open_proposals: Vec<String> = self
            .proposals
            .values()
            .filter(|p| {
                p.base_track == name || p.approvals.iter().any(|rec| rec.target_track == name)
            })
            .map(|p| p.slug.clone())
            .collect();
        if !open_proposals.is_empty() {
            return Err(format!(
                "Cannot delete track '{name}' targeted by active open proposal(s): {}",
                open_proposals.join(", ")
            ));
        }
        let dependents = self.downstream_tracks(name);
        if !dependents.is_empty() {
            return Err(format!(
                "Cannot delete track '{name}' referenced in integrateFrom by: {}",
                dependents.join(", ")
            ));
        }
        Ok(self.tracks.remove(name).unwrap())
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
        let id = patch.id.clone();
        let overwritten = self
            .patch_catalog
            .get(&id)
            .is_some_and(|existing| existing != &patch);
        self.patch_catalog.insert(id.clone(), patch);
        if let Ok(cache) = self.runtime_cache.get_mut() {
            if overwritten || cache.missing_proposal_patches.contains(&id) {
                cache.invalidate_all();
            }
        }
    }

    /// Clear runtime snapshot and dependency caches without altering persisted Track state.
    pub fn clear_runtime_cache(&mut self) {
        if let Ok(cache) = self.runtime_cache.get_mut() {
            cache.snapshots.clear();
            cache.eval_cache.clear();
            cache.missing_proposal_patches.clear();
        }
    }

    /// Return the report recorded by the most recent proposal refresh pass, if any.
    pub fn last_refresh_report(&self) -> Option<RefreshReport> {
        self.runtime_cache
            .read()
            .ok()
            .and_then(|cache| cache.last_refresh_report.clone())
    }

    /// Return every active proposal currently behind its base Track frontier or referencing a missing Track.
    pub fn incomplete_proposals(&self) -> Vec<IncompleteProposalRefresh> {
        let cached_reasons: HashMap<String, IncompleteRefreshReason> = self
            .runtime_cache
            .read()
            .ok()
            .and_then(|cache| {
                cache.last_refresh_report.as_ref().map(|r| {
                    r.incomplete_proposals
                        .iter()
                        .map(|item| (item.slug.clone(), item.reason.clone()))
                        .collect()
                })
            })
            .unwrap_or_default();
        let mut out = Vec::new();
        for (slug, prop) in &self.proposals {
            match self.tracks.get(&prop.base_track) {
                None => out.push(IncompleteProposalRefresh {
                    slug: slug.clone(),
                    base_track: prop.base_track.clone(),
                    current_base_frontier: prop.base_frontier.clone(),
                    target_base_frontier: None,
                    reason: IncompleteRefreshReason::UnknownBaseTrack,
                }),
                Some(track) => {
                    let target = track.frontier_label();
                    if prop.base_frontier != target {
                        let reason =
                            cached_reasons.get(slug).cloned().unwrap_or_else(|| {
                                match self.materialize_graph(&track.patch_ids) {
                                    Ok(_) => IncompleteRefreshReason::BudgetExceeded,
                                    Err(err) => {
                                        IncompleteRefreshReason::BaseMaterializationFailed(err)
                                    }
                                }
                            });
                        out.push(IncompleteProposalRefresh {
                            slug: slug.clone(),
                            base_track: prop.base_track.clone(),
                            current_base_frontier: prop.base_frontier.clone(),
                            target_base_frontier: Some(target),
                            reason,
                        });
                    }
                }
            }
        }
        out
    }

    pub fn set_require_approval(
        &mut self,
        track_name: &str,
        require_approval: bool,
    ) -> Result<TrackState, String> {
        let track = self
            .tracks
            .get_mut(track_name)
            .ok_or_else(|| format!("Unknown track: {track_name}"))?;
        track.require_approval = require_approval;
        Ok(track.clone())
    }

    /// Validate that a single patch can land cleanly into `track_name` without mutating state.
    pub fn validate_land_in_track(
        &self,
        track_name: &str,
        patch: &CausalPatch,
    ) -> Result<(), String> {
        self.validate_land_batch(&[(track_name, patch)])
    }

    /// Validate that a single patch can land cleanly into `track_name` while running
    /// `after_step` (such as polyglot resource relinking) after each replayed patch.
    pub fn validate_land_in_track_with<F>(
        &self,
        track_name: &str,
        patch: &CausalPatch,
        after_step: F,
    ) -> Result<(), String>
    where
        F: FnMut(&mut SemanticGraph, &CausalPatch) -> Result<(), String>,
    {
        self.validate_land_batch_with(&[(track_name, patch)], after_step)
    }

    /// Validate that a batch of `(track_name, patch)` landings can all be applied cleanly
    /// without mutating track state.
    pub fn validate_land_batch(&self, lands: &[(&str, &CausalPatch)]) -> Result<(), String> {
        self.validate_land_batch_with(lands, |_, _| Ok(()))
    }

    /// Validate a batch of `(track_name, patch)` landings while running `after_step`
    /// after each replayed patch.
    pub fn validate_land_batch_with<F>(
        &self,
        lands: &[(&str, &CausalPatch)],
        mut after_step: F,
    ) -> Result<(), String>
    where
        F: FnMut(&mut SemanticGraph, &CausalPatch) -> Result<(), String>,
    {
        let mut staged_ids: BTreeMap<&str, Vec<PatchId>> = BTreeMap::new();
        let mut temp_catalog: BTreeMap<PatchId, &CausalPatch> = BTreeMap::new();
        for &(track_name, patch) in lands {
            let track_ref = self
                .tracks
                .get(track_name)
                .ok_or_else(|| format!("Unknown track: {track_name}"))?;
            if track_ref.require_approval && !patch.co_signed {
                return Err(format!(
                    "Direct landing into {track_name} requires independent approval; use proposal integration or a verified co-signature"
                ));
            }
            temp_catalog.insert(patch.id.clone(), patch);
            let ids = staged_ids
                .entry(track_name)
                .or_insert_with(|| track_ref.patch_ids.clone());
            if !ids.contains(&patch.id) {
                ids.push(patch.id.clone());
                let mut graph = self.base_graph.clone();
                for pid in ids.iter() {
                    let patch = if let Some(p) = temp_catalog.get(pid).copied() {
                        Some(p.clone())
                    } else {
                        self.resolve_patch(pid)?
                    };
                    let Some(p) = patch else {
                        continue;
                    };
                    let res = apply_patch_set(&graph, std::slice::from_ref(&p));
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
                    after_step(&mut graph, &p)?;
                }
            }
        }
        Ok(())
    }

    pub fn land_in_track(
        &mut self,
        track_name: &str,
        patch: CausalPatch,
    ) -> Result<String, String> {
        let track_ref = self
            .tracks
            .get(track_name)
            .ok_or_else(|| format!("Unknown track: {track_name}"))?;
        if track_ref.require_approval && !patch.co_signed {
            return Err(format!(
                "Direct landing into {track_name} requires independent approval; use proposal integration or a verified co-signature"
            ));
        }
        let existing_ids = track_ref.patch_ids.clone();
        let patch_id = patch.id.clone();
        self.record_patch(patch);
        if !existing_ids.contains(&patch_id) {
            let mut candidate_ids = existing_ids;
            candidate_ids.push(patch_id);
            let _ = self.materialize_graph(&candidate_ids)?;
            let track = self
                .tracks
                .get_mut(track_name)
                .ok_or_else(|| format!("Unknown track: {track_name}"))?;
            track.patch_ids = candidate_ids;
            track.frontier_index += 1;
        }
        let label = self
            .tracks
            .get(track_name)
            .ok_or_else(|| format!("Unknown track: {track_name}"))?
            .frontier_label();
        self.refresh_all_proposals();
        Ok(label)
    }

    /// Land `patch` into `track_name`, invoking `after_step` after each replayed patch
    /// during clean materialization validation.
    pub fn land_in_track_with<F>(
        &mut self,
        track_name: &str,
        patch: CausalPatch,
        after_step: F,
    ) -> Result<String, String>
    where
        F: FnMut(&mut SemanticGraph, &CausalPatch) -> Result<(), String>,
    {
        let track_ref = self
            .tracks
            .get(track_name)
            .ok_or_else(|| format!("Unknown track: {track_name}"))?;
        if track_ref.require_approval && !patch.co_signed {
            return Err(format!(
                "Direct landing into {track_name} requires independent approval; use proposal integration or a verified co-signature"
            ));
        }
        let existing_ids = track_ref.patch_ids.clone();
        let patch_id = patch.id.clone();
        self.record_patch(patch);
        if !existing_ids.contains(&patch_id) {
            let mut candidate_ids = existing_ids;
            candidate_ids.push(patch_id);
            let _ = self.materialize_graph_with(&candidate_ids, after_step)?;
            let track = self
                .tracks
                .get_mut(track_name)
                .ok_or_else(|| format!("Unknown track: {track_name}"))?;
            track.patch_ids = candidate_ids;
            track.frontier_index += 1;
        }
        let label = self
            .tracks
            .get(track_name)
            .ok_or_else(|| format!("Unknown track: {track_name}"))?
            .frontier_label();
        self.refresh_all_proposals();
        Ok(label)
    }

    /// Append a patch into `track_name` whose clean materialization over the prior track
    /// graph has already been verified incrementally (`O(1)` instead of `O(total_history)`).
    pub fn land_preverified_in_track(
        &mut self,
        track_name: &str,
        patch: CausalPatch,
    ) -> Result<String, String> {
        let track_ref = self
            .tracks
            .get(track_name)
            .ok_or_else(|| format!("Unknown track: {track_name}"))?;
        if track_ref.require_approval && !patch.co_signed {
            return Err(format!(
                "Direct landing into {track_name} requires independent approval; use proposal integration or a verified co-signature"
            ));
        }
        let patch_id = patch.id.clone();
        let already_present = track_ref.patch_ids.contains(&patch_id);
        self.record_patch(patch);
        if !already_present {
            let track = self
                .tracks
                .get_mut(track_name)
                .ok_or_else(|| format!("Unknown track: {track_name}"))?;
            track.patch_ids.push(patch_id);
            track.frontier_index += 1;
        }
        let label = self
            .tracks
            .get(track_name)
            .ok_or_else(|| format!("Unknown track: {track_name}"))?
            .frontier_label();
        if !self.proposals.is_empty() {
            self.refresh_all_proposals();
        } else if let Some(track) = self.tracks.get(track_name) {
            let frontier = track.frontier_label();
            let ids = track.patch_ids.clone();
            if let Ok(cache) = self.runtime_cache.get_mut() {
                cache
                    .last_known_tracks
                    .insert(track_name.to_string(), (frontier, ids));
            }
        }
        Ok(label)
    }

    /// Attach or clear a lazy fallback loader for committed patches not eagerly loaded into `patch_catalog`.
    pub fn set_lazy_patch_loader(&mut self, loader: Option<LazyPatchLoader>) {
        self.lazy_patch_loader = loader;
        if let Ok(cache) = self.runtime_cache.get_mut() {
            cache.lazy_patches = None;
        }
    }

    /// Eagerly populate `patch_catalog` from the optional lazy loader if attached.
    pub fn hydrate_lazy_patches(&mut self) -> Result<(), String> {
        let Some(loader) = self.lazy_patch_loader.take() else {
            return Ok(());
        };
        let cached = self
            .runtime_cache
            .get_mut()
            .ok()
            .and_then(|cache| cache.lazy_patches.take());
        let hydrated = match cached {
            Some(map) => map,
            None => loader()?,
        };
        for (id, patch) in hydrated {
            self.patch_catalog.entry(id).or_insert(patch);
        }
        Ok(())
    }

    /// Resolve a patch from `patch_catalog` or, on cache miss, via the optional lazy audit log loader.
    pub fn resolve_patch(&self, pid: &PatchId) -> Result<Option<CausalPatch>, String> {
        if let Some(patch) = self.patch_catalog.get(pid) {
            return Ok(Some(patch.clone()));
        }
        let Some(loader) = self.lazy_patch_loader.as_ref() else {
            return Ok(None);
        };
        if let Ok(cache) = self.runtime_cache.read() {
            if let Some(ref map) = cache.lazy_patches {
                return Ok(map.get(pid).cloned());
            }
        }
        let hydrated = loader()?;
        let found = hydrated.get(pid).cloned();
        if let Ok(mut cache) = self.runtime_cache.write() {
            cache.lazy_patches = Some(hydrated);
        }
        Ok(found)
    }

    /// Materialize a track graph by applying its ordered patch history sequentially,
    /// reusing cached prefix and exact snapshots when available.
    pub fn materialize_graph(&self, patch_ids: &[PatchId]) -> Result<SemanticGraph, String> {
        self.materialize_graph_counted(patch_ids, true)
            .map(|(graph, _, _)| graph)
    }

    fn materialize_graph_fresh(&self, patch_ids: &[PatchId]) -> Result<SemanticGraph, String> {
        self.materialize_graph_with(patch_ids, |_, _| Ok(()))
    }

    fn materialize_graph_counted(
        &self,
        patch_ids: &[PatchId],
        use_cache: bool,
    ) -> Result<(SemanticGraph, bool, bool), String> {
        if !use_cache {
            let graph = self.materialize_graph_fresh(patch_ids)?;
            return Ok((graph, true, false));
        }
        if patch_ids.is_empty() {
            return Ok((self.base_graph.clone(), false, true));
        }
        if let Ok(mut cache) = self.runtime_cache.write() {
            if let Some(hit) = cache.get_exact(patch_ids) {
                return Ok((hit, false, true));
            }
        }
        let prefix = self
            .runtime_cache
            .read()
            .ok()
            .and_then(|cache| cache.longest_prefix(patch_ids));
        let (mut graph, start_idx) = match prefix {
            Some((len, cached)) => (cached, len),
            None => (self.base_graph.clone(), 0),
        };
        for pid in &patch_ids[start_idx..] {
            let Some(p) = self.resolve_patch(pid)? else {
                continue;
            };
            let res = apply_patch_set(&graph, std::slice::from_ref(&p));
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
        if let Ok(mut cache) = self.runtime_cache.write() {
            cache.put_snapshot(patch_ids, graph.clone());
        }
        Ok((graph, true, false))
    }

    fn materialize_graph_with_overlay(
        &self,
        patch_ids: &[PatchId],
        overlay: &HashMap<&str, &CausalPatch>,
        use_cache: bool,
    ) -> Result<(SemanticGraph, bool, bool), String> {
        let touches_overlay = patch_ids
            .iter()
            .any(|pid| overlay.contains_key(pid.as_str()));
        if !touches_overlay {
            return self.materialize_graph_counted(patch_ids, use_cache);
        }
        let prefix = if use_cache {
            let first_overlay = patch_ids
                .iter()
                .position(|pid| overlay.contains_key(pid.as_str()))
                .unwrap_or(0);
            let clean_prefix = &patch_ids[..first_overlay];
            if clean_prefix.is_empty() {
                None
            } else {
                self.runtime_cache.read().ok().and_then(|cache| {
                    cache
                        .peek_exact(clean_prefix)
                        .map(|g| (clean_prefix.len(), g))
                        .or_else(|| cache.longest_prefix(clean_prefix))
                })
            }
        } else {
            None
        };
        let (mut graph, start_idx) = match prefix {
            Some((len, cached)) => (cached, len),
            None => (self.base_graph.clone(), 0),
        };
        for pid in &patch_ids[start_idx..] {
            let patch = if let Some(p) = overlay.get(pid.as_str()).copied() {
                Some(p.clone())
            } else {
                self.resolve_patch(pid)?
            };
            let Some(p) = patch else {
                continue;
            };
            let res = apply_patch_set(&graph, std::slice::from_ref(&p));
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
        Ok((graph, true, false))
    }

    fn compute_delta_impact_overlay(
        &self,
        prev_patch_ids: &[PatchId],
        new_patch_ids: &[PatchId],
        overlay: &HashMap<&str, &CausalPatch>,
        use_cache: bool,
    ) -> Result<(SemanticGraph, SemanticGraph, TrackDeltaImpact, usize, usize), String> {
        let (prev_graph, prev_mat, prev_hit) =
            self.materialize_graph_with_overlay(prev_patch_ids, overlay, use_cache)?;
        let delta_ids = &new_patch_ids[prev_patch_ids.len()..];
        let mut impact = TrackDeltaImpact::default();
        let mut mats = usize::from(prev_mat);
        let mut hits = usize::from(prev_hit);

        if delta_ids.is_empty() {
            return Ok((prev_graph.clone(), prev_graph, impact, mats, hits));
        }

        if delta_ids.len() == 1 {
            let pid = &delta_ids[0];
            let resolved = if let Some(p) = overlay.get(pid.as_str()).copied() {
                Some(p.clone())
            } else {
                self.resolve_patch(pid)?
            };
            if let Some(ref patch) = resolved {
                record_patch_delta_impact(&mut impact, &prev_graph, patch);
            } else {
                impact.delta_patch_ids.insert(pid.clone());
                impact.force_recompute_all = true;
            }
            let (new_graph, new_mat, new_hit) =
                self.materialize_graph_with_overlay(new_patch_ids, overlay, use_cache)?;
            mats += usize::from(new_mat);
            hits += usize::from(new_hit);
            return Ok((prev_graph, new_graph, impact, mats, hits));
        }

        let mut cur_graph = prev_graph.clone();
        for pid in delta_ids {
            let patch = if let Some(p) = overlay.get(pid.as_str()).copied() {
                Some(p.clone())
            } else {
                self.resolve_patch(pid)?
            };
            let Some(p) = patch else {
                impact.delta_patch_ids.insert(pid.clone());
                impact.force_recompute_all = true;
                continue;
            };
            record_patch_delta_impact(&mut impact, &cur_graph, &p);
            let res = apply_patch_set(&cur_graph, std::slice::from_ref(&p));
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
            cur_graph = res.graph;
        }
        mats += 1;
        let touches_overlay = new_patch_ids
            .iter()
            .any(|pid| overlay.contains_key(pid.as_str()));
        if use_cache && !touches_overlay {
            if let Ok(mut cache) = self.runtime_cache.write() {
                cache.put_snapshot(new_patch_ids, cur_graph.clone());
            }
        }
        Ok((prev_graph, cur_graph, impact, mats, hits))
    }

    /// Materialize a track graph sequentially while invoking `after_step` after each patch.
    pub fn materialize_graph_with<F>(
        &self,
        patch_ids: &[PatchId],
        mut after_step: F,
    ) -> Result<SemanticGraph, String>
    where
        F: FnMut(&mut SemanticGraph, &CausalPatch) -> Result<(), String>,
    {
        let mut graph = self.base_graph.clone();
        for pid in patch_ids {
            let Some(p) = self.resolve_patch(pid)? else {
                continue;
            };
            let res = apply_patch_set(&graph, std::slice::from_ref(&p));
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
            after_step(&mut graph, &p)?;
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
        base_track: &str,
        patch_ids: Vec<PatchId>,
    ) -> Result<Proposal, String> {
        let authors = self.derive_authors_from_catalog(&patch_ids, author);
        self.create_proposal_with_authors(slug, authors, base_track, patch_ids)
    }

    /// Create a new proposal with explicitly verified authors, rejecting duplicate slugs.
    pub fn create_proposal_with_authors(
        &mut self,
        slug: &str,
        authors: Vec<String>,
        base_track: &str,
        patch_ids: Vec<PatchId>,
    ) -> Result<Proposal, String> {
        self.submit_proposal(slug, authors, base_track, patch_ids, None)
    }

    pub fn submit_proposal(
        &mut self,
        slug: &str,
        authors: Vec<String>,
        base_track: &str,
        patch_ids: Vec<PatchId>,
        expected_revision: Option<u64>,
    ) -> Result<Proposal, String> {
        self.hydrate_lazy_patches()?;
        if slug.trim().is_empty() {
            return Err("Proposal slug cannot be empty".into());
        }
        let revision = match (self.proposals.get(slug), expected_revision) {
            (None, None) => None,
            (Some(_), None) => return Err(format!("Proposal {slug} already exists")),
            (Some(p), Some(expected)) if p.revision.unwrap_or(1) == expected => {
                Some(expected.checked_add(1).ok_or("Revision overflow")?)
            }
            _ => return Err("Stale proposal revision".into()),
        };
        let track = self
            .tracks
            .get(base_track)
            .ok_or_else(|| format!("Unknown base track: {base_track}"))?
            .clone();

        let base_track_graph = self.materialize_graph(&track.patch_ids)?;
        let base_set: HashSet<PatchId> = track.patch_ids.iter().cloned().collect();
        let proposal_patches: Vec<CausalPatch> = patch_ids
            .iter()
            .filter(|id| !base_set.contains(*id))
            .filter_map(|id| self.patch_catalog.get(id).cloned())
            .collect();
        let res = evaluate_proposal_patches_conflicts(&base_track_graph, &proposal_patches);
        let conflicts =
            res.structural_conflicts.len() + res.superpositions.len() + res.causal_conflicts.len();
        let (footprint, missing) = compute_proposal_footprint(
            &patch_ids,
            &base_set,
            &self.patch_catalog,
            Some(&base_track_graph),
        );

        let normalized_authors: Vec<String> = authors
            .into_iter()
            .filter(|a| !a.trim().is_empty())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let primary_author = normalized_authors.first().cloned().unwrap_or_default();

        let prop = Proposal {
            admission_digest: None,
            revision,
            slug: slug.to_string(),
            author: primary_author,
            authors: normalized_authors,
            base_track: base_track.to_string(),
            base_frontier: track.frontier_label(),
            patch_ids: patch_ids.clone(),
            rebase_count: 0,
            approved_by: vec![],
            approvals: vec![],
            clean: conflicts == 0,
            conflict_count: conflicts,
        };
        self.proposals.insert(slug.to_string(), prop.clone());
        if let Ok(cache) = self.runtime_cache.get_mut() {
            let epoch = cache.catalog_epoch;
            for pid in missing {
                cache.missing_proposal_patches.insert(pid);
            }
            cache
                .last_known_tracks
                .entry(base_track.to_string())
                .or_insert_with(|| (track.frontier_label(), track.patch_ids.clone()));
            cache.eval_cache.insert(
                slug.to_string(),
                ProposalEvalCache {
                    base_track: prop.base_track.clone(),
                    evaluated_frontier: prop.base_frontier.clone(),
                    evaluated_patch_ids: prop.patch_ids.clone(),
                    catalog_epoch: epoch,
                    clean: prop.clean,
                    conflict_count: prop.conflict_count,
                    footprint,
                },
            );
        }
        self.emit_event(ProposalEvent {
            kind: if revision.is_some() {
                ProposalEventKind::Revised
            } else {
                ProposalEventKind::Created
            },
            slug: prop.slug.clone(),
            base_track: prop.base_track.clone(),
            base_frontier: prop.base_frontier.clone(),
            patch_ids,
            rebase_count: 0,
            git_ref: Some(format!("refs/ket/proposals/{slug}")),
        });
        Ok(prop)
    }

    /// Algebraically combine two or more proposals onto a shared base track,
    /// surfacing any cross-proposal superpositions or causal/structural conflicts.
    pub fn compose_proposals(
        &mut self,
        slug: &str,
        author: &str,
        source_slugs: &[String],
        base_track_override: Option<&str>,
    ) -> Result<ComposedProposalResult, String> {
        self.compose_proposals_with_authors(slug, None, author, source_slugs, base_track_override)
    }

    /// Algebraically combine two or more proposals with optional explicitly verified authors.
    pub fn compose_proposals_with_authors(
        &mut self,
        slug: &str,
        verified_authors: Option<Vec<String>>,
        fallback_author: &str,
        source_slugs: &[String],
        base_track_override: Option<&str>,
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

        let base_track_name = if let Some(name) = base_track_override {
            name.to_string()
        } else {
            let first = sources[0].base_track.clone();
            if sources.iter().any(|p| p.base_track != first) {
                return Err(
                    "Source proposals have different base tracks; specify --base / baseTrack explicitly"
                        .into(),
                );
            }
            first
        };
        let track = self
            .tracks
            .get(&base_track_name)
            .ok_or_else(|| format!("Unknown base track: {base_track_name}"))?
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

        let base_track_graph = self.materialize_graph(&track.patch_ids)?;
        let base_set: HashSet<PatchId> = track.patch_ids.iter().cloned().collect();
        let combined_patches: Vec<CausalPatch> = combined_ids
            .iter()
            .filter(|id| !base_set.contains(*id))
            .filter_map(|id| self.patch_catalog.get(id).cloned())
            .collect();
        let res = evaluate_proposal_patches_conflicts(&base_track_graph, &combined_patches);
        let conflicts =
            res.structural_conflicts.len() + res.superpositions.len() + res.causal_conflicts.len();
        let (footprint, missing) = compute_proposal_footprint(
            &combined_ids,
            &base_set,
            &self.patch_catalog,
            Some(&base_track_graph),
        );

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
            admission_digest: None,
            revision: None,
            slug: slug.to_string(),
            author: primary_author,
            authors: derived_authors,
            base_track: base_track_name,
            base_frontier: track.frontier_label(),
            patch_ids: combined_ids.clone(),
            rebase_count: 0,
            approved_by: vec![],
            approvals: vec![],
            clean: conflicts == 0,
            conflict_count: conflicts,
        };
        self.proposals.insert(slug.to_string(), prop.clone());
        if let Ok(cache) = self.runtime_cache.get_mut() {
            let epoch = cache.catalog_epoch;
            for pid in missing {
                cache.missing_proposal_patches.insert(pid);
            }
            cache
                .last_known_tracks
                .entry(prop.base_track.clone())
                .or_insert_with(|| (track.frontier_label(), track.patch_ids.clone()));
            cache.eval_cache.insert(
                slug.to_string(),
                ProposalEvalCache {
                    base_track: prop.base_track.clone(),
                    evaluated_frontier: prop.base_frontier.clone(),
                    evaluated_patch_ids: prop.patch_ids.clone(),
                    catalog_epoch: epoch,
                    clean: prop.clean,
                    conflict_count: prop.conflict_count,
                    footprint,
                },
            );
        }
        self.emit_event(ProposalEvent {
            kind: ProposalEventKind::Created,
            slug: prop.slug.clone(),
            base_track: prop.base_track.clone(),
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

    fn check_track_integrate_from(from_track: &str, target: &TrackState) -> Result<(), String> {
        if from_track == target.name {
            return Err(format!("Cannot integrate track '{from_track}' into itself"));
        }
        if target.integrate_from.is_empty()
            || target
                .integrate_from
                .iter()
                .any(|allowed| allowed == from_track)
        {
            return Ok(());
        }
        Err(format!(
            "Integration from '{from_track}' to '{}' violates integrateFrom policy (allowed upstream tracks: {})",
            target.name,
            target.integrate_from.join(", ")
        ))
    }

    pub fn check_proposal_integrate_from(
        &self,
        prop: &Proposal,
        target: &TrackState,
    ) -> Result<(), String> {
        if target.integrate_from.is_empty() {
            return Ok(());
        }
        let base_allowed = prop.base_track == target.name
            || target
                .integrate_from
                .iter()
                .any(|allowed| allowed == &prop.base_track);
        if !base_allowed {
            return Err(format!(
                "Integration of proposal:{} (baseTrack '{}') into '{}' violates integrateFrom policy (allowed upstream tracks: {})",
                prop.slug,
                prop.base_track,
                target.name,
                target.integrate_from.join(", ")
            ));
        }
        let target_set: BTreeSet<&str> = target.patch_ids.iter().map(String::as_str).collect();
        let mut upstream_patches: BTreeSet<&str> = BTreeSet::new();
        for upstream in &target.integrate_from {
            if let Some(track) = self.tracks.get(upstream) {
                for pid in &track.patch_ids {
                    upstream_patches.insert(pid.as_str());
                }
            }
        }
        for pid in &prop.patch_ids {
            if !target_set.contains(pid.as_str()) && !upstream_patches.contains(pid.as_str()) {
                return Err(format!(
                    "Integration of proposal:{} into '{}' violates integrateFrom policy: patch '{}' is not present in any allowed upstream track ({})",
                    prop.slug,
                    target.name,
                    pid,
                    target.integrate_from.join(", ")
                ));
            }
        }
        Ok(())
    }

    /// Compute the merged patch list for integrating a proposal without mutating track state.
    ///
    /// Preserves all destination-only patches, enforces `integrateFrom` source lineage
    /// without permitting proposal bypass, enforces target-bound approvals, and verifies
    /// conflict-free materialization of the exact resulting destination state.
    pub fn proposal_integration_plan(
        &self,
        slug: &str,
        to_track: &str,
    ) -> Result<(Vec<PatchId>, Vec<PatchId>), String> {
        self.plan_with_review(slug, to_track, None)
    }

    fn plan_with_review(
        &self,
        slug: &str,
        to_track: &str,
        reviewed: Option<(&TrackState, &ProposalApprovalRecord)>,
    ) -> Result<(Vec<PatchId>, Vec<PatchId>), String> {
        let prop = self
            .proposals
            .get(slug)
            .ok_or_else(|| format!("Unknown proposal: {slug}"))?;
        let target = self
            .tracks
            .get(to_track)
            .ok_or_else(|| format!("Unknown target track: {to_track}"))?;
        if !prop.clean || prop.conflict_count > 0 {
            return Err(format!(
                "Cannot integrate proposal:{slug} with {} unresolved conflict(s)",
                prop.conflict_count
            ));
        }
        self.check_proposal_integrate_from(prop, target)?;
        if target.require_approval
            && !prop.has_approval_for(to_track)
            && !reviewed.is_some_and(|(base, record)| {
                to_track == prop.base_track && self.review_applies(prop, base, record)
            })
        {
            return Err(format!(
                "Integration into {to_track} requires approval on proposal:{slug}"
            ));
        }
        let mut merged_ids = target.patch_ids.clone();
        let mut incoming_new = Vec::new();
        for pid in &prop.patch_ids {
            if !merged_ids.contains(pid) {
                merged_ids.push(pid.clone());
                incoming_new.push(pid.clone());
            }
        }
        self.check_destination_merge_conflicts(&target.patch_ids, &incoming_new)?;
        let _ = self.materialize_graph(&merged_ids)?;
        Ok((target.patch_ids.clone(), merged_ids))
    }

    /// Validate the signed context against an append-only extension of the reviewed base.
    /// The caller authenticates the original signature and current principal separately.
    pub fn review_applies(
        &self,
        prop: &Proposal,
        base: &TrackState,
        record: &ProposalApprovalRecord,
    ) -> bool {
        let Some(target) = self.tracks.get(&prop.base_track) else {
            return false;
        };
        if record.target_track != prop.base_track
            || base.name != prop.base_track
            || base.frontier_label() != record.base_frontier
            || target.frontier_label() != prop.base_frontier
            || !target.patch_ids.starts_with(&base.patch_ids)
            || record.slug != prop.slug
            || record.patch_ids_digest != prop.patch_ids_digest()
            || record
                .revision
                .is_some_and(|rev| rev != prop.revision.unwrap_or(1))
            || prop.all_authors().contains(&record.approver_id)
            || !prop.clean
        {
            return false;
        }
        let delta = &target.patch_ids[base.patch_ids.len()..];
        self.compatible_extension(delta, &prop.patch_ids)
    }

    pub fn compatible_extension(&self, delta: &[PatchId], selected: &[PatchId]) -> bool {
        let mut protected_ids: BTreeSet<&str> = selected.iter().map(String::as_str).collect();
        let mut ancestor_storage = Vec::new();
        for pid in selected {
            ancestor_storage.push(self.causal_ancestors(pid));
        }
        for set in &ancestor_storage {
            for anc in set {
                protected_ids.insert(anc.as_str());
            }
        }
        delta.iter().all(|id| {
            selected.contains(id)
                || self.patch_catalog.get(id).is_some_and(|change| {
                    if change.intent.starts_with(crate::schema_change::PREFIX) {
                        return false;
                    }
                    if patch_reverts_any(change, &protected_ids) {
                        return false;
                    }
                    selected.iter().all(|pid| {
                        self.patch_catalog.get(pid).is_some_and(|patch| {
                            change.mutates.iter().all(|op| {
                                if let GraphOp::ResolveSuperposition { supersedes, .. } = op {
                                    if supersedes
                                        .iter()
                                        .any(|sup| protected_ids.contains(sup.as_str()))
                                    {
                                        return false;
                                    }
                                }
                                let target = op.target_node_id();
                                !patch.read_deps.iter().any(|dep| dep == target)
                                    && !assumption_touched_by_op(&patch.assumes, op)
                                    && patch.mutates.iter().all(|other| {
                                        matches!(
                                            crate::classify_op_pair(op, other),
                                            crate::PairRelation::Commutes
                                        )
                                    })
                            }) && change
                                .removed_witnesses
                                .iter()
                                .all(|removed| !patch.witnesses.iter().any(|w| &w.id == removed))
                                && change.witnesses.iter().all(|new| {
                                    patch.witnesses.iter().all(|w| new.id != w.id || new == w)
                                })
                        })
                    })
                })
        })
    }

    /// Return the set of patch IDs explicitly referenced as revert targets by `patch`.
    pub fn patch_revert_targets(patch: &CausalPatch) -> BTreeSet<PatchId> {
        let mut targets = BTreeSet::new();
        for key in ["ket.revertOf", "ket.revertOfPatchId"] {
            if let Some(val) = patch.metadata.get(key) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    targets.insert(trimmed.to_owned());
                }
            }
        }
        if let Some(raw) = patch.metadata.get("ket.revertedPatchIds") {
            for part in raw.split(',') {
                let trimmed = part.trim();
                if !trimmed.is_empty() {
                    targets.insert(trimmed.to_owned());
                }
            }
        }
        if let Some(rest) = patch.intent.strip_prefix("Revert ") {
            if let Some((pid, _)) = rest.split_once(':') {
                let trimmed = pid.trim();
                if !trimmed.is_empty() {
                    targets.insert(trimmed.to_owned());
                }
            }
        }
        targets
    }

    fn causal_ancestors(&self, pid: &str) -> BTreeSet<PatchId> {
        let mut visited = BTreeSet::new();
        let mut stack = vec![pid.to_string()];
        while let Some(cur) = stack.pop() {
            if let Some(patch) = self.patch_catalog.get(&cur) {
                for parent in &patch.parents {
                    if visited.insert(parent.clone()) {
                        stack.push(parent.clone());
                    }
                }
            }
        }
        visited
    }

    fn check_destination_merge_conflicts(
        &self,
        dst_ids: &[PatchId],
        incoming_new_ids: &[PatchId],
    ) -> Result<(), String> {
        if dst_ids.is_empty() || incoming_new_ids.is_empty() {
            return Ok(());
        }
        let mut dst_ancestors: HashMap<&str, BTreeSet<PatchId>> = HashMap::new();
        for in_pid in incoming_new_ids {
            let Some(in_patch) = self.patch_catalog.get(in_pid) else {
                continue;
            };
            let in_targets: HashSet<&str> = in_patch
                .mutates
                .iter()
                .map(super::types::GraphOp::target_node_id)
                .collect();
            if in_targets.is_empty() {
                continue;
            }
            let mut in_anc: Option<BTreeSet<PatchId>> = None;
            for dst_pid in dst_ids {
                if dst_pid == in_pid {
                    continue;
                }
                let Some(dst_patch) = self.patch_catalog.get(dst_pid) else {
                    continue;
                };
                for op in &dst_patch.mutates {
                    let target = op.target_node_id();
                    if in_targets.contains(target)
                        && in_patch.mutates.iter().any(|incoming| {
                            !matches!(
                                crate::classify_op_pair(incoming, op),
                                crate::PairRelation::Commutes
                            )
                        })
                    {
                        let resolved_in_anc =
                            in_anc.get_or_insert_with(|| self.causal_ancestors(in_pid));
                        if resolved_in_anc.contains(dst_pid) {
                            break;
                        }
                        let resolved_dst_anc = dst_ancestors
                            .entry(dst_pid.as_str())
                            .or_insert_with(|| self.causal_ancestors(dst_pid));
                        if resolved_dst_anc.contains(in_pid) {
                            break;
                        }
                        if [in_patch, dst_patch]
                            .iter()
                            .any(|p| p.intent.starts_with(crate::schema_change::PREFIX))
                        {
                            return Err(format!("Migration conflict on {target} between {in_pid} and {dst_pid}. Reconcile against the original base"));
                        }
                        return Err(format!(
                            "Cannot integrate cleanly: incoming patch {in_pid} conflicts with destination-only patch {dst_pid} on node {target}"
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Compute the merged patch list for integrating a track into another track without mutating state.
    ///
    /// Preserves all destination-only patches, enforces `integrateFrom` policy, and verifies
    /// conflict-free materialization of the exact resulting destination state.
    pub fn track_integration_plan(
        &self,
        from_track: &str,
        to_track: &str,
    ) -> Result<(Vec<PatchId>, Vec<PatchId>), String> {
        let src = self
            .tracks
            .get(from_track)
            .ok_or_else(|| format!("Unknown source track: {from_track}"))?;
        let dst = self
            .tracks
            .get(to_track)
            .ok_or_else(|| format!("Unknown target track: {to_track}"))?;
        Self::check_track_integrate_from(from_track, dst)?;
        if dst.require_approval {
            return Err(format!(
                "Integrating {from_track} -> {to_track} requires approval; use approved proposal integration"
            ));
        }
        let mut merged_ids = dst.patch_ids.clone();
        let mut incoming_new = Vec::new();
        for pid in &src.patch_ids {
            if !merged_ids.contains(pid) {
                merged_ids.push(pid.clone());
                incoming_new.push(pid.clone());
            }
        }
        self.check_destination_merge_conflicts(&dst.patch_ids, &incoming_new)?;
        let _ = self.materialize_graph(&merged_ids)?;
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
            base_track: prop.base_track.clone(),
            base_frontier: prop.base_frontier.clone(),
            patch_ids: prop.patch_ids.clone(),
            rebase_count: prop.rebase_count,
            git_ref: Some(format!("refs/ket/proposals/{slug}")),
        });
        Ok(prop)
    }

    /// Record a cryptographically verified structured approval bound to this proposal's
    /// workspace, slug, target track, base frontier, and patch set digest.
    pub fn record_proposal_approval(
        &mut self,
        slug: &str,
        record: ProposalApprovalRecord,
    ) -> Result<Proposal, String> {
        if !self.tracks.contains_key(&record.target_track) {
            return Err(format!("Unknown target track: {}", record.target_track));
        }
        let target_track = record.target_track.clone();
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
                return Err(
                    "Approval patchIdsDigest does not match current proposal patches".into(),
                );
            }
            if let Some(rev) = record.revision {
                if rev != prop.revision.unwrap_or(1) {
                    return Err(format!(
                        "Approval revision mismatch: expected {}, got {rev}",
                        prop.revision.unwrap_or(1)
                    ));
                }
            }
            if record.is_v3()
                && (record.selection_digest_sha512.is_none()
                    || record.genesis_merkle_root_sha512.is_none())
            {
                return Err(
                    "v3 proposal approval requires selectionDigestSha512 and genesisMerkleRootSha512"
                        .into(),
                );
            }
            if prop.all_authors().contains(&record.approver_id) {
                return Err(format!(
                    "Proposal author {} cannot self-approve proposal:{slug}",
                    record.approver_id
                ));
            }
            prop.approvals.retain(|existing| {
                !(existing.approver_id == record.approver_id
                    && existing.target_track == record.target_track)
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
            base_track: target_track,
            base_frontier: prop.base_frontier.clone(),
            patch_ids: prop.patch_ids.clone(),
            rebase_count: prop.rebase_count,
            git_ref: Some(format!("refs/ket/proposals/{slug}")),
        });
        Ok(prop)
    }

    pub fn integrate_proposal(
        &mut self,
        slug: &str,
        to_track: &str,
        integrated_by: &str,
    ) -> Result<TrackState, String> {
        self.integrate_reviewed_proposal(slug, to_track, integrated_by, None)
    }

    pub fn integrate_reviewed_proposal(
        &mut self,
        slug: &str,
        to_track: &str,
        integrated_by: &str,
        reviewed: Option<(&TrackState, &ProposalApprovalRecord)>,
    ) -> Result<TrackState, String> {
        self.hydrate_lazy_patches()?;
        let prop = self
            .proposals
            .get(slug)
            .ok_or_else(|| format!("Unknown proposal: {slug}"))?
            .clone();
        let (_, merged_ids) = self.plan_with_review(slug, to_track, reviewed)?;

        let updated = {
            let track = self.tracks.get_mut(to_track).unwrap();
            track.patch_ids = merged_ids;
            track.frontier_index += 1;
            track.clone()
        };

        self.proposals.remove(slug);
        if let Ok(cache) = self.runtime_cache.get_mut() {
            cache.eval_cache.remove(slug);
        }
        self.emit_event(ProposalEvent {
            kind: ProposalEventKind::Integrated,
            slug: slug.to_string(),
            base_track: to_track.to_string(),
            base_frontier: updated.frontier_label(),
            patch_ids: prop.patch_ids,
            rebase_count: prop.rebase_count,
            git_ref: Some(format!(
                "refs/ket/tracks/{to_track}/F{}",
                updated.frontier_index
            )),
        });

        let _ = integrated_by;
        self.refresh_all_proposals();
        Ok(updated)
    }

    pub fn integrate_track(
        &mut self,
        from_track: &str,
        to_track: &str,
    ) -> Result<TrackState, String> {
        let (_, merged_ids) = self.track_integration_plan(from_track, to_track)?;

        let updated = {
            let track = self.tracks.get_mut(to_track).unwrap();
            track.patch_ids = merged_ids;
            track.frontier_index += 1;
            track.clone()
        };
        self.refresh_all_proposals();
        Ok(updated)
    }

    /// Algebraically rebase all active proposals onto the latest `base_track` Frontier.
    pub fn refresh_all_proposals(&mut self) {
        let _ = self.refresh_all_proposals_with_options(RefreshOptions::default());
    }

    /// Algebraically rebase all active proposals using the default optimized engine and return a structured report.
    pub fn refresh_all_proposals_report(&mut self) -> RefreshReport {
        self.refresh_all_proposals_with_options(RefreshOptions::default())
    }

    /// Reference implementation of proposal refresh without shared-base caching, dependency skipping, or parallelism.
    pub fn refresh_all_proposals_reference(&mut self) -> RefreshReport {
        self.refresh_all_proposals_with_options(RefreshOptions::reference())
    }

    /// Algebraically rebase all active proposals using explicit [`RefreshOptions`], preserving
    /// deterministic application and event order while surfacing any incomplete refreshes explicitly.
    pub fn refresh_all_proposals_with_options(&mut self, options: RefreshOptions) -> RefreshReport {
        struct ResolvedTrackSnapshot {
            graph: Arc<SemanticGraph>,
            prev_graph: Option<Arc<SemanticGraph>>,
            prev_base_set: Option<HashSet<PatchId>>,
            base_set: Arc<HashSet<PatchId>>,
            prev_frontier: Option<FrontierId>,
            delta_impact: Option<TrackDeltaImpact>,
        }

        struct PreparedRefreshItem {
            slug: String,
            base_track: String,
            target_frontier: FrontierId,
            snapshot_idx: usize,
            reused_result: Option<(bool, usize, ProposalDependencyFootprint)>,
        }

        struct RecomputeResult {
            clean: bool,
            conflict_count: usize,
            footprint: ProposalDependencyFootprint,
            missing_patches: Vec<PatchId>,
        }

        struct DistinctSnapshot {
            patch_ids: Vec<PatchId>,
            result: Result<Arc<SemanticGraph>, String>,
        }

        let mut report = RefreshReport {
            state_kind: RefreshStateKind::Confirmed,
            complete: true,
            total_proposals: self.proposals.len(),
            ..RefreshReport::default()
        };

        if !options.reuse_shared_base && !options.dependency_scoped && options.max_parallelism <= 1
        {
            let slugs: Vec<String> = self.proposals.keys().cloned().collect();
            let mut events = Vec::new();
            let mut processed_stale = 0usize;
            for slug in slugs {
                let Some(prop) = self.proposals.get(&slug).cloned() else {
                    continue;
                };
                let Some(base_track) = self.tracks.get(&prop.base_track).cloned() else {
                    report.incomplete_proposals.push(IncompleteProposalRefresh {
                        slug,
                        base_track: prop.base_track,
                        current_base_frontier: prop.base_frontier,
                        target_base_frontier: None,
                        reason: IncompleteRefreshReason::UnknownBaseTrack,
                    });
                    continue;
                };
                let target_frontier = base_track.frontier_label();
                if prop.base_frontier == target_frontier {
                    report.unchanged_count += 1;
                    continue;
                }
                if options
                    .max_proposals_budget
                    .is_some_and(|limit| processed_stale >= limit)
                {
                    report.incomplete_proposals.push(IncompleteProposalRefresh {
                        slug,
                        base_track: prop.base_track,
                        current_base_frontier: prop.base_frontier,
                        target_base_frontier: Some(target_frontier),
                        reason: IncompleteRefreshReason::BudgetExceeded,
                    });
                    continue;
                }
                processed_stale += 1;
                report.base_materializations += 1;
                let base_track_graph = match self.materialize_graph_fresh(&base_track.patch_ids) {
                    Ok(graph) => graph,
                    Err(err) => {
                        report.incomplete_proposals.push(IncompleteProposalRefresh {
                            slug,
                            base_track: prop.base_track,
                            current_base_frontier: prop.base_frontier,
                            target_base_frontier: Some(target_frontier),
                            reason: IncompleteRefreshReason::BaseMaterializationFailed(err),
                        });
                        continue;
                    }
                };
                let base_set: HashSet<&str> =
                    base_track.patch_ids.iter().map(String::as_str).collect();
                let proposal_patches: Vec<CausalPatch> = prop
                    .patch_ids
                    .iter()
                    .filter(|id| !base_set.contains(id.as_str()))
                    .filter_map(|id| self.patch_catalog.get(id).cloned())
                    .collect();
                let res = evaluate_proposal_patches_conflicts(&base_track_graph, &proposal_patches);
                report.proposal_evaluations += 1;
                report.recomputed_count += 1;
                let conflicts = res.structural_conflicts.len()
                    + res.superpositions.len()
                    + res.causal_conflicts.len();

                if let Some(entry) = self.proposals.get_mut(&slug) {
                    entry.base_frontier = target_frontier;
                    entry.rebase_count += 1;
                    entry.clear_approvals();
                    entry.clean = conflicts == 0;
                    entry.conflict_count = conflicts;
                    report.refreshed_count += 1;
                    events.push(ProposalEvent {
                        kind: ProposalEventKind::Refreshed,
                        slug: entry.slug.clone(),
                        base_track: entry.base_track.clone(),
                        base_frontier: entry.base_frontier.clone(),
                        patch_ids: entry.patch_ids.clone(),
                        rebase_count: entry.rebase_count,
                        git_ref: Some(format!("refs/ket/proposals/{}", entry.slug)),
                    });
                }
            }
            report.complete = report.incomplete_proposals.is_empty();
            report.parallel_workers_used = usize::from(report.recomputed_count > 0);
            for ev in events {
                self.emit_event(ev);
            }
            if let Ok(cache) = self.runtime_cache.get_mut() {
                for (name, track) in &self.tracks {
                    cache.last_known_tracks.insert(
                        name.clone(),
                        (track.frontier_label(), track.patch_ids.clone()),
                    );
                }
                cache.last_refresh_report = Some(report.clone());
            }
            return report;
        }

        let empty_overlay: HashMap<&str, &CausalPatch> = HashMap::new();
        let (catalog_epoch, prev_tracks_snapshot, mut prev_eval_cache) = {
            let cache = self
                .runtime_cache
                .get_mut()
                .expect("runtime cache lock poisoned");
            (
                cache.catalog_epoch,
                cache.last_known_tracks.clone(),
                std::mem::take(&mut cache.eval_cache),
            )
        };

        let mut distinct_snapshots: Vec<DistinctSnapshot> = Vec::new();
        let mut snapshot_key_to_idx: HashMap<([u8; 64], usize), usize> = HashMap::new();
        let mut track_contexts: HashMap<String, Result<ResolvedTrackSnapshot, String>> =
            HashMap::new();
        let mut prepared_items: Vec<PreparedRefreshItem> = Vec::new();
        let mut processed_stale = 0usize;

        for (slug, prop) in &self.proposals {
            let Some(base_track) = self.tracks.get(&prop.base_track) else {
                report.incomplete_proposals.push(IncompleteProposalRefresh {
                    slug: slug.clone(),
                    base_track: prop.base_track.clone(),
                    current_base_frontier: prop.base_frontier.clone(),
                    target_base_frontier: None,
                    reason: IncompleteRefreshReason::UnknownBaseTrack,
                });
                continue;
            };
            let target_frontier = base_track.frontier_label();
            if prop.base_frontier == target_frontier {
                report.unchanged_count += 1;
                continue;
            }
            if options
                .max_proposals_budget
                .is_some_and(|limit| processed_stale >= limit)
            {
                report.incomplete_proposals.push(IncompleteProposalRefresh {
                    slug: slug.clone(),
                    base_track: prop.base_track.clone(),
                    current_base_frontier: prop.base_frontier.clone(),
                    target_base_frontier: Some(target_frontier),
                    reason: IncompleteRefreshReason::BudgetExceeded,
                });
                continue;
            }
            processed_stale += 1;

            if !track_contexts.contains_key(&prop.base_track) {
                let prev_entry = prev_tracks_snapshot.get(&prop.base_track);
                let is_append_only = options.dependency_scoped
                    && prev_entry.is_some_and(|(_, prev_ids)| {
                        base_track.patch_ids.len() >= prev_ids.len()
                            && base_track.patch_ids.starts_with(prev_ids)
                    });

                let ctx_result = if is_append_only {
                    let (prev_frontier, prev_ids) = prev_entry.unwrap();
                    match self.compute_delta_impact_overlay(
                        prev_ids,
                        &base_track.patch_ids,
                        &empty_overlay,
                        options.reuse_shared_base,
                    ) {
                        Ok((prev_g, new_g, impact, mats, hits)) => {
                            report.base_materializations += mats;
                            report.base_cache_hits += hits;
                            let base_set = Arc::new(base_track.patch_ids.iter().cloned().collect());
                            let prev_base_set = Some(prev_ids.iter().cloned().collect());
                            Ok(ResolvedTrackSnapshot {
                                graph: Arc::new(new_g),
                                prev_graph: Some(Arc::new(prev_g)),
                                prev_base_set,
                                base_set,
                                prev_frontier: Some(prev_frontier.clone()),
                                delta_impact: Some(impact),
                            })
                        }
                        Err(err) => Err(err),
                    }
                } else {
                    let key = (
                        patch_ids_digest_bytes(&base_track.patch_ids),
                        base_track.patch_ids.len(),
                    );
                    let snap_res = if options.reuse_shared_base {
                        if let Some(&idx) = snapshot_key_to_idx.get(&key) {
                            if distinct_snapshots[idx].patch_ids == base_track.patch_ids {
                                report.base_cache_hits += 1;
                                distinct_snapshots[idx].result.clone()
                            } else {
                                let res = self.materialize_graph_counted(
                                    &base_track.patch_ids,
                                    options.reuse_shared_base,
                                );
                                match res {
                                    Ok((g, mat, hit)) => {
                                        report.base_materializations += usize::from(mat);
                                        report.base_cache_hits += usize::from(hit);
                                        Ok(Arc::new(g))
                                    }
                                    Err(err) => Err(err),
                                }
                            }
                        } else {
                            let res = self.materialize_graph_counted(
                                &base_track.patch_ids,
                                options.reuse_shared_base,
                            );
                            let arc_res = match res {
                                Ok((g, mat, hit)) => {
                                    report.base_materializations += usize::from(mat);
                                    report.base_cache_hits += usize::from(hit);
                                    Ok(Arc::new(g))
                                }
                                Err(err) => Err(err),
                            };
                            let idx = distinct_snapshots.len();
                            distinct_snapshots.push(DistinctSnapshot {
                                patch_ids: base_track.patch_ids.clone(),
                                result: arc_res.clone(),
                            });
                            snapshot_key_to_idx.insert(key, idx);
                            arc_res
                        }
                    } else {
                        report.base_materializations += 1;
                        self.materialize_graph_fresh(&base_track.patch_ids)
                            .map(Arc::new)
                    };
                    snap_res.map(|graph| ResolvedTrackSnapshot {
                        graph,
                        prev_graph: None,
                        prev_base_set: None,
                        base_set: Arc::new(base_track.patch_ids.iter().cloned().collect()),
                        prev_frontier: None,
                        delta_impact: None,
                    })
                };
                track_contexts.insert(prop.base_track.clone(), ctx_result);
            }

            let ctx = match track_contexts.get(&prop.base_track).unwrap() {
                Ok(ctx) => ctx,
                Err(err) => {
                    report.incomplete_proposals.push(IncompleteProposalRefresh {
                        slug: slug.clone(),
                        base_track: prop.base_track.clone(),
                        current_base_frontier: prop.base_frontier.clone(),
                        target_base_frontier: Some(target_frontier),
                        reason: IncompleteRefreshReason::BaseMaterializationFailed(err.clone()),
                    });
                    continue;
                }
            };

            let reused_result = if options.dependency_scoped {
                if let (Some(prev_frontier), Some(delta)) =
                    (ctx.prev_frontier.as_ref(), ctx.delta_impact.as_ref())
                {
                    if prop.base_frontier == *prev_frontier {
                        let cached_fp = prev_eval_cache
                            .get(slug)
                            .filter(|c| {
                                c.catalog_epoch == catalog_epoch
                                    && c.base_track == prop.base_track
                                    && c.evaluated_frontier == prop.base_frontier
                                    && c.evaluated_patch_ids == prop.patch_ids
                            })
                            .map(|c| (c.clean, c.conflict_count, c.footprint.clone()));

                        let resolved_fp = cached_fp.or_else(|| {
                            let prev_base_set = ctx.prev_base_set.as_ref()?;
                            let (fp, missing) = compute_proposal_footprint(
                                &prop.patch_ids,
                                prev_base_set,
                                &self.patch_catalog,
                                ctx.prev_graph.as_deref(),
                            );
                            if missing.is_empty() {
                                Some((prop.clean, prop.conflict_count, fp))
                            } else {
                                None
                            }
                        });

                        resolved_fp.filter(|(_, _, fp)| {
                            !footprint_affected_by_delta(&prop.patch_ids, fp, delta)
                        })
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            prepared_items.push(PreparedRefreshItem {
                slug: slug.clone(),
                base_track: prop.base_track.clone(),
                target_frontier,
                snapshot_idx: 0,
                reused_result,
            });
        }

        let mut recompute_indices: Vec<usize> = Vec::new();
        for (idx, item) in prepared_items.iter_mut().enumerate() {
            if item.reused_result.is_none() {
                item.snapshot_idx = recompute_indices.len();
                recompute_indices.push(idx);
            }
        }

        let recompute_count = recompute_indices.len();
        let max_workers = options.max_parallelism.max(1);
        let avail_cpus = thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        let workers = if recompute_count >= PARALLEL_REFRESH_THRESHOLD && max_workers > 1 {
            max_workers
                .min(avail_cpus)
                .min(recompute_count.div_ceil(MIN_PARALLEL_PROPOSALS_PER_WORKER))
                .max(1)
        } else {
            usize::from(recompute_count > 0)
        };
        report.parallel_workers_used = workers;

        let eval_one = |item: &PreparedRefreshItem| -> RecomputeResult {
            let prop = &self.proposals[&item.slug];
            let ctx = track_contexts
                .get(&item.base_track)
                .expect("resolved track")
                .as_ref()
                .expect("clean track");
            let proposal_patches: Vec<CausalPatch> = prop
                .patch_ids
                .iter()
                .filter(|id| !ctx.base_set.contains(*id))
                .filter_map(|id| self.patch_catalog.get(id).cloned())
                .collect();
            let res = evaluate_proposal_patches_conflicts(ctx.graph.as_ref(), &proposal_patches);
            let conflicts = res.structural_conflicts.len()
                + res.superpositions.len()
                + res.causal_conflicts.len();
            let (footprint, missing_patches) = compute_proposal_footprint(
                &prop.patch_ids,
                ctx.base_set.as_ref(),
                &self.patch_catalog,
                Some(ctx.graph.as_ref()),
            );
            RecomputeResult {
                clean: conflicts == 0,
                conflict_count: conflicts,
                footprint,
                missing_patches,
            }
        };

        let recompute_results: Vec<RecomputeResult> = if workers <= 1 {
            recompute_indices
                .iter()
                .map(|&idx| eval_one(&prepared_items[idx]))
                .collect()
        } else {
            let chunk_size = recompute_count.div_ceil(workers);
            let prepared_ref = &prepared_items;
            let eval_ref = &eval_one;
            let chunk_outputs: Vec<Vec<RecomputeResult>> = thread::scope(|scope| {
                #[allow(clippy::needless_collect)]
                let handles: Vec<_> = recompute_indices
                    .chunks(chunk_size)
                    .map(|chunk| {
                        scope.spawn(move || {
                            chunk
                                .iter()
                                .map(|&idx| eval_ref(&prepared_ref[idx]))
                                .collect::<Vec<_>>()
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().expect("proposal refresh worker thread panicked"))
                    .collect()
            });
            chunk_outputs.into_iter().flatten().collect()
        };

        report.proposal_evaluations = recompute_results.len();
        report.recomputed_count = recompute_results.len();

        let mut recompute_slots: Vec<Option<RecomputeResult>> =
            recompute_results.into_iter().map(Some).collect();
        let mut events = Vec::with_capacity(prepared_items.len());
        let mut newly_missing_patches: Vec<PatchId> = Vec::new();

        for item in prepared_items {
            let (clean, conflict_count, footprint) = if let Some((c, cc, fp)) = item.reused_result {
                report.dependency_reused_count += 1;
                (c, cc, fp)
            } else {
                let res = recompute_slots[item.snapshot_idx]
                    .take()
                    .expect("recompute slot consumed once");
                newly_missing_patches.extend(res.missing_patches);
                (res.clean, res.conflict_count, res.footprint)
            };

            if let Some(entry) = self.proposals.get_mut(&item.slug) {
                entry.base_frontier = item.target_frontier;
                entry.rebase_count += 1;
                entry.clear_approvals();
                entry.clean = clean;
                entry.conflict_count = conflict_count;
                report.refreshed_count += 1;
                prev_eval_cache.insert(
                    item.slug.clone(),
                    ProposalEvalCache {
                        base_track: entry.base_track.clone(),
                        evaluated_frontier: entry.base_frontier.clone(),
                        evaluated_patch_ids: entry.patch_ids.clone(),
                        catalog_epoch,
                        clean,
                        conflict_count,
                        footprint,
                    },
                );
                events.push(ProposalEvent {
                    kind: ProposalEventKind::Refreshed,
                    slug: entry.slug.clone(),
                    base_track: entry.base_track.clone(),
                    base_frontier: entry.base_frontier.clone(),
                    patch_ids: entry.patch_ids.clone(),
                    rebase_count: entry.rebase_count,
                    git_ref: Some(format!("refs/ket/proposals/{}", entry.slug)),
                });
            }
        }

        report.complete = report.incomplete_proposals.is_empty();
        for ev in events {
            self.emit_event(ev);
        }

        if let Ok(cache) = self.runtime_cache.get_mut() {
            for pid in newly_missing_patches {
                cache.missing_proposal_patches.insert(pid);
            }
            cache.eval_cache = prev_eval_cache;
            for (name, track) in &self.tracks {
                let failed = track_contexts
                    .get(name)
                    .is_some_and(std::result::Result::is_err);
                if !failed {
                    cache.last_known_tracks.insert(
                        name.clone(),
                        (track.frontier_label(), track.patch_ids.clone()),
                    );
                }
            }
            cache.last_refresh_report = Some(report.clone());
        }

        report
    }

    /// Evaluate refreshing active proposals against candidate Track patch lists without mutating
    /// confirmed [`TrackManager`] state, approvals, tracks, hooks, or emitted events.
    pub fn speculative_refresh_proposals(
        &self,
        candidate_track_patches: &BTreeMap<String, Vec<PatchId>>,
        extra_patches: &[CausalPatch],
        options: RefreshOptions,
    ) -> SpeculativeRefreshReport {
        struct SpecTrackCtx {
            graph: Arc<SemanticGraph>,
            prev_graph: Option<Arc<SemanticGraph>>,
            prev_base_set: Option<HashSet<PatchId>>,
            base_set: Arc<HashSet<PatchId>>,
            confirmed_frontier: FrontierId,
            delta_impact: Option<TrackDeltaImpact>,
        }

        struct SpecPreparedItem {
            slug: String,
            base_track: String,
            confirmed_base_frontier: FrontierId,
            speculative_base_frontier: FrontierId,
            revision: Option<u64>,
            patch_ids_digest: String,
            would_invalidate_approvals: bool,
            reused: Option<(bool, usize)>,
            recompute_slot: usize,
        }

        struct SpecCachedSnapshot {
            patch_ids: Vec<PatchId>,
            graph: Arc<SemanticGraph>,
        }

        let overlay: HashMap<&str, &CausalPatch> =
            extra_patches.iter().map(|p| (p.id.as_str(), p)).collect();
        let mut candidate_frontiers = BTreeMap::new();
        for (name, track) in &self.tracks {
            if let Some(candidate_ids) = candidate_track_patches.get(name) {
                let delta = candidate_ids.len().saturating_sub(track.patch_ids.len());
                let next_idx = if candidate_ids == &track.patch_ids {
                    track.frontier_index
                } else {
                    track.frontier_index + delta.max(1)
                };
                candidate_frontiers.insert(name.clone(), format!("{name}@F{next_idx}"));
            } else {
                candidate_frontiers.insert(name.clone(), track.frontier_label());
            }
        }

        let mut track_ctxs: HashMap<String, Result<SpecTrackCtx, String>> = HashMap::new();
        let mut spec_snapshots: HashMap<([u8; 64], usize), SpecCachedSnapshot> = HashMap::new();
        let mut prepared: Vec<SpecPreparedItem> = Vec::new();
        let mut incomplete_proposals = Vec::new();
        let mut base_materializations = 0usize;
        let mut base_cache_hits = 0usize;
        let mut processed = 0usize;

        for (slug, prop) in &self.proposals {
            let Some(track) = self.tracks.get(&prop.base_track) else {
                incomplete_proposals.push(IncompleteProposalRefresh {
                    slug: slug.clone(),
                    base_track: prop.base_track.clone(),
                    current_base_frontier: prop.base_frontier.clone(),
                    target_base_frontier: None,
                    reason: IncompleteRefreshReason::UnknownBaseTrack,
                });
                continue;
            };
            let target_ids = candidate_track_patches
                .get(&prop.base_track)
                .unwrap_or(&track.patch_ids);
            let spec_frontier = candidate_frontiers[&prop.base_track].clone();
            if prop.base_frontier == spec_frontier && target_ids == &track.patch_ids {
                continue;
            }
            if options
                .max_proposals_budget
                .is_some_and(|limit| processed >= limit)
            {
                incomplete_proposals.push(IncompleteProposalRefresh {
                    slug: slug.clone(),
                    base_track: prop.base_track.clone(),
                    current_base_frontier: prop.base_frontier.clone(),
                    target_base_frontier: Some(spec_frontier),
                    reason: IncompleteRefreshReason::BudgetExceeded,
                });
                continue;
            }
            processed += 1;

            if !track_ctxs.contains_key(&prop.base_track) {
                let is_append_only = options.dependency_scoped
                    && target_ids.len() >= track.patch_ids.len()
                    && target_ids.starts_with(&track.patch_ids);
                let target_key = (patch_ids_digest_bytes(target_ids), target_ids.len());
                let cached_spec_graph = if options.reuse_shared_base {
                    spec_snapshots
                        .get(&target_key)
                        .filter(|entry| entry.patch_ids == *target_ids)
                        .map(|entry| Arc::clone(&entry.graph))
                } else {
                    None
                };
                let ctx_res = if let Some(shared_new_g) = cached_spec_graph {
                    base_cache_hits += 1;
                    if is_append_only {
                        match self.materialize_graph_with_overlay(
                            &track.patch_ids,
                            &overlay,
                            options.reuse_shared_base,
                        ) {
                            Ok((prev_g, prev_mat, prev_hit)) => {
                                base_materializations += usize::from(prev_mat);
                                base_cache_hits += usize::from(prev_hit);
                                let mut impact = TrackDeltaImpact::default();
                                let delta_ids = &target_ids[track.patch_ids.len()..];
                                let mut cur_g = prev_g.clone();
                                for (di, pid) in delta_ids.iter().enumerate() {
                                    let patch = overlay
                                        .get(pid.as_str())
                                        .copied()
                                        .or_else(|| self.patch_catalog.get(pid));
                                    if let Some(p) = patch {
                                        record_patch_delta_impact(&mut impact, &cur_g, p);
                                        if di + 1 < delta_ids.len() {
                                            let res =
                                                apply_patch_set(&cur_g, std::slice::from_ref(p));
                                            cur_g = res.graph;
                                        }
                                    } else {
                                        impact.delta_patch_ids.insert(pid.clone());
                                        impact.force_recompute_all = true;
                                    }
                                }
                                Ok(SpecTrackCtx {
                                    graph: shared_new_g,
                                    prev_graph: Some(Arc::new(prev_g)),
                                    prev_base_set: Some(track.patch_ids.iter().cloned().collect()),
                                    base_set: Arc::new(target_ids.iter().cloned().collect()),
                                    confirmed_frontier: track.frontier_label(),
                                    delta_impact: Some(impact),
                                })
                            }
                            Err(err) => Err(err),
                        }
                    } else {
                        Ok(SpecTrackCtx {
                            graph: shared_new_g,
                            prev_graph: None,
                            prev_base_set: None,
                            base_set: Arc::new(target_ids.iter().cloned().collect()),
                            confirmed_frontier: track.frontier_label(),
                            delta_impact: None,
                        })
                    }
                } else if is_append_only {
                    match self.compute_delta_impact_overlay(
                        &track.patch_ids,
                        target_ids,
                        &overlay,
                        options.reuse_shared_base,
                    ) {
                        Ok((prev_g, new_g, impact, mats, hits)) => {
                            base_materializations += mats;
                            base_cache_hits += hits;
                            let new_arc = Arc::new(new_g);
                            if options.reuse_shared_base {
                                spec_snapshots.insert(
                                    target_key,
                                    SpecCachedSnapshot {
                                        patch_ids: target_ids.clone(),
                                        graph: Arc::clone(&new_arc),
                                    },
                                );
                            }
                            Ok(SpecTrackCtx {
                                graph: new_arc,
                                prev_graph: Some(Arc::new(prev_g)),
                                prev_base_set: Some(track.patch_ids.iter().cloned().collect()),
                                base_set: Arc::new(target_ids.iter().cloned().collect()),
                                confirmed_frontier: track.frontier_label(),
                                delta_impact: Some(impact),
                            })
                        }
                        Err(err) => Err(err),
                    }
                } else {
                    match self.materialize_graph_with_overlay(
                        target_ids,
                        &overlay,
                        options.reuse_shared_base,
                    ) {
                        Ok((g, mat, hit)) => {
                            base_materializations += usize::from(mat);
                            base_cache_hits += usize::from(hit);
                            let new_arc = Arc::new(g);
                            if options.reuse_shared_base {
                                spec_snapshots.insert(
                                    target_key,
                                    SpecCachedSnapshot {
                                        patch_ids: target_ids.clone(),
                                        graph: Arc::clone(&new_arc),
                                    },
                                );
                            }
                            Ok(SpecTrackCtx {
                                graph: new_arc,
                                prev_graph: None,
                                prev_base_set: None,
                                base_set: Arc::new(target_ids.iter().cloned().collect()),
                                confirmed_frontier: track.frontier_label(),
                                delta_impact: None,
                            })
                        }
                        Err(err) => Err(err),
                    }
                };
                track_ctxs.insert(prop.base_track.clone(), ctx_res);
            }

            if let Err(err) = track_ctxs.get(&prop.base_track).unwrap() {
                incomplete_proposals.push(IncompleteProposalRefresh {
                    slug: slug.clone(),
                    base_track: prop.base_track.clone(),
                    current_base_frontier: prop.base_frontier.clone(),
                    target_base_frontier: Some(spec_frontier),
                    reason: IncompleteRefreshReason::BaseMaterializationFailed(err.clone()),
                });
                continue;
            }

            prepared.push(SpecPreparedItem {
                slug: slug.clone(),
                base_track: prop.base_track.clone(),
                confirmed_base_frontier: prop.base_frontier.clone(),
                speculative_base_frontier: spec_frontier,
                revision: prop.revision,
                patch_ids_digest: prop.patch_ids_digest(),
                would_invalidate_approvals: !prop.approved_by.is_empty()
                    || !prop.approvals.is_empty(),
                reused: None,
                recompute_slot: 0,
            });
        }

        if options.dependency_scoped {
            let cache = self
                .runtime_cache
                .read()
                .expect("runtime cache lock poisoned");
            let catalog_epoch = cache.catalog_epoch;
            for item in &mut prepared {
                let prop = &self.proposals[&item.slug];
                let ctx = track_ctxs
                    .get(&item.base_track)
                    .expect("resolved track")
                    .as_ref()
                    .expect("clean track");
                if prop.base_frontier != ctx.confirmed_frontier {
                    continue;
                }
                let Some(delta) = ctx.delta_impact.as_ref() else {
                    continue;
                };
                let cached_fp = cache
                    .eval_cache
                    .get(&item.slug)
                    .filter(|c| {
                        c.catalog_epoch == catalog_epoch
                            && c.base_track == prop.base_track
                            && c.evaluated_frontier == prop.base_frontier
                            && c.evaluated_patch_ids == prop.patch_ids
                    })
                    .map(|c| &c.footprint);
                let owned_fp;
                let fp = if let Some(fp) = cached_fp {
                    fp
                } else if let Some(prev_base_set) = ctx.prev_base_set.as_ref() {
                    let (fp, missing) = compute_proposal_footprint(
                        &prop.patch_ids,
                        prev_base_set,
                        &self.patch_catalog,
                        ctx.prev_graph.as_deref(),
                    );
                    if !missing.is_empty() {
                        continue;
                    }
                    owned_fp = fp;
                    &owned_fp
                } else {
                    continue;
                };
                if !footprint_affected_by_delta(&prop.patch_ids, fp, delta) {
                    item.reused = Some((prop.clean, prop.conflict_count));
                }
            }
        }

        let mut recompute_indices = Vec::new();
        for (idx, item) in prepared.iter_mut().enumerate() {
            if item.reused.is_none() {
                item.recompute_slot = recompute_indices.len();
                recompute_indices.push(idx);
            }
        }

        let recompute_count = recompute_indices.len();
        let max_workers = options.max_parallelism.max(1);
        let avail_cpus = thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        let workers = if recompute_count >= PARALLEL_REFRESH_THRESHOLD && max_workers > 1 {
            max_workers
                .min(avail_cpus)
                .min(recompute_count.div_ceil(MIN_PARALLEL_PROPOSALS_PER_WORKER))
                .max(1)
        } else {
            usize::from(recompute_count > 0)
        };

        let eval_spec = |item: &SpecPreparedItem| -> (usize, usize, usize) {
            let prop = &self.proposals[&item.slug];
            let ctx = track_ctxs
                .get(&item.base_track)
                .expect("resolved track")
                .as_ref()
                .expect("clean track");
            let proposal_patches: Vec<CausalPatch> = prop
                .patch_ids
                .iter()
                .filter(|id| !ctx.base_set.contains(*id))
                .filter_map(|id| {
                    overlay
                        .get(id.as_str())
                        .copied()
                        .or_else(|| self.patch_catalog.get(id))
                        .cloned()
                })
                .collect();
            let res = evaluate_proposal_patches_conflicts(ctx.graph.as_ref(), &proposal_patches);
            (
                res.structural_conflicts.len(),
                res.superpositions.len(),
                res.causal_conflicts.len(),
            )
        };

        let evaluated: Vec<(usize, usize, usize)> = if workers <= 1 {
            recompute_indices
                .iter()
                .map(|&idx| eval_spec(&prepared[idx]))
                .collect()
        } else {
            let chunk_size = recompute_count.div_ceil(workers);
            let prepared_ref = &prepared;
            let eval_ref = &eval_spec;
            let chunks: Vec<Vec<(usize, usize, usize)>> = thread::scope(|scope| {
                #[allow(clippy::needless_collect)]
                let handles: Vec<_> = recompute_indices
                    .chunks(chunk_size)
                    .map(|chunk| {
                        scope.spawn(move || {
                            chunk
                                .iter()
                                .map(|&idx| eval_ref(&prepared_ref[idx]))
                                .collect::<Vec<_>>()
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().expect("speculative refresh worker panicked"))
                    .collect()
            });
            chunks.into_iter().flatten().collect()
        };

        let mut results = Vec::with_capacity(prepared.len());
        let mut dependency_reused_count = 0usize;
        for item in prepared {
            let (clean, conflict_count, structural, superpositions, causal, dependency_reused) =
                if let Some((c, cc)) = item.reused {
                    dependency_reused_count += 1;
                    (c, cc, 0, 0, 0, true)
                } else {
                    let (st, sup, cau) = evaluated[item.recompute_slot];
                    let total = st + sup + cau;
                    (total == 0, total, st, sup, cau, false)
                };
            results.push(SpeculativeProposalResult {
                slug: item.slug,
                base_track: item.base_track,
                confirmed_base_frontier: item.confirmed_base_frontier,
                speculative_base_frontier: item.speculative_base_frontier,
                revision: item.revision,
                patch_ids_digest: item.patch_ids_digest,
                clean,
                conflict_count,
                structural_conflicts: structural,
                superpositions,
                causal_conflicts: causal,
                would_invalidate_approvals: item.would_invalidate_approvals,
                dependency_reused,
                state_kind: RefreshStateKind::Speculative,
            });
        }

        SpeculativeRefreshReport {
            state_kind: RefreshStateKind::Speculative,
            complete: incomplete_proposals.is_empty(),
            candidate_frontiers,
            results,
            incomplete_proposals,
            base_materializations,
            base_cache_hits,
            dependency_reused_count,
            recomputed_count: evaluated.len(),
            proposal_evaluations: evaluated.len(),
            parallel_workers_used: workers,
        }
    }

    pub fn excise_patches(&mut self, excised: &BTreeSet<PatchId>) {
        let mut modified_tracks = BTreeSet::new();
        for (name, track) in &mut self.tracks {
            let before = track.patch_ids.len();
            track.patch_ids.retain(|pid| !excised.contains(pid));
            if track.patch_ids.len() != before {
                track.frontier_index += 1;
                modified_tracks.insert(name.clone());
            }
        }
        let mut modified_slugs = Vec::new();
        let mut dependency_invalidated_slugs = Vec::new();
        for (slug, prop) in &self.proposals {
            let ancestor_excised = prop.patch_ids.iter().any(|pid| {
                self.causal_ancestors(pid)
                    .iter()
                    .any(|anc| excised.contains(anc))
            });
            if ancestor_excised {
                dependency_invalidated_slugs.push(slug.clone());
            }
        }
        for (slug, prop) in &mut self.proposals {
            let before = prop.patch_ids.len();
            prop.patch_ids.retain(|pid| !excised.contains(pid));
            let base_changed = modified_tracks.contains(&prop.base_track);
            if prop.patch_ids.len() != before || base_changed {
                prop.clear_approvals();
                modified_slugs.push(slug.clone());
            } else if dependency_invalidated_slugs.contains(slug) {
                prop.clear_approvals();
            }
        }
        if let Ok(cache) = self.runtime_cache.get_mut() {
            for slug in &modified_slugs {
                cache.eval_cache.remove(slug);
            }
        }
        for slug in modified_slugs {
            if let Some(prop) = self.proposals.get(&slug).cloned() {
                if let Some(base_track) = self.tracks.get(&prop.base_track).cloned() {
                    if let Ok(base_track_graph) = self.materialize_graph(&base_track.patch_ids) {
                        let updated_authors =
                            self.derive_authors_from_catalog(&prop.patch_ids, &prop.author);
                        if prop.base_frontier == base_track.frontier_label() {
                            let base_set: HashSet<PatchId> =
                                base_track.patch_ids.iter().cloned().collect();
                            let proposal_patches: Vec<CausalPatch> = prop
                                .patch_ids
                                .iter()
                                .filter(|id| !base_set.contains(*id))
                                .filter_map(|id| self.patch_catalog.get(id).cloned())
                                .collect();
                            let res = evaluate_proposal_patches_conflicts(
                                &base_track_graph,
                                &proposal_patches,
                            );
                            let conflicts = res.structural_conflicts.len()
                                + res.superpositions.len()
                                + res.causal_conflicts.len();
                            let (footprint, missing) = compute_proposal_footprint(
                                &prop.patch_ids,
                                &base_set,
                                &self.patch_catalog,
                                Some(&base_track_graph),
                            );
                            if let Some(entry) = self.proposals.get_mut(&slug) {
                                entry.authors = updated_authors;
                                if let Some(first) = entry.authors.first() {
                                    entry.author.clone_from(first);
                                }
                                entry.clean = conflicts == 0;
                                entry.conflict_count = conflicts;
                            }
                            if let Ok(cache) = self.runtime_cache.get_mut() {
                                let epoch = cache.catalog_epoch;
                                for pid in missing {
                                    cache.missing_proposal_patches.insert(pid);
                                }
                                cache.eval_cache.insert(
                                    slug.clone(),
                                    ProposalEvalCache {
                                        base_track: prop.base_track.clone(),
                                        evaluated_frontier: prop.base_frontier.clone(),
                                        evaluated_patch_ids: prop.patch_ids.clone(),
                                        catalog_epoch: epoch,
                                        clean: conflicts == 0,
                                        conflict_count: conflicts,
                                        footprint,
                                    },
                                );
                            }
                        } else if let Some(entry) = self.proposals.get_mut(&slug) {
                            entry.authors = updated_authors;
                            if let Some(first) = entry.authors.first() {
                                entry.author.clone_from(first);
                            }
                        }
                    }
                }
            }
        }
        self.refresh_all_proposals();
    }

    pub fn export_persisted_state(&self) -> PersistedTrackState {
        PersistedTrackState {
            tracks: self.tracks.clone(),
            proposals: self.proposals.clone(),
            patch_catalog: self.patch_catalog.clone(),
            excised_patch_ids: BTreeSet::new(),
            default_landing: self.default_landing.clone(),
            default_proposal_base: self.default_proposal_base.clone(),
        }
    }

    pub fn into_persisted_state(self) -> PersistedTrackState {
        PersistedTrackState {
            tracks: self.tracks,
            proposals: self.proposals,
            patch_catalog: self.patch_catalog,
            excised_patch_ids: BTreeSet::new(),
            default_landing: self.default_landing,
            default_proposal_base: self.default_proposal_base,
        }
    }

    pub fn restore_persisted_state(&mut self, state: PersistedTrackState) {
        self.tracks = state.tracks;
        self.proposals = state.proposals;
        self.patch_catalog = state.patch_catalog;
        self.default_landing = state.default_landing;
        self.default_proposal_base = state.default_proposal_base;
        self.lazy_patch_loader = None;
        self.normalize_defaults();
        if let Ok(cache) = self.runtime_cache.get_mut() {
            cache.invalidate_all();
            cache.lazy_patches = None;
            for (name, track) in &self.tracks {
                cache.last_known_tracks.insert(
                    name.clone(),
                    (track.frontier_label(), track.patch_ids.clone()),
                );
            }
            for prop in self.proposals.values() {
                for pid in &prop.patch_ids {
                    if !self.patch_catalog.contains_key(pid) {
                        cache.missing_proposal_patches.insert(pid.clone());
                    }
                }
            }
        }
    }
}
