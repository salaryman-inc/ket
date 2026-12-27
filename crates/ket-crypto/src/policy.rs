//! Organization-wide [`CapabilityPolicy`] inheritance and fail-closed repository overrides.
//!
//! Organizations establish baseline guardrails and ceilings; per-repository overrides may
//! attenuate (narrow) permissions or opt into explicitly org-allowlisted effect exemptions,
//! and fail closed on any unauthorized escalation.

use crate::{allows_pattern, patterns_attenuate, CapabilityPolicy};
use ket_core::NodeId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const fn default_max_cert_ttl() -> u64 {
    3600
}

fn default_star_patterns() -> Vec<String> {
    vec!["*".to_string()]
}

/// Organization-level capability policy baseline and guardrails inherited by all org repositories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrgCapabilityPolicy {
    pub org_id: String,
    pub baseline: CapabilityPolicy,
    /// When `true`, all repositories in the org must require independent approval (`approver != author`).
    #[serde(default)]
    pub require_approval: bool,
    /// Explicit repo name patterns (e.g. `["payments-gateway"]`) permitted to enable `allowNewNetworkEffect`.
    #[serde(default)]
    pub network_effect_allowed_repos: Vec<String>,
    /// Explicit repo name patterns permitted to enable `allowNewDbEffect`.
    #[serde(default)]
    pub db_effect_allowed_repos: Vec<String>,
    /// Maximum short-lived certificate lifetime in seconds permitted by the org CA.
    #[serde(default = "default_max_cert_ttl")]
    pub max_cert_ttl_secs: u64,
    /// Allowed environment patterns that repositories and certificates in this org may target.
    #[serde(default = "default_star_patterns")]
    pub allowed_envs: Vec<String>,
    /// Allowed module patterns that repositories and certificates in this org may target.
    #[serde(default = "default_star_patterns")]
    pub allowed_modules: Vec<String>,
}

impl OrgCapabilityPolicy {
    /// Construct a default least-privilege org policy for `org_id`.
    pub fn new(org_id: impl Into<String>, baseline: CapabilityPolicy) -> Self {
        Self {
            org_id: org_id.into(),
            baseline,
            require_approval: false,
            network_effect_allowed_repos: Vec::new(),
            db_effect_allowed_repos: Vec::new(),
            max_cert_ttl_secs: default_max_cert_ttl(),
            allowed_envs: default_star_patterns(),
            allowed_modules: default_star_patterns(),
        }
    }

    /// Resolve effective `(allowed_envs, allowed_modules)` for `repo_name`, failing closed on any escalation.
    pub fn effective_scope_bounds(
        &self,
        repo_name: &str,
        override_cfg: &RepoCapabilityOverride,
    ) -> Result<(Vec<String>, Vec<String>), String> {
        let envs = if let Some(ref req_envs) = override_cfg.allowed_envs {
            if !patterns_attenuate(&self.allowed_envs, req_envs) {
                return Err(format!(
                    "Repo '{repo_name}' override allowedEnvs escalates beyond org '{}' policy",
                    self.org_id
                ));
            }
            req_envs.clone()
        } else {
            self.allowed_envs.clone()
        };
        let modules = if let Some(ref req_modules) = override_cfg.allowed_modules {
            if !patterns_attenuate(&self.allowed_modules, req_modules) {
                return Err(format!(
                    "Repo '{repo_name}' override allowedModules escalates beyond org '{}' policy",
                    self.org_id
                ));
            }
            req_modules.clone()
        } else {
            self.allowed_modules.clone()
        };
        Ok((envs, modules))
    }

    /// Merge a repository-level override onto this org policy, failing closed on any disallowed escalation.
    ///
    /// Returns `(effective_policy, effective_require_approval)`.
    pub fn merge_repo_override(
        &self,
        repo_name: &str,
        override_cfg: &RepoCapabilityOverride,
    ) -> Result<(CapabilityPolicy, bool), String> {
        let mut effective = self.baseline.clone();

        if let Some(ref nodes) = override_cfg.allowed_nodes {
            if !patterns_attenuate(&self.baseline.allowed_nodes, nodes) {
                return Err(format!(
                    "Repo '{repo_name}' override allowedNodes escalates beyond org '{}' baseline",
                    self.org_id
                ));
            }
            effective.allowed_nodes.clone_from(nodes);
        }

        if let Some(allow_net) = override_cfg.allow_new_network_effect {
            let org_permits = self.baseline.allow_new_network_effect
                || allows_pattern(&self.network_effect_allowed_repos, repo_name);
            if allow_net && !org_permits {
                return Err(format!(
                    "Repo '{repo_name}' override cannot enable allowNewNetworkEffect disallowed by org '{}'",
                    self.org_id
                ));
            }
            effective.allow_new_network_effect = allow_net;
        }

        if let Some(allow_db) = override_cfg.allow_new_db_effect {
            let org_permits = self.baseline.allow_new_db_effect
                || allows_pattern(&self.db_effect_allowed_repos, repo_name);
            if allow_db && !org_permits {
                return Err(format!(
                    "Repo '{repo_name}' override cannot enable allowNewDbEffect disallowed by org '{}'",
                    self.org_id
                ));
            }
            effective.allow_new_db_effect = allow_db;
        }

        let mut protected: BTreeSet<String> = self
            .baseline
            .protected_witnesses
            .iter()
            .cloned()
            .collect();
        for w in &override_cfg.extra_protected_witnesses {
            protected.insert(w.clone());
        }
        effective.protected_witnesses = protected.into_iter().collect();

        check_bool_override(
            repo_name,
            &self.org_id,
            "allowProtectedWitnessEdits",
            self.baseline.allow_protected_witness_edits,
            override_cfg.allow_protected_witness_edits,
            &mut effective.allow_protected_witness_edits,
        )?;
        check_bool_override(
            repo_name,
            &self.org_id,
            "canApproveEffects",
            self.baseline.can_approve_effects,
            override_cfg.can_approve_effects,
            &mut effective.can_approve_effects,
        )?;
        check_bool_override(
            repo_name,
            &self.org_id,
            "canApproveProtectedWitnesses",
            self.baseline.can_approve_protected_witnesses,
            override_cfg.can_approve_protected_witnesses,
            &mut effective.can_approve_protected_witnesses,
        )?;
        check_bool_override(
            repo_name,
            &self.org_id,
            "canApprovePreviews",
            self.baseline.can_approve_previews,
            override_cfg.can_approve_previews,
            &mut effective.can_approve_previews,
        )?;
        if let Some(ref envs) = override_cfg.can_approve_envs {
            if !patterns_attenuate(&self.baseline.can_approve_envs, envs) {
                return Err(format!(
                    "Repo '{repo_name}' override canApproveEnvs escalates beyond org '{}' baseline",
                    self.org_id
                ));
            }
            effective.can_approve_envs.clone_from(envs);
        }
        check_bool_override(
            repo_name,
            &self.org_id,
            "canIssueCerts",
            self.baseline.can_issue_certs,
            override_cfg.can_issue_certs,
            &mut effective.can_issue_certs,
        )?;
        check_bool_override(
            repo_name,
            &self.org_id,
            "canLandLens",
            self.baseline.can_land_lens,
            override_cfg.can_land_lens,
            &mut effective.can_land_lens,
        )?;
        check_bool_override(
            repo_name,
            &self.org_id,
            "canSyncRemote",
            self.baseline.can_sync_remote,
            override_cfg.can_sync_remote,
            &mut effective.can_sync_remote,
        )?;
        check_bool_override(
            repo_name,
            &self.org_id,
            "canExciseActors",
            self.baseline.can_excise_actors,
            override_cfg.can_excise_actors,
            &mut effective.can_excise_actors,
        )?;
        check_bool_override(
            repo_name,
            &self.org_id,
            "canManagePolicy",
            self.baseline.can_manage_policy,
            override_cfg.can_manage_policy,
            &mut effective.can_manage_policy,
        )?;

        let effective_require_approval = match override_cfg.require_approval {
            Some(false) if self.require_approval => {
                return Err(format!(
                    "Repo '{repo_name}' override cannot disable requireApproval enforced by org '{}'",
                    self.org_id
                ));
            }
            Some(v) => v,
            None => self.require_approval,
        };

        let _ = self.effective_scope_bounds(repo_name, override_cfg)?;

        Ok((effective, effective_require_approval))
    }

    /// Validate a full repository [`CapabilityPolicy`] directly against this org policy,
    /// ensuring mandatory protected witnesses cannot be removed and no capability escalates.
    pub fn merge_policy(
        &self,
        repo_name: &str,
        repo_policy: &CapabilityPolicy,
        repo_require_approval: bool,
    ) -> Result<(CapabilityPolicy, bool), String> {
        for mandatory in &self.baseline.protected_witnesses {
            if !repo_policy.protected_witnesses.contains(mandatory) {
                return Err(format!(
                    "Repo '{repo_name}' policy cannot drop mandatory org protected witness '{mandatory}'"
                ));
            }
        }
        let override_cfg = RepoCapabilityOverride {
            allowed_nodes: Some(repo_policy.allowed_nodes.clone()),
            allow_new_network_effect: Some(repo_policy.allow_new_network_effect),
            allow_new_db_effect: Some(repo_policy.allow_new_db_effect),
            extra_protected_witnesses: repo_policy.protected_witnesses.clone(),
            allow_protected_witness_edits: Some(repo_policy.allow_protected_witness_edits),
            can_approve_effects: Some(repo_policy.can_approve_effects),
            can_approve_protected_witnesses: Some(repo_policy.can_approve_protected_witnesses),
            can_approve_previews: Some(repo_policy.can_approve_previews),
            can_approve_envs: Some(repo_policy.can_approve_envs.clone()),
            can_issue_certs: Some(repo_policy.can_issue_certs),
            can_land_lens: Some(repo_policy.can_land_lens),
            can_sync_remote: Some(repo_policy.can_sync_remote),
            can_excise_actors: Some(repo_policy.can_excise_actors),
            can_manage_policy: Some(repo_policy.can_manage_policy),
            require_approval: Some(repo_require_approval),
            allowed_envs: None,
            allowed_modules: None,
        };
        self.merge_repo_override(repo_name, &override_cfg)
    }
}

fn check_bool_override(
    repo_name: &str,
    org_id: &str,
    field: &str,
    baseline_allowed: bool,
    requested: Option<bool>,
    out: &mut bool,
) -> Result<(), String> {
    if let Some(val) = requested {
        if val && !baseline_allowed {
            return Err(format!(
                "Repo '{repo_name}' override cannot enable {field} disallowed by org '{org_id}'"
            ));
        }
        *out = val;
    }
    Ok(())
}

/// Optional per-repository overrides merged onto an [`OrgCapabilityPolicy`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepoCapabilityOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_nodes: Option<Vec<NodeId>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_new_network_effect: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_new_db_effect: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_protected_witnesses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_protected_witness_edits: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_approve_effects: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_approve_protected_witnesses: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_approve_previews: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_approve_envs: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_issue_certs: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_land_lens: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_sync_remote: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_excise_actors: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_manage_policy: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_approval: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_envs: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_modules: Option<Vec<String>>,
}
