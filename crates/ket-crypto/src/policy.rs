//! Organization-wide [`CapabilityPolicy`] inheritance and fail-closed repository overrides.
//!
//! Organizations establish baseline guardrails and ceilings; per-repository overrides may
//! attenuate (narrow) permissions or opt into explicitly org-allowlisted effect exemptions,
//! and fail closed on any unauthorized escalation.

use crate::{allows_pattern, intersect_patterns, patterns_attenuate, CapabilityPolicy};
use ket_core::{NodeId, TracksConfig, VerificationTier};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Org-wide guardrail rule matched by glob pattern (e.g. `"prod*"`, `"*-prod"`) against custom
/// repository track names.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OrgTrackPolicyRule {
    pub track_pattern: String,
    #[serde(default)]
    pub require_approval: bool,
    #[serde(default, skip_serializing_if = "VerificationTier::is_none")]
    pub min_verification_tier: VerificationTier,
    #[serde(default)]
    pub require_protected: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_integrate_from: Vec<String>,
    #[serde(default)]
    pub forbid_disabled_secret_scope: bool,
}

const fn default_max_cert_ttl() -> u64 {
    3600
}

fn default_star_patterns() -> Vec<String> {
    vec!["*".to_string()]
}

/// Organization-level capability policy baseline and guardrails inherited by all org repositories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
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
    /// Allowed track patterns that repositories and certificates in this org may target.
    #[serde(default = "default_star_patterns")]
    pub allowed_tracks: Vec<String>,
    /// Allowed module patterns that repositories and certificates in this org may target.
    #[serde(default = "default_star_patterns")]
    pub allowed_modules: Vec<String>,
    /// Allowed readable module patterns inherited and attenuated by repositories and certificates.
    #[serde(default = "default_star_patterns")]
    pub allowed_read_modules: Vec<String>,
    /// Allowed confidentiality/secret scope patterns inherited and attenuated by repositories and certificates.
    #[serde(default)]
    pub allowed_secret_scopes: Vec<String>,
    /// Ceiling permitting repositories/principals in this org to manage confidentiality scopes.
    #[serde(default)]
    pub can_manage_scopes: bool,
    /// Ceiling permitting repositories/principals in this org to rotate scope DEKs.
    #[serde(default)]
    pub can_rotate_deks: bool,
    /// Pattern-matched track ceilings (e.g. `prod*`, `*-prod`) enforced across org repos.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub track_policies: Vec<OrgTrackPolicyRule>,
}

impl OrgCapabilityPolicy {
    /// Construct a default least-privilege org policy for `org_id`.
    pub fn new(org_id: impl Into<String>, baseline: CapabilityPolicy) -> Self {
        let allowed_read_modules = baseline.allowed_read_modules.clone();
        let allowed_secret_scopes = baseline.allowed_secret_scopes.clone();
        let can_manage_scopes = baseline.can_manage_scopes;
        let can_rotate_deks = baseline.can_rotate_deks;
        Self {
            org_id: org_id.into(),
            baseline,
            require_approval: false,
            network_effect_allowed_repos: Vec::new(),
            db_effect_allowed_repos: Vec::new(),
            max_cert_ttl_secs: default_max_cert_ttl(),
            allowed_tracks: default_star_patterns(),
            allowed_modules: default_star_patterns(),
            allowed_read_modules,
            allowed_secret_scopes,
            can_manage_scopes,
            can_rotate_deks,
            track_policies: Vec::new(),
        }
    }

    /// Resolve the strictest combined [`OrgTrackPolicyRule`] ceiling matching `track_name`.
    pub fn effective_track_policy(&self, track_name: &str) -> OrgTrackPolicyRule {
        let mut combined = OrgTrackPolicyRule {
            track_pattern: track_name.to_string(),
            ..OrgTrackPolicyRule::default()
        };
        for rule in &self.track_policies {
            if allows_pattern(std::slice::from_ref(&rule.track_pattern), track_name) {
                combined.require_approval |= rule.require_approval;
                if rule.min_verification_tier > combined.min_verification_tier {
                    combined.min_verification_tier = rule.min_verification_tier;
                }
                combined.require_protected |= rule.require_protected;
                combined.forbid_disabled_secret_scope |= rule.forbid_disabled_secret_scope;
            }
        }
        combined
    }

    /// Validate a repository's declarative [`TracksConfig`] against org `allowedTracks` and
    /// glob-matched `trackPolicies` ceilings, failing closed on any unauthorized escalation.
    pub fn validate_tracks_config(
        &self,
        repo_name: &str,
        track_cfg: &TracksConfig,
        effective_allowed_tracks: &[String],
    ) -> Result<(), String> {
        track_cfg.validate()?;
        for (track_name, def) in &track_cfg.definitions {
            if !allows_pattern(effective_allowed_tracks, track_name) {
                return Err(format!(
                    "Repo '{repo_name}' defines track '{track_name}' disallowed by org '{}' allowedTracks",
                    self.org_id
                ));
            }
            for rule in &self.track_policies {
                if !allows_pattern(std::slice::from_ref(&rule.track_pattern), track_name) {
                    continue;
                }
                if rule.require_approval && !def.require_approval {
                    return Err(format!(
                        "Repo '{repo_name}' track '{track_name}' matches org '{}' rule '{}' which mandates requireApproval=true",
                        self.org_id, rule.track_pattern
                    ));
                }
                if def.min_verification_tier < rule.min_verification_tier {
                    return Err(format!(
                        "Repo '{repo_name}' track '{track_name}' minVerificationTier '{}' is below org '{}' rule '{}' minimum '{}'",
                        def.min_verification_tier.as_str(),
                        self.org_id,
                        rule.track_pattern,
                        rule.min_verification_tier.as_str()
                    ));
                }
                if rule.require_protected && !def.protected {
                    return Err(format!(
                        "Repo '{repo_name}' track '{track_name}' matches org '{}' rule '{}' which mandates protected=true",
                        self.org_id, rule.track_pattern
                    ));
                }
                if rule.forbid_disabled_secret_scope && def.secret_scope.is_disabled() {
                    return Err(format!(
                        "Repo '{repo_name}' track '{track_name}' matches org '{}' rule '{}' which forbids disabling secretScope",
                        self.org_id, rule.track_pattern
                    ));
                }
                if !rule.required_integrate_from.is_empty()
                    && (def.integrate_from.is_empty()
                        || def
                            .integrate_from
                            .iter()
                            .any(|u| !allows_pattern(&rule.required_integrate_from, u)))
                {
                    return Err(format!(
                        "Repo '{repo_name}' track '{track_name}' integrateFrom {:?} violates org '{}' rule '{}' requiredIntegrateFrom {:?}",
                        def.integrate_from, self.org_id, rule.track_pattern, rule.required_integrate_from
                    ));
                }
            }
        }
        Ok(())
    }

    /// Resolve effective `(allowed_tracks, allowed_modules)` for `repo_name`, failing closed on any escalation.
    pub fn effective_scope_bounds(
        &self,
        repo_name: &str,
        override_cfg: &RepoCapabilityOverride,
    ) -> Result<(Vec<String>, Vec<String>), String> {
        let tracks = if let Some(ref req_tracks) = override_cfg.allowed_tracks {
            if !patterns_attenuate(&self.allowed_tracks, req_tracks) {
                return Err(format!(
                    "Repo '{repo_name}' override allowedTracks escalates beyond org '{}' policy",
                    self.org_id
                ));
            }
            req_tracks.clone()
        } else {
            self.allowed_tracks.clone()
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
        Ok((tracks, modules))
    }

    /// Resolve effective `(allowed_read_modules, allowed_secret_scopes)` for `repo_name`,
    /// failing closed on any escalation beyond the intersection of org and baseline ceilings.
    pub fn effective_read_bounds(
        &self,
        repo_name: &str,
        override_cfg: &RepoCapabilityOverride,
    ) -> Result<(Vec<String>, Vec<String>), String> {
        let read_ceiling =
            intersect_patterns(&self.baseline.allowed_read_modules, &self.allowed_read_modules);
        let read_modules = if let Some(ref req_read) = override_cfg.allowed_read_modules {
            if !patterns_attenuate(&read_ceiling, req_read) {
                return Err(format!(
                    "Repo '{repo_name}' override allowedReadModules escalates beyond org '{}' policy",
                    self.org_id
                ));
            }
            req_read.clone()
        } else {
            read_ceiling
        };

        let secret_ceiling = intersect_patterns(
            &self.baseline.allowed_secret_scopes,
            &self.allowed_secret_scopes,
        );
        let secret_scopes = if let Some(ref req_scopes) = override_cfg.allowed_secret_scopes {
            if !patterns_attenuate(&secret_ceiling, req_scopes) {
                return Err(format!(
                    "Repo '{repo_name}' override allowedSecretScopes escalates beyond org '{}' policy",
                    self.org_id
                ));
            }
            req_scopes.clone()
        } else {
            secret_ceiling
        };

        Ok((read_modules, secret_scopes))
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
        let (eff_read_modules, eff_secret_scopes) =
            self.effective_read_bounds(repo_name, override_cfg)?;
        effective.allowed_read_modules = eff_read_modules;
        effective.allowed_secret_scopes = eff_secret_scopes;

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
            "canApproveProposals",
            self.baseline.can_approve_proposals,
            override_cfg.can_approve_proposals,
            &mut effective.can_approve_proposals,
        )?;
        if let Some(ref tracks) = override_cfg.can_approve_tracks {
            if !patterns_attenuate(&self.baseline.can_approve_tracks, tracks) {
                return Err(format!(
                    "Repo '{repo_name}' override canApproveTracks escalates beyond org '{}' baseline",
                    self.org_id
                ));
            }
            effective.can_approve_tracks.clone_from(tracks);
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
        check_bool_override(
            repo_name,
            &self.org_id,
            "canAttestVerification",
            self.baseline.can_attest_verification,
            override_cfg.can_attest_verification,
            &mut effective.can_attest_verification,
        )?;
        let manage_scopes_ceiling = self.baseline.can_manage_scopes && self.can_manage_scopes;
        effective.can_manage_scopes = manage_scopes_ceiling;
        check_bool_override(
            repo_name,
            &self.org_id,
            "canManageScopes",
            manage_scopes_ceiling,
            override_cfg.can_manage_scopes,
            &mut effective.can_manage_scopes,
        )?;
        let rotate_deks_ceiling = self.baseline.can_rotate_deks && self.can_rotate_deks;
        effective.can_rotate_deks = rotate_deks_ceiling;
        check_bool_override(
            repo_name,
            &self.org_id,
            "canRotateDeks",
            rotate_deks_ceiling,
            override_cfg.can_rotate_deks,
            &mut effective.can_rotate_deks,
        )?;

        check_bool_override(
            repo_name,
            &self.org_id,
            "canDeclassify",
            self.baseline.can_declassify,
            override_cfg.can_declassify,
            &mut effective.can_declassify,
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
            advisory_lease_globs: Vec::new(),
            allowed_nodes: Some(repo_policy.allowed_nodes.clone()),
            allowed_read_modules: Some(repo_policy.allowed_read_modules.clone()),
            allowed_secret_scopes: Some(repo_policy.allowed_secret_scopes.clone()),
            allow_new_network_effect: Some(repo_policy.allow_new_network_effect),
            allow_new_db_effect: Some(repo_policy.allow_new_db_effect),
            extra_protected_witnesses: repo_policy.protected_witnesses.clone(),
            allow_protected_witness_edits: Some(repo_policy.allow_protected_witness_edits),
            can_approve_effects: Some(repo_policy.can_approve_effects),
            can_approve_protected_witnesses: Some(repo_policy.can_approve_protected_witnesses),
            can_approve_proposals: Some(repo_policy.can_approve_proposals),
            can_approve_tracks: Some(repo_policy.can_approve_tracks.clone()),
            can_issue_certs: Some(repo_policy.can_issue_certs),
            can_land_lens: Some(repo_policy.can_land_lens),
            can_sync_remote: Some(repo_policy.can_sync_remote),
            can_excise_actors: Some(repo_policy.can_excise_actors),
            can_manage_policy: Some(repo_policy.can_manage_policy),
            can_attest_verification: Some(repo_policy.can_attest_verification),
            can_manage_scopes: Some(repo_policy.can_manage_scopes),
            can_declassify: Some(repo_policy.can_declassify),
            can_rotate_deks: Some(repo_policy.can_rotate_deks),
            require_approval: Some(repo_require_approval),
            allowed_tracks: None,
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
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RepoCapabilityOverride {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisory_lease_globs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_nodes: Option<Vec<NodeId>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_read_modules: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_secret_scopes: Option<Vec<String>>,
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
    pub can_approve_proposals: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_approve_tracks: Option<Vec<String>>,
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
    pub can_attest_verification: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_manage_scopes: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_rotate_deks: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_declassify: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_approval: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_tracks: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_modules: Option<Vec<String>>,
}
