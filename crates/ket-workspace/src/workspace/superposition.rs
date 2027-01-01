//! Compact, LLM-friendly rendered superposition summaries for MCP tool responses.

use super::discovery::effective_file_path;
use super::read::{
    classify_node_meta_read_access, classify_node_read_access, render_safe_node_code,
    NodeReadAccess,
};
use super::{unix_now_secs, KetWorkspaceServer};
use ket_core::{
    GraphOp, ResolutionOwnership, FinalityController, FinalityState, SemanticGraph,
    SuperpositionNode, SuperpositionVariant, VerificationResult,
};
use ket_crypto::{AuthDecision, CapabilityPolicy};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use serde_json::{json, Value};

fn summarize_variant_witnesses(
    variant: &SuperpositionVariant,
    verification: Option<&VerificationResult>,
    finality: Option<&FinalityController>,
) -> (usize, usize, String) {
    if let Some(ver) = verification {
        if !variant.witnesses.is_empty() {
            let mut matched = 0usize;
            let mut passed = 0usize;
            let mut failed = 0usize;
            for w in &variant.witnesses {
                if let Some(res) = ver.witness_results.iter().find(|r| r.witness_id == w.id) {
                    matched += 1;
                    if res.passed {
                        passed += 1;
                    } else {
                        failed += 1;
                    }
                }
            }
            if matched > 0 {
                let status = if failed > 0 {
                    format!("{passed} passed, {failed} failed")
                } else {
                    format!("{passed} passed")
                };
                return (passed, failed, status);
            }
        }
    }

    if let Some(rec) = finality.and_then(|f| f.records.get(&variant.patch_id)) {
        let state_label = match rec.state {
            FinalityState::Tentative => "tentative",
            FinalityState::Settled => "settled",
            FinalityState::Excised => "excised",
            FinalityState::RolledBack => "rolled_back",
        };
        return match rec.state {
            FinalityState::Tentative | FinalityState::Settled => {
                let passed = variant.witnesses.len();
                let status = if passed > 0 {
                    format!("{passed} passed ({state_label})")
                } else {
                    state_label.to_string()
                };
                (passed, 0, status)
            }
            FinalityState::Excised | FinalityState::RolledBack => {
                let failed = variant.witnesses.len();
                let status = if failed > 0 {
                    format!("{failed} failed ({state_label})")
                } else {
                    state_label.to_string()
                };
                (0, failed, status)
            }
        };
    }

    if variant.witnesses.is_empty() {
        (0, 0, "none".to_string())
    } else {
        (
            0,
            0,
            format!("{} attached (unverified)", variant.witnesses.len()),
        )
    }
}

/// Render a single [`SuperpositionNode`] into a clean, LLM-friendly JSON summary without raw
/// `symbolSpans` or internal edge AST noise, enforcing read ACLs and confidentiality fail-closed.
pub(crate) fn render_superposition(
    sup: &SuperpositionNode,
    graph: &SemanticGraph,
    policy: Option<&CapabilityPolicy>,
    verification: Option<&VerificationResult>,
    finality: Option<&FinalityController>,
) -> Option<Value> {
    let live_meta = graph.get_node_meta(&sup.node_id);
    let (access, conf_mode_str) = match live_meta.as_deref() {
        Some(meta) => (
            classify_node_meta_read_access(meta, policy),
            meta.confidentiality_mode().as_str(),
        ),
        None => (
            classify_node_read_access(&sup.base, policy),
            sup.base.confidentiality_mode().as_str(),
        ),
    };
    if access == NodeReadAccess::Denied {
        return None;
    }
    let redacted = matches!(
        access,
        NodeReadAccess::ContractStub | NodeReadAccess::RedactedSecret
    );
    let symbol = format!("{}::{}", sup.base.module, sup.base.name);
    let file = effective_file_path(&sup.base);
    let base_code = if redacted {
        "<REDACTED>".to_string()
    } else {
        render_safe_node_code(&sup.base, graph).unwrap_or_else(|_| sup.base.body.clone())
    };

    let variants: Vec<Value> = sup
        .variants
        .iter()
        .enumerate()
        .map(|(idx, v)| {
            let code = if redacted {
                "<REDACTED>".to_string()
            } else {
                ket_core::render_variant_body(v, graph, &sup.base)
                    .unwrap_or_else(|_| v.body.clone())
            };
            let (witnesses_passed, witnesses_failed, witness_status) =
                summarize_variant_witnesses(v, verification, finality);
            let mut item = json!({
                "variant": idx + 1,
                "goalId": v.goal_id,
                "sessionId": v.session_id,
                "metadata": v.metadata,
                "witnessIds": v.witnesses.iter().map(|w| &w.id).collect::<Vec<_>>(),
                "patchId": v.patch_id,
                "author": v.author,
                "intent": v.intent,
                "code": code,
                "witnessesPassed": witnesses_passed,
                "witnessesFailed": witnesses_failed,
                "witnessStatus": witness_status,
            });
            if redacted {
                item["redacted"] = json!(true);
            }
            item
        })
        .collect();

    let hint = format!(
        "Resolve with ket_resolve({{ symbol: \"{symbol}\", take: 1 }}) to accept a variant, or ket_resolve({{ symbol: \"{symbol}\", baseVariant: 1, edits: [{{ old: \"...\", new: \"...\" }}] }}) for a surgical merge."
    );

    let mut out = json!({
        "nodeId": sup.node_id,
        "symbol": symbol,
        "file": file,
        "base": base_code,
        "variantCount": variants.len(),
        "variants": variants,
        "hint": hint,
    });
    if redacted {
        out["redacted"] = json!(true);
        out["confidentialityMode"] = json!(conf_mode_str);
    }
    add_ownership(&mut out, sup);
    Some(out)
}

/// Serialize raw [`SuperpositionNode`] payloads when `raw: true` is explicitly requested,
/// while still enforcing read ACLs and redacting confidential/secret bodies fail-closed.
pub(crate) fn serialize_raw_superpositions(
    superpositions: &[SuperpositionNode],
    graph: &SemanticGraph,
    policy: Option<&CapabilityPolicy>,
) -> Vec<Value> {
    superpositions
        .iter()
        .filter_map(|sup| {
            let access = match graph.get_node_meta(&sup.node_id) {
                Some(meta) => classify_node_meta_read_access(&meta, policy),
                None => classify_node_read_access(&sup.base, policy),
            };
            if access == NodeReadAccess::Denied {
                return None;
            }
            let mut val = serde_json::to_value(sup).ok()?;
            if matches!(
                access,
                NodeReadAccess::ContractStub | NodeReadAccess::RedactedSecret
            ) {
                if let Some(base) = val.get_mut("base").and_then(Value::as_object_mut) {
                    base.insert("body".to_string(), json!("<REDACTED>"));
                }
                if let Some(variants) = val.get_mut("variants").and_then(Value::as_array_mut) {
                    for v in variants {
                        v["body"] = json!("<REDACTED>");
                    }
                }
            }
            add_ownership(&mut val, sup);
            Some(val)
        })
        .collect()
}

/// Render active superpositions for MCP responses (compact rendered view by default, or
/// ACL-filtered raw AST nodes when `raw` is `true`).
pub fn format_superpositions_for_mcp(
    superpositions: &[SuperpositionNode],
    graph: &SemanticGraph,
    policy: Option<&CapabilityPolicy>,
    verification: Option<&VerificationResult>,
    finality: Option<&FinalityController>,
    raw: bool,
) -> Vec<Value> {
    if raw {
        serialize_raw_superpositions(superpositions, graph, policy)
    } else {
        superpositions
            .iter()
            .filter_map(|sup| render_superposition(sup, graph, policy, verification, finality))
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct SuperpositionPolicy {
    pub escalation_timeout_secs: u64,
    pub max_failed_attempts: u32,
    pub independent_resolver_modules: BTreeSet<String>,
    pub independent_resolver_tracks: BTreeSet<String>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub opaque_paths: BTreeSet<String>,
    pub webhook_urls: Vec<String>,
}

impl Default for SuperpositionPolicy {
    fn default() -> Self {
        Self {
            escalation_timeout_secs: 3600,
            max_failed_attempts: 3,
            independent_resolver_modules: BTreeSet::new(),
            independent_resolver_tracks: BTreeSet::new(),
            opaque_paths: BTreeSet::new(),
            webhook_urls: Vec::new(),
        }
    }
}

impl KetWorkspaceServer {
    pub fn set_superposition_policy(&mut self, policy: SuperpositionPolicy) -> Result<(), String> {
        self.mutate(false, |ws| {
            ws.superposition_policy = policy;
            ws.refresh_ownership(None, false);
            Ok(())
        })
    }

    /// Refresh superposition SLA/escalation ownership under an already-held workspace lock.
    ///
    /// Returns `true` when persisted metadata was updated.
    pub fn refresh_superpositions_locked(&mut self) -> Result<bool, String> {
        if self.read_only {
            return Ok(self.refresh_ownership(None, false));
        }
        if self.refresh_ownership(None, false) {
            self.persist_metadata()?;
            return Ok(true);
        }
        Ok(false)
    }

    pub fn refresh_superpositions(&mut self) -> Result<(), String> {
        if self.read_only {
            self.refresh_ownership(None, false);
            return Ok(());
        }
        let _lock = self.lock_current()?;
        let _ = self.refresh_superpositions_locked()?;
        Ok(())
    }

    pub fn escalate_closed_session(
        &mut self,
        owned: &BTreeSet<String>,
    ) -> Result<(), String> {
        let _lock = self.lock_current()?;
        let mut changed = false;
        for sup in &mut self.repo.active_superpositions {
            let Some(state) = &mut sup.resolution else {
                continue;
            };
            if !state.escalated
                && sup
                    .variants
                    .iter()
                    .any(|v| v.author == state.owner_actor_id && owned.contains(&v.patch_id))
            {
                state.escalate("session_closed");
                self.staged_escalations
                    .borrow_mut()
                    .insert(sup.node_id.clone());
                changed = true;
            }
        }
        if changed {
            self.persist_metadata()?;
        }
        Ok(())
    }

    fn owner_in_scope(&self, sup: &SuperpositionNode, owner: &ResolutionOwnership) -> bool {
        let Some(patch) = self.repo.pending_patches.iter().rev().find(|p| {
            p.author == owner.owner_actor_id && sup.variants.iter().any(|v| v.patch_id == p.id)
        }) else {
            return false;
        };
        let cert = self
            .pending_certs
            .get(&patch.id)
            .map_or_default(|(c, _)| json!(c));
        let Ok((_, authority)) = self.resolve_actor_authority(&owner.owner_actor_id, &cert) else {
            return false;
        };
        let access = self
            .repo
            .graph
            .get_node_meta(&sup.node_id)
            .map_or_else(
                || classify_node_read_access(&sup.base, Some(&authority.policy)),
                |meta| classify_node_meta_read_access(&meta, Some(&authority.policy)),
            );
        if access != NodeReadAccess::Full {
            return false;
        }
        if self
            .tracks
            .tracks
            .get(&owner.target_track)
            .is_none_or(|track| track.require_approval)
        {
            return false;
        }
        let mut probe = patch.clone();
        probe.co_signed = false;
        probe.mutates = vec![GraphOp::ResolveSuperposition {
            node_id: sup.node_id.clone(),
            unified_contract: sup.base.contract.clone(),
            unified_body: String::new(),
            unified_edges: sup
                .variants
                .iter()
                .flat_map(|v| v.edges.iter().cloned())
                .collect(),
            supersedes: sup.variants.iter().map(|v| v.patch_id.clone()).collect(),
            unified_symbol_spans: None,
            unified_blob_ref: None,
        }];
        authority.authorize(self, &probe, &owner.target_track) == AuthDecision::Allowed
    }

    pub(super) fn refresh_ownership(
        &mut self,
        previous: Option<&[SuperpositionNode]>,
        remote: bool,
    ) -> bool {
        let now = unix_now_secs();
        let rules = &self.superposition_policy;
        let mut changed = false;
        let mut active = std::mem::take(&mut self.repo.active_superpositions);
        for sup in &mut active {
            let prior = previous
                .and_then(|old| old.iter().find(|s| s.node_id == sup.node_id))
                .and_then(|s| s.resolution.as_ref())
                .or(sup.resolution.as_ref());
            let latest = self
                .repo
                .pending_patches
                .iter()
                .rev()
                .find(|p| sup.variants.iter().any(|v| v.patch_id == p.id));
            let Some(last) = sup.variants.last() else {
                continue;
            };
            let mut state = prior.cloned().unwrap_or_else(|| ResolutionOwnership {
                owner_actor_id: latest.map_or_else(|| last.author.clone(), |p| p.author.clone()),
                created_at: now,
                attempt_count: 0,
                can_self_resolve: true,
                escalated: false,
                escalation_reason: None,
                target_track: latest
                    .and_then(|p| p.authorization.as_ref())
                    .map_or_else(|| self.default_landing_track(), |a| a.target_track.clone()),
            });
            if !state.escalated {
                let reason = if remote && prior.is_none() {
                    Some("remote_sync")
                } else if rules
                    .independent_resolver_modules
                    .contains(sup.base.module.as_str())
                    || rules
                        .independent_resolver_tracks
                        .contains(&state.target_track)
                    || rules.independent_resolver_modules.contains("*")
                    || rules.independent_resolver_tracks.contains("*")
                {
                    Some("independent_resolver")
                } else if sup.variants.len() >= 3 {
                    Some("pileup")
                } else if state.attempt_count >= rules.max_failed_attempts {
                    Some("retry_limit")
                } else if now.saturating_sub(state.created_at) >= rules.escalation_timeout_secs {
                    Some("timeout")
                } else if !self.owner_in_scope(sup, &state) {
                    Some("capability")
                } else {
                    None
                };
                if let Some(reason) = reason {
                    state.escalate(reason);
                    self.staged_escalations
                        .borrow_mut()
                        .insert(sup.node_id.clone());
                }
            }
            changed |= sup.resolution.as_ref() != Some(&state);
            sup.resolution = Some(state);
        }
        self.repo.active_superpositions = active;
        changed
    }

    pub fn escalation_bundle(&self, sup: &SuperpositionNode) -> Option<Value> {
        let mut bundle =
            render_superposition(sup, &self.repo.graph, None, None, Some(&self.finality))?;
        if bundle["redacted"] != true {
            for (item, variant) in bundle["variants"]
                .as_array_mut()?
                .iter_mut()
                .zip(&sup.variants)
            {
                let story: Vec<_> = variant
                    .goal_id
                    .as_deref()
                    .into_iter()
                    .flat_map(|goal| self.narrative.story_for_goal(goal))
                    .rev()
                    .take(3)
                    .collect();
                item["story"] = json!(story);
                if story.is_empty() && variant.goal_id.is_some() {
                    item["story"] = json!([{"patchId": variant.patch_id, "goalId": variant.goal_id, "sessionId": variant.session_id, "metadata": variant.metadata, "actorId": variant.author, "summary": variant.intent}]);
                }
            }
        }
        self.redaction_snapshot().redact_json_value(&mut bundle);
        Some(bundle)
    }
}

impl KetWorkspaceServer {
    pub(super) fn resolver_denied(&self, sup: &SuperpositionNode, actor: &str) -> bool {
        sup.variants.iter().any(|v| v.author == actor)
            && sup.resolution.as_ref().is_some_and(|state| {
                state.escalated
                    || unix_now_secs().saturating_sub(state.created_at)
                        >= self.superposition_policy.escalation_timeout_secs
            })
    }
}

pub fn add_ownership(out: &mut Value, sup: &SuperpositionNode) {
    if let Some(state) = &sup.resolution {
        if let (Some(obj), Value::Object(fields)) = (out.as_object_mut(), json!(state)) {
            obj.extend(fields);
        }
        out["resolutionOwner"] = json!(state.owner_actor_id);
        out["ageSecs"] = json!(unix_now_secs().saturating_sub(state.created_at));
    }
}
