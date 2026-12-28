use crate::types::{ActorId, CounterexampleTrace, FrontierId, PatchId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinalityState {
    Tentative,
    Settled,
    Excised,
    RolledBack,
}

impl FinalityState {
    /// Returns `true` when the patch was removed from the active Frontier via excision or rollback.
    pub const fn is_removed(&self) -> bool {
        matches!(self, Self::Excised | Self::RolledBack)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FinalityRecord {
    pub patch_id: PatchId,
    pub state: FinalityState,
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counterexample: Option<CounterexampleTrace>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct FinalityController {
    pub records: BTreeMap<PatchId, FinalityRecord>,
}

impl FinalityController {
    pub fn mark_tentative(&mut self, patch_id: &str) {
        self.records.insert(
            patch_id.to_string(),
            FinalityRecord {
                patch_id: patch_id.to_string(),
                state: FinalityState::Tentative,
                reason: None,
                counterexample: None,
            },
        );
    }

    pub fn settle(&mut self, patch_id: &str) {
        self.settle_with_reason(patch_id, "Loop-2 behavioral probes passed");
    }

    pub fn settle_with_reason(&mut self, patch_id: &str, reason: &str) {
        self.records.insert(
            patch_id.to_string(),
            FinalityRecord {
                patch_id: patch_id.to_string(),
                state: FinalityState::Settled,
                reason: Some(reason.to_string()),
                counterexample: None,
            },
        );
    }

    /// Excise a patch during post-compromise security actor excision (`ket_excise_actor`).
    /// Security excision intentionally removes malicious and causally tainted patches across
    /// both `Settled` and `Tentative` states while leaving clean patches intact.
    pub fn excise_compromised(&mut self, patch_id: &str, reason: &str) {
        self.records.insert(
            patch_id.to_string(),
            FinalityRecord {
                patch_id: patch_id.to_string(),
                state: FinalityState::Excised,
                reason: Some(reason.to_string()),
                counterexample: None,
            },
        );
    }

    /// Backwards-compatible alias for `excise_compromised`.
    pub fn excise(&mut self, patch_id: &str, reason: &str) {
        self.excise_compromised(patch_id, reason);
    }

    /// Excise a Loop-2 `Tentative` patch while enforcing Theorem 11:
    /// Loop-2 probe excision must never mutate an already `Settled` patch.
    pub fn excise_tentative(&mut self, patch_id: &str, reason: &str) -> Result<(), String> {
        if self
            .records
            .get(patch_id)
            .is_some_and(|r| r.state == FinalityState::Settled)
        {
            return Err(format!(
                "Cannot excise already settled patch {patch_id} via Loop-2 probe"
            ));
        }
        self.records.insert(
            patch_id.to_string(),
            FinalityRecord {
                patch_id: patch_id.to_string(),
                state: FinalityState::Excised,
                reason: Some(reason.to_string()),
                counterexample: None,
            },
        );
        Ok(())
    }

    /// Transition a `Tentative` patch to `RolledBack` with an optional minimal counterexample,
    /// enforcing Theorem 11 by rejecting rollback of already `Settled` patches.
    pub fn roll_back_tentative(
        &mut self,
        patch_id: &str,
        reason: &str,
        counterexample: Option<CounterexampleTrace>,
    ) -> Result<(), String> {
        if self
            .records
            .get(patch_id)
            .is_some_and(|r| r.state == FinalityState::Settled)
        {
            return Err(format!(
                "Cannot roll back already settled patch {patch_id} via Loop-2 probe"
            ));
        }
        self.records.insert(
            patch_id.to_string(),
            FinalityRecord {
                patch_id: patch_id.to_string(),
                state: FinalityState::RolledBack,
                reason: Some(reason.to_string()),
                counterexample,
            },
        );
        Ok(())
    }

    /// Transition a tentative patch to `RolledBack`, attaching any minimal counterexample trace.
    pub fn roll_back(
        &mut self,
        patch_id: &str,
        reason: &str,
        counterexample: Option<CounterexampleTrace>,
    ) {
        self.records.insert(
            patch_id.to_string(),
            FinalityRecord {
                patch_id: patch_id.to_string(),
                state: FinalityState::RolledBack,
                reason: Some(reason.to_string()),
                counterexample,
            },
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NarrativeEntry {
    pub goal_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "crate::deserialize_metadata"
    )]
    pub metadata: BTreeMap<String, String>,
    pub frontier: FrontierId,
    pub actor_id: ActorId,
    pub patch_id: PatchId,
    pub summary: String,
    pub kind: String,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct NarrativeLedger {
    pub entries: Vec<NarrativeEntry>,
}

impl NarrativeLedger {
    pub fn append(&mut self, entry: NarrativeEntry) {
        self.entries.push(entry);
    }

    pub fn story_for_goal(&self, goal_id: &str) -> Vec<&NarrativeEntry> {
        self.entries
            .iter()
            .filter(|e| e.goal_id == goal_id)
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MetricEvent {
    pub kind: String,
    pub duration_ms: Option<f64>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MetricsSummary {
    pub total_events: usize,
    pub edits_collapsed: usize,
    pub superpositions_created: usize,
    pub superpositions_resolved: usize,
    pub security_rejections: usize,
    pub verify_samples: usize,
    pub avg_verify_ms: f64,
}

#[derive(Debug, Default, Clone)]
pub struct MetricsTracker {
    pub events: Vec<MetricEvent>,
}

impl MetricsTracker {
    pub fn record(&mut self, kind: &str, duration_ms: Option<f64>, detail: impl Into<String>) {
        self.events.push(MetricEvent {
            kind: kind.to_string(),
            duration_ms,
            detail: detail.into(),
        });
    }

    /// Record a metric event after passing its fields through `redaction`.
    pub fn record_redacted(
        &mut self,
        kind: &str,
        duration_ms: Option<f64>,
        detail: impl Into<String>,
        redaction: &crate::redaction::RedactionRegistry,
    ) {
        let ev = MetricEvent {
            kind: kind.to_string(),
            duration_ms,
            detail: detail.into(),
        };
        self.events.push(redaction.redact_metric_event(&ev));
    }

    pub fn summarize(&self) -> MetricsSummary {
        let mut edits_collapsed = 0;
        let mut superpositions_created = 0;
        let mut superpositions_resolved = 0;
        let mut security_rejections = 0;
        let mut verify_sum = 0.0;
        let mut verify_samples = 0;

        for ev in &self.events {
            match ev.kind.as_str() {
                "edit_collapsed" => edits_collapsed += 1,
                "superposition_created" => superpositions_created += 1,
                "superposition_resolved" => superpositions_resolved += 1,
                "security_rejected" => security_rejections += 1,
                "verify" => {
                    if let Some(ms) = ev.duration_ms {
                        verify_sum += ms;
                        verify_samples += 1;
                    }
                }
                _ => {}
            }
        }

        MetricsSummary {
            total_events: self.events.len(),
            edits_collapsed,
            superpositions_created,
            superpositions_resolved,
            security_rejections,
            verify_samples,
            avg_verify_ms: if verify_samples > 0 {
                (verify_sum / verify_samples as f64 * 100.0).round() / 100.0
            } else {
                0.0
            },
        }
    }
}
