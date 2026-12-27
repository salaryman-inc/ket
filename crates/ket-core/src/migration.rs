use crate::graph::{extract_node_refs, hash_body, SemanticGraph};
use crate::types::{EdgeKind, NodeId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Language-agnostic input/output witness executable against any language adapter
/// (mirrors `KetSpec.Migration.DataWitness`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataWitness {
    pub id: String,
    pub input_json: String,
    pub expected_output_json: String,
}

/// Exact Rust mirror of `KetSpec.Migration.MigrationStatus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum MigrationStatus {
    Unmigrated,
    Draft,
    Equivalent { verified_hash: String },
    Stale { old_hash: String, new_hash: String },
    Cutover,
}

impl MigrationStatus {
    pub fn as_oracle_str(&self) -> String {
        match self {
            Self::Unmigrated => "unmigrated".to_string(),
            Self::Draft => "draft".to_string(),
            Self::Equivalent { verified_hash } => format!("equivalent:{verified_hash}"),
            Self::Stale { old_hash, new_hash } => {
                format!("stale:{old_hash}->{new_hash}")
            }
            Self::Cutover => "cutover".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BilingualNode {
    pub node_id: NodeId,
    pub source_lang: String,
    pub target_lang: String,
    pub source_body_hash: String,
    pub status: MigrationStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_node_id: Option<NodeId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub data_witnesses: Vec<DataWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_verification_note: Option<String>,
}

impl BilingualNode {
    pub fn verify_equivalence(&mut self, passed: bool) {
        if passed {
            self.status = MigrationStatus::Equivalent {
                verified_hash: self.source_body_hash.clone(),
            };
        } else {
            self.status = MigrationStatus::Draft;
        }
    }

    /// Moving-target invalidation (matches `KetSpec.Migration.onSourceMutated`).
    pub fn on_source_mutated(&mut self, new_hash: &str) {
        if self.source_body_hash != new_hash {
            match &self.status {
                MigrationStatus::Equivalent { verified_hash } => {
                    self.status = MigrationStatus::Stale {
                        old_hash: verified_hash.clone(),
                        new_hash: new_hash.to_string(),
                    };
                }
                MigrationStatus::Stale { old_hash, .. } => {
                    self.status = MigrationStatus::Stale {
                        old_hash: old_hash.clone(),
                        new_hash: new_hash.to_string(),
                    };
                }
                _ => {}
            }
            self.source_body_hash = new_hash.to_string();
        }
    }

    /// Cutover gate: ONLY succeeds when `Equivalent { verified_hash == source_body_hash }` and `deps_ready`!
    pub fn cutover(&mut self, deps_ready: bool) -> bool {
        if !deps_ready {
            return false;
        }
        if let MigrationStatus::Equivalent { verified_hash } = &self.status {
            if verified_hash == &self.source_body_hash {
                self.status = MigrationStatus::Cutover;
                return true;
            }
        }
        false
    }
}

/// Live status report for a single tracked bilingual migration entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationNodeReport {
    pub node_id: NodeId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_node_id: Option<NodeId>,
    pub source_lang: String,
    pub target_lang: String,
    pub source_body_hash: String,
    pub status: MigrationStatus,
    pub blocking_dependencies: Vec<NodeId>,
    pub ready_for_cutover: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_verification_note: Option<String>,
}

/// Aggregate summary of all bilingual migrations in a workspace.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationSummary {
    pub total: usize,
    pub unmigrated: usize,
    pub draft: usize,
    pub equivalent: usize,
    pub stale: usize,
    pub cutover: usize,
    pub entries: Vec<MigrationNodeReport>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BilingualMigrationTracker {
    #[serde(default)]
    pub nodes: BTreeMap<NodeId, BilingualNode>,
}

impl BilingualMigrationTracker {
    pub fn register(&mut self, node: BilingualNode) {
        self.nodes.insert(node.node_id.clone(), node);
    }

    pub fn get(&self, node_id: &str) -> Option<&BilingualNode> {
        self.nodes.get(node_id)
    }

    pub fn get_mut(&mut self, node_id: &str) -> Option<&mut BilingualNode> {
        self.nodes.get_mut(node_id)
    }

    /// Apply moving-target invalidation if `node_id` is currently tracked and its hash changed.
    pub fn on_source_node_mutated(&mut self, node_id: &str, new_hash: &str) -> bool {
        let Some(entry) = self.nodes.get_mut(node_id) else {
            return false;
        };
        let before_hash = entry.source_body_hash.clone();
        let before_status = entry.status.clone();
        entry.on_source_mutated(new_hash);
        entry.source_body_hash != before_hash || entry.status != before_status
    }

    /// Synchronize every tracked migration's `source_body_hash` against `graph`,
    /// marking previously equivalent entries `Stale` if their legacy source mutated.
    pub fn sync_source_hashes(&mut self, graph: &SemanticGraph) -> usize {
        let mut updated = 0;
        for (node_id, entry) in &mut self.nodes {
            if let Some(node) = graph.get_node(node_id) {
                let current_hash = hash_body(&node.body);
                if entry.source_body_hash != current_hash {
                    entry.on_source_mutated(&current_hash);
                    updated += 1;
                }
            }
        }
        updated
    }

    /// Return all migrating dependency nodes referenced by `node_id` that have not yet cut over.
    pub fn blocking_dependencies(&self, graph: &SemanticGraph, node_id: &str) -> Vec<NodeId> {
        let Some(node) = graph.get_node(node_id) else {
            return Vec::new();
        };
        let mut deps = BTreeSet::new();
        for edge in &node.edges {
            if matches!(
                edge.kind,
                EdgeKind::Calls | EdgeKind::UsesType | EdgeKind::Reads
            ) && edge.to != node_id
            {
                deps.insert(edge.to.clone());
            }
        }
        for ref_id in extract_node_refs(node) {
            if ref_id != node_id {
                deps.insert(ref_id);
            }
        }
        deps.into_iter()
            .filter(|dep_id| {
                self.nodes
                    .get(dep_id)
                    .is_some_and(|dep| dep.status != MigrationStatus::Cutover)
            })
            .collect()
    }

    /// Attempt safe bottom-up cutover for `node_id`, failing closed unless freshly `Equivalent`
    /// to the live graph body hash and free of un-cutover migrating dependencies.
    pub fn try_cutover(
        &mut self,
        graph: &SemanticGraph,
        node_id: &str,
    ) -> Result<BilingualNode, String> {
        if !self.nodes.contains_key(node_id) {
            return Err(format!("Node {node_id} is not registered for migration"));
        }
        if let Some(live) = graph.get_node(node_id) {
            let live_hash = hash_body(&live.body);
            if let Some(entry) = self.nodes.get_mut(node_id) {
                entry.on_source_mutated(&live_hash);
            }
        }
        let blockers = self.blocking_dependencies(graph, node_id);
        let deps_ready = blockers.is_empty();
        let entry = self
            .nodes
            .get_mut(node_id)
            .ok_or_else(|| format!("Node {node_id} is not registered for migration"))?;
        if entry.status == MigrationStatus::Cutover {
            return Ok(entry.clone());
        }
        if entry.cutover(deps_ready) {
            return Ok(entry.clone());
        }
        if !deps_ready {
            return Err(format!(
                "Cutover blocked for {node_id}: dependent callee(s) not yet cut over: {}",
                blockers.join(", ")
            ));
        }
        Err(format!(
            "Cutover rejected for {node_id}: status is {} (must be freshly verified equivalent to current source hash before cutover)",
            entry.status.as_oracle_str()
        ))
    }

    /// Build a live status summary evaluating staleness and dependency blockers against `graph`.
    pub fn status_summary(&self, graph: &SemanticGraph) -> MigrationSummary {
        let mut summary = MigrationSummary::default();
        for (node_id, raw) in &self.nodes {
            let mut effective = raw.clone();
            if let Some(live) = graph.get_node(node_id) {
                let live_hash = hash_body(&live.body);
                effective.on_source_mutated(&live_hash);
            }
            let blockers = self.blocking_dependencies(graph, node_id);
            let ready = blockers.is_empty()
                && matches!(
                    &effective.status,
                    MigrationStatus::Equivalent { verified_hash }
                        if verified_hash == &effective.source_body_hash
                );
            summary.total += 1;
            match effective.status {
                MigrationStatus::Unmigrated => summary.unmigrated += 1,
                MigrationStatus::Draft => summary.draft += 1,
                MigrationStatus::Equivalent { .. } => summary.equivalent += 1,
                MigrationStatus::Stale { .. } => summary.stale += 1,
                MigrationStatus::Cutover => summary.cutover += 1,
            }
            summary.entries.push(MigrationNodeReport {
                node_id: effective.node_id,
                target_node_id: effective.target_node_id,
                source_lang: effective.source_lang,
                target_lang: effective.target_lang,
                source_body_hash: effective.source_body_hash,
                status: effective.status,
                blocking_dependencies: blockers,
                ready_for_cutover: ready,
                last_verification_note: effective.last_verification_note,
            });
        }
        summary
    }
}
