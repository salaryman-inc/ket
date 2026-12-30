//! Signed, replayable representation transitions over ordinary graph operations.
use crate::{CausalPatch, GraphOp, MerkleValue, NodeKind, SemanticGraph, SemanticNode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const PREFIX: &str = "ket.schema/v1 ";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    pub plan: String,
    pub rollback_of: Option<String>,
    pub before: BTreeMap<String, String>,
    pub lineage: BTreeMap<String, BTreeSet<String>>,
    pub content: BTreeMap<String, String>,
}

impl Receipt {
    pub fn encode(&self) -> Result<String, String> {
        serde_json::to_string(self)
            .map(|s| format!("{PREFIX}{s}"))
            .map_err(|e| e.to_string())
    }

    pub fn read(p: &CausalPatch) -> Result<Self, String> {
        serde_json::from_str(
            p.intent
                .strip_prefix(PREFIX)
                .ok_or("Not a schema migration")?,
        )
        .map_err(|e| e.to_string())
    }

    /// Check every preimage and relationship before releasing any identity for replacement.
    pub(crate) fn prepare(
        &self,
        graph: &mut SemanticGraph,
        p: &mut CausalPatch,
    ) -> Result<(), String> {
        let mut removed = BTreeMap::new();
        let mut added = BTreeMap::new();
        let mut paths = BTreeSet::new();
        for op in &p.mutates {
            let (node, group) = match op {
                GraphOp::RemoveNode { node_id } => (
                    graph.get_node(node_id).ok_or("missing prior identity")?,
                    &mut removed,
                ),
                GraphOp::AddNode { node } => (node, &mut added),
                _ => return Err("unexpected migration operation".into()),
            };
            crate::validate_node_paths(node)?;
            let path = node.file_path.as_deref().ok_or("missing migration path")?;
            if node.is_confidential()
                || node.kind.is_secret()
                || node.is_opaque_scope()
                || group.insert(node.id.clone(), node.clone()).is_some()
            {
                return Err("protected or duplicate migration identity".into());
            }
            paths.insert(path.to_owned());
        }
        if !paths.remove("ket.plugins")
            || paths.iter().ne(self.content.keys())
            || removed.keys().ne(self.before.keys())
            || removed.keys().ne(self.lineage.keys())
        {
            return Err("incomplete migration provenance".into());
        }
        if self.plan.len() != 128
            || hex::decode(&self.plan).is_err()
            || self
                .content
                .values()
                .any(|d| d.len() != 128 || hex::decode(d).is_err())
        {
            return Err("invalid migration digest".into());
        }
        let represented = |nodes: &BTreeMap<String, SemanticNode>| {
            nodes
                .values()
                .filter_map(|n| n.file_path.as_deref().map(str::to_owned))
                .filter(|p| p != "ket.plugins")
                .collect::<BTreeSet<_>>()
        };
        if represented(&removed) != paths
            || represented(&added) != paths
            || graph.nodes.values().any(|n| {
                !n.kind.is_polyglot_resource()
                    && n.file_path
                        .as_deref()
                        .is_some_and(|p| paths.contains(p))
                    && !removed.contains_key(&n.id)
            })
        {
            return Err("incomplete file replacement".into());
        }
        for (id, n) in &removed {
            if self.before[id] != digest(n) {
                return Err(format!("stale migration identity {id}"));
            }
            let targets = &self.lineage[id];
            if targets
                .iter()
                .any(|t| added.get(t).is_none_or(|a| a.file_path != n.file_path))
                || (added.contains_key(id) && !targets.contains(id))
            {
                return Err(format!("invalid lineage for {id}"));
            }
            if n.kind == NodeKind::Asset
                && added.values().any(|a| {
                    a.file_path == n.file_path
                        && a.kind == NodeKind::ResourceDocument
                        && a.id != *id
                })
            {
                return Err("opaque promotion changed asset identity".into());
            }
        }
        for (id, n) in &added {
            if removed.contains_key(id) {
                graph.remove_node(id);
                graph.release_migration_id(id);
            } else if graph.is_tombstoned(id) {
                if !graph.can_restore_migration(n) {
                    return Err(format!("reserved migration identity {id}"));
                }
                graph.release_migration_id(id);
            }
        }
        p.mutates
            .retain(|op| !matches!(op,GraphOp::RemoveNode{node_id} if added.contains_key(node_id)));
        Ok(())
    }
}

pub fn digest(node: &SemanticNode) -> String {
    hex::encode(node.merkle_digest())
}
