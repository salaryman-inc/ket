use crate::types::NodeId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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
            MigrationStatus::Unmigrated => "unmigrated".to_string(),
            MigrationStatus::Draft => "draft".to_string(),
            MigrationStatus::Equivalent { verified_hash } => format!("equivalent:{verified_hash}"),
            MigrationStatus::Stale { old_hash, new_hash } => {
                format!("stale:{old_hash}->{new_hash}")
            }
            MigrationStatus::Cutover => "cutover".to_string(),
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

#[derive(Debug, Default, Clone)]
pub struct BilingualMigrationTracker {
    pub nodes: BTreeMap<NodeId, BilingualNode>,
}

impl BilingualMigrationTracker {
    pub fn register(&mut self, node: BilingualNode) {
        self.nodes.insert(node.node_id.clone(), node);
    }
}
