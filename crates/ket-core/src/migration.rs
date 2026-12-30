use crate::graph::{extract_node_refs, hash_body, hash_contract, SemanticGraph};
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

/// Contract digests for both sides of a bilingual migration pair
/// (mirrors `KetSpec.ContractHashes`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationContractHashes {
    pub source_contract_hash: String,
    pub target_contract_hash: String,
}

/// Freshness evidence binding a verified bilingual migration to live source/target digests.
///
/// Mirrors `KetSpec.EquivalenceEvidence` across source body, target body, both contracts,
/// and executed `DataWitness` identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EquivalenceEvidence {
    pub source_hash: String,
    pub target_hash: String,
    pub contract_hashes: MigrationContractHashes,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub executed_data_witnesses: Vec<String>,
}

/// Live semantic graph snapshot for a migrating source/target pair
/// (mirrors `KetSpec.LivePairState`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LivePairState {
    pub source_exists: bool,
    pub target_exists: bool,
    pub live_source_body_hash: String,
    pub live_target_body_hash: String,
    pub live_source_contract_hash: String,
    pub live_target_contract_hash: String,
}

impl LivePairState {
    /// Capture live existence, body hashes, and contract hashes for `(node_id, target_node_id)`
    /// directly from `graph`.
    pub fn from_graph(
        graph: &SemanticGraph,
        node_id: &str,
        target_node_id: Option<&str>,
    ) -> Self {
        let src = graph.get_node(node_id);
        let tgt = target_node_id.and_then(|tid| graph.get_node(tid));
        Self {
            source_exists: src.is_some(),
            target_exists: tgt.is_some(),
            live_source_body_hash: src.map_or_default(|n| hash_body(&n.body)),
            live_target_body_hash: tgt.map_or_default(|n| hash_body(&n.body)),
            live_source_contract_hash: src.map_or_default(|n| hash_contract(&n.contract)),
            live_target_contract_hash: tgt.map_or_default(|n| hash_contract(&n.contract)),
        }
    }
}

/// Exact Rust mirror of `KetSpec.Migration.MigrationStatus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum MigrationStatus {
    Unmigrated,
    Draft,
    Equivalent {
        verified_hash: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        evidence: Option<EquivalenceEvidence>,
    },
    Stale {
        old_hash: String,
        new_hash: String,
    },
    Cutover,
}

impl MigrationStatus {
    pub fn as_oracle_str(&self) -> String {
        match self {
            Self::Unmigrated => "unmigrated".to_string(),
            Self::Draft => "draft".to_string(),
            Self::Equivalent {
                verified_hash,
                evidence: Some(ev),
            } => {
                let _ = verified_hash;
                format!(
                    "equivalent:{}|{}|{}|{}|{}",
                    ev.source_hash,
                    ev.target_hash,
                    ev.contract_hashes.source_contract_hash,
                    ev.contract_hashes.target_contract_hash,
                    ev.executed_data_witnesses.join(",")
                )
            }
            Self::Equivalent {
                verified_hash,
                evidence: None,
            } => format!("equivalent:{verified_hash}"),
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_body_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_contract_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_contract_hash: Option<String>,
    pub status: MigrationStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_node_id: Option<NodeId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub data_witnesses: Vec<DataWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_verification_note: Option<String>,
}

impl BilingualNode {
    /// Returns `true` when every stored `DataWitness` identifier is present in `executed`.
    pub fn all_data_witnesses_executed(&self, executed: &[String]) -> bool {
        self.data_witnesses
            .iter()
            .all(|w| executed.iter().any(|id| id == &w.id))
    }

    /// Returns identifiers of stored `DataWitness` entries missing from `executed`.
    pub fn missing_data_witnesses(&self, executed: &[String]) -> Vec<String> {
        self.data_witnesses
            .iter()
            .filter(|w| !executed.iter().any(|id| id == &w.id))
            .map(|w| w.id.clone())
            .collect()
    }

    /// Check whether `ev` is freshly valid for `self` against `live`
    /// (matches `KetSpec.evidenceFreshFor`).
    pub fn evidence_fresh_for(&self, live: &LivePairState, ev: &EquivalenceEvidence) -> bool {
        live.source_exists
            && live.target_exists
            && self.target_node_id.is_some()
            && ev.source_hash == live.live_source_body_hash
            && ev.target_hash == live.live_target_body_hash
            && ev.contract_hashes.source_contract_hash == live.live_source_contract_hash
            && ev.contract_hashes.target_contract_hash == live.live_target_contract_hash
            && self.all_data_witnesses_executed(&ev.executed_data_witnesses)
    }

    /// Returns `true` only when `self.status` holds fresh, complete `EquivalenceEvidence`
    /// matching `live` and all stored `data_witnesses`.
    pub fn is_freshly_equivalent(&self, live: &LivePairState) -> bool {
        matches!(
            &self.status,
            MigrationStatus::Equivalent {
                verified_hash,
                evidence: Some(ev),
            } if verified_hash == &live.live_source_body_hash && self.evidence_fresh_for(live, ev)
        )
    }

    /// Record cross-language equivalence verification (matches `KetSpec.verifyEquivalence`).
    pub fn verify_equivalence(
        &mut self,
        live: &LivePairState,
        executed_data_witnesses: Vec<String>,
        passed: bool,
    ) {
        if live.source_exists {
            self.source_body_hash.clone_from(&live.live_source_body_hash);
            self.source_contract_hash = Some(live.live_source_contract_hash.clone());
        }
        if live.target_exists {
            self.target_body_hash = Some(live.live_target_body_hash.clone());
            self.target_contract_hash = Some(live.live_target_contract_hash.clone());
        } else {
            self.target_body_hash = None;
            self.target_contract_hash = None;
        }
        if passed
            && live.source_exists
            && live.target_exists
            && self.target_node_id.is_some()
            && self.all_data_witnesses_executed(&executed_data_witnesses)
        {
            self.status = MigrationStatus::Equivalent {
                verified_hash: live.live_source_body_hash.clone(),
                evidence: Some(EquivalenceEvidence {
                    source_hash: live.live_source_body_hash.clone(),
                    target_hash: live.live_target_body_hash.clone(),
                    contract_hashes: MigrationContractHashes {
                        source_contract_hash: live.live_source_contract_hash.clone(),
                        target_contract_hash: live.live_target_contract_hash.clone(),
                    },
                    executed_data_witnesses,
                }),
            };
        } else {
            self.status = MigrationStatus::Draft;
        }
    }

    /// Moving-target source invalidation (matches `KetSpec.onSourceMutated`).
    pub fn on_source_mutated(&mut self, new_hash: &str) {
        if self.source_body_hash != new_hash {
            match &self.status {
                MigrationStatus::Equivalent {
                    verified_hash,
                    evidence,
                } => {
                    let old_hash = evidence
                        .as_ref()
                        .map_or_else(|| verified_hash.clone(), |ev| ev.source_hash.clone());
                    self.status = MigrationStatus::Stale {
                        old_hash,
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

    /// Target-drift invalidation (matches `KetSpec.onTargetMutated`).
    pub fn on_target_mutated(&mut self, new_target_hash: &str) {
        if self.target_body_hash.as_deref() != Some(new_target_hash) {
            match &self.status {
                MigrationStatus::Equivalent {
                    verified_hash,
                    evidence,
                } => {
                    let old_hash = evidence
                        .as_ref()
                        .map_or_else(|| verified_hash.clone(), |ev| ev.target_hash.clone());
                    self.status = MigrationStatus::Stale {
                        old_hash,
                        new_hash: new_target_hash.to_string(),
                    };
                }
                MigrationStatus::Stale { old_hash, .. } => {
                    self.status = MigrationStatus::Stale {
                        old_hash: old_hash.clone(),
                        new_hash: new_target_hash.to_string(),
                    };
                }
                _ => {}
            }
            self.target_body_hash = Some(new_target_hash.to_string());
        }
    }

    /// Synchronize stored source/target body and contract hashes with `live`, transitioning
    /// previously `Equivalent` entries to `Stale` on any source/target drift or removal.
    pub fn sync_with_live(&mut self, live: &LivePairState) -> bool {
        if self.status == MigrationStatus::Cutover {
            return false;
        }
        let before = (
            self.source_body_hash.clone(),
            self.target_body_hash.clone(),
            self.source_contract_hash.clone(),
            self.target_contract_hash.clone(),
            self.status.clone(),
        );
        if live.source_exists {
            self.on_source_mutated(&live.live_source_body_hash);
        }
        if live.target_exists {
            self.on_target_mutated(&live.live_target_body_hash);
        }
        if let MigrationStatus::Equivalent {
            verified_hash,
            evidence,
        } = &self.status
        {
            let stale_transition = if !live.source_exists {
                Some((
                    evidence
                        .as_ref()
                        .map_or_else(|| verified_hash.clone(), |ev| ev.source_hash.clone()),
                    "<missing-source>".to_string(),
                ))
            } else if !live.target_exists {
                Some((
                    evidence
                        .as_ref()
                        .map_or_else(|| verified_hash.clone(), |ev| ev.target_hash.clone()),
                    "<missing-target>".to_string(),
                ))
            } else if let Some(ev) = evidence {
                if ev.source_hash != live.live_source_body_hash {
                    Some((ev.source_hash.clone(), live.live_source_body_hash.clone()))
                } else if ev.target_hash != live.live_target_body_hash {
                    Some((ev.target_hash.clone(), live.live_target_body_hash.clone()))
                } else if ev.contract_hashes.source_contract_hash != live.live_source_contract_hash
                {
                    Some((
                        ev.contract_hashes.source_contract_hash.clone(),
                        live.live_source_contract_hash.clone(),
                    ))
                } else if ev.contract_hashes.target_contract_hash != live.live_target_contract_hash
                {
                    Some((
                        ev.contract_hashes.target_contract_hash.clone(),
                        live.live_target_contract_hash.clone(),
                    ))
                } else {
                    None
                }
            } else {
                None
            };
            if let Some((old_hash, new_hash)) = stale_transition {
                self.status = MigrationStatus::Stale { old_hash, new_hash };
            }
        }
        if live.source_exists {
            self.source_body_hash.clone_from(&live.live_source_body_hash);
            self.source_contract_hash = Some(live.live_source_contract_hash.clone());
        }
        if live.target_exists {
            self.target_body_hash = Some(live.live_target_body_hash.clone());
            self.target_contract_hash = Some(live.live_target_contract_hash.clone());
        } else {
            self.target_body_hash = None;
            self.target_contract_hash = None;
        }
        before
            != (
                self.source_body_hash.clone(),
                self.target_body_hash.clone(),
                self.source_contract_hash.clone(),
                self.target_contract_hash.clone(),
                self.status.clone(),
            )
    }

    /// Cutover gate (matches `KetSpec.cutoverNode`): ONLY succeeds when `deps_ready`,
    /// both live source and live target exist, and `self` holds fresh `EquivalenceEvidence`
    /// covering current body hashes, contract hashes, and all stored `data_witnesses`.
    pub fn cutover(&mut self, live: &LivePairState, deps_ready: bool) -> bool {
        if !deps_ready {
            return false;
        }
        if self.is_freshly_equivalent(live) {
            self.status = MigrationStatus::Cutover;
            return true;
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_body_hash: Option<String>,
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

    /// Synchronize every tracked migration's live source/target body and contract hashes
    /// against `graph`, marking previously equivalent entries `Stale` on any drift or removal.
    pub fn sync_with_graph(&mut self, graph: &SemanticGraph) -> usize {
        let mut updated = 0;
        for (node_id, entry) in &mut self.nodes {
            let live =
                LivePairState::from_graph(graph, node_id, entry.target_node_id.as_deref());
            if entry.sync_with_live(&live) {
                updated += 1;
            }
        }
        updated
    }

    /// Synchronize every tracked migration against `graph` (alias for `sync_with_graph`).
    pub fn sync_source_hashes(&mut self, graph: &SemanticGraph) -> usize {
        self.sync_with_graph(graph)
    }

    /// Return all migrating dependency nodes referenced by `node_id` that have not yet cut over.
    ///
    /// Fails closed with an error if the live source node `node_id` is missing from `graph`
    /// so a missing source is never treated as having zero blocking dependencies.
    pub fn blocking_dependencies(
        &self,
        graph: &SemanticGraph,
        node_id: &str,
    ) -> Result<Vec<NodeId>, String> {
        let Some(node) = graph.get_node(node_id) else {
            return Err(format!(
                "Live source node {node_id} not found in semantic graph"
            ));
        };
        let mut deps: BTreeSet<String> = BTreeSet::new();
        for edge in &node.edges {
            if matches!(
                edge.kind,
                EdgeKind::Calls | EdgeKind::UsesType | EdgeKind::Reads
            ) && edge.to != node_id
            {
                deps.insert(edge.to.as_str().to_owned());
            }
        }
        for ref_id in extract_node_refs(node) {
            if ref_id != node_id {
                deps.insert(ref_id);
            }
        }
        Ok(deps
            .into_iter()
            .filter(|dep_id| {
                self.nodes
                    .get(dep_id)
                    .is_some_and(|dep| dep.status != MigrationStatus::Cutover)
            })
            .collect())
    }

    /// Attempt safe bottom-up cutover for `node_id`, failing closed unless both live source
    /// and live target exist, equivalence evidence is freshly bound to current source/target
    /// bodies, contracts, and executed `data_witnesses`, and no migrating dependencies remain.
    pub fn try_cutover(
        &mut self,
        graph: &SemanticGraph,
        node_id: &str,
    ) -> Result<BilingualNode, String> {
        let Some(existing) = self.nodes.get(node_id) else {
            return Err(format!("Node {node_id} is not registered for migration"));
        };
        if existing.status == MigrationStatus::Cutover {
            return Ok(existing.clone());
        }
        let target_node_id = existing.target_node_id.clone();
        let live = LivePairState::from_graph(graph, node_id, target_node_id.as_deref());
        if let Some(entry) = self.nodes.get_mut(node_id) {
            entry.sync_with_live(&live);
        }
        if !live.source_exists {
            return Err(format!(
                "Cutover rejected for {node_id}: live source node {node_id} not found in semantic graph"
            ));
        }
        let Some(ref tid) = target_node_id else {
            return Err(format!(
                "Cutover rejected for {node_id}: no target twin node paired"
            ));
        };
        if !live.target_exists {
            return Err(format!(
                "Cutover rejected for {node_id}: live target node {tid} not found in semantic graph"
            ));
        }
        let blockers = self.blocking_dependencies(graph, node_id)?;
        let deps_ready = blockers.is_empty();
        let entry = self
            .nodes
            .get_mut(node_id)
            .ok_or_else(|| format!("Node {node_id} is not registered for migration"))?;
        if entry.cutover(&live, deps_ready) {
            return Ok(entry.clone());
        }
        if !deps_ready {
            return Err(format!(
                "Cutover blocked for {node_id}: dependent callee(s) not yet cut over: {}",
                blockers.join(", ")
            ));
        }
        match &entry.status {
            MigrationStatus::Equivalent { evidence: None, .. } => Err(format!(
                "Cutover rejected for {node_id}: legacy equivalence record lacks bound target, contract, and data-witness evidence; re-verify before cutover"
            )),
            MigrationStatus::Equivalent {
                evidence: Some(ev),
                ..
            } => {
                let missing = entry.missing_data_witnesses(&ev.executed_data_witnesses);
                if !missing.is_empty() {
                    return Err(format!(
                        "Cutover rejected for {node_id}: stored data witness(es) not executed in equivalence evidence: {}",
                        missing.join(", ")
                    ));
                }
                Err(format!(
                    "Cutover rejected for {node_id}: equivalence evidence does not match live source/target implementation or contracts"
                ))
            }
            other => Err(format!(
                "Cutover rejected for {node_id}: status is {} (must be freshly verified equivalent to live source and target before cutover)",
                other.as_oracle_str()
            )),
        }
    }

    /// Build a live status summary evaluating staleness, missing source/target, and dependency
    /// blockers against `graph`.
    pub fn status_summary(&self, graph: &SemanticGraph) -> MigrationSummary {
        let mut summary = MigrationSummary::default();
        for (node_id, raw) in &self.nodes {
            let mut effective = raw.clone();
            let live =
                LivePairState::from_graph(graph, node_id, effective.target_node_id.as_deref());
            effective.sync_with_live(&live);
            let blockers = match self.blocking_dependencies(graph, node_id) {
                Ok(b) => b,
                Err(_) => vec![format!("missing:{node_id}")],
            };
            let ready = blockers.is_empty() && effective.is_freshly_equivalent(&live);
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
                target_body_hash: effective.target_body_hash,
                status: effective.status,
                blocking_dependencies: blockers,
                ready_for_cutover: ready,
                last_verification_note: effective.last_verification_note,
            });
        }
        summary
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Contract, NodeKind, SemanticNode};

    fn make_node(id: &str, lang: &str, module: &str, name: &str, sig: &str, body: &str) -> SemanticNode {
        SemanticNode {
            id: id.to_string(),
            module: module.into(),
            kind: NodeKind::Function,
            name: name.to_string(),
            language: lang.into(),
            file_path: None,
            directive: None,
            order_rank: None,
            leading_trivia: None,
            previous_names: vec![],
            exported: true,
            is_default_export: false,
            contract: Contract {
                signature: sig.to_string(),
                behavior_tags: vec![],
                signature_spans: vec![],
            },
            body: body.to_string(),
            edges: vec![],
            external_imports: crate::SharedExternalImports::default(),
            symbol_spans: vec![],
            span_indexed: false,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        }
    }

    #[test]
    fn target_and_contract_drift_block_cutover_until_reverified() {
        let src = make_node(
            "fn_src_tax",
            "ts",
            "pricing",
            "tax",
            "export function tax(n: number): number",
            "return Math.floor(n * 0.08);",
        );
        let tgt = make_node(
            "rs_fn_tax",
            "rs",
            "pricing_rs",
            "tax",
            "pub fn tax(n: i64) -> i64",
            "n * 8 / 100",
        );
        let mut graph = SemanticGraph::new([src.clone(), tgt.clone()]);
        let mut tracker = BilingualMigrationTracker::default();
        tracker.register(BilingualNode {
            node_id: src.id.clone(),
            source_lang: "ts".to_string(),
            target_lang: "rs".to_string(),
            source_body_hash: hash_body(&src.body),
            target_body_hash: Some(hash_body(&tgt.body)),
            source_contract_hash: Some(hash_contract(&src.contract)),
            target_contract_hash: Some(hash_contract(&tgt.contract)),
            status: MigrationStatus::Draft,
            target_node_id: Some(tgt.id.clone()),
            data_witnesses: vec![],
            last_verification_note: None,
        });

        let live = LivePairState::from_graph(&graph, &src.id, Some(&tgt.id));
        tracker
            .get_mut(&src.id)
            .unwrap()
            .verify_equivalence(&live, vec![], true);

        let mut drifted_tgt = tgt.clone();
        drifted_tgt.body = "n * 9 / 100".to_string();
        graph.upsert_node(drifted_tgt);

        let err = tracker.try_cutover(&graph, &src.id).unwrap_err();
        assert!(err.contains("stale"), "expected stale rejection: {err}");
        assert!(matches!(
            tracker.get(&src.id).unwrap().status,
            MigrationStatus::Stale { .. }
        ));

        let live2 = LivePairState::from_graph(&graph, &src.id, Some(&tgt.id));
        tracker
            .get_mut(&src.id)
            .unwrap()
            .verify_equivalence(&live2, vec![], true);

        let mut contract_drifted_tgt = graph.get_node(&tgt.id).unwrap().clone();
        contract_drifted_tgt.contract.signature = "pub fn tax(n: i64, rate: i64) -> i64".to_string();
        graph.upsert_node(contract_drifted_tgt);

        assert!(tracker.try_cutover(&graph, &src.id).is_err());

        let live3 = LivePairState::from_graph(&graph, &src.id, Some(&tgt.id));
        tracker
            .get_mut(&src.id)
            .unwrap()
            .verify_equivalence(&live3, vec![], true);
        let cut = tracker.try_cutover(&graph, &src.id).unwrap();
        assert_eq!(cut.status, MigrationStatus::Cutover);
    }

    #[test]
    fn missing_source_or_missing_target_blocks_cutover_and_never_reports_zero_dependencies() {
        let src = make_node("fn_src", "ts", "m", "f", "function f()", "return 1;");
        let tgt = make_node("rs_tgt", "rs", "m_rs", "f", "pub fn f() -> i64", "1");
        let graph = SemanticGraph::new([src.clone(), tgt.clone()]);
        let mut tracker = BilingualMigrationTracker::default();
        tracker.register(BilingualNode {
            node_id: src.id.clone(),
            source_lang: "ts".to_string(),
            target_lang: "rs".to_string(),
            source_body_hash: hash_body(&src.body),
            target_body_hash: Some(hash_body(&tgt.body)),
            source_contract_hash: Some(hash_contract(&src.contract)),
            target_contract_hash: Some(hash_contract(&tgt.contract)),
            status: MigrationStatus::Draft,
            target_node_id: Some(tgt.id.clone()),
            data_witnesses: vec![],
            last_verification_note: None,
        });
        let live = LivePairState::from_graph(&graph, &src.id, Some(&tgt.id));
        tracker
            .get_mut(&src.id)
            .unwrap()
            .verify_equivalence(&live, vec![], true);

        let missing_src_graph = SemanticGraph::new([tgt]);
        assert!(tracker.blocking_dependencies(&missing_src_graph, &src.id).is_err());
        let summary = tracker.status_summary(&missing_src_graph);
        assert!(!summary.entries[0].ready_for_cutover);
        assert!(!summary.entries[0].blocking_dependencies.is_empty());
        let err = tracker.try_cutover(&missing_src_graph, &src.id).unwrap_err();
        assert!(err.contains("live source node"), "{err}");

        tracker
            .get_mut(&src.id)
            .unwrap()
            .verify_equivalence(&live, vec![], true);
        let missing_tgt_graph = SemanticGraph::new([src.clone()]);
        let err_tgt = tracker.try_cutover(&missing_tgt_graph, &src.id).unwrap_err();
        assert!(err_tgt.contains("live target node"), "{err_tgt}");
    }

    #[test]
    fn unexecuted_data_witnesses_and_legacy_records_without_evidence_fail_closed() {
        let src = make_node("fn_src", "py", "m", "f", "def f(x: int) -> int", "return x");
        let tgt = make_node("rs_tgt", "rs", "m_rs", "f", "pub fn f(x: i64) -> i64", "x");
        let graph = SemanticGraph::new([src.clone(), tgt.clone()]);
        let live = LivePairState::from_graph(&graph, &src.id, Some(&tgt.id));

        let mut tracker = BilingualMigrationTracker::default();
        tracker.register(BilingualNode {
            node_id: src.id.clone(),
            source_lang: "py".to_string(),
            target_lang: "rs".to_string(),
            source_body_hash: hash_body(&src.body),
            target_body_hash: Some(hash_body(&tgt.body)),
            source_contract_hash: Some(hash_contract(&src.contract)),
            target_contract_hash: Some(hash_contract(&tgt.contract)),
            status: MigrationStatus::Draft,
            target_node_id: Some(tgt.id.clone()),
            data_witnesses: vec![
                DataWitness {
                    id: "dw1".to_string(),
                    input_json: "[1]".to_string(),
                    expected_output_json: "1".to_string(),
                },
                DataWitness {
                    id: "dw2".to_string(),
                    input_json: "[2]".to_string(),
                    expected_output_json: "2".to_string(),
                },
            ],
            last_verification_note: None,
        });

        tracker
            .get_mut(&src.id)
            .unwrap()
            .verify_equivalence(&live, vec!["dw1".to_string()], true);
        assert_eq!(tracker.get(&src.id).unwrap().status, MigrationStatus::Draft);
        assert!(tracker.try_cutover(&graph, &src.id).is_err());

        tracker.get_mut(&src.id).unwrap().status = MigrationStatus::Equivalent {
            verified_hash: live.live_source_body_hash.clone(),
            evidence: Some(EquivalenceEvidence {
                source_hash: live.live_source_body_hash.clone(),
                target_hash: live.live_target_body_hash.clone(),
                contract_hashes: MigrationContractHashes {
                    source_contract_hash: live.live_source_contract_hash.clone(),
                    target_contract_hash: live.live_target_contract_hash.clone(),
                },
                executed_data_witnesses: vec!["dw1".to_string()],
            }),
        };
        let err_dw = tracker.try_cutover(&graph, &src.id).unwrap_err();
        assert!(err_dw.contains("dw2"), "expected missing dw2 error: {err_dw}");

        let legacy_json = serde_json::json!({
            "nodeId": "fn_src",
            "sourceLang": "py",
            "targetLang": "rs",
            "sourceBodyHash": live.live_source_body_hash,
            "status": {
                "status": "equivalent",
                "verified_hash": live.live_source_body_hash
            },
            "targetNodeId": "rs_tgt"
        });
        let legacy: BilingualNode = serde_json::from_value(legacy_json).unwrap();
        let mut legacy_tracker = BilingualMigrationTracker::default();
        legacy_tracker.register(legacy);
        assert!(!legacy_tracker.status_summary(&graph).entries[0].ready_for_cutover);
        let legacy_err = legacy_tracker.try_cutover(&graph, "fn_src").unwrap_err();
        assert!(
            legacy_err.contains("stale") || legacy_err.contains("legacy equivalence record"),
            "expected legacy fail-closed rejection: {legacy_err}"
        );
    }
}
