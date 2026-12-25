use crate::merkle::{MerkleNodeMap, MerkleValue};
use crate::types::{
    Assumption, Contract, Edge, EdgeKind, GraphOp, ModuleName, NodeId, NodeKind, QueryKind,
    SemanticNode, Witness,
};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256, Sha384};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

impl MerkleValue for SemanticNode {
    fn merkle_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"ket-node-v1:");
        h.update(serde_json::to_vec(self).unwrap_or_default());
        h.finalize().into()
    }
}

pub fn hash_contract(contract: &Contract) -> String {
    let mut tags = contract.behavior_tags.clone();
    tags.sort();
    let canonical = serde_json::json!({
        "signature": contract.signature.trim(),
        "behaviorTags": tags,
    })
    .to_string();
    let mut hasher = Sha384::new();
    hasher.update(canonical.as_bytes());
    hex::encode(hasher.finalize())[..16].to_string()
}

pub fn hash_body(body: &str) -> String {
    let mut hasher = Sha384::new();
    hasher.update(body.trim().as_bytes());
    hex::encode(hasher.finalize())[..16].to_string()
}

pub fn format_contract_summary(contract: &Contract) -> String {
    if contract.behavior_tags.is_empty() {
        contract.signature.clone()
    } else {
        let mut tags = contract.behavior_tags.clone();
        tags.sort();
        format!("{} [tags: {}]", contract.signature, tags.join(", "))
    }
}

/// Extract all `@{nodeId}` references from template code (skipping `@{self}` and escaped `@@{`).
pub fn extract_template_refs(code: &str) -> Vec<NodeId> {
    let mut refs = BTreeSet::new();
    let bytes = code.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'@' && bytes[i + 1] == b'{' {
            let escaped = i > 0 && bytes[i - 1] == b'@';
            if !escaped {
                if let Some(rel_end) = code[i + 2..].find('}') {
                    let token = &code[i + 2..i + 2 + rel_end];
                    if !token.is_empty()
                        && token != "self"
                        && token
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':' || b == b'-')
                    {
                        refs.insert(token.to_string());
                    }
                    i = i + 2 + rel_end + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
    refs.into_iter().collect()
}

/// Resolve `@{self}` and `@{nodeId}` tokens back to concrete symbol names and unescape `@@{` -> `@{`.
pub fn resolve_template(
    code: &str,
    graph: &SemanticGraph,
    self_node: Option<&SemanticNode>,
) -> Result<String, String> {
    let mut out = String::with_capacity(code.len());
    let bytes = code.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 2 < bytes.len() && bytes[i] == b'@' && bytes[i + 1] == b'@' && bytes[i + 2] == b'{' {
            out.push_str("@{");
            i += 3;
            continue;
        }
        if i + 2 < bytes.len() && bytes[i] == b'@' && bytes[i + 1] == b'{' {
            if let Some(rel_end) = code[i + 2..].find('}') {
                let token = &code[i + 2..i + 2 + rel_end];
                if !token.is_empty()
                    && token
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':' || b == b'-')
                {
                    if token == "self" {
                        let node = self_node
                            .ok_or_else(|| "Used @{self} outside a node body".to_string())?;
                        out.push_str(&node.name);
                    } else {
                        let target = graph.get_node(token).ok_or_else(|| {
                            format!("Dangling symbol reference @{{{token}}} during projection")
                        })?;
                        out.push_str(&target.name);
                    }
                    i = i + 2 + rel_end + 1;
                    continue;
                }
            }
        }
        let ch = code[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok(out)
}

fn set_insert(map: &mut MerkleNodeMap<BTreeSet<NodeId>>, key: &str, value: &str) {
    let mut set = map.get(key).cloned().unwrap_or_default();
    if set.insert(value.to_string()) {
        map.insert(key.to_string(), set);
    }
}

fn set_remove(map: &mut MerkleNodeMap<BTreeSet<NodeId>>, key: &str, value: &str) {
    if let Some(existing) = map.get(key) {
        if !existing.contains(value) {
            return;
        }
        let mut next = existing.clone();
        next.remove(value);
        if next.is_empty() {
            map.remove(key);
        } else {
            map.insert(key.to_string(), next);
        }
    }
}

/// Persistent, content-addressed `SemanticGraph` backed by 16-way Merkle tries.
///
/// Cloning is `O(1)` (structural sharing), point updates are `O(deg(v) log_16 N)`,
/// Frontier hashing is `O(1)`, and diffing two Frontiers is `O(k log N)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SemanticGraph {
    pub nodes: MerkleNodeMap<SemanticNode>,
    by_module: MerkleNodeMap<BTreeSet<NodeId>>,
    by_name: MerkleNodeMap<BTreeSet<NodeId>>,
    reverse_edges: MerkleNodeMap<BTreeSet<NodeId>>,
}

impl Serialize for SemanticGraph {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut entries = self.nodes.entries();
        entries.sort_by(|a, b| a.0.cmp(b.0));
        let mut wrapper = serializer.serialize_map(Some(1))?;
        let ordered: BTreeMap<&str, &SemanticNode> = entries.into_iter().collect();
        wrapper.serialize_entry("nodes", &ordered)?;
        wrapper.end()
    }
}

impl<'de> Deserialize<'de> for SemanticGraph {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct RawGraph {
            nodes: BTreeMap<NodeId, SemanticNode>,
        }
        let raw = RawGraph::deserialize(deserializer)?;
        Ok(Self::new(raw.nodes.into_values()))
    }
}

impl SemanticGraph {
    pub fn new(nodes: impl IntoIterator<Item = SemanticNode>) -> Self {
        let mut graph = Self::default();
        for n in nodes {
            graph.upsert_node(n);
        }
        graph
    }

    /// Return the `O(1)` SHA-256 Merkle root hash of the entire semantic graph.
    pub fn merkle_root_hex(&self) -> String {
        self.nodes.merkle_root_hex()
    }

    /// Insert or replace a node while maintaining persistent module, symbol-name,
    /// and reverse-edge indexes in `O(deg(v) log_16 N)`.
    pub fn upsert_node(&mut self, node: SemanticNode) {
        if let Some(old) = self.nodes.get(&node.id).cloned() {
            self.unindex_node(&old);
        }
        self.index_node(&node);
        self.nodes.insert(node.id.clone(), node);
    }

    /// Remove a node by ID while updating all persistent indexes in `O(deg(v) log_16 N)`.
    pub fn remove_node(&mut self, id: &str) -> bool {
        let Some(old) = self.nodes.get(id).cloned() else {
            return false;
        };
        self.unindex_node(&old);
        self.nodes.remove(id)
    }

    /// Append a typed edge to `from` and update the reverse-edge index incrementally.
    pub fn add_edge(&mut self, from: &str, edge: Edge) -> bool {
        let Some(mut node) = self.nodes.get(from).cloned() else {
            return false;
        };
        if node
            .edges
            .iter()
            .any(|e| e.to == edge.to && e.kind == edge.kind)
        {
            return false;
        }
        set_insert(&mut self.reverse_edges, &edge.to, &node.id);
        node.edges.push(edge);
        self.nodes.insert(node.id.clone(), node);
        true
    }

    fn index_node(&mut self, node: &SemanticNode) {
        set_insert(&mut self.by_module, &node.module, &node.id);
        set_insert(&mut self.by_name, &node.name, &node.id);
        for e in &node.edges {
            set_insert(&mut self.reverse_edges, &e.to, &node.id);
        }
        for r in extract_template_refs(&node.body) {
            set_insert(&mut self.reverse_edges, &r, &node.id);
        }
    }

    fn unindex_node(&mut self, node: &SemanticNode) {
        set_remove(&mut self.by_module, &node.module, &node.id);
        set_remove(&mut self.by_name, &node.name, &node.id);
        for e in &node.edges {
            set_remove(&mut self.reverse_edges, &e.to, &node.id);
        }
        for r in extract_template_refs(&node.body) {
            set_remove(&mut self.reverse_edges, &r, &node.id);
        }
    }

    pub fn get_node(&self, id: &str) -> Option<&SemanticNode> {
        self.nodes.get(id)
    }

    /// Return all module names in deterministic sorted order via the module index.
    pub fn get_modules(&self) -> Vec<ModuleName> {
        self.by_module.keys_sorted().into_iter().collect()
    }

    /// Return all nodes belonging to `module` in `O(|module| log_16 N)` without scanning the repo.
    pub fn get_nodes_by_module(&self, module: &str) -> Vec<&SemanticNode> {
        let Some(ids) = self.by_module.get(module) else {
            return Vec::new();
        };
        ids.iter().filter_map(|id| self.nodes.get(id)).collect()
    }

    /// Lookup all nodes with symbol `name` in `O(log_16 N)` via the symbol index.
    pub fn find_by_name(&self, name: &str) -> Vec<&SemanticNode> {
        let Some(ids) = self.by_name.get(name) else {
            return Vec::new();
        };
        ids.iter().filter_map(|id| self.nodes.get(id)).collect()
    }

    /// Lookup a node by `(module, name)` in `O(log_16 N)` via the symbol index.
    pub fn find_by_module_and_name(&self, module: &str, name: &str) -> Option<&SemanticNode> {
        self.by_name
            .get(name)?
            .iter()
            .filter_map(|id| self.nodes.get(id))
            .find(|n| n.module == module)
    }

    /// Return all node IDs referencing `target_id` via edges or `@{target_id}` templates in `O(log_16 N)`.
    pub fn incoming_referrers(&self, target_id: &str) -> BTreeSet<NodeId> {
        self.reverse_edges
            .get(target_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Compute the exact set of node IDs added, removed, or modified between `self` and `other`
    /// in `O(k log N)`, skipping unchanged Merkle subtrees in `O(1)`.
    pub fn diff_node_ids(&self, other: &Self) -> BTreeSet<NodeId> {
        self.nodes.diff_keys(&other.nodes)
    }

    /// Return ONLY the module names affected between `self` and `other` in `O(k log N)`.
    pub fn dirty_modules(&self, other: &Self) -> BTreeSet<ModuleName> {
        let mut mods = BTreeSet::new();
        for id in self.diff_node_ids(other) {
            if let Some(n) = self.get_node(&id) {
                mods.insert(n.module.clone());
            }
            if let Some(n) = other.get_node(&id) {
                mods.insert(n.module.clone());
            }
        }
        mods
    }

    /// Compute the transitive reverse-dependency cone of `changed_ids` via `reverse_edges`.
    pub fn dirty_cone(&self, changed_ids: &BTreeSet<NodeId>) -> BTreeSet<NodeId> {
        let mut cone = BTreeSet::new();
        let mut queue = VecDeque::new();
        for id in changed_ids {
            if cone.insert(id.clone()) {
                queue.push_back(id.clone());
            }
        }
        while let Some(cur) = queue.pop_front() {
            if let Some(referrers) = self.reverse_edges.get(&cur) {
                for r in referrers {
                    if cone.insert(r.clone()) {
                        queue.push_back(r.clone());
                    }
                }
            }
        }
        cone
    }

    /// Select ONLY witnesses whose `target_nodes` intersect the dirty reverse-dependency cone.
    pub fn select_affected_witnesses<'a>(
        &self,
        changed_ids: &BTreeSet<NodeId>,
        witnesses: &'a [Witness],
    ) -> Vec<&'a Witness> {
        if changed_ids.is_empty() {
            return Vec::new();
        }
        let cone = self.dirty_cone(changed_ids);
        witnesses
            .iter()
            .filter(|w| w.target_nodes.iter().any(|t| cone.contains(t)))
            .collect()
    }

    pub fn assume_contract(&self, node_id: &str) -> Result<Assumption, String> {
        let node = self
            .get_node(node_id)
            .ok_or_else(|| format!("Cannot assume contract of missing node {node_id}"))?;
        Ok(Assumption::Contract {
            node_id: node.id.clone(),
            expected_contract_hash: hash_contract(&node.contract),
            expected_summary: format_contract_summary(&node.contract),
        })
    }

    pub fn query_node_ids(&self, query: &QueryKind, target: &str) -> Vec<NodeId> {
        let mut ids: Vec<NodeId> = match query {
            QueryKind::ModuleNodes => self
                .by_module
                .get(target)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default(),
            QueryKind::Implementors => self
                .incoming_referrers(target)
                .into_iter()
                .filter(|id| {
                    self.get_node(id).is_some_and(|n| {
                        n.edges
                            .iter()
                            .any(|e| e.to == target && e.kind == EdgeKind::Implements)
                    })
                })
                .collect(),
            QueryKind::Callers => self
                .incoming_referrers(target)
                .into_iter()
                .filter(|id| {
                    self.get_node(id).is_some_and(|n| {
                        n.edges
                            .iter()
                            .any(|e| e.to == target && e.kind == EdgeKind::Calls)
                    })
                })
                .collect(),
        };
        ids.sort();
        ids
    }

    pub fn assume_query(&self, query: QueryKind, target: &str) -> Assumption {
        let expected_node_ids = self.query_node_ids(&query, target);
        Assumption::Query {
            query,
            target: target.to_string(),
            expected_node_ids,
        }
    }

    pub fn check_assumption(&self, assumption: &Assumption) -> Result<(), (String, String, String)> {
        match assumption {
            Assumption::Contract {
                node_id,
                expected_contract_hash,
                expected_summary,
            } => {
                let Some(node) = self.get_node(node_id) else {
                    return Err((
                        format!("Assumed node {node_id} was deleted"),
                        expected_summary.clone(),
                        "<deleted>".to_string(),
                    ));
                };
                let actual_hash = hash_contract(&node.contract);
                if &actual_hash != expected_contract_hash {
                    return Err((
                        format!("Contract of {} ({}) changed", node.name, node_id),
                        expected_summary.clone(),
                        format_contract_summary(&node.contract),
                    ));
                }
                Ok(())
            }
            Assumption::BehaviorTag {
                node_id,
                tag,
                expected_present,
            } => {
                let Some(node) = self.get_node(node_id) else {
                    return Err((
                        format!("Assumed node {node_id} was deleted"),
                        format!("tag {tag}={expected_present}"),
                        "<deleted>".to_string(),
                    ));
                };
                let present = node.contract.behavior_tags.iter().any(|t| t == tag);
                if present != *expected_present {
                    return Err((
                        format!("Behavior tag {tag} on {} changed", node.name),
                        format!("{tag}={expected_present}"),
                        format!("{tag}={present}"),
                    ));
                }
                Ok(())
            }
            Assumption::Query {
                query,
                target,
                expected_node_ids,
            } => {
                let mut expected = expected_node_ids.clone();
                expected.sort();
                let actual = self.query_node_ids(query, target);
                if actual != expected {
                    return Err((
                        format!("Query {query:?}({target}) membership changed"),
                        format!("{expected:?}"),
                        format!("{actual:?}"),
                    ));
                }
                Ok(())
            }
        }
    }

    pub fn apply_op(&mut self, op: &GraphOp) -> Result<(), String> {
        match op {
            GraphOp::AddNode { node } => {
                self.upsert_node(node.clone());
                Ok(())
            }
            GraphOp::RemoveNode { node_id } => {
                self.remove_node(node_id);
                Ok(())
            }
            GraphOp::MutateBody {
                node_id,
                new_body,
                new_edges,
            } => {
                let mut node = self
                    .get_node(node_id)
                    .cloned()
                    .ok_or_else(|| format!("MutateBody on missing node {node_id}"))?;
                node.body.clone_from(new_body);
                node.edges.clone_from(new_edges);
                self.upsert_node(node);
                Ok(())
            }
            GraphOp::ChangeContract {
                node_id,
                new_contract,
                new_body,
                new_edges,
            } => {
                let mut node = self
                    .get_node(node_id)
                    .cloned()
                    .ok_or_else(|| format!("ChangeContract on missing node {node_id}"))?;
                node.contract = new_contract.clone();
                node.body.clone_from(new_body);
                node.edges.clone_from(new_edges);
                self.upsert_node(node);
                Ok(())
            }
            GraphOp::RenameSymbol { node_id, new_name } => {
                let mut node = self
                    .get_node(node_id)
                    .cloned()
                    .ok_or_else(|| format!("RenameSymbol on missing node {node_id}"))?;
                if node.name != *new_name && !node.previous_names.contains(&node.name) {
                    node.previous_names.push(node.name.clone());
                }
                node.name.clone_from(new_name);
                self.upsert_node(node);
                Ok(())
            }
            GraphOp::MoveNode {
                node_id,
                target_module,
            } => {
                let mut node = self
                    .get_node(node_id)
                    .cloned()
                    .ok_or_else(|| format!("MoveNode on missing node {node_id}"))?;
                node.module.clone_from(target_module);
                self.upsert_node(node);
                Ok(())
            }
            GraphOp::ResolveSuperposition {
                node_id,
                unified_contract,
                unified_body,
                unified_edges,
                ..
            } => {
                let mut node = self
                    .get_node(node_id)
                    .cloned()
                    .ok_or_else(|| format!("ResolveSuperposition on missing node {node_id}"))?;
                node.contract = unified_contract.clone();
                node.body.clone_from(unified_body);
                node.edges.clone_from(unified_edges);
                self.upsert_node(node);
                Ok(())
            }
        }
    }

    /// Pull the exact transitive closure of `roots` (matches `KetSpec.Dependencies.pullSubgraph`).
    pub fn pull_subgraph(&self, roots: &[NodeId]) -> Vec<SemanticNode> {
        let mut visited = BTreeSet::new();
        let mut queue: VecDeque<NodeId> = VecDeque::new();
        for r in roots {
            if self.nodes.contains_key(r) && visited.insert(r.clone()) {
                queue.push_back(r.clone());
            }
        }
        while let Some(id) = queue.pop_front() {
            if let Some(node) = self.nodes.get(&id) {
                for edge in &node.edges {
                    if self.nodes.contains_key(&edge.to) && visited.insert(edge.to.clone()) {
                        queue.push_back(edge.to.clone());
                    }
                }
            }
        }
        visited
            .into_iter()
            .filter_map(|id| self.nodes.get(&id).cloned())
            .collect()
    }

    /// Supply-chain effect gate on a pulled subgraph (matches `KetSpec.Dependencies.authorizeSubgraphPull`).
    pub fn authorize_subgraph_pull(allow_network: bool, pulled: &[SemanticNode]) -> bool {
        if allow_network {
            return true;
        }
        !pulled
            .iter()
            .any(|n| n.edges.iter().any(|e| e.kind == EdgeKind::EffectNet))
    }

    /// Order nodes in a module respecting `orderRank`, `ordered_after`, TDZ safety, and `NodeKind::rank`.
    pub fn order_module_nodes<'a>(&self, nodes: &[&'a SemanticNode]) -> Vec<&'a SemanticNode> {
        let by_id: BTreeMap<&str, &'a SemanticNode> =
            nodes.iter().map(|n| (n.id.as_str(), *n)).collect();
        let mut in_degree: BTreeMap<&str, usize> =
            nodes.iter().map(|n| (n.id.as_str(), 0usize)).collect();
        let mut after_map: BTreeMap<&str, Vec<&str>> =
            nodes.iter().map(|n| (n.id.as_str(), Vec::new())).collect();

        let mut add_order = |before: &'a str, after: &'a str| {
            if before == after || !by_id.contains_key(before) || !by_id.contains_key(after) {
                return;
            }
            let list = after_map.get_mut(before).unwrap();
            if !list.contains(&after) {
                list.push(after);
                *in_degree.get_mut(after).unwrap() += 1;
            }
        };

        for n in nodes {
            for edge in &n.edges {
                let target_id = edge.to.as_str();
                if let Some(&target_node) = by_id.get(target_id) {
                    let is_ordered_after = edge.kind == EdgeKind::OrderedAfter;
                    let is_tdz_pair = matches!(n.kind, NodeKind::Const | NodeKind::Class)
                        && matches!(target_node.kind, NodeKind::Const | NodeKind::Class);
                    if is_ordered_after || is_tdz_pair {
                        add_order(target_node.id.as_str(), n.id.as_str());
                    }
                }
            }
        }

        let cmp_nodes = |a: &&SemanticNode, b: &&SemanticNode| {
            match (a.order_rank, b.order_rank) {
                (Some(ra), Some(rb)) if ra != rb => ra.cmp(&rb),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                _ => a
                    .kind
                    .rank()
                    .cmp(&b.kind.rank())
                    .then_with(|| a.id.cmp(&b.id)),
            }
        };

        let mut ready: Vec<&'a SemanticNode> = nodes
            .iter()
            .copied()
            .filter(|n| in_degree[n.id.as_str()] == 0)
            .collect();
        ready.sort_by(cmp_nodes);

        let mut result = Vec::with_capacity(nodes.len());
        while !ready.is_empty() {
            let cur = ready.remove(0);
            result.push(cur);
            if let Some(nexts) = after_map.get(cur.id.as_str()) {
                for &next_id in nexts {
                    let deg = in_degree.get_mut(next_id).unwrap();
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.push(by_id[next_id]);
                        ready.sort_by(cmp_nodes);
                    }
                }
            }
        }

        if result.len() < nodes.len() {
            let seen: BTreeSet<&str> = result.iter().map(|n| n.id.as_str()).collect();
            let mut rest: Vec<&'a SemanticNode> = nodes
                .iter()
                .copied()
                .filter(|n| !seen.contains(n.id.as_str()))
                .collect();
            rest.sort_by(cmp_nodes);
            result.extend(rest);
        }

        result
    }
}
