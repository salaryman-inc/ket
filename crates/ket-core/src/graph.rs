use crate::types::{
    Assumption, Contract, EdgeKind, GraphOp, ModuleName, NodeId, NodeKind, NodeMap, QueryKind,
    SemanticNode,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticGraph {
    pub nodes: NodeMap,
}

impl SemanticGraph {
    pub fn new(nodes: impl IntoIterator<Item = SemanticNode>) -> Self {
        let mut map = BTreeMap::new();
        for n in nodes {
            map.insert(n.id.clone(), n);
        }
        Self { nodes: map }
    }

    pub fn get_node(&self, id: &str) -> Option<&SemanticNode> {
        self.nodes.get(id)
    }

    pub fn get_node_mut(&mut self, id: &str) -> Option<&mut SemanticNode> {
        self.nodes.get_mut(id)
    }

    pub fn get_modules(&self) -> Vec<ModuleName> {
        let mods: BTreeSet<ModuleName> = self.nodes.values().map(|n| n.module.clone()).collect();
        mods.into_iter().collect()
    }

    pub fn get_nodes_by_module(&self, module: &str) -> Vec<&SemanticNode> {
        self.nodes
            .values()
            .filter(|n| n.module == module)
            .collect()
    }

    pub fn find_by_module_and_name(&self, module: &str, name: &str) -> Option<&SemanticNode> {
        self.nodes
            .values()
            .find(|n| n.module == module && n.name == name)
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
                .nodes
                .values()
                .filter(|n| n.module == target)
                .map(|n| n.id.clone())
                .collect(),
            QueryKind::Implementors => self
                .nodes
                .values()
                .filter(|n| {
                    n.edges
                        .iter()
                        .any(|e| e.to == target && e.kind == EdgeKind::Implements)
                })
                .map(|n| n.id.clone())
                .collect(),
            QueryKind::Callers => self
                .nodes
                .values()
                .filter(|n| {
                    n.edges
                        .iter()
                        .any(|e| e.to == target && e.kind == EdgeKind::Calls)
                })
                .map(|n| n.id.clone())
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
                self.nodes.insert(node.id.clone(), node.clone());
                Ok(())
            }
            GraphOp::RemoveNode { node_id } => {
                self.nodes.remove(node_id);
                Ok(())
            }
            GraphOp::MutateBody {
                node_id,
                new_body,
                new_edges,
            } => {
                let node = self
                    .nodes
                    .get_mut(node_id)
                    .ok_or_else(|| format!("MutateBody on missing node {node_id}"))?;
                node.body.clone_from(new_body);
                node.edges.clone_from(new_edges);
                Ok(())
            }
            GraphOp::ChangeContract {
                node_id,
                new_contract,
                new_body,
                new_edges,
            } => {
                let node = self
                    .nodes
                    .get_mut(node_id)
                    .ok_or_else(|| format!("ChangeContract on missing node {node_id}"))?;
                node.contract = new_contract.clone();
                node.body.clone_from(new_body);
                node.edges.clone_from(new_edges);
                Ok(())
            }
            GraphOp::RenameSymbol { node_id, new_name } => {
                let node = self
                    .nodes
                    .get_mut(node_id)
                    .ok_or_else(|| format!("RenameSymbol on missing node {node_id}"))?;
                if node.name != *new_name && !node.previous_names.contains(&node.name) {
                    node.previous_names.push(node.name.clone());
                }
                node.name.clone_from(new_name);
                Ok(())
            }
            GraphOp::MoveNode {
                node_id,
                target_module,
            } => {
                let node = self
                    .nodes
                    .get_mut(node_id)
                    .ok_or_else(|| format!("MoveNode on missing node {node_id}"))?;
                node.module.clone_from(target_module);
                Ok(())
            }
            GraphOp::ResolveSuperposition {
                node_id,
                unified_contract,
                unified_body,
                unified_edges,
                ..
            } => {
                let node = self
                    .nodes
                    .get_mut(node_id)
                    .ok_or_else(|| format!("ResolveSuperposition on missing node {node_id}"))?;
                node.contract = unified_contract.clone();
                node.body.clone_from(unified_body);
                node.edges.clone_from(unified_edges);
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
