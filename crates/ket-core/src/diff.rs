//! Stable-identity comparisons of materialized graphs. Only public metadata crosses the wire.
use crate::{
    node_confidentiality_level, redact_secret_patterns, Assumption, CausalPatch,
    ConfidentialityLevel, Contract, EdgeKind, NodeKind, SemanticGraph, SemanticNode,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DiffQuery {
    #[serde(default)]
    pub recorded: bool,
    pub from: String,
    pub to: String,
    pub module: Option<String>,
    pub file: Option<String>,
    pub goal_id: Option<String>,
}

#[derive(Debug, Serialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SemanticFrontierDiff {
    pub changes: Vec<NodeChange>,
    pub patch_ids: BTreeSet<String>,
    pub authors: BTreeSet<String>,
    pub intents: BTreeSet<String>,
    pub goal_ids: BTreeSet<String>,
    pub restricted_content_omitted: bool,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NodeChange {
    pub node_id: String,
    pub changes: Vec<&'static str>,
    pub old: Option<Surface>,
    pub new: Option<Surface>,
    pub old_contract: Option<Contract>,
    pub new_contract: Option<Contract>,
    pub broken_callers: BTreeSet<String>,
    pub updated_callers: BTreeSet<String>,
    pub added_edges: Vec<EdgeDelta>,
    pub removed_edges: Vec<EdgeDelta>,
    pub byte_delta: Option<i128>,
    pub hunks: Vec<String>,
    pub omitted: Option<&'static str>,
    pub patch_ids: BTreeSet<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Surface {
    pub name: String,
    pub module: String,
    pub file: Option<String>,
    pub language: String,
    pub kind: NodeKind,
    pub sha512: Option<String>,
    pub bytes: Option<u64>,
}

impl From<&SemanticNode> for Surface {
    fn from(n: &SemanticNode) -> Self {
        let asset = n.kind == NodeKind::Asset;
        Self {
            name: n.name.clone(),
            module: n.module.as_str().to_owned(),
            file: n.file_path.as_deref().map(str::to_owned),
            language: n.language.as_str().to_owned(),
            kind: n.kind.clone(),
            sha512: asset.then(|| {
                n.blob_ref.as_ref().map_or_else(
                    || hex::encode(Sha512::digest(n.body.as_bytes())),
                    |b| b.sha512.clone(),
                )
            }),
            bytes: asset.then(|| {
                n.blob_ref
                    .as_ref()
                    .map_or(n.body.len() as u64, |b| b.byte_len)
            }),
        }
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EdgeDelta {
    pub kind: EdgeKind,
    pub to: String,
    pub target_kind: Option<NodeKind>,
    pub target_language: Option<String>,
}

fn edges(n: Option<&SemanticNode>) -> BTreeSet<(EdgeKind, String)> {
    n.into_iter()
        .flat_map(|n| &n.edges)
        .map(|e| (e.kind.clone(), e.to.as_str().to_owned()))
        .collect()
}

fn edge_delta(
    a: &BTreeSet<(EdgeKind, String)>,
    b: &BTreeSet<(EdgeKind, String)>,
    graph: &SemanticGraph,
    hidden: &BTreeSet<String>,
) -> Vec<EdgeDelta> {
    a.difference(b)
        .filter(|(_, id)| !hidden.contains(id))
        .map(|(kind, to)| {
            let target = graph.get_node(to);
            EdgeDelta {
                kind: kind.clone(),
                to: to.clone(),
                target_kind: target.map(|t| t.kind.clone()),
                target_language: target.map(|t| t.language.as_str().to_owned()),
            }
        })
        .collect()
}

fn caller_state(graph: &SemanticGraph, caller: &str, target: &str) -> (bool, bool) {
    let Some(node) = graph.get_node(caller) else {
        return (false, false);
    };
    let mut depends = node
        .edges
        .iter()
        .any(|e| e.to == target && e.kind == EdgeKind::Calls);
    let mut broken = false;
    for assumption in &node.assumptions {
        if matches!(
            assumption,
            Assumption::Contract { node_id, .. } | Assumption::BehaviorTag { node_id, .. }
                if node_id == target
        ) {
            depends = true;
            broken |= graph.check_assumption(assumption).is_err();
        }
    }
    (
        depends,
        broken || (depends && graph.get_node(target).is_none()),
    )
}

fn callers(
    from: &SemanticGraph,
    to: &SemanticGraph,
    id: &str,
    hidden: &BTreeSet<String>,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut broken = BTreeSet::new();
    let mut updated = BTreeSet::new();
    for caller in [from, to].into_iter().flat_map(|g| {
        g.incoming_referrers(id)
            .into_iter()
            .chain(g.assumption_dependents(id))
    }) {
        if hidden.contains(&caller) || to.get_node(&caller).is_none() {
            continue;
        }
        let (was, stale) = caller_state(from, &caller, id);
        let (now, invalid) = caller_state(to, &caller, id);
        if invalid && !stale {
            broken.insert(caller);
        } else if (was || now) && !invalid && from.get_node(&caller) != to.get_node(&caller) {
            updated.insert(caller);
        }
    }
    (broken, updated)
}

pub fn public_node(n: &SemanticNode) -> bool {
    !n.kind.is_secret()
        && n.secret_metadata.is_none()
        && n.confidentiality.is_none()
        && node_confidentiality_level(n) == ConfidentialityLevel::Public
}

pub type TextReader<'a> = dyn Fn(&SemanticNode) -> Result<String, &'static str> + 'a;

pub fn diff_frontiers(
    from: &SemanticGraph,
    to: &SemanticGraph,
    patches: &[CausalPatch],
) -> SemanticFrontierDiff {
    diff_filtered(
        from,
        to,
        patches,
        &DiffQuery::default(),
        BTreeSet::new(),
        &|node| {
            if node.blob_ref.is_some() {
                Err("unavailable")
            } else {
                Ok(node.body.clone())
            }
        },
    )
}

/// `hidden` contains additional identities excluded by repository read policy during replay.
pub fn diff_filtered<'a>(
    from: &SemanticGraph,
    to: &SemanticGraph,
    patches: impl IntoIterator<Item = &'a CausalPatch>,
    query: &DiffQuery,
    mut hidden: BTreeSet<String>,
    load: &TextReader<'_>,
) -> SemanticFrontierDiff {
    hidden.extend(
        [from, to]
            .into_iter()
            .flat_map(|g| g.nodes.values())
            .filter(|n| !public_node(n))
            .map(|n| n.id.clone()),
    );
    let mut result = SemanticFrontierDiff::default();
    let mut by_node: BTreeMap<&str, Vec<&CausalPatch>> = BTreeMap::new();
    for p in patches {
        if !hidden.is_empty()
            && (p.read_deps.iter().any(|id| hidden.contains(id))
                || p.mutates.iter().any(|op| {
                    let mut restricted = hidden.contains(op.target_node_id());
                    crate::visit_graph_op_refs(op, |id| restricted |= hidden.contains(id));
                    restricted
                }))
        {
            result.restricted_content_omitted = true;
            continue;
        }
        if query.goal_id.is_some() && query.goal_id != p.goal_id {
            continue;
        }
        for op in &p.mutates {
            by_node.entry(op.target_node_id()).or_default().push(p);
        }
    }
    let mut budget = TextBudget::default();
    for id in from.diff_node_ids(to) {
        let a = from.get_node(&id);
        let b = to.get_node(&id);
        if hidden.contains(&id)
            || a.into_iter().chain(b).any(|n| {
                crate::extract_contract_refs(&n.contract, n.span_indexed)
                    .iter()
                    .any(|r| hidden.contains(r))
            })
        {
            result.restricted_content_omitted = true;
            continue;
        }
        if !a.into_iter().chain(b).any(|n| {
            query.module.as_ref().is_none_or(|m| m == &n.module)
                && (query.file.is_none() || query.file.as_deref() == n.file_path.as_deref())
        }) {
            continue;
        }
        let contributors = by_node.get(id.as_str());
        if query.goal_id.is_some() && contributors.is_none() {
            continue;
        }
        let mut patch_ids = BTreeSet::new();
        for p in contributors.into_iter().flatten() {
            patch_ids.insert(p.id.clone());
            result.authors.insert(p.author.clone());
            result.intents.insert(redact_secret_patterns(&p.intent));
            result.goal_ids.extend(p.goal_id.clone());
        }
        result.patch_ids.extend(patch_ids.iter().cloned());
        let mut change = compare(a, b, &mut budget, load);
        change.patch_ids = patch_ids;
        let before = edges(a);
        let after = edges(b);
        change.added_edges = edge_delta(&after, &before, to, &hidden);
        change.removed_edges = edge_delta(&before, &after, from, &hidden);
        if change.old_contract.is_some() || change.new_contract.is_some() {
            (change.broken_callers, change.updated_callers) = callers(from, to, &id, &hidden);
        }
        result.changes.push(change);
    }
    result
}

fn compare(
    a: Option<&SemanticNode>,
    b: Option<&SemanticNode>,
    budget: &mut TextBudget,
    load: &TextReader<'_>,
) -> NodeChange {
    let mut changes = vec![];
    let old = a.map(Surface::from);
    let new = b.map(Surface::from);
    let bytes = |s: &Option<Surface>| s.as_ref().and_then(|s| s.bytes);
    let asset = bytes(&old).is_some() || bytes(&new).is_some();
    let byte_delta = asset.then(|| {
        i128::from(bytes(&new).unwrap_or_default()) - i128::from(bytes(&old).unwrap_or_default())
    });
    let mut hunks = vec![];
    let mut omitted = None;
    if let (Some(x), Some(y)) = (a, b) {
        if x.name != y.name {
            changes.push("renamed");
        }
        if x.module != y.module || x.file_path != y.file_path {
            changes.push("moved");
        }
        if changes.is_empty()
            || x.body != y.body
            || x.blob_ref != y.blob_ref
            || x.contract != y.contract
            || x.edges != y.edges
            || x.kind != y.kind
            || x.language != y.language
            || x.assumptions != y.assumptions
            || x.exported != y.exported
            || x.is_default_export != y.is_default_export
            || x.external_imports != y.external_imports
            || x.directive != y.directive
            || x.leading_trivia != y.leading_trivia
            || x.symbol_spans != y.symbol_spans
            || x.span_indexed != y.span_indexed
            || x.order_rank != y.order_rank
        {
            changes.push("modified");
        }
        if asset && (x.body != y.body || x.blob_ref != y.blob_ref) {
            match budget.hunks(x, y, load) {
                Ok(lines) => hunks = lines,
                Err(reason) => omitted = Some(reason),
            }
        }
    } else {
        changes.push(if a.is_none() { "added" } else { "removed" });
        if asset {
            omitted = Some("singleSide");
        }
    }
    let contract_changed = a.map(|n| &n.contract) != b.map(|n| &n.contract);
    NodeChange {
        node_id: a.or(b).unwrap().id.clone(),
        changes,
        old,
        new,
        old_contract: a.filter(|_| contract_changed).map(|n| n.contract.clone()),
        new_contract: b.filter(|_| contract_changed).map(|n| n.contract.clone()),
        broken_callers: BTreeSet::new(),
        updated_callers: BTreeSet::new(),
        added_edges: vec![],
        removed_edges: vec![],
        byte_delta,
        hunks,
        omitted,
        patch_ids: BTreeSet::new(),
    }
}

#[derive(Default, Debug)]
pub struct TextBudget {
    input: u64,
    output: usize,
    work: usize,
    pairs: usize,
}

impl TextBudget {
    fn read(&mut self, n: &SemanticNode, load: &TextReader<'_>) -> Result<String, &'static str> {
        if n.kind != NodeKind::Asset
            || n.language != "asset"
            || n.contract
                .behavior_tags
                .iter()
                .any(|t| matches!(t.as_str(), "binary" | "opaque" | "opaque_binary"))
        {
            return Err("opaque");
        }
        let path = n.file_path.as_deref().unwrap_or(&n.name);
        let name = path
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if name == ".env"
            || name.starts_with(".env.")
            || name
                .rsplit_once('.')
                .is_some_and(|(_, ext)| matches!(ext, "pem" | "key"))
        {
            return Err("restricted");
        }
        let len = n
            .blob_ref
            .as_ref()
            .map_or(n.body.len() as u64, |r| r.byte_len);
        if len > 4 * 1024 * 1024 || self.input + len > 8 * 1024 * 1024 {
            return Err("inputLimit");
        }
        self.input += len;
        let text = load(n)?;
        if text.len() as u64 != len
            || n.blob_ref
                .as_ref()
                .is_some_and(|r| hex::encode(Sha512::digest(text.as_bytes())) != r.sha512)
        {
            return Err("unavailable");
        }
        if text.contains('\0') {
            return Err("binary");
        }
        if text.split_inclusive('\n').any(|l| l.len() > 256 * 1024) {
            return Err("lineLimit");
        }
        if redact_secret_patterns(&text) != text {
            return Err("restricted");
        }
        Ok(text)
    }

    pub fn hunks(
        &mut self,
        a: &SemanticNode,
        b: &SemanticNode,
        load: &TextReader<'_>,
    ) -> Result<Vec<String>, &'static str> {
        self.pairs += 1;
        if self.pairs > 256 {
            return Err("inputLimit");
        }
        let old = self.read(a, load)?;
        let new = self.read(b, load)?;
        let old_lines = old.lines().count();
        let new_lines = new.lines().count();
        if old_lines.max(new_lines) > 100_000 {
            return Err("lineLimit");
        }
        let left: Vec<_> = old.split_inclusive('\n').collect();
        let right: Vec<_> = new.split_inclusive('\n').collect();
        let prefix = left.iter().zip(&right).take_while(|(a, b)| a == b).count();
        let suffix = left[prefix..]
            .iter()
            .rev()
            .zip(right[prefix..].iter().rev())
            .take_while(|(a, b)| a == b)
            .count();
        let size = old_lines + new_lines - 2 * (prefix + suffix);
        self.work = self.work.saturating_add(size.saturating_mul(size));
        if self.work > 8_000_000 {
            return Err("workLimit");
        }
        let diff = similar::TextDiff::from_lines(&old, &new);
        let mut hunks = vec![];
        for h in diff.unified_diff().iter_hunks() {
            let text = h.to_string();
            self.output += text.len();
            if hunks.len() >= 128 || self.output > 256 * 1024 {
                return Err("outputLimit");
            }
            hunks.push(text);
        }
        Ok(hunks)
    }
}
