//! Historical projections are disposable. Only the replayed endpoints provide audit evidence.
use super::{
    diff_filtered, public_node, source_bytes, validate_text, BTreeMap, BTreeSet, CausalPatch,
    DiffQuery, Endpoint, KetWorkspaceServer, LanguageRegistry, RangeDiff, SemanticGraph,
    SemanticNode, TextReader,
};
use crate::{
    plugins::{Contract, Operation, FILE},
    workspace::schema_change::{files, hash, ingest, owner, recover},
};
use ket_core::{diff::TextBudget, schema_change::Receipt, NodeKind};
use ket_lang::{sha512_hex, ChunkStore};
use serde_json::{json, Value};
use std::{fs, path::Path};

#[derive(Default)]
pub(super) struct Visibility {
    hidden: BTreeSet<String>,
    denied: BTreeSet<String>,
}

impl Visibility {
    pub(super) fn inspect(&mut self, n: &SemanticNode, allowed: &dyn Fn(&SemanticNode) -> bool) {
        if n.file_path.as_deref() == Some(FILE) {
            if let Ok(contract) = Contract::decode(n.body.as_bytes()) {
                self.denied.extend(contract.opaque);
            }
        }
        if !public_node(n) || !allowed(n) || n.is_opaque_scope() {
            self.hidden.insert(n.id.clone());
            self.denied.extend(n.file_path.as_deref().map(str::to_owned));
        }
    }

    fn visible_patch(&self, p: &CausalPatch) -> bool {
        !p.read_deps.iter().any(|id| self.hidden.contains(id))
            && !p.mutates.iter().any(|op| {
                let mut denied = self.hidden.contains(op.target_node_id());
                ket_core::visit_graph_op_refs(op, |id| denied |= self.hidden.contains(id));
                denied
            })
    }
}

#[derive(Clone, Copy)]
pub(super) struct View<'a> {
    pub(super) workspace: Option<&'a KetWorkspaceServer>,
    pub(super) allowed: &'a dyn Fn(&SemanticNode) -> bool,
    pub(super) read: &'a TextReader<'a>,
    pub(super) format: Option<&'a str>,
    pub(super) trace: bool,
}

struct Source {
    bytes: Vec<u8>,
    origin: &'static str,
}

impl Source {
    fn text(&self, path: &str) -> Result<SemanticNode, String> {
        let text = validate_text(&self.bytes).map_err(str::to_owned)?;
        let mut n = ket_lang::try_asset_node(path, b"")?;
        n.id = format!("history_text_{}", sha512_hex(path.as_bytes()));
        n.body = text;
        Ok(n)
    }
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// Only file-local ingestion is reusable. Never cache linked graphs, authorization or attribution.
fn parse(
    ws: &KetWorkspaceServer,
    target: &Contract,
    reg: &LanguageRegistry,
    path: &str,
    source: &Source,
    allowed: &dyn Fn(&SemanticNode) -> bool,
) -> Result<Vec<SemanticNode>, String> {
    let key = hash(&(
        "history/v1",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
        target,
        path,
        sha512_hex(&source.bytes),
    ))?;
    let dir = ws.store_root.join(".ket/history");
    let file = dir.join(&key);
    let cacheable = !dir.is_symlink() && !file.is_symlink();
    let cached = cacheable
        .then(|| fs::read(&file).ok())
        .flatten()
        .and_then(|b| serde_json::from_slice::<(String, Vec<SemanticNode>)>(&b).ok())
        .filter(|(digest, nodes)| hash(&(&key, nodes)).as_ref() == Ok(digest));
    let tmp = tempfile::tempdir().map_err(err)?;
    let hit = cached.is_some();
    let nodes = match cached {
        Some((_, nodes)) => nodes,
        None => ingest(reg, &ChunkStore::open(tmp.path())?, path, &source.bytes)?,
    };
    if nodes.is_empty()
        || nodes.iter().any(|n| {
            !public_node(n)
                || !allowed(n)
                || n.is_opaque_scope()
                || n.file_path.as_deref() != Some(path)
                || n.kind == NodeKind::Asset
                || !target.manifest.contains_key(owner(n))
        })
    {
        return Err("No approved handler".into());
    }
    let g = SemanticGraph::new(nodes.clone()).with_store_root(tmp.path());
    target.resolve(&g, Operation::Edit, &[path.to_owned()], true)?;
    if g.nodes.len() != nodes.len() || recover(reg, &g, path, &nodes)?.0 != source.bytes {
        return Err("Lossy interpretation".into());
    }
    if cacheable && !hit && nodes.iter().all(|n| n.blob_ref.is_none()) {
        save(&dir, &file, &key, &nodes).ok();
    }
    Ok(nodes)
}

fn save(dir: &Path, file: &Path, key: &str, nodes: &[SemanticNode]) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(err)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(err)?;
    serde_json::to_writer(&mut tmp, &(hash(&(key, nodes))?, nodes)).map_err(err)?;
    tmp.persist(file).map_err(err)?;
    Ok(())
}

fn candidates(before: &[SemanticNode], after: &[SemanticNode]) -> Vec<Value> {
    let lost: Vec<_> = before
        .iter()
        .filter(|a| !after.iter().any(|b| a.id == b.id))
        .collect();
    let added: Vec<_> = after
        .iter()
        .filter(|b| !before.iter().any(|a| a.id == b.id))
        .collect();
    lost.iter()
        .filter_map(|a| {
            let targets: Vec<_> = added
                .iter()
                .filter(|b| b.kind == a.kind)
                .map(|b| &b.id)
                .collect();
            let ambiguous =
                targets.len() > 1 || lost.iter().filter(|n| n.kind == a.kind).count() > 1;
            (!targets.is_empty()).then(|| {
                json!({
                    "from": a.id, "candidates": targets, "evidence": "inferred",
                    "basis": "same file and kind", "ambiguous": ambiguous
                })
            })
        })
        .collect()
}

/// Link only ephemeral graphs. An unresolved dependency leaves local evidence usable.
fn link_context(
    graphs: &mut [SemanticGraph; 2],
    touched: &[BTreeSet<String>; 2],
    hidden: &mut BTreeSet<String>,
    allowed: &dyn Fn(&SemanticNode) -> bool,
    reports: &mut [Value],
) {
    let host = ket_lang::create_default_language_registry();
    for (i, key) in ["from", "to"].into_iter().enumerate() {
        if touched[i].is_empty() {
            continue;
        }
        let mut linked = graphs[i].clone();
        if host.relink_incremental(&mut linked, &touched[i]).is_err() {
            for report in &mut *reports {
                if report[key]["derived"].is_array() {
                    report[key]["linkGap"] = json!("Unresolved revision context");
                }
            }
            continue;
        }
        hidden.extend(
            linked
                .nodes
                .values()
                .filter(|n| !allowed(n) || !public_node(n))
                .map(|n| n.id.clone()),
        );
        for report in &mut *reports {
            let Some(nodes) = report
                .get_mut(key)
                .and_then(|v| v.get_mut("derived"))
                .and_then(Value::as_array_mut)
            else {
                continue;
            };
            for node in nodes {
                if let Some(n) = node["id"].as_str().and_then(|id| linked.get_node(id)) {
                    node["links"] = json!(n
                        .edges
                        .iter()
                        .filter(|e| !hidden.contains(e.to.as_str())
                            && linked.get_node(&e.to).is_some_and(public_node))
                        .collect::<Vec<_>>());
                }
            }
        }
        graphs[i] = linked;
    }
}

fn recorded_mappings(
    path: &str,
    receipts: &[(&CausalPatch, Receipt)],
    from: &Endpoint<'_>,
    visibility: &Visibility,
    ids: &mut BTreeSet<String>,
) -> Vec<Value> {
    let mut mappings = Vec::new();
    for (p, r) in receipts {
        if !r.content.contains_key(path) || !visibility.visible_patch(p) {
            continue;
        }
        let added: BTreeSet<_> = p
            .mutates
            .iter()
            .filter_map(|op| match op {
                ket_core::GraphOp::AddNode { node } if node.file_path.as_deref() == Some(path) => {
                    Some(node.id.clone())
                }
                _ => None,
            })
            .collect();
        ids.extend(added.iter().cloned());
        let lineage: BTreeMap<_, _> = r
            .lineage
            .iter()
            .filter(|(old, new)| ids.contains(*old) || !new.is_disjoint(&added))
            .collect();
        ids.extend(lineage.keys().map(|id| (*id).clone()));
        mappings.push(json!({
            "evidence":"recorded", "patch":p.id, "base":p.base_frontier,
            "side":if from.patches.contains_key(p.id.as_str()){"from"}else{"to"},
            "lineage":lineage, "sha512":r.content[path], "rollbackOf":r.rollback_of
        }));
    }
    mappings
}

impl<'a> View<'a> {
    pub(super) fn shared(
        allowed: &'a dyn Fn(&SemanticNode) -> bool,
        read: &'a TextReader<'a>,
    ) -> Self {
        Self {
            workspace: None,
            allowed,
            read,
            format: None,
            trace: false,
        }
    }

    /// A receipt can identify an otherwise unavailable projection. Match the entire
    /// representation and its content digest before using any saved bytes.
    fn receipt_source(
        &self,
        path: &str,
        nodes: &[SemanticNode],
        receipts: &[(&CausalPatch, Receipt)],
        visibility: &Visibility,
    ) -> Option<Source> {
        let ws = self.workspace?;
        if nodes[0].kind == NodeKind::Asset || nodes[0].kind.is_resource_semantic() {
            return None;
        }
        receipts.iter().find_map(|(patch, r)| {
            let digest = r.content.get(path)?;
            if digest.len() != 128 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            if !visibility.visible_patch(patch) {
                return None;
            }
            let mut after: Vec<_> = patch
                .mutates
                .iter()
                .filter_map(|op| match op {
                    ket_core::GraphOp::AddNode { node }
                        if node.file_path.as_deref() == Some(path) =>
                    {
                        Some(node)
                    }
                    _ => None,
                })
                .collect();
            after.sort_by_key(|n| &n.id);
            let base = ws
                .load_frontier_snapshot_readonly(&patch.base_frontier)
                .ok()??;
            if Contract::read(&base)
                .ok()?
                .is_some_and(|c| c.opaque.contains(path))
            {
                return None;
            }
            let before = files(&base).remove(path)?;
            if before.iter().any(|n| {
                !public_node(n)
                    || !(self.allowed)(n)
                    || n.is_opaque_scope()
                    || r.before.get(&n.id) != Some(&ket_core::schema_change::digest(n))
            }) {
                return None;
            }
            if nodes != before && after.into_iter().ne(nodes.iter()) {
                return None;
            }
            let bytes = if before[0].kind == NodeKind::Asset {
                self.source(&base, path, &before).ok()?.bytes
            } else {
                let dir = ws.store_root.join(".ket/schema-prep");
                let snapshot = dir.join("projections").join(digest);
                if dir.is_symlink() || dir.join("projections").is_symlink() || snapshot.is_symlink()
                {
                    return None;
                }
                fs::read(snapshot).ok()?
            };
            if sha512_hex(&bytes) != *digest {
                return None;
            }
            self.checked_source(bytes, "receiptProjection").ok()
        })
    }

    fn source(
        &self,
        graph: &SemanticGraph,
        path: &str,
        nodes: &[SemanticNode],
    ) -> Result<Source, String> {
        ket_core::validate_relative_path(path)?;
        let n = &nodes[0];
        let (bytes, origin) = if n.kind == NodeKind::Asset {
            if nodes.len() != 1
                || n.language != "asset"
                || n.body.starts_with(ket_lang::LEGACY_BLOB_PREFIX)
                || n.contract
                    .behavior_tags
                    .iter()
                    .any(|t| matches!(t.as_str(), "opaque" | "opaque_binary" | "binary"))
            {
                return Err("Opaque".into());
            }
            let bytes = if let Some(ws) = self.workspace {
                source_bytes(ws.object_store.chunk_store(), n)?
            } else {
                (self.read)(n)?.into_bytes()
            };
            (bytes, "original")
        } else {
            let reg = if self.workspace.is_some() && !n.kind.is_resource_semantic() {
                crate::plugins::registry_for(graph, Operation::Project, &[path.to_owned()], true)?
            } else {
                None
            }
            .unwrap_or_else(ket_lang::create_default_language_registry);
            let mut context = SemanticGraph::new(nodes.to_vec());
            if let Some(ws) = self.workspace {
                context = context.with_store_root(&ws.store_root);
            }
            let result = recover(&reg, &context, path, nodes)?;
            if result.1 == "projection" && result.0 != recover(&reg, &context, path, nodes)?.0 {
                return Err("Unstable projection".into());
            }
            if self.workspace.is_none() {
                let text = Source {
                    bytes: result.0.clone(),
                    origin: result.1,
                }
                .text(path)?;
                (self.read)(&text)?;
            }
            result
        };
        self.checked_source(bytes, origin)
    }

    fn checked_source(&self, bytes: Vec<u8>, origin: &'static str) -> Result<Source, String> {
        if let Ok(text) = std::str::from_utf8(&bytes) {
            if ket_core::redact_secret_patterns(text) != text
                || self
                    .workspace
                    .is_some_and(|ws| ws.redaction_snapshot().redact_text(text) != text)
            {
                return Err("Restricted".into());
            }
        }
        Ok(Source { bytes, origin })
    }

    fn common_parser(
        &self,
        path: &str,
        target: &Contract,
        registry: Option<&LanguageRegistry>,
        sources: &[Option<Source>; 2],
        graphs: &[SemanticGraph; 2],
        hidden: &BTreeSet<String>,
    ) -> Result<([Vec<SemanticNode>; 2], Value), String> {
        let ws = self.workspace.ok_or("No approved local parser")?;
        let reg = registry.ok_or("Invalid registry")?;
        let mut derived: [Vec<SemanticNode>; 2] = Default::default();
        for (i, source) in sources.iter().enumerate() {
            if let Some(source) = source {
                if !target
                    .lock
                    .packages
                    .values()
                    .any(|r| r.release.package.matches(path, &source.bytes))
                {
                    return Err("No matching approved format".into());
                }
                derived[i] = parse(ws, target, reg, path, source, &|n| {
                    (self.allowed)(n) && !hidden.contains(&n.id)
                })?;
            }
        }
        let first = derived
            .iter()
            .flatten()
            .next()
            .ok_or("Empty interpretation")?;
        let id = owner(first);
        if derived.iter().flatten().any(|n| {
            owner(n) != id
                || hidden.contains(&n.id)
                || graphs.iter().any(|g| {
                    g.get_node(&n.id)
                        .is_some_and(|m| m.file_path != n.file_path)
                })
        }) {
            return Err("Incompatible identities".into());
        }
        let package = &target.lock.packages[id].release.package;
        let handler = json!({
            "id":id, "schema":package.semantic_schema, "artifact":package.artifact()?.sha512,
            "version":package.version, "protocol":package.protocol
        });
        Ok((derived, handler))
    }

    pub(super) fn compare(
        &self,
        query: &DiffQuery,
        from: &Endpoint<'_>,
        to: &Endpoint<'_>,
        visibility: &Visibility,
    ) -> Result<RangeDiff, String> {
        let mut patches = Vec::new();
        for (a, b) in [(from, to), (to, from)] {
            for (id, p) in &a.patches {
                if !b.patches.contains_key(id) {
                    patches.push(*p);
                }
            }
        }
        let mut result = RangeDiff {
            from: from.label.clone(),
            to: to.label.clone(),
            interpretation: vec![],
            migrations: vec![],
            diff: ket_core::SemanticFrontierDiff::default(),
        };
        let contracts = [
            Contract::read(&from.graph)?.unwrap_or_default(),
            Contract::read(&to.graph)?.unwrap_or_default(),
        ];
        let opaque = |path: &str| {
            contracts.iter().any(|c| c.opaque.contains(path))
                || self
                    .workspace
                    .is_some_and(|ws| ws.check_text_path(path).is_err())
        };
        let read = |n: &SemanticNode| {
            if n.file_path.as_deref().is_some_and(opaque) {
                Err("opaque")
            } else {
                (self.read)(n)
            }
        };
        let target = self
            .workspace
            .map(|ws| Contract::read(&ws.repo.graph))
            .transpose()?
            .flatten()
            .unwrap_or_default();
        let receipts: Vec<_> = patches
            .iter()
            .filter_map(|p| Receipt::read(p).ok().map(|r| (*p, r)))
            .collect();
        if query.recorded
            || (!self.trace
                && receipts.is_empty()
                && contracts
                    .iter()
                    .chain([&target])
                    .all(|c| c.manifest.is_empty()))
        {
            result.diff = diff_filtered(
                &from.graph,
                &to.graph,
                patches,
                query,
                visibility.hidden.clone(),
                &read,
            );
            return Ok(result);
        }
        let mut restricted = false;
        patches.retain(|p| {
            if !visibility.visible_patch(p) {
                restricted = true;
                return false;
            }
            if Receipt::read(p).is_ok() {
                result.migrations.push(p.id.clone());
                return false;
            }
            query.goal_id.is_none() || query.goal_id == p.goal_id
        });
        let sides = [from, to];
        let recorded = sides.map(|e| files(&e.graph));
        let mut graphs = sides.map(|e| e.graph.clone());
        let mut hidden = visibility.hidden.clone();
        let mut budget = TextBudget::default();
        let registry = target.registry(true).ok();
        let mut text_ids = BTreeSet::new();
        let mut touched: [BTreeSet<String>; 2] = Default::default();
        let paths: BTreeSet<_> = recorded.iter().flat_map(|f| f.keys()).collect();
        let mut attributed = BTreeMap::new();
        let config = hash(&target)?;
        let roots = sides.map(|e| e.graph.merkle_root_hex());
        let source_configs = [hash(&contracts[0])?, hash(&contracts[1])?];
        let needs_resources = query.file.as_ref().is_some_and(|file| {
            target.lock.packages.values().any(|r| {
                let p = &r.release.package;
                p.capabilities.contains("resource") && p.matches(file, &[])
            })
        });
        for path in paths {
            if path == FILE {
                let edited = patches.iter().any(|p| {
                    p.mutates.iter().any(|op| {
                        graphs.iter().any(|g| {
                            g.get_node(op.target_node_id())
                                .is_some_and(|n| n.file_path.as_deref() == Some(FILE))
                        })
                    })
                });
                if !receipts.is_empty() && !edited {
                    for g in &mut graphs {
                        if let Some(n) = g.find_asset_by_path(FILE) {
                            g.remove_node(&n.id.clone());
                        }
                    }
                }
                continue;
            }
            let original = recorded
                .each_ref()
                .map(|f| f.get(path).map_or(&[][..], Vec::as_slice));
            let nodes = || original.into_iter().flatten();
            let matches = |id: &str| {
                contracts.iter().chain([&target]).any(|c| {
                    c.lock.packages.get(id).is_some_and(|r| {
                        nodes().any(|n| {
                            owner(n) == id || r.release.package.matches(path, n.body.as_bytes())
                        })
                    })
                })
            };
            if self.format.is_some_and(|f| {
                !matches(f) && !path.ends_with(&format!(".{}", f.trim_start_matches('.')))
            }) {
                continue;
            }
            let context_only = query.file.as_ref().is_some_and(|f| f != path);
            if context_only
                && !(needs_resources
                    && target.lock.packages.iter().any(|(id, r)| {
                        r.release.package.capabilities.contains("resource") && matches(id)
                    }))
                || query
                    .module
                    .as_ref()
                    .is_some_and(|m| !nodes().any(|n| n.module == *m))
            {
                continue;
            }
            if !self.trace
                && !contracts
                    .iter()
                    .chain([&target])
                    .flat_map(|c| c.manifest.keys())
                    .any(|id| matches(id))
                && !receipts.iter().any(|(_, r)| r.content.contains_key(path))
            {
                continue;
            }
            let mut ids: BTreeSet<_> = nodes().map(|n| n.id.clone()).collect();
            let mappings = recorded_mappings(path, &receipts, from, visibility, &mut ids);
            let contributors: Vec<_> = patches
                .iter()
                .copied()
                .filter(|p| p.mutates.iter().any(|op| ids.contains(op.target_node_id())))
                .collect();
            if query.goal_id.is_some() && contributors.is_empty() {
                continue;
            }
            if visibility.denied.contains(path)
                || ids.iter().any(|id| hidden.contains(id))
                || opaque(path)
                || visibility.denied.contains(FILE)
            {
                hidden.extend(ids);
                restricted = true;
                continue;
            }
            let facts: Vec<_> = contributors
                .iter()
                .map(|p| {
                    let touched: BTreeSet<_> = p
                        .mutates
                        .iter()
                        .map(ket_core::GraphOp::target_node_id)
                        .filter(|id| ids.contains(*id))
                        .collect();
                    json!({
                    "id":p.id, "author":p.author, "base":p.base_frontier,
                    "nodes":touched,
                    "side":if from.patches.contains_key(p.id.as_str()){"from"}else{"to"}
                    })
                })
                .collect();
            let mut report = json!({
                "path":path, "configuration":config, "context":roots,
                "recordedPatches":facts, "mappings":mappings
            });
            let mut sources = [None, None];
            let mut gap = false;
            for i in 0..2 {
                if original[i].is_empty() {
                    continue;
                }
                let source = self
                    .source(&sides[i].graph, path, original[i])
                    .ok()
                    .or_else(|| self.receipt_source(path, original[i], &receipts, visibility));
                match source {
                    Some(s) => {
                        let id = owner(&original[i][0]);
                        let package = contracts[i]
                            .lock
                            .packages
                            .get(id)
                            .map(|r| &r.release.package);
                        report[if i == 0 { "from" } else { "to" }] = json!({
                            "frontier":sides[i].label, "recovery":s.origin, "sha512":sha512_hex(&s.bytes),
                            "recorded":original[i].iter().map(|n|&n.id).collect::<Vec<_>>(),
                            "handler":id,"schema":package.map(|p|p.semantic_schema),
                            "artifact":package.and_then(|p|p.artifact().ok()).map(|a|&a.sha512),
                            "configuration":source_configs[i]
                        });
                        sources[i] = Some(s);
                    }
                    None => gap = true,
                }
            }
            if context_only && gap {
                continue;
            }
            if gap {
                report["view"] = json!("gap");
                report["reason"] = json!(
                    "Source unavailable, protected or projection handler missing or unapproved"
                );
                result.interpretation.push(report);
                hidden.extend(ids);
                continue;
            }
            let texts = sources
                .each_ref()
                .map(|s| s.as_ref().and_then(|s| s.text(path).ok()));
            let mut derived;
            if let Ok((nodes, handler)) =
                self.common_parser(path, &target, registry.as_ref(), &sources, &graphs, &hidden)
            {
                derived = nodes;
                report["handler"] = handler;
                report["view"] = json!("derived");
                report["lineage"] = json!(candidates(&derived[0], &derived[1]));
                for (i, key) in ["from", "to"].iter().enumerate() {
                    if sources[i].is_some() {
                        report[key]["derived"] = json!(derived[i]
                            .iter()
                            .map(|n| json!({"id":n.id,"name":n.name,"kind":n.kind}))
                            .collect::<Vec<_>>());
                    }
                }
                if !context_only {
                    if let [Some(a), Some(b)] = &texts {
                        match budget.hunks(a, b, &|n| Ok(n.body.clone())) {
                            Ok(h) => report["hunks"] = json!(h),
                            Err(e) => report["omitted"] = json!(e),
                        }
                    }
                }
            } else if context_only {
                continue;
            } else if (0..2).all(|i| {
                sources[i].is_none()
                    || texts[i].as_ref().is_some_and(|t| {
                        !hidden.contains(&t.id)
                            && graphs.iter().all(|g| g.get_node(&t.id).is_none())
                    })
            }) {
                derived = Default::default();
                report["view"] = json!("text");
                report["reason"] =
                    json!("No common approved lossless parser available. Using authorized text");
                for (i, n) in texts.into_iter().enumerate() {
                    if let Some(n) = n {
                        text_ids.insert(n.id.clone());
                        derived[i].push(n);
                    }
                }
            } else {
                report["view"] = json!("gap");
                report["reason"] = json!("No common approved parser or recoverable text");
                hidden.extend(ids);
                result.interpretation.push(report);
                continue;
            }
            for i in 0..2 {
                for n in original[i] {
                    graphs[i].remove_node(&n.id);
                    touched[i].insert(n.id.clone());
                }
                for n in std::mem::take(&mut derived[i]) {
                    touched[i].insert(n.id.clone());
                    graphs[i].upsert_node(n);
                }
            }
            if context_only {
                continue;
            }
            attributed.insert(path.as_str(), contributors);
            result.interpretation.push(report);
        }
        link_context(
            &mut graphs,
            &touched,
            &mut hidden,
            self.allowed,
            &mut result.interpretation,
        );
        if self.format.is_some() {
            patches.retain(|p| {
                attributed
                    .values()
                    .flatten()
                    .any(|candidate| candidate.id == p.id)
            });
        }
        let load = |n: &SemanticNode| {
            if text_ids.contains(&n.id) {
                Ok(n.body.clone())
            } else {
                read(n)
            }
        };
        let all = DiffQuery {
            from: query.from.clone(),
            to: query.to.clone(),
            module: query.module.clone(),
            file: query.file.clone(),
            ..DiffQuery::default()
        };
        result.diff = diff_filtered(
            &graphs[0],
            &graphs[1],
            patches.iter().copied(),
            &all,
            hidden,
            &load,
        );
        result.diff.restricted_content_omitted |= restricted;
        result.diff.changes.retain(|change| {
            let paths = change
                .old
                .iter()
                .chain(&change.new)
                .filter_map(|s| s.file.as_deref());
            let mut selected = false;
            for path in paths {
                if let Some(contributors) = attributed.get(path) {
                    selected = true;
                    for p in contributors {
                        result.diff.authors.insert(p.author.clone());
                        result.diff.patch_ids.insert(p.id.clone());
                        result
                            .diff
                            .intents
                            .insert(ket_core::redact_secret_patterns(&p.intent));
                        result.diff.goal_ids.extend(p.goal_id.clone());
                    }
                }
            }
            selected
                || self.format.is_none()
                    && (query.goal_id.is_none() || !change.patch_ids.is_empty())
        });
        Ok(result)
    }
}

impl KetWorkspaceServer {
    /// Interpret numbered transitions in audit order, including a baseline for genesis.
    pub fn plugin_history(
        &self,
        from: Option<&str>,
        to: Option<&str>,
        format: Option<&str>,
        path: Option<&str>,
    ) -> Result<Vec<RangeDiff>, String> {
        let history = self.history()?;
        let number = |s: &str| {
            s.strip_prefix('F')
                .and_then(|s| s.parse::<usize>().ok())
                .filter(|i| *i <= history.latest && format!("F{i}") == s)
                .ok_or("Unknown frontier")
        };
        let start = from.map(number).transpose()?.unwrap_or(0);
        let end = to.map(number).transpose()?.unwrap_or(history.latest);
        if end < start {
            return Err("Reversed history range".into());
        }
        let policy = self.history_policy()?;
        let allowed = |n: &SemanticNode| policy.allows_read_module(&n.module);
        let view = View {
            workspace: Some(self),
            format,
            trace: true,
            ..View::shared(&allowed, &|_| Err("unavailable"))
        };
        let mut visibility = Visibility::default();
        for n in history.genesis.nodes.values() {
            visibility.inspect(n, &allowed);
        }
        let mut current = history.resolve("F0", &|_| None, &mut |_| {})?;
        let mut rows = Vec::new();
        let query = DiffQuery {
            file: path.map(str::to_owned),
            ..Default::default()
        };
        if start == 0 {
            rows.push(view.compare(&query, &current, &current, &visibility)?);
        }
        for (i, batch) in history.numbered_batches(end)?.into_iter().enumerate() {
            let prior = Endpoint {
                label: current.label.clone(),
                graph: current.graph.clone(),
                patches: BTreeMap::new(),
                batches: Vec::new(),
            };
            history.advance(&mut current, batch, &mut |n| {
                visibility.inspect(n, &allowed);
            })?;
            current.label = format!("F{}", i + 1);
            if i + 1 >= start {
                rows.push(view.compare(&query, &prior, &current, &visibility)?);
            }
            current.patches.clear();
            current.batches.clear();
        }
        Ok(rows)
    }
}
