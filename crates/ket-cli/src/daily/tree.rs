use super::{history, resolve};
use ket_core::{GraphOp, SemanticGraph};
use ket_daemon::{open_human_lens, KetWorkspaceServer, LocalLensManifest};
use sha2::{Digest, Sha512};
use similar::TextDiff;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

const MANIFEST: &str = ".ket-lens/manifest.json";

fn hash(bytes: &[u8]) -> String {
    hex::encode(Sha512::digest(bytes))
}

fn remember(dir: &Path, bytes: &[u8]) -> Result<String, String> {
    let digest = hash(bytes);
    let cache = dir.join(".ket-lens/base");
    if dir.join(".ket-lens").is_symlink() || cache.is_symlink() {
        return Err("Refusing to store the base in a symlink".into());
    }
    fs::create_dir_all(&cache).map_err(|e| e.to_string())?;
    let path = cache.join(&digest);
    if !path.exists() {
        ket_daemon::write_atomic(&path, bytes)?;
    }
    Ok(digest)
}

fn projected(ws: &KetWorkspaceServer) -> Result<LocalLensManifest, String> {
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    open_human_lens(
        &ws.registry,
        &ws.repo.graph,
        tmp.path(),
        &ws.repo.frontier_id(),
    )
}

/// Generate node metadata in isolation. The source may differ from a projection
/// in trivia, import order or line endings and must never be rewritten at init.
pub(crate) fn initialize(ws: &KetWorkspaceServer) -> Result<(), String> {
    let dir = &ws.source_dir;
    let mut m = projected(ws)?;
    for rel in std::mem::take(&mut m.file_hashes).into_keys() {
        if dir.join(&rel).is_file() {
            let bytes = fs::read(dir.join(&rel)).map_err(|e| e.to_string())?;
            m.file_hashes.insert(rel, remember(dir, &bytes)?);
        }
    }
    m.save(dir)
}

pub(crate) fn prepare_land(ws: &mut KetWorkspaceServer, dir: &Path) -> Result<(), String> {
    ensure_lens(ws, dir)?;
    let manifest = LocalLensManifest::load(dir)?;
    for base in manifest.referenced_base_frontiers() {
        if base != ws.repo.frontier_id() && !ws.repo.frontier_snapshots.contains_key(&base) {
            let graph = history::graph_at(ws, &base)?;
            ws.repo.frontier_snapshots.insert(base, graph);
        }
    }
    Ok(())
}

/// Workspaces initialized with older versions may have no in-place lens yet.
/// Use the stored frontier as the baseline so edits on disk remain visible.
pub(crate) fn ensure_lens(ws: &KetWorkspaceServer, dir: &Path) -> Result<(), String> {
    if dir == ws.source_dir && !dir.join(MANIFEST).exists() {
        projected(ws)?.save(dir)?;
    }
    Ok(())
}

pub(crate) fn after_land(dir: &Path, files: &[String]) -> Result<(), String> {
    let m = LocalLensManifest::load(dir)?;
    for rel in files {
        if dir.join(rel).is_file() {
            let bytes = fs::read(dir.join(rel)).map_err(|e| e.to_string())?;
            if m.file_hashes.get(rel) == Some(&hash(&bytes)) {
                remember(dir, &bytes)?;
            }
        }
    }
    Ok(())
}

fn summarize(base: &SemanticGraph, ops: &[GraphOp]) {
    let mut paired = BTreeSet::new();
    for op in ops {
        if let GraphOp::AddNode { node } = op {
            let mut candidates = ops
                .iter()
                .filter_map(|old| match old {
                    GraphOp::RemoveNode { node_id } => base.get_node(node_id),
                    _ => None,
                })
                .filter(|old| {
                    old.language == node.language
                        && old.kind == node.kind
                        && ket_core::normalize_self_spans(
                            &old.body,
                            &old.symbol_spans,
                            old.is_span_indexed(),
                        )
                        .split_whitespace()
                        .eq(ket_core::normalize_self_spans(
                            &node.body,
                            &node.symbol_spans,
                            node.is_span_indexed(),
                        )
                        .split_whitespace())
                });
            if let Some(old) = candidates.next() {
                if candidates.next().is_none() && !paired.contains(&old.id) {
                    if old.module != node.module {
                        println!("  MoveNode {}::{} -> {}", old.module, old.name, node.module);
                    }
                    if old.name != node.name {
                        println!(
                            "  RenameSymbol {}::{} -> {}",
                            old.module, old.name, node.name
                        );
                    }
                    paired.insert(old.id.clone());
                    paired.insert(node.id.clone());
                }
            }
        }
    }
    for op in ops {
        if paired.contains(op.target_node_id()) {
            continue;
        }
        let symbol = match op {
            GraphOp::AddNode { node } => Some(node),
            _ => base.get_node(op.target_node_id()),
        };
        if let Some(node) = symbol {
            println!(
                "  {} {}::{} ({})",
                history::operation(op),
                node.module,
                node.name,
                node.id
            );
        }
    }
}

pub(super) fn inspect(
    ws: &KetWorkspaceServer,
    diff: bool,
    target: Option<&str>,
) -> Result<(), String> {
    let root = &ws.source_dir;
    let m = if root.join(MANIFEST).exists() {
        LocalLensManifest::load(root)?
    } else {
        projected(ws)?
    };
    let mut base = match history::graph_at(ws, &m.base_frontier) {
        Ok(graph) => graph,
        Err(_) if !ws.excised_patch_ids.is_empty() => {
            println!("Working base predates excision. Run 'ket sync' to refresh it.");
            ws.repo.graph.clone()
        }
        Err(e) => return Err(e),
    };
    if !m.preserved_node_bases.is_empty() {
        let mut extra_graphs = std::collections::BTreeMap::new();
        for pb in m.preserved_node_bases.values() {
            if pb.base_frontier != m.base_frontier
                && !extra_graphs.contains_key(&pb.base_frontier)
            {
                if let Ok(graph) = history::graph_at(ws, &pb.base_frontier) {
                    extra_graphs.insert(pb.base_frontier.clone(), graph);
                }
            }
        }
        for (node_id, pb) in &m.preserved_node_bases {
            if let Some(node) = extra_graphs
                .get(&pb.base_frontier)
                .and_then(|g| g.get_node(node_id))
            {
                base.upsert_node(node.clone());
            }
        }
    }
    println!(
        "Frontier {}  working base {}",
        ws.repo.frontier_id(),
        m.base_frontier
    );
    let files = m.changes(root)?;
    let mut ops = vec![];
    let mut changed = 0;
    let mut projection = None;
    let symbol = target.and_then(|s| ws.resolve_symbol_alias(s));
    let selected_file = target
        .and_then(|s| fs::canonicalize(s).ok())
        .and_then(|path| {
            path.strip_prefix(fs::canonicalize(root).ok()?)
                .ok()
                .map(|p| p.to_string_lossy().replace('\\', "/"))
        });
    for (rel, current) in files {
        if target.is_some_and(|s| {
            s.replace('\\', "/") != rel
                && selected_file.as_ref() != Some(&rel)
                && !symbol.as_ref().is_some_and(|id| {
                    m.base_file_nodes
                        .get(&rel)
                        .is_some_and(|nodes| nodes.contains_key(id))
                })
        }) {
            continue;
        }
        let old = m.file_hashes.get(&rel);
        changed += 1;
        let change = if current.is_none() {
            "D"
        } else if old.is_none() {
            "A"
        } else {
            "M"
        };
        println!("{change} {rel}");
        let text = current.as_deref().map(std::str::from_utf8).transpose();
        ops.extend(m.file_ops(&ws.registry, &base, &rel, current.as_deref())?);
        if diff {
            let bytes = if let Some(digest) = old {
                if digest.len() != 128 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!("Invalid base hash for {rel}"));
                }
                if let Ok(bytes) = fs::read(root.join(".ket-lens/base").join(digest)) {
                    bytes
                } else {
                    if projection.is_none() {
                        let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
                        open_human_lens(&ws.registry, &base, tmp.path(), &m.base_frontier)?;
                        projection = Some(tmp);
                    }
                    fs::read(projection.as_ref().unwrap().path().join(&rel))
                        .map_err(|e| format!("{rel}: {e}"))?
                }
            } else {
                vec![]
            };
            if bytes.contains(&0) || current.as_ref().is_some_and(|data| data.contains(&0)) {
                println!("Binary files differ");
            } else if let (Ok(before), Ok(after)) = (std::str::from_utf8(&bytes), text) {
                print!(
                    "{}",
                    TextDiff::from_lines(before, after.unwrap_or_default())
                        .unified_diff()
                        .header(&format!("a/{rel}"), &format!("b/{rel}"))
                );
            } else {
                println!("  Binary files differ");
            }
        }
    }
    summarize(&base, &ops);
    if changed == 0 && target.is_none() {
        println!("Working tree clean");
    }
    for p in &ws.repo.pending_patches {
        println!("Pending {} by {}: {}", p.id, p.author, p.intent);
    }
    for conflict in &ws.repo.active_causal_conflicts {
        println!(
            "Causal conflict {} caused by [{}]: {}",
            conflict.patch_id,
            conflict.caused_by_patch_ids.join(", "),
            conflict.reason
        );
    }
    for s in &ws.repo.active_superpositions {
        if target.is_none_or(|t| resolve::matches(s, t) || s.base.file_path.as_deref() == Some(t)) {
            resolve::display(ws, s, diff)?;
        }
    }
    for rec in ws.finality.records.values() {
        match rec.state {
            ket_core::FinalityState::Tentative => {
                println!(
                    "Finality {} [tentative]{}",
                    rec.patch_id,
                    rec.reason
                        .as_deref()
                        .map_or_default(|r| format!(": {r}"))
                );
            }
            ket_core::FinalityState::RolledBack => {
                println!(
                    "Finality {} [rolled_back]: {}",
                    rec.patch_id,
                    rec.reason.as_deref().unwrap_or("behavioral probe failed")
                );
                if let Some(ref ce) = rec.counterexample {
                    println!(
                        "  Counterexample ({}, shrunk={}):{}",
                        ce.runner_kind,
                        ce.shrunk,
                        ce.property_name
                            .as_deref()
                            .map_or_default(|p| format!(" {p}"))
                    );
                    if let Some(ref inv) = ce.invariant_violated {
                        println!("    invariant: {inv}");
                    }
                    if let Some(ref input) = ce.minimal_input {
                        println!("    input: {input}");
                    }
                    for step in &ce.steps {
                        match &step.action {
                            Some(act) => {
                                println!("    step {} [{}]: {}", step.step, act, step.state);
                            }
                            None => println!("    step {}: {}", step.step, step.state),
                        }
                    }
                    if let Some(ref seed) = ce.seed {
                        println!("    seed: {seed}");
                    }
                    println!(
                        "  Pin as Layer-1 regression: ket witness pin-counterexample {}",
                        rec.patch_id
                    );
                }
            }
            ket_core::FinalityState::Excised => {
                if let Some(ref reason) = rec.reason {
                    println!("Finality {} [excised]: {reason}", rec.patch_id);
                }
            }
            ket_core::FinalityState::Settled => {}
        }
    }
    if let Ok(audit) = ws.audit_secrets() {
        for item in &audit.needs_rotation {
            println!(
                "Secret {} ({} / {}) [{}]: {}",
                item.key_name, item.scope_id, item.env_name, item.status, item.reason
            );
        }
    }
    Ok(())
}
