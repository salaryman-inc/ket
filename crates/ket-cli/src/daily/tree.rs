use super::{history, resolve};
use ket_core::{GraphOp, SemanticGraph};
use ket_daemon::server::DaemonClient;
use ket_workspace::{
    compute_lens_drift, compute_remote_freshness, open_raw_lens, CausalConflictDetail,
    KetWorkspaceServer, LocalLensManifest, RemoteFreshnessState, SuperpositionDetail,
};
use serde_json::{json, Value};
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
        ket_workspace::write_atomic(&path, bytes)?;
    }
    Ok(digest)
}

fn projected(ws: &KetWorkspaceServer) -> Result<LocalLensManifest, String> {
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    open_raw_lens(
        &ws.registry,
        &ws.repo.graph,
        tmp.path(),
        &ws.repo.frontier_id(),
    )
}

fn hash_file_streaming(path: &Path) -> Result<String, String> {
    use std::io::Read;
    let mut file = fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut hasher = Sha512::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Generate node metadata in isolation. The source may differ from a projection
/// in trivia, import order or line endings and must never be rewritten at init.
pub(crate) fn initialize(ws: &KetWorkspaceServer) -> Result<(), String> {
    let dir = &ws.source_dir;
    let mut m = projected(ws)?;
    let raw_hashes = std::mem::take(&mut m.file_hashes);
    m.file_stats.clear();
    m.stats_recorded_at = None;
    for path in ket_lang::project_files(dir)? {
        let relative = path.strip_prefix(dir).map_err(|e| e.to_string())?;
        let rel = relative
            .to_str()
            .ok_or("Non-UTF-8 lens path")?
            .replace('\\', "/");
        ket_core::validate_relative_path(&rel)
            .map_err(|e| format!("Unsafe lens path {rel}: {e}"))?;
        let meta_before =
            fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if !meta_before.file_type().is_file() {
            continue;
        }
        let disk = if meta_before.len() <= ket_lang::text_merge::MAX_BYTES as u64 {
            let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            remember(dir, &bytes)?
        } else {
            hash_file_streaming(&path)?
        };
        if let Some(raw) = raw_hashes.get(&rel) {
            if disk != *raw && m.base_node_names.contains_key(&rel) {
                m.projection_hashes.insert(rel.clone(), raw.clone());
            }
        }
        if let Ok(meta_after) = fs::symlink_metadata(&path) {
            m.record_verified_file_stat(&rel, &meta_before, &meta_after, &disk);
        }
        m.file_hashes.insert(rel, disk);
    }
    for (rel, raw) in raw_hashes {
        if !m.file_hashes.contains_key(&rel) && m.lazy_assets.contains_key(&rel) {
            m.file_hashes.insert(rel, raw);
        }
    }
    m.finalize_file_stats(dir);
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

fn summarize_entries(base: &SemanticGraph, ops: &[GraphOp]) -> Vec<(String, Value)> {
    let mut lines = Vec::new();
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
                        lines.push((
                            format!("  MoveNode {}::{} -> {}", old.module, old.name, node.module),
                            json!({
                                "kind": "MoveNode",
                                "symbol": format!("{}::{}", old.module, old.name),
                                "nodeId": old.id,
                                "targetModule": node.module,
                            }),
                        ));
                    }
                    if old.name != node.name {
                        lines.push((
                            format!(
                                "  RenameSymbol {}::{} -> {}",
                                old.module, old.name, node.name
                            ),
                            json!({
                                "kind": "RenameSymbol",
                                "symbol": format!("{}::{}", old.module, old.name),
                                "nodeId": old.id,
                                "newName": node.name,
                            }),
                        ));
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
            let kind = history::operation(op);
            lines.push((
                format!("  {kind} {}::{} ({})", node.module, node.name, node.id),
                json!({
                    "kind": kind,
                    "symbol": format!("{}::{}", node.module, node.name),
                    "nodeId": node.id,
                }),
            ));
        }
    }
    lines
}

fn large_resource_diff(
    root: &Path,
    rel: &str,
    old: Option<&str>,
    registry: &ket_lang::ResourceRegistry,
) -> Option<String> {
    use std::io::Read;
    let digest = old.filter(|h| h.len() == 128 && h.bytes().all(|b| b.is_ascii_hexdigit()))?;
    let mut after = fs::File::open(ket_lang::resolve_output_file(root, rel).ok()?).ok()?;
    let mut prefix = Vec::new();
    after.by_ref().take(4096).read_to_end(&mut prefix).ok()?;
    let viewer = registry.viewer(rel, &prefix)?;
    let mut before = fs::File::open(root.join(".ket-lens/base").join(digest)).ok()?;
    let mut hasher = Sha512::new();
    std::io::copy(&mut before, &mut hasher).ok()?;
    if hex::encode(hasher.finalize()) != digest {
        return None;
    }
    viewer.summarize_files(rel, [before, after]).ok()
}

pub(super) fn read_bounded(path: &Path) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut bytes = Vec::new();
    let file = fs::File::open(path).map_err(|e| e.to_string())?;
    file.take(ket_lang::text_merge::MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > ket_lang::text_merge::MAX_BYTES {
        return Err("Text byte budget exceeded".into());
    }
    Ok(bytes)
}

pub(super) fn inspect(
    ws: &KetWorkspaceServer,
    lens_dir: &Path,
    diff: bool,
    target: Option<&str>,
    json_status: bool,
    diff_format: Option<resolve::DiffFormat>,
) -> Result<(), String> {
    let effective_format = resolve::resolve_diff_format(diff_format);
    let emit_json = json_status || (diff && effective_format == resolve::DiffFormat::Json);
    let root = lens_dir;
    let m = if root.join(MANIFEST).exists() {
        LocalLensManifest::load(root)?
    } else {
        projected(ws)?
    };
    let mut excision_warning = false;
    let mut base = match history::graph_at(ws, &m.base_frontier) {
        Ok(graph) => graph,
        Err(_) if !ws.excised_patch_ids.is_empty() => {
            excision_warning = true;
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
    let local_frontier = ws.repo.frontier_id();
    let drift = compute_lens_drift(&m, &local_frontier, excision_warning);
    let remote_freshness = if diff {
        None
    } else {
        let observed_upstream = DaemonClient::discover(&ws.store_root)
            .ok()
            .flatten()
            .and_then(|c| c.observed_upstream());
        Some(compute_remote_freshness(ws, observed_upstream.as_ref())?)
    };
    let quiet = crate::cli_contract::is_quiet();
    if !emit_json && !quiet {
        if excision_warning {
            println!("Working base predates excision. Run 'ket sync' to refresh it.");
        }
        println!(
            "Frontier {}  working base {}",
            local_frontier,
            m.base_frontier
        );
        if !diff {
            println!("{}", drift.format_human());
            if let Some(ref rf) = remote_freshness {
                for line in rf.format_human_lines() {
                    println!("{line}");
                }
            }
        }
    }
    let files = m.changed_paths(root)?;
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
    let mut json_files: Vec<Value> = Vec::new();
    for (rel, changed_hash) in files {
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
        let old = m.effective_file_hash(&rel);
        changed += 1;
        let change = if changed_hash.is_none() {
            "D"
        } else if old.is_none() {
            "A"
        } else {
            "M"
        };
        if !emit_json {
            println!("{change} {rel}");
        }
        let current = changed_hash
            .map(|_| {
                let path = ket_lang::resolve_output_file(root, &rel)?;
                if diff {
                    read_bounded(&path)
                } else {
                    fs::read(path).map_err(|e| e.to_string())
                }
            })
            .transpose();
        let mut unavailable = None;
        let mut unified_diff_text = None;
        let mut resource_summary = None;
        if let Ok(current) = &current {
            match m.file_ops(&ws.registry, &base, &rel, current.as_deref()) {
                Ok(file_ops) => ops.extend(file_ops),
                Err(reason)
                    if diff
                        && ket_workspace::plugins::Contract::read(&base)?.is_some_and(|c| {
                            c.lock.packages.keys().any(|id| {
                                base.nodes.values().any(|n| {
                                    (n.language == *id
                                        || n.language
                                            .starts_with(ket_lang::plugin::resource::PREFIX))
                                        && n.file_path.as_deref() == Some(rel.as_str())
                                })
                            })
                        }) =>
                {
                    if !emit_json {
                        println!("Semantic diff unavailable: {reason}");
                    }
                }
                Err(reason) => return Err(reason),
            }
        } else if !diff {
            return Err(current.unwrap_err());
        }
        if diff {
            let mut render = || -> Result<String, String> {
                ws.check_text_path(&rel)?;
                if base
                    .nodes
                    .values()
                    .chain(ws.repo.graph.nodes.values())
                    .any(|node| {
                        node.file_path.as_deref() == Some(&rel)
                            && (node.kind.is_secret()
                                || node.confidentiality.is_some()
                                || node.secret_metadata.is_some())
                    })
                {
                    return Err("Protected content".into());
                }
                if current.is_err() && ws.registry.allows_resource(&rel) {
                    resource_summary =
                        large_resource_diff(root, &rel, old, &ws.registry.resources());
                    if let Some(summary) = resource_summary.as_ref().filter(|_| !emit_json) {
                        println!("{summary}");
                    }
                }
                let current = current.as_ref().map_err(Clone::clone)?;
                let after = current.as_deref().unwrap_or_default();
                let bytes = if let Some(digest) = old {
                    if digest.len() != 128 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(format!("Invalid base hash for {rel}"));
                    }
                    let cache = root.join(".ket-lens/base").join(digest);
                    if cache.is_file() {
                        let bytes = read_bounded(&cache)?;
                        if hash(&bytes) != digest {
                            return Err("Base hash mismatch".into());
                        }
                        bytes
                    } else if let Some(node) = base.find_asset_by_path(&rel) {
                        let bytes = ws.review_asset_bytes(node)?;
                        if hash(&bytes) != digest {
                            return Err("Base hash mismatch".into());
                        }
                        bytes
                    } else {
                        if projection.is_none() {
                            let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
                            open_raw_lens(&ws.registry, &base, tmp.path(), &m.base_frontier)?;
                            projection = Some(tmp);
                        }
                        read_bounded(&projection.as_ref().unwrap().path().join(&rel))?
                    }
                } else {
                    vec![]
                };
                if ws.registry.allows_resource(&rel) {
                    resource_summary = ws.registry.resources().summarize_bytes(&rel, &bytes, after);
                    if let Some(summary) = resource_summary.as_ref().filter(|_| !emit_json) {
                        println!("{summary}");
                    }
                }
                let after = ket_lang::text_merge::validate(after)?;
                let before = ket_lang::text_merge::validate(&bytes)?;
                Ok(TextDiff::configure()
                    .timeout(std::time::Duration::from_millis(300))
                    .diff_lines(before, after)
                    .unified_diff()
                    .header(&format!("a/{rel}"), &format!("b/{rel}"))
                    .to_string())
            };
            match render() {
                Ok(rendered) if emit_json => unified_diff_text = Some(rendered),
                Ok(rendered) => print!("{rendered}"),
                Err(reason) => {
                    if !emit_json {
                        println!("Binary files differ or text unavailable: {reason}");
                    }
                    unavailable = Some(reason);
                }
            }
        }
        if emit_json {
            let mut item = json!({
                "path": rel,
                "status": change,
            });
            if m.has_preserved_for(&rel) {
                item["preservedBaseFrontier"] = json!(m.effective_file_base_frontier(&rel));
            }
            if diff {
                if let Some(summary) = resource_summary {
                    item["resourceSummary"] = json!(summary);
                }
                item["binary"] = json!(unavailable.is_some());
                if let Some(reason) = unavailable {
                    item["textUnavailable"] = json!(reason);
                }
                if let Some(d) = unified_diff_text {
                    item["unifiedDiff"] = json!(d);
                }
            }
            json_files.push(item);
        }
    }
    let summary_entries = summarize_entries(&base, &ops);
    if emit_json {
        let semantic_ops: Vec<Value> = summary_entries.into_iter().map(|(_, v)| v).collect();
        let causal_conflicts: Vec<CausalConflictDetail> = ws
            .repo
            .active_causal_conflicts
            .iter()
            .map(|c| CausalConflictDetail::from_conflict(c, &ws.repo.graph))
            .collect();
        if diff {
            let mut superpositions = Vec::new();
            for s in &ws.repo.active_superpositions {
                if target.is_none_or(|t| {
                    resolve::matches(s, t) || s.base.file_path.as_deref() == Some(t)
                }) {
                    superpositions.push(resolve::superposition_json(ws, s)?);
                }
            }
            let payload = json!({
                "frontier": ws.repo.frontier_id(),
                "workingBase": m.base_frontier,
                "files": json_files,
                "semanticOps": semantic_ops,
                "superpositions": superpositions,
                "causalConflicts": causal_conflicts,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
            );
            return Ok(());
        }
        let superpositions: Vec<SuperpositionDetail> = ws
            .repo
            .active_superpositions
            .iter()
            .map(SuperpositionDetail::from_node)
            .collect();
        let pending_patches: Vec<Value> = ws
            .repo
            .pending_patches
            .iter()
            .map(|p| {
                json!({
                    "id": p.id,
                    "author": p.author,
                    "intent": p.intent,
                    "baseFrontier": p.base_frontier,
                })
            })
            .collect();
        let finality: Vec<&ket_core::FinalityRecord> = ws
            .finality
            .records
            .values()
            .filter(|r| r.state != ket_core::FinalityState::Settled)
            .collect();
        let secrets_needing_rotation = ws
            .audit_secrets()
            .map_or_default(|a| a.needs_rotation);
        let clean = changed == 0
            && pending_patches.is_empty()
            && superpositions.is_empty()
            && causal_conflicts.is_empty();
        let mut payload = json!({
            "frontier": local_frontier,
            "workingBase": m.base_frontier,
            "clean": clean,
            "drift": drift,
            "remoteFreshness": remote_freshness,
            "advisoryLeases": ket_workspace::advisory::cached(&ws.store_root),
            "excisionWarning": excision_warning,
            "files": json_files,
            "semanticOps": semantic_ops,
            "preservedNodeBases": m.preserved_node_bases,
            "preservedFileBases": m.preserved_file_bases,
            "pendingPatches": pending_patches,
            "superpositions": superpositions,
            "causalConflicts": causal_conflicts,
            "finality": finality,
            "secretsNeedingRotation": secrets_needing_rotation,
        });
        let diag_opts = crate::cli_contract::diagnostic_options();
        if !diag_opts.is_disabled() {
            let (exp, diag) = crate::cli_contract::build_status_explanation_and_diagnostics(
                &payload,
                "standalone",
                0.0,
                None,
            );
            crate::cli_contract::attach_json_diagnostics_and_explanation(
                &mut payload,
                exp.as_ref(),
                diag.as_ref(),
            );
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    if !diff && !quiet {
        for lease in ket_workspace::advisory::cached(&ws.store_root) {
            println!(
                "Advisory lease {} by {} until {} UTC (Unix)",
                lease.path, lease.holder, lease.expires_at
            );
        }
    }
    if !quiet {
        for (line, _) in &summary_entries {
            println!("{line}");
        }
    }
    if changed == 0 && target.is_none() && !quiet {
        println!("Working tree clean");
    }
    for p in &ws.repo.pending_patches {
        if !quiet {
            println!("Pending {} by {}: {}", p.id, p.author, p.intent);
        }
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
            if let Some(state) = &s.resolution {
                println!("{state}");
            }
            resolve::display_with_format(ws, s, diff, effective_format)?;
        }
    }
    for rec in ws.finality.records.values() {
        match rec.state {
            ket_core::FinalityState::Tentative => {
                if !quiet {
                    println!(
                        "Finality {} [tentative]{}",
                        rec.patch_id,
                        rec.reason
                            .as_deref()
                            .map_or_default(|r| format!(": {r}"))
                    );
                }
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
                if !quiet {
                    if let Some(ref reason) = rec.reason {
                        println!("Finality {} [excised]: {reason}", rec.patch_id);
                    }
                }
            }
            ket_core::FinalityState::Settled => {}
        }
    }
    let blocked_landings = ws.load_blocked_landings();
    if !blocked_landings.is_empty() {
        for rec in &blocked_landings {
            if rec.counterexamples.is_empty() {
                continue;
            }
            println!(
                "Blocked landing {} (not published): {}",
                rec.patch_id, rec.reason
            );
            for ce in &rec.counterexamples {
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
    }
    if let Ok(audit) = ws.audit_secrets() {
        for item in &audit.needs_rotation {
            println!(
                "Secret {} ({} / {}) [{}]: {}",
                item.key_name, item.scope_id, item.env_name, item.status, item.reason
            );
        }
    }
    if !diff && !quiet {
        if !ws.repo.active_superpositions.is_empty() {
            println!(
                "Next: run `ket diff` to inspect variants, then `ket resolve <target> --from-lens` or `--take <N>`."
            );
        } else if changed > 0 && drift.drifted {
            println!(
                "Next: run `ket diff` to inspect changes, `ket check` to preview reconciliation against {local_frontier}, `ket sync` to update clean files while preserving local edits, or `ket land -m \"<summary>\"` to land."
            );
        } else if changed > 0 {
            println!(
                "Next: run `ket diff` to inspect changes, `ket check` to verify, or `ket land -m \"<summary>\"` to land."
            );
        } else if drift.incoming_changes_available {
            println!(
                "Next: run `ket sync` to update working files to {local_frontier}."
            );
        } else if remote_freshness.as_ref().is_some_and(|rf| {
            matches!(
                rf.state,
                RemoteFreshnessState::Behind | RemoteFreshnessState::Diverged
            )
        }) {
            println!("Next: run `ket sync` to reconcile known remote changes.");
        }
    }
    let diag_opts = crate::cli_contract::diagnostic_options();
    if !diff && !diag_opts.is_disabled() {
        let superpositions: Vec<SuperpositionDetail> = ws
            .repo
            .active_superpositions
            .iter()
            .map(SuperpositionDetail::from_node)
            .collect();
        let clean = changed == 0
            && ws.repo.pending_patches.is_empty()
            && superpositions.is_empty()
            && ws.repo.active_causal_conflicts.is_empty();
        let semantic_ops: Vec<Value> = summary_entries.into_iter().map(|(_, v)| v).collect();
        let status_snap = json!({
            "frontier": local_frontier,
            "workingBase": m.base_frontier,
            "clean": clean,
            "drift": drift,
            "remoteFreshness": remote_freshness,
            "files": json_files,
            "semanticOps": semantic_ops,
            "pendingPatches": ws.repo.pending_patches.len(),
            "superpositions": superpositions,
            "causalConflicts": Vec::<Value>::new(),
        });
        let (exp, diag) = crate::cli_contract::build_status_explanation_and_diagnostics(
            &status_snap,
            "standalone",
            0.0,
            None,
        );
        if let Some(ref exp) = exp {
            crate::cli_contract::emit_human_explanation(exp, false);
        }
        if let Some(ref diag) = diag {
            crate::cli_contract::emit_human_diagnostics(diag);
        }
    }
    Ok(())
}
