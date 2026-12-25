use super::{history, resolve};
use ket_core::{GraphOp, SemanticGraph};
use ket_daemon::{open_human_lens, KetWorkspaceServer, LocalLensManifest};
use ket_lang::LanguageBindRequest;
use sha2::{Digest, Sha512};
use similar::TextDiff;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

const MANIFEST: &str = ".ket-lens/manifest.json";

fn manifest(dir: &Path) -> Result<LocalLensManifest, String> {
    if dir.join(".ket-lens").is_symlink() {
        return Err("Refusing to follow a .ket-lens symlink".into());
    }
    let bytes =
        fs::read(dir.join(MANIFEST)).map_err(|e| format!("Cannot read lens manifest: {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}

fn language(path: &str) -> Option<&'static str> {
    match Path::new(path).extension()?.to_str()? {
        "ts" | "tsx" => Some("ts"),
        "py" => Some("py"),
        "rs" => Some("rs"),
        "svelte" => Some("svelte"),
        _ => None,
    }
}

fn sources(root: &Path, dir: &Path, files: &mut BTreeSet<String>) -> Result<(), String> {
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let kind = entry.file_type().map_err(|e| e.to_string())?;
        if kind.is_dir() {
            if !matches!(
                entry.file_name().to_str(),
                Some(
                    ".ket"
                        | ".ket-lens"
                        | ".git"
                        | "node_modules"
                        | "target"
                        | ".next"
                        | ".svelte-kit"
                        | "dist"
                        | "__pycache__"
                        | ".venv"
                )
            ) {
                sources(root, &path, files)?;
            }
        } else if kind.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if language(&rel).is_some() {
                files.insert(rel);
            }
        }
    }
    Ok(())
}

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
        use std::io::Write;
        fs::File::create_new(path)
            .and_then(|mut f| f.write_all(bytes))
            .map_err(|e| e.to_string())?;
    }
    Ok(digest)
}

fn save(dir: &Path, m: &LocalLensManifest) -> Result<(), String> {
    let lens = dir.join(".ket-lens");
    if lens.is_symlink() {
        return Err("Refusing to follow a .ket-lens symlink".into());
    }
    fs::create_dir_all(&lens).map_err(|e| e.to_string())?;
    let file = tempfile::NamedTempFile::new_in(lens).map_err(|e| e.to_string())?;
    serde_json::to_writer_pretty(&file, m).map_err(|e| e.to_string())?;
    file.persist(dir.join(MANIFEST))
        .map_err(|e| e.to_string())?;
    Ok(())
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

// Generate node metadata in isolation. The source may differ from a projection
// in trivia, import order or line endings and must never be rewritten at init.
pub(crate) fn initialize(ws: &KetWorkspaceServer) -> Result<(), String> {
    let dir = &ws.source_dir;
    let mut m = projected(ws)?;
    for rel in std::mem::take(&mut m.file_hashes).into_keys() {
        if dir.join(&rel).is_file() {
            let bytes = fs::read(dir.join(&rel)).map_err(|e| e.to_string())?;
            m.file_hashes.insert(rel, remember(dir, &bytes)?);
        }
    }
    save(dir, &m)
}

pub(crate) fn prepare_land(ws: &mut KetWorkspaceServer, dir: &Path) -> Result<(), String> {
    ensure_lens(ws, dir)?;
    let base = manifest(dir)?.base_frontier;
    if base != ws.repo.frontier_id() {
        let graph = history::graph_at(ws, &base)?;
        ws.repo.frontier_snapshots.insert(base, graph);
    }
    Ok(())
}

// Workspaces initialized with older versions may have no in-place lens yet.
// Use the stored frontier as the baseline so edits on disk remain visible.
pub(crate) fn ensure_lens(ws: &KetWorkspaceServer, dir: &Path) -> Result<(), String> {
    if dir == ws.source_dir && !dir.join(MANIFEST).exists() {
        save(dir, &projected(ws)?)?;
    }
    Ok(())
}

pub(crate) fn after_land(
    ws: &KetWorkspaceServer,
    dir: &Path,
    base: &str,
    patches: &[String],
    files: &[String],
) -> Result<(), String> {
    if files.is_empty() {
        return Ok(());
    }
    let mut m = manifest(dir)?;
    // Older lens implementations leave the manifest unchanged. Advance only
    // files known to have landed, never unrelated dirty or incoming files.
    let refresh =
        m.base_frontier == base && base != ws.repo.frontier_id() && files.len() == patches.len();
    if refresh {
        let fresh = projected(ws)?;
        for rel in files {
            m.base_file_nodes.remove(rel);
            if let Some(nodes) = fresh.base_file_nodes.get(rel) {
                m.base_file_nodes.insert(rel.clone(), nodes.clone());
            }
            m.file_hashes.remove(rel);
        }
        m.base_frontier = ws.repo.frontier_id();
    }
    for rel in files {
        if dir.join(rel).is_file() {
            let bytes = fs::read(dir.join(rel)).map_err(|e| e.to_string())?;
            if refresh || m.file_hashes.get(rel) == Some(&hash(&bytes)) {
                m.file_hashes.insert(rel.clone(), remember(dir, &bytes)?);
            }
        }
    }
    if refresh {
        save(dir, &m)?;
    }
    if patches.len() < files.len() && !ws.repo.pending_patches.is_empty() {
        return Err("Some edits remain pending. Run 'ket status' to inspect them".into());
    }
    Ok(())
}

fn file_ops(
    ws: &KetWorkspaceServer,
    base: &SemanticGraph,
    m: &LocalLensManifest,
    rel: &str,
    text: Option<&str>,
) -> Result<Vec<GraphOp>, String> {
    let mut missing: BTreeSet<_> = m
        .base_file_nodes
        .get(rel)
        .into_iter()
        .flat_map(BTreeMap::keys)
        .cloned()
        .collect();
    let mut ops = vec![];
    if let (Some(code), Some(lang)) = (text, language(rel)) {
        let module = rel.rsplit_once('.').unwrap().0.replace('/', "__");
        let bound = ws.registry.get_adapter(lang)?.bind_edit(
            base,
            &LanguageBindRequest {
                module,
                code: code.to_owned(),
                target_node_id: None,
                behavior_tags: vec![],
            },
        )?;
        for op in bound.ops {
            missing.remove(op.target_node_id());
            if let GraphOp::MutateBody {
                node_id,
                new_body,
                new_edges,
            } = &op
            {
                if base.get_node(node_id).is_some_and(|n| {
                    n.body.split_whitespace().eq(new_body.split_whitespace())
                        && n.edges == *new_edges
                }) {
                    continue;
                }
            }
            ops.push(op);
        }
    }
    ops.extend(
        missing
            .into_iter()
            .map(|node_id| GraphOp::RemoveNode { node_id }),
    );
    Ok(ops)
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
                        && old.body.split_whitespace().eq(node.body.split_whitespace())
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
        manifest(root)?
    } else {
        projected(ws)?
    };
    let base = match history::graph_at(ws, &m.base_frontier) {
        Ok(graph) => graph,
        Err(_) if !ws.excised_patch_ids.is_empty() => {
            println!("Working base predates excision. Run 'ket sync' to refresh it.");
            ws.repo.graph.clone()
        }
        Err(e) => return Err(e),
    };
    println!(
        "Frontier {}  working base {}",
        ws.repo.frontier_id(),
        m.base_frontier
    );
    let mut files: BTreeSet<_> = m.file_hashes.keys().cloned().collect();
    sources(root, root, &mut files)?;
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
    for rel in files {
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
        let current = match fs::read(root.join(&rel)) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("{rel}: {e}")),
        };
        let old = m.file_hashes.get(&rel);
        if current.as_deref().map(hash).as_ref() == old {
            continue;
        }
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
        if let Ok(code) = text {
            ops.extend(file_ops(ws, &base, &m, &rel, code)?);
        }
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
                        ws.registry.export_polyglot_graph(&base, tmp.path())?;
                        projection = Some(tmp);
                    }
                    fs::read(projection.as_ref().unwrap().path().join(&rel))
                        .map_err(|e| format!("{rel}: {e}"))?
                }
            } else {
                vec![]
            };
            if let (Ok(before), Ok(after)) = (std::str::from_utf8(&bytes), text) {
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
    Ok(())
}
