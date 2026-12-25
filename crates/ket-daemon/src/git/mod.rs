//! Bidirectional Git bridge. A cursor stores the Git-only graph, independent of local edits.
mod reconcile;
mod transport;

use crate::KetWorkspaceServer;
use ket_core::{GraphOp, SemanticGraph};
use ket_crypto::ActorKeyPair;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use transport::Git;

type Result<T> = std::result::Result<T, String>;

fn io(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn check_path(path: &str) -> Result<()> {
    if path.contains(['\\', ':'])
        || path.split('/').any(|part| {
            matches!(part, "" | "." | "..")
                || [".git", ".ket", ".ket-lens"]
                    .iter()
                    .any(|s| part.trim_end_matches([' ', '.']).eq_ignore_ascii_case(s))
        })
    {
        return Err(format!("unsafe or reserved Git path {path}"));
    }
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
struct Cursor {
    sha: String,
    frontier: String,
    graph: SemanticGraph,
}

impl Cursor {
    fn path(ws: &KetWorkspaceServer, dir: &Path) -> Result<PathBuf> {
        let name = hex::encode(Sha384::digest(
            dir.canonicalize()
                .map_err(io)?
                .as_os_str()
                .as_encoded_bytes(),
        ));
        Ok(ws.store_root.join(".ket").join(format!("git-{name}.json")))
    }

    fn read(ws: &KetWorkspaceServer, dir: &Path) -> Result<Self> {
        let path = Self::path(ws, dir)?;
        if !path.try_exists().map_err(io)? {
            return Ok(Self {
                sha: String::new(),
                frontier: "F0".into(),
                graph: ws.genesis_graph.clone(),
            });
        }
        let cursor: Self = serde_json::from_slice(&fs::read(path).map_err(io)?).map_err(io)?;
        if !matches!(cursor.sha.len(), 40 | 64)
            || !cursor.sha.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("invalid Git cursor".into());
        }
        Ok(cursor)
    }

    fn save(&self, ws: &KetWorkspaceServer, dir: &Path) -> Result<()> {
        let path = Self::path(ws, dir)?;
        let file = tempfile::NamedTempFile::new_in(path.parent().unwrap()).map_err(io)?;
        serde_json::to_writer(file.as_file(), self).map_err(io)?;
        file.persist(path).map_err(io)?;
        Ok(())
    }
}

fn integrity(ws: &KetWorkspaceServer) -> Result<()> {
    let report = ws.log.verify_integrity(Some(&ws.keys));
    if !report.ok {
        return Err(report.errors.join("\n"));
    }
    if !ws.repo.pending_patches.is_empty() {
        return Err(format!(
            "resolve pending Ket patches before Git sync: {:?}",
            ws.repo
                .pending_patches
                .iter()
                .map(|p| &p.id)
                .collect::<Vec<_>>()
        ));
    }
    Ok(())
}

fn verify(ws: &KetWorkspaceServer) -> Result<()> {
    integrity(ws)?;
    let result = ws.verify_graph(&ws.repo.graph, &ws.repo.registered_witnesses);
    if !result.ok {
        return Err(format!(
            "Frontier verification failed: {:?}",
            result.type_errors
        ));
    }
    Ok(())
}

fn project(ws: &KetWorkspaceServer, graph: &SemanticGraph) -> Result<BTreeMap<String, Vec<u8>>> {
    let dir = tempfile::tempdir().map_err(io)?;
    let mut files = BTreeMap::new();
    for node in graph.nodes.values() {
        if let Some(path) = &node.file_path {
            check_path(path)?;
        } else {
            check_path(&node.module)?;
        }
    }
    for file in ws.registry.export_polyglot_graph(graph, dir.path())? {
        let path = Path::new(&file);
        let rel = path
            .strip_prefix(dir.path())
            .map_err(io)?
            .to_str()
            .ok_or("invalid projection path")?
            .replace('\\', "/");
        check_path(&rel)?;
        files.insert(rel, fs::read(path).map_err(io)?);
    }
    Ok(files)
}

fn provenance(ws: &KetWorkspaceServer) -> String {
    format!(
        "ket frontier {}\n\nKet-Root: {}\nKet-Log-Tip: {}",
        ws.repo.frontier_id(),
        ws.repo.graph.merkle_root_hex(),
        ws.log.tip_hash()
    )
}

fn save_export(ws: &KetWorkspaceServer, git: &Git<'_>, sha: &str) -> Result<()> {
    Cursor {
        sha: sha.to_string(),
        frontier: ws.repo.frontier_id(),
        graph: ws.repo.graph.clone(),
    }
    .save(ws, git.0)
}

/// Preserve the original export API and populate the checkout by fast-forward only.
pub(crate) fn export(ws: &KetWorkspaceServer, dir: &Path) -> Result<(String, usize, bool)> {
    verify(ws)?;
    fs::create_dir_all(dir).map_err(io)?;
    let git = Git(dir);
    if !dir.join(".git").exists() {
        git.run(&["init"])?;
    }
    if !git
        .run(&["status", "--porcelain", "--untracked-files=no"])?
        .is_empty()
    {
        return Err("Git index or tracked files are dirty".into());
    }
    let parent = git.run(&["rev-parse", "--verify", "HEAD"]).ok();
    let mut modes = BTreeMap::new();
    let cursor = Cursor::read(ws, dir)?;
    if let Some(sha) = &parent {
        if !cursor.sha.is_empty() && *sha != cursor.sha {
            return Err("Git HEAD moved; import before exporting".into());
        }
        modes = git.checkout(sha)?.modes;
    }
    let files = project(ws, &ws.repo.graph)?;
    let count = files.len();
    let mut changes: BTreeMap<_, _> = files
        .into_iter()
        .map(|(path, data)| (path, Some(data)))
        .collect();
    if !cursor.sha.is_empty() {
        for path in project(ws, &cursor.graph)?.into_keys() {
            changes.entry(path).or_insert(None);
        }
    }
    let sha = git.commit(parent.as_deref(), &modes, &changes, &provenance(ws))?;
    if parent.as_ref() != Some(&sha) {
        git.run(&["merge", "--ff-only", &sha])?;
    }
    save_export(ws, &git, &sha)?;
    Ok((sha, count, true))
}

fn reconcile_commit(ws: &mut KetWorkspaceServer, git: &Git<'_>, sha: String) -> Result<Cursor> {
    integrity(ws)?;
    let cursor = Cursor::read(ws, git.0)?;
    if cursor.sha == sha {
        return Ok(cursor);
    }
    if !cursor.sha.is_empty() {
        git.run(&["merge-base", "--is-ancestor", &cursor.sha, &sha])
            .map_err(|_| {
                format!(
                    "Git history diverged from {}; refusing to reset the import base",
                    cursor.sha
                )
            })?;
    }
    let checkout = git.checkout(&sha)?;
    let raw = ws.registry.ingest_polyglot_repo(checkout.dir.path())?.graph;
    let reserved = ws
        .log
        .entries
        .iter()
        .flat_map(|e| e.patch.mutates.iter())
        .filter_map(|op| match op {
            GraphOp::RemoveNode { node_id } => Some(node_id.clone()),
            _ => None,
        })
        .collect();
    let graph = reconcile::align(&cursor.graph, &raw, &reserved);
    let mut delta = reconcile::delta(&cursor.graph, &ws.repo.graph, &graph)?;
    let intent = format!(
        "git-import {sha} from {} @ {}",
        if cursor.sha.is_empty() {
            "genesis"
        } else {
            &cursor.sha
        },
        cursor.frontier
    );
    delta.conflicts.retain(|op| {
        !ws.log
            .entries
            .iter()
            .any(|e| e.patch.intent == intent && e.patch.mutates.contains(op))
    });
    if !delta.clean.is_empty() || !delta.conflicts.is_empty() {
        let signer: ActorKeyPair = serde_json::from_slice(
            &fs::read(ws.store_root.join(".ket/human-key.json"))
                .map_err(|e| format!("Git import requires a local signer (ket init): {e}"))?,
        )
        .map_err(io)?;
        let frontier = ws.repo.frontier_id();
        let mut heads: BTreeSet<_> = ws.repo.dag.parents_by_patch.keys().cloned().collect();
        for parents in ws.repo.dag.parents_by_patch.values() {
            for parent in parents {
                heads.remove(parent);
            }
        }
        ws.repo
            .frontier_tips
            .insert(frontier.clone(), heads.into_iter().collect());
        if !delta.clean.is_empty()
            && ws
                .land_ops_patch_with_signer(
                    &signer.actor_id,
                    &intent,
                    frontier,
                    vec![],
                    delta.clean,
                    Some(&signer),
                )?
                .is_none()
        {
            ws.persist_all()?;
            return Err(format!(
                "Git import held by solver or verification at {sha}"
            ));
        }
        if !delta.conflicts.is_empty() {
            let base = format!(
                "git:{}",
                if cursor.sha.is_empty() {
                    "genesis"
                } else {
                    &cursor.sha
                }
            );
            ws.repo
                .frontier_snapshots
                .insert(base.clone(), cursor.graph);
            let mut ids = Vec::new();
            for op in delta.conflicts {
                ids.push(op.target_node_id().to_string());
                ws.land_ops_patch_with_signer(
                    &signer.actor_id,
                    &intent,
                    base.clone(),
                    vec![],
                    vec![op],
                    Some(&signer),
                )?;
            }
            ws.persist_all()?;
            return Err(format!(
                "Git import held as Ket superpositions at {sha}: {}",
                ids.join(", ")
            ));
        }
    }
    ws.persist_all()?;
    let next = Cursor {
        sha,
        frontier: ws.repo.frontier_id(),
        graph,
    };
    next.save(ws, git.0)?;
    Ok(next)
}

/// Import the local branch (or HEAD) or fetch a named remote branch first.
pub fn import(
    ws: &mut KetWorkspaceServer,
    dir: &Path,
    remote: Option<&str>,
    branch: &str,
) -> Result<String> {
    let git = Git(dir);
    let tip = git.tip(remote, branch)?;
    Ok(reconcile_commit(ws, &git, tip)?.sha)
}

/// Fetch, reconcile, verify, then push a direct descendant of the fetched tip.
/// A racing remote update fails the push, leaving the import cursor safe for retry.
pub fn sync(ws: &mut KetWorkspaceServer, dir: &Path, remote: &str, branch: &str) -> Result<String> {
    let git = Git(dir);
    let tip = git.tip(Some(remote), branch)?;
    let base = reconcile_commit(ws, &git, tip)?;
    verify(ws)?;
    let before = project(ws, &base.graph)?;
    let mut after = project(ws, &ws.repo.graph)?;
    let mut changes = BTreeMap::new();
    for (path, data) in before {
        let next = after.remove(&path);
        if next.as_ref() != Some(&data) {
            changes.insert(path, next);
        }
    }
    if changes.is_empty() && after.is_empty() {
        return Ok(base.sha);
    }
    let checkout = git.checkout(&base.sha)?;
    for (path, contents) in after {
        if checkout.modes.contains_key(&path) {
            return Err(format!(
                "new Ket file would overwrite unmodeled Git file {path}"
            ));
        }
        changes.insert(path, Some(contents));
    }
    let sha = git.commit(Some(&base.sha), &checkout.modes, &changes, &provenance(ws))?;
    if sha != base.sha {
        git.run(&["push", "--", remote, &format!("{sha}:refs/heads/{branch}")])?;
        save_export(ws, &git, &sha)?;
    }
    Ok(sha)
}
