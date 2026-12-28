use super::KetWorkspaceServer;
use ket_core::{FrontierId, NodeId, NodeKind, SemanticGraph};
use ket_lang::LanguageRegistry;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

mod land;
mod merge;

use ket_lang::{asset_bytes, project_files, ProjectIgnores};
pub use land::{land_human_lens, land_human_lens_with_daemon};

type Hashes = BTreeMap<String, String>;
type Files = BTreeMap<String, Vec<u8>>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalLensManifest {
    pub base_frontier: FrontierId,
    pub file_hashes: Hashes,
    #[serde(default)]
    pub base_file_nodes: BTreeMap<String, BTreeMap<NodeId, String>>,
    /// Hashes of rendered declarations, including their original whitespace and names.
    #[serde(default)]
    pub base_declarations: BTreeMap<String, Hashes>,
}

fn digest(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(Sha512::digest(bytes))
}

fn language(rel: &str) -> Option<&'static str> {
    if rel.ends_with(".d.ts")
        || Path::new(rel)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("pyi"))
        || ket_lang::suites::standalone_test(rel)
    {
        return None;
    }
    match Path::new(rel)
        .extension()?
        .to_str()?
        .to_ascii_lowercase()
        .as_str()
    {
        "ts" | "tsx" => Some("ts"),
        "rs" => Some("rs"),
        "py" => Some("py"),
        "svelte" => Some("svelte"),
        _ => None,
    }
}

fn read_file(work_dir: &Path, rel: &str) -> Result<Option<Vec<u8>>, String> {
    let path = ket_lang::resolve_output_file(work_dir, rel)?;
    match fs::read(&path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn write_file(work_dir: &Path, rel: &str, bytes: &[u8]) -> Result<(), String> {
    ket_lang::write_output_file(work_dir, rel, bytes)?;
    Ok(())
}

fn remove_file(work_dir: &Path, rel: &str) -> Result<(), String> {
    let path = ket_lang::resolve_output_file(work_dir, rel)?;
    ket_lang::verify_canonical_parent_within_root(work_dir, &path)?;
    fs::remove_file(&path).map_err(|e| format!("{}: {e}", path.display()))
}

impl LocalLensManifest {
    pub fn load(root: &Path) -> Result<Self, String> {
        if root.join(".ket-lens").is_symlink() {
            return Err("Refusing to read through a .ket-lens symlink".into());
        }
        ket_crypto::schema::read(&root.join(".ket-lens/manifest.json"))
    }

    pub fn save(&self, root: &Path) -> Result<(), String> {
        let dir = root.join(".ket-lens");
        if dir.is_symlink() {
            return Err("Refusing to write through a .ket-lens symlink".into());
        }
        let path = dir.join("manifest.json");
        if path.try_exists().map_err(|e| e.to_string())? {
            ket_crypto::schema::current(&fs::read(&path).map_err(|e| e.to_string())?)
                .map_err(|e| format!("{}: {e}", path.display()))?;
        }
        crate::write_atomic(
            &path,
            ket_crypto::schema::encode(self)?.as_bytes(),
        )
    }

    pub fn changes(&self, root: &Path) -> Result<BTreeMap<String, Option<Vec<u8>>>, String> {
        let mut paths: BTreeSet<_> = self.file_hashes.keys().cloned().collect();
        for path in project_files(root)? {
            let relative = path.strip_prefix(root).map_err(|e| e.to_string())?;
            paths.insert(
                relative
                    .to_str()
                    .ok_or("Non-UTF-8 lens path")?
                    .replace('\\', "/"),
            );
        }
        let mut changes = BTreeMap::new();
        let mut ignores = ProjectIgnores::new(root);
        for rel in paths {
            ket_core::validate_relative_path(&rel)
                .map_err(|e| format!("Unsafe lens path {rel}: {e}"))?;
            if ignores.ignored(Path::new(&rel), false)? {
                continue;
            }
            let bytes = read_file(root, &rel)?;
            if bytes.as_ref().map(digest).as_ref() != self.file_hashes.get(&rel) {
                changes.insert(rel, bytes);
            }
        }
        Ok(changes)
    }
}

/// Return the current baseline and byte hashes of local edits, with None for deletions.
pub fn human_lens_status(
    work_dir: &Path,
) -> Result<(FrontierId, BTreeMap<String, Option<String>>), String> {
    let manifest = LocalLensManifest::load(work_dir)?;
    let dirty = manifest
        .changes(work_dir)?
        .into_iter()
        .map(|(rel, bytes)| (rel, bytes.map(digest)))
        .collect();
    Ok((manifest.base_frontier, dirty))
}

fn project(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    work_dir: &Path,
    frontier: &str,
) -> Result<(LocalLensManifest, Files), String> {
    let mut manifest = LocalLensManifest {
        base_frontier: frontier.to_string(),
        file_hashes: Hashes::new(),
        base_file_nodes: BTreeMap::new(),
        base_declarations: BTreeMap::new(),
    };
    let mut files = Files::new();
    let mut ignores = ProjectIgnores::new(work_dir);
    let mut languages = BTreeSet::new();
    for node in graph.nodes.values() {
        if node.kind == NodeKind::Asset {
            let rel = node.file_path.as_ref().unwrap_or(&node.name);
            ket_core::validate_relative_path(rel)
                .map_err(|e| format!("Unsafe lens path {rel}: {e}"))?;
            if ignores.ignored(Path::new(rel), false)? {
                continue;
            }
            manifest
                .base_file_nodes
                .entry(rel.clone())
                .or_default()
                .insert(node.id.clone(), digest(&node.body));
            files.insert(rel.clone(), asset_bytes(node)?);
        } else if !node.kind.is_polyglot_resource()
            && !node.kind.is_secret()
            && !node.is_opaque_scope()
        {
            languages.insert(node.language.as_str());
        }
    }
    for lang in languages {
        for module in registry.get_adapter(lang)?.project(graph)? {
            let rel = module.file_path.unwrap_or(module.file_name);
            ket_core::validate_relative_path(&rel)
                .map_err(|e| format!("Unsafe lens path {rel}: {e}"))?;
            if ignores.ignored(Path::new(&rel), false)? {
                continue;
            }
            let nodes = graph
                .get_nodes_by_module(&module.module_name)
                .into_iter()
                .filter(|node| {
                    node.language == lang
                        && !node.kind.is_polyglot_resource()
                        && !node.kind.is_secret()
                        && !node.is_opaque_scope()
                })
                .map(|node| (node.id.clone(), digest(&node.body)))
                .collect();
            manifest.base_file_nodes.insert(rel.clone(), nodes);
            if let Some(hashes) = merge::hashes(registry, lang, &module.code) {
                manifest.base_declarations.insert(rel.clone(), hashes);
            }
            if files
                .insert(rel.clone(), module.code.into_bytes())
                .is_some()
            {
                return Err(format!("Conflicting projections for {rel}"));
            }
        }
    }
    if let Some(redacted_env) = ket_lang::render_redacted_env_projection(graph) {
        if !files.contains_key(".env.example") && !ignores.ignored(Path::new(".env.example"), false)? {
            files.insert(".env.example".to_string(), redacted_env.into_bytes());
        }
    }
    manifest.file_hashes = files
        .iter()
        .map(|(rel, bytes)| (rel.clone(), digest(bytes)))
        .collect();
    Ok((manifest, files))
}

/// Open a safe schema-only lens for an unauthorized or agent session.
///
/// Projects `.env.example` and `.env` with non-secret defaults + `<REDACTED:scope>` placeholders
/// and never writes decrypted secret values to disk.
pub fn open_agent_lens(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    work_dir: &Path,
    frontier: &str,
) -> Result<LocalLensManifest, String> {
    if work_dir
        .join(".ket-lens/manifest.json")
        .try_exists()
        .map_err(|e| e.to_string())?
    {
        LocalLensManifest::load(work_dir)?;
    }
    let (mut manifest, mut files) = project(registry, graph, work_dir, frontier)?;
    if let Some(redacted_env) = ket_lang::render_redacted_env_projection(graph) {
        let bytes = redacted_env.into_bytes();
        files.insert(".env.example".to_string(), bytes.clone());
        files.insert(".env".to_string(), bytes);
        manifest.file_hashes = files
            .iter()
            .map(|(rel, b)| (rel.clone(), digest(b)))
            .collect();
    }
    for (rel, bytes) in files {
        write_file(work_dir, &rel, &bytes)?;
    }
    manifest.save(work_dir)?;
    Ok(manifest)
}

pub fn open_human_lens(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    work_dir: &Path,
    frontier: &str,
) -> Result<LocalLensManifest, String> {
    if work_dir.join(".ket-lens/manifest.json").try_exists().map_err(|e| e.to_string())? {
        LocalLensManifest::load(work_dir)?;
    }
    let (manifest, files) = project(registry, graph, work_dir, frontier)?;
    for (rel, bytes) in files {
        write_file(work_dir, &rel, &bytes)?;
    }
    manifest.save(work_dir)?;
    Ok(manifest)
}

/// Open a capability- and confidentiality-scoped lens for a principal.
///
/// - Authorized principals holding a scope's DEK (and allowed by `policy.allowed_secret_scopes`
///   and `policy.allowed_read_modules`) transparently receive decrypted source bodies.
/// - Unauthorized principals/agents receive compilable contract stubs (`.d.ts`, `.pyi`, Rust
///   `unimplemented!()` stubs) for `BodyOnly` and read-restricted modules, zero files for
///   `OpaqueScope` modules, and schema-only `<REDACTED:scope>` `.env.example` / `.env` files.
pub fn open_lens_for_actor(
    ws: &KetWorkspaceServer,
    work_dir: &Path,
    policy: &ket_crypto::CapabilityPolicy,
    enc_kp: Option<&ket_crypto::ActorEncryptionKeyPair>,
) -> Result<LocalLensManifest, String> {
    let view = ws.decrypt_graph_for_actor(policy, enc_kp)?;
    let frontier = ws.repo.frontier_id();
    if enc_kp.is_some() {
        open_human_lens(&ws.registry, &view.graph, work_dir, &frontier)
    } else {
        open_agent_lens(&ws.registry, &view.graph, work_dir, &frontier)
    }
}

pub fn sync_human_lens(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    work_dir: &Path,
    frontier: &str,
) -> Result<(Vec<String>, Vec<String>), String> {
    let old = LocalLensManifest::load(work_dir)?;
    reconcile(registry, graph, work_dir, frontier, &old, &Hashes::new())
}

fn reconcile(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    work_dir: &Path,
    frontier: &str,
    old: &LocalLensManifest,
    accepted: &Hashes,
) -> Result<(Vec<String>, Vec<String>), String> {
    let (mut next, files) = project(registry, graph, work_dir, frontier)?;
    let mut updated = Vec::new();
    let mut preserved = Vec::new();
    let paths: BTreeSet<_> = old.file_hashes.keys().chain(files.keys()).collect();
    let mut ignores = ProjectIgnores::new(work_dir);
    for rel in paths {
        ket_core::validate_relative_path(rel)
            .map_err(|e| format!("Unsafe lens path {rel}: {e}"))?;
        if ignores.ignored(Path::new(rel), false)? {
            continue;
        }
        let local = read_file(work_dir, rel)?;
        let remote = files.get(rel);
        if local.as_ref() == remote {
            continue;
        }
        let base = old.file_hashes.get(rel);
        let local_hash = local.as_ref().map(digest);
        if let (Some(hash), Some(local), Some(remote)) = (accepted.get(rel), &local, remote) {
            if local_hash.as_ref() == Some(hash)
                && local
                    .split(u8::is_ascii_whitespace)
                    .filter(|s| !s.is_empty())
                    .eq(remote
                        .split(u8::is_ascii_whitespace)
                        .filter(|s| !s.is_empty()))
            {
                next.file_hashes.insert(rel.clone(), hash.clone());
                continue;
            }
        }
        if local_hash.as_ref() == base {
            if let Some(bytes) = remote {
                write_file(work_dir, rel, bytes)?;
            } else {
                remove_file(work_dir, rel)?;
            }
            updated.push(rel.clone());
            continue;
        }
        preserved.push(rel.clone());
        if base == next.file_hashes.get(rel) {
            continue;
        }
        let (Some(local), Some(remote), Some(decls), Some(lang)) =
            (local, remote, old.base_declarations.get(rel), language(rel))
        else {
            continue;
        };
        if let Some(merged) = merge::three_way(registry, lang, decls, &local, remote) {
            if merged != local {
                write_file(work_dir, rel, &merged)?;
                updated.push(rel.clone());
            }
        }
    }
    next.save(work_dir)?;
    Ok((updated, preserved))
}
