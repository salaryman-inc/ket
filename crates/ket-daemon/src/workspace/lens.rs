use super::KetWorkspaceServer;
use ket_core::{BlobRef, FrontierId, NodeId, NodeKind, SemanticGraph};
use ket_lang::{
    asset_bytes, project_files, ChunkStore, LanguageRegistry, ProjectIgnores, StorageCodecRegistry,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::Path;

mod land;
mod merge;

pub use land::{land_human_lens, land_human_lens_with_daemon};

type Hashes = BTreeMap<String, String>;
type Files = BTreeMap<String, Vec<u8>>;
type BlobAssets = BTreeMap<String, (NodeId, BlobRef)>;

/// Controls how binary [`BlobRef`] assets are materialized in a human lens working directory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum LensMaterializationMode {
    /// Materialize all files, streaming binary assets directly from `ChunkStore` without RAM buffering.
    #[default]
    Eager,
    /// Materialize source/text files eagerly and leave binary [`BlobRef`] assets dehydrated
    /// until requested via [`hydrate_lens_asset`] or [`hydrate_lens_cone`].
    Lazy,
    /// Materialize source/text files plus only binary [`BlobRef`] assets matching the given
    /// verification dirty-cone `NodeId`s or explicit relative paths.
    Selective {
        #[serde(default)]
        hydrate_node_ids: BTreeSet<NodeId>,
        #[serde(default)]
        hydrate_paths: BTreeSet<String>,
    },
}

impl LensMaterializationMode {
    fn should_materialize(&self, node_id: &str, rel_path: &str) -> bool {
        match self {
            Self::Eager => true,
            Self::Lazy => false,
            Self::Selective {
                hydrate_node_ids,
                hydrate_paths,
            } => hydrate_node_ids.contains(node_id) || hydrate_paths.contains(rel_path),
        }
    }
}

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
    /// Binary [`BlobRef`] assets intentionally left unmaterialized in lazy/selective mode.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub lazy_assets: BTreeMap<String, BlobRef>,
}

pub(crate) fn digest(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(Sha512::digest(bytes))
}

pub(crate) fn file_sha512_streaming(work_dir: &Path, rel: &str) -> Result<Option<String>, String> {
    let path = ket_lang::resolve_output_file(work_dir, rel)?;
    let mut file = match File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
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
    Ok(Some(hex::encode(hasher.finalize())))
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

fn write_blob_file(
    work_dir: &Path,
    rel: &str,
    blob_ref: &BlobRef,
    chunk_store: &ChunkStore,
) -> Result<(), String> {
    let dest = ket_lang::output_path(work_dir, rel)?;
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    ket_lang::verify_canonical_parent_within_root(work_dir, &dest)?;
    chunk_store.write_blob_to_file(blob_ref, &dest, &StorageCodecRegistry::default())?;
    Ok(())
}

fn remove_file(work_dir: &Path, rel: &str) -> Result<(), String> {
    let path = ket_lang::resolve_output_file(work_dir, rel)?;
    ket_lang::verify_canonical_parent_within_root(work_dir, &path)?;
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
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
        crate::write_atomic(&path, ket_crypto::schema::encode(self)?.as_bytes())
    }

    /// Compute changed or deleted paths using bounded-memory streaming `SHA-512` hashing
    /// (ignoring unmaterialized lazy binary assets unless the user creates a file there).
    pub fn changed_paths(&self, root: &Path) -> Result<BTreeMap<String, Option<String>>, String> {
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
            let current_hash = file_sha512_streaming(root, &rel)?;
            if current_hash.is_none() && self.lazy_assets.contains_key(&rel) {
                continue;
            }
            if current_hash.as_ref() != self.file_hashes.get(&rel) {
                changes.insert(rel, current_hash);
            }
        }
        Ok(changes)
    }

    pub fn changes(&self, root: &Path) -> Result<BTreeMap<String, Option<Vec<u8>>>, String> {
        let mut changes = BTreeMap::new();
        for (rel, hash) in self.changed_paths(root)? {
            if hash.is_some() {
                changes.insert(rel.clone(), read_file(root, &rel)?);
            } else {
                changes.insert(rel, None);
            }
        }
        Ok(changes)
    }
}

/// Return the current baseline and streaming `SHA-512` byte hashes of local edits,
/// with `None` for deletions.
pub fn human_lens_status(
    work_dir: &Path,
) -> Result<(FrontierId, BTreeMap<String, Option<String>>), String> {
    let manifest = LocalLensManifest::load(work_dir)?;
    let dirty = manifest.changed_paths(work_dir)?;
    Ok((manifest.base_frontier, dirty))
}

fn project(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    work_dir: &Path,
    frontier: &str,
    mode: &LensMaterializationMode,
) -> Result<(LocalLensManifest, Files, BlobAssets), String> {
    let mut manifest = LocalLensManifest {
        base_frontier: frontier.to_string(),
        file_hashes: Hashes::new(),
        base_file_nodes: BTreeMap::new(),
        base_declarations: BTreeMap::new(),
        lazy_assets: BTreeMap::new(),
    };
    let mut files = Files::new();
    let mut blob_assets = BlobAssets::new();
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
            if let Some(ref blob_ref) = node.blob_ref {
                blob_ref.validate()?;
                manifest
                    .base_file_nodes
                    .entry(rel.clone())
                    .or_default()
                    .insert(node.id.clone(), blob_ref.sha512.clone());
                manifest
                    .file_hashes
                    .insert(rel.clone(), blob_ref.sha512.clone());
                if mode.should_materialize(&node.id, rel) {
                    blob_assets.insert(rel.clone(), (node.id.clone(), blob_ref.clone()));
                } else {
                    manifest.lazy_assets.insert(rel.clone(), blob_ref.clone());
                }
            } else {
                manifest
                    .base_file_nodes
                    .entry(rel.clone())
                    .or_default()
                    .insert(node.id.clone(), digest(&node.body));
                files.insert(rel.clone(), asset_bytes(node)?);
            }
        } else if !node.kind.is_polyglot_resource()
            && !node.kind.is_secret()
            && !node.is_opaque_scope()
            && !node.kind.is_resource_semantic()
        {
            languages.insert(node.language.as_str());
        }
    }
    let has_semantic_resources = graph.nodes.values().any(|n| n.kind.is_resource_semantic());
    if has_semantic_resources {
        let store = graph.store_root().map(ChunkStore::open_readonly);
        let codecs = StorageCodecRegistry::default();
        let res_reg = ket_lang::create_default_resource_registry();
        for proj in res_reg.project_semantic_resources(graph, store.as_ref(), &codecs)? {
            ket_core::validate_relative_path(&proj.file_path)
                .map_err(|e| format!("Unsafe lens path {}: {e}", proj.file_path))?;
            if ignores.ignored(Path::new(&proj.file_path), false)? {
                continue;
            }
            let nodes = graph
                .nodes
                .values()
                .filter(|n| {
                    n.kind.is_resource_semantic()
                        && n.file_path.as_deref() == Some(proj.file_path.as_str())
                })
                .map(|n| (n.id.clone(), digest(&n.body)))
                .collect();
            manifest
                .base_file_nodes
                .insert(proj.file_path.clone(), nodes);
            files.insert(proj.file_path, proj.bytes);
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
                        && !node.kind.is_resource_semantic()
                })
                .map(|node| (node.id.clone(), digest(&node.body)))
                .collect();
            manifest.base_file_nodes.insert(rel.clone(), nodes);
            if let Some(hashes) = merge::hashes(registry, lang, &module.code) {
                manifest.base_declarations.insert(rel.clone(), hashes);
            }
            if blob_assets.contains_key(&rel)
                || manifest.lazy_assets.contains_key(&rel)
                || files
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
    for (rel, bytes) in &files {
        manifest.file_hashes.insert(rel.clone(), digest(bytes));
    }
    Ok((manifest, files, blob_assets))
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
    let (mut manifest, mut files, blob_assets) = project(
        registry,
        graph,
        work_dir,
        frontier,
        &LensMaterializationMode::Eager,
    )?;
    if let Some(redacted_env) = ket_lang::render_redacted_env_projection(graph) {
        let bytes = redacted_env.into_bytes();
        files.insert(".env.example".to_string(), bytes.clone());
        files.insert(".env".to_string(), bytes);
        for (rel, b) in &files {
            manifest.file_hashes.insert(rel.clone(), digest(b));
        }
    }
    for (rel, bytes) in files {
        write_file(work_dir, &rel, &bytes)?;
    }
    if !blob_assets.is_empty() {
        let store_root = graph.store_root().ok_or_else(|| {
            "Cannot materialize BlobRef binary assets in lens without a graph store_root".to_string()
        })?;
        let chunk_store = ChunkStore::open_readonly(store_root);
        for (rel, (_, blob_ref)) in blob_assets {
            write_blob_file(work_dir, &rel, &blob_ref, &chunk_store)?;
        }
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
    open_human_lens_with_mode(
        registry,
        graph,
        work_dir,
        frontier,
        &LensMaterializationMode::Eager,
    )
}

/// Open a human lens working directory with explicit [`LensMaterializationMode`]
/// (`Eager`, `Lazy`, or `Selective` dirty-cone hydration).
pub fn open_human_lens_with_mode(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    work_dir: &Path,
    frontier: &str,
    mode: &LensMaterializationMode,
) -> Result<LocalLensManifest, String> {
    if work_dir
        .join(".ket-lens/manifest.json")
        .try_exists()
        .map_err(|e| e.to_string())?
    {
        LocalLensManifest::load(work_dir)?;
    }
    let (manifest, files, blob_assets) = project(registry, graph, work_dir, frontier, mode)?;
    for (rel, bytes) in files {
        write_file(work_dir, &rel, &bytes)?;
    }
    if !blob_assets.is_empty() {
        let store_root = graph.store_root().ok_or_else(|| {
            "Cannot materialize BlobRef binary assets in lens without a graph store_root".to_string()
        })?;
        let chunk_store = ChunkStore::open_readonly(store_root);
        for (rel, (_, blob_ref)) in blob_assets {
            write_blob_file(work_dir, &rel, &blob_ref, &chunk_store)?;
        }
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

/// Hydrate a single lazy binary [`BlobRef`] asset in `work_dir` on demand by streaming
/// directly from `store_root`'s chunk store.
pub fn hydrate_lens_asset(
    work_dir: &Path,
    store_root: &Path,
    rel_path: &str,
) -> Result<bool, String> {
    ket_core::validate_relative_path(rel_path)
        .map_err(|e| format!("Unsafe lens path {rel_path}: {e}"))?;
    let mut manifest = LocalLensManifest::load(work_dir)?;
    let Some(blob_ref) = manifest.lazy_assets.remove(rel_path) else {
        return Ok(false);
    };
    let chunk_store = ChunkStore::open_readonly(store_root);
    write_blob_file(work_dir, rel_path, &blob_ref, &chunk_store)?;
    manifest
        .file_hashes
        .insert(rel_path.to_string(), blob_ref.sha512);
    manifest.save(work_dir)?;
    Ok(true)
}

/// Selectively hydrate ONLY lazy binary [`BlobRef`] assets whose `NodeId`s fall within
/// `dirty_cone_node_ids`, returning the list of hydrated relative paths.
pub fn hydrate_lens_cone(
    graph: &SemanticGraph,
    work_dir: &Path,
    store_root: &Path,
    dirty_cone_node_ids: &BTreeSet<NodeId>,
) -> Result<Vec<String>, String> {
    let mut manifest = LocalLensManifest::load(work_dir)?;
    if manifest.lazy_assets.is_empty() {
        return Ok(Vec::new());
    }
    let chunk_store = ChunkStore::open_readonly(store_root);
    let mut hydrated = Vec::new();
    for id in dirty_cone_node_ids {
        let Some(node) = graph.get_node(id).filter(|n| n.kind == NodeKind::Asset) else {
            continue;
        };
        let rel = node.file_path.as_deref().unwrap_or(&node.name);
        if let Some(blob_ref) = manifest.lazy_assets.remove(rel) {
            write_blob_file(work_dir, rel, &blob_ref, &chunk_store)?;
            manifest
                .file_hashes
                .insert(rel.to_string(), blob_ref.sha512);
            hydrated.push(rel.to_string());
        }
    }
    if !hydrated.is_empty() {
        manifest.save(work_dir)?;
    }
    Ok(hydrated)
}

pub fn sync_human_lens(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    work_dir: &Path,
    frontier: &str,
) -> Result<(Vec<String>, Vec<String>), String> {
    let old = LocalLensManifest::load(work_dir)?;
    let mode = if old.lazy_assets.is_empty() {
        LensMaterializationMode::Eager
    } else {
        let mut hydrate_paths = BTreeSet::new();
        for rel in old.file_hashes.keys() {
            if !old.lazy_assets.contains_key(rel) {
                hydrate_paths.insert(rel.clone());
            }
        }
        LensMaterializationMode::Selective {
            hydrate_node_ids: BTreeSet::new(),
            hydrate_paths,
        }
    };
    reconcile(registry, graph, work_dir, frontier, &old, &Hashes::new(), &mode)
}

/// Sync a human lens working directory with an explicit [`LensMaterializationMode`].
pub fn sync_human_lens_with_mode(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    work_dir: &Path,
    frontier: &str,
    mode: &LensMaterializationMode,
) -> Result<(Vec<String>, Vec<String>), String> {
    let old = LocalLensManifest::load(work_dir)?;
    reconcile(registry, graph, work_dir, frontier, &old, &Hashes::new(), mode)
}

fn reconcile(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    work_dir: &Path,
    frontier: &str,
    old: &LocalLensManifest,
    accepted: &Hashes,
    mode: &LensMaterializationMode,
) -> Result<(Vec<String>, Vec<String>), String> {
    let (mut next, files, blob_assets) = project(registry, graph, work_dir, frontier, mode)?;
    let chunk_store = graph.store_root().map(ChunkStore::open_readonly);
    let mut updated = Vec::new();
    let mut preserved = Vec::new();
    let paths: BTreeSet<_> = old
        .file_hashes
        .keys()
        .chain(files.keys())
        .chain(blob_assets.keys())
        .chain(next.lazy_assets.keys())
        .collect();
    let mut ignores = ProjectIgnores::new(work_dir);
    for rel in paths {
        ket_core::validate_relative_path(rel)
            .map_err(|e| format!("Unsafe lens path {rel}: {e}"))?;
        if ignores.ignored(Path::new(rel), false)? {
            continue;
        }
        let local_hash = file_sha512_streaming(work_dir, rel)?;
        if let Some((_, blob_ref)) = blob_assets.get(rel) {
            if local_hash.as_deref() == Some(blob_ref.sha512.as_str()) {
                continue;
            }
            let base = old.file_hashes.get(rel);
            let was_lazy = old.lazy_assets.contains_key(rel) && local_hash.is_none();
            if was_lazy || local_hash.as_ref() == base {
                let cs = chunk_store.as_ref().ok_or_else(|| {
                    format!(
                        "Cannot materialize BlobRef asset '{rel}' without a graph store_root"
                    )
                })?;
                write_blob_file(work_dir, rel, blob_ref, cs)?;
                updated.push(rel.clone());
            } else {
                preserved.push(rel.clone());
            }
            continue;
        }
        if next.lazy_assets.contains_key(rel) {
            if local_hash.is_none() {
                continue;
            }
            let base = old.file_hashes.get(rel);
            if local_hash.as_ref() == base {
                remove_file(work_dir, rel)?;
                updated.push(rel.clone());
            } else {
                preserved.push(rel.clone());
            }
            continue;
        }
        let local = if local_hash.is_some() {
            read_file(work_dir, rel)?
        } else {
            None
        };
        let remote = files.get(rel);
        if local.as_ref() == remote {
            continue;
        }
        let base = old.file_hashes.get(rel);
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
        if local_hash.as_ref() == base || (local_hash.is_none() && old.lazy_assets.contains_key(rel))
        {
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
