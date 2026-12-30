//! Tracked recipe sidecars and verified, pointer-only generated resources.

use crate::{resource::ResourceRegistry, sha512_hex, ChunkStore, StorageCodecRegistry};
use ket_core::{BlobRef, Edge, EdgeKind, NodeId, NodeKind, SemanticGraph};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::Path;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::sync::Mutex;

const SUFFIX: &str = ".ket-derived";
const MAX_INPUT: usize = 64 << 20;
const MAX_DECLARATION: usize = 64 << 10;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Filter {
    recipe_id: String,
    tool_fingerprint: String,
    sources: Vec<String>,
    #[serde(default)]
    args: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Declaration {
    recipe: Filter,
    #[serde(default)]
    recipe_hash: String,
    #[serde(default)]
    source_hashes: Vec<String>,
    #[serde(default)]
    output_hash: String,
}

/// A declaration resolved against this Frontier's stable resource identities.
#[derive(Debug)]
pub struct DerivedFrom {
    pub source_node_ids: BTreeSet<NodeId>,
    pub recipe_id: String,
    pub recipe_hash: String,
    pub tool_fingerprint: String,
    pub output_blob_ref: Option<BlobRef>,
}

fn parse(bytes: &[u8], output: &str) -> Result<Declaration, String> {
    if bytes.len() > MAX_DECLARATION || output.is_empty() || output.ends_with(SUFFIX) {
        return Err("invalid DerivedFrom declaration".into());
    }
    let d: Declaration = serde_json::from_slice(bytes)
        .map_err(|e| format!("invalid DerivedFrom for {output}: {e}"))?;
    let r = &d.recipe;
    crate::validate_sha512_hex(&r.tool_fingerprint)?;
    if r.recipe_id.trim().is_empty()
        || r.sources.is_empty()
        || r.sources.len() > 64
        || r.args.len() > 64
    {
        return Err("invalid DerivedFrom recipe or arity".into());
    }
    for path in &r.sources {
        ket_core::validate_relative_path(path)?;
        if path == output || path.ends_with(SUFFIX) {
            return Err(format!("invalid DerivedFrom input {path}"));
        }
    }
    Ok(d)
}

fn declarations(graph: &SemanticGraph) -> Result<BTreeMap<&str, Declaration>, String> {
    let mut result = BTreeMap::new();
    for n in graph.nodes.values() {
        if let Some(output) = n
            .file_path
            .as_deref()
            .unwrap_or(&n.name)
            .strip_suffix(SUFFIX)
        {
            if result.len() >= 64 {
                return Err("too many DerivedFrom declarations".into());
            }
            if n.kind != NodeKind::Asset
                || n.blob_ref.is_some()
                || result
                    .insert(output, parse(n.body.as_bytes(), output)?)
                    .is_some()
            {
                return Err(format!("invalid DerivedFrom sidecar for {output}"));
            }
        }
    }
    let mut pending: BTreeSet<_> = result.keys().copied().collect();
    while !pending.is_empty() {
        let ready: Vec<_> = pending
            .iter()
            .copied()
            .filter(|p| {
                result[p]
                    .recipe
                    .sources
                    .iter()
                    .all(|s| !pending.contains(s.as_str()))
            })
            .collect();
        if ready.is_empty() {
            return Err("DerivedFrom dependency cycle".into());
        }
        for path in ready {
            pending.remove(path);
        }
    }
    Ok(result)
}

/// Resolve source paths against all resource nodes, including adapter-owned subresources.
pub fn contracts(graph: &SemanticGraph) -> Result<BTreeMap<NodeId, DerivedFrom>, String> {
    let mut result = BTreeMap::new();
    for (path, d) in declarations(graph)? {
        let Some(output) = graph
            .find_asset_by_path(path)
            .filter(|n| n.file_path.as_deref().unwrap_or(&n.name) == path)
        else {
            continue;
        };
        let source_node_ids = graph
            .nodes
            .values()
            .filter(|n| n.kind == NodeKind::Asset || n.kind.is_resource_semantic())
            .filter(|n| {
                let path = n.file_path.as_deref().unwrap_or(n.name.as_str());
                d.recipe.sources.iter().any(|s| s == path)
            })
            .map(|n| n.id.clone())
            .collect();
        result.insert(
            output.id.clone(),
            DerivedFrom {
                source_node_ids,
                recipe_id: d.recipe.recipe_id,
                recipe_hash: d.recipe_hash,
                tool_fingerprint: d.recipe.tool_fingerprint,
                output_blob_ref: output.blob_ref.as_deref().cloned(),
            },
        );
    }
    Ok(result)
}

pub(crate) fn relink(graph: &mut SemanticGraph) -> Result<(), String> {
    let desired = contracts(graph)?;
    let mut changes = Vec::new();
    for node in graph.nodes.values() {
        if !desired.contains_key(&node.id)
            && !node.edges.iter().any(|e| e.kind == EdgeKind::DerivedFrom)
        {
            continue;
        }
        let mut next = node.clone();
        next.edges.retain(|e| e.kind != EdgeKind::DerivedFrom);
        if let Some(d) = desired.get(&node.id) {
            next.edges.extend(d.source_node_ids.iter().map(|to| Edge {
                kind: EdgeKind::DerivedFrom,
                to: to.into(),
            }));
        }
        if next.edges != node.edges {
            changes.push(next);
        }
    }
    for n in changes {
        graph.upsert_node(n);
    }
    Ok(())
}

fn read(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    if !path.is_file() {
        return Err("expected regular file".into());
    }
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > limit {
        return Err("DerivedFrom size limit exceeded".into());
    }
    Ok(bytes)
}

fn inputs(
    r: &Filter,
    mut load: impl FnMut(&str) -> Result<Vec<u8>, String>,
) -> Result<(String, Vec<String>, Vec<u8>), String> {
    let mut input = Vec::new();
    let mut hashes = Vec::new();
    for path in &r.sources {
        let bytes = load(path)?;
        if input.len() + bytes.len() > MAX_INPUT {
            return Err("DerivedFrom input limit exceeded".into());
        }
        hashes.push(sha512_hex(&bytes));
        input.extend(bytes);
    }
    Ok((
        sha512_hex(&serde_json::to_vec(r).map_err(|e| e.to_string())?),
        hashes,
        input,
    ))
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn reproduce(d: &Declaration, input: &[u8], expected: Option<&[u8]>) -> Result<Vec<u8>, String> {
    static VERIFIED: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());
    let dir = std::env::var_os("KET_DERIVED_TOOLS")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or("missing pinned tool directory KET_DERIVED_TOOLS")?;
    let binary = read(&dir.join(&d.recipe.tool_fingerprint), 128 << 20)
        .map_err(|e| format!("missing pinned tool: {e}"))?;
    if sha512_hex(&binary) != d.recipe.tool_fingerprint {
        return Err("pinned tool fingerprint mismatch".into());
    }
    let key = sha512_hex(
        &serde_json::to_vec(&(&d.recipe_hash, &d.source_hashes)).map_err(|e| e.to_string())?,
    );
    if let Some(bytes) = expected {
        if VERIFIED.lock().unwrap().get(&key) == Some(&sha512_hex(bytes)) {
            return Ok(bytes.to_vec());
        }
    }
    let run = || {
        crate::sandbox::recipe::run(&binary, input, &d.recipe.args)
            .map_err(|e| format!("DerivedFrom sandbox failure: {e}"))
    };
    let first = run()?;
    let digest = sha512_hex(&first);
    if sha512_hex(&run()?) != digest {
        return Err("non-deterministic DerivedFrom output".into());
    }
    let mut cache = VERIFIED.lock().unwrap();
    if cache.len() >= 1024 {
        cache.clear();
    }
    cache.insert(key, digest);
    Ok(first)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn reproduce(_: &Declaration, _: &[u8], _: Option<&[u8]>) -> Result<Vec<u8>, String> {
    Err("DerivedFrom sandbox unavailable".into())
}

/// Check candidate content before any verification shortcut or custom verifier.
pub fn verify(graph: &SemanticGraph, registry: Option<&ResourceRegistry>) -> Result<(), String> {
    let declarations = declarations(graph)?;
    if declarations.is_empty() {
        return Ok(());
    }
    let fallback = ResourceRegistry::new();
    let registry = registry.unwrap_or(&fallback);
    let store = graph.store_root().map(ChunkStore::open_readonly);
    let codecs = StorageCodecRegistry::default();
    for (path, d) in declarations {
        let stale = || format!("stale DerivedFrom output {path}, run ket derive {path}{SUFFIX}");
        let output = graph
            .find_asset_by_path(path)
            .filter(|n| n.file_path.as_deref().unwrap_or(&n.name) == path)
            .ok_or_else(stale)?;
        let blob = output.blob_ref.as_ref().ok_or_else(stale)?;
        if !output.body.is_empty() || blob.sha512 != d.output_hash || blob.byte_len > 32 << 20 {
            return Err(stale());
        }
        let (hash, hashes, input) = inputs(&d.recipe, |src| {
            if graph
                .find_asset_by_path(src)
                .and_then(|n| n.blob_ref.as_ref())
                .is_some_and(|b| b.byte_len > MAX_INPUT as u64)
            {
                return Err(stale());
            }
            registry
                .project_file(graph, src, store.as_ref(), &codecs)?
                .map(|p| p.bytes)
                .ok_or_else(stale)
        })?;
        if hash != d.recipe_hash || hashes != d.source_hashes {
            return Err(stale());
        }
        let bytes = crate::asset_bytes_with_store(output, store.as_ref(), &codecs)?;
        if sha512_hex(&bytes) != d.output_hash || reproduce(&d, &input, Some(&bytes))? != bytes {
            return Err(stale());
        }
    }
    Ok(())
}

/// Update an explicitly named working-tree output and its tracked SHA-512 lock.
pub fn regenerate(root: &Path, sidecar: &str) -> Result<(), String> {
    let path = sidecar
        .strip_suffix(SUFFIX)
        .ok_or("expected <output>.ket-derived")?;
    let manifest = crate::resolve_output_file(root, sidecar)?;
    let dest = crate::resolve_output_file(root, path)?;
    let mut d = parse(&read(&manifest, MAX_DECLARATION)?, path)?;
    let (hash, hashes, input) = inputs(&d.recipe, |src| {
        read(&crate::resolve_output_file(root, src)?, MAX_INPUT)
    })?;
    d.recipe_hash = hash;
    d.source_hashes = hashes;
    let bytes = reproduce(&d, &input, None)?;
    d.output_hash = sha512_hex(&bytes);
    let json = serde_json::to_vec_pretty(&d).map_err(|e| e.to_string())?;
    if json.len() > MAX_DECLARATION {
        return Err("DerivedFrom lock too large".into());
    }
    for (file, data) in [(dest, bytes), (manifest, json)] {
        let mut tmp =
            tempfile::NamedTempFile::new_in(file.parent().unwrap()).map_err(|e| e.to_string())?;
        tmp.write_all(&data).map_err(|e| e.to_string())?;
        tmp.persist(file).map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub(crate) fn has_sidecar(path: &Path) -> bool {
    let mut sidecar = path.as_os_str().to_owned();
    sidecar.push(SUFFIX);
    Path::new(&sidecar).is_file()
}
