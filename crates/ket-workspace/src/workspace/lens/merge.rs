use super::{digest, Hashes};
use ket_core::{render_node_body, GraphOp, SemanticGraph};
use ket_lang::source_merge;
use ket_lang::{LanguageBindRequest, LanguageRegistry};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::{Path, PathBuf};

const SOURCE_PACK_MAGIC: &[u8; 8] = b"KETSOR01";
const SOURCE_PACK_EXT: &str = ".pack";
const SOURCE_PACK_KEY_LEN: usize = 64;
const SOURCE_PACK_HEADER_LEN: usize = 12;
const SOURCE_PACK_INDEX_ENTRY_LEN: usize = SOURCE_PACK_KEY_LEN + 8 + 4;
const MAX_SOURCE_PACK_FILES: usize = 16;

type SourcePackKey = [u8; SOURCE_PACK_KEY_LEN];

fn source_cache_dir(dir: &Path) -> Option<PathBuf> {
    let ket_lens = dir.join(".ket-lens");
    let cache = ket_lens.join("source");
    if ket_lens.is_symlink() || cache.is_symlink() {
        return None;
    }
    Some(cache)
}

fn cache_key_digest(node: &ket_core::SemanticNode, hash: &str) -> Option<SourcePackKey> {
    if node.confidentiality.is_some()
        || node.secret_metadata.is_some()
        || !node.is_span_indexed()
    {
        return None;
    }
    let key = serde_json::to_vec(&(
        &node.id,
        &node.name,
        &node.module,
        &node.kind,
        &node.language,
        node.projection(),
        &node.contract,
        hash,
    ))
    .ok()?;
    let raw = Sha512::digest(&key);
    let mut out = [0u8; SOURCE_PACK_KEY_LEN];
    out.copy_from_slice(&raw);
    Some(out)
}

fn decode_legacy_hex_key(name: &str) -> Option<SourcePackKey> {
    if name.len() != SOURCE_PACK_KEY_LEN * 2 {
        return None;
    }
    let mut out = [0u8; SOURCE_PACK_KEY_LEN];
    hex::decode_to_slice(name, &mut out).ok()?;
    Some(out)
}

fn read_pack_index(file: &mut File, file_len: u64) -> Option<Vec<(SourcePackKey, u64, u32)>> {
    if file_len < SOURCE_PACK_HEADER_LEN as u64 {
        return None;
    }
    let mut header = [0u8; SOURCE_PACK_HEADER_LEN];
    file.read_exact(&mut header).ok()?;
    if &header[..8] != SOURCE_PACK_MAGIC {
        return None;
    }
    let count = u32::from_le_bytes(header[8..12].try_into().ok()?) as usize;
    let index_bytes = count.checked_mul(SOURCE_PACK_INDEX_ENTRY_LEN)?;
    let data_start = (SOURCE_PACK_HEADER_LEN as u64).checked_add(u64::try_from(index_bytes).ok()?)?;
    if data_start > file_len {
        return None;
    }
    let mut raw_index = vec![0u8; index_bytes];
    file.read_exact(&mut raw_index).ok()?;
    let mut entries = Vec::with_capacity(count);
    for chunk in raw_index.as_chunks::<SOURCE_PACK_INDEX_ENTRY_LEN>().0 {
        let mut key = [0u8; SOURCE_PACK_KEY_LEN];
        key.copy_from_slice(&chunk[..SOURCE_PACK_KEY_LEN]);
        let offset = u64::from_le_bytes(chunk[64..72].try_into().ok()?);
        let len = u32::from_le_bytes(chunk[72..76].try_into().ok()?);
        let end = offset.checked_add(u64::from(len))?;
        if offset < data_start
            || end > file_len
            || (len as usize) > ket_lang::text_merge::MAX_BYTES
        {
            return None;
        }
        entries.push((key, offset, len));
    }
    Some(entries)
}

fn open_regular_file(path: &Path) -> Option<(File, u64)> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    let file = File::open(path).ok()?;
    let opened = file.metadata().ok()?;
    if !opened.file_type().is_file() {
        return None;
    }
    Some((file, opened.len()))
}

fn load_pack_entries(path: &Path) -> Option<Vec<(SourcePackKey, Vec<u8>)>> {
    let (mut file, file_len) = open_regular_file(path)?;
    let index = read_pack_index(&mut file, file_len)?;
    let mut out = Vec::with_capacity(index.len());
    for (key, offset, len) in index {
        file.seek(SeekFrom::Start(offset)).ok()?;
        let mut payload = vec![0u8; len as usize];
        file.read_exact(&mut payload).ok()?;
        ket_lang::text_merge::validate(&payload).ok()?;
        out.push((key, payload));
    }
    Some(out)
}

fn lookup_in_pack(path: &Path, target: &SourcePackKey) -> Option<String> {
    let (mut file, file_len) = open_regular_file(path)?;
    let index = read_pack_index(&mut file, file_len)?;
    let pos = index.binary_search_by_key(target, |(k, _, _)| *k).ok()?;
    let (_, offset, len) = index[pos];
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut payload = vec![0u8; len as usize];
    file.read_exact(&mut payload).ok()?;
    String::from_utf8(payload).ok()
}

fn read_cached_source(dir: &Path, key: &SourcePackKey) -> Option<String> {
    let cache = source_cache_dir(dir)?;
    if !cache.is_dir() {
        return None;
    }
    if let Ok(entries) = fs::read_dir(&cache) {
        let mut pack_paths = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.ends_with(SOURCE_PACK_EXT))
            {
                pack_paths.push(path);
            }
        }
        pack_paths.sort();
        for path in pack_paths {
            if let Some(base) = lookup_in_pack(&path, key) {
                return Some(base);
            }
        }
    }
    let legacy_path = cache.join(hex::encode(key));
    let (mut file, file_len) = open_regular_file(&legacy_path)?;
    if file_len > ket_lang::text_merge::MAX_BYTES as u64 {
        return None;
    }
    let mut base = String::new();
    file.read_to_string(&mut base).ok()?;
    Some(base)
}

fn encode_source_pack(entries: &mut Vec<(SourcePackKey, Vec<u8>)>) -> Result<Vec<u8>, String> {
    entries.sort_by_key(|a| a.0);
    entries.dedup_by(|a, b| a.0 == b.0);
    let count = u32::try_from(entries.len())
        .map_err(|_| "Source cache pack entry count overflow".to_string())?;
    let index_bytes = entries
        .len()
        .checked_mul(SOURCE_PACK_INDEX_ENTRY_LEN)
        .ok_or_else(|| "Source cache pack index overflow".to_string())?;
    let data_start = SOURCE_PACK_HEADER_LEN
        .checked_add(index_bytes)
        .ok_or_else(|| "Source cache pack header overflow".to_string())?;
    let payload_total: usize = entries.iter().map(|(_, b)| b.len()).sum();
    let total = data_start
        .checked_add(payload_total)
        .ok_or_else(|| "Source cache pack size overflow".to_string())?;
    let mut buf = Vec::with_capacity(total);
    buf.extend_from_slice(SOURCE_PACK_MAGIC);
    buf.extend_from_slice(&count.to_le_bytes());
    let mut offset = u64::try_from(data_start)
        .map_err(|_| "Source cache pack offset overflow".to_string())?;
    for (key, payload) in entries.iter() {
        let len = u32::try_from(payload.len())
            .map_err(|_| "Source cache entry exceeds u32".to_string())?;
        buf.extend_from_slice(key);
        buf.extend_from_slice(&offset.to_le_bytes());
        buf.extend_from_slice(&len.to_le_bytes());
        offset = offset
            .checked_add(u64::from(len))
            .ok_or_else(|| "Source cache pack offset overflow".to_string())?;
    }
    for (_, payload) in entries.iter() {
        buf.extend_from_slice(payload);
    }
    Ok(buf)
}

pub(super) fn cache_sources(
    dir: &Path,
    graph: &SemanticGraph,
    manifest: &super::LocalLensManifest,
) -> Result<(), String> {
    let Some(cache) = source_cache_dir(dir) else {
        return Ok(());
    };
    let mut existing_keys: HashSet<SourcePackKey> = HashSet::new();
    let mut existing_packs: Vec<PathBuf> = Vec::new();
    if cache.is_dir() {
        if let Ok(entries) = fs::read_dir(&cache) {
            for entry in entries.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if name.ends_with(SOURCE_PACK_EXT) {
                    if let Some((mut file, file_len)) = open_regular_file(&path) {
                        if let Some(index) = read_pack_index(&mut file, file_len) {
                            for (key, _, _) in index {
                                existing_keys.insert(key);
                            }
                            existing_packs.push(path);
                        }
                    }
                } else if let Some(key) = decode_legacy_hex_key(name) {
                    if fs::symlink_metadata(&path)
                        .is_ok_and(|m| m.file_type().is_file() && !m.file_type().is_symlink())
                    {
                        existing_keys.insert(key);
                    }
                }
            }
        }
    }

    let mut missing: Vec<(SourcePackKey, Vec<u8>)> = Vec::new();
    for (rel, names) in &manifest.base_node_names {
        let Some(hashes) = manifest.base_declarations.get(rel) else {
            continue;
        };
        for (id, name) in names {
            let (Some(node), Some(hash)) = (graph.get_node(id), hashes.get(name)) else {
                continue;
            };
            let Some(key) = cache_key_digest(node, hash) else {
                continue;
            };
            if existing_keys.contains(&key) {
                continue;
            }
            let Ok(code) = render_node_body(node, graph) else {
                continue;
            };
            if source_merge_eligible(&code, hash) {
                existing_keys.insert(key);
                missing.push((key, code.into_bytes()));
            }
        }
    }

    if missing.is_empty() {
        return Ok(());
    }

    let compact = existing_packs.len() >= MAX_SOURCE_PACK_FILES;
    if compact {
        let mut seen: HashSet<SourcePackKey> = missing.iter().map(|(k, _)| *k).collect();
        existing_packs.retain(|pack_path| {
            let Some(entries) = load_pack_entries(pack_path) else {
                return false;
            };
            for (key, payload) in entries {
                if seen.insert(key) {
                    missing.push((key, payload));
                }
            }
            true
        });
    }

    let pack_bytes = encode_source_pack(&mut missing)?;
    let pack_digest = digest(&pack_bytes);
    let pack_path = cache.join(format!("{}{}", &pack_digest[..32], SOURCE_PACK_EXT));
    if pack_path.is_symlink() {
        return Err("Refusing to write source cache through a symlink".into());
    }
    crate::write_atomic(&pack_path, &pack_bytes)?;

    if compact {
        let mut removed_any = false;
        for old_pack in existing_packs {
            if old_pack != pack_path && fs::remove_file(&old_pack).is_ok() {
                removed_any = true;
            }
        }
        if removed_any {
            ket_crypto::persistence::sync_directory(&cache)?;
        }
    }
    Ok(())
}

fn source_merge_eligible(code: &str, hash: &str) -> bool {
    ket_lang::text_merge::validate(code.as_bytes()).is_ok() && digest(code) == hash
}

#[derive(Clone, Copy)]
pub(super) struct Context<'a> {
    pub dir: &'a Path,
    pub graph: &'a SemanticGraph,
    pub names: &'a BTreeMap<String, String>,
}

impl Context<'_> {
    fn reconcile(
        &self,
        registry: &LanguageRegistry,
        lang: &str,
        name: &str,
        hash: &str,
        local: &str,
        remote: &str,
    ) -> Option<String> {
        let (id, _) = self.names.iter().find(|(_, n)| *n == name)?;
        let node = self.graph.get_node(id)?;
        if node.name != name || node.language != lang || digest(remote) == hash {
            return None;
        }
        let key = cache_key_digest(node, hash)?;
        let base = read_cached_source(self.dir, &key)?;
        if !source_merge_eligible(&base, hash) {
            return None;
        }
        let adapter = registry.get_adapter(lang).ok()?;
        let code = source_merge::merge(adapter.as_ref(), &base, &[local, remote]).ok()?;
        source_merge::bind(adapter.as_ref(), self.graph, node, &code).ok()?;
        Some(code)
    }
}

pub(super) fn script(lang: &str, code: &str) -> Option<Range<usize>> {
    if lang != "svelte" {
        return Some(0..code.len());
    }
    let tag = code.find("<script")?;
    let start = tag + code[tag..].find('>')? + 1;
    let end = start + code[start..].find("</script>")?;
    Some(start..end)
}

/// Bind against an empty graph to recover each declaration exactly as typed,
/// without resolving references against names the incoming frontier may have changed.
fn declarations(
    registry: &LanguageRegistry,
    lang: &str,
    code: &str,
) -> Option<BTreeMap<String, Range<usize>>> {
    let range = script(lang, code)?;
    let source = &code[range.clone()];
    let empty = SemanticGraph::default();
    let bound = registry
        .get_adapter(lang)
        .ok()?
        .bind_edit(
            &empty,
            &LanguageBindRequest {
                module: String::new(),
                code: source.to_owned(),
                target_node_id: None,
                behavior_tags: vec![],
            },
        )
        .ok()?;
    let mut result = BTreeMap::new();
    let mut cursor = range.start;
    for op in bound.ops {
        let GraphOp::AddNode { node } = op else {
            return None;
        };
        let text = render_node_body(&node, &empty).ok()?;
        let mut matches = code[cursor..range.end].match_indices(&text);
        let start = cursor + matches.next()?.0;
        if matches.next().is_some() || result.contains_key(&node.name) {
            return None;
        }
        if result.is_empty() {
            result.insert(String::new(), range.start..start);
        }
        cursor = start + text.len();
        result.insert(node.name, start..cursor);
    }
    Some(result)
}

pub(super) fn hashes(registry: &LanguageRegistry, lang: &str, code: &str) -> Option<Hashes> {
    Some(
        declarations(registry, lang, code)?
            .into_iter()
            .map(|(name, range)| (name, digest(&code[range])))
            .collect(),
    )
}

/// Return `true` when every declaration in `local` is either unchanged from `base`
/// or present in `landed_names`, with no unlanded local additions.
pub(super) fn all_declarations_clean_or_landed(
    registry: &LanguageRegistry,
    lang: &str,
    base: &Hashes,
    local: &[u8],
    landed_names: &BTreeSet<String>,
) -> bool {
    if landed_names.is_empty() {
        return false;
    }
    let Ok(local_str) = std::str::from_utf8(local) else {
        return false;
    };
    let Some(left) = declarations(registry, lang, local_str) else {
        return false;
    };
    if left.is_empty() {
        return false;
    }
    let mut saw_landed = false;
    for (name, range) in &left {
        if landed_names.contains(name) {
            saw_landed = true;
            continue;
        }
        if base.get(name) != Some(&digest(&local_str[range.clone()])) {
            return false;
        }
    }
    saw_landed
}

/// Only splice clean declarations. Keep local additions, deletions, comments and
/// conflicting edits intact. An ambiguous parse leaves the entire file alone.
pub(super) fn three_way(
    registry: &LanguageRegistry,
    lang: &str,
    context: Option<Context<'_>>,
    base: &Hashes,
    local: &[u8],
    remote: &[u8],
    landed_names: &BTreeSet<String>,
) -> Option<Vec<u8>> {
    let local = std::str::from_utf8(local).ok()?;
    let remote = std::str::from_utf8(remote).ok()?;
    let left = declarations(registry, lang, local)?;
    let right = declarations(registry, lang, remote)?;
    if left.is_empty() || right.is_empty() {
        return None;
    }
    let mut replacements = Vec::new();
    for (name, range) in &left {
        if base.get(name) == Some(&digest(&local[range.clone()])) || landed_names.contains(name) {
            let incoming = right.get(name).map_or("", |r| &remote[r.clone()]);
            replacements.push((range.clone(), incoming.to_owned()));
        } else if let (Some(ctx), Some(hash), Some(r)) = (&context, base.get(name), right.get(name))
        {
            if let Some(code) = ctx.reconcile(
                registry,
                lang,
                name,
                hash,
                &local[range.clone()],
                &remote[r.clone()],
            ) {
                replacements.push((range.clone(), code));
            }
        }
    }
    replacements.sort_by_key(|(r, _)| (r.start, r.end));
    let mut additions = right
        .iter()
        .filter(|(name, _)| {
            !name.is_empty() && !base.contains_key(*name) && !left.contains_key(*name)
        })
        .collect::<Vec<_>>();
    additions.sort_by_key(|(_, r)| r.start);
    let mut out = local.to_owned();
    let insert = script(lang, local)?.end;
    for (_, r) in additions.into_iter().rev() {
        out.insert_str(insert, &format!("\n{}\n", &remote[r.clone()]));
    }
    for (range, text) in replacements.into_iter().rev() {
        out.replace_range(range, &text);
    }
    Some(out.into_bytes())
}

#[cfg(test)]
mod source_pack_tests {
    use super::*;
    use crate::workspace::lens::{LensProjectionMode, LocalLensManifest};
    use ket_core::SemanticNode;

    fn make_node(id: &str, name: &str, body: &str) -> SemanticNode {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "module": "m",
            "kind": "function",
            "name": name,
            "language": "rs",
            "filePath": "src/m.rs",
            "body": body,
            "spanIndexed": true,
        }))
        .unwrap()
    }

    fn make_manifest(nodes: &[&SemanticNode]) -> LocalLensManifest {
        let mut base_node_names = BTreeMap::new();
        let mut base_declarations = BTreeMap::new();
        let mut names = BTreeMap::new();
        let mut decls = BTreeMap::new();
        for node in nodes {
            names.insert(node.id.clone(), node.name.clone());
            decls.insert(node.name.clone(), digest(&node.body));
        }
        base_node_names.insert("src/m.rs".to_owned(), names);
        base_declarations.insert("src/m.rs".to_owned(), decls);
        LocalLensManifest {
            base_frontier: "F0".to_owned(),
            projection_mode: LensProjectionMode::Preserved,
            file_hashes: BTreeMap::new(),
            file_stats: BTreeMap::new(),
            stats_recorded_at: None,
            projection_hashes: BTreeMap::new(),
            base_file_nodes: BTreeMap::new(),
            base_node_names,
            base_declarations,
            lazy_assets: BTreeMap::new(),
            preserved_node_bases: BTreeMap::new(),
            preserved_file_bases: BTreeMap::new(),
            store_root: None,
            source_dir: None,
            actor_id: None,
            goal_id: None,
            session_id: None,
            metadata: BTreeMap::new(),
            key_file: None,
            cert_file: None,
        }
    }

    #[test]
    fn packed_source_cache_round_trips_and_skips_redundant_writes() {
        let dir = tempfile::tempdir().unwrap();
        let n1 = make_node("n1", "alpha", "pub fn alpha() -> i32 { 1 }");
        let n2 = make_node("n2", "beta", "pub fn beta() -> i32 { 2 }");
        let mut graph = SemanticGraph::default();
        graph.upsert_node(n1.clone());
        graph.upsert_node(n2.clone());
        let manifest = make_manifest(&[&n1, &n2]);

        cache_sources(dir.path(), &graph, &manifest).unwrap();
        let cache_dir = dir.path().join(".ket-lens/source");
        let packs: Vec<_> = fs::read_dir(&cache_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(packs.len(), 1, "first cache_sources writes one pack file");
        assert!(packs[0].to_string_lossy().ends_with(SOURCE_PACK_EXT));

        let k1 = cache_key_digest(&n1, &digest(&n1.body)).unwrap();
        let k2 = cache_key_digest(&n2, &digest(&n2.body)).unwrap();
        assert_eq!(read_cached_source(dir.path(), &k1).as_deref(), Some(n1.body.as_str()));
        assert_eq!(read_cached_source(dir.path(), &k2).as_deref(), Some(n2.body.as_str()));

        cache_sources(dir.path(), &graph, &manifest).unwrap();
        let packs_after: Vec<_> = fs::read_dir(&cache_dir).unwrap().collect();
        assert_eq!(packs_after.len(), 1);
    }

    #[test]
    fn packed_source_cache_ignores_tampered_packs_and_reads_legacy_files() {
        let dir = tempfile::tempdir().unwrap();
        let n1 = make_node("n1", "alpha", "pub fn alpha() -> i32 { 1 }");
        let mut graph = SemanticGraph::default();
        graph.upsert_node(n1.clone());
        let manifest = make_manifest(&[&n1]);
        let k1 = cache_key_digest(&n1, &digest(&n1.body)).unwrap();

        let cache_dir = dir.path().join(".ket-lens/source");
        fs::create_dir_all(&cache_dir).unwrap();
        let legacy_file = cache_dir.join(hex::encode(k1));
        fs::write(&legacy_file, &n1.body).unwrap();
        assert_eq!(read_cached_source(dir.path(), &k1).as_deref(), Some(n1.body.as_str()));
        cache_sources(dir.path(), &graph, &manifest).unwrap();
        assert_eq!(fs::read_dir(&cache_dir).unwrap().count(), 1);

        fs::remove_file(&legacy_file).unwrap();
        fs::write(cache_dir.join("bad_magic.pack"), b"NOTVALID12345678").unwrap();
        let mut bogus_count = Vec::new();
        bogus_count.extend_from_slice(SOURCE_PACK_MAGIC);
        bogus_count.extend_from_slice(&u32::MAX.to_le_bytes());
        fs::write(cache_dir.join("bogus_count.pack"), &bogus_count).unwrap();
        assert!(read_cached_source(dir.path(), &k1).is_none());
    }

    #[test]
    fn compaction_keeps_packs_that_could_not_be_fully_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join(".ket-lens/source");
        fs::create_dir_all(&cache).unwrap();
        let unreadable = encode_source_pack(&mut vec![([1; SOURCE_PACK_KEY_LEN], vec![0xff])]).unwrap();
        for i in 0..MAX_SOURCE_PACK_FILES {
            fs::write(cache.join(format!("{i}.pack")), &unreadable).unwrap();
        }
        let node = make_node("n1", "alpha", "pub fn alpha() -> i32 { 1 }");
        let mut graph = SemanticGraph::default();
        graph.upsert_node(node.clone());
        cache_sources(dir.path(), &graph, &make_manifest(&[&node])).unwrap();
        for i in 0..MAX_SOURCE_PACK_FILES {
            assert_eq!(fs::read(cache.join(format!("{i}.pack"))).unwrap(), unreadable);
        }
    }

    #[test]
    fn packed_source_cache_compacts_preserving_prior_entries() {
        let dir = tempfile::tempdir().unwrap();
        let mut graph = SemanticGraph::default();
        let mut kept_keys = Vec::new();
        for i in 0..=MAX_SOURCE_PACK_FILES {
            let body = format!("pub fn f_{i}() -> i32 {{ {i} }}");
            let node = make_node(&format!("n{i}"), &format!("f_{i}"), &body);
            let key = cache_key_digest(&node, &digest(&body)).unwrap();
            kept_keys.push((key, body));
            graph.upsert_node(node.clone());
            let manifest = make_manifest(&[&node]);
            cache_sources(dir.path(), &graph, &manifest).unwrap();
        }
        let cache_dir = dir.path().join(".ket-lens/source");
        let pack_count = fs::read_dir(&cache_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(SOURCE_PACK_EXT))
            .count();
        assert_eq!(pack_count, 1, "compaction coalesces into a single durable pack");
        for (key, expected_body) in &kept_keys {
            assert_eq!(
                read_cached_source(dir.path(), key).as_deref(),
                Some(expected_body.as_str()),
                "compaction must preserve all prior cached entries"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn packed_source_cache_refuses_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join(".ket-lens")).unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join(".ket-lens/source")).unwrap();
        let n1 = make_node("n1", "alpha", "pub fn alpha() -> i32 { 1 }");
        let mut graph = SemanticGraph::default();
        graph.upsert_node(n1.clone());
        let manifest = make_manifest(&[&n1]);
        cache_sources(dir.path(), &graph, &manifest).unwrap();
        assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);
    }
}
