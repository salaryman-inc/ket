use super::{digest, Hashes};
use ket_core::{render_node_body, GraphOp, SemanticGraph};
use ket_lang::source_merge;
use ket_lang::{LanguageBindRequest, LanguageRegistry};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::path::{Path, PathBuf};

fn cache_path(dir: &Path, node: &ket_core::SemanticNode, hash: &str) -> Option<PathBuf> {
    let cache = dir.join(".ket-lens/source");
    if node.confidentiality.is_some()
        || node.secret_metadata.is_some()
        || !node.is_span_indexed()
        || dir.join(".ket-lens").is_symlink()
        || cache.is_symlink()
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
    Some(cache.join(digest(key)))
}

pub(super) fn cache_sources(
    dir: &Path,
    graph: &SemanticGraph,
    manifest: &super::LocalLensManifest,
) -> Result<(), String> {
    for (rel, names) in &manifest.base_node_names {
        let Some(hashes) = manifest.base_declarations.get(rel) else {
            continue;
        };
        for (id, name) in names {
            let (Some(node), Some(hash)) = (graph.get_node(id), hashes.get(name)) else {
                continue;
            };
            let Some(path) = cache_path(dir, node, hash) else {
                continue;
            };
            if path.exists() || path.is_symlink() {
                continue;
            }
            let Ok(code) = render_node_body(node, graph) else {
                continue;
            };
            if source_merge_eligible(&code, hash) {
                crate::write_atomic(&path, code.as_bytes())?;
            }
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
        let path = cache_path(self.dir, node, hash)?;
        if path.is_symlink() || path.metadata().ok()?.len() > ket_lang::text_merge::MAX_BYTES as u64
        {
            return None;
        }
        let base = std::fs::read_to_string(path).ok()?;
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
