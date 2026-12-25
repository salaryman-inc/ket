use super::{digest, Hashes};
use ket_core::{resolve_template, GraphOp, SemanticGraph};
use ket_lang::{LanguageBindRequest, LanguageRegistry};
use std::collections::BTreeMap;
use std::ops::Range;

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
        let text = resolve_template(&node.body, &empty, Some(&node)).ok()?;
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

/// Only splice clean declarations. Keep local additions, deletions, comments and
/// conflicting edits intact. An ambiguous parse leaves the entire file alone.
pub(super) fn three_way(
    registry: &LanguageRegistry,
    lang: &str,
    base: &Hashes,
    local: &[u8],
    remote: &[u8],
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
        if base.get(name) == Some(&digest(&local[range.clone()])) {
            let incoming = right.get(name).map_or("", |r| &remote[r.clone()]);
            replacements.push((range.clone(), incoming));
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
        out.replace_range(range, text);
    }
    Some(out.into_bytes())
}
