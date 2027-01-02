//! Incremental preserved projection for Rust modules.
//!
//! Uses persisted [`SourceLayout`] frames plus the current [`SemanticGraph`] to patch
//! only affected declarations, references, and `use` statements while keeping untouched
//! regions byte-identical (comments, whitespace, CRLF/LF, inner attrs, import grouping,
//! aliases, and declaration order). Falls back deterministically (`Ok(None)`) whenever
//! safe reconstruction is impossible.

use crate::rust_scope::{exceeds_safe_syn_depth, render_rust_node_capture_safe};
use ket_core::{
    compute_module_projection_digest, compute_node_projection_digest, NodeId, NodeKind,
    SemanticGraph, SemanticNode, SharedStr, SourceImportDep, SourceLayout, SpanBindingMode,
    SymbolRefTarget,
};
use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens;
use std::collections::{BTreeMap, BTreeSet};
use syn::{Item, UseTree, Visibility};

#[derive(Debug, Clone)]
pub(crate) struct RustLookupEntry {
    pub id: SharedStr,
    pub module: SharedStr,
    pub kind: NodeKind,
    pub file_path: SharedStr,
    pub name: String,
}

/// Advance past horizontal whitespace, an optional same-line `//` comment, and one line ending.
pub(crate) const fn advance_past_line_ending(source: &str, mut pos: usize) -> usize {
    let bytes = source.as_bytes();
    let len = bytes.len();
    while pos < len && matches!(bytes[pos], b' ' | b'\t') {
        pos += 1;
    }
    if pos + 1 < len && bytes[pos] == b'/' && bytes[pos + 1] == b'/' {
        pos += 2;
        while pos < len && bytes[pos] != b'\n' && bytes[pos] != b'\r' {
            pos += 1;
        }
    }
    if pos + 1 < len && bytes[pos] == b'\r' && bytes[pos + 1] == b'\n' {
        pos + 2
    } else if pos < len && bytes[pos] == b'\n' {
        pos + 1
    } else {
        pos
    }
}

fn line_start(source: &str, pos: usize) -> usize {
    source[..pos].rfind('\n').map_or(0, |nl| nl + 1)
}

fn strip_single_trailing_eol(s: &str) -> &str {
    s.strip_suffix("\r\n")
        .or_else(|| s.strip_suffix('\n'))
        .unwrap_or(s)
}

/// Walk backwards from `item_full_start` (stopping at `floor`) to include any plain `//` or
/// `/* ... */` comments immediately adjacent to the item with no intervening blank line.
fn scan_rust_attached_trivia_start(source: &str, floor: usize, item_full_start: usize) -> usize {
    let mut attached = line_start(source, item_full_start).max(floor);
    while attached > floor {
        let prev_chunk = strip_single_trailing_eol(&source[floor..attached]);
        let prev_rel_start = prev_chunk.rfind('\n').map_or(0, |nl| nl + 1);
        let prev_line_start = floor + prev_rel_start;
        let prev_line = &prev_chunk[prev_rel_start..];
        let trimmed = prev_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//!")
            || trimmed.starts_with("#![")
            || trimmed.starts_with("/*!")
        {
            break;
        }
        if trimmed.starts_with("//") {
            attached = prev_line_start;
            continue;
        }
        if trimmed.ends_with("*/") {
            let search_region = &source[floor..floor + prev_chunk.len()];
            let Some(open_rel) = search_region.rfind("/*") else {
                break;
            };
            if search_region[open_rel..].starts_with("/*!") {
                break;
            }
            let open_abs = floor + open_rel;
            let open_line_start = line_start(source, open_abs).max(floor);
            if source[open_line_start..open_abs].trim().is_empty() {
                attached = open_line_start;
                continue;
            }
            break;
        }
        break;
    }
    attached
}

/// Partition `source` into lossless module-level (`file_header`, `header_sep`, `file_suffix`)
/// and per-node (`prefix`, `prefix_sep_len`, `node_projection_digest`) [`SourceLayout`] frames.
#[allow(clippy::too_many_arguments)]
pub(crate) fn attach_rust_source_layouts(
    source: &str,
    module: &str,
    rel: &str,
    header_end_floor: usize,
    offsets: &[(usize, usize, usize)],
    nodes: &mut [SemanticNode],
    resolved_targets: &BTreeMap<SharedStr, RustLookupEntry>,
    imported_bindings: &[(String, String, RustLookupEntry)],
) {
    let layout_valid = !nodes.is_empty() && {
        let mut cursor = 0usize;
        nodes
            .iter()
            .zip(offsets.iter())
            .all(|(n, &(full_s, s, e))| {
                let ok = full_s <= s
                    && s >= cursor
                    && s <= e
                    && e <= source.len()
                    && source.is_char_boundary(full_s)
                    && source.is_char_boundary(s)
                    && source.is_char_boundary(e)
                    && source[s..e] == n.body;
                cursor = e;
                ok
            })
    };
    if !layout_valid {
        return;
    }

    let mut used_ids: BTreeSet<SharedStr> = BTreeSet::new();
    for n in nodes.iter() {
        for e in &n.edges {
            if let Some(target) = resolved_targets.get(e.to.as_str()) {
                if target.module != module {
                    used_ids.insert(target.id.clone());
                }
            }
        }
        for span in &n.symbol_spans {
            if let Some(target_id) = span.target_node_id() {
                if let Some(target) = resolved_targets.get(target_id) {
                    if target.module != module {
                        used_ids.insert(target.id.clone());
                    }
                }
            }
        }
    }

    let mut dep_set = BTreeSet::new();
    let mut imported_node_ids: BTreeSet<SharedStr> = BTreeSet::new();
    for (local_name, mod_path, target) in imported_bindings {
        if target.module == module {
            continue;
        }
        imported_node_ids.insert(target.id.clone());
        let alias = (local_name != &target.name).then(|| local_name.clone());
        dep_set.insert(SourceImportDep {
            node_id: target.id.clone(),
            module: target.module.clone(),
            file_path: Some(target.file_path.clone()),
            name: target.name.clone(),
            kind: target.kind.clone(),
            used: used_ids.contains(&target.id),
            target_is_body_only: false,
            local_name: alias,
            specifier: Some(SharedStr::from(format!(
                "crate::{}",
                mod_path.replace("__", "::")
            ))),
            is_type_only: false,
            is_default: false,
        });
    }
    for used_id in &used_ids {
        if imported_node_ids.contains(used_id) {
            continue;
        }
        if let Some(target) = resolved_targets.get(used_id) {
            if target.module != module {
                dep_set.insert(SourceImportDep {
                    node_id: target.id.clone(),
                    module: target.module.clone(),
                    file_path: Some(target.file_path.clone()),
                    name: target.name.clone(),
                    kind: target.kind.clone(),
                    used: true,
                    target_is_body_only: false,
                    local_name: None,
                    specifier: None,
                    is_type_only: false,
                    is_default: false,
                });
            }
        }
    }
    let import_deps: Vec<SourceImportDep> = dep_set.into_iter().collect();

    let trivially_canonical = nodes.len() == 1
        && offsets[0].1 == 0
        && &source[offsets[0].2..] == "\n"
        && nodes[0].directive.is_none()
        && nodes[0].leading_trivia.is_none()
        && nodes[0].external_imports.is_empty()
        && nodes[0].edges.is_empty()
        && import_deps.is_empty()
        && !nodes[0].body.is_empty()
        && nodes[0].body.trim() == nodes[0].body;
    if trivially_canonical {
        return;
    }

    let total = nodes.len();
    let mut attached_starts = Vec::with_capacity(total);
    for (idx, &(full_s, s, _)) in offsets.iter().enumerate() {
        let floor = if idx == 0 {
            header_end_floor.min(full_s)
        } else {
            offsets[idx - 1].2
        };
        let attached = scan_rust_attached_trivia_start(source, floor, full_s.min(s));
        attached_starts.push(attached.min(s));
    }

    let floor0 = header_end_floor.min(attached_starts[0]);
    let between_header_and_first = &source[floor0..attached_starts[0]];
    let header_end = if between_header_and_first.trim().is_empty() {
        floor0
    } else {
        let trimmed_end = between_header_and_first.trim_end().len();
        advance_past_line_ending(source, floor0 + trimmed_end).min(attached_starts[0])
    };

    let file_header = source[..header_end].to_string();
    let header_sep = ket_core::SharedStr::new(&source[header_end..attached_starts[0]]);
    let file_suffix = ket_core::SharedStr::new(&source[offsets[total - 1].2..]);

    let module_node_ids: Vec<ket_core::SharedStr> =
        nodes.iter().map(|n| ket_core::SharedStr::new(&n.id)).collect();
    let node_refs: Vec<&SemanticNode> = nodes.iter().collect();
    let projection_digest = compute_module_projection_digest(&node_refs);

    for (idx, (node, &(_, s, _))) in nodes.iter_mut().zip(offsets.iter()).enumerate() {
        let prefix_start = if idx == 0 {
            header_end
        } else {
            offsets[idx - 1].2
        };
        let prefix = source[prefix_start..s].to_string();
        let prefix_sep_len = attached_starts[idx].saturating_sub(prefix_start);
        let node_proj_digest = compute_node_projection_digest(node);
        node.source_layout = Some(Box::new(if idx == 0 {
            SourceLayout {
                prefix,
                prefix_sep_len,
                suffix: String::new(),
                file_header: Some(file_header.clone()),
                header_sep: Some(header_sep.clone()),
                file_suffix: Some(file_suffix.clone()),
                module: Some(node.module.clone()),
                file_path: node.file_path.clone().or_else(|| Some(ket_core::SharedStr::new(rel))),
                module_node_ids: module_node_ids.clone(),
                import_deps: import_deps.clone(),
                projection_digest: Some(projection_digest.clone()),
                node_projection_digest: Some(node_proj_digest),
            }
        } else {
            SourceLayout {
                prefix,
                prefix_sep_len,
                suffix: String::new(),
                file_header: None,
                header_sep: None,
                file_suffix: None,
                module: None,
                file_path: None,
                module_node_ids: Vec::new(),
                import_deps: Vec::new(),
                projection_digest: None,
                node_projection_digest: Some(node_proj_digest),
            }
        }));
    }
}

fn rust_mod_path(module: &str) -> String {
    module
        .rsplit_once("__src__")
        .map_or(module, |(_, name)| name)
        .replace("__", "::")
}

fn detect_eol(
    file_header: &str,
    header_sep: &str,
    file_suffix: &str,
    nodes: &[&SemanticNode],
) -> &'static str {
    if file_header.contains("\r\n")
        || header_sep.contains("\r\n")
        || file_suffix.contains("\r\n")
        || nodes.iter().any(|n| {
            n.body.contains("\r\n")
                || n.source_layout
                    .as_ref()
                    .is_some_and(|l| l.prefix.contains("\r\n"))
        })
    {
        "\r\n"
    } else {
        "\n"
    }
}

fn normalize_eol(text: &str, eol: &str) -> String {
    if eol == "\r\n" {
        text.replace("\r\n", "\n").replace('\n', "\r\n")
    } else {
        text.replace("\r\n", "\n")
    }
}

/// Remove a same-line trailing comment/spaces belonging to an immediately preceding removed
/// declaration (e.g. ` // end foo\n\n` -> `\n\n`), preserving the newline and anything after.
fn strip_leading_same_line_tail(sep: &str) -> &str {
    let Some(nl_idx) = sep.find('\n') else {
        return sep;
    };
    let before_nl = sep[..nl_idx].strip_suffix('\r').unwrap_or(&sep[..nl_idx]);
    if before_nl.trim().is_empty() {
        sep
    } else if sep[..nl_idx].ends_with('\r') {
        &sep[nl_idx - 1..]
    } else {
        &sep[nl_idx..]
    }
}

fn strip_leading_newlines(s: &str) -> &str {
    let mut rest = s;
    loop {
        if let Some(r) = rest.strip_prefix("\r\n") {
            rest = r;
        } else if let Some(r) = rest.strip_prefix('\n') {
            rest = r;
        } else {
            return rest;
        }
    }
}

fn token_stream_bounds(stream: TokenStream) -> Option<(usize, usize)> {
    let mut min_start = usize::MAX;
    let mut max_end = 0usize;
    let mut found = false;
    let mut stack = vec![stream];
    while let Some(current) = stack.pop() {
        for tt in current {
            let range = tt.span().byte_range();
            min_start = min_start.min(range.start);
            max_end = max_end.max(range.end);
            found = true;
            if let TokenTree::Group(g) = tt {
                let open = g.span_open().byte_range();
                let close = g.span_close().byte_range();
                min_start = min_start.min(open.start);
                max_end = max_end.max(close.end);
                stack.push(g.stream());
            }
        }
    }
    found.then_some((min_start, max_end))
}

#[derive(Debug, Clone)]
enum LeafAction {
    Keep,
    Remove,
    Rename {
        new_name: String,
        keep_alias: Option<String>,
    },
    Move {
        new_rust_mod: String,
        new_name: String,
        new_alias: Option<String>,
    },
}

#[derive(Debug, Clone)]
struct ByteEdit {
    start: usize,
    end: usize,
    replacement: String,
}

fn apply_byte_edits(source: &str, mut edits: Vec<ByteEdit>) -> Option<String> {
    edits.sort_by_key(|e| (e.start, e.end));
    let mut out = String::with_capacity(source.len() + 32);
    let mut cursor = 0usize;
    for edit in edits {
        if edit.start < cursor
            || edit.start > edit.end
            || edit.end > source.len()
            || !source.is_char_boundary(edit.start)
            || !source.is_char_boundary(edit.end)
        {
            return None;
        }
        out.push_str(&source[cursor..edit.start]);
        out.push_str(&edit.replacement);
        cursor = edit.end;
    }
    out.push_str(&source[cursor..]);
    Some(out)
}

/// Key uniquely identifying an internal `crate::...` use leaf inside `file_header`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct RustUseKey {
    specifier: String,
    orig_name: String,
    local_name: String,
}

enum TreeOutcome {
    Empty,
    Kept,
    Failed,
}

fn compute_group_removals(
    src: &str,
    group_open: usize,
    group_close: usize,
    items: &[(usize, usize, bool)],
) -> Option<Vec<ByteEdit>> {
    let first_kept = items.iter().position(|&(_, _, kept)| kept)?;
    let group_inner = &src[group_open + 1..group_close];
    let is_multiline = group_inner.contains('\n');

    let mut edits = Vec::new();
    for (idx, &(es, ee, kept)) in items.iter().enumerate() {
        if kept {
            continue;
        }
        if is_multiline {
            let lstart = line_start(src, es);
            if lstart > group_open && src[lstart..es].trim().is_empty() {
                let after_entry = &src[ee..group_close];
                let ws = after_entry.len() - after_entry.trim_start_matches([' ', '\t']).len();
                let mut del_end = ee + ws;
                if src[del_end..group_close].starts_with(',') {
                    del_end += 1;
                }
                let tail = &src[del_end..group_close];
                if let Some(nl_rel) = tail.find('\n') {
                    let on_same_line = tail[..nl_rel].strip_suffix('\r').unwrap_or(&tail[..nl_rel]);
                    if on_same_line.trim().is_empty() || on_same_line.trim_start().starts_with("//")
                    {
                        edits.push(ByteEdit {
                            start: lstart,
                            end: del_end + nl_rel + 1,
                            replacement: String::new(),
                        });
                        continue;
                    }
                }
            }
        }

        if idx < first_kept {
            let next_start = items[idx + 1].0;
            let between = &src[ee..next_start];
            if !between.contains(',')
                || !between
                    .bytes()
                    .all(|b| b == b',' || b.is_ascii_whitespace())
            {
                return None;
            }
            edits.push(ByteEdit {
                start: es,
                end: next_start,
                replacement: String::new(),
            });
        } else {
            let prev_end = items[idx - 1].1;
            let between = &src[prev_end..es];
            if !between.contains(',')
                || !between
                    .bytes()
                    .all(|b| b == b',' || b.is_ascii_whitespace())
            {
                return None;
            }
            edits.push(ByteEdit {
                start: prev_end,
                end: ee,
                replacement: String::new(),
            });
        }
    }
    Some(edits)
}

fn stmt_deletion_range(src: &str, stmt_start: usize, stmt_end: usize) -> (usize, usize) {
    let lstart = line_start(src, stmt_start);
    let del_start = if src[lstart..stmt_start].trim().is_empty() {
        lstart
    } else {
        stmt_start
    };
    let del_end = advance_past_line_ending(src, stmt_end);
    (del_start, del_end)
}

#[allow(clippy::too_many_arguments)]
fn plan_use_tree_edits(
    src: &str,
    tree: &UseTree,
    prefix: &mut Vec<String>,
    actions: &BTreeMap<RustUseKey, LeafAction>,
    matched_keys: &mut BTreeSet<RustUseKey>,
    edits: &mut Vec<ByteEdit>,
    deferred_adds: &mut Vec<(String, String, Option<String>)>,
    matching_groups: &mut BTreeMap<String, (usize, usize, usize)>,
) -> TreeOutcome {
    match tree {
        UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            let res = plan_use_tree_edits(
                src,
                &p.tree,
                prefix,
                actions,
                matched_keys,
                edits,
                deferred_adds,
                matching_groups,
            );
            prefix.pop();
            res
        }
        UseTree::Name(n) => {
            let sym = n.ident.to_string();
            if sym == "self" || prefix.first().map(String::as_str) != Some("crate") {
                return TreeOutcome::Kept;
            }
            let spec = prefix.join("::");
            let key = RustUseKey {
                specifier: spec,
                orig_name: sym.clone(),
                local_name: sym,
            };
            let Some(action) = actions.get(&key) else {
                return TreeOutcome::Kept;
            };
            matched_keys.insert(key);
            let range = n.ident.span().byte_range();
            match action {
                LeafAction::Keep => TreeOutcome::Kept,
                LeafAction::Remove => TreeOutcome::Empty,
                LeafAction::Rename {
                    new_name,
                    keep_alias,
                } => {
                    let replacement = match keep_alias {
                        Some(alias) if alias != new_name => format!("{new_name} as {alias}"),
                        _ => new_name.clone(),
                    };
                    edits.push(ByteEdit {
                        start: range.start,
                        end: range.end,
                        replacement,
                    });
                    TreeOutcome::Kept
                }
                LeafAction::Move {
                    new_rust_mod,
                    new_name,
                    new_alias,
                } => {
                    deferred_adds.push((new_rust_mod.clone(), new_name.clone(), new_alias.clone()));
                    TreeOutcome::Empty
                }
            }
        }
        UseTree::Rename(r) => {
            if prefix.first().map(String::as_str) != Some("crate") {
                return TreeOutcome::Kept;
            }
            let spec = prefix.join("::");
            let orig_name = r.ident.to_string();
            let local_name = r.rename.to_string();
            let key = RustUseKey {
                specifier: spec,
                orig_name,
                local_name: local_name.clone(),
            };
            let Some(action) = actions.get(&key) else {
                return TreeOutcome::Kept;
            };
            matched_keys.insert(key);
            let ident_range = r.ident.span().byte_range();
            let rename_range = r.rename.span().byte_range();
            match action {
                LeafAction::Keep => TreeOutcome::Kept,
                LeafAction::Remove => TreeOutcome::Empty,
                LeafAction::Rename {
                    new_name,
                    keep_alias,
                } => {
                    let desired_alias = keep_alias.as_deref().unwrap_or(&local_name);
                    if new_name == desired_alias {
                        edits.push(ByteEdit {
                            start: ident_range.start,
                            end: rename_range.end,
                            replacement: new_name.clone(),
                        });
                    } else {
                        edits.push(ByteEdit {
                            start: ident_range.start,
                            end: ident_range.end,
                            replacement: new_name.clone(),
                        });
                    }
                    TreeOutcome::Kept
                }
                LeafAction::Move {
                    new_rust_mod,
                    new_name,
                    new_alias,
                } => {
                    deferred_adds.push((new_rust_mod.clone(), new_name.clone(), new_alias.clone()));
                    TreeOutcome::Empty
                }
            }
        }
        UseTree::Glob(_) => TreeOutcome::Kept,
        UseTree::Group(g) => {
            let group_open = g.brace_token.span.open().byte_range().start;
            let group_close = g.brace_token.span.close().byte_range().start;
            let mut item_spans: Vec<(usize, usize, bool)> = Vec::with_capacity(g.items.len());
            let mut kept_count = 0usize;
            let mut last_kept_end = 0usize;
            for item in &g.items {
                let Some((istart, iend)) = token_stream_bounds(item.to_token_stream()) else {
                    return TreeOutcome::Failed;
                };
                match plan_use_tree_edits(
                    src,
                    item,
                    prefix,
                    actions,
                    matched_keys,
                    edits,
                    deferred_adds,
                    matching_groups,
                ) {
                    TreeOutcome::Empty => item_spans.push((istart, iend, false)),
                    TreeOutcome::Kept => {
                        kept_count += 1;
                        last_kept_end = last_kept_end.max(iend);
                        item_spans.push((istart, iend, true));
                    }
                    TreeOutcome::Failed => return TreeOutcome::Failed,
                }
            }
            if kept_count == 0 {
                return TreeOutcome::Empty;
            }
            if prefix.first().map(String::as_str) == Some("crate") && prefix.len() >= 2 {
                let spec = prefix.join("::");
                matching_groups
                    .entry(spec)
                    .or_insert((group_open, group_close, last_kept_end));
            }
            if kept_count < item_spans.len() {
                let Some(rem_edits) =
                    compute_group_removals(src, group_open, group_close, &item_spans)
                else {
                    return TreeOutcome::Failed;
                };
                edits.extend(rem_edits);
            }
            TreeOutcome::Kept
        }
    }
}

fn single_crate_use_key(tree: &UseTree) -> Option<RustUseKey> {
    let mut prefix = Vec::new();
    let mut cur = tree;
    loop {
        match cur {
            UseTree::Path(p) => {
                prefix.push(p.ident.to_string());
                cur = &p.tree;
            }
            UseTree::Name(n) => {
                if prefix.first().map(String::as_str) != Some("crate") || prefix.len() < 2 {
                    return None;
                }
                let sym = n.ident.to_string();
                if sym == "self" {
                    return None;
                }
                return Some(RustUseKey {
                    specifier: prefix.join("::"),
                    orig_name: sym.clone(),
                    local_name: sym,
                });
            }
            UseTree::Rename(r) => {
                if prefix.first().map(String::as_str) != Some("crate") || prefix.len() < 2 {
                    return None;
                }
                return Some(RustUseKey {
                    specifier: prefix.join("::"),
                    orig_name: r.ident.to_string(),
                    local_name: r.rename.to_string(),
                });
            }
            UseTree::Glob(_) | UseTree::Group(_) => return None,
        }
    }
}

fn format_rust_use_leaf(name: &str, alias: Option<&str>) -> String {
    match alias {
        Some(a) if a != name => format!("{name} as {a}"),
        _ => name.to_string(),
    }
}

fn patch_rust_file_header(
    orig_header: &str,
    orig_header_sep: &str,
    actions: &BTreeMap<RustUseKey, LeafAction>,
    new_imports: &[(String, String, Option<String>)],
    eol: &str,
) -> Option<(String, String)> {
    if exceeds_safe_syn_depth(orig_header) {
        return None;
    }
    let parsed = syn::parse_file(orig_header).ok()?;
    let mut edits: Vec<ByteEdit> = Vec::new();
    let mut matched_keys: BTreeSet<RustUseKey> = BTreeSet::new();
    let mut deferred_adds: Vec<(String, String, Option<String>)> = Vec::new();
    let mut matching_groups: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();
    let mut last_use_end: Option<usize> = None;
    let mut last_header_item_end: Option<usize> = None;
    let mut any_deleted_stmt = false;

    for attr in &parsed.attrs {
        if let Some((_, e)) = token_stream_bounds(attr.to_token_stream()) {
            let end = advance_past_line_ending(orig_header, e);
            last_header_item_end = Some(last_header_item_end.map_or(end, |prev| prev.max(end)));
        }
    }

    for item in &parsed.items {
        let (istart, iend) = token_stream_bounds(item.to_token_stream())?;
        let line_end = advance_past_line_ending(orig_header, iend);
        last_header_item_end =
            Some(last_header_item_end.map_or(line_end, |prev| prev.max(line_end)));

        let Item::Use(u) = item else {
            continue;
        };
        if !matches!(u.vis, Visibility::Inherited) || !u.attrs.is_empty() {
            last_use_end = Some(line_end);
            continue;
        }

        if let Some(single_key) = single_crate_use_key(&u.tree) {
            if let Some(LeafAction::Move {
                new_rust_mod,
                new_name,
                new_alias,
            }) = actions.get(&single_key)
            {
                matched_keys.insert(single_key);
                let leaf = format_rust_use_leaf(new_name, new_alias.as_deref());
                edits.push(ByteEdit {
                    start: istart,
                    end: iend,
                    replacement: format!("use crate::{new_rust_mod}::{leaf};"),
                });
                last_use_end = Some(line_end);
                continue;
            }
        }

        let mut prefix = Vec::new();
        match plan_use_tree_edits(
            orig_header,
            &u.tree,
            &mut prefix,
            actions,
            &mut matched_keys,
            &mut edits,
            &mut deferred_adds,
            &mut matching_groups,
        ) {
            TreeOutcome::Failed => return None,
            TreeOutcome::Empty => {
                let (ds, de) = stmt_deletion_range(orig_header, istart, iend);
                edits.push(ByteEdit {
                    start: ds,
                    end: de,
                    replacement: String::new(),
                });
                any_deleted_stmt = true;
            }
            TreeOutcome::Kept => {
                last_use_end = Some(line_end);
            }
        }
    }

    for (key, action) in actions {
        if !matches!(action, LeafAction::Keep) && !matched_keys.contains(key) {
            return None;
        }
    }

    let mut all_adds: Vec<(String, String, Option<String>)> = deferred_adds;
    all_adds.extend(new_imports.iter().cloned());
    all_adds.sort();
    all_adds.dedup();

    let mut group_inserts: BTreeMap<(usize, usize, usize), Vec<String>> = BTreeMap::new();
    let mut standalone_lines: Vec<String> = Vec::new();
    for (rust_mod, name, alias) in all_adds {
        let spec = format!("crate::{rust_mod}");
        let leaf = format_rust_use_leaf(&name, alias.as_deref());
        if let Some(&group_info) = matching_groups.get(&spec) {
            group_inserts.entry(group_info).or_default().push(leaf);
        } else {
            standalone_lines.push(format!("use {spec}::{leaf};"));
        }
    }

    for ((group_open, group_close, last_kept_end), leaves) in group_inserts {
        if last_kept_end == 0 || last_kept_end > group_close {
            return None;
        }
        let inner = &orig_header[group_open + 1..group_close];
        if inner.contains('\n') {
            let lstart = line_start(orig_header, last_kept_end);
            let line_prefix = &orig_header[lstart..last_kept_end];
            let indent_len = line_prefix.len() - line_prefix.trim_start_matches([' ', '\t']).len();
            let indent = &line_prefix[..indent_len];
            let after = &orig_header[last_kept_end..group_close];
            let ws_before_comma = after.len() - after.trim_start_matches([' ', '\t']).len();
            let (has_comma, after_comma_pos) = if after[ws_before_comma..].starts_with(',') {
                (true, last_kept_end + ws_before_comma + 1)
            } else {
                (false, last_kept_end)
            };
            let insert_pos =
                advance_past_line_ending(orig_header, after_comma_pos).min(group_close);
            if !has_comma {
                edits.push(ByteEdit {
                    start: last_kept_end,
                    end: last_kept_end,
                    replacement: ",".to_string(),
                });
            }
            let mut block = String::new();
            for leaf in &leaves {
                block.push_str(indent);
                block.push_str(leaf);
                if has_comma {
                    block.push(',');
                }
                block.push_str(eol);
            }
            edits.push(ByteEdit {
                start: insert_pos,
                end: insert_pos,
                replacement: block,
            });
        } else {
            let replacement = format!(", {}", leaves.join(", "));
            edits.push(ByteEdit {
                start: last_kept_end,
                end: last_kept_end,
                replacement,
            });
        }
    }

    let mut header_sep = orig_header_sep.to_string();
    let had_standalone_adds = !standalone_lines.is_empty();
    if had_standalone_adds {
        let mut block = String::new();
        for line in &standalone_lines {
            block.push_str(line);
            block.push_str(eol);
        }
        if let Some(pos) = last_use_end {
            edits.push(ByteEdit {
                start: pos,
                end: pos,
                replacement: block,
            });
        } else if let Some(pos) = last_header_item_end {
            let sep_before = if orig_header[..pos].ends_with(&format!("{eol}{eol}")) {
                ""
            } else {
                eol
            };
            edits.push(ByteEdit {
                start: pos,
                end: pos,
                replacement: format!("{sep_before}{block}"),
            });
        } else if !orig_header.trim().is_empty() {
            let sep_before = if orig_header.ends_with(&format!("{eol}{eol}")) {
                ""
            } else if orig_header.ends_with('\n') {
                eol
            } else {
                ""
            };
            let pos = orig_header.len();
            edits.push(ByteEdit {
                start: pos,
                end: pos,
                replacement: format!("{sep_before}{block}"),
            });
            if header_sep.is_empty() {
                header_sep = eol.to_string();
            }
        } else {
            edits.push(ByteEdit {
                start: 0,
                end: 0,
                replacement: block,
            });
            header_sep = eol.to_string();
        }
    }

    let mut patched = apply_byte_edits(orig_header, edits)?;
    if any_deleted_stmt && !had_standalone_adds {
        if patched.trim().is_empty() {
            patched.clear();
            header_sep.clear();
        } else {
            let double_eol = format!("{eol}{eol}");
            while patched.ends_with(&double_eol) && header_sep.starts_with(eol) {
                patched.truncate(patched.len() - eol.len());
            }
        }
    }

    if syn::parse_file(&patched).is_err() {
        return None;
    }

    Some((patched, header_sep))
}

fn render_rust_node_incremental(
    node: &SemanticNode,
    graph: &SemanticGraph,
    preserved_local_names: &BTreeMap<NodeId, String>,
    qualified_mod_moves: &BTreeMap<NodeId, (String, String)>,
) -> Result<Option<String>, String> {
    if !node.is_span_indexed() || node.symbol_spans.is_empty() {
        return render_rust_node_capture_safe(node, graph).map(Some);
    }

    let mut working = node.clone();
    if !qualified_mod_moves.is_empty() {
        let mut path_edits: Vec<ByteEdit> = Vec::new();
        for span in &working.symbol_spans {
            if span.binding_mode != SpanBindingMode::QualifiedSegment {
                continue;
            }
            let Some(target_id) = span.target_node_id() else {
                continue;
            };
            let Some((old_mod, new_mod)) = qualified_mod_moves.get(target_id) else {
                continue;
            };
            let expected_prefix = format!("crate::{old_mod}::");
            if span.start <= working.body.len()
                && working.body.is_char_boundary(span.start)
                && working.body[..span.start].ends_with(&expected_prefix)
            {
                let start = span.start - expected_prefix.len();
                path_edits.push(ByteEdit {
                    start,
                    end: span.start,
                    replacement: format!("crate::{new_mod}::"),
                });
            } else {
                return Ok(None);
            }
        }
        if !path_edits.is_empty() {
            path_edits.sort_by_key(|e| (e.start, e.end));
            let mut new_body = String::with_capacity(working.body.len() + 16);
            let mut cursor = 0usize;
            let mut shifts: Vec<(usize, isize)> = Vec::new();
            for edit in &path_edits {
                if edit.start < cursor || edit.end > working.body.len() {
                    return Ok(None);
                }
                new_body.push_str(&working.body[cursor..edit.start]);
                new_body.push_str(&edit.replacement);
                let delta = edit.replacement.len() as isize - (edit.end - edit.start) as isize;
                shifts.push((edit.end, delta));
                cursor = edit.end;
            }
            new_body.push_str(&working.body[cursor..]);
            for span in &mut working.symbol_spans {
                let mut total_delta = 0isize;
                for &(at, delta) in &shifts {
                    if span.start >= at {
                        total_delta += delta;
                    }
                }
                span.start = (span.start as isize + total_delta) as usize;
                span.end = (span.end as isize + total_delta) as usize;
            }
            working.body = new_body;
        }
    }

    let mut alias_edits: Vec<ByteEdit> = Vec::new();
    let mut remove_span_indices: BTreeSet<usize> = BTreeSet::new();
    for (idx, span) in working.symbol_spans.iter().enumerate() {
        if span.binding_mode == SpanBindingMode::QualifiedSegment {
            continue;
        }
        let Some(target_id) = span.target_node_id() else {
            continue;
        };
        if let Some(local_alias) = preserved_local_names.get(target_id) {
            if span.end <= working.body.len()
                && working.body.is_char_boundary(span.start)
                && working.body.is_char_boundary(span.end)
            {
                let orig = &working.body[span.start..span.end];
                if orig != local_alias.as_str() {
                    alias_edits.push(ByteEdit {
                        start: span.start,
                        end: span.end,
                        replacement: local_alias.clone(),
                    });
                }
                remove_span_indices.insert(idx);
            }
        }
    }

    if !alias_edits.is_empty() {
        alias_edits.sort_by_key(|e| (e.start, e.end));
        let mut new_body = String::with_capacity(working.body.len() + 16);
        let mut cursor = 0usize;
        let mut shifts: Vec<(usize, isize)> = Vec::new();
        for edit in &alias_edits {
            if edit.start < cursor || edit.end > working.body.len() {
                return Ok(None);
            }
            new_body.push_str(&working.body[cursor..edit.start]);
            new_body.push_str(&edit.replacement);
            let delta = edit.replacement.len() as isize - (edit.end - edit.start) as isize;
            shifts.push((edit.end, delta));
            cursor = edit.end;
        }
        new_body.push_str(&working.body[cursor..]);
        let mut retained = Vec::new();
        for (idx, mut span) in working.symbol_spans.into_iter().enumerate() {
            if remove_span_indices.contains(&idx) {
                continue;
            }
            let mut total_delta = 0isize;
            for &(at, delta) in &shifts {
                if span.start >= at {
                    total_delta += delta;
                }
            }
            span.start = (span.start as isize + total_delta) as usize;
            span.end = (span.end as isize + total_delta) as usize;
            retained.push(span);
        }
        working.body = new_body;
        working.symbol_spans = retained;
    } else if !remove_span_indices.is_empty() {
        working.symbol_spans = working
            .symbol_spans
            .into_iter()
            .enumerate()
            .filter(|(idx, _)| !remove_span_indices.contains(idx))
            .map(|(_, s)| s)
            .collect();
    }

    render_rust_node_capture_safe(&working, graph).map(Some)
}

/// Legacy PR #321 exact round-trip path when `file_header` is absent.
fn try_project_legacy_pr321_rust(
    graph: &SemanticGraph,
    module: &str,
    exact_path: &str,
    rs_nodes: &[&SemanticNode],
    head_layout: &SourceLayout,
) -> Result<Option<String>, String> {
    if rs_nodes.iter().any(|n| n.source_layout.is_none())
        || head_layout.module_node_ids.len() != rs_nodes.len()
    {
        return Ok(None);
    }
    let by_id: BTreeMap<&str, &SemanticNode> =
        rs_nodes.iter().map(|n| (n.id.as_str(), *n)).collect();
    let mut ordered_nodes = Vec::with_capacity(rs_nodes.len());
    let mut seen_ids = BTreeSet::new();
    for id in &head_layout.module_node_ids {
        let Some(&node) = by_id.get(id.as_str()) else {
            return Ok(None);
        };
        if !seen_ids.insert(id.as_str()) || node.file_path.as_deref() != Some(exact_path) {
            return Ok(None);
        }
        ordered_nodes.push(node);
    }
    if head_layout.projection_digest.as_deref()
        != Some(compute_module_projection_digest(&ordered_nodes).as_str())
    {
        return Ok(None);
    }

    let mut current_used_deps = BTreeSet::new();
    for n in &ordered_nodes {
        for e in &n.edges {
            if e.to.starts_with("effect:") {
                continue;
            }
            let Some(target) = graph.get_node(&e.to) else {
                return Ok(None);
            };
            if target.is_opaque_scope() {
                return Ok(None);
            }
            if target.language == "rs"
                && target.kind != NodeKind::Asset
                && !target.kind.is_polyglot_resource()
                && !target.kind.is_secret()
                && target.module != module
            {
                current_used_deps.insert(SourceImportDep {
                    node_id: ket_core::SharedStr::new(&target.id),
                    module: target.module.clone(),
                    file_path: target.file_path.clone(),
                    name: target.name.clone(),
                    kind: target.kind.clone(),
                    used: true,
                    target_is_body_only: target.is_body_only(),
                    local_name: None,
                    specifier: None,
                    is_type_only: false,
                    is_default: false,
                });
            }
        }
        for span in &n.symbol_spans {
            if let Some(target_id) = span.target_node_id() {
                let Some(target) = graph.get_node(target_id) else {
                    return Ok(None);
                };
                if target.is_opaque_scope() {
                    return Ok(None);
                }
                if target.language == "rs"
                    && target.kind != NodeKind::Asset
                    && !target.kind.is_polyglot_resource()
                    && !target.kind.is_secret()
                    && target.module != module
                {
                    current_used_deps.insert(SourceImportDep {
                        node_id: ket_core::SharedStr::new(&target.id),
                        module: target.module.clone(),
                        file_path: target.file_path.clone(),
                        name: target.name.clone(),
                        kind: target.kind.clone(),
                        used: true,
                        target_is_body_only: target.is_body_only(),
                        local_name: None,
                        specifier: None,
                        is_type_only: false,
                        is_default: false,
                    });
                }
            }
        }
    }

    let mut recorded_used_deps = BTreeSet::new();
    for dep in &head_layout.import_deps {
        if dep.used {
            recorded_used_deps.insert(dep.clone());
        } else {
            let Some(target) = graph.get_node(&dep.node_id) else {
                return Ok(None);
            };
            if target.is_opaque_scope()
                || target.language != "rs"
                || target.module != dep.module
                || target.file_path != dep.file_path
                || target.name != dep.name
                || target.kind != dep.kind
                || target.is_body_only() != dep.target_is_body_only
            {
                return Ok(None);
            }
        }
    }
    if current_used_deps != recorded_used_deps {
        return Ok(None);
    }

    let mut preserved_aliases = BTreeMap::new();
    for n in &ordered_nodes {
        for span in &n.symbol_spans {
            if let SymbolRefTarget::Node { node_id } = &span.target {
                if let Some(target) = graph.get_node(node_id) {
                    if target.module != n.module
                        && span.end <= n.body.len()
                        && n.body.is_char_boundary(span.start)
                        && n.body.is_char_boundary(span.end)
                        && &n.body[span.start..span.end] != target.name.as_str()
                    {
                        preserved_aliases.insert(
                            node_id.to_string(),
                            n.body[span.start..span.end].to_string(),
                        );
                    }
                }
            }
        }
    }

    let mut code = String::new();
    let total = ordered_nodes.len();
    for (idx, node) in ordered_nodes.into_iter().enumerate() {
        let layout = node
            .source_layout
            .as_ref()
            .ok_or_else(|| "Missing source layout".to_string())?;
        code.push_str(&layout.prefix);
        let Some(rendered) =
            render_rust_node_incremental(node, graph, &preserved_aliases, &BTreeMap::new())?
        else {
            return Ok(None);
        };
        code.push_str(&rendered);
        if idx + 1 == total {
            code.push_str(&layout.suffix);
        }
    }
    Ok(Some(code))
}

/// Attempt incremental preserved projection for a Rust module.
///
/// Returns `Ok(Some(code))` when the module can be projected incrementally with untouched
/// regions preserved byte-for-byte, or `Ok(None)` when deterministic full-module fallback
/// is required.
pub(crate) fn try_project_incremental_rust_module(
    graph: &SemanticGraph,
    module: &str,
    exact_path: &str,
    rs_nodes: &[&SemanticNode],
) -> Result<Option<String>, String> {
    if rs_nodes.is_empty()
        || rs_nodes
            .iter()
            .any(|n| n.is_body_only() || n.is_opaque_scope())
    {
        return Ok(None);
    }

    let Some(head_layout) = rs_nodes
        .iter()
        .filter_map(|n| n.source_layout.as_ref())
        .find(|l| {
            !l.module_node_ids.is_empty()
                && l.module.as_deref() == Some(module)
                && l.file_path.as_deref() == Some(exact_path)
        })
    else {
        return Ok(None);
    };

    let (Some(orig_header), Some(orig_header_sep), Some(file_suffix)) = (
        head_layout.file_header.as_deref(),
        head_layout.header_sep.as_deref(),
        head_layout.file_suffix.as_deref(),
    ) else {
        return try_project_legacy_pr321_rust(graph, module, exact_path, rs_nodes, head_layout);
    };

    let by_id: BTreeMap<&str, &SemanticNode> =
        rs_nodes.iter().map(|n| (n.id.as_str(), *n)).collect();

    let mut surviving_map: BTreeMap<&str, &SemanticNode> = BTreeMap::new();
    let mut surviving_ordered: Vec<&SemanticNode> = Vec::new();
    for id in &head_layout.module_node_ids {
        if let Some(&node) = by_id.get(id.as_str()) {
            let Some(ref layout) = node.source_layout else {
                continue;
            };
            if node.file_path.as_deref() != Some(exact_path) {
                return Ok(None);
            }
            if layout.node_projection_digest.as_deref()
                != Some(compute_node_projection_digest(node).as_str())
            {
                return Ok(None);
            }
            if surviving_map.insert(node.id.as_str(), node).is_none() {
                surviving_ordered.push(node);
            }
        }
    }
    if surviving_ordered.is_empty() {
        return Ok(None);
    }

    let mut added: Vec<&SemanticNode> = rs_nodes
        .iter()
        .copied()
        .filter(|n| !surviving_map.contains_key(n.id.as_str()))
        .collect();
    for n in &added {
        if n.file_path.as_deref() != Some(exact_path) {
            return Ok(None);
        }
    }
    added.sort_by(|a, b| {
        a.order_rank
            .unwrap_or(i64::MAX)
            .cmp(&b.order_rank.unwrap_or(i64::MAX))
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut current_targets: BTreeMap<NodeId, (&SemanticNode, bool)> = BTreeMap::new();
    for &n in surviving_ordered.iter().chain(added.iter()) {
        let mut span_modes_by_target: BTreeMap<&str, (bool, bool)> = BTreeMap::new();
        for span in &n.symbol_spans {
            if let Some(target_id) = span.target_node_id() {
                let entry = span_modes_by_target
                    .entry(target_id)
                    .or_insert((false, false));
                if span.binding_mode == SpanBindingMode::QualifiedSegment {
                    entry.1 = true;
                } else {
                    entry.0 = true;
                }
            }
        }

        let mut referenced_ids: BTreeSet<&str> = BTreeSet::new();
        for e in &n.edges {
            if !e.to.starts_with("effect:") {
                referenced_ids.insert(e.to.as_str());
            }
        }
        for target_id in span_modes_by_target.keys() {
            referenced_ids.insert(target_id);
        }

        for target_id in referenced_ids {
            let Some(target) = graph.get_node(target_id) else {
                return Ok(None);
            };
            if target.is_opaque_scope() {
                return Ok(None);
            }
            if target.language == "rs"
                && target.kind != NodeKind::Asset
                && !target.kind.is_polyglot_resource()
                && !target.kind.is_secret()
                && target.module != module
            {
                let needs_unqualified = span_modes_by_target
                    .get(target_id)
                    .is_none_or(|&(has_unqual, has_qual)| has_unqual || !has_qual);
                current_targets
                    .entry(target.id.clone())
                    .and_modify(|(_, unqual)| *unqual |= needs_unqualified)
                    .or_insert((target, needs_unqualified));
            }
        }
    }

    for dep in &head_layout.import_deps {
        if let Some(target) = graph.get_node(&dep.node_id) {
            if target.is_opaque_scope() || target.is_body_only() != dep.target_is_body_only {
                return Ok(None);
            }
        }
    }
    for &(target, _) in current_targets.values() {
        if target.is_body_only() || target.is_opaque_scope() {
            return Ok(None);
        }
    }

    let mut deps_by_node: BTreeMap<&str, Vec<&SourceImportDep>> = BTreeMap::new();
    for dep in &head_layout.import_deps {
        deps_by_node
            .entry(dep.node_id.as_str())
            .or_default()
            .push(dep);
    }

    let mut any_import_change = false;
    for dep in &head_layout.import_deps {
        let Some(target) = graph.get_node(&dep.node_id) else {
            any_import_change = true;
            break;
        };
        let now_used = current_targets.contains_key(dep.node_id.as_str());
        if target.language != "rs"
            || target.module != dep.module
            || target.file_path != dep.file_path
            || target.name != dep.name
            || target.kind != dep.kind
            || (dep.used && !now_used)
        {
            any_import_change = true;
            break;
        }
    }
    if !any_import_change {
        for (target_id, &(_, needs_unqualified)) in &current_targets {
            if needs_unqualified
                && !head_layout
                    .import_deps
                    .iter()
                    .any(|d| d.node_id == *target_id && d.specifier.is_some())
            {
                any_import_change = true;
                break;
            }
        }
    }

    let eol = detect_eol(
        orig_header,
        orig_header_sep,
        file_suffix,
        &surviving_ordered,
    );
    let mut preserved_local_names: BTreeMap<NodeId, String> = BTreeMap::new();
    let mut qualified_mod_moves: BTreeMap<NodeId, (String, String)> = BTreeMap::new();

    let (patched_header, patched_header_sep) = if any_import_change {
        let mut bound_names: BTreeSet<String> = rs_nodes.iter().map(|n| n.name.clone()).collect();
        for dep in &head_layout.import_deps {
            if dep.specifier.is_none() {
                continue;
            }
            if let Some(target) = graph.get_node(&dep.node_id) {
                let now_used = current_targets.contains_key(dep.node_id.as_str());
                let removed = target.module == module
                    || (dep.used && !now_used)
                    || (!dep.used
                        && (target.module != dep.module || target.file_path != dep.file_path));
                if !removed && target.name == dep.name {
                    bound_names.insert(dep.local_name.clone().unwrap_or_else(|| dep.name.clone()));
                }
            }
        }

        let mut actions: BTreeMap<RustUseKey, LeafAction> = BTreeMap::new();
        let mut covered_target_ids: BTreeSet<NodeId> = BTreeSet::new();
        let mut multi_binding_ids: BTreeSet<NodeId> = BTreeSet::new();

        for dep in &head_layout.import_deps {
            let target = graph.get_node(&dep.node_id);
            let now_used = current_targets.contains_key(dep.node_id.as_str());
            let Some(ref spec) = dep.specifier else {
                if now_used {
                    if let Some(t) = target {
                        if t.module != dep.module {
                            qualified_mod_moves.insert(
                                dep.node_id.to_string(),
                                (rust_mod_path(&dep.module), rust_mod_path(&t.module)),
                            );
                        }
                    }
                }
                continue;
            };

            let orig_local = dep.local_name.clone().unwrap_or_else(|| dep.name.clone());
            let key = RustUseKey {
                specifier: spec.to_string(),
                orig_name: dep.name.clone(),
                local_name: orig_local.clone(),
            };

            let Some(t) = target else {
                actions.insert(key, LeafAction::Remove);
                continue;
            };
            if t.language != "rs" {
                return Ok(None);
            }
            if t.module == module || (dep.used && !now_used) {
                actions.insert(key, LeafAction::Remove);
                continue;
            }
            if !dep.used && (t.module != dep.module || t.file_path != dep.file_path) {
                actions.insert(key, LeafAction::Remove);
                continue;
            }

            if !covered_target_ids.insert(dep.node_id.to_string()) {
                multi_binding_ids.insert(dep.node_id.to_string());
            }

            if t.module != dep.module || t.file_path != dep.file_path {
                let new_rust_mod = rust_mod_path(&t.module);
                let new_alias = if dep.local_name.is_some() {
                    (orig_local != t.name).then_some(orig_local)
                } else if t.name != dep.name && bound_names.contains(&t.name) {
                    Some(orig_local)
                } else {
                    bound_names.insert(t.name.clone());
                    None
                };
                if let Some(ref alias) = new_alias {
                    preserved_local_names.insert(dep.node_id.to_string(), alias.clone());
                }
                actions.insert(
                    key,
                    LeafAction::Move {
                        new_rust_mod,
                        new_name: t.name.clone(),
                        new_alias,
                    },
                );
            } else if t.name != dep.name {
                let keep_alias = if dep.local_name.is_some() {
                    (orig_local != t.name).then_some(orig_local)
                } else if bound_names.contains(&t.name) {
                    Some(orig_local)
                } else {
                    bound_names.insert(t.name.clone());
                    None
                };
                if let Some(ref alias) = keep_alias {
                    preserved_local_names.insert(dep.node_id.to_string(), alias.clone());
                }
                actions.insert(
                    key,
                    LeafAction::Rename {
                        new_name: t.name.clone(),
                        keep_alias,
                    },
                );
            } else {
                if let Some(ref alias) = dep.local_name {
                    preserved_local_names.insert(dep.node_id.to_string(), alias.clone());
                }
                actions.insert(key, LeafAction::Keep);
            }
        }

        if !multi_binding_ids.is_empty() {
            for id in &multi_binding_ids {
                preserved_local_names.remove(id);
            }
        }

        let mut new_imports: Vec<(String, String, Option<String>)> = Vec::new();
        for (target_id, &(target, needs_unqualified)) in &current_targets {
            if needs_unqualified && !covered_target_ids.contains(target_id) {
                if bound_names.contains(&target.name) {
                    return Ok(None);
                }
                bound_names.insert(target.name.clone());
                new_imports.push((rust_mod_path(&target.module), target.name.clone(), None));
            }
        }

        let header_needs_patch =
            actions.values().any(|a| !matches!(a, LeafAction::Keep)) || !new_imports.is_empty();

        if header_needs_patch {
            let Some((h, sep)) =
                patch_rust_file_header(orig_header, orig_header_sep, &actions, &new_imports, eol)
            else {
                return Ok(None);
            };
            (h, sep)
        } else {
            (orig_header.to_string(), orig_header_sep.to_string())
        }
    } else {
        for dep in &head_layout.import_deps {
            if let Some(ref alias) = dep.local_name {
                if deps_by_node.get(dep.node_id.as_str()).map_or(0, Vec::len) == 1 {
                    preserved_local_names.insert(dep.node_id.to_string(), alias.clone());
                }
            }
        }
        (orig_header.to_string(), orig_header_sep.to_string())
    };

    let header_sep_changed = patched_header_sep != orig_header_sep;
    let mut code = patched_header;
    let mut emitted_any = false;
    let mut prev_was_removed = false;

    for id in &head_layout.module_node_ids {
        let Some(&node) = surviving_map.get(id.as_str()) else {
            prev_was_removed = true;
            continue;
        };
        let layout = node
            .source_layout
            .as_ref()
            .ok_or_else(|| "Missing source layout".to_string())?;
        let sep_len = if layout.prefix_sep_len <= layout.prefix.len()
            && layout.prefix.is_char_boundary(layout.prefix_sep_len)
        {
            layout.prefix_sep_len
        } else {
            0
        };
        let sep = &layout.prefix[..sep_len];
        let attached = &layout.prefix[sep_len..];

        if !emitted_any {
            if prev_was_removed {
                let cleaned_sep = strip_leading_same_line_tail(sep);
                if cleaned_sep.trim().is_empty() {
                    if !code.is_empty() {
                        code.push_str(&patched_header_sep);
                    }
                } else {
                    if !code.is_empty() {
                        code.push_str(&patched_header_sep);
                    }
                    code.push_str(strip_leading_newlines(cleaned_sep));
                }
                code.push_str(attached);
            } else if header_sep_changed {
                code.push_str(&patched_header_sep);
                code.push_str(attached);
            } else {
                code.push_str(&layout.prefix);
            }
        } else if prev_was_removed {
            let cleaned_sep = strip_leading_same_line_tail(sep);
            code.push_str(cleaned_sep);
            code.push_str(attached);
        } else {
            code.push_str(&layout.prefix);
        }

        let Some(rendered) = render_rust_node_incremental(
            node,
            graph,
            &preserved_local_names,
            &qualified_mod_moves,
        )?
        else {
            return Ok(None);
        };
        code.push_str(&rendered);
        emitted_any = true;
        prev_was_removed = false;
    }

    for node in added {
        let Some(rendered) = render_rust_node_incremental(
            node,
            graph,
            &preserved_local_names,
            &qualified_mod_moves,
        )?
        else {
            return Ok(None);
        };
        let trimmed = rendered.trim();
        if trimmed.is_empty() {
            continue;
        }
        if emitted_any {
            code.push_str(eol);
            code.push_str(eol);
        } else if !code.is_empty() {
            code.push_str(&patched_header_sep);
        }
        if let Some(trivia) = node
            .leading_trivia
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            code.push_str(&normalize_eol(trivia, eol));
            code.push_str(eol);
        }
        code.push_str(&normalize_eol(trimmed, eol));
        emitted_any = true;
    }

    code.push_str(file_suffix);
    Ok(Some(code))
}
