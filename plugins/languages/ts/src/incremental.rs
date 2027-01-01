//! Incremental preserved projection for TypeScript / TSX / JavaScript modules.
//!
//! Uses persisted [`SourceLayout`] frames plus the current [`SemanticGraph`] to patch
//! only affected declarations, references, and `import` statements while keeping untouched
//! regions byte-identical (comments, whitespace, CRLF/LF, directives, side-effect imports,
//! import grouping, aliases, and declaration order). Falls back deterministically
//! (`Ok(None)`) whenever safe reconstruction is impossible.

use crate::ts::relative_import_specifier;
use crate::ts_scope::render_ts_node_capture_safe;
use ket_core::{
    compute_module_projection_digest, compute_node_projection_digest, NodeId, NodeKind,
    SemanticGraph, SemanticNode, SharedStr, SourceImportDep, SourceLayout, SymbolRefTarget,
    SymbolSpanKind,
};
use oxc_allocator::Allocator;
use oxc_ast::ast::{ImportDeclarationSpecifier, Statement};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone)]
pub(crate) struct TsLookupEntry {
    pub id: SharedStr,
    pub module: SharedStr,
    pub kind: NodeKind,
    pub file_path: SharedStr,
    pub name: String,
}

#[derive(Debug, Clone)]
pub(crate) struct ResolvedTsImport {
    pub specifier: String,
    pub local_name: String,
    pub imported_name: String,
    pub is_type_only: bool,
    pub is_default: bool,
    pub target: TsLookupEntry,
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

/// Walk backwards from `decl_start` (stopping at `floor`) across any immediately adjacent
/// `//` or `/* ... */` / `/** ... */` comments with no intervening blank line.
fn scan_ts_attached_trivia_start(source: &str, floor: usize, decl_start: usize) -> usize {
    let mut attached = line_start(source, decl_start).max(floor);
    while attached > floor {
        let prev_chunk = strip_single_trailing_eol(&source[floor..attached]);
        let prev_rel_start = prev_chunk.rfind('\n').map_or(0, |nl| nl + 1);
        let prev_line_start = floor + prev_rel_start;
        let prev_line = &prev_chunk[prev_rel_start..];
        let trimmed = prev_line.trim();
        if trimmed.is_empty() {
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
pub(crate) fn attach_ts_source_layouts(
    source: &str,
    module: &str,
    rel: &str,
    header_end_floor: usize,
    offsets: &[(usize, usize)],
    nodes: &mut [SemanticNode],
    resolved_targets: &BTreeMap<SharedStr, TsLookupEntry>,
    resolved_imports: &[ResolvedTsImport],
) {
    let layout_valid = !nodes.is_empty() && {
        let mut cursor = 0usize;
        nodes.iter().zip(offsets.iter()).all(|(n, &(s, e))| {
            let ok = s >= cursor
                && s <= e
                && e <= source.len()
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
    for imp in resolved_imports {
        let target = &imp.target;
        if target.module == module {
            continue;
        }
        let alias = if imp.is_default {
            Some(imp.local_name.clone())
        } else {
            (imp.local_name != imp.imported_name).then(|| imp.local_name.clone())
        };
        dep_set.insert(SourceImportDep {
            node_id: target.id.clone(),
            module: target.module.clone(),
            file_path: Some(target.file_path.clone()),
            name: target.name.clone(),
            kind: target.kind.clone(),
            used: used_ids.contains(&target.id),
            target_is_body_only: false,
            local_name: alias,
            specifier: Some(SharedStr::new(&imp.specifier)),
            is_type_only: imp.is_type_only,
            is_default: imp.is_default,
        });
    }
    let import_deps: Vec<SourceImportDep> = dep_set.into_iter().collect();

    let trivially_canonical = nodes.len() == 1
        && offsets[0].0 == 0
        && &source[offsets[0].1..] == "\n"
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
    for (idx, &(s, _)) in offsets.iter().enumerate() {
        let floor = if idx == 0 {
            header_end_floor.min(s)
        } else {
            offsets[idx - 1].1
        };
        let attached = scan_ts_attached_trivia_start(source, floor, s);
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
    let file_suffix = ket_core::SharedStr::new(&source[offsets[total - 1].1..]);

    let module_node_ids: Vec<ket_core::SharedStr> =
        nodes.iter().map(|n| ket_core::SharedStr::new(&n.id)).collect();
    let node_refs: Vec<&SemanticNode> = nodes.iter().collect();
    let projection_digest = compute_module_projection_digest(&node_refs);

    for (idx, (node, &(s, _))) in nodes.iter_mut().zip(offsets.iter()).enumerate() {
        let prefix_start = if idx == 0 {
            header_end
        } else {
            offsets[idx - 1].1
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelSpecifierStyle {
    KeepTs,
    MapToJs,
    Extensionless,
}

#[derive(Debug, Clone, Copy)]
struct TsImportStyle {
    quote: char,
    semi: bool,
    ext_style: RelSpecifierStyle,
}

impl TsImportStyle {
    fn format_relative_specifier(self, from_path: &str, to_path: &str) -> String {
        let raw = relative_import_specifier(from_path, to_path);
        match self.ext_style {
            RelSpecifierStyle::KeepTs => raw,
            RelSpecifierStyle::MapToJs => {
                if let Some(stem) = raw.strip_suffix(".tsx").or_else(|| raw.strip_suffix(".ts")) {
                    format!("{stem}.js")
                } else {
                    raw
                }
            }
            RelSpecifierStyle::Extensionless => raw
                .strip_suffix(".tsx")
                .or_else(|| raw.strip_suffix(".ts"))
                .unwrap_or(&raw)
                .to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct TsImportKey {
    specifier: String,
    imported_name: String,
    local_name: String,
    is_default: bool,
}

#[derive(Debug, Clone)]
enum TsSpecAction {
    Keep,
    Remove,
    Rename {
        new_imported: String,
        keep_alias: Option<String>,
    },
    Move {
        new_specifier: String,
        new_imported: String,
        new_alias: Option<String>,
        is_type_only: bool,
        is_default: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct NewTsImportItem {
    specifier: String,
    imported_name: String,
    local_alias: Option<String>,
    is_type_only: bool,
    is_default: bool,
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

fn compute_named_removals(
    src: &str,
    brace_open: usize,
    brace_close: usize,
    items: &[(usize, usize, bool)],
) -> Option<Vec<ByteEdit>> {
    let first_kept = items.iter().position(|&(_, _, kept)| kept)?;
    let inner = &src[brace_open + 1..brace_close];
    let is_multiline = inner.contains('\n');

    let mut edits = Vec::new();
    for (idx, &(es, ee, kept)) in items.iter().enumerate() {
        if kept {
            continue;
        }
        if is_multiline {
            let lstart = line_start(src, es);
            if lstart > brace_open && src[lstart..es].trim().is_empty() {
                let after_entry = &src[ee..brace_close];
                let ws = after_entry.len() - after_entry.trim_start_matches([' ', '\t']).len();
                let mut del_end = ee + ws;
                if src[del_end..brace_close].starts_with(',') {
                    del_end += 1;
                }
                let tail = &src[del_end..brace_close];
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

fn detect_ts_import_style(orig_header: &str, exact_path: &str) -> TsImportStyle {
    let allocator = Allocator::default();
    let source_type = SourceType::from_path(exact_path).unwrap_or_else(|_| SourceType::tsx());
    let ret = Parser::new(&allocator, orig_header, source_type).parse();
    let mut single_quotes = 0usize;
    let mut double_quotes = 0usize;
    let mut with_semi = 0usize;
    let mut without_semi = 0usize;
    let mut saw_rel = false;
    let mut saw_typescript_suffix = false;
    let mut saw_javascript_suffix = false;

    for stmt in &ret.program.body {
        let Statement::ImportDeclaration(imp) = stmt else {
            continue;
        };
        let raw_src = &orig_header[imp.source.span.start as usize..imp.source.span.end as usize];
        if raw_src.starts_with('\'') {
            single_quotes += 1;
        } else if raw_src.starts_with('"') {
            double_quotes += 1;
        }
        let raw_stmt = &orig_header[imp.span.start as usize..imp.span.end as usize];
        if raw_stmt.trim_end().ends_with(';') {
            with_semi += 1;
        } else {
            without_semi += 1;
        }
        let spec = imp.source.value.as_str();
        if spec.starts_with('.') {
            saw_rel = true;
            let ext = std::path::Path::new(spec)
                .extension()
                .and_then(|e| e.to_str());
            if ext.is_some_and(|e| e.eq_ignore_ascii_case("ts") || e.eq_ignore_ascii_case("tsx")) {
                saw_typescript_suffix = true;
            } else if ext.is_some_and(|e| {
                e.eq_ignore_ascii_case("js")
                    || e.eq_ignore_ascii_case("jsx")
                    || e.eq_ignore_ascii_case("mjs")
                    || e.eq_ignore_ascii_case("cjs")
            }) {
                saw_javascript_suffix = true;
            }
        }
    }

    let quote = if single_quotes > double_quotes {
        '\''
    } else {
        '"'
    };
    let semi = !(without_semi > 0 && with_semi == 0);
    let ext_style = if !saw_rel {
        RelSpecifierStyle::KeepTs
    } else if saw_javascript_suffix && !saw_typescript_suffix {
        RelSpecifierStyle::MapToJs
    } else if saw_typescript_suffix {
        RelSpecifierStyle::KeepTs
    } else {
        RelSpecifierStyle::Extensionless
    };

    TsImportStyle {
        quote,
        semi,
        ext_style,
    }
}

fn format_ts_named_spec(imported: &str, alias: Option<&str>) -> String {
    match alias {
        Some(a) if a != imported => format!("{imported} as {a}"),
        _ => imported.to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
fn patch_ts_file_header(
    orig_header: &str,
    orig_header_sep: &str,
    exact_path: &str,
    style: TsImportStyle,
    actions: &BTreeMap<TsImportKey, TsSpecAction>,
    new_imports: &[NewTsImportItem],
    eol: &str,
) -> Option<(String, String)> {
    let allocator = Allocator::default();
    let source_type = SourceType::from_path(exact_path).unwrap_or_else(|_| SourceType::tsx());
    let ret = Parser::new(&allocator, orig_header, source_type).parse();
    if !ret.errors.is_empty() {
        return None;
    }

    let mut edits: Vec<ByteEdit> = Vec::new();
    let mut matched_keys: BTreeSet<TsImportKey> = BTreeSet::new();
    let mut deferred_adds: Vec<NewTsImportItem> = Vec::new();
    let mut existing_named_groups: BTreeMap<(String, bool), (usize, usize, usize)> =
        BTreeMap::new();
    let mut last_import_end: Option<usize> = None;
    let mut last_directive_end: Option<usize> = None;
    let mut any_deleted_stmt = false;

    if let Some(last_dir) = ret.program.directives.last() {
        last_directive_end = Some(advance_past_line_ending(
            orig_header,
            last_dir.span.end as usize,
        ));
    }

    let mut surviving_specifiers: BTreeSet<&str> = BTreeSet::new();
    for stmt in &ret.program.body {
        if let Statement::ImportDeclaration(imp) = stmt {
            surviving_specifiers.insert(imp.source.value.as_str());
        }
    }

    for stmt in &ret.program.body {
        let Statement::ImportDeclaration(imp) = stmt else {
            continue;
        };
        let imp_start = imp.span.start as usize;
        let imp_end = imp.span.end as usize;
        let line_end = advance_past_line_ending(orig_header, imp_end);
        let spec_str = imp.source.value.as_str();
        let stmt_is_type = imp.import_kind.is_type();

        let Some(ref specs) = imp.specifiers else {
            last_import_end = Some(line_end);
            continue;
        };
        if specs.is_empty() {
            last_import_end = Some(line_end);
            continue;
        }

        let mut all_move_target: Option<String> = None;
        let mut can_move_in_place = true;
        for sp in specs {
            let key = match sp {
                ImportDeclarationSpecifier::ImportDefaultSpecifier(d) => TsImportKey {
                    specifier: spec_str.to_string(),
                    imported_name: "default".to_string(),
                    local_name: d.local.name.as_str().to_string(),
                    is_default: true,
                },
                ImportDeclarationSpecifier::ImportSpecifier(named) => TsImportKey {
                    specifier: spec_str.to_string(),
                    imported_name: named.imported.name().as_str().to_string(),
                    local_name: named.local.name.as_str().to_string(),
                    is_default: false,
                },
                ImportDeclarationSpecifier::ImportNamespaceSpecifier(_) => {
                    can_move_in_place = false;
                    break;
                }
            };
            if let Some(TsSpecAction::Move {
                new_specifier,
                is_default,
                ..
            }) = actions.get(&key)
            {
                if *is_default != key.is_default
                    || surviving_specifiers.contains(new_specifier.as_str())
                {
                    can_move_in_place = false;
                    break;
                }
                match &all_move_target {
                    None => all_move_target = Some(new_specifier.clone()),
                    Some(prev) if prev == new_specifier => {}
                    Some(_) => {
                        can_move_in_place = false;
                        break;
                    }
                }
            } else {
                can_move_in_place = false;
                break;
            }
        }

        if can_move_in_place {
            if let Some(new_spec) = all_move_target {
                let src_start = imp.source.span.start as usize;
                let src_end = imp.source.span.end as usize;
                if src_end >= src_start + 2 {
                    edits.push(ByteEdit {
                        start: src_start + 1,
                        end: src_end - 1,
                        replacement: new_spec,
                    });
                } else {
                    return None;
                }
                for sp in specs {
                    match sp {
                        ImportDeclarationSpecifier::ImportDefaultSpecifier(d) => {
                            let key = TsImportKey {
                                specifier: spec_str.to_string(),
                                imported_name: "default".to_string(),
                                local_name: d.local.name.as_str().to_string(),
                                is_default: true,
                            };
                            matched_keys.insert(key);
                        }
                        ImportDeclarationSpecifier::ImportSpecifier(named) => {
                            let key = TsImportKey {
                                specifier: spec_str.to_string(),
                                imported_name: named.imported.name().as_str().to_string(),
                                local_name: named.local.name.as_str().to_string(),
                                is_default: false,
                            };
                            if let Some(TsSpecAction::Move {
                                new_imported,
                                new_alias,
                                ..
                            }) = actions.get(&key)
                            {
                                matched_keys.insert(key);
                                let orig_imp = named.imported.name().as_str();
                                let orig_loc = named.local.name.as_str();
                                let imp_sp = named.imported.span();
                                let loc_sp = named.local.span;
                                if orig_imp != orig_loc {
                                    let desired_alias = new_alias.as_deref().unwrap_or(orig_loc);
                                    if new_imported == desired_alias {
                                        edits.push(ByteEdit {
                                            start: imp_sp.start as usize,
                                            end: loc_sp.end as usize,
                                            replacement: new_imported.clone(),
                                        });
                                    } else if new_imported != orig_imp {
                                        edits.push(ByteEdit {
                                            start: imp_sp.start as usize,
                                            end: imp_sp.end as usize,
                                            replacement: new_imported.clone(),
                                        });
                                    }
                                } else if new_imported != orig_imp || new_alias.is_some() {
                                    edits.push(ByteEdit {
                                        start: loc_sp.start as usize,
                                        end: loc_sp.end as usize,
                                        replacement: format_ts_named_spec(
                                            new_imported,
                                            new_alias.as_deref(),
                                        ),
                                    });
                                }
                            }
                        }
                        ImportDeclarationSpecifier::ImportNamespaceSpecifier(_) => {}
                    }
                }
                last_import_end = Some(line_end);
                continue;
            }
        }

        let mut kept_default = false;
        let mut removed_default: Option<(usize, usize)> = None;
        let mut kept_namespace = false;
        let mut kept_named_count = 0usize;
        let mut last_kept_named_end = 0usize;
        let mut named_items: Vec<(usize, usize, bool)> = Vec::new();
        let mut had_named = false;

        for sp in specs {
            match sp {
                ImportDeclarationSpecifier::ImportNamespaceSpecifier(_) => {
                    kept_namespace = true;
                }
                ImportDeclarationSpecifier::ImportDefaultSpecifier(d) => {
                    let key = TsImportKey {
                        specifier: spec_str.to_string(),
                        imported_name: "default".to_string(),
                        local_name: d.local.name.as_str().to_string(),
                        is_default: true,
                    };
                    match actions.get(&key) {
                        None | Some(TsSpecAction::Keep) => {
                            if actions.contains_key(&key) {
                                matched_keys.insert(key);
                            }
                            kept_default = true;
                        }
                        Some(TsSpecAction::Remove) => {
                            matched_keys.insert(key);
                            removed_default = Some((d.span.start as usize, d.span.end as usize));
                        }
                        Some(TsSpecAction::Rename { .. }) => {
                            matched_keys.insert(key);
                            kept_default = true;
                        }
                        Some(TsSpecAction::Move {
                            new_specifier,
                            new_imported,
                            new_alias,
                            is_type_only,
                            is_default,
                        }) => {
                            matched_keys.insert(key);
                            deferred_adds.push(NewTsImportItem {
                                specifier: new_specifier.clone(),
                                imported_name: new_imported.clone(),
                                local_alias: new_alias.clone(),
                                is_type_only: *is_type_only,
                                is_default: *is_default,
                            });
                            removed_default = Some((d.span.start as usize, d.span.end as usize));
                        }
                    }
                }
                ImportDeclarationSpecifier::ImportSpecifier(named) => {
                    had_named = true;
                    let orig_imp = named.imported.name().as_str();
                    let orig_loc = named.local.name.as_str();
                    let key = TsImportKey {
                        specifier: spec_str.to_string(),
                        imported_name: orig_imp.to_string(),
                        local_name: orig_loc.to_string(),
                        is_default: false,
                    };
                    match actions.get(&key) {
                        None | Some(TsSpecAction::Keep) => {
                            if actions.contains_key(&key) {
                                matched_keys.insert(key);
                            }
                            kept_named_count += 1;
                            last_kept_named_end = last_kept_named_end.max(named.span.end as usize);
                            named_items.push((
                                named.span.start as usize,
                                named.span.end as usize,
                                true,
                            ));
                        }
                        Some(TsSpecAction::Remove) => {
                            matched_keys.insert(key);
                            named_items.push((
                                named.span.start as usize,
                                named.span.end as usize,
                                false,
                            ));
                        }
                        Some(TsSpecAction::Rename {
                            new_imported,
                            keep_alias,
                        }) => {
                            matched_keys.insert(key);
                            let imp_sp = named.imported.span();
                            let loc_sp = named.local.span;
                            if orig_imp == orig_loc {
                                edits.push(ByteEdit {
                                    start: loc_sp.start as usize,
                                    end: loc_sp.end as usize,
                                    replacement: format_ts_named_spec(
                                        new_imported,
                                        keep_alias.as_deref(),
                                    ),
                                });
                            } else {
                                let desired_alias = keep_alias.as_deref().unwrap_or(orig_loc);
                                if new_imported == desired_alias {
                                    edits.push(ByteEdit {
                                        start: imp_sp.start as usize,
                                        end: loc_sp.end as usize,
                                        replacement: new_imported.clone(),
                                    });
                                } else {
                                    edits.push(ByteEdit {
                                        start: imp_sp.start as usize,
                                        end: imp_sp.end as usize,
                                        replacement: new_imported.clone(),
                                    });
                                }
                            }
                            kept_named_count += 1;
                            last_kept_named_end = last_kept_named_end.max(named.span.end as usize);
                            named_items.push((
                                named.span.start as usize,
                                named.span.end as usize,
                                true,
                            ));
                        }
                        Some(TsSpecAction::Move {
                            new_specifier,
                            new_imported,
                            new_alias,
                            is_type_only,
                            is_default,
                        }) => {
                            matched_keys.insert(key);
                            deferred_adds.push(NewTsImportItem {
                                specifier: new_specifier.clone(),
                                imported_name: new_imported.clone(),
                                local_alias: new_alias.clone(),
                                is_type_only: *is_type_only,
                                is_default: *is_default,
                            });
                            named_items.push((
                                named.span.start as usize,
                                named.span.end as usize,
                                false,
                            ));
                        }
                    }
                }
            }
        }

        let total_kept = usize::from(kept_default) + usize::from(kept_namespace) + kept_named_count;
        if total_kept == 0 {
            let (ds, de) = stmt_deletion_range(orig_header, imp_start, imp_end);
            edits.push(ByteEdit {
                start: ds,
                end: de,
                replacement: String::new(),
            });
            any_deleted_stmt = true;
            continue;
        }

        last_import_end = Some(line_end);

        let before_from = &orig_header[imp_start..imp.source.span.start as usize];
        let brace_bounds = had_named
            .then(|| {
                let open = before_from.find('{').map(|o| imp_start + o);
                let close = before_from.rfind('}').map(|c| imp_start + c);
                open.zip(close).filter(|(o, c)| o < c)
            })
            .flatten();

        if let Some((def_start, def_end)) = removed_default {
            let after_def = &orig_header[def_end..imp.source.span.start as usize];
            let comma_rel = after_def.find(',')?;
            let mut del_end = def_end + comma_rel + 1;
            let ws_after = orig_header[del_end..imp.source.span.start as usize].len()
                - orig_header[del_end..imp.source.span.start as usize]
                    .trim_start_matches([' ', '\t'])
                    .len();
            del_end += ws_after;
            edits.push(ByteEdit {
                start: def_start,
                end: del_end,
                replacement: String::new(),
            });
        }

        if had_named && kept_named_count == 0 && kept_default {
            let (brace_open, brace_close) = brace_bounds?;
            let before_brace = &orig_header[imp_start..brace_open];
            let comma_rel = before_brace.rfind(',')?;
            edits.push(ByteEdit {
                start: imp_start + comma_rel,
                end: brace_close + 1,
                replacement: String::new(),
            });
        } else if kept_named_count > 0 {
            let (brace_open, brace_close) = brace_bounds?;
            if kept_named_count < named_items.len() {
                let rem_edits =
                    compute_named_removals(orig_header, brace_open, brace_close, &named_items)?;
                edits.extend(rem_edits);
            }
            if !kept_namespace {
                existing_named_groups
                    .entry((spec_str.to_string(), stmt_is_type))
                    .or_insert((brace_open, brace_close, last_kept_named_end));
            }
        }
    }

    for (key, action) in actions {
        if !matches!(action, TsSpecAction::Keep) && !matched_keys.contains(key) {
            return None;
        }
    }

    let mut all_adds = deferred_adds;
    all_adds.extend(new_imports.iter().cloned());
    all_adds.sort();
    all_adds.dedup();

    let mut group_inserts: BTreeMap<(usize, usize, usize), Vec<String>> = BTreeMap::new();
    let mut standalone_by_spec: BTreeMap<(String, bool, bool), Vec<String>> = BTreeMap::new();
    for item in all_adds {
        if item.is_default {
            let local = item
                .local_alias
                .unwrap_or_else(|| item.imported_name.clone());
            standalone_by_spec
                .entry((item.specifier, item.is_type_only, true))
                .or_default()
                .push(local);
        } else {
            let formatted = format_ts_named_spec(&item.imported_name, item.local_alias.as_deref());
            if let Some(&group_info) =
                existing_named_groups.get(&(item.specifier.clone(), item.is_type_only))
            {
                group_inserts.entry(group_info).or_default().push(formatted);
                continue;
            }
            standalone_by_spec
                .entry((item.specifier, item.is_type_only, false))
                .or_default()
                .push(formatted);
        }
    }

    for ((brace_open, brace_close, last_kept_end), specs_to_add) in group_inserts {
        if last_kept_end == 0 || last_kept_end > brace_close {
            return None;
        }
        let inner = &orig_header[brace_open + 1..brace_close];
        if inner.contains('\n') {
            let lstart = line_start(orig_header, last_kept_end);
            let line_prefix = &orig_header[lstart..last_kept_end];
            let indent_len = line_prefix.len() - line_prefix.trim_start_matches([' ', '\t']).len();
            let indent = &line_prefix[..indent_len];
            let after = &orig_header[last_kept_end..brace_close];
            let ws_before_comma = after.len() - after.trim_start_matches([' ', '\t']).len();
            let (has_comma, after_comma_pos) = if after[ws_before_comma..].starts_with(',') {
                (true, last_kept_end + ws_before_comma + 1)
            } else {
                (false, last_kept_end)
            };
            let insert_pos =
                advance_past_line_ending(orig_header, after_comma_pos).min(brace_close);
            if !has_comma {
                edits.push(ByteEdit {
                    start: last_kept_end,
                    end: last_kept_end,
                    replacement: ",".to_string(),
                });
            }
            let mut block = String::new();
            for s in &specs_to_add {
                block.push_str(indent);
                block.push_str(s);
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
            edits.push(ByteEdit {
                start: last_kept_end,
                end: last_kept_end,
                replacement: format!(", {}", specs_to_add.join(", ")),
            });
        }
    }

    let q = style.quote;
    let semi = if style.semi { ";" } else { "" };
    let mut standalone_lines = Vec::new();
    for ((spec, is_type, is_default), items) in standalone_by_spec {
        if is_default {
            for local in items {
                let kw = if is_type { "import type" } else { "import" };
                standalone_lines.push(format!("{kw} {local} from {q}{spec}{q}{semi}"));
            }
        } else {
            let kw = if is_type { "import type" } else { "import" };
            standalone_lines.push(format!(
                "{kw} {{ {} }} from {q}{spec}{q}{semi}",
                items.join(", ")
            ));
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
        if let Some(pos) = last_import_end {
            edits.push(ByteEdit {
                start: pos,
                end: pos,
                replacement: block,
            });
        } else if let Some(pos) = last_directive_end {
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

    let check_alloc = Allocator::default();
    let check_ret = Parser::new(&check_alloc, &patched, source_type).parse();
    if !check_ret.errors.is_empty() {
        return None;
    }

    Some((patched, header_sep))
}

fn render_ts_node_incremental(
    node: &SemanticNode,
    graph: &SemanticGraph,
    preserved_local_names: &BTreeMap<NodeId, String>,
) -> Result<String, String> {
    if !node.is_span_indexed() || node.symbol_spans.is_empty() || preserved_local_names.is_empty() {
        return render_ts_node_capture_safe(node, graph);
    }

    let mut working = node.clone();
    let mut alias_edits: Vec<ByteEdit> = Vec::new();
    let mut remove_span_indices: BTreeSet<usize> = BTreeSet::new();

    for (idx, span) in working.symbol_spans.iter().enumerate() {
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
                return render_ts_node_capture_safe(node, graph);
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

    render_ts_node_capture_safe(&working, graph)
}

fn target_module_all_body_only(graph: &SemanticGraph, target: &SemanticNode) -> bool {
    if target.is_body_only() {
        return true;
    }
    let peers: Vec<&SemanticNode> = graph
        .get_nodes_by_module(&target.module)
        .into_iter()
        .filter(|m| m.language == "ts" && m.kind != NodeKind::Asset && !m.is_opaque_scope())
        .collect();
    !peers.is_empty() && peers.iter().all(|m| m.is_body_only())
}

/// Legacy PR #321 exact round-trip path when `file_header` is absent.
fn try_project_legacy_pr321_ts(
    graph: &SemanticGraph,
    module: &str,
    exact_path: &str,
    raw_nodes: &[&SemanticNode],
    head_layout: &SourceLayout,
) -> Result<Option<String>, String> {
    if raw_nodes.iter().any(|n| n.source_layout.is_none())
        || head_layout.module_node_ids.len() != raw_nodes.len()
    {
        return Ok(None);
    }
    let by_id: BTreeMap<&str, &SemanticNode> =
        raw_nodes.iter().map(|n| (n.id.as_str(), *n)).collect();
    let mut ordered_nodes = Vec::with_capacity(raw_nodes.len());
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
            if target.language == "ts"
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
                if target.language == "ts"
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
                || target.language != "ts"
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
        code.push_str(&render_ts_node_incremental(
            node,
            graph,
            &preserved_aliases,
        )?);
        if idx + 1 == total {
            code.push_str(&layout.suffix);
        }
    }
    Ok(Some(code))
}

/// Attempt incremental preserved projection for a TypeScript / TSX / JS module.
///
/// Returns `Ok(Some(code))` when the module can be projected incrementally with untouched
/// regions preserved byte-for-byte, or `Ok(None)` when deterministic full-module fallback
/// is required.
pub(crate) fn try_project_incremental_ts_module(
    graph: &SemanticGraph,
    module: &str,
    exact_path: &str,
    raw_nodes: &[&SemanticNode],
) -> Result<Option<String>, String> {
    if raw_nodes.is_empty()
        || raw_nodes
            .iter()
            .any(|n| n.is_body_only() || n.is_opaque_scope())
    {
        return Ok(None);
    }

    let Some(head_layout) = raw_nodes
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
        return try_project_legacy_pr321_ts(graph, module, exact_path, raw_nodes, head_layout);
    };

    let by_id: BTreeMap<&str, &SemanticNode> =
        raw_nodes.iter().map(|n| (n.id.as_str(), *n)).collect();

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

    let mut added: Vec<&SemanticNode> = raw_nodes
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

    let added_tdz_ids: BTreeSet<&str> = added
        .iter()
        .filter(|n| matches!(n.kind, NodeKind::Const | NodeKind::Class))
        .map(|n| n.id.as_str())
        .collect();
    if !added_tdz_ids.is_empty() {
        for surv in &surviving_ordered {
            if matches!(surv.kind, NodeKind::Const | NodeKind::Statement)
                && surv
                    .edges
                    .iter()
                    .any(|e| added_tdz_ids.contains(e.to.as_str()))
            {
                return Ok(None);
            }
        }
    }

    let mut current_targets: BTreeMap<NodeId, (&SemanticNode, bool)> = BTreeMap::new();
    for &n in surviving_ordered.iter().chain(added.iter()) {
        let mut value_used_ids: BTreeSet<&str> = BTreeSet::new();
        let mut span_target_ids: BTreeSet<&str> = BTreeSet::new();
        for span in &n.symbol_spans {
            if let Some(target_id) = span.target_node_id() {
                span_target_ids.insert(target_id);
                if span.kind != SymbolSpanKind::TypeReference {
                    value_used_ids.insert(target_id);
                }
            }
        }

        let mut referenced_ids: BTreeSet<&str> = BTreeSet::new();
        for e in &n.edges {
            if !e.to.starts_with("effect:") {
                referenced_ids.insert(e.to.as_str());
                if !span_target_ids.contains(e.to.as_str()) {
                    value_used_ids.insert(e.to.as_str());
                }
            }
        }
        for tid in &span_target_ids {
            referenced_ids.insert(tid);
        }

        for target_id in referenced_ids {
            let Some(target) = graph.get_node(target_id) else {
                return Ok(None);
            };
            if target.is_opaque_scope() {
                return Ok(None);
            }
            if target.language == "ts"
                && target.kind != NodeKind::Asset
                && !target.kind.is_polyglot_resource()
                && !target.kind.is_secret()
                && target.module != module
            {
                let as_value = value_used_ids.contains(target_id) && target.kind != NodeKind::Type;
                current_targets
                    .entry(target.id.clone())
                    .and_modify(|(_, v)| *v |= as_value)
                    .or_insert((target, as_value));
            }
        }
    }

    for dep in &head_layout.import_deps {
        if let Some(target) = graph.get_node(&dep.node_id) {
            if target.is_opaque_scope()
                || target_module_all_body_only(graph, target) != dep.target_is_body_only
            {
                return Ok(None);
            }
        }
    }
    for &(target, _) in current_targets.values() {
        if target_module_all_body_only(graph, target) || target.is_opaque_scope() {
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
        let name_changed = if dep.is_default {
            !target.is_default_export
        } else {
            target.name != dep.name
        };
        if target.language != "ts"
            || target.module != dep.module
            || target.file_path != dep.file_path
            || name_changed
            || target.kind != dep.kind
            || (dep.used && !now_used)
        {
            any_import_change = true;
            break;
        }
    }
    if !any_import_change {
        for target_id in current_targets.keys() {
            if !head_layout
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

    let (patched_header, patched_header_sep) = if any_import_change {
        let style = detect_ts_import_style(orig_header, exact_path);
        let mut bound_names: BTreeSet<String> = raw_nodes.iter().map(|n| n.name.clone()).collect();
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

        let mut actions: BTreeMap<TsImportKey, TsSpecAction> = BTreeMap::new();
        let mut covered_target_ids: BTreeSet<NodeId> = BTreeSet::new();
        let mut multi_binding_ids: BTreeSet<NodeId> = BTreeSet::new();

        for dep in &head_layout.import_deps {
            let Some(ref spec) = dep.specifier else {
                return Ok(None);
            };
            let orig_local = dep.local_name.clone().unwrap_or_else(|| dep.name.clone());
            let imported_key_name = if dep.is_default {
                "default".to_string()
            } else {
                dep.name.clone()
            };
            let key = TsImportKey {
                specifier: spec.to_string(),
                imported_name: imported_key_name,
                local_name: orig_local.clone(),
                is_default: dep.is_default,
            };

            let Some(t) = graph.get_node(&dep.node_id) else {
                actions.insert(key, TsSpecAction::Remove);
                continue;
            };
            if t.language != "ts" {
                return Ok(None);
            }
            let now_used = current_targets.contains_key(dep.node_id.as_str());
            if t.module == module || (dep.used && !now_used) {
                actions.insert(key, TsSpecAction::Remove);
                continue;
            }
            if !dep.used && (t.module != dep.module || t.file_path != dep.file_path) {
                actions.insert(key, TsSpecAction::Remove);
                continue;
            }

            if !covered_target_ids.insert(dep.node_id.to_string()) {
                multi_binding_ids.insert(dep.node_id.to_string());
            }

            let target_fp = t
                .file_path
                .as_deref()
                .map_or_else(|| format!("{}.ts", t.module.replace("__", "/")), str::to_owned);

            if t.module != dep.module || t.file_path != dep.file_path {
                let new_spec = style.format_relative_specifier(exact_path, &target_fp);
                let new_is_default = dep.is_default && t.is_default_export;
                let new_alias = if new_is_default {
                    Some(orig_local)
                } else if dep.local_name.is_some() {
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
                    TsSpecAction::Move {
                        new_specifier: new_spec,
                        new_imported: t.name.clone(),
                        new_alias,
                        is_type_only: dep.is_type_only || t.kind == NodeKind::Type,
                        is_default: new_is_default,
                    },
                );
            } else if dep.is_default {
                if t.is_default_export {
                    preserved_local_names.insert(dep.node_id.to_string(), orig_local);
                    actions.insert(key, TsSpecAction::Keep);
                } else {
                    let new_spec = spec.to_string();
                    let new_alias = if orig_local == t.name {
                        None
                    } else {
                        Some(orig_local)
                    };
                    if let Some(ref alias) = new_alias {
                        preserved_local_names.insert(dep.node_id.to_string(), alias.clone());
                    }
                    actions.insert(
                        key,
                        TsSpecAction::Move {
                            new_specifier: new_spec,
                            new_imported: t.name.clone(),
                            new_alias,
                            is_type_only: dep.is_type_only,
                            is_default: false,
                        },
                    );
                }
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
                    TsSpecAction::Rename {
                        new_imported: t.name.clone(),
                        keep_alias,
                    },
                );
            } else {
                if let Some(ref alias) = dep.local_name {
                    preserved_local_names.insert(dep.node_id.to_string(), alias.clone());
                }
                actions.insert(key, TsSpecAction::Keep);
            }
        }

        for id in &multi_binding_ids {
            preserved_local_names.remove(id);
        }

        let mut new_imports: Vec<NewTsImportItem> = Vec::new();
        for (target_id, &(target, used_as_value)) in &current_targets {
            if !covered_target_ids.contains(target_id) {
                if bound_names.contains(&target.name) {
                    return Ok(None);
                }
                bound_names.insert(target.name.clone());
                let target_fp = target
                    .file_path
                    .as_deref()
                    .map_or_else(|| format!("{}.ts", target.module.replace("__", "/")), str::to_owned);
                let spec = style.format_relative_specifier(exact_path, &target_fp);
                new_imports.push(NewTsImportItem {
                    specifier: spec,
                    imported_name: target.name.clone(),
                    local_alias: None,
                    is_type_only: target.kind == NodeKind::Type && !used_as_value,
                    is_default: target.is_default_export && target.name == "default",
                });
            }
        }

        let header_needs_patch =
            actions.values().any(|a| !matches!(a, TsSpecAction::Keep)) || !new_imports.is_empty();

        if header_needs_patch {
            let Some((h, sep)) = patch_ts_file_header(
                orig_header,
                orig_header_sep,
                exact_path,
                style,
                &actions,
                &new_imports,
                eol,
            ) else {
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

        let rendered = render_ts_node_incremental(node, graph, &preserved_local_names)?;
        code.push_str(&rendered);
        emitted_any = true;
        prev_was_removed = false;
    }

    for node in added {
        let rendered = render_ts_node_incremental(node, graph, &preserved_local_names)?;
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
