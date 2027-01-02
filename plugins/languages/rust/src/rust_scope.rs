//! Real `syn` + `proc-macro2` AST parser, scope-aware span binder, and capture-avoiding
//! projector for lossless Rust semantic nodes.

use ket_lang::registry::BoundSymbol;
use ket_core::{
    normalize_ws_with_spans, render_span_indexed, resolve_template, Contract, Edge, EdgeKind,
    ExternalImport, ModuleName, NodeId, NodeKind, SemanticGraph, SemanticNode, SpanBindingMode,
    SymbolRefTarget, SymbolSpanKind, SymbolSpanRef,
};
use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens;
use std::collections::{BTreeMap, BTreeSet};
use syn::visit::{self, Visit};
use syn::{
    Arm, Attribute, Block, Expr, ExprCall, ExprClosure, ExprForLoop, ExprIf, ExprLet, ExprMacro,
    ExprPath, ExprStruct, ExprWhile, FieldValue, Generics, Item, ItemConst, ItemEnum, ItemFn,
    ItemImpl, ItemMacro, ItemStatic, ItemStruct, ItemTrait, ItemType, ItemUnion, Local, Pat,
    PatIdent, PatStruct, Path, Signature, Stmt, Type, TypePath, UseTree, Visibility,
};

#[derive(Debug, Clone)]
pub(crate) struct ParsedRustItem {
    pub kind: NodeKind,
    pub name: String,
    pub exported: bool,
    pub body: String,
    pub leading_trivia: Option<String>,
    pub order_rank: i64,
    pub allow_self_bind: bool,
    pub full_start: usize,
    pub start_offset: usize,
    pub end_offset: usize,
}

#[derive(Debug, Default)]
pub(crate) struct ParsedRustFile {
    pub internal_imports: BTreeMap<String, (String, String)>,
    pub external_imports: Vec<ExternalImport>,
    pub items: Vec<ParsedRustItem>,
    pub header_end_floor: usize,
}

const MAX_SYN_NESTING_DEPTH: usize = 4096;

/// O(N), O(1)-stack pre-check for extreme delimiter/angle nesting depth before invoking
/// recursive `syn` parsers so pathological fixtures never overflow the worker stack.
pub(crate) fn exceeds_safe_syn_depth(source: &str) -> bool {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut group_depth = 0usize;
    let mut angle_depth = 0usize;
    while i < len {
        let b = bytes[i];
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut comment_depth = 1usize;
            while i + 1 < len && comment_depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    comment_depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    comment_depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if (b == b'r' || ((b == b'b' || b == b'c') && i + 1 < len && bytes[i + 1] == b'r'))
            && i + 1 < len
        {
            let mut p = if b == b'r' { i + 1 } else { i + 2 };
            let mut hashes = 0usize;
            while p < len && bytes[p] == b'#' {
                hashes += 1;
                p += 1;
            }
            if p < len && bytes[p] == b'"' {
                p += 1;
                while p < len {
                    if bytes[p] == b'"' {
                        let mut end = p + 1;
                        let mut matched = 0usize;
                        while matched < hashes && end < len && bytes[end] == b'#' {
                            matched += 1;
                            end += 1;
                        }
                        if matched == hashes {
                            p = end;
                            break;
                        }
                    }
                    p += 1;
                }
                i = p;
                continue;
            }
        }
        if b == b'"' {
            i += 1;
            while i < len {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'\'' {
            if i + 2 < len && bytes[i + 1] == b'\\' {
                i += 2;
                while i < len && bytes[i] != b'\'' && bytes[i] != b'\n' {
                    i += 1;
                }
                if i < len && bytes[i] == b'\'' {
                    i += 1;
                }
                continue;
            }
            if i + 2 < len && bytes[i + 2] == b'\'' {
                i += 3;
                continue;
            }
        }
        match b {
            b'(' | b'[' | b'{' => {
                group_depth += 1;
                if b == b'{' {
                    angle_depth = 0;
                }
                if group_depth > MAX_SYN_NESTING_DEPTH {
                    return true;
                }
            }
            b')' | b']' | b'}' => {
                group_depth = group_depth.saturating_sub(1);
                if b == b'}' {
                    angle_depth = 0;
                }
            }
            b';' => {
                angle_depth = 0;
            }
            b'<' => {
                let next = bytes.get(i + 1).copied();
                if next != Some(b'=') && next != Some(b'<') && next != Some(b'-') {
                    angle_depth += 1;
                    if angle_depth > MAX_SYN_NESTING_DEPTH {
                        return true;
                    }
                }
            }
            b'>' => {
                let prev = i.checked_sub(1).and_then(|idx| bytes.get(idx)).copied();
                if prev != Some(b'-') && prev != Some(b'=') {
                    angle_depth = angle_depth.saturating_sub(1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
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

fn token_stream_bounds_with_after(
    stream: TokenStream,
    min_allowed: usize,
) -> Option<(usize, usize, Option<usize>)> {
    let mut min_start = usize::MAX;
    let mut max_end = 0usize;
    let mut after_min_start = usize::MAX;
    let mut found = false;
    let mut found_after = false;
    let mut stack = vec![stream];

    while let Some(current) = stack.pop() {
        for tt in current {
            if let TokenTree::Group(g) = tt {
                let open = g.span_open().byte_range();
                let close = g.span_close().byte_range();
                min_start = min_start.min(open.start);
                max_end = max_end.max(close.end);
                found = true;
                if open.start >= min_allowed {
                    after_min_start = after_min_start.min(open.start);
                    found_after = true;
                }
                stack.push(g.stream());
            } else {
                let range = tt.span().byte_range();
                min_start = min_start.min(range.start);
                max_end = max_end.max(range.end);
                found = true;
                if range.start >= min_allowed {
                    after_min_start = after_min_start.min(range.start);
                    found_after = true;
                }
            }
        }
    }

    found.then_some((min_start, max_end, found_after.then_some(after_min_start)))
}

fn item_outer_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(i) => &i.attrs,
        Item::Enum(i) => &i.attrs,
        Item::ExternCrate(i) => &i.attrs,
        Item::Fn(i) => &i.attrs,
        Item::ForeignMod(i) => &i.attrs,
        Item::Impl(i) => &i.attrs,
        Item::Macro(i) => &i.attrs,
        Item::Mod(i) => &i.attrs,
        Item::Static(i) => &i.attrs,
        Item::Struct(i) => &i.attrs,
        Item::Trait(i) => &i.attrs,
        Item::TraitAlias(i) => &i.attrs,
        Item::Type(i) => &i.attrs,
        Item::Union(i) => &i.attrs,
        Item::Use(i) => &i.attrs,
        _ => &[],
    }
}

fn collect_use_tree(
    tree: &UseTree,
    prefix: &mut Vec<String>,
    out: &mut Vec<(String, Vec<String>, String)>,
) {
    match tree {
        UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            collect_use_tree(&p.tree, prefix, out);
            prefix.pop();
        }
        UseTree::Name(n) => {
            let sym = n.ident.to_string();
            out.push((sym.clone(), prefix.clone(), sym));
        }
        UseTree::Rename(r) => {
            out.push((r.rename.to_string(), prefix.clone(), r.ident.to_string()));
        }
        UseTree::Glob(_) => {}
        UseTree::Group(g) => {
            for item in &g.items {
                collect_use_tree(item, prefix, out);
            }
        }
    }
}

fn type_head_name(ty: &Type) -> String {
    match ty {
        Type::Path(tp) => tp
            .path
            .segments
            .last()
            .map_or_else(|| "block".to_string(), |s| s.ident.to_string()),
        Type::Reference(r) => type_head_name(&r.elem),
        _ => "block".to_string(),
    }
}

fn path_last_ident(path: &Path) -> String {
    path.segments
        .last()
        .map_or_else(|| "Trait".to_string(), |s| s.ident.to_string())
}

const fn is_exported(vis: &Visibility) -> bool {
    !matches!(vis, Visibility::Inherited)
}

fn unique_impl_name(base: String, used: &mut BTreeSet<String>) -> String {
    if used.insert(base.clone()) {
        return base;
    }
    let mut idx = 2usize;
    loop {
        let candidate = format!("{base}_{idx}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        idx += 1;
    }
}

/// Extract only `(NodeKind, name)` item summaries for Pass-1 indexing without materializing
/// bodies, trivia, or full token streams.
pub(crate) fn parse_rust_source_syn_index_only(source: &str) -> Result<Vec<(NodeKind, String)>, String> {
    if exceeds_safe_syn_depth(source) {
        return Err("source exceeds safe syn nesting depth".into());
    }
    let file = syn::parse_file(source).map_err(|e| e.to_string())?;
    let mut items = Vec::with_capacity(file.items.len());
    let mut used_names = BTreeSet::new();
    let mut seq = 0i64;

    for item in &file.items {
        match item {
            Item::Use(_) => {}
            Item::Mod(m) if m.content.is_none() => {}
            Item::Mod(m) => {
                seq += 1;
                let name = unique_impl_name(m.ident.to_string(), &mut used_names);
                items.push((NodeKind::Statement, name));
            }
            Item::Fn(f) => {
                seq += 1;
                let name = f.sig.ident.to_string();
                used_names.insert(name.clone());
                items.push((NodeKind::Function, name));
            }
            Item::Struct(s) => {
                seq += 1;
                let name = s.ident.to_string();
                used_names.insert(name.clone());
                items.push((NodeKind::Type, name));
            }
            Item::Enum(e) => {
                seq += 1;
                let name = e.ident.to_string();
                used_names.insert(name.clone());
                items.push((NodeKind::Type, name));
            }
            Item::Trait(t) => {
                seq += 1;
                let name = t.ident.to_string();
                used_names.insert(name.clone());
                items.push((NodeKind::Type, name));
            }
            Item::Type(t) => {
                seq += 1;
                let name = t.ident.to_string();
                used_names.insert(name.clone());
                items.push((NodeKind::Type, name));
            }
            Item::Union(u) => {
                seq += 1;
                let name = u.ident.to_string();
                used_names.insert(name.clone());
                items.push((NodeKind::Type, name));
            }
            Item::Const(c) => {
                seq += 1;
                let name = c.ident.to_string();
                used_names.insert(name.clone());
                items.push((NodeKind::Const, name));
            }
            Item::Static(s) => {
                seq += 1;
                let name = s.ident.to_string();
                used_names.insert(name.clone());
                items.push((NodeKind::Const, name));
            }
            Item::Impl(imp) => {
                seq += 1;
                let self_ty = type_head_name(&imp.self_ty);
                let base_name = if let Some((_, trait_path, _)) = &imp.trait_ {
                    format!("impl_{}_for_{self_ty}", path_last_ident(trait_path))
                } else {
                    format!("impl_{self_ty}")
                };
                let name = unique_impl_name(base_name, &mut used_names);
                items.push((NodeKind::Statement, name));
            }
            Item::Macro(m) => {
                seq += 1;
                let name = if let Some(id) = &m.ident {
                    let s = id.to_string();
                    used_names.insert(s.clone());
                    s
                } else {
                    unique_impl_name(format!("__macro_{seq}__"), &mut used_names)
                };
                items.push((NodeKind::Statement, name));
            }
            _ => {
                seq += 1;
                let name = unique_impl_name(format!("__item_{seq}__"), &mut used_names);
                items.push((NodeKind::Statement, name));
            }
        }
    }

    Ok(items)
}

/// Parse a Rust source file losslessly using `syn` + `proc-macro2` byte spans.
pub(crate) fn parse_rust_source_syn(source: &str) -> Result<(ParsedRustFile, Vec<Option<Item>>), String> {
    if exceeds_safe_syn_depth(source) {
        return Err("source exceeds safe syn nesting depth".into());
    }
    let file = syn::parse_file(source).map_err(|e| e.to_string())?;
    let mut out = ParsedRustFile::default();
    let mut used_names = BTreeSet::new();

    let mut cursor = 0usize;
    for attr in &file.attrs {
        if let Some((s, e)) = token_stream_bounds(attr.to_token_stream()) {
            if e <= source.len() && s <= e {
                out.external_imports.push(ExternalImport {
                    specifier: ket_core::SharedStr::new("inner_attr"),
                    clause: ket_core::SharedStr::new(source[s..e].trim()),
                    is_type_only: false,
                });
                cursor = cursor.max(e);
            }
        }
    }
    if cursor > 0 {
        out.header_end_floor = crate::incremental::advance_past_line_ending(source, cursor);
    }

    let mut seq = 0i64;
    let original_offsets = file.shebang.is_none() && !source.starts_with('\u{feff}');
    let mut syntax = Vec::with_capacity(file.items.len());
    for item in file.items {
        let outer_attrs = item_outer_attrs(&item);
        let attrs_end = outer_attrs
            .iter()
            .filter(|a| matches!(a.style, syn::AttrStyle::Outer))
            .filter_map(|a| token_stream_bounds(a.to_token_stream()))
            .map(|(_, e)| e)
            .max()
            .unwrap_or(0);

        let Some((full_start, full_end, body_start_after)) =
            token_stream_bounds_with_after(item.to_token_stream(), attrs_end)
        else {
            continue;
        };
        if full_end > source.len() || full_start > full_end {
            continue;
        }
        let body_start = if attrs_end == 0 {
            full_start
        } else {
            body_start_after.unwrap_or(full_start)
        };
        let trivia_slice = if body_start >= cursor && body_start <= source.len() {
            source[cursor..body_start].trim()
        } else {
            ""
        };
        let leading_trivia = (!trivia_slice.is_empty()).then(|| trivia_slice.to_string());
        let body_slice = &source[body_start..full_end];
        let lead_trim = body_slice.len() - body_slice.trim_start().len();
        let trimmed_body = body_slice.trim();
        let item_start = body_start + lead_trim;
        let item_end = item_start + trimmed_body.len();
        let raw_body = trimmed_body.to_string();
        let raw_with_trivia = source[cursor..full_end].trim().to_string();
        cursor = full_end;

        match &item {
            Item::Use(u) => {
                if out.items.is_empty() {
                    out.header_end_floor =
                        crate::incremental::advance_past_line_ending(source, full_end);
                }
                if matches!(u.vis, Visibility::Inherited) && outer_attrs.is_empty() {
                    let mut entries = Vec::new();
                    let mut prefix = Vec::new();
                    collect_use_tree(&u.tree, &mut prefix, &mut entries);
                    let is_crate_only = !entries.is_empty()
                        && entries
                            .iter()
                            .all(|(_, path, _)| path.first().map(String::as_str) == Some("crate"));
                    if is_crate_only {
                        for (local, path, orig) in entries {
                            if path.len() >= 2 {
                                let mod_path = path[1..].join("__");
                                out.internal_imports.insert(local, (mod_path, orig));
                            }
                        }
                        continue;
                    }
                }
                let root_crate = match &u.tree {
                    UseTree::Path(p) => p.ident.to_string(),
                    UseTree::Name(n) => n.ident.to_string(),
                    _ => "use".to_string(),
                };
                out.external_imports.push(ExternalImport {
                    specifier: ket_core::SharedStr::from(root_crate),
                    clause: ket_core::SharedStr::from(raw_with_trivia),
                    is_type_only: false,
                });
            }
            Item::Mod(m) if m.content.is_none() => {
                if out.items.is_empty() {
                    out.header_end_floor =
                        crate::incremental::advance_past_line_ending(source, full_end);
                }
                out.external_imports.push(ExternalImport {
                    specifier: ket_core::SharedStr::new("mod"),
                    clause: ket_core::SharedStr::from(raw_with_trivia),
                    is_type_only: false,
                });
            }
            Item::Mod(m) => {
                seq += 1;
                let name = unique_impl_name(m.ident.to_string(), &mut used_names);
                out.items.push(ParsedRustItem {
                    kind: NodeKind::Statement,
                    name,
                    exported: is_exported(&m.vis),
                    body: raw_body,
                    leading_trivia,
                    order_rank: seq * 100,
                    allow_self_bind: false,
                    full_start,
                    start_offset: item_start,
                    end_offset: item_end,
                });
            }
            Item::Fn(f) => {
                seq += 1;
                let name = f.sig.ident.to_string();
                used_names.insert(name.clone());
                out.items.push(ParsedRustItem {
                    kind: NodeKind::Function,
                    name,
                    exported: is_exported(&f.vis),
                    body: raw_body,
                    leading_trivia,
                    order_rank: seq * 100,
                    allow_self_bind: true,
                    full_start,
                    start_offset: item_start,
                    end_offset: item_end,
                });
            }
            Item::Struct(s) => {
                seq += 1;
                let name = s.ident.to_string();
                used_names.insert(name.clone());
                out.items.push(ParsedRustItem {
                    kind: NodeKind::Type,
                    name,
                    exported: is_exported(&s.vis),
                    body: raw_body,
                    leading_trivia,
                    order_rank: seq * 100,
                    allow_self_bind: true,
                    full_start,
                    start_offset: item_start,
                    end_offset: item_end,
                });
            }
            Item::Enum(e) => {
                seq += 1;
                let name = e.ident.to_string();
                used_names.insert(name.clone());
                out.items.push(ParsedRustItem {
                    kind: NodeKind::Type,
                    name,
                    exported: is_exported(&e.vis),
                    body: raw_body,
                    leading_trivia,
                    order_rank: seq * 100,
                    allow_self_bind: true,
                    full_start,
                    start_offset: item_start,
                    end_offset: item_end,
                });
            }
            Item::Trait(t) => {
                seq += 1;
                let name = t.ident.to_string();
                used_names.insert(name.clone());
                out.items.push(ParsedRustItem {
                    kind: NodeKind::Type,
                    name,
                    exported: is_exported(&t.vis),
                    body: raw_body,
                    leading_trivia,
                    order_rank: seq * 100,
                    allow_self_bind: true,
                    full_start,
                    start_offset: item_start,
                    end_offset: item_end,
                });
            }
            Item::Type(t) => {
                seq += 1;
                let name = t.ident.to_string();
                used_names.insert(name.clone());
                out.items.push(ParsedRustItem {
                    kind: NodeKind::Type,
                    name,
                    exported: is_exported(&t.vis),
                    body: raw_body,
                    leading_trivia,
                    order_rank: seq * 100,
                    allow_self_bind: true,
                    full_start,
                    start_offset: item_start,
                    end_offset: item_end,
                });
            }
            Item::Union(u) => {
                seq += 1;
                let name = u.ident.to_string();
                used_names.insert(name.clone());
                out.items.push(ParsedRustItem {
                    kind: NodeKind::Type,
                    name,
                    exported: is_exported(&u.vis),
                    body: raw_body,
                    leading_trivia,
                    order_rank: seq * 100,
                    allow_self_bind: true,
                    full_start,
                    start_offset: item_start,
                    end_offset: item_end,
                });
            }
            Item::Const(c) => {
                seq += 1;
                let name = c.ident.to_string();
                used_names.insert(name.clone());
                out.items.push(ParsedRustItem {
                    kind: NodeKind::Const,
                    name,
                    exported: is_exported(&c.vis),
                    body: raw_body,
                    leading_trivia,
                    order_rank: seq * 100,
                    allow_self_bind: true,
                    full_start,
                    start_offset: item_start,
                    end_offset: item_end,
                });
            }
            Item::Static(s) => {
                seq += 1;
                let name = s.ident.to_string();
                used_names.insert(name.clone());
                out.items.push(ParsedRustItem {
                    kind: NodeKind::Const,
                    name,
                    exported: is_exported(&s.vis),
                    body: raw_body,
                    leading_trivia,
                    order_rank: seq * 100,
                    allow_self_bind: true,
                    full_start,
                    start_offset: item_start,
                    end_offset: item_end,
                });
            }
            Item::Impl(imp) => {
                seq += 1;
                let self_ty = type_head_name(&imp.self_ty);
                let base_name = if let Some((_, trait_path, _)) = &imp.trait_ {
                    format!("impl_{}_for_{self_ty}", path_last_ident(trait_path))
                } else {
                    format!("impl_{self_ty}")
                };
                let name = unique_impl_name(base_name, &mut used_names);
                out.items.push(ParsedRustItem {
                    kind: NodeKind::Statement,
                    name,
                    exported: false,
                    body: raw_body,
                    leading_trivia,
                    order_rank: seq * 100,
                    allow_self_bind: false,
                    full_start,
                    start_offset: item_start,
                    end_offset: item_end,
                });
            }
            Item::Macro(m) => {
                seq += 1;
                let is_macro_rules = m.mac.path.is_ident("macro_rules") && m.ident.is_some();
                let name = if let Some(id) = &m.ident {
                    let s = id.to_string();
                    used_names.insert(s.clone());
                    s
                } else {
                    unique_impl_name(format!("__macro_{seq}__"), &mut used_names)
                };
                let exported = leading_trivia
                    .as_deref()
                    .is_some_and(|t| t.contains("#[macro_export]"));
                out.items.push(ParsedRustItem {
                    kind: NodeKind::Statement,
                    name,
                    exported,
                    body: raw_body,
                    leading_trivia,
                    order_rank: seq * 100,
                    allow_self_bind: is_macro_rules,
                    full_start,
                    start_offset: item_start,
                    end_offset: item_end,
                });
            }
            _ => {
                seq += 1;
                let name = unique_impl_name(format!("__item_{seq}__"), &mut used_names);
                out.items.push(ParsedRustItem {
                    kind: NodeKind::Statement,
                    name,
                    exported: false,
                    body: raw_body,
                    leading_trivia,
                    order_rank: seq * 100,
                    allow_self_bind: false,
                    full_start,
                    start_offset: item_start,
                    end_offset: item_end,
                });
            }
        }
        if syntax.len() < out.items.len() {
            let reusable = original_offsets
                && full_start != 0
                && attrs_end == 0
                && item_start == full_start
                && item_end == full_end;
            syntax.push(reusable.then_some(item));
        }
    }

    Ok((out, syntax))
}

pub(crate) const fn rust_signature_byte_end(item_text: &str) -> usize {
    let bytes = item_text.as_bytes();
    let mut depth_paren = 0usize;
    let mut depth_angle = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i + 1 < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if ch == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if ch == b'(' {
            depth_paren += 1;
        } else if ch == b')' {
            depth_paren = depth_paren.saturating_sub(1);
        } else if ch == b'<' {
            depth_angle += 1;
        } else if ch == b'>' && (i == 0 || bytes[i - 1] != b'-') {
            depth_angle = depth_angle.saturating_sub(1);
        } else if (ch == b'{' || ch == b';') && depth_paren == 0 && depth_angle == 0 {
            return i;
        }
        i += 1;
    }
    item_text.len()
}

pub(crate) fn extract_rust_contract(
    body: &str,
    body_spans: &[SymbolSpanRef],
    behavior_tags: Vec<String>,
) -> Contract {
    let end = rust_signature_byte_end(body);
    let prefix_spans: Vec<SymbolSpanRef> = body_spans
        .iter()
        .filter(|s| s.end <= end)
        .cloned()
        .collect();
    let (signature, signature_spans) = normalize_ws_with_spans(&body[..end], &prefix_spans);
    Contract {
        signature,
        behavior_tags,
        signature_spans,
    }
}

fn is_rust_net_root(word: &str) -> bool {
    matches!(
        word,
        "reqwest"
            | "hyper"
            | "ureq"
            | "surf"
            | "TcpStream"
            | "TcpListener"
            | "UdpSocket"
    )
}

fn is_rust_db_root(word: &str) -> bool {
    matches!(
        word,
        "sqlx"
            | "diesel"
            | "rusqlite"
            | "postgres"
            | "tokio_postgres"
            | "sea_orm"
            | "mongodb"
            | "redis"
    )
}

struct RustBindCollector<'a, F> {
    self_id: &'a str,
    self_name: &'a str,
    allow_self_bind: bool,
    resolve_sym: F,
    scopes: Vec<BTreeSet<String>>,
    spans: Vec<SymbolSpanRef>,
    edges_map: BTreeMap<(NodeId, String), Edge>,
    bound: Vec<BoundSymbol>,
}

impl<F> RustBindCollector<'_, F>
where
    F: Fn(&str, Option<&str>) -> Option<(NodeId, ModuleName, NodeKind)>,
{
    fn is_shadowed(&self, name: &str) -> bool {
        self.scopes.iter().rev().any(|s| s.contains(name))
    }

    fn bind_local(&mut self, name: &str) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name.to_string());
        }
    }

    fn collect_generics(&mut self, generics: &Generics) {
        for param in &generics.params {
            match param {
                syn::GenericParam::Type(t) => self.bind_local(&t.ident.to_string()),
                syn::GenericParam::Const(c) => self.bind_local(&c.ident.to_string()),
                syn::GenericParam::Lifetime(_) => {}
            }
        }
    }

    fn collect_pat(&mut self, pat: &Pat) {
        match pat {
            Pat::Ident(pi) => {
                self.bind_local(&pi.ident.to_string());
                if let Some((_, sub)) = &pi.subpat {
                    self.collect_pat(sub);
                }
            }
            Pat::Tuple(t) => {
                for elem in &t.elems {
                    self.collect_pat(elem);
                }
            }
            Pat::TupleStruct(ts) => {
                self.record_path(&ts.path, false, true);
                for elem in &ts.elems {
                    self.collect_pat(elem);
                }
            }
            Pat::Struct(ps) => {
                self.record_path(&ps.path, false, true);
                for f in &ps.fields {
                    self.collect_pat(&f.pat);
                }
            }
            Pat::Slice(s) => {
                for elem in &s.elems {
                    self.collect_pat(elem);
                }
            }
            Pat::Reference(r) => self.collect_pat(&r.pat),
            Pat::Type(t) => {
                self.collect_pat(&t.pat);
                self.visit_type(&t.ty);
            }
            Pat::Or(o) => {
                for case in &o.cases {
                    self.collect_pat(case);
                }
            }
            Pat::Paren(p) => self.collect_pat(&p.pat),
            Pat::Path(pp) => self.record_path(&pp.path, false, false),
            _ => {}
        }
    }

    fn record_effect(&mut self, word: &str) {
        if self.is_shadowed(word) {
            return;
        }
        if is_rust_net_root(word) {
            let target = format!("effect:net:{word}");
            self.edges_map.insert(
                (target.clone(), "EffectNet".to_string()),
                Edge {
                    to: ket_core::SharedStr::from(target),
                    kind: EdgeKind::EffectNet,
                },
            );
        } else if is_rust_db_root(word) {
            let target = format!("effect:db:{word}");
            self.edges_map.insert(
                (target.clone(), "EffectDb".to_string()),
                Edge {
                    to: ket_core::SharedStr::from(target),
                    kind: EdgeKind::EffectDb,
                },
            );
        }
    }

    fn record_ident_ref(
        &mut self,
        ident: &syn::Ident,
        module_hint: Option<&str>,
        is_callee: bool,
        is_type_pos: bool,
        binding_mode: SpanBindingMode,
    ) {
        let name = ident.to_string();
        if self.is_shadowed(&name) && module_hint.is_none() {
            return;
        }
        let range = ident.span().byte_range();
        let kind = match binding_mode {
            SpanBindingMode::ShorthandExpand => SymbolSpanKind::ShorthandProperty,
            _ if is_type_pos => SymbolSpanKind::TypeReference,
            _ => SymbolSpanKind::Reference,
        };
        if module_hint.is_none() && self.allow_self_bind && name == self.self_name {
            self.spans.push(SymbolSpanRef {
                start: range.start,
                end: range.end,
                target: SymbolRefTarget::SelfDecl,
                kind,
                binding_mode,
            });
            return;
        }
        if let Some((tid, tmod, tkind)) = (self.resolve_sym)(&name, module_hint) {
            if tid == self.self_id {
                if self.allow_self_bind {
                    self.spans.push(SymbolSpanRef {
                        start: range.start,
                        end: range.end,
                        target: SymbolRefTarget::SelfDecl,
                        kind,
                        binding_mode,
                    });
                }
                return;
            }
            let edge_kind = if is_callee {
                EdgeKind::Calls
            } else if is_type_pos || tkind == NodeKind::Type {
                EdgeKind::UsesType
            } else {
                EdgeKind::Reads
            };
            let shared_tid = ket_core::SharedStr::new(&tid);
            self.spans.push(SymbolSpanRef {
                start: range.start,
                end: range.end,
                target: SymbolRefTarget::Node {
                    node_id: shared_tid.clone(),
                },
                kind,
                binding_mode,
            });
            self.edges_map.insert(
                (tid.clone(), format!("{edge_kind:?}")),
                Edge {
                    to: shared_tid,
                    kind: edge_kind.clone(),
                },
            );
            self.bound.push(BoundSymbol {
                identifier: name,
                resolved_node_id: tid,
                resolved_module: tmod,
                edge_kind,
            });
        }
    }

    fn record_path(&mut self, path: &Path, is_callee: bool, is_type_pos: bool) {
        for seg in &path.segments {
            let word = seg.ident.to_string();
            self.record_effect(&word);
        }
        if path.segments.len() == 1 && path.leading_colon.is_none() {
            let seg = &path.segments[0];
            self.record_ident_ref(
                &seg.ident,
                None,
                is_callee,
                is_type_pos,
                SpanBindingMode::Direct,
            );
            visit::visit_path_arguments(self, &seg.arguments);
            return;
        }
        let segs: Vec<&syn::PathSegment> = path.segments.iter().collect();
        if let Some(first) = segs.first() {
            let first_name = first.ident.to_string();
            if !matches!(
                first_name.as_str(),
                "crate" | "self" | "super" | "std" | "core" | "alloc"
            ) {
                self.record_ident_ref(
                    &first.ident,
                    None,
                    false,
                    true,
                    SpanBindingMode::QualifiedSegment,
                );
            }
        }
        if segs.len() >= 2 {
            let mut matched_any = false;
            for idx in 1..segs.len() {
                let seg = segs[idx];
                let mod_parts: Vec<String> = segs[..idx]
                    .iter()
                    .map(|s| s.ident.to_string())
                    .filter(|s| s != "crate" && s != "self" && s != "super")
                    .collect();
                let is_last = idx + 1 == segs.len();
                let seg_is_callee = is_callee && is_last;
                let seg_is_type = is_type_pos || !is_last;
                if !mod_parts.is_empty() {
                    let mod_hint = mod_parts.join("__");
                    let before = self.spans.len();
                    self.record_ident_ref(
                        &seg.ident,
                        Some(&mod_hint),
                        seg_is_callee,
                        seg_is_type,
                        SpanBindingMode::QualifiedSegment,
                    );
                    if self.spans.len() > before {
                        matched_any = true;
                        break;
                    }
                }
            }
            if !matched_any && (segs[0].ident == "self" || segs[0].ident == "crate") {
                let last = segs[segs.len() - 1];
                self.record_ident_ref(
                    &last.ident,
                    None,
                    is_callee,
                    is_type_pos,
                    SpanBindingMode::QualifiedSegment,
                );
            }
        }
        for seg in segs {
            visit::visit_path_arguments(self, &seg.arguments);
        }
    }

    fn push_self_decl(&mut self, ident: &syn::Ident) {
        if self.allow_self_bind && ident == self.self_name {
            let range = ident.span().byte_range();
            self.spans.push(SymbolSpanRef {
                start: range.start,
                end: range.end,
                target: SymbolRefTarget::SelfDecl,
                kind: SymbolSpanKind::Declaration,
                binding_mode: SpanBindingMode::Direct,
            });
        }
    }

    fn visit_macro_tokens(&mut self, stream: TokenStream) {
        let tts: Vec<TokenTree> = stream.into_iter().collect();
        for (idx, tt) in tts.iter().enumerate() {
            match tt {
                TokenTree::Ident(id) => {
                    let is_macro_call = matches!(
                        tts.get(idx + 1),
                        Some(TokenTree::Punct(p)) if p.as_char() == '!'
                    );
                    if is_macro_call {
                        let prev_is_colon = matches!(
                            idx.checked_sub(1).and_then(|k| tts.get(k)),
                            Some(TokenTree::Punct(p)) if p.as_char() == ':'
                        );
                        if !prev_is_colon {
                            self.record_ident_ref(id, None, true, false, SpanBindingMode::Direct);
                        }
                    }
                }
                TokenTree::Group(g) => self.visit_macro_tokens(g.stream()),
                TokenTree::Punct(_) | TokenTree::Literal(_) => {}
            }
        }
    }

    fn visit_fn_sig_and_body(&mut self, sig: &Signature, body: Option<&Block>, is_top: bool) {
        if is_top {
            self.push_self_decl(&sig.ident);
        } else {
            self.bind_local(&sig.ident.to_string());
        }
        self.scopes.push(BTreeSet::new());
        self.collect_generics(&sig.generics);
        self.visit_generics(&sig.generics);
        for input in &sig.inputs {
            match input {
                syn::FnArg::Receiver(r) => {
                    self.bind_local("self");
                    self.visit_receiver(r);
                }
                syn::FnArg::Typed(pt) => {
                    self.visit_type(&pt.ty);
                    self.collect_pat(&pt.pat);
                }
            }
        }
        self.visit_return_type(&sig.output);
        if let Some(block) = body {
            self.visit_block(block);
        }
        self.scopes.pop();
    }
}

impl<'ast, F> Visit<'ast> for RustBindCollector<'_, F>
where
    F: Fn(&str, Option<&str>) -> Option<(NodeId, ModuleName, NodeKind)>,
{
    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        let is_top = self.scopes.len() == 1;
        self.visit_fn_sig_and_body(&node.sig, Some(&node.block), is_top);
    }

    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        if self.scopes.len() == 1 {
            self.push_self_decl(&node.ident);
        }
        self.scopes.push(BTreeSet::new());
        self.collect_generics(&node.generics);
        visit::visit_item_struct(self, node);
        self.scopes.pop();
    }

    fn visit_item_enum(&mut self, node: &'ast ItemEnum) {
        if self.scopes.len() == 1 {
            self.push_self_decl(&node.ident);
        }
        self.scopes.push(BTreeSet::new());
        self.collect_generics(&node.generics);
        visit::visit_item_enum(self, node);
        self.scopes.pop();
    }

    fn visit_item_trait(&mut self, node: &'ast ItemTrait) {
        if self.scopes.len() == 1 {
            self.push_self_decl(&node.ident);
        }
        self.scopes.push(BTreeSet::new());
        self.collect_generics(&node.generics);
        visit::visit_item_trait(self, node);
        self.scopes.pop();
    }

    fn visit_item_type(&mut self, node: &'ast ItemType) {
        if self.scopes.len() == 1 {
            self.push_self_decl(&node.ident);
        }
        self.scopes.push(BTreeSet::new());
        self.collect_generics(&node.generics);
        visit::visit_item_type(self, node);
        self.scopes.pop();
    }

    fn visit_item_union(&mut self, node: &'ast ItemUnion) {
        if self.scopes.len() == 1 {
            self.push_self_decl(&node.ident);
        }
        self.scopes.push(BTreeSet::new());
        self.collect_generics(&node.generics);
        visit::visit_item_union(self, node);
        self.scopes.pop();
    }

    fn visit_item_const(&mut self, node: &'ast ItemConst) {
        if self.scopes.len() == 1 {
            self.push_self_decl(&node.ident);
        }
        visit::visit_item_const(self, node);
    }

    fn visit_item_static(&mut self, node: &'ast ItemStatic) {
        if self.scopes.len() == 1 {
            self.push_self_decl(&node.ident);
        }
        visit::visit_item_static(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        self.scopes.push(BTreeSet::new());
        self.collect_generics(&node.generics);
        self.visit_generics(&node.generics);
        if let Some((_, trait_path, _)) = &node.trait_ {
            self.record_path(trait_path, false, true);
        }
        self.visit_type(&node.self_ty);
        for item in &node.items {
            match item {
                syn::ImplItem::Fn(m) => {
                    self.visit_fn_sig_and_body(&m.sig, Some(&m.block), false);
                }
                other => visit::visit_impl_item(self, other),
            }
        }
        self.scopes.pop();
    }

    fn visit_item_macro(&mut self, node: &'ast ItemMacro) {
        if node.mac.path.is_ident("macro_rules") {
            if let Some(id) = &node.ident {
                self.push_self_decl(id);
            }
        } else {
            self.record_path(&node.mac.path, true, false);
        }
    }

    fn visit_block(&mut self, node: &'ast Block) {
        self.scopes.push(BTreeSet::new());
        for stmt in &node.stmts {
            self.visit_stmt(stmt);
        }
        self.scopes.pop();
    }

    fn visit_local(&mut self, node: &'ast Local) {
        if let Some(init) = &node.init {
            self.visit_expr(&init.expr);
            if let Some((_, diverge)) = &init.diverge {
                self.visit_expr(diverge);
            }
        }
        self.collect_pat(&node.pat);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if let Expr::Path(ep) = &*node.func {
            self.record_path(&ep.path, true, false);
        } else {
            self.visit_expr(&node.func);
        }
        for arg in &node.args {
            self.visit_expr(arg);
        }
    }

    fn visit_expr_path(&mut self, node: &'ast ExprPath) {
        if let Some(qself) = &node.qself {
            self.visit_type(&qself.ty);
        }
        self.record_path(&node.path, false, false);
    }

    fn visit_type_path(&mut self, node: &'ast TypePath) {
        if let Some(qself) = &node.qself {
            self.visit_type(&qself.ty);
        }
        self.record_path(&node.path, false, true);
    }

    fn visit_expr_struct(&mut self, node: &'ast ExprStruct) {
        self.record_path(&node.path, false, true);
        for f in &node.fields {
            if f.colon_token.is_none() {
                if let Expr::Path(ep) = &f.expr {
                    if ep.path.segments.len() == 1 && ep.path.leading_colon.is_none() {
                        self.record_ident_ref(
                            &ep.path.segments[0].ident,
                            None,
                            false,
                            false,
                            SpanBindingMode::ShorthandExpand,
                        );
                        continue;
                    }
                }
            }
            self.visit_expr(&f.expr);
        }
        if let Some(rest) = &node.rest {
            self.visit_expr(rest);
        }
    }

    fn visit_expr_macro(&mut self, node: &'ast ExprMacro) {
        self.record_path(&node.mac.path, true, false);
        self.visit_macro_tokens(node.mac.tokens.clone());
    }

    fn visit_expr_closure(&mut self, node: &'ast ExprClosure) {
        self.scopes.push(BTreeSet::new());
        for pat in &node.inputs {
            self.collect_pat(pat);
        }
        self.visit_return_type(&node.output);
        self.visit_expr(&node.body);
        self.scopes.pop();
    }

    fn visit_expr_for_loop(&mut self, node: &'ast ExprForLoop) {
        self.visit_expr(&node.expr);
        self.scopes.push(BTreeSet::new());
        self.collect_pat(&node.pat);
        self.visit_block(&node.body);
        self.scopes.pop();
    }

    fn visit_expr_if(&mut self, node: &'ast ExprIf) {
        self.scopes.push(BTreeSet::new());
        self.visit_expr(&node.cond);
        self.visit_block(&node.then_branch);
        self.scopes.pop();
        if let Some((_, else_branch)) = &node.else_branch {
            self.visit_expr(else_branch);
        }
    }

    fn visit_expr_while(&mut self, node: &'ast ExprWhile) {
        self.scopes.push(BTreeSet::new());
        self.visit_expr(&node.cond);
        self.visit_block(&node.body);
        self.scopes.pop();
    }

    fn visit_expr_let(&mut self, node: &'ast ExprLet) {
        self.visit_expr(&node.expr);
        self.collect_pat(&node.pat);
    }

    fn visit_arm(&mut self, node: &'ast Arm) {
        self.scopes.push(BTreeSet::new());
        self.collect_pat(&node.pat);
        if let Some((_, guard)) = &node.guard {
            self.visit_expr(guard);
        }
        self.visit_expr(&node.body);
        self.scopes.pop();
    }

    fn visit_pat_struct(&mut self, node: &'ast PatStruct) {
        self.record_path(&node.path, false, true);
        visit::visit_pat_struct(self, node);
    }

    fn visit_stmt(&mut self, node: &'ast Stmt) {
        match node {
            Stmt::Local(l) => self.visit_local(l),
            Stmt::Item(i) => self.visit_item(i),
            Stmt::Expr(e, _) => self.visit_expr(e),
            Stmt::Macro(m) => {
                self.record_path(&m.mac.path, true, false);
                self.visit_macro_tokens(m.mac.tokens.clone());
            }
        }
    }
}

/// Bind a Rust item body using `syn` + `proc-macro2` span-indexed AST scope analysis.
pub(crate) fn bind_rust_body_scoped<F>(
    body: &str,
    parsed: Option<(&Item, usize)>,
    self_id: &str,
    self_name: &str,
    allow_self_bind: bool,
    resolve_sym: F,
) -> (Vec<SymbolSpanRef>, Vec<Edge>, Vec<BoundSymbol>)
where
    F: Fn(&str, Option<&str>) -> Option<(NodeId, ModuleName, NodeKind)>,
{
    let standalone;
    let (item, offset) = if let Some(parsed) = parsed {
        parsed
    } else {
        if exceeds_safe_syn_depth(body) {
            return (Vec::new(), Vec::new(), Vec::new());
        }
        let Ok(item) = syn::parse_str::<Item>(body) else {
            return (Vec::new(), Vec::new(), Vec::new());
        };
        standalone = item;
        (&standalone, 0)
    };

    let mut collector = RustBindCollector {
        self_id,
        self_name,
        allow_self_bind,
        resolve_sym,
        scopes: vec![BTreeSet::new()],
        spans: Vec::new(),
        edges_map: BTreeMap::new(),
        bound: Vec::new(),
    };
    collector.visit_item(item);
    if offset != 0 {
        collector.spans.retain_mut(|span| {
            if span.start < offset || span.end < offset {
                return false;
            }
            span.start -= offset;
            span.end -= offset;
            true
        });
    }

    collector.spans.sort_by_key(|s| (s.start, s.end));
    let mut deduped = Vec::with_capacity(collector.spans.len());
    let mut prev_end = 0usize;
    for span in collector.spans {
        if span.start >= prev_end && span.end <= body.len() && span.start < span.end {
            prev_end = span.end;
            deduped.push(span);
        }
    }

    (
        deduped,
        collector.edges_map.into_values().collect(),
        collector.bound,
    )
}

#[derive(Debug, Clone)]
struct RustLocalBinding {
    name: String,
    spans: Vec<(usize, usize, bool)>,
}

struct RustCaptureChecker<'a> {
    sentinel_targets: &'a BTreeMap<String, String>,
    scopes: Vec<BTreeMap<String, usize>>,
    bindings: Vec<RustLocalBinding>,
    captured_bindings: BTreeSet<usize>,
    all_identifiers: BTreeSet<String>,
}

impl RustCaptureChecker<'_> {
    fn define_local(&mut self, ident: &syn::Ident) {
        let name = ident.to_string();
        self.all_identifiers.insert(name.clone());
        let range = ident.span().byte_range();
        let bid = self.bindings.len();
        self.bindings.push(RustLocalBinding {
            name: name.clone(),
            spans: vec![(range.start, range.end, false)],
        });
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name, bid);
        }
    }

    fn lookup_local(&self, name: &str) -> Option<usize> {
        self.scopes.iter().rev().find_map(|s| s.get(name).copied())
    }

    fn record_ident(&mut self, ident: &syn::Ident, shorthand: bool) {
        let name = ident.to_string();
        self.all_identifiers.insert(name.clone());
        if let Some(target_name) = self.sentinel_targets.get(&name) {
            if let Some(bid) = self.lookup_local(target_name) {
                self.captured_bindings.insert(bid);
            }
            return;
        }
        if let Some(bid) = self.lookup_local(&name) {
            let range = ident.span().byte_range();
            self.bindings[bid].spans.push((range.start, range.end, shorthand));
        }
    }

    fn collect_pat(&mut self, pat: &Pat) {
        match pat {
            Pat::Ident(PatIdent { ident, subpat, .. }) => {
                self.define_local(ident);
                if let Some((_, sub)) = subpat {
                    self.collect_pat(sub);
                }
            }
            Pat::Tuple(t) => {
                for elem in &t.elems {
                    self.collect_pat(elem);
                }
            }
            Pat::TupleStruct(ts) => {
                for elem in &ts.elems {
                    self.collect_pat(elem);
                }
            }
            Pat::Struct(ps) => {
                for f in &ps.fields {
                    self.collect_pat(&f.pat);
                }
            }
            Pat::Slice(s) => {
                for elem in &s.elems {
                    self.collect_pat(elem);
                }
            }
            Pat::Reference(r) => self.collect_pat(&r.pat),
            Pat::Type(t) => self.collect_pat(&t.pat),
            Pat::Or(o) => {
                for case in &o.cases {
                    self.collect_pat(case);
                }
            }
            Pat::Paren(p) => self.collect_pat(&p.pat),
            _ => {}
        }
    }

    fn visit_fn_inner(&mut self, sig: &Signature, block: &Block) {
        self.scopes.push(BTreeMap::new());
        for input in &sig.inputs {
            if let syn::FnArg::Typed(pt) = input {
                self.collect_pat(&pt.pat);
            }
        }
        self.visit_block(block);
        self.scopes.pop();
    }
}

impl<'ast> Visit<'ast> for RustCaptureChecker<'_> {
    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        self.visit_fn_inner(&node.sig, &node.block);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        self.visit_fn_inner(&node.sig, &node.block);
    }

    fn visit_block(&mut self, node: &'ast Block) {
        self.scopes.push(BTreeMap::new());
        for stmt in &node.stmts {
            self.visit_stmt(stmt);
        }
        self.scopes.pop();
    }

    fn visit_local(&mut self, node: &'ast Local) {
        if let Some(init) = &node.init {
            self.visit_expr(&init.expr);
            if let Some((_, diverge)) = &init.diverge {
                self.visit_expr(diverge);
            }
        }
        self.collect_pat(&node.pat);
    }

    fn visit_expr_path(&mut self, node: &'ast ExprPath) {
        if node.path.segments.len() == 1 && node.path.leading_colon.is_none() {
            self.record_ident(&node.path.segments[0].ident, false);
        } else {
            for seg in &node.path.segments {
                let name = seg.ident.to_string();
                self.all_identifiers.insert(name);
            }
        }
        visit::visit_expr_path(self, node);
    }

    fn visit_field_value(&mut self, node: &'ast FieldValue) {
        if node.colon_token.is_none() {
            if let Expr::Path(ep) = &node.expr {
                if ep.path.segments.len() == 1 && ep.path.leading_colon.is_none() {
                    self.record_ident(&ep.path.segments[0].ident, true);
                    return;
                }
            }
        }
        self.visit_expr(&node.expr);
    }

    fn visit_expr_closure(&mut self, node: &'ast ExprClosure) {
        self.scopes.push(BTreeMap::new());
        for pat in &node.inputs {
            self.collect_pat(pat);
        }
        self.visit_expr(&node.body);
        self.scopes.pop();
    }

    fn visit_expr_for_loop(&mut self, node: &'ast ExprForLoop) {
        self.visit_expr(&node.expr);
        self.scopes.push(BTreeMap::new());
        self.collect_pat(&node.pat);
        self.visit_block(&node.body);
        self.scopes.pop();
    }

    fn visit_expr_if(&mut self, node: &'ast ExprIf) {
        self.scopes.push(BTreeMap::new());
        self.visit_expr(&node.cond);
        self.visit_block(&node.then_branch);
        self.scopes.pop();
        if let Some((_, else_branch)) = &node.else_branch {
            self.visit_expr(else_branch);
        }
    }

    fn visit_expr_while(&mut self, node: &'ast ExprWhile) {
        self.scopes.push(BTreeMap::new());
        self.visit_expr(&node.cond);
        self.visit_block(&node.body);
        self.scopes.pop();
    }

    fn visit_expr_let(&mut self, node: &'ast ExprLet) {
        self.visit_expr(&node.expr);
        self.collect_pat(&node.pat);
    }

    fn visit_arm(&mut self, node: &'ast Arm) {
        self.scopes.push(BTreeMap::new());
        self.collect_pat(&node.pat);
        if let Some((_, guard)) = &node.guard {
            self.visit_expr(guard);
        }
        self.visit_expr(&node.body);
        self.scopes.pop();
    }
}

/// Project a Rust `SemanticNode` using lossless `SymbolSpanRef` projection with
/// `syn`-powered capture-avoiding alpha-renaming, falling back cleanly for legacy `@{...}` nodes.
pub(crate) fn render_rust_node_capture_safe(
    node: &SemanticNode,
    graph: &SemanticGraph,
) -> Result<String, String> {
    if !node.is_span_indexed() {
        return resolve_template(&node.body, graph, Some(node));
    }
    if node.symbol_spans.is_empty() {
        return Ok(node.body.clone());
    }

    let code = &node.body;
    let mut ordered: Vec<&SymbolSpanRef> = node.symbol_spans.iter().collect();
    ordered.sort_by_key(|s| (s.start, s.end));

    let mut any_external_renamed = false;
    for span in &ordered {
        if span.start > span.end
            || span.end > code.len()
            || !code.is_char_boundary(span.start)
            || !code.is_char_boundary(span.end)
        {
            return Err(format!(
                "Invalid symbol span {}..{} for Rust node {}",
                span.start, span.end, node.id
            ));
        }
        if let SymbolRefTarget::Node { node_id } = &span.target {
            let target = graph.get_node(node_id).ok_or_else(|| {
                format!("Dangling symbol reference {node_id} during projection")
            })?;
            if &code[span.start..span.end] != target.name.as_str() {
                any_external_renamed = true;
            }
        }
    }

    if !any_external_renamed {
        return render_span_indexed(code, &node.symbol_spans, graph, Some(&node.name));
    }

    let mut sentinel_code = String::with_capacity(code.len() + 32);
    let mut sentinel_targets: BTreeMap<String, String> = BTreeMap::new();
    let mut cursor = 0usize;
    let mut seq = 0usize;

    for span in ordered {
        if span.start < cursor {
            continue;
        }
        sentinel_code.push_str(&code[cursor..span.start]);
        let orig = &code[span.start..span.end];
        match &span.target {
            SymbolRefTarget::SelfDecl => sentinel_code.push_str(&node.name),
            SymbolRefTarget::Node { node_id } => {
                let target = graph.get_node(node_id).ok_or_else(|| {
                    format!("Dangling symbol reference {node_id} during projection")
                })?;
                if span.binding_mode == SpanBindingMode::ShorthandExpand && orig == target.name {
                    sentinel_code.push_str(orig);
                } else {
                    let sentinel = format!("__ket_ref_{seq}__");
                    seq += 1;
                    sentinel_targets.insert(sentinel.clone(), target.name.clone());
                    if span.binding_mode == SpanBindingMode::ShorthandExpand {
                        sentinel_code.push_str(orig);
                        sentinel_code.push_str(": ");
                    }
                    sentinel_code.push_str(&sentinel);
                }
            }
        }
        cursor = span.end;
    }
    sentinel_code.push_str(&code[cursor..]);

    if sentinel_targets.is_empty() {
        return Ok(sentinel_code);
    }

    let Ok(item) = syn::parse_str::<Item>(&sentinel_code) else {
        let mut fallback = sentinel_code;
        for (sentinel, target_name) in sentinel_targets {
            fallback = fallback.replace(&sentinel, &target_name);
        }
        return Ok(fallback);
    };

    let mut checker = RustCaptureChecker {
        sentinel_targets: &sentinel_targets,
        scopes: Vec::new(),
        bindings: Vec::new(),
        captured_bindings: BTreeSet::new(),
        all_identifiers: BTreeSet::new(),
    };
    checker.visit_item(&item);

    if checker.captured_bindings.is_empty() {
        let mut final_out = sentinel_code;
        for (sentinel, target_name) in sentinel_targets {
            final_out = final_out.replace(&sentinel, &target_name);
        }
        return Ok(final_out);
    }

    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    let mut used = checker.all_identifiers;
    for target in sentinel_targets.values() {
        used.insert(target.clone());
    }
    for bid in checker.captured_bindings {
        let info = &checker.bindings[bid];
        let mut suffix = 1usize;
        let fresh = loop {
            let cand = format!("{}_{suffix}", info.name);
            if !used.contains(&cand) {
                used.insert(cand.clone());
                break cand;
            }
            suffix += 1;
        };
        for &(s, e, shorthand) in &info.spans {
            let rep = if shorthand {
                format!("{}: {fresh}", info.name)
            } else {
                fresh.clone()
            };
            edits.push((s, e, rep));
        }
    }

    edits.sort_by_key(|(s, e, _)| (*s, *e));
    let mut rewritten = String::with_capacity(sentinel_code.len() + 32);
    let mut cur = 0usize;
    for (s, e, rep) in edits {
        if s < cur || e > sentinel_code.len() {
            continue;
        }
        rewritten.push_str(&sentinel_code[cur..s]);
        rewritten.push_str(&rep);
        cur = e;
    }
    rewritten.push_str(&sentinel_code[cur..]);
    for (sentinel, target_name) in sentinel_targets {
        rewritten = rewritten.replace(&sentinel, &target_name);
    }
    Ok(rewritten)
}
