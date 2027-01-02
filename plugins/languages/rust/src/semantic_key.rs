//! Versioned, `syn`-validated semantic comparison key derivation for Rust declarations (#325).
//!
//! Parser/canonicalizer version: [`ket_core::RUST_SEMANTIC_PARSER_VERSION`] (`"rs-syn-v1"`).
//!
//! Proven-cosmetic transformations ignored ONLY outside strings, raw strings, literals,
//! comments, attributes, and macros:
//! - Inter-token whitespace, indentation, blank lines, and LF/CRLF line breaks
//! - Ordinary operator/delimiter spacing (while preserving multi-character operators and
//!   splitting nested generic closing `>>` angle brackets proven by `syn`)
//! - Optional trailing commas in comma-separated lists proven by `syn` (never 1-tuples `(x,)`)
//! - Leading horizontal indentation before line/doc comments
//!
//! Conservatively rejected (falling back to byte-exact comparison):
//! - Any `syn::parse_str::<syn::Item>` parse error or excessive nesting depth
//! - Any `Verbatim` / unsupported syntax node
//! - Location-sensitive constructs: `line!`, `column!`, `file!`, `module_path!`, `dbg!`,
//!   `include!`, `include_str!`, `include_bytes!`, `#[track_caller]`, `Location::caller`
//!
//! Preserved byte-for-byte inside the canonical stream:
//! - All comments (`//`, `///`, `//!`, `/* */`, `/** */`, `/*! */`) at their exact token position
//! - All attributes (`#[...]`, `#![...]`) verbatim
//! - All macro invocations and `macro_rules!` bodies verbatim (preserving macro token spacing)
//! - All string, raw string, byte string, C-string, char, and numeric literals verbatim

use crate::rust_scope::{exceeds_safe_syn_depth, rust_signature_byte_end};
use ket_core::{
    compute_semantic_source_digest, NodeKind, SemanticComparisonKey, SemanticKeyInput,
    SemanticKeyOutcome, SharedStr, SpanBindingMode, SymbolRefTarget, SymbolSpanKind, SymbolSpanRef,
    RUST_SEMANTIC_PARSER_VERSION,
};
use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    AngleBracketedGenericArguments, Attribute, Expr, ExprArray, ExprCall, ExprMacro,
    ExprMethodCall, ExprPath, ExprStruct, ExprTuple, FieldsNamed, FieldsUnnamed, ForeignItem,
    Generics, ImplItem, ImplItemMacro, Item, ItemEnum, ItemMacro, Macro,
    ParenthesizedGenericArguments, Pat, PatSlice, PatStruct, PatTuple, PatTupleStruct, Signature,
    Stmt, TraitItem, TraitItemMacro, Type, TypeMacro, TypeTuple, UseGroup, WhereClause,
};

const LOCATION_SENSITIVE_MACROS: &[&str] = &[
    "line",
    "column",
    "file",
    "module_path",
    "dbg",
    "include",
    "include_str",
    "include_bytes",
];

/// Handle a single `plugin/analyze` (`kind: "semantic_key"`) request.
pub(crate) fn analyze_request(params: &Value) -> Result<SemanticKeyOutcome, String> {
    let input: SemanticKeyInput =
        serde_json::from_value(params["input"].clone()).map_err(|e| format!("semantic_key: {e}"))?;
    Ok(derive_from_input(&input))
}

/// Handle a batched `plugin/analyze` (`kind: "semantic_key_batch"`) request.
pub(crate) fn analyze_batch_request(params: &Value) -> Result<Vec<SemanticKeyOutcome>, String> {
    let inputs: Vec<SemanticKeyInput> = serde_json::from_value(params["inputs"].clone())
        .map_err(|e| format!("semantic_key_batch: {e}"))?;
    Ok(inputs.iter().map(derive_from_input).collect())
}

/// Derive a versioned [`SemanticKeyOutcome`] from a [`SemanticKeyInput`].
pub(crate) fn derive_from_input(input: &SemanticKeyInput) -> SemanticKeyOutcome {
    derive_rust_semantic_key(
        &input.kind,
        &input.body,
        input.leading_trivia.as_deref(),
        &input.symbol_spans,
        input.span_indexed,
        &input.source_digest,
    )
}

/// Convenience helper for in-plugin signature/body comparisons (e.g. `bind_edit`).
pub(crate) fn derive_for_parts(
    kind: &NodeKind,
    file_path: Option<&str>,
    body: &str,
    leading_trivia: Option<&str>,
    symbol_spans: &[SymbolSpanRef],
    span_indexed: bool,
) -> SemanticKeyOutcome {
    let source_digest = compute_semantic_source_digest(
        "rs",
        kind,
        file_path,
        body,
        leading_trivia,
        symbol_spans,
        span_indexed,
    );
    derive_rust_semantic_key(
        kind,
        body,
        leading_trivia,
        symbol_spans,
        span_indexed,
        &source_digest,
    )
}

fn conservative(reason: impl Into<String>) -> SemanticKeyOutcome {
    SemanticKeyOutcome::Conservative {
        language: SharedStr::new("rs"),
        parser_version: SharedStr::new(RUST_SEMANTIC_PARSER_VERSION),
        reason: reason.into(),
    }
}

fn token_stream_byte_range(stream: TokenStream) -> Option<(usize, usize)> {
    let mut min_start = usize::MAX;
    let mut max_end = 0usize;
    let mut found = false;
    let mut stack = vec![stream];
    while let Some(cur) = stack.pop() {
        for tt in cur {
            if let TokenTree::Group(g) = tt {
                let open = g.span_open().byte_range();
                let close = g.span_close().byte_range();
                min_start = min_start.min(open.start);
                max_end = max_end.max(close.end);
                found = true;
                stack.push(g.stream());
            } else {
                let r = tt.span().byte_range();
                min_start = min_start.min(r.start);
                max_end = max_end.max(r.end);
                found = true;
            }
        }
    }
    (found && min_start < max_end).then_some((min_start, max_end))
}

fn path_last_ident(path: &syn::Path) -> Option<String> {
    path.segments.last().map(|s| s.ident.to_string())
}

fn path_is_location_caller(path: &syn::Path) -> bool {
    let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    segs.len() >= 2
        && segs[segs.len() - 2] == "Location"
        && segs[segs.len() - 1] == "caller"
}

fn token_stream_mentions_location_macro(stream: TokenStream) -> bool {
    let tokens: Vec<TokenTree> = stream.into_iter().collect();
    for (idx, tt) in tokens.iter().enumerate() {
        match tt {
            TokenTree::Ident(id) => {
                let name = id.to_string();
                if LOCATION_SENSITIVE_MACROS.contains(&name.as_str())
                    && matches!(
                        tokens.get(idx + 1),
                        Some(TokenTree::Punct(p)) if p.as_char() == '!'
                    )
                {
                    return true;
                }
            }
            TokenTree::Group(g) if token_stream_mentions_location_macro(g.stream()) => {
                return true;
            }
            _ => {}
        }
    }
    false
}

struct RustAstInspector<'a> {
    source: &'a str,
    conservative_reason: Option<&'static str>,
    opaque_ranges: Vec<(usize, usize)>,
    optional_trailing_commas: BTreeSet<usize>,
    generic_gt_offsets: BTreeSet<usize>,
}

impl<'a> RustAstInspector<'a> {
    const fn new(source: &'a str) -> Self {
        Self {
            source,
            conservative_reason: None,
            opaque_ranges: Vec::new(),
            optional_trailing_commas: BTreeSet::new(),
            generic_gt_offsets: BTreeSet::new(),
        }
    }

    fn record_trailing_comma<T>(&mut self, list: &Punctuated<T, syn::token::Comma>) {
        if let Some(pair) = list.pairs().last() {
            if let Some(comma) = pair.punct() {
                let r = comma.span().byte_range();
                if r.start < r.end && self.source.as_bytes().get(r.start) == Some(&b',') {
                    self.optional_trailing_commas.insert(r.start);
                }
            }
        }
    }

    fn record_macro(&mut self, mac: &Macro) {
        if let Some(last) = path_last_ident(&mac.path) {
            if LOCATION_SENSITIVE_MACROS.contains(&last.as_str()) {
                self.conservative_reason = Some("location_sensitive_macro");
                return;
            }
        }
        if token_stream_mentions_location_macro(mac.tokens.clone()) {
            self.conservative_reason = Some("location_sensitive_nested_macro");
            return;
        }
        if let Some((start, end)) = token_stream_byte_range(mac.to_token_stream()) {
            if end <= self.source.len() && self.source.is_char_boundary(start) && self.source.is_char_boundary(end) {
                self.opaque_ranges.push((start, end));
            }
        } else {
            self.conservative_reason = Some("unspanned_macro");
        }
    }

    fn record_attribute(&mut self, attr: &Attribute) {
        if path_last_ident(attr.path()).as_deref() == Some("track_caller") {
            self.conservative_reason = Some("location_sensitive_track_caller");
            return;
        }
        if token_stream_mentions_location_macro(attr.to_token_stream()) {
            self.conservative_reason = Some("location_sensitive_attribute");
            return;
        }
        if let Some((start, end)) = token_stream_byte_range(attr.to_token_stream()) {
            if end <= self.source.len()
                && self.source.is_char_boundary(start)
                && self.source.is_char_boundary(end)
                && self.source.as_bytes().get(start) == Some(&b'#')
            {
                self.opaque_ranges.push((start, end));
            }
        }
    }
}

impl<'ast> Visit<'ast> for RustAstInspector<'_> {
    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        if self.conservative_reason.is_some() {
            return;
        }
        self.record_attribute(attr);
        visit::visit_attribute(self, attr);
    }

    fn visit_item(&mut self, item: &'ast Item) {
        if self.conservative_reason.is_some() {
            return;
        }
        if matches!(item, Item::Verbatim(_)) {
            self.conservative_reason = Some("unsupported_verbatim_item");
            return;
        }
        visit::visit_item(self, item);
    }

    fn visit_item_macro(&mut self, item: &'ast ItemMacro) {
        if self.conservative_reason.is_some() {
            return;
        }
        for attr in &item.attrs {
            self.record_attribute(attr);
        }
        if self.conservative_reason.is_some() {
            return;
        }
        self.record_macro(&item.mac);
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        if self.conservative_reason.is_some() {
            return;
        }
        if matches!(expr, Expr::Verbatim(_)) {
            self.conservative_reason = Some("unsupported_verbatim_expr");
            return;
        }
        visit::visit_expr(self, expr);
    }

    fn visit_expr_macro(&mut self, expr: &'ast ExprMacro) {
        if self.conservative_reason.is_some() {
            return;
        }
        for attr in &expr.attrs {
            self.record_attribute(attr);
        }
        if self.conservative_reason.is_some() {
            return;
        }
        self.record_macro(&expr.mac);
    }

    fn visit_expr_path(&mut self, expr: &'ast ExprPath) {
        if self.conservative_reason.is_some() {
            return;
        }
        if path_is_location_caller(&expr.path) {
            self.conservative_reason = Some("location_sensitive_location_caller");
            return;
        }
        visit::visit_expr_path(self, expr);
    }

    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        if self.conservative_reason.is_some() {
            return;
        }
        if let Stmt::Macro(sm) = stmt {
            for attr in &sm.attrs {
                self.record_attribute(attr);
            }
            if self.conservative_reason.is_some() {
                return;
            }
            self.record_macro(&sm.mac);
            return;
        }
        visit::visit_stmt(self, stmt);
    }

    fn visit_type(&mut self, ty: &'ast Type) {
        if self.conservative_reason.is_some() {
            return;
        }
        if matches!(ty, Type::Verbatim(_)) {
            self.conservative_reason = Some("unsupported_verbatim_type");
            return;
        }
        visit::visit_type(self, ty);
    }

    fn visit_type_macro(&mut self, ty: &'ast TypeMacro) {
        if self.conservative_reason.is_some() {
            return;
        }
        self.record_macro(&ty.mac);
    }

    fn visit_pat(&mut self, pat: &'ast Pat) {
        if self.conservative_reason.is_some() {
            return;
        }
        if matches!(pat, Pat::Verbatim(_)) {
            self.conservative_reason = Some("unsupported_verbatim_pat");
            return;
        }
        if let Pat::Macro(pm) = pat {
            for attr in &pm.attrs {
                self.record_attribute(attr);
            }
            if self.conservative_reason.is_some() {
                return;
            }
            self.record_macro(&pm.mac);
            return;
        }
        visit::visit_pat(self, pat);
    }

    fn visit_trait_item(&mut self, item: &'ast TraitItem) {
        if self.conservative_reason.is_some() {
            return;
        }
        if matches!(item, TraitItem::Verbatim(_)) {
            self.conservative_reason = Some("unsupported_verbatim_trait_item");
            return;
        }
        visit::visit_trait_item(self, item);
    }

    fn visit_trait_item_macro(&mut self, item: &'ast TraitItemMacro) {
        if self.conservative_reason.is_some() {
            return;
        }
        for attr in &item.attrs {
            self.record_attribute(attr);
        }
        if self.conservative_reason.is_some() {
            return;
        }
        self.record_macro(&item.mac);
    }

    fn visit_impl_item(&mut self, item: &'ast ImplItem) {
        if self.conservative_reason.is_some() {
            return;
        }
        if matches!(item, ImplItem::Verbatim(_)) {
            self.conservative_reason = Some("unsupported_verbatim_impl_item");
            return;
        }
        visit::visit_impl_item(self, item);
    }

    fn visit_impl_item_macro(&mut self, item: &'ast ImplItemMacro) {
        if self.conservative_reason.is_some() {
            return;
        }
        for attr in &item.attrs {
            self.record_attribute(attr);
        }
        if self.conservative_reason.is_some() {
            return;
        }
        self.record_macro(&item.mac);
    }

    fn visit_foreign_item(&mut self, item: &'ast ForeignItem) {
        if self.conservative_reason.is_some() {
            return;
        }
        if matches!(item, ForeignItem::Verbatim(_)) {
            self.conservative_reason = Some("unsupported_verbatim_foreign_item");
            return;
        }
        visit::visit_foreign_item(self, item);
    }

    fn visit_signature(&mut self, sig: &'ast Signature) {
        self.record_trailing_comma(&sig.inputs);
        visit::visit_signature(self, sig);
    }

    fn visit_generics(&mut self, generics: &'ast Generics) {
        self.record_trailing_comma(&generics.params);
        if let Some(gt) = generics.gt_token {
            self.generic_gt_offsets.insert(gt.span().byte_range().start);
        }
        visit::visit_generics(self, generics);
    }

    fn visit_where_clause(&mut self, clause: &'ast WhereClause) {
        self.record_trailing_comma(&clause.predicates);
        visit::visit_where_clause(self, clause);
    }

    fn visit_angle_bracketed_generic_arguments(
        &mut self,
        args: &'ast AngleBracketedGenericArguments,
    ) {
        self.record_trailing_comma(&args.args);
        self.generic_gt_offsets
            .insert(args.gt_token.span().byte_range().start);
        visit::visit_angle_bracketed_generic_arguments(self, args);
    }

    fn visit_parenthesized_generic_arguments(&mut self, args: &'ast ParenthesizedGenericArguments) {
        self.record_trailing_comma(&args.inputs);
        visit::visit_parenthesized_generic_arguments(self, args);
    }

    fn visit_expr_call(&mut self, call: &'ast ExprCall) {
        self.record_trailing_comma(&call.args);
        visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast ExprMethodCall) {
        self.record_trailing_comma(&call.args);
        visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_struct(&mut self, s: &'ast ExprStruct) {
        self.record_trailing_comma(&s.fields);
        visit::visit_expr_struct(self, s);
    }

    fn visit_fields_named(&mut self, f: &'ast FieldsNamed) {
        self.record_trailing_comma(&f.named);
        visit::visit_fields_named(self, f);
    }

    fn visit_fields_unnamed(&mut self, f: &'ast FieldsUnnamed) {
        self.record_trailing_comma(&f.unnamed);
        visit::visit_fields_unnamed(self, f);
    }

    fn visit_item_enum(&mut self, e: &'ast ItemEnum) {
        self.record_trailing_comma(&e.variants);
        visit::visit_item_enum(self, e);
    }

    fn visit_expr_array(&mut self, arr: &'ast ExprArray) {
        self.record_trailing_comma(&arr.elems);
        visit::visit_expr_array(self, arr);
    }

    fn visit_expr_tuple(&mut self, tup: &'ast ExprTuple) {
        // NEVER ignore the trailing comma on a 1-element tuple `(x,)`.
        if tup.elems.len() >= 2 {
            self.record_trailing_comma(&tup.elems);
        }
        visit::visit_expr_tuple(self, tup);
    }

    fn visit_type_tuple(&mut self, tup: &'ast TypeTuple) {
        if tup.elems.len() >= 2 {
            self.record_trailing_comma(&tup.elems);
        }
        visit::visit_type_tuple(self, tup);
    }

    fn visit_pat_tuple(&mut self, tup: &'ast PatTuple) {
        if tup.elems.len() >= 2 {
            self.record_trailing_comma(&tup.elems);
        }
        visit::visit_pat_tuple(self, tup);
    }

    fn visit_pat_slice(&mut self, pat: &'ast PatSlice) {
        self.record_trailing_comma(&pat.elems);
        visit::visit_pat_slice(self, pat);
    }

    fn visit_pat_struct(&mut self, pat: &'ast PatStruct) {
        self.record_trailing_comma(&pat.fields);
        visit::visit_pat_struct(self, pat);
    }

    fn visit_pat_tuple_struct(&mut self, pat: &'ast PatTupleStruct) {
        self.record_trailing_comma(&pat.elems);
        visit::visit_pat_tuple_struct(self, pat);
    }

    fn visit_use_group(&mut self, group: &'ast UseGroup) {
        self.record_trailing_comma(&group.items);
        visit::visit_use_group(self, group);
    }
}

fn merge_ranges(mut ranges: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_by_key(|&(s, e)| (s, std::cmp::Reverse(e)));
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges {
        if s >= e {
            continue;
        }
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    merged
}

fn push_tagged(out: &mut Vec<u8>, tag: u8, bytes: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn push_bound_span(out: &mut Vec<u8>, span: &SymbolSpanRef, raw_ident: &str) {
    out.push(0x20);
    match &span.target {
        SymbolRefTarget::SelfDecl => out.push(0),
        SymbolRefTarget::Node { node_id } => {
            out.push(1);
            out.extend_from_slice(&(node_id.len() as u64).to_be_bytes());
            out.extend_from_slice(node_id.as_bytes());
        }
    }
    let kind_code = match span.kind {
        SymbolSpanKind::Declaration => 0u8,
        SymbolSpanKind::Reference => 1u8,
        SymbolSpanKind::TypeReference => 2u8,
        SymbolSpanKind::ShorthandProperty => 3u8,
        SymbolSpanKind::MarkupExpression => 4u8,
    };
    let mode_code = match span.binding_mode {
        SpanBindingMode::Direct => 0u8,
        SpanBindingMode::ShorthandExpand => 1u8,
        SpanBindingMode::QualifiedSegment => 2u8,
    };
    out.push(kind_code);
    out.push(mode_code);
    if span.binding_mode == SpanBindingMode::ShorthandExpand {
        push_tagged(out, 0x21, raw_ident.as_bytes());
    }
}

fn is_rust_ident_start(ch: char) -> bool {
    ch == '_' || ch.is_alphabetic()
}

fn is_rust_ident_continue(ch: char) -> bool {
    ch == '_' || ch.is_alphanumeric()
}

fn scan_rust_block_comment(bytes: &[u8], start: usize) -> Option<usize> {
    let len = bytes.len();
    let mut i = start + 2;
    let mut depth = 1usize;
    while i + 1 < len && depth > 0 {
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
    (depth == 0).then_some(i)
}

fn scan_rust_raw_string(bytes: &[u8], start: usize) -> Option<usize> {
    let len = bytes.len();
    let r_pos = match bytes.get(start).copied() {
        Some(b'r') => start,
        Some(b'b' | b'c') if bytes.get(start + 1) == Some(&b'r') => start + 1,
        _ => return None,
    };
    let mut p = r_pos + 1;
    let mut hashes = 0usize;
    while p < len && bytes[p] == b'#' {
        hashes += 1;
        p += 1;
    }
    if bytes.get(p) != Some(&b'"') {
        return None;
    }
    p += 1;
    while p < len {
        if bytes[p] == b'"' {
            let mut matched = 0usize;
            while matched < hashes && bytes.get(p + 1 + matched) == Some(&b'#') {
                matched += 1;
            }
            if matched == hashes {
                return Some(p + 1 + hashes);
            }
        }
        p += 1;
    }
    None
}

fn scan_rust_quoted_string(bytes: &[u8], quote_pos: usize) -> Option<usize> {
    let len = bytes.len();
    let mut p = quote_pos + 1;
    while p < len {
        if bytes[p] == b'\\' {
            p = p.checked_add(2)?;
            if p > len {
                return None;
            }
            continue;
        }
        if bytes[p] == b'"' {
            return Some(p + 1);
        }
        p += 1;
    }
    None
}

fn scan_rust_char_literal(src: &str, quote_pos: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let after = quote_pos + 1;
    if after >= len {
        return None;
    }
    if bytes[after] == b'\\' {
        let mut p = after + 2;
        while p < len && bytes[p] != b'\'' && bytes[p] != b'\n' {
            p += 1;
        }
        return (bytes.get(p) == Some(&b'\'')).then_some(p + 1);
    }
    if bytes[after] == b'\'' || bytes[after] == b'\n' {
        return None;
    }
    let ch = src[after..].chars().next()?;
    let end_quote = after + ch.len_utf8();
    (bytes.get(end_quote) == Some(&b'\'')).then_some(end_quote + 1)
}

fn scan_rust_attr_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut p = start + 1;
    if bytes.get(p) == Some(&b'!') {
        p += 1;
    }
    while p < bytes.len() && bytes[p].is_ascii_whitespace() {
        p += 1;
    }
    if bytes.get(p) != Some(&b'[') {
        return None;
    }
    let mut depth = 0usize;
    while p < bytes.len() {
        if bytes[p] == b'/' && bytes.get(p + 1) == Some(&b'/') {
            p += 2;
            while p < bytes.len() && bytes[p] != b'\n' {
                p += 1;
            }
            continue;
        }
        if bytes[p] == b'/' && bytes.get(p + 1) == Some(&b'*') {
            p = scan_rust_block_comment(bytes, p)?;
            continue;
        }
        if let Some(end) = scan_rust_raw_string(bytes, p) {
            p = end;
            continue;
        }
        if bytes[p] == b'"' {
            p = scan_rust_quoted_string(bytes, p)?;
            continue;
        }
        if bytes[p] == b'[' {
            depth += 1;
        } else if bytes[p] == b']' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(p + 1);
            }
        }
        p += 1;
    }
    None
}

fn encode_leading_trivia(out: &mut Vec<u8>, trivia: &str) -> Result<(), &'static str> {
    let bytes = trivia.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let start = i;
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            let text = trivia[start..i].trim_end_matches('\r');
            push_tagged(out, 0x01, text.as_bytes());
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let end = scan_rust_block_comment(bytes, i).ok_or("unclosed_trivia_block_comment")?;
            push_tagged(out, 0x02, &bytes[i..end]);
            i = end;
            continue;
        }
        if bytes[i] == b'#' {
            let end = scan_rust_attr_end(bytes, i).ok_or("malformed_trivia_attribute")?;
            let raw_attr = &trivia[i..end];
            if raw_attr.contains("track_caller") {
                return Err("location_sensitive_track_caller_trivia");
            }
            if let Ok(ts) = raw_attr.parse::<TokenStream>() {
                if token_stream_mentions_location_macro(ts) {
                    return Err("location_sensitive_macro_trivia");
                }
            }
            push_tagged(out, 0x03, raw_attr.as_bytes());
            i = end;
            continue;
        }
        return Err("unexpected_leading_trivia_token");
    }
    Ok(())
}

fn match_rust_punct(bytes: &[u8], i: usize, generic_gt_offsets: &BTreeSet<usize>) -> usize {
    let rem = &bytes[i..];
    for op in [b"..=".as_slice(), b"<<=", b">>=", b"..."] {
        if rem.starts_with(op) {
            if op == b">>=" && generic_gt_offsets.contains(&i) {
                return 1;
            }
            return op.len();
        }
    }
    for op in [
        b"+=".as_slice(),
        b"-=",
        b"*=",
        b"/=",
        b"%=",
        b"^=",
        b"&=",
        b"|=",
        b"<<",
        b">>",
        b"==",
        b"!=",
        b"<=",
        b">=",
        b"&&",
        b"||",
        b"::",
        b"->",
        b"=>",
        b"..",
    ] {
        if rem.starts_with(op) {
            if op == b">>" && generic_gt_offsets.contains(&i) {
                return 1;
            }
            return op.len();
        }
    }
    1
}

#[allow(clippy::too_many_arguments)]
fn canonicalize_rust_slice(
    out: &mut Vec<u8>,
    src: &str,
    limit: usize,
    opaque_ranges: &[(usize, usize)],
    optional_trailing_commas: &BTreeSet<usize>,
    generic_gt_offsets: &BTreeSet<usize>,
    span_map: &BTreeMap<(usize, usize), &SymbolSpanRef>,
    span_indexed: bool,
) -> Result<(), &'static str> {
    let bytes = src.as_bytes();
    let len = limit.min(bytes.len());
    let mut i = 0usize;
    let mut opaque_idx = 0usize;

    while i < len {
        while opaque_idx < opaque_ranges.len() && opaque_ranges[opaque_idx].1 <= i {
            opaque_idx += 1;
        }
        if let Some(&(os, oe)) = opaque_ranges.get(opaque_idx) {
            if i == os && oe <= len {
                push_tagged(out, 0x30, &bytes[os..oe]);
                i = oe;
                continue;
            }
            if i < os && os < len && bytes[i].is_ascii_whitespace() {
                i += 1;
                continue;
            }
        }

        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        // Line comment (`//`, `///`, `//!`)
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let start = i;
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            let text = src[start..i].trim_end_matches('\r');
            push_tagged(out, 0x01, text.as_bytes());
            continue;
        }

        // Nested block comment (`/* ... */`, `/** ... */`, `/*! ... */`)
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let end = scan_rust_block_comment(&bytes[..len], i).ok_or("unclosed_block_comment")?;
            push_tagged(out, 0x02, &bytes[i..end]);
            i = end;
            continue;
        }

        // Raw string (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`)
        if matches!(b, b'r' | b'b' | b'c') {
            if let Some(end) = scan_rust_raw_string(&bytes[..len], i) {
                push_tagged(out, 0x10, &bytes[i..end]);
                i = end;
                continue;
            }
        }

        // Byte/C quoted string (`b"..."`, `c"..."`)
        if matches!(b, b'b' | b'c') && bytes.get(i + 1) == Some(&b'"') {
            let end = scan_rust_quoted_string(&bytes[..len], i + 1).ok_or("unclosed_prefixed_str")?;
            push_tagged(out, 0x10, &bytes[i..end]);
            i = end;
            continue;
        }

        // Byte char literal (`b'...'`)
        if b == b'b' && bytes.get(i + 1) == Some(&b'\'') {
            if let Some(end) = scan_rust_char_literal(&src[..len], i + 1) {
                push_tagged(out, 0x10, &bytes[i..end]);
                i = end;
                continue;
            }
        }

        // Quoted string (`"..."`)
        if b == b'"' {
            let end = scan_rust_quoted_string(&bytes[..len], i).ok_or("unclosed_string")?;
            push_tagged(out, 0x10, &bytes[i..end]);
            i = end;
            continue;
        }

        // Char literal vs lifetime (`'a'` vs `'a`)
        if b == b'\'' {
            if let Some(end) = scan_rust_char_literal(&src[..len], i) {
                push_tagged(out, 0x10, &bytes[i..end]);
                i = end;
                continue;
            }
            // Lifetime token (`'ident` or `'_`)
            let start = i;
            i += 1;
            if i < len {
                if let Some(ch) = src[i..len].chars().next() {
                    if is_rust_ident_start(ch) {
                        i += ch.len_utf8();
                        while i < len {
                            if let Some(c) = src[i..len].chars().next() {
                                if is_rust_ident_continue(c) {
                                    i += c.len_utf8();
                                    continue;
                                }
                            }
                            break;
                        }
                    }
                }
            }
            push_tagged(out, 0x11, &bytes[start..i]);
            continue;
        }

        // Raw identifier (`r#ident`)
        if b == b'r'
            && bytes.get(i + 1) == Some(&b'#')
            && src
                .get(i + 2..len)
                .and_then(|s| s.chars().next())
                .is_some_and(is_rust_ident_start)
        {
            let start = i;
            i += 2;
            while i < len {
                if let Some(c) = src[i..len].chars().next() {
                    if is_rust_ident_continue(c) {
                        i += c.len_utf8();
                        continue;
                    }
                }
                break;
            }
            if span_indexed {
                if let Some(span) = span_map.get(&(start, i)) {
                    push_bound_span(out, span, &src[start..i]);
                    continue;
                }
            }
            push_tagged(out, 0x12, &bytes[start..i]);
            continue;
        }

        // Number literal (preserving exact spelling & suffix)
        if b.is_ascii_digit() {
            let start = i;
            if b == b'0' && matches!(bytes.get(i + 1), Some(b'x' | b'X' | b'b' | b'B' | b'o' | b'O'))
            {
                i += 2;
            } else {
                while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                    i += 1;
                }
                // Decimal fraction only when `.` is not followed by `.` or an identifier start.
                if bytes.get(i) == Some(&b'.') {
                    let next = bytes.get(i + 1).copied();
                    let is_method_or_range = next == Some(b'.')
                        || src
                            .get(i + 1..len)
                            .and_then(|s| s.chars().next())
                            .is_some_and(is_rust_ident_start);
                    if !is_method_or_range {
                        i += 1;
                        while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                            i += 1;
                        }
                    }
                }
                if matches!(bytes.get(i), Some(b'e' | b'E')) {
                    let mut p = i + 1;
                    if matches!(bytes.get(p), Some(b'+' | b'-')) {
                        p += 1;
                    }
                    if bytes.get(p).is_some_and(u8::is_ascii_digit) {
                        i = p;
                        while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                            i += 1;
                        }
                    }
                }
            }
            // Hex/bin/oct digits and numeric type suffix (`u32`, `i64`, `f64`, `usize`, etc.)
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            push_tagged(out, 0x10, &bytes[start..i]);
            continue;
        }

        // Identifier / keyword
        if let Some(ch) = src[i..len].chars().next() {
            if is_rust_ident_start(ch) {
                let start = i;
                i += ch.len_utf8();
                while i < len {
                    if let Some(c) = src[i..len].chars().next() {
                        if is_rust_ident_continue(c) {
                            i += c.len_utf8();
                            continue;
                        }
                    }
                    break;
                }
                if span_indexed {
                    if let Some(span) = span_map.get(&(start, i)) {
                        push_bound_span(out, span, &src[start..i]);
                        continue;
                    }
                }
                push_tagged(out, 0x12, &bytes[start..i]);
                continue;
            }
        }

        // Optional trailing comma proven by `syn`
        if b == b',' && optional_trailing_commas.contains(&i) {
            i += 1;
            continue;
        }

        // Punctuation / delimiter
        let plen = match_rust_punct(&bytes[..len], i, generic_gt_offsets);
        push_tagged(out, 0x13, &bytes[i..i + plen]);
        i += plen;
    }

    Ok(())
}

/// Derive a versioned Rust semantic comparison key (`rs-syn-v1`) using `syn` + `proc-macro2`.
pub(crate) fn derive_rust_semantic_key(
    kind: &NodeKind,
    body: &str,
    leading_trivia: Option<&str>,
    symbol_spans: &[SymbolSpanRef],
    span_indexed: bool,
    source_digest: &str,
) -> SemanticKeyOutcome {
    if matches!(kind, NodeKind::Asset | NodeKind::Secret)
        || kind.is_polyglot_resource()
        || kind.is_resource_semantic()
    {
        return conservative("non_code_rust_node");
    }
    if body.trim().is_empty() {
        return conservative("empty_body");
    }
    if exceeds_safe_syn_depth(body) {
        return conservative("excessive_nesting_depth");
    }

    let Ok(item) = syn::parse_str::<Item>(body) else {
        return conservative("syn_parse_error");
    };

    let mut inspector = RustAstInspector::new(body);
    inspector.visit_item(&item);
    if let Some(reason) = inspector.conservative_reason {
        return conservative(reason);
    }

    let opaque_ranges = merge_ranges(inspector.opaque_ranges);
    let mut optional_trailing_commas = inspector.optional_trailing_commas;
    optional_trailing_commas.retain(|pos| !opaque_ranges.iter().any(|&(s, e)| *pos >= s && *pos < e));

    let mut span_map: BTreeMap<(usize, usize), &SymbolSpanRef> = BTreeMap::new();
    for s in symbol_spans {
        if s.start < s.end && s.end <= body.len() {
            span_map.insert((s.start, s.end), s);
        }
    }

    let mut full_buf = Vec::with_capacity(body.len() + 64);
    full_buf.extend_from_slice(b"ket-semantic-key-v1:rs:");
    full_buf.extend_from_slice(RUST_SEMANTIC_PARSER_VERSION.as_bytes());
    full_buf.push(0);
    full_buf.push(kind.rank());

    if let Some(trivia) = leading_trivia {
        if let Err(reason) = encode_leading_trivia(&mut full_buf, trivia) {
            return conservative(reason);
        }
    }
    full_buf.push(0xfe);

    if let Err(reason) = canonicalize_rust_slice(
        &mut full_buf,
        body,
        body.len(),
        &opaque_ranges,
        &optional_trailing_commas,
        &inspector.generic_gt_offsets,
        &span_map,
        span_indexed,
    ) {
        return conservative(reason);
    }

    let semantic_digest = ket_lang::sha512_hex(&full_buf);

    let sig_end = rust_signature_byte_end(body).min(body.len());
    let signature_digest = if sig_end > 0
        && body.is_char_boundary(sig_end)
        && !opaque_ranges.iter().any(|&(s, e)| s < sig_end && sig_end < e)
    {
        let mut sig_buf = Vec::with_capacity(sig_end + 48);
        sig_buf.extend_from_slice(b"ket-semantic-sig-v1:rs:");
        sig_buf.extend_from_slice(RUST_SEMANTIC_PARSER_VERSION.as_bytes());
        sig_buf.push(0);
        sig_buf.push(kind.rank());
        canonicalize_rust_slice(
            &mut sig_buf,
            body,
            sig_end,
            &opaque_ranges,
            &optional_trailing_commas,
            &inspector.generic_gt_offsets,
            &span_map,
            span_indexed,
        )
        .ok()
        .map(|()| ket_lang::sha512_hex(&sig_buf))
    } else {
        None
    };

    SemanticKeyOutcome::Normalized {
        key: SemanticComparisonKey {
            language: SharedStr::new("rs"),
            parser_version: SharedStr::new(RUST_SEMANTIC_PARSER_VERSION),
            semantic_digest,
            signature_digest,
            source_digest: source_digest.to_owned(),
        },
    }
}
