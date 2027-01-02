//! Surgical `old`/`new` edits, strict unified diff patching, projected file diffing,
//! and atomic multi-symbol/multi-file batch compilation shared between `ket-daemon`
//! and zero-trust `ket-agent` clients.

use crate::assets::{try_asset_node, try_asset_node_with_store, BINARY_INLINE_THRESHOLD};
use crate::chunk_store::ChunkStore;
use crate::registry::{BoundSymbol, LanguageBindRequest, LanguageRegistry};
use crate::resource::{create_default_resource_registry, RESOURCE_LANGUAGE_PREFIX};
use crate::storage_codec::StorageCodecRegistry;
use ket_core::{
    extract_contract_refs, extract_span_refs, extract_template_refs, render_variant_body,
    Assumption, Contract, GraphOp, NodeId, NodeKind, SemanticGraph, SemanticNode,
    SuperpositionNode, SymbolSpanRef,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::ops::Range;
use std::path::Path;

const MAX_SNIPPET_LINES: usize = 12;

/// One exact, unique substring replacement applied sequentially.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TextReplacement {
    pub old: String,
    pub new: String,
}

/// Payload specifying how to transform a symbol or projected file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditPayload {
    Code(String),
    Edits(Vec<TextReplacement>),
    Patch(String),
}

/// Payload specifying how `ket_resolve` computes the unified declaration for a superposition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvePayload {
    Code(String),
    Take(usize),
    BaseVariantEdits {
        base_variant: usize,
        edits: Vec<TextReplacement>,
    },
}

impl ResolvePayload {
    /// Return the 0-based variant index when resolving via `take` or `baseVariant`.
    pub const fn variant_index(&self) -> Option<usize> {
        match self {
            Self::Code(_) => None,
            Self::Take(n) | Self::BaseVariantEdits { base_variant: n, .. } => n.checked_sub(1),
        }
    }
}

/// Target selector for a single change entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeTarget {
    SymbolOrNode {
        node_id: Option<String>,
        symbol: Option<String>,
        module: Option<String>,
        language: Option<String>,
    },
    File {
        file: String,
        module: Option<String>,
        language: Option<String>,
    },
    Module {
        module: String,
        language: Option<String>,
    },
}

/// Parsed change entry from top-level `ket_check`/`ket_land` args or a `changes` array element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeSpec {
    pub target: ChangeTarget,
    pub payload: EditPayload,
}

/// Compiled atomic batch output ready to embed in a single [`ket_core::CausalPatch`].
#[derive(Debug, Clone)]
pub struct CompiledBatch {
    pub ops: Vec<GraphOp>,
    pub assumes: Vec<Assumption>,
    pub bound_symbols: Vec<BoundSymbol>,
    pub touched_base_node_ids: BTreeSet<NodeId>,
    pub rendered_codes: Vec<String>,
}

/// Normalize a workspace-relative path to forward slashes without leading `./`.
pub fn normalize_rel_path(path: &str) -> String {
    let mut normalized = path.trim().replace('\\', "/");
    while let Some(stripped) = normalized.strip_prefix("./") {
        normalized = stripped.to_string();
    }
    normalized
}

/// Derive the canonical workspace-relative file path for `node`, matching `ket_read` and `ket_explore`.
pub fn effective_file_path(node: &SemanticNode) -> Option<String> {
    if let Some(ref fp) = node.file_path {
        let norm = normalize_rel_path(fp);
        if !norm.is_empty() {
            return Some(norm);
        }
    }
    if node.kind == NodeKind::Asset {
        let norm = normalize_rel_path(&node.name);
        return (!norm.is_empty()).then_some(norm);
    }
    if node.kind.is_polyglot_resource() || node.kind.is_secret() {
        return None;
    }
    let mod_path = node.module.replace("__", "/");
    match node.language.as_str() {
        "ts" | "tsx" => Some(format!("{mod_path}.ts")),
        "py" => Some(format!("{mod_path}.py")),
        "rs" => Some(format!("src/{mod_path}.rs")),
        "svelte" => Some(format!("{mod_path}.svelte")),
        _ => None,
    }
}

/// Infer Ket's source language adapter ID for a workspace-relative file path.
///
/// Standalone test suites, declaration stubs (`.d.ts`, `.pyi`), and non-code files return `None`
/// so they are stored as `NodeKind::Asset` nodes matching Ket ingest and lens semantics.
pub fn infer_file_language(rel: &str) -> Option<&'static str> {
    if rel.ends_with(".d.ts")
        || Path::new(rel)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("pyi"))
        || crate::suites::standalone_test(rel)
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

/// Derive the canonical Ket module name for a new code file path `rel` in language `lang`.
pub fn infer_module_name(rel: &str, lang: &str) -> String {
    let stem = rel.rsplit_once('.').map_or(rel, |(stem, _)| stem);
    let stem = if lang == "rs" {
        stem.strip_prefix("src-tauri/src/")
            .or_else(|| stem.strip_prefix("src/"))
            .unwrap_or(stem)
    } else {
        stem
    };
    let mut module = stem.replace('/', "__");
    if lang != "py" {
        module = module.replace(
            |c: char| !(c.is_ascii_alphanumeric() || c == '_' || (c == '-' && lang != "rs")),
            "_",
        );
    }
    if lang == "svelte" {
        format!("svelte__{module}")
    } else {
        module
    }
}

/// Resolve a `nodeId` or symbol alias (`name` or `module::name`, including `previous_names`) in `graph`.
pub fn resolve_symbol_alias(graph: &SemanticGraph, symbol: &str) -> Option<NodeId> {
    if graph.get_node(symbol).is_some() {
        return Some(symbol.to_string());
    }
    if let Some((module, name)) = symbol.split_once("::") {
        if let Some(node) = graph.find_by_module_and_name(module, name) {
            return Some(node.id.clone());
        }
        return graph
            .get_nodes_by_module(module)
            .into_iter()
            .find(|n| n.previous_names.iter().any(|prev| prev == name))
            .map(|n| n.id.clone());
    }
    graph
        .find_by_name(symbol)
        .into_iter()
        .next()
        .map(|n| n.id.clone())
}

/// Resolve all semantic nodes belonging to workspace-relative path `raw_file` in `graph`,
/// ordered identically to `ket_read(file: ...)`.
pub fn resolve_file_nodes<'a>(
    graph: &'a SemanticGraph,
    raw_file: &str,
) -> (String, Vec<&'a SemanticNode>) {
    let norm = normalize_rel_path(raw_file);
    let mut exact: Vec<&SemanticNode> = graph
        .nodes
        .values()
        .filter(|n| {
            !n.kind.is_polyglot_resource()
                && !n.kind.is_secret()
                && effective_file_path(n).as_deref() == Some(norm.as_str())
        })
        .collect();
    let resolved_path = if exact.is_empty() {
        let suffix = format!("/{norm}");
        let mut suffix_paths: BTreeSet<String> = BTreeSet::new();
        let mut suffix_nodes: Vec<&SemanticNode> = Vec::new();
        for n in graph.nodes.values() {
            if n.kind.is_polyglot_resource() || n.kind.is_secret() {
                continue;
            }
            if let Some(fp) = effective_file_path(n) {
                if fp.ends_with(&suffix) {
                    suffix_paths.insert(fp);
                    suffix_nodes.push(n);
                }
            }
        }
        if suffix_paths.len() == 1 {
            exact = suffix_nodes;
            suffix_paths.into_iter().next().unwrap_or(norm)
        } else {
            norm
        }
    } else {
        norm
    };
    let ordered = graph.order_module_nodes(&exact);
    (resolved_path, ordered)
}

fn non_empty_str<'a>(val: &'a Value, key: &str) -> Result<Option<&'a str>, String> {
    match val.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed))
            }
        }
        Some(_) => Err(format!("Invalid '{key}': expected a string")),
    }
}

fn parse_text_replacements(raw: &Value, context_label: &str) -> Result<Vec<TextReplacement>, String> {
    let raw_edits = raw.as_array().ok_or_else(|| {
        format!("{context_label}: `edits` must be an array of {{ old, new }} objects")
    })?;
    if raw_edits.is_empty() {
        return Err(format!(
            "{context_label}: `edits` must contain at least one {{ old, new }} replacement"
        ));
    }
    let mut parsed = Vec::with_capacity(raw_edits.len());
    for (idx, item) in raw_edits.iter().enumerate() {
        let old = item
            .get("old")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{context_label}: edits[{idx}].old must be a string"))?;
        let new = item
            .get("new")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{context_label}: edits[{idx}].new must be a string"))?;
        if old.is_empty() {
            return Err(format!(
                "{context_label}: edits[{idx}].old must not be empty"
            ));
        }
        parsed.push(TextReplacement {
            old: old.to_string(),
            new: new.to_string(),
        });
    }
    Ok(parsed)
}

fn parse_positive_variant_number(
    val: &Value,
    field: &str,
    tool_name: &str,
) -> Result<usize, String> {
    let n = val
        .as_u64()
        .filter(|&v| v >= 1)
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| format!("{tool_name}: `{field}` must be a positive 1-indexed integer"))?;
    Ok(n)
}

/// Parse `ket_resolve` / `ket_resolve_superposition` payload arguments (`code`, `take`, or
/// `baseVariant` + `edits`), failing closed on missing, conflicting, or malformed inputs.
pub fn parse_resolve_payload(args: &Value, tool_name: &str) -> Result<ResolvePayload, String> {
    let has_code = args.get("code").is_some_and(|v| !v.is_null());
    let has_take = args.get("take").is_some_and(|v| !v.is_null());
    let has_base_variant = args.get("baseVariant").is_some_and(|v| !v.is_null());
    let has_edits = args.get("edits").is_some_and(|v| !v.is_null());

    if has_edits && !has_base_variant {
        return Err(format!("{tool_name}: `edits` requires `baseVariant`"));
    }

    let mode_count =
        usize::from(has_code) + usize::from(has_take) + usize::from(has_base_variant);
    if mode_count == 0 {
        return Err(format!(
            "{tool_name} requires exactly one of `code`, `take`, or `baseVariant` + `edits`"
        ));
    }
    if mode_count > 1 {
        return Err(format!(
            "{tool_name} accepts only one of `code`, `take`, or `baseVariant` + `edits` at a time"
        ));
    }

    if has_code {
        let code = args["code"]
            .as_str()
            .ok_or_else(|| format!("{tool_name}: `code` must be a string"))?;
        return Ok(ResolvePayload::Code(code.to_string()));
    }
    if has_take {
        let variant_num = parse_positive_variant_number(&args["take"], "take", tool_name)?;
        return Ok(ResolvePayload::Take(variant_num));
    }

    if !has_edits {
        return Err(format!(
            "{tool_name}: `baseVariant` requires a non-empty `edits` array (use `take` to accept a variant unchanged)"
        ));
    }
    let base_variant =
        parse_positive_variant_number(&args["baseVariant"], "baseVariant", tool_name)?;
    let edits = parse_text_replacements(&args["edits"], tool_name)?;
    Ok(ResolvePayload::BaseVariantEdits {
        base_variant,
        edits,
    })
}

/// Synthesize the concrete unified source code for `ket_resolve` from `payload`, `sup`, and
/// `graph`, failing closed on out-of-range variant indices or ambiguous/missing surgical edits.
pub fn synthesize_resolve_code(
    payload: &ResolvePayload,
    sup: &SuperpositionNode,
    graph: &SemanticGraph,
) -> Result<String, String> {
    let variant_count = sup.variants.len();
    let symbol = format!("{}::{}", sup.base.module, sup.base.name);
    match payload {
        ResolvePayload::Code(code) => Ok(code.clone()),
        ResolvePayload::Take(variant_num) => {
            if *variant_num == 0 || *variant_num > variant_count {
                return Err(format!(
                    "ket_resolve: variant {variant_num} is out of range (active superposition on '{symbol}' has {variant_count} variants: 1..={variant_count})"
                ));
            }
            let variant = &sup.variants[*variant_num - 1];
            render_variant_body(variant, graph, &sup.base)
        }
        ResolvePayload::BaseVariantEdits {
            base_variant,
            edits,
        } => {
            if *base_variant == 0 || *base_variant > variant_count {
                return Err(format!(
                    "ket_resolve: baseVariant {base_variant} is out of range (active superposition on '{symbol}' has {variant_count} variants: 1..={variant_count})"
                ));
            }
            let variant = &sup.variants[*base_variant - 1];
            let base_code = render_variant_body(variant, graph, &sup.base)?;
            apply_text_edits(&base_code, edits)
        }
    }
}

fn parse_edit_payload(obj: &Value, context_label: &str) -> Result<EditPayload, String> {
    let has_code = obj.get("code").is_some_and(|v| !v.is_null());
    let has_edits = obj.get("edits").is_some_and(|v| !v.is_null());
    let has_patch = obj.get("patch").is_some_and(|v| !v.is_null());

    let count = usize::from(has_code) + usize::from(has_edits) + usize::from(has_patch);
    if count == 0 {
        return Err(format!(
            "{context_label} requires exactly one of `code`, `edits`, or `patch`"
        ));
    }
    if count > 1 {
        return Err(format!(
            "{context_label} accepts only one of `code`, `edits`, or `patch` at a time"
        ));
    }

    if has_code {
        let code = obj["code"]
            .as_str()
            .ok_or_else(|| format!("{context_label}: `code` must be a string"))?;
        return Ok(EditPayload::Code(code.to_string()));
    }
    if has_patch {
        let patch = obj["patch"]
            .as_str()
            .ok_or_else(|| format!("{context_label}: `patch` must be a string"))?;
        return Ok(EditPayload::Patch(patch.to_string()));
    }

    Ok(EditPayload::Edits(parse_text_replacements(
        &obj["edits"],
        context_label,
    )?))
}

fn parse_single_change(obj: &Value, context_label: &str) -> Result<ChangeSpec, String> {
    if !obj.is_object() {
        return Err(format!("{context_label} must be an object"));
    }
    let node_id = non_empty_str(obj, "nodeId")?.map(String::from);
    let symbol = non_empty_str(obj, "symbol")?.map(String::from);
    let file = non_empty_str(obj, "file")?.map(String::from);
    let module = non_empty_str(obj, "module")?.map(String::from);
    let language = non_empty_str(obj, "language")?.map(String::from);

    if file.is_some() && (node_id.is_some() || symbol.is_some()) {
        return Err(format!(
            "{context_label} cannot combine `file` with `symbol` or `nodeId`"
        ));
    }

    let payload = parse_edit_payload(obj, context_label)?;
    let target = if let Some(file_path) = file {
        let norm = normalize_rel_path(&file_path);
        ket_core::validate_relative_path(&norm)
            .map_err(|e| format!("{context_label}: invalid file path '{file_path}': {e}"))?;
        ChangeTarget::File {
            file: norm,
            module,
            language,
        }
    } else if node_id.is_some() || symbol.is_some() {
        ChangeTarget::SymbolOrNode {
            node_id,
            symbol,
            module,
            language,
        }
    } else if let Some(module_name) = module {
        ChangeTarget::Module {
            module: module_name,
            language,
        }
    } else {
        return Err(format!(
            "{context_label} requires module, file, or existing symbol/nodeId"
        ));
    };

    Ok(ChangeSpec { target, payload })
}

/// Parse top-level `ket_check`/`ket_land` arguments into a non-empty ordered list of [`ChangeSpec`]s.
///
/// Supports either a single top-level edit (`symbol`/`nodeId`/`file`/`module` + `code`/`edits`/`patch`)
/// or an atomic `changes: [...]` array (mutually exclusive with top-level target/payload fields).
pub fn parse_change_specs(args: &Value, tool_name: &str) -> Result<Vec<ChangeSpec>, String> {
    let has_changes = args.get("changes").is_some_and(|v| !v.is_null());
    if has_changes {
        for forbidden in [
            "code", "edits", "patch", "nodeId", "symbol", "file", "module",
        ] {
            if args.get(forbidden).is_some_and(|v| !v.is_null()) {
                return Err(format!(
                    "{tool_name} cannot combine `changes` with top-level `{forbidden}`"
                ));
            }
        }
        let arr = args["changes"]
            .as_array()
            .ok_or_else(|| format!("{tool_name}: `changes` must be a non-empty array"))?;
        if arr.is_empty() {
            return Err(format!(
                "{tool_name}: `changes` must contain at least one change entry"
            ));
        }
        let mut specs = Vec::with_capacity(arr.len());
        for (idx, item) in arr.iter().enumerate() {
            specs.push(parse_single_change(
                item,
                &format!("{tool_name}.changes[{idx}]"),
            )?);
        }
        return Ok(specs);
    }

    Ok(vec![parse_single_change(args, tool_name)?])
}

fn line_number_at_byte(text: &str, byte_offset: usize) -> usize {
    1 + text[..byte_offset].bytes().filter(|&b| b == b'\n').count()
}

fn token_set(s: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut current = String::new();
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            current.push(ch.to_ascii_lowercase());
        } else if !current.is_empty() {
            out.insert(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        out.insert(current);
    }
    out
}

fn score_window(
    window_lines: &[&str],
    query_lines: &[&str],
    query_tokens: &BTreeSet<String>,
) -> usize {
    let mut score = 0usize;
    for (a, b) in window_lines.iter().zip(query_lines.iter()) {
        let ta = a.trim();
        let tb = b.trim();
        if !ta.is_empty() && ta == tb {
            score += 40;
        } else if !tb.is_empty() && (ta.contains(tb) || tb.contains(ta)) {
            score += 15;
        }
    }
    let joined = window_lines.join("\n");
    let win_tokens = token_set(&joined);
    let overlap = query_tokens.intersection(&win_tokens).count();
    score + overlap * 8
}

fn format_line_snippet(lines: &[&str], start_idx: usize, end_idx: usize) -> String {
    let mut out = String::new();
    for (idx, line) in lines[start_idx..end_idx].iter().enumerate() {
        let line_no = start_idx + idx + 1;
        let _ = writeln!(out, "{line_no}: {line}");
    }
    out.trim_end_matches('\n').to_string()
}

/// Find the closest line-numbered snippet in `text` to `needle` for actionable error diagnostics.
pub fn find_nearest_snippet(text: &str, needle: &str) -> (usize, usize, String) {
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        return (1, 1, String::from("<empty>"));
    }
    let query_lines: Vec<&str> = needle.lines().collect();
    let win_len = query_lines
        .len()
        .clamp(1, MAX_SNIPPET_LINES)
        .min(lines.len());
    let query_tokens = token_set(needle);

    let mut best_start = 0usize;
    let mut best_score = 0usize;
    let max_start = lines.len().saturating_sub(win_len);
    for start in 0..=max_start {
        let score = score_window(&lines[start..start + win_len], &query_lines, &query_tokens);
        if score > best_score {
            best_score = score;
            best_start = start;
        }
    }
    let ctx_start = best_start.saturating_sub(1);
    let ctx_end = (best_start + win_len + 1)
        .min(lines.len())
        .min(ctx_start + MAX_SNIPPET_LINES);
    (
        ctx_start + 1,
        ctx_end,
        format_line_snippet(&lines, ctx_start, ctx_end),
    )
}

/// Apply ordered exact unique `{ old, new }` substring replacements to `base`.
///
/// Fails closed with a crisp error and nearest line-numbered snippet if any `old` is absent
/// or matches more than once.
pub fn apply_text_edits(base: &str, edits: &[TextReplacement]) -> Result<String, String> {
    if edits.is_empty() {
        return Err("`edits` must contain at least one { old, new } replacement".to_string());
    }
    let mut current = base.to_string();
    for (idx, edit) in edits.iter().enumerate() {
        if edit.old.is_empty() {
            return Err(format!("edits[{idx}].old must not be empty"));
        }
        let matches: Vec<usize> = current
            .match_indices(&edit.old)
            .map(|(offset, _)| offset)
            .collect();
        if matches.is_empty() {
            let (start_line, end_line, snippet) = find_nearest_snippet(&current, &edit.old);
            return Err(format!(
                "edits[{idx}]: `old` text not found in target.\nNearest snippet (lines {start_line}-{end_line}):\n{snippet}"
            ));
        }
        if matches.len() > 1 {
            let line_nums: Vec<String> = matches
                .iter()
                .map(|&off| line_number_at_byte(&current, off).to_string())
                .collect();
            let first_line = line_number_at_byte(&current, matches[0]);
            let all_lines: Vec<&str> = current.lines().collect();
            let start_idx = first_line.saturating_sub(2);
            let end_idx = (first_line + 3).min(all_lines.len());
            let snippet = format_line_snippet(&all_lines, start_idx, end_idx);
            return Err(format!(
                "edits[{idx}]: `old` text matched {} times (lines {}); include more surrounding context so the match is unique.\nFirst match context (lines {}-{}):\n{snippet}",
                matches.len(),
                line_nums.join(", "),
                start_idx + 1,
                end_idx
            ));
        }
        let offset = matches[0];
        let mut next = String::with_capacity(current.len() - edit.old.len() + edit.new.len());
        next.push_str(&current[..offset]);
        next.push_str(&edit.new);
        next.push_str(&current[offset + edit.old.len()..]);
        current = next;
    }
    Ok(current)
}

#[derive(Debug, Clone)]
enum HunkLine {
    Context(String),
    Remove(String),
    Add(String),
}

#[derive(Debug, Clone)]
struct UnifiedHunk {
    header: String,
    old_start: usize,
    old_count: usize,
    new_count: usize,
    lines: Vec<HunkLine>,
    no_newline_at_end_of_new: bool,
}

fn parse_hunk_range(token: &str, prefix: char) -> Result<(usize, usize), String> {
    let body = token
        .strip_prefix(prefix)
        .ok_or_else(|| format!("Malformed unified diff hunk range '{token}'"))?;
    if let Some((start_str, count_str)) = body.split_once(',') {
        let start = start_str
            .parse::<usize>()
            .map_err(|_| format!("Invalid hunk start line '{start_str}' in '{token}'"))?;
        let count = count_str
            .parse::<usize>()
            .map_err(|_| format!("Invalid hunk line count '{count_str}' in '{token}'"))?;
        Ok((start, count))
    } else {
        let start = body
            .parse::<usize>()
            .map_err(|_| format!("Invalid hunk start line '{body}' in '{token}'"))?;
        Ok((start, 1))
    }
}

fn parse_hunk_header(line: &str) -> Result<(usize, usize, usize), String> {
    let rest = line
        .strip_prefix("@@ ")
        .ok_or_else(|| format!("Malformed unified diff hunk header: '{line}'"))?;
    let (ranges, _) = rest.split_once(" @@").ok_or_else(|| {
        format!("Malformed unified diff hunk header (missing closing '@@'): '{line}'")
    })?;
    let mut parts = ranges.split_whitespace();
    let old_tok = parts
        .next()
        .ok_or_else(|| format!("Missing old range in hunk header: '{line}'"))?;
    let new_tok = parts
        .next()
        .ok_or_else(|| format!("Missing new range in hunk header: '{line}'"))?;
    if parts.next().is_some() {
        return Err(format!("Unexpected tokens in hunk header: '{line}'"));
    }
    let (old_start, old_count) = parse_hunk_range(old_tok, '-')?;
    let (_, new_count) = parse_hunk_range(new_tok, '+')?;
    Ok((old_start, old_count, new_count))
}

fn split_lines_preserving_empty(text: &str) -> (Vec<&str>, bool) {
    if text.is_empty() {
        return (Vec::new(), false);
    }
    let trailing_newline = text.ends_with('\n');
    let body = text.strip_suffix('\n').unwrap_or(text);
    let lines: Vec<&str> = body.split('\n').collect();
    (lines, trailing_newline)
}

/// Apply a standard unified diff (`@@ -a,b +c,d @@`) strictly against `base`.
///
/// Every hunk's line range, line counts, context lines, and removed lines are verified verbatim;
/// any mismatch fails closed with a crisp diagnostic and nearest snippet.
pub fn apply_unified_patch(base: &str, patch: &str) -> Result<String, String> {
    let raw_lines: Vec<&str> = patch
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let mut idx = 0usize;
    let mut hunks = Vec::new();

    while idx < raw_lines.len() {
        let line = raw_lines[idx];
        if line.is_empty()
            || line.starts_with("diff --git ")
            || line.starts_with("index ")
            || line.starts_with("--- ")
            || line.starts_with("+++ ")
        {
            idx += 1;
            continue;
        }
        if !line.starts_with("@@ ") {
            return Err(format!(
                "Invalid unified diff at patch line {}: expected hunk header '@@ -a,b +c,d @@', got '{line}'",
                idx + 1
            ));
        }
        let (old_start, old_count, new_count) = parse_hunk_header(line)?;
        let header = line.to_string();
        idx += 1;
        let mut old_seen = 0usize;
        let mut new_seen = 0usize;
        let mut hunk_lines = Vec::new();
        let mut last_was_add_or_ctx = false;
        let mut no_newline_at_end_of_new = false;

        while old_seen < old_count || new_seen < new_count {
            if idx >= raw_lines.len() {
                return Err(format!(
                    "Truncated unified diff hunk '{header}': expected {old_count} old / {new_count} new lines, got {old_seen} / {new_seen}"
                ));
            }
            let hl = raw_lines[idx];
            if hl.starts_with('\\') {
                if hl.contains("No newline at end of file") && last_was_add_or_ctx {
                    no_newline_at_end_of_new = true;
                }
                idx += 1;
                continue;
            }
            if let Some(content) = hl.strip_prefix(' ') {
                old_seen += 1;
                new_seen += 1;
                last_was_add_or_ctx = true;
                hunk_lines.push(HunkLine::Context(content.to_string()));
            } else if let Some(content) = hl.strip_prefix('-') {
                old_seen += 1;
                last_was_add_or_ctx = false;
                hunk_lines.push(HunkLine::Remove(content.to_string()));
            } else if let Some(content) = hl.strip_prefix('+') {
                new_seen += 1;
                last_was_add_or_ctx = true;
                hunk_lines.push(HunkLine::Add(content.to_string()));
            } else if hl.is_empty() && old_seen < old_count && new_seen < new_count {
                old_seen += 1;
                new_seen += 1;
                last_was_add_or_ctx = true;
                hunk_lines.push(HunkLine::Context(String::new()));
            } else {
                return Err(format!(
                    "Malformed unified diff line {} inside hunk '{header}': expected ' ', '-', or '+' prefix, got '{hl}'",
                    idx + 1
                ));
            }
            idx += 1;
        }

        while idx < raw_lines.len() && raw_lines[idx].starts_with('\\') {
            if raw_lines[idx].contains("No newline at end of file") && last_was_add_or_ctx {
                no_newline_at_end_of_new = true;
            }
            idx += 1;
        }

        if old_seen != old_count || new_seen != new_count {
            return Err(format!(
                "Unified diff hunk count mismatch in '{header}': header declares -{old_count}/+{new_count}, body has -{old_seen}/+{new_seen}"
            ));
        }
        hunks.push(UnifiedHunk {
            header,
            old_start,
            old_count,
            new_count,
            lines: hunk_lines,
            no_newline_at_end_of_new,
        });
    }

    if hunks.is_empty() {
        return Err("Unified diff `patch` contains no `@@` hunks".to_string());
    }

    let (base_lines, base_had_trailing_nl) = split_lines_preserving_empty(base);
    let mut output_lines: Vec<String> = Vec::with_capacity(base_lines.len());
    let mut cursor = 0usize;
    let mut final_no_trailing_nl = false;

    for hunk in &hunks {
        let start_idx = if hunk.old_count == 0 {
            hunk.old_start
        } else {
            if hunk.old_start == 0 {
                return Err(format!(
                    "Invalid unified diff hunk '{}': old_start cannot be 0 when old_count > 0",
                    hunk.header
                ));
            }
            hunk.old_start - 1
        };
        if start_idx < cursor {
            return Err(format!(
                "Overlapping or out-of-order unified diff hunk '{}' (starts at line {}, previous hunk ended at line {})",
                hunk.header,
                start_idx + 1,
                cursor
            ));
        }
        if start_idx + hunk.old_count > base_lines.len() {
            let expected_block: String = hunk
                .lines
                .iter()
                .filter_map(|l| match l {
                    HunkLine::Context(s) | HunkLine::Remove(s) => Some(s.as_str()),
                    HunkLine::Add(_) => None,
                })
                .collect::<Vec<_>>()
                .join("\n");
            let (s_line, e_line, snippet) = find_nearest_snippet(base, &expected_block);
            return Err(format!(
                "Unified diff hunk '{}' out of bounds (target has {} lines).\nNearest snippet (lines {s_line}-{e_line}):\n{snippet}",
                hunk.header,
                base_lines.len()
            ));
        }

        for line in &base_lines[cursor..start_idx] {
            output_lines.push((*line).to_string());
        }

        let mut base_pos = start_idx;
        let mut added_count = 0usize;
        for hl in &hunk.lines {
            match hl {
                HunkLine::Context(expected) => {
                    let actual = base_lines[base_pos];
                    if actual != expected {
                        let (s_line, e_line, snippet) = find_nearest_snippet(base, expected);
                        return Err(format!(
                            "Unified diff context mismatch in '{}' at line {}: expected '{}', found '{}'.\nNearest snippet (lines {s_line}-{e_line}):\n{snippet}",
                            hunk.header,
                            base_pos + 1,
                            expected,
                            actual
                        ));
                    }
                    output_lines.push(actual.to_string());
                    base_pos += 1;
                    added_count += 1;
                }
                HunkLine::Remove(expected) => {
                    let actual = base_lines[base_pos];
                    if actual != expected {
                        let (s_line, e_line, snippet) = find_nearest_snippet(base, expected);
                        return Err(format!(
                            "Unified diff deletion mismatch in '{}' at line {}: expected '{}', found '{}'.\nNearest snippet (lines {s_line}-{e_line}):\n{snippet}",
                            hunk.header,
                            base_pos + 1,
                            expected,
                            actual
                        ));
                    }
                    base_pos += 1;
                }
                HunkLine::Add(added) => {
                    output_lines.push(added.clone());
                    added_count += 1;
                }
            }
        }
        debug_assert_eq!(added_count, hunk.new_count);
        cursor = base_pos;
        if cursor == base_lines.len() && hunk.no_newline_at_end_of_new {
            final_no_trailing_nl = true;
        }
    }

    for line in &base_lines[cursor..] {
        output_lines.push((*line).to_string());
    }

    if output_lines.is_empty() {
        return Ok(String::new());
    }
    let mut joined = output_lines.join("\n");
    let keep_trailing_nl = !final_no_trailing_nl && (base_had_trailing_nl || base.is_empty());
    if keep_trailing_nl {
        joined.push('\n');
    }
    Ok(joined)
}

/// Apply `payload` (`Code`, `Edits`, or `Patch`) to `base_text`.
pub fn apply_edit_payload(base_text: &str, payload: &EditPayload) -> Result<String, String> {
    match payload {
        EditPayload::Code(code) => Ok(code.clone()),
        EditPayload::Edits(edits) => apply_text_edits(base_text, edits),
        EditPayload::Patch(patch) => apply_unified_patch(base_text, patch),
    }
}

fn generate_projected_file_imports(
    graph: &SemanticGraph,
    ordered: &[&SemanticNode],
) -> Vec<String> {
    let Some(first) = ordered.first() else {
        return Vec::new();
    };
    let lang = first.language.as_str();
    let module = first.module.as_str();
    let mut lines = Vec::new();
    let mut seen = BTreeSet::new();

    match lang {
        "ts" | "tsx" => {
            let mut by_spec: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)> =
                BTreeMap::new();
            for node in ordered {
                for edge in &node.edges {
                    if let Some(target) = graph.get_node(&edge.to) {
                        if matches!(target.language.as_str(), "ts" | "tsx")
                            && target.module != module
                        {
                            let spec = format!("./{}", target.module.replace("__", "/"));
                            let entry = by_spec.entry(spec).or_default();
                            if target.kind == NodeKind::Type {
                                entry.1.insert(target.name.clone());
                            } else {
                                entry.0.insert(target.name.clone());
                            }
                        }
                    }
                }
            }
            for (spec, (vals, types)) in by_spec {
                if !vals.is_empty() {
                    let list = vals.into_iter().collect::<Vec<_>>().join(", ");
                    let line = format!("import {{ {list} }} from \"{spec}\";");
                    if seen.insert(line.clone()) {
                        lines.push(line);
                    }
                }
                if !types.is_empty() {
                    let list = types.into_iter().collect::<Vec<_>>().join(", ");
                    let line = format!("import type {{ {list} }} from \"{spec}\";");
                    if seen.insert(line.clone()) {
                        lines.push(line);
                    }
                }
            }
            for node in ordered {
                for ei in &node.external_imports {
                    let line = if ei.is_type_only {
                        format!("import type {} from \"{}\";", ei.clause, ei.specifier)
                    } else {
                        format!("import {} from \"{}\";", ei.clause, ei.specifier)
                    };
                    if seen.insert(line.clone()) {
                        lines.push(line);
                    }
                }
            }
        }
        "py" => {
            for node in ordered {
                for ei in &node.external_imports {
                    let line = if ei.clause.is_empty() {
                        format!("import {}", ei.specifier)
                    } else {
                        format!("from {} import {}", ei.specifier, ei.clause)
                    };
                    if seen.insert(line.clone()) {
                        lines.push(line);
                    }
                }
            }
            let mut by_mod: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for node in ordered {
                for edge in &node.edges {
                    if let Some(target) = graph.get_node(&edge.to) {
                        if target.language == "py" && target.module != module {
                            by_mod
                                .entry(target.module.replace("__", "."))
                                .or_default()
                                .insert(target.name.clone());
                        }
                    }
                }
            }
            for (py_mod, names) in by_mod {
                let list = names.into_iter().collect::<Vec<_>>().join(", ");
                let line = format!("from {py_mod} import {list}");
                if seen.insert(line.clone()) {
                    lines.push(line);
                }
            }
        }
        "rs" => {
            for node in ordered {
                for edge in &node.edges {
                    if let Some(target) = graph.get_node(&edge.to) {
                        if target.language == "rs" && target.module != module {
                            let rust_mod = target
                                .module
                                .rsplit_once("__src__")
                                .map_or(target.module.as_str(), |(_, name)| name)
                                .replace("__", "::");
                            let line = format!("use crate::{rust_mod}::{};", target.name);
                            if seen.insert(line.clone()) {
                                lines.push(line);
                            }
                        }
                    }
                }
            }
            for node in ordered {
                for ei in &node.external_imports {
                    if seen.insert(ei.clause.as_str().to_owned()) {
                        lines.push(ei.clause.as_str().to_owned());
                    }
                }
            }
        }
        _ => {}
    }

    lines
}

/// Render an un-numbered projected file view whose 1-indexed lines match `ket_read(file: ...)` verbatim.
pub fn render_projected_file_text(
    graph: &SemanticGraph,
    file_path: &str,
    ordered: &[&SemanticNode],
    chunk_store: Option<&ChunkStore>,
) -> Result<String, String> {
    if ordered.is_empty() {
        return Err(format!("File not found: {file_path}"));
    }
    if ordered[0].language == "blood" && ordered.iter().any(|n| n.directive.is_some()) {
        return crate::LanguageAdapter::project_modules(
            &crate::BloodLanguageAdapter,
            graph,
            &BTreeSet::from([ordered[0].module.as_str().to_owned()]),
        )?
        .pop()
        .map(|m| m.code)
        .ok_or_else(|| format!("Missing Blood file {file_path}"));
    }
    if ordered.len() == 1 && ordered[0].kind == NodeKind::Asset {
        let asset = ordered[0];
        if asset.blob_ref.is_some() && asset.body.is_empty() {
            return Err(format!(
                "Cannot apply text edit to binary asset '{file_path}'"
            ));
        }
        return Ok(asset.body.clone());
    }
    if ordered
        .iter()
        .any(|n| n.language.starts_with(RESOURCE_LANGUAGE_PREFIX))
    {
        let codecs = StorageCodecRegistry::default();
        let reg = create_default_resource_registry();
        if let Some(projected) = reg.project_file(graph, file_path, chunk_store, &codecs)? {
            return String::from_utf8(projected.bytes)
                .map_err(|e| format!("Resource '{file_path}' is not valid UTF-8: {e}"));
        }
    }

    let mut lines: Vec<String> = Vec::new();
    if let Some(directive) = ordered.iter().find_map(|n| n.directive.as_deref()) {
        lines.push(format!("\"{directive}\";"));
    }
    let imports = generate_projected_file_imports(graph, ordered);
    if !imports.is_empty() {
        if !lines.is_empty() {
            lines.push(String::new());
        }
        lines.extend(imports);
    }

    for node in ordered {
        let rendered = ket_core::render_node_body(node, graph)?;
        let trimmed = rendered.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !lines.is_empty() {
            lines.push(String::new());
        }
        let block = if let Some(trivia) = node
            .leading_trivia
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            format!("{trivia}\n{trimmed}")
        } else {
            trimmed.to_string()
        };
        for l in block.lines() {
            lines.push(l.to_string());
        }
    }

    if lines.is_empty() {
        return Ok(String::new());
    }
    let mut text = lines.join("\n");
    text.push('\n');
    Ok(text)
}

fn svelte_script_range(lang: &str, code: &str) -> Range<usize> {
    if lang != "svelte" {
        return 0..code.len();
    }
    if let Some(tag) = code.find("<script") {
        if let Some(gt) = code[tag..].find('>') {
            let start = tag + gt + 1;
            if let Some(end_rel) = code[start..].find("</script>") {
                return start..start + end_rel;
            }
        }
    }
    0..code.len()
}

fn node_matches_op(
    node: &SemanticNode,
    graph: &SemanticGraph,
    new_body: &str,
    new_symbol_spans: Option<&[SymbolSpanRef]>,
    new_contract: Option<&Contract>,
    new_blob_ref: Option<&ket_core::BlobRef>,
) -> bool {
    if let Some(contract) = new_contract {
        if node.contract != *contract {
            return false;
        }
    }
    if node.blob_ref.as_deref() != new_blob_ref {
        return false;
    }
    if node.body == new_body {
        return true;
    }
    ket_core::render_node_body(node, graph)
        .ok()
        .zip(
            new_symbol_spans
                .map(|spans| {
                    ket_core::render_span_indexed(new_body, spans, graph, Some(&node.name))
                })
                .transpose()
                .ok()
                .flatten(),
        )
        .is_some_and(|(old_r, new_r)| old_r == new_r)
}

fn collect_refs_from_ops(ops: &[GraphOp]) -> BTreeSet<NodeId> {
    let mut refs = BTreeSet::new();
    let collect_body = |body: &str,
                        spans: Option<&[SymbolSpanRef]>,
                        span_indexed: bool,
                        out: &mut BTreeSet<NodeId>| {
        let ids = if let Some(s) = spans {
            if span_indexed || !s.is_empty() {
                extract_span_refs(s)
            } else {
                extract_template_refs(body)
            }
        } else if span_indexed {
            Vec::new()
        } else {
            extract_template_refs(body)
        };
        out.extend(ids);
    };
    for op in ops {
        match op {
            GraphOp::MutateBody {
                new_body,
                new_edges,
                new_symbol_spans,
                ..
            } => {
                collect_body(
                    new_body,
                    new_symbol_spans.as_deref(),
                    new_symbol_spans.is_some(),
                    &mut refs,
                );
                for e in new_edges {
                    if !e.to.starts_with("effect:") {
                        refs.insert(e.to.as_str().to_owned());
                    }
                }
            }
            GraphOp::ChangeContract {
                new_contract,
                new_body,
                new_edges,
                new_symbol_spans,
                ..
            } => {
                refs.extend(extract_contract_refs(
                    new_contract,
                    new_symbol_spans.is_some(),
                ));
                collect_body(
                    new_body,
                    new_symbol_spans.as_deref(),
                    new_symbol_spans.is_some(),
                    &mut refs,
                );
                for e in new_edges {
                    if !e.to.starts_with("effect:") {
                        refs.insert(e.to.as_str().to_owned());
                    }
                }
            }
            GraphOp::AddNode { node } => {
                refs.extend(extract_contract_refs(
                    &node.contract,
                    node.is_span_indexed(),
                ));
                collect_body(
                    &node.body,
                    Some(&node.symbol_spans),
                    node.is_span_indexed(),
                    &mut refs,
                );
                for e in &node.edges {
                    if !e.to.starts_with("effect:") {
                        refs.insert(e.to.as_str().to_owned());
                    }
                }
            }
            GraphOp::ResolveSuperposition {
                unified_contract,
                unified_body,
                unified_edges,
                unified_symbol_spans,
                ..
            } => {
                refs.extend(extract_contract_refs(
                    unified_contract,
                    unified_symbol_spans.is_some(),
                ));
                collect_body(
                    unified_body,
                    unified_symbol_spans.as_deref(),
                    unified_symbol_spans.is_some(),
                    &mut refs,
                );
                for e in unified_edges {
                    if !e.to.starts_with("effect:") {
                        refs.insert(e.to.as_str().to_owned());
                    }
                }
            }
            GraphOp::RenameSymbol { .. }
            | GraphOp::MoveNode { .. }
            | GraphOp::RemoveNode { .. }
            | GraphOp::SetProjection { .. } => {}
        }
    }
    refs
}

fn filter_assumes_for_ops(assumes: Vec<Assumption>, ops: &[GraphOp]) -> Vec<Assumption> {
    let refs = collect_refs_from_ops(ops);
    assumes
        .into_iter()
        .filter(|a| match a {
            Assumption::Contract { node_id, .. } | Assumption::BehaviorTag { node_id, .. } => {
                refs.contains(node_id)
            }
            Assumption::Query { .. } => true,
        })
        .collect()
}

fn filter_bound_symbols_for_ops(bound: Vec<BoundSymbol>, ops: &[GraphOp]) -> Vec<BoundSymbol> {
    let refs = collect_refs_from_ops(ops);
    bound
        .into_iter()
        .filter(|b| refs.contains(&b.resolved_node_id))
        .collect()
}

fn bind_asset_payload(
    graph: &SemanticGraph,
    existing: Option<&SemanticNode>,
    rel_path: &str,
    code: &str,
    chunk_store: Option<&ChunkStore>,
) -> Result<Vec<GraphOp>, String> {
    let codecs = StorageCodecRegistry::default();
    if let Some(old) = existing {
        ket_core::validate_node_paths(old)?;
        let rel = old.file_path.as_deref().unwrap_or(&old.name);
        let updated = if let Some(store) = chunk_store {
            try_asset_node_with_store(rel, code.as_bytes(), store, old.blob_ref.as_deref(), &codecs)?
        } else {
            try_asset_node(rel, code.as_bytes())?
        };
        return Ok(vec![GraphOp::MutateBody {
            node_id: old.id.clone(),
            new_body: updated.body,
            new_edges: vec![],
            new_symbol_spans: Some(vec![]),
            new_blob_ref: updated.blob_ref.map(|b| *b),
        }]);
    }
    let mut node = if let Some(store) = chunk_store {
        try_asset_node_with_store(rel_path, code.as_bytes(), store, None, &codecs)?
    } else {
        try_asset_node(rel_path, code.as_bytes())?
    };
    if graph.is_tombstoned(&node.id) || graph.get_node(&node.id).is_some() {
        node.id = graph.allocate_deterministic_id("asset", &node.module, rel_path);
    }
    Ok(vec![GraphOp::AddNode { node }])
}

fn bind_resource_payload(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    file_path: &str,
    code: &str,
    chunk_store: Option<&ChunkStore>,
) -> Result<(Vec<GraphOp>, Vec<Assumption>), String> {
    let codecs = StorageCodecRegistry::default();
    let reg = registry.resources();
    let bound = reg.bind_edit(graph, file_path, code.as_bytes(), chunk_store, &codecs)?;
    Ok((bound.ops, bound.assumes))
}

fn merge_op(accumulated: &mut Vec<GraphOp>, incoming: GraphOp) {
    let tid = incoming.target_node_id().to_string();
    match incoming {
        GraphOp::MutateBody {
            node_id,
            new_body,
            new_edges,
            new_symbol_spans,
            new_blob_ref,
        } => {
            for existing in accumulated.iter_mut().rev() {
                if existing.target_node_id() != tid {
                    continue;
                }
                match existing {
                    GraphOp::AddNode { node } => {
                        node.body = new_body;
                        node.edges = new_edges;
                        if let Some(spans) = new_symbol_spans {
                            node.symbol_spans = spans;
                            node.span_indexed = true;
                        }
                        node.blob_ref = new_blob_ref.map(Box::new);
                        return;
                    }
                    GraphOp::MutateBody {
                        new_body: prev_body,
                        new_edges: prev_edges,
                        new_symbol_spans: prev_spans,
                        new_blob_ref: prev_blob,
                        ..
                    }
                    | GraphOp::ChangeContract {
                        new_body: prev_body,
                        new_edges: prev_edges,
                        new_symbol_spans: prev_spans,
                        new_blob_ref: prev_blob,
                        ..
                    } => {
                        *prev_body = new_body;
                        *prev_edges = new_edges;
                        *prev_spans = new_symbol_spans;
                        *prev_blob = new_blob_ref;
                        return;
                    }
                    _ => {}
                }
            }
            accumulated.push(GraphOp::MutateBody {
                node_id,
                new_body,
                new_edges,
                new_symbol_spans,
                new_blob_ref,
            });
        }
        GraphOp::ChangeContract {
            node_id,
            new_contract,
            new_body,
            new_edges,
            new_symbol_spans,
            new_blob_ref,
        } => {
            for existing in accumulated.iter_mut().rev() {
                if existing.target_node_id() != tid {
                    continue;
                }
                match existing {
                    GraphOp::AddNode { node } => {
                        node.contract = new_contract;
                        node.body = new_body;
                        node.edges = new_edges;
                        if let Some(spans) = new_symbol_spans {
                            node.symbol_spans = spans;
                            node.span_indexed = true;
                        }
                        node.blob_ref = new_blob_ref.map(Box::new);
                        return;
                    }
                    GraphOp::MutateBody { .. } | GraphOp::ChangeContract { .. } => {
                        *existing = GraphOp::ChangeContract {
                            node_id,
                            new_contract,
                            new_body,
                            new_edges,
                            new_symbol_spans,
                            new_blob_ref,
                        };
                        return;
                    }
                    _ => {}
                }
            }
            accumulated.push(GraphOp::ChangeContract {
                node_id,
                new_contract,
                new_body,
                new_edges,
                new_symbol_spans,
                new_blob_ref,
            });
        }
        GraphOp::RenameSymbol { node_id, new_name } => {
            for existing in accumulated.iter_mut().rev() {
                if existing.target_node_id() != tid {
                    continue;
                }
                if let GraphOp::AddNode { node } = existing {
                    node.name = new_name;
                    return;
                }
                if let GraphOp::RenameSymbol {
                    new_name: prev_name,
                    ..
                } = existing
                {
                    *prev_name = new_name;
                    return;
                }
            }
            accumulated.push(GraphOp::RenameSymbol { node_id, new_name });
        }
        GraphOp::RemoveNode { node_id } => {
            let had_add = accumulated
                .iter()
                .any(|op| matches!(op, GraphOp::AddNode { node } if node.id == node_id));
            accumulated.retain(|op| op.target_node_id() != node_id);
            if !had_add {
                accumulated.push(GraphOp::RemoveNode { node_id });
            }
        }
        other => accumulated.push(other),
    }
}

struct SingleChangeCompiled {
    ops: Vec<GraphOp>,
    assumes: Vec<Assumption>,
    bound_symbols: Vec<BoundSymbol>,
    code: String,
}

fn compile_single_change(
    registry: &LanguageRegistry,
    working_graph: &SemanticGraph,
    spec: &ChangeSpec,
    chunk_store: Option<&ChunkStore>,
    preserve_source: bool,
) -> Result<SingleChangeCompiled, String> {
    match &spec.target {
        ChangeTarget::SymbolOrNode {
            node_id,
            symbol,
            module,
            language,
        } => {
            let resolved_by_id = node_id
                .as_deref()
                .and_then(|s| resolve_symbol_alias(working_graph, s));
            let resolved_by_sym = symbol
                .as_deref()
                .and_then(|s| resolve_symbol_alias(working_graph, s));
            if let (Some(ref a), Some(ref b)) = (&resolved_by_id, &resolved_by_sym) {
                if a != b {
                    return Err(format!(
                        "Conflicting target selectors: nodeId resolved to '{a}', symbol resolved to '{b}'"
                    ));
                }
            }
            let target_node_id = resolved_by_id.or(resolved_by_sym);

            if target_node_id.is_none() && !matches!(spec.payload, EditPayload::Code(_)) {
                let label = node_id
                    .as_deref()
                    .or(symbol.as_deref())
                    .unwrap_or("<unknown>");
                return Err(format!(
                    "Target symbol/nodeId '{label}' not found for surgical edit"
                ));
            }

            let target_node = target_node_id
                .as_deref()
                .and_then(|id| working_graph.get_node(id));

            let effective_module = module
                .clone()
                .or_else(|| target_node.map(|n| n.module.as_str().to_owned()))
                .ok_or_else(|| {
                    "Edit requires module, file, or existing symbol/nodeId".to_string()
                })?;

            if let (Some(explicit_mod), Some(existing)) = (module.as_deref(), target_node) {
                if explicit_mod != existing.module {
                    return Err(format!(
                        "Target '{}' belongs to module '{}', not '{explicit_mod}'",
                        existing.id, existing.module
                    ));
                }
            }

            let lang = target_node.map_or_else(
                || language.as_deref().unwrap_or("ts").to_string(),
                |n| n.language.as_str().to_owned(),
            );
            if let (Some(explicit_lang), Some(existing)) = (language.as_deref(), target_node) {
                if explicit_lang != existing.language {
                    return Err(format!(
                        "Target '{}' has language '{}', not '{explicit_lang}'",
                        existing.id, existing.language
                    ));
                }
            }

            let code = match &spec.payload {
                EditPayload::Code(c) => c.clone(),
                EditPayload::Edits(_) | EditPayload::Patch(_) => {
                    let existing = target_node.ok_or_else(|| {
                        "Target symbol/nodeId not found for surgical edit".to_string()
                    })?;
                    let base_text = if existing.kind == NodeKind::Asset {
                        if existing.blob_ref.is_some() && existing.body.is_empty() {
                            return Err(format!(
                                "Cannot apply surgical text edit to binary asset '{}'",
                                existing.name
                            ));
                        }
                        existing.body.clone()
                    } else if existing.language.starts_with(RESOURCE_LANGUAGE_PREFIX) {
                        let fp = existing.file_path.as_deref().unwrap_or(&existing.module);
                        render_projected_file_text(working_graph, fp, &[existing], chunk_store)?
                    } else if lang == "blood" && registry.native_blood() {
                        crate::blood::bind::render(working_graph, existing)?
                    } else {
                        ket_core::render_node_body(existing, working_graph)?
                    };
                    apply_edit_payload(&base_text, &spec.payload)?
                }
            };

            if lang == "asset" {
                let ops = bind_asset_payload(
                    working_graph,
                    target_node,
                    &effective_module,
                    &code,
                    chunk_store,
                )?;
                return Ok(SingleChangeCompiled {
                    ops,
                    assumes: Vec::new(),
                    bound_symbols: Vec::new(),
                    code,
                });
            }
            if lang.starts_with(RESOURCE_LANGUAGE_PREFIX) {
                let fp = target_node
                    .and_then(|n| n.file_path.as_deref())
                    .unwrap_or(&effective_module);
                let (ops, assumes) =
                    bind_resource_payload(registry, working_graph, fp, &code, chunk_store)?;
                return Ok(SingleChangeCompiled {
                    ops,
                    assumes,
                    bound_symbols: Vec::new(),
                    code,
                });
            }
            let adapter = registry.get_adapter(&lang)?;
            let bound = adapter.bind_edit(
                working_graph,
                &LanguageBindRequest {
                    module: effective_module,
                    code: code.clone(),
                    target_node_id,
                    behavior_tags: vec![],
                },
            )?;
            let ops = if preserve_source {
                bound.ops
            } else {
                bound
                    .ops
                    .into_iter()
                    .filter(|op| match op {
                        GraphOp::MutateBody {
                            node_id,
                            new_body,
                            new_edges,
                            new_symbol_spans,
                            new_blob_ref,
                        } => !working_graph.get_node(node_id).is_some_and(|n| {
                            node_matches_op(
                                n,
                                working_graph,
                                new_body,
                                new_symbol_spans.as_deref(),
                                None,
                                new_blob_ref.as_ref(),
                            ) || crate::semantic_key::node_matches_op_semantically(
                                registry,
                                n,
                                new_body,
                                new_edges,
                                new_symbol_spans.as_deref(),
                                None,
                                new_blob_ref.as_ref(),
                            )
                        }),
                        GraphOp::ChangeContract {
                            node_id,
                            new_contract,
                            new_body,
                            new_edges,
                            new_symbol_spans,
                            new_blob_ref,
                        } => !working_graph.get_node(node_id).is_some_and(|n| {
                            node_matches_op(
                                n,
                                working_graph,
                                new_body,
                                new_symbol_spans.as_deref(),
                                Some(new_contract),
                                new_blob_ref.as_ref(),
                            ) || crate::semantic_key::node_matches_op_semantically(
                                registry,
                                n,
                                new_body,
                                new_edges,
                                new_symbol_spans.as_deref(),
                                Some(new_contract),
                                new_blob_ref.as_ref(),
                            )
                        }),
                        _ => true,
                    })
                    .collect()
            };
            let filtered_assumes = filter_assumes_for_ops(bound.assumes, &ops);
            let filtered_bound = filter_bound_symbols_for_ops(bound.bound_symbols, &ops);
            Ok(SingleChangeCompiled {
                ops,
                assumes: filtered_assumes,
                bound_symbols: filtered_bound,
                code,
            })
        }
        ChangeTarget::Module { module, language } => {
            let code = match &spec.payload {
                EditPayload::Code(c) => c.clone(),
                EditPayload::Edits(_) | EditPayload::Patch(_) => {
                    return Err(format!(
                        "Module-only target '{module}' requires `code` (provide `symbol`, `nodeId`, or `file` for surgical `edits`/`patch`)"
                    ));
                }
            };
            let lang = language.as_deref().unwrap_or("ts");
            if lang == "asset" {
                let ops = bind_asset_payload(working_graph, None, module, &code, chunk_store)?;
                return Ok(SingleChangeCompiled {
                    ops,
                    assumes: Vec::new(),
                    bound_symbols: Vec::new(),
                    code,
                });
            }
            if lang.starts_with(RESOURCE_LANGUAGE_PREFIX) {
                let (ops, assumes) =
                    bind_resource_payload(registry, working_graph, module, &code, chunk_store)?;
                return Ok(SingleChangeCompiled {
                    ops,
                    assumes,
                    bound_symbols: Vec::new(),
                    code,
                });
            }
            let adapter = registry.get_adapter(lang)?;
            let bound = adapter.bind_edit(
                working_graph,
                &LanguageBindRequest {
                    module: module.clone(),
                    code: code.clone(),
                    target_node_id: None,
                    behavior_tags: vec![],
                },
            )?;
            Ok(SingleChangeCompiled {
                ops: bound.ops,
                assumes: bound.assumes,
                bound_symbols: bound.bound_symbols,
                code,
            })
        }
        ChangeTarget::File {
            file,
            module,
            language,
        } => {
            let (resolved_path, existing_nodes) = resolve_file_nodes(working_graph, file);
            if existing_nodes.is_empty() {
                let code = match &spec.payload {
                    EditPayload::Code(c) => c.clone(),
                    EditPayload::Edits(_) | EditPayload::Patch(_) => {
                        return Err(format!(
                            "File not found: '{file}' (provide `code` to create a new file)"
                        ));
                    }
                };
                let is_text = code.len() < BINARY_INLINE_THRESHOLD && !code.as_bytes().contains(&0);
                let inferred_lang = is_text
                    .then(|| {
                        language
                            .as_deref()
                            .or_else(|| infer_file_language(&resolved_path))
                    })
                    .flatten();
                if inferred_lang.is_none()
                    && registry.allows_resource(&resolved_path)
                    && registry
                        .resources()
                        .claims_input(&resolved_path, code.as_bytes())?
                {
                    let (ops, assumes) = bind_resource_payload(
                        registry,
                        working_graph,
                        &resolved_path,
                        &code,
                        chunk_store,
                    )?;
                    return Ok(SingleChangeCompiled {
                        ops,
                        assumes,
                        bound_symbols: Vec::new(),
                        code,
                    });
                }
                if let Some(lang) = inferred_lang {
                    if lang != "asset" && !lang.starts_with(RESOURCE_LANGUAGE_PREFIX) {
                        let target_module = module
                            .clone()
                            .unwrap_or_else(|| infer_module_name(&resolved_path, lang));
                        let script_range = svelte_script_range(lang, &code);
                        let adapter = registry.get_adapter(lang)?;
                        let mut bound = adapter.bind_edit(
                            working_graph,
                            &LanguageBindRequest {
                                module: target_module,
                                code: code[script_range].to_string(),
                                target_node_id: None,
                                behavior_tags: vec![],
                            },
                        )?;
                        for op in &mut bound.ops {
                            if let GraphOp::AddNode { node } = op {
                                node.file_path = Some(resolved_path.as_str().into());
                            }
                        }
                        if bound.ops.is_empty() {
                            return Err(format!(
                                "No declarations parsed from new file '{resolved_path}'"
                            ));
                        }
                        return Ok(SingleChangeCompiled {
                            ops: bound.ops,
                            assumes: bound.assumes,
                            bound_symbols: bound.bound_symbols,
                            code,
                        });
                    }
                    if lang.starts_with(RESOURCE_LANGUAGE_PREFIX) {
                        let (ops, assumes) = bind_resource_payload(
                            registry,
                            working_graph,
                            &resolved_path,
                            &code,
                            chunk_store,
                        )?;
                        return Ok(SingleChangeCompiled {
                            ops,
                            assumes,
                            bound_symbols: Vec::new(),
                            code,
                        });
                    }
                }
                let ops =
                    bind_asset_payload(working_graph, None, &resolved_path, &code, chunk_store)?;
                return Ok(SingleChangeCompiled {
                    ops,
                    assumes: Vec::new(),
                    bound_symbols: Vec::new(),
                    code,
                });
            }

            if existing_nodes.len() == 1 && existing_nodes[0].kind == NodeKind::Asset {
                let existing = existing_nodes[0];
                if existing.blob_ref.is_some() && existing.body.is_empty() {
                    return Err(format!(
                        "Cannot apply text edit to binary asset '{resolved_path}'"
                    ));
                }
                let new_text = apply_edit_payload(&existing.body, &spec.payload)?;
                if new_text == existing.body {
                    return Err(format!(
                        "Edit produced no changes to file '{resolved_path}'"
                    ));
                }
                let ops = bind_asset_payload(
                    working_graph,
                    Some(existing),
                    &resolved_path,
                    &new_text,
                    chunk_store,
                )?;
                return Ok(SingleChangeCompiled {
                    ops,
                    assumes: Vec::new(),
                    bound_symbols: Vec::new(),
                    code: new_text,
                });
            }

            if existing_nodes
                .iter()
                .any(|n| n.language.starts_with(RESOURCE_LANGUAGE_PREFIX))
            {
                let base_text = render_projected_file_text(
                    working_graph,
                    &resolved_path,
                    &existing_nodes,
                    chunk_store,
                )?;
                let new_text = apply_edit_payload(&base_text, &spec.payload)?;
                let (ops, assumes) = bind_resource_payload(
                    registry,
                    working_graph,
                    &resolved_path,
                    &new_text,
                    chunk_store,
                )?;
                if ops.is_empty() {
                    return Err(format!(
                        "Edit produced no semantic changes to resource '{resolved_path}'"
                    ));
                }
                return Ok(SingleChangeCompiled {
                    ops,
                    assumes,
                    bound_symbols: Vec::new(),
                    code: new_text,
                });
            }

            let primary = existing_nodes[0];
            let lang = primary.language.as_str();
            if let Some(explicit_lang) = language.as_deref() {
                if explicit_lang != lang {
                    return Err(format!(
                        "File '{resolved_path}' has language '{lang}', not '{explicit_lang}'"
                    ));
                }
            }
            let target_module = primary.module.as_str().to_owned();
            if let Some(explicit_mod) = module.as_deref() {
                if explicit_mod != target_module {
                    return Err(format!(
                        "File '{resolved_path}' belongs to module '{target_module}', not '{explicit_mod}'"
                    ));
                }
            }

            let base_text = render_projected_file_text(
                working_graph,
                &resolved_path,
                &existing_nodes,
                chunk_store,
            )?;
            let new_text = apply_edit_payload(&base_text, &spec.payload)?;
            let script_range = svelte_script_range(lang, &new_text);
            let adapter = registry.get_adapter(lang)?;
            let bound = adapter.bind_edit(
                working_graph,
                &LanguageBindRequest {
                    module: target_module,
                    code: new_text[script_range].to_string(),
                    target_node_id: None,
                    behavior_tags: vec![],
                },
            )?;

            let mut seen = BTreeSet::new();
            let mut diff_ops = Vec::new();
            for mut op in bound.ops {
                seen.insert(op.target_node_id().to_string());
                match &mut op {
                    GraphOp::MutateBody {
                        node_id,
                        new_body,
                        new_edges,
                        new_symbol_spans,
                        new_blob_ref,
                    } => {
                        if working_graph.get_node(node_id).is_some_and(|n| {
                            node_matches_op(
                                n,
                                working_graph,
                                new_body,
                                new_symbol_spans.as_deref(),
                                None,
                                new_blob_ref.as_ref(),
                            ) || (!preserve_source
                                && crate::semantic_key::node_matches_op_semantically(
                                    registry,
                                    n,
                                    new_body,
                                    new_edges,
                                    new_symbol_spans.as_deref(),
                                    None,
                                    new_blob_ref.as_ref(),
                                ))
                        }) {
                            continue;
                        }
                    }
                    GraphOp::ChangeContract {
                        node_id,
                        new_contract,
                        new_body,
                        new_edges,
                        new_symbol_spans,
                        new_blob_ref,
                    } => {
                        if working_graph.get_node(node_id).is_some_and(|n| {
                            node_matches_op(
                                n,
                                working_graph,
                                new_body,
                                new_symbol_spans.as_deref(),
                                Some(new_contract),
                                new_blob_ref.as_ref(),
                            ) || (!preserve_source
                                && crate::semantic_key::node_matches_op_semantically(
                                    registry,
                                    n,
                                    new_body,
                                    new_edges,
                                    new_symbol_spans.as_deref(),
                                    Some(new_contract),
                                    new_blob_ref.as_ref(),
                                ))
                        }) {
                            continue;
                        }
                    }
                    GraphOp::AddNode { node } => {
                        node.file_path = Some(resolved_path.as_str().into());
                    }
                    _ => {}
                }
                diff_ops.push(op);
            }

            for existing in &existing_nodes {
                if !seen.contains(&existing.id)
                    && !matches!(
                        existing.name.as_str(),
                        "__svelte_imports__" | "__svelte_markup__" | "__svelte_style__"
                    )
                {
                    diff_ops.push(GraphOp::RemoveNode {
                        node_id: existing.id.clone(),
                    });
                }
            }

            if diff_ops.is_empty() {
                return Err(format!(
                    "Edit produced no semantic changes to file '{resolved_path}'"
                ));
            }

            let filtered_assumes = filter_assumes_for_ops(bound.assumes, &diff_ops);
            let filtered_bound = filter_bound_symbols_for_ops(bound.bound_symbols, &diff_ops);
            Ok(SingleChangeCompiled {
                ops: diff_ops,
                assumes: filtered_assumes,
                bound_symbols: filtered_bound,
                code: new_text,
            })
        }
    }
}

/// Collect all existing `NodeId`s in `graph` targeted by `specs` (including every node in any
/// targeted projected `file`) before compiling edits.
pub fn collect_targeted_base_node_ids(
    graph: &SemanticGraph,
    specs: &[ChangeSpec],
) -> BTreeSet<NodeId> {
    let mut ids = BTreeSet::new();
    for spec in specs {
        match &spec.target {
            ChangeTarget::SymbolOrNode {
                node_id, symbol, ..
            } => {
                if let Some(id) = node_id
                    .as_deref()
                    .or(symbol.as_deref())
                    .and_then(|s| resolve_symbol_alias(graph, s))
                {
                    ids.insert(id);
                }
            }
            ChangeTarget::File { file, .. } => {
                let (_, nodes) = resolve_file_nodes(graph, file);
                for n in nodes {
                    ids.insert(n.id.clone());
                }
            }
            ChangeTarget::Module { .. } => {}
        }
    }
    ids
}

/// Compile [`ChangeSpec`]s sequentially against `base_graph` into a single [`CompiledBatch`].
///
/// Intermediate graph state is staged after each entry so cross-symbol/cross-file refactors
/// and newly added symbols resolve cleanly in one `CausalPatch`.
pub fn compile_change_specs(
    registry: &LanguageRegistry,
    base_graph: &SemanticGraph,
    specs: &[ChangeSpec],
    chunk_store: Option<&ChunkStore>,
) -> Result<CompiledBatch, String> {
    compile_change_specs_with_mode(registry, base_graph, specs, chunk_store, true)
}

/// Compile [`ChangeSpec`]s with explicit source-fidelity mode.
///
/// When `preserve_source` is `true`, explicit formatting-only source updates are allowed in
/// preserved mode; when `false`, proven cosmetic-only edits are dropped so personal views
/// never overwrite shared source.
pub fn compile_change_specs_with_mode(
    registry: &LanguageRegistry,
    base_graph: &SemanticGraph,
    specs: &[ChangeSpec],
    chunk_store: Option<&ChunkStore>,
    preserve_source: bool,
) -> Result<CompiledBatch, String> {
    if specs.is_empty() {
        return Err("At least one change is required".to_string());
    }
    let touched_base_node_ids = collect_targeted_base_node_ids(base_graph, specs);
    let mut working_graph = base_graph.clone();
    let mut accumulated_ops: Vec<GraphOp> = Vec::new();
    let mut accumulated_assumes: Vec<Assumption> = Vec::new();
    let mut accumulated_bound: Vec<BoundSymbol> = Vec::new();
    let mut rendered_codes: Vec<String> = Vec::with_capacity(specs.len());

    for spec in specs {
        let step =
            compile_single_change(registry, &working_graph, spec, chunk_store, preserve_source)?;
        rendered_codes.push(step.code);

        for op in &step.ops {
            working_graph.apply_op(op)?;
        }
        for op in step.ops {
            merge_op(&mut accumulated_ops, op);
        }
        for assumption in step.assumes {
            if !accumulated_assumes.contains(&assumption) {
                accumulated_assumes.push(assumption);
            }
        }
        accumulated_bound.extend(step.bound_symbols);
    }

    let added_ids: BTreeSet<NodeId> = accumulated_ops
        .iter()
        .filter_map(|op| match op {
            GraphOp::AddNode { node } => Some(node.id.clone()),
            _ => None,
        })
        .collect();
    if !added_ids.is_empty() {
        accumulated_assumes.retain(|a| match a {
            Assumption::Contract { node_id, .. } | Assumption::BehaviorTag { node_id, .. } => {
                !added_ids.contains(node_id)
            }
            Assumption::Query { .. } => true,
        });
    }

    if accumulated_ops.is_empty() {
        return Err("Requested changes produced no semantic operations".to_string());
    }

    Ok(CompiledBatch {
        ops: accumulated_ops,
        assumes: accumulated_assumes,
        bound_symbols: accumulated_bound,
        touched_base_node_ids,
        rendered_codes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::create_default_language_registry;
    use serde_json::json;

    #[test]
    fn apply_text_edits_handles_sequential_replacements_and_rejects_missing_or_ambiguous() {
        let src = "function a() {\n  return 1;\n}\nfunction b() {\n  return 2;\n}\n";
        let edited = apply_text_edits(
            src,
            &[
                TextReplacement {
                    old: "return 1;".into(),
                    new: "return 10;".into(),
                },
                TextReplacement {
                    old: "return 10;".into(),
                    new: "return 100;".into(),
                },
            ],
        )
        .unwrap();
        assert!(edited.contains("return 100;"));
        assert!(edited.contains("return 2;"));

        let missing_err = apply_text_edits(
            src,
            &[TextReplacement {
                old: "return 999;".into(),
                new: "return 0;".into(),
            }],
        )
        .unwrap_err();
        assert!(missing_err.contains("not found"), "{missing_err}");
        assert!(missing_err.contains("Nearest snippet"), "{missing_err}");

        let dup_src = "const x = 1;\nconst y = 1;\n";
        let dup_err = apply_text_edits(
            dup_src,
            &[TextReplacement {
                old: "= 1;".into(),
                new: "= 2;".into(),
            }],
        )
        .unwrap_err();
        assert!(dup_err.contains("matched 2 times"), "{dup_err}");
        assert!(dup_err.contains("lines 1, 2"), "{dup_err}");
    }

    #[test]
    fn apply_unified_patch_verifies_hunks_strictly_and_fails_closed_on_mismatch() {
        let base = "export function tax(a: number): number {\n  return a * 0.08;\n}\n\nexport function total(a: number): number {\n  return a + tax(a);\n}\n";
        let good_patch = "--- a/src/pricing.ts\n+++ b/src/pricing.ts\n@@ -1,3 +1,3 @@\n export function tax(a: number): number {\n-  return a * 0.08;\n+  return a * 0.09;\n }\n";
        let patched = apply_unified_patch(base, good_patch).unwrap();
        assert!(patched.contains("return a * 0.09;"));
        assert!(patched.contains("return a + tax(a);"));

        let bad_ctx = "@@ -1,3 +1,3 @@\n export function tax(a: number): number {\n-  return a * 0.99;\n+  return a * 0.09;\n }\n";
        let err = apply_unified_patch(base, bad_ctx).unwrap_err();
        assert!(err.contains("mismatch"), "{err}");
        assert!(err.contains("Nearest snippet"), "{err}");

        let empty_err = apply_unified_patch(base, "no hunks here").unwrap_err();
        assert!(empty_err.contains("hunk"), "{empty_err}");
    }

    #[test]
    fn file_targeted_surgical_edit_diffs_only_changed_declaration() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(
            tmp.path().join("src/pricing.ts"),
            "export function computeTax(amount: number): number {\n  return amount * 0.08;\n}\n\nexport function computeTotal(amount: number): number {\n  return amount + computeTax(amount);\n}\n",
        )
        .unwrap();
        let reg = create_default_language_registry();
        let ingested = reg.ingest_polyglot_repo(tmp.path()).unwrap();
        let specs = parse_change_specs(
            &json!({
                "file": "src/pricing.ts",
                "edits": [{ "old": "return amount * 0.08;", "new": "return amount * 0.10;" }]
            }),
            "ket_land",
        )
        .unwrap();
        let compiled = compile_change_specs(&reg, &ingested.graph, &specs, None).unwrap();
        assert_eq!(
            compiled.ops.len(),
            1,
            "only changed declaration should emit an op"
        );
        assert!(compiled.ops[0].target_node_id().contains("computeTax"));
        assert_eq!(compiled.touched_base_node_ids.len(), 2);
    }

    #[test]
    fn parse_change_specs_rejects_mixed_or_empty_payloads() {
        assert!(parse_change_specs(&json!({ "symbol": "f" }), "ket_land").is_err());
        assert!(parse_change_specs(
            &json!({ "symbol": "f", "code": "x", "edits": [{ "old": "a", "new": "b" }] }),
            "ket_land"
        )
        .is_err());
        assert!(parse_change_specs(
            &json!({ "file": "a.ts", "symbol": "f", "code": "x" }),
            "ket_land"
        )
        .is_err());
        assert!(parse_change_specs(&json!({ "changes": [] }), "ket_land").is_err());
        assert!(parse_change_specs(
            &json!({ "changes": [{ "symbol": "f", "code": "x" }], "code": "y" }),
            "ket_land"
        )
        .is_err());
    }
}
