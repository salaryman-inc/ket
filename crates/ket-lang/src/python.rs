use crate::registry::{
    BoundSymbol, LanguageAdapter, LanguageBindRequest, LanguageBindResult, LanguageIngestOutput,
};
use crate::sandbox::{run_sandboxed_witness, DEFAULT_WITNESS_TIMEOUT};
use ket_core::{
    resolve_template, Contract, Edge, EdgeKind, ExternalImport, GraphOp, ModuleName, NodeId,
    NodeKind, ProjectedModule, SemanticGraph, SemanticNode, VerificationResult,
    VerificationTimings, Witness, WitnessResult,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

const SELF_TOKEN: &str = concat!("@{", "self}");

const PY_KEYWORDS: &[&str] = &[
    "False", "None", "True", "and", "as", "assert", "async", "await", "break", "case", "class",
    "continue", "def", "del", "elif", "else", "except", "finally", "for", "from", "global", "if",
    "import", "in", "is", "lambda", "match", "nonlocal", "not", "or", "pass", "raise", "return",
    "try", "while", "with", "yield", "self", "cls",
];

const fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

const fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn normalize_py_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub(super) fn parse_py_imports(
    source: &str,
) -> (BTreeMap<String, (String, String)>, Vec<ExternalImport>) {
    let mut imported_symbols = BTreeMap::new();
    let mut raw_imports = Vec::new();
    let lines: Vec<&str> = source.lines().collect();
    let mut i = 0;

    while i < lines.len() {
        let trimmed = lines[i].trim_end();
        if let Some(rest) = trimmed.strip_prefix("from ") {
            let mut stmt = rest.to_string();
            while stmt.contains('(') && !stmt.contains(')') && i + 1 < lines.len() {
                i += 1;
                stmt.push(' ');
                stmt.push_str(lines[i].trim());
            }
            if let Some((spec_raw, names_raw)) = stmt.split_once(" import ") {
                let spec = spec_raw.trim().to_string();
                let clause = names_raw.trim().to_string();
                let inner = clause
                    .trim_start_matches('(')
                    .trim_end_matches(')')
                    .trim();
                for part in inner.split(',') {
                    let p = part.trim();
                    if p.is_empty() || p == "*" {
                        continue;
                    }
                    if let Some((orig, alias)) = p.split_once(" as ") {
                        imported_symbols.insert(
                            alias.trim().to_string(),
                            (spec.clone(), orig.trim().to_string()),
                        );
                    } else {
                        imported_symbols.insert(p.to_string(), (spec.clone(), p.to_string()));
                    }
                }
                raw_imports.push(ExternalImport {
                    specifier: spec,
                    clause,
                    is_type_only: false,
                });
            }
        } else if let Some(rest) = trimmed.strip_prefix("import ") {
            raw_imports.push(ExternalImport {
                specifier: rest.trim().to_string(),
                clause: String::new(),
                is_type_only: false,
            });
        }
        i += 1;
    }

    (imported_symbols, raw_imports)
}

fn parse_py_defs(source: &str) -> Vec<(NodeKind, String, String, Option<String>, i64)> {
    let lines: Vec<&str> = source.lines().collect();
    let mut items = Vec::new();
    let mut i = 0usize;
    let mut seq = 0i64;
    let mut pending_trivia = Vec::new();

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.starts_with('@') {
            pending_trivia.push(line.to_string());
            i += 1;
            continue;
        }
        if line.starts_with("def ")
            || line.starts_with("async def ")
            || line.starts_with("class ")
        {
            let kind = if line.starts_with("class ") {
                NodeKind::Class
            } else {
                NodeKind::Function
            };
            let rest = line
                .strip_prefix("async def ")
                .or_else(|| line.strip_prefix("def "))
                .or_else(|| line.strip_prefix("class "))
                .unwrap_or("");
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            let start = i;
            let mut paren_depth: i32 = 0;
            let mut header_closed = false;
            for ch in line.chars() {
                match ch {
                    '(' | '[' | '{' => paren_depth += 1,
                    ')' | ']' | '}' => paren_depth = (paren_depth - 1).max(0),
                    ':' if paren_depth == 0 => header_closed = true,
                    _ => {}
                }
            }
            i += 1;
            while i < lines.len() {
                let l = lines[i];
                if !header_closed {
                    for ch in l.chars() {
                        match ch {
                            '(' | '[' | '{' => paren_depth += 1,
                            ')' | ']' | '}' => paren_depth = (paren_depth - 1).max(0),
                            ':' if paren_depth == 0 => header_closed = true,
                            _ => {}
                        }
                    }
                    i += 1;
                    continue;
                }
                if l.trim().is_empty() || l.starts_with(' ') || l.starts_with('\t') {
                    i += 1;
                } else {
                    break;
                }
            }
            let body = lines[start..i].join("\n").trim_end().to_string();
            let trivia = if pending_trivia.is_empty() {
                None
            } else {
                Some(pending_trivia.join("\n"))
            };
            pending_trivia.clear();
            if !name.is_empty() {
                seq += 1;
                items.push((kind, name, body, trivia, seq * 100));
            }
            continue;
        }
        pending_trivia.clear();
        i += 1;
    }
    items
}

const fn find_header_colon(src: &str) -> usize {
    let bytes = src.as_bytes();
    let mut i = 0;
    let mut depth = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'\'' || b == b'"' {
            i = skip_py_string(bytes, i);
            continue;
        }
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b':' if depth == 0 => return i,
            _ => {}
        }
        i += 1;
    }
    src.len()
}

const fn skip_py_string(bytes: &[u8], start: usize) -> usize {
    let quote = bytes[start];
    let triple = start + 2 < bytes.len() && bytes[start + 1] == quote && bytes[start + 2] == quote;
    let mut i = if triple { start + 3 } else { start + 1 };
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if triple {
            if i + 2 < bytes.len()
                && bytes[i] == quote
                && bytes[i + 1] == quote
                && bytes[i + 2] == quote
            {
                return i + 3;
            }
        } else if bytes[i] == quote {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

pub fn extract_py_signature(template_body: &str) -> String {
    let colon = find_header_colon(template_body);
    let end = if colon < template_body.len() {
        colon + 1
    } else {
        template_body.len()
    };
    normalize_py_ws(&template_body[..end])
}

fn extract_py_param_and_local_names(body: &str, self_name: &str) -> BTreeSet<String> {
    let mut locals = BTreeSet::new();
    let header_end = find_header_colon(body);
    let header = &body[..header_end];

    if let Some(open) = header.find('(') {
        let mut depth = 0usize;
        let mut close = header.len();
        for (off, b) in header[open..].bytes().enumerate() {
            match b {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        close = open + off;
                        break;
                    }
                }
                _ => {}
            }
        }
        let params_str = &header[open + 1..close];
        let mut cur = String::new();
        let mut pdepth = 0usize;
        let mut parts = Vec::new();
        for ch in params_str.chars() {
            match ch {
                '(' | '[' | '{' => {
                    pdepth += 1;
                    cur.push(ch);
                }
                ')' | ']' | '}' => {
                    pdepth = pdepth.saturating_sub(1);
                    cur.push(ch);
                }
                ',' if pdepth == 0 => {
                    parts.push(std::mem::take(&mut cur));
                }
                _ => cur.push(ch),
            }
        }
        if !cur.trim().is_empty() {
            parts.push(cur);
        }
        for part in parts {
            let trimmed = part.trim().trim_start_matches('*').trim();
            let ident: String = trimmed
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !ident.is_empty() && ident != self_name && !PY_KEYWORDS.contains(&ident.as_str()) {
                locals.insert(ident);
            }
        }
    }

    if header_end + 1 < body.len() {
        let body_rest = &body[header_end + 1..];
        for line in body_rest.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            if let Some(rest) = t.strip_prefix("for ") {
                if let Some((lhs, _)) = rest.split_once(" in ") {
                    for part in lhs.split(',') {
                        let id = part.trim().trim_matches(|c| c == '(' || c == ')');
                        if !id.is_empty()
                            && id != self_name
                            && id.bytes().all(is_ident_cont)
                            && !PY_KEYWORDS.contains(&id)
                        {
                            locals.insert(id.to_string());
                        }
                    }
                }
                continue;
            }
            if (t.starts_with("with ") || t.starts_with("except ")) && t.contains(" as ") {
                if let Some((_, rhs)) = t.rsplit_once(" as ") {
                    let id: String = rhs
                        .trim()
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    if !id.is_empty() && id != self_name && !PY_KEYWORDS.contains(&id.as_str()) {
                        locals.insert(id);
                    }
                }
                continue;
            }
            if let Some((lhs, rhs)) = t.split_once('=') {
                if rhs.starts_with('=')
                    || lhs.ends_with('!')
                    || lhs.ends_with('<')
                    || lhs.ends_with('>')
                    || lhs.ends_with('+')
                    || lhs.ends_with('-')
                    || lhs.ends_with('*')
                    || lhs.ends_with('/')
                {
                    continue;
                }
                let lhs_no_ann = lhs.split(':').next().unwrap_or(lhs);
                for part in lhs_no_ann.split(',') {
                    let id = part.trim();
                    if !id.is_empty()
                        && id != self_name
                        && is_ident_start(id.as_bytes()[0])
                        && id.bytes().all(is_ident_cont)
                        && !PY_KEYWORDS.contains(&id)
                    {
                        locals.insert(id.to_string());
                    }
                }
            }
        }
    }

    locals
}

fn find_header_name_span(body: &str) -> Option<(usize, usize)> {
    let prefix_len = if body.starts_with("async def ") {
        "async def ".len()
    } else if body.starts_with("def ") {
        "def ".len()
    } else if body.starts_with("class ") {
        "class ".len()
    } else {
        return None;
    };
    let bytes = body.as_bytes();
    let mut end = prefix_len;
    while end < bytes.len() && is_ident_cont(bytes[end]) {
        end += 1;
    }
    if end > prefix_len {
        Some((prefix_len, end))
    } else {
        None
    }
}

fn bind_py_body<F>(
    body: &str,
    self_id: &str,
    self_name: &str,
    resolve: F,
) -> (String, Vec<Edge>, Vec<BoundSymbol>)
where
    F: Fn(&str) -> Option<(NodeId, ModuleName, NodeKind)>,
{
    let locals = extract_py_param_and_local_names(body, self_name);
    let header_colon = find_header_colon(body);
    let name_span = find_header_name_span(body);
    let bytes = body.as_bytes();
    let mut out = String::with_capacity(body.len() + 32);
    let mut edges: Vec<Edge> = Vec::new();
    let mut edge_seen: BTreeSet<String> = BTreeSet::new();
    let mut bound: Vec<BoundSymbol> = Vec::new();
    let mut bound_seen: BTreeSet<String> = BTreeSet::new();

    let mut i = 0;
    let mut paren_depth = 0usize;
    let mut in_param_type_or_default = false;
    let mut seen_header_paren_close = false;

    while i < bytes.len() {
        if let Some((ns, ne)) = name_span {
            if i == ns {
                out.push_str(SELF_TOKEN);
                i = ne;
                continue;
            }
        }
        if i + 1 < bytes.len() && bytes[i] == b'@' && bytes[i + 1] == b'{' {
            out.push_str("@@{");
            i += 2;
            continue;
        }
        let b = bytes[i];
        if b == b'#' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&body[start..i]);
            continue;
        }
        if b == b'\'' || b == b'"' {
            let end = skip_py_string(bytes, i);
            out.push_str(&body[i..end]);
            i = end;
            continue;
        }

        if i < header_colon {
            match b {
                b'(' | b'[' | b'{' => {
                    paren_depth += 1;
                }
                b')' | b']' | b'}' => {
                    paren_depth = paren_depth.saturating_sub(1);
                    if paren_depth == 0 {
                        in_param_type_or_default = false;
                        seen_header_paren_close = true;
                    }
                }
                b':' | b'=' if paren_depth == 1 => {
                    in_param_type_or_default = true;
                }
                b',' if paren_depth == 1 => {
                    in_param_type_or_default = false;
                }
                _ => {}
            }
        }

        if is_ident_start(b) {
            let start = i;
            while i < bytes.len() && is_ident_cont(bytes[i]) {
                i += 1;
            }
            let ident = &body[start..i];

            if (ident == "r"
                || ident == "b"
                || ident == "u"
                || ident == "f"
                || ident == "rb"
                || ident == "br"
                || ident == "rf"
                || ident == "fr"
                || ident == "R"
                || ident == "B"
                || ident == "F")
                && i < bytes.len()
                && (bytes[i] == b'\'' || bytes[i] == b'"')
            {
                let end = skip_py_string(bytes, i);
                out.push_str(&body[start..end]);
                i = end;
                continue;
            }

            let prev_non_ws = body[..start].trim_end().as_bytes().last().copied();
            let after = &body[i..];
            let next_non_ws = after.trim_start().as_bytes().first().copied();
            let is_attr = prev_non_ws == Some(b'.');
            let is_kwarg_or_assign = after.trim_start().starts_with('=')
                && !after.trim_start().starts_with("==");
            let is_param_decl =
                i < header_colon && !seen_header_paren_close && paren_depth == 1 && !in_param_type_or_default;

            if is_attr || is_kwarg_or_assign || is_param_decl || PY_KEYWORDS.contains(&ident) {
                out.push_str(ident);
                continue;
            }

            if ident == self_name {
                out.push_str(SELF_TOKEN);
                continue;
            }

            if locals.contains(ident) {
                if matches!(ident, "cursor" | "conn" | "db")
                    && (after.starts_with(".execute(") || after.starts_with(".executemany("))
                {
                    let target = format!("effect:db:{ident}.execute");
                    if edge_seen.insert(format!("{target}:EffectDb")) {
                        edges.push(Edge {
                            to: target,
                            kind: EdgeKind::EffectDb,
                        });
                    }
                }
                out.push_str(ident);
                continue;
            }

            if matches!(
                ident,
                "requests" | "httpx" | "urllib" | "urlopen" | "aiohttp" | "socket"
            ) {
                let target = format!("effect:net:{ident}");
                if edge_seen.insert(format!("{target}:EffectNet")) {
                    edges.push(Edge {
                        to: target,
                        kind: EdgeKind::EffectNet,
                    });
                }
            } else if matches!(
                ident,
                "sqlite3"
                    | "psycopg"
                    | "psycopg2"
                    | "pymysql"
                    | "sqlalchemy"
                    | "pymongo"
                    | "redis"
                    | "asyncpg"
                    | "aiomysql"
            ) || (matches!(ident, "cursor" | "conn" | "db")
                && (after.starts_with(".execute(") || after.starts_with(".executemany(")))
            {
                let target = format!("effect:db:{ident}");
                if edge_seen.insert(format!("{target}:EffectDb")) {
                    edges.push(Edge {
                        to: target,
                        kind: EdgeKind::EffectDb,
                    });
                }
            }

            if let Some((target_id, target_mod, _target_kind)) = resolve(ident) {
                if target_id != self_id {
                    out.push_str("@{");
                    out.push_str(&target_id);
                    out.push('}');
                    let edge_kind = if next_non_ws == Some(b'(') {
                        EdgeKind::Calls
                    } else {
                        EdgeKind::Reads
                    };
                    if edge_seen.insert(format!("{target_id}:{edge_kind:?}")) {
                        edges.push(Edge {
                            to: target_id.clone(),
                            kind: edge_kind.clone(),
                        });
                    }
                    if bound_seen.insert(format!("{ident}:{target_id}")) {
                        bound.push(BoundSymbol {
                            identifier: ident.to_string(),
                            resolved_node_id: target_id,
                            resolved_module: target_mod,
                            edge_kind,
                        });
                    }
                    continue;
                }
            }

            out.push_str(ident);
            continue;
        }

        let ch = body[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    (out, edges, bound)
}

#[derive(Debug, Default)]
pub struct PythonLanguageAdapter;

impl LanguageAdapter for PythonLanguageAdapter {
    fn id(&self) -> &'static str {
        "py"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &[".py"]
    }

    fn ingest(&self, source_dir: &Path) -> Result<LanguageIngestOutput, String> {
        crate::registry::ingest_adapter(self, source_dir)
    }

    fn ingest_files(
        &self,
        source_dir: &Path,
        files: &[std::path::PathBuf],
    ) -> Result<LanguageIngestOutput, String> {
        let mut parsed_files = Vec::new();
        let mut mod_lookup: BTreeMap<ModuleName, BTreeMap<String, (NodeId, ModuleName, NodeKind)>> =
            BTreeMap::new();
        let mut modules = BTreeSet::new();

        for abs in files {
            let rel = abs
                .strip_prefix(source_dir)
                .unwrap_or(abs)
                .to_string_lossy()
                .replace('\\', "/");
            let module = rel.strip_suffix(".py").unwrap_or(&rel).replace('/', "__");
            modules.insert(module.clone());
            let src = fs::read_to_string(abs).map_err(|e| e.to_string())?;
            let (imported_symbols, raw_imports) = parse_py_imports(&src);
            let defs = parse_py_defs(&src);
            for (kind, name, _, _, _) in &defs {
                let prefix = match kind {
                    NodeKind::Class => "py_cls",
                    _ => "py_fn",
                };
                let id = format!("{prefix}_{module}_{name}");
                mod_lookup
                    .entry(module.clone())
                    .or_default()
                    .insert(name.clone(), (id, module.clone(), kind.clone()));
            }
            parsed_files.push((rel, module, imported_symbols, raw_imports, defs));
        }

        let mut nodes = Vec::new();
        let mut total_edges = 0;

        for (rel, module, imported_symbols, raw_imports, defs) in parsed_files {
            let mut file_lookup: BTreeMap<String, (NodeId, ModuleName, NodeKind)> = mod_lookup
                .get(&module)
                .cloned()
                .unwrap_or_default();

            let mut external_imports = Vec::new();
            for (local_name, (spec, orig_name)) in &imported_symbols {
                let norm_spec = spec.trim_start_matches('.').replace('.', "__");
                if let Some(target) = mod_lookup
                    .get(&norm_spec)
                    .and_then(|m| m.get(orig_name))
                {
                    file_lookup.insert(local_name.clone(), target.clone());
                }
            }
            for imp in raw_imports {
                let norm_spec = imp.specifier.trim_start_matches('.').replace('.', "__");
                if !mod_lookup.contains_key(&norm_spec) {
                    external_imports.push(imp);
                }
            }

            for (kind, name, body, trivia, rank) in defs {
                let prefix = match kind {
                    NodeKind::Class => "py_cls",
                    _ => "py_fn",
                };
                let id = format!("{prefix}_{module}_{name}");
                let (template, edges, _) =
                    bind_py_body(&body, &id, &name, |ident| file_lookup.get(ident).cloned());
                total_edges += edges.len();
                let sig = extract_py_signature(&template);
                nodes.push(SemanticNode {
                    id,
                    module: module.clone(),
                    kind,
                    name,
                    language: "py".to_string(),
                    file_path: Some(rel.clone()),
                    directive: None,
                    order_rank: Some(rank),
                    leading_trivia: trivia,
                    previous_names: vec![],
                    exported: true,
                    is_default_export: false,
                    contract: Contract {
                        signature: sig,
                        behavior_tags: vec![],
                    },
                    body: template,
                    edges,
                    external_imports: external_imports.clone(),
                });
            }
        }

        let graph = SemanticGraph::new(nodes).with_project_root(source_dir);
        Ok(LanguageIngestOutput {
            nodes_extracted: graph.nodes.len(),
            graph,
            files_ingested: files.len(),
            assets_ingested: 0,
            edges_resolved: total_edges,
            modules: modules.into_iter().collect(),
        })
    }

    fn bind_edit(
        &self,
        graph: &SemanticGraph,
        input: &LanguageBindRequest,
    ) -> Result<LanguageBindResult, String> {
        let mut ops = Vec::new();
        let mut assumes = Vec::new();
        let mut bound_symbols: Vec<BoundSymbol> = Vec::new();
        let (_, raw_imports) = parse_py_imports(&input.code);
        let defs = parse_py_defs(&input.code);

        for (kind, name, body, trivia, _) in defs {
            let existing = input
                .target_node_id
                .as_deref()
                .and_then(|id| graph.get_node(id))
                .or_else(|| {
                    graph
                        .find_by_module_and_name(&input.module, &name)
                        .filter(|n| n.language == "py")
                });
            let node_id = if let Some(ex) = existing {
                ex.id.clone()
            } else {
                let prefix = match kind {
                    NodeKind::Class => "py_cls",
                    _ => "py_fn",
                };
                graph.allocate_unique_id(prefix, &input.module, &name)
            };

            let (template, edges, bound) = bind_py_body(&body, &node_id, &name, |ident| {
                let candidates = graph.find_by_name(ident);
                let chosen = candidates
                    .iter()
                    .copied()
                    .find(|n| n.language == "py" && n.module == input.module)
                    .or_else(|| candidates.into_iter().find(|n| n.language == "py"));
                chosen.map(|t| (t.id.clone(), t.module.clone(), t.kind.clone()))
            });

            for b in bound {
                if let Ok(a) = graph.assume_contract(&b.resolved_node_id) {
                    assumes.push(a);
                }
                bound_symbols.push(b);
            }

            let sig = extract_py_signature(&template);

            if let Some(ex) = existing {
                let renamed = ex.name != name;
                if renamed {
                    ops.push(GraphOp::RenameSymbol {
                        node_id: node_id.clone(),
                        new_name: name,
                    });
                }
                let mut norm_old_node = ex.clone();
                norm_old_node.name = "__ket_self__".to_string();
                let old_sig =
                    resolve_template(&ex.contract.signature, graph, Some(&norm_old_node))
                        .unwrap_or_else(|_| ex.contract.signature.clone());
                let new_sig = resolve_template(&sig, graph, Some(&norm_old_node))
                    .unwrap_or_else(|_| sig.clone());
                let sig_changed = normalize_py_ws(&old_sig) != normalize_py_ws(&new_sig)
                    || (!input.behavior_tags.is_empty()
                        && ex.contract.behavior_tags != input.behavior_tags);
                let body_changed = normalize_py_ws(&ex.body) != normalize_py_ws(&template)
                    || ex.edges != edges;

                if sig_changed {
                    ops.push(GraphOp::ChangeContract {
                        node_id,
                        new_contract: Contract {
                            signature: sig,
                            behavior_tags: if input.behavior_tags.is_empty() {
                                ex.contract.behavior_tags.clone()
                            } else {
                                input.behavior_tags.clone()
                            },
                        },
                        new_body: template,
                        new_edges: edges,
                    });
                } else if body_changed || !renamed {
                    ops.push(GraphOp::MutateBody {
                        node_id,
                        new_body: template,
                        new_edges: edges,
                    });
                }
            } else {
                let sibling = graph
                    .get_nodes_by_module(&input.module)
                    .into_iter()
                    .find(|n| n.language == "py");
                let external_imports: Vec<ExternalImport> = raw_imports
                    .iter()
                    .filter(|imp| {
                        let norm = imp.specifier.trim_start_matches('.').replace('.', "__");
                        graph.get_nodes_by_module(&norm).is_empty()
                    })
                    .cloned()
                    .collect();
                ops.push(GraphOp::AddNode {
                    node: SemanticNode {
                        id: node_id,
                        module: input.module.clone(),
                        kind,
                        name,
                        language: "py".to_string(),
                        file_path: sibling
                            .and_then(|s| s.file_path.clone())
                            .or_else(|| Some(format!("{}.py", input.module.replace("__", "/")))),
                        directive: None,
                        order_rank: None,
                        leading_trivia: trivia,
                        previous_names: vec![],
                        exported: true,
                        is_default_export: false,
                        contract: Contract {
                            signature: sig,
                            behavior_tags: input.behavior_tags.clone(),
                        },
                        body: template,
                        edges,
                        external_imports,
                    },
                });
            }
        }
        Ok(LanguageBindResult {
            ops,
            assumes,
            bound_symbols,
        })
    }

    fn project(&self, graph: &SemanticGraph) -> Result<Vec<ProjectedModule>, String> {
        let modules: BTreeSet<ModuleName> = graph.get_modules().into_iter().collect();
        self.project_modules(graph, &modules)
    }

    fn project_modules(
        &self,
        graph: &SemanticGraph,
        modules: &BTreeSet<ModuleName>,
    ) -> Result<Vec<ProjectedModule>, String> {
        let mut out = Vec::new();
        for module in modules {
            let mut py_nodes: Vec<&SemanticNode> = graph
                .get_nodes_by_module(module)
                .into_iter()
                .filter(|n| n.language == "py")
                .collect();
            if py_nodes.is_empty() {
                continue;
            }
            py_nodes.sort_by_key(|n| n.order_rank.unwrap_or(9999));
            let exact_path = py_nodes
                .iter()
                .find_map(|n| n.file_path.clone())
                .unwrap_or_else(|| format!("{}.py", module.replace("__", "/")));

            let mut generated_imports = Vec::new();
            let mut by_from_mod: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            let mut ext_seen = BTreeSet::new();

            for n in &py_nodes {
                for ei in &n.external_imports {
                    let line = if ei.clause.is_empty() {
                        format!("import {}", ei.specifier)
                    } else {
                        format!("from {} import {}", ei.specifier, ei.clause)
                    };
                    if ext_seen.insert(line.clone()) {
                        generated_imports.push(line);
                    }
                }
                for edge in &n.edges {
                    if let Some(target) = graph.get_node(&edge.to) {
                        if target.language == "py" && target.module != *module {
                            let py_mod = target.module.replace("__", ".");
                            by_from_mod
                                .entry(py_mod)
                                .or_default()
                                .insert(target.name.clone());
                        }
                    }
                }
            }
            for (py_mod, names) in by_from_mod {
                let list = names.into_iter().collect::<Vec<_>>().join(", ");
                generated_imports.push(format!("from {py_mod} import {list}"));
            }

            let mut blocks = Vec::new();
            if !generated_imports.is_empty() {
                blocks.push(generated_imports.join("\n"));
            }
            for n in &py_nodes {
                let rendered = resolve_template(&n.body, graph, Some(n))?;
                if let Some(trivia) = n
                    .leading_trivia
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    blocks.push(format!("{trivia}\n{}", rendered.trim()));
                } else {
                    blocks.push(rendered.trim().to_string());
                }
            }
            out.push(ProjectedModule {
                module_name: module.clone(),
                file_name: format!("{module}.py"),
                file_path: Some(exact_path),
                generated_imports,
                code: format!("{}\n", blocks.join("\n\n")),
            });
        }
        Ok(out)
    }

    fn export_to_dir(&self, graph: &SemanticGraph, out_dir: &Path) -> Result<Vec<String>, String> {
        fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
        let mut written = Vec::new();
        for m in self.project(graph)? {
            let dest =
                crate::files::output_path(out_dir, m.file_path.as_deref().unwrap_or(&m.file_name))?;
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            fs::write(&dest, m.code).map_err(|e| e.to_string())?;
            written.push(dest.to_string_lossy().to_string());
        }
        Ok(written)
    }

    fn verify(
        &self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
    ) -> Result<VerificationResult, String> {
        let t0 = Instant::now();
        let projected = self.project(graph)?;
        let workspace = crate::verification::Workspace::new(graph, &["pyproject.toml", ".venv"])?;
        let written = workspace.write(&projected)?;
        let proj_ms = t0.elapsed().as_secs_f64() * 1000.0;
        if written.is_empty() {
            return Ok(VerificationResult {
                ok: true,
                type_errors: vec![],
                witness_results: vec![],
                timings: VerificationTimings {
                    projection_ms: proj_ms,
                    typecheck_ms: 0.0,
                    witnesses_ms: 0.0,
                    total_ms: proj_ms,
                    ..VerificationTimings::default()
                },
            });
        }

        let t_type = Instant::now();
        let mut type_errors = Vec::new();
        for file in &written {
            let interpreter = python_interpreter(&workspace, file);
            let mut command = Command::new(&interpreter);
            let project = workspace
                .ancestors(file)
                .find(|dir| dir.join("pyproject.toml").is_file());
            if project.is_some() || Path::new(&interpreter).is_absolute() {
                command.args(["-c", CHECK_PROJECT_IMPORTS]);
            } else {
                command.args(["-m", "py_compile"]);
            }
            let run = command
                .arg(file)
                .current_dir(project.unwrap_or(&workspace.root))
                .output();
            match run {
                Ok(out) => {
                    if !out.status.success() {
                        let msg = format!(
                            "{}\n{}",
                            String::from_utf8_lossy(&out.stdout),
                            String::from_utf8_lossy(&out.stderr)
                        )
                        .trim()
                        .to_string();
                        type_errors.push(if msg.is_empty() {
                            format!("py_compile failed with status {}", out.status)
                        } else {
                            msg
                        });
                    }
                }
                Err(e) => {
                    type_errors.push(format!(
                        "Python interpreter unavailable (fail-closed): {e}"
                    ));
                    break;
                }
            }
        }
        let type_ms = t_type.elapsed().as_secs_f64() * 1000.0;

        let t_wit = Instant::now();
        let mut witness_results = Vec::new();
        let py_witnesses: Vec<&Witness> = witnesses
            .iter()
            .filter(|w| {
                w.target_nodes.is_empty()
                    || w.target_nodes
                        .iter()
                        .any(|id| graph.get_node(id).is_some_and(|n| n.language == "py"))
            })
            .collect();

        if type_errors.is_empty() && !py_witnesses.is_empty() {
            let mut import_lines = Vec::new();
            for m in &projected {
                let py_mod = m.module_name.replace("__", ".");
                import_lines.push(format!("from {py_mod} import *"));
            }
            let imports_header = format!(
                "import sys, os\nsys.path.insert(0, os.path.join(os.getcwd(), 'src'))\n{}",
                import_lines.join("\n")
            );
            for (idx, w) in py_witnesses.iter().enumerate() {
                let code = resolve_template(&w.code, graph, None)?;
                let harness = workspace.sources.join(format!("_ket_witness_{idx}.py"));
                fs::write(&harness, format!("{imports_header}\n{code}\n"))
                    .map_err(|e| e.to_string())?;
                let harness_str = harness.to_string_lossy().to_string();
                let target = w
                    .target_nodes
                    .iter()
                    .filter_map(|id| graph.get_node(id))
                    .find(|n| n.language == "py")
                    .and_then(|n| n.file_path.as_ref())
                    .map_or_else(|| written[0].clone(), |rel| workspace.sources.join(rel));
                let interpreter = python_interpreter(&workspace, &target);
                let run = run_sandboxed_witness(
                    &interpreter,
                    &[&harness_str],
                    &workspace.root,
                    DEFAULT_WITNESS_TIMEOUT,
                );
                match run {
                    Ok(out) => {
                        let passed = out.success;
                        let err = if passed {
                            None
                        } else {
                            let combined = format!("{}\n{}", out.stdout, out.stderr)
                                .trim()
                                .to_string();
                            Some(if out.timed_out || combined.is_empty() {
                                out.status_desc
                            } else {
                                combined
                            })
                        };
                        witness_results.push(WitnessResult {
                            witness_id: w.id.clone(),
                            description: w.description.clone(),
                            passed,
                            error: err,
                        });
                    }
                    Err(e) => {
                        witness_results.push(WitnessResult {
                            witness_id: w.id.clone(),
                            description: w.description.clone(),
                            passed: false,
                            error: Some(format!(
                                "Python interpreter unavailable (fail-closed): {e}"
                            )),
                        });
                    }
                }
            }
        }
        let wit_ms = t_wit.elapsed().as_secs_f64() * 1000.0;
        Ok(VerificationResult {
            ok: type_errors.is_empty() && witness_results.iter().all(|r| r.passed),
            type_errors,
            witness_results,
            timings: VerificationTimings {
                projection_ms: proj_ms,
                typecheck_ms: type_ms,
                witnesses_ms: wit_ms,
                total_ms: t0.elapsed().as_secs_f64() * 1000.0,
                ..VerificationTimings::default()
            },
        })
    }
}

pub(crate) const CHECK_PROJECT_IMPORTS: &str = r"
import ast, importlib.util, os, py_compile, sys, tokenize
path = sys.argv[1]
py_compile.compile(path, doraise=True)
sys.path[:0] = [os.path.dirname(path), os.path.join(os.getcwd(), 'src')]
with tokenize.open(path) as source:
    tree = ast.parse(source.read(), filename=path)
for stmt in tree.body:
    if isinstance(stmt, ast.Import):
        names = [alias.name for alias in stmt.names]
    elif isinstance(stmt, ast.ImportFrom) and not stmt.level:
        names = [stmt.module]
    else:
        continue
    for name in names:
        package = name.partition('.')[0]
        if importlib.util.find_spec(package) is None:
            raise ModuleNotFoundError(package)
";

pub(crate) fn python_interpreter_in(
    root: &Path,
    original: Option<&Path>,
    file: &Path,
) -> String {
    if let Ok(custom) = std::env::var("KET_PYTHON_CMD") {
        if !custom.trim().is_empty() {
            return custom.trim().to_owned();
        }
    }
    if let Some(orig) = original {
        for dir in crate::verification::ancestors_in(root, file) {
            let Ok(relative) = dir.strip_prefix(root) else {
                continue;
            };
            let venv = orig.join(relative).join(".venv");
            if venv.is_dir() {
                for executable in ["Scripts/python.exe", "bin/python", "bin/python3"] {
                    let path = venv.join(executable);
                    if path.is_file() {
                        return path.to_string_lossy().into_owned();
                    }
                }
                return venv.join("bin/python").to_string_lossy().into_owned();
            }
        }
    }
    if cfg!(windows) || Command::new("python").arg("--version").output().is_ok() {
        "python".into()
    } else {
        "python3".into()
    }
}

fn python_interpreter(workspace: &crate::verification::Workspace, file: &Path) -> String {
    python_interpreter_in(&workspace.root, workspace.original.as_deref(), file)
}

pub(crate) fn run_python_witnesses(
    graph: &SemanticGraph,
    root: &Path,
    sources: &Path,
    original: Option<&Path>,
    module_names: &[ModuleName],
    default_file: &Path,
    witnesses: &[Witness],
) -> Result<Vec<WitnessResult>, String> {
    let py_witnesses: Vec<&Witness> = witnesses
        .iter()
        .filter(|w| {
            w.target_nodes.is_empty()
                || w.target_nodes
                    .iter()
                    .any(|id| graph.get_node(id).is_some_and(|n| n.language == "py"))
        })
        .collect();
    if py_witnesses.is_empty() {
        return Ok(vec![]);
    }
    let mut import_lines = Vec::new();
    for module_name in module_names {
        let py_mod = module_name.replace("__", ".");
        import_lines.push(format!("from {py_mod} import *"));
    }
    let imports_header = format!(
        "import sys, os\nsys.path.insert(0, os.path.join(os.getcwd(), 'src'))\n{}",
        import_lines.join("\n")
    );
    let mut witness_results = Vec::with_capacity(py_witnesses.len());
    for (idx, w) in py_witnesses.iter().enumerate() {
        let code = resolve_template(&w.code, graph, None)?;
        let harness = sources.join(format!("_ket_witness_{idx}.py"));
        fs::write(&harness, format!("{imports_header}\n{code}\n")).map_err(|e| e.to_string())?;
        let harness_str = harness.to_string_lossy().to_string();
        let target = w
            .target_nodes
            .iter()
            .filter_map(|id| graph.get_node(id))
            .find(|n| n.language == "py")
            .and_then(|n| n.file_path.as_ref())
            .map_or_else(|| default_file.to_path_buf(), |rel| sources.join(rel));
        let interpreter = python_interpreter_in(root, original, &target);
        let run = run_sandboxed_witness(
            &interpreter,
            &["-B", &harness_str],
            root,
            DEFAULT_WITNESS_TIMEOUT,
        );
        let _ = fs::remove_file(&harness);
        match run {
            Ok(out) => {
                let passed = out.success;
                let err = if passed {
                    None
                } else {
                    let combined = format!("{}\n{}", out.stdout, out.stderr)
                        .trim()
                        .to_string();
                    Some(if out.timed_out || combined.is_empty() {
                        out.status_desc
                    } else {
                        combined
                    })
                };
                witness_results.push(WitnessResult {
                    witness_id: w.id.clone(),
                    description: w.description.clone(),
                    passed,
                    error: err,
                });
            }
            Err(e) => {
                witness_results.push(WitnessResult {
                    witness_id: w.id.clone(),
                    description: w.description.clone(),
                    passed: false,
                    error: Some(format!("Python interpreter unavailable (fail-closed): {e}")),
                });
            }
        }
    }
    Ok(witness_results)
}
