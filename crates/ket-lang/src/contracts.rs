//! Built-in cross-language schema and contract linkers (OpenAPI/REST, SQL/Prisma, GraphQL).
//!
//! Extracts typed polyglot resource nodes (`HttpRoute`, `DbTable`, `DbColumn`,
//! `GraphQlType`, `GraphQlOperation`), provider `Implements` edges, consumer
//! `UsesResource` edges, and `Assumption::Contract` dependencies so breaking a
//! schema field or endpoint flags stale cross-language consumers as conflicts.

use crate::registry::{BoundSymbol, PolyglotResourceLinkResult};
use ket_core::{
    format_contract_summary, hash_contract, Assumption, Contract, Edge, EdgeKind, NodeId, NodeKind,
    SemanticGraph, SemanticNode,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};

type LinkChunkOutput = (Vec<(NodeId, Edge)>, Vec<(NodeId, Assumption)>);

struct OwnedSqlTable {
    id: NodeId,
    lower_table: String,
    prisma_pat: String,
    tx_pat: String,
    db_pat: String,
    hash: String,
    summary: String,
    cols: Vec<(String, NodeId, String, String)>,
}

const HTTP_METHODS: &[&str] = &["get", "post", "put", "patch", "delete", "head", "options"];

fn sanitize_id_part(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_sep = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if !prev_sep && !out.is_empty() {
            out.push('_');
            prev_sep = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "root".to_string()
    } else {
        out
    }
}

/// Normalize a URL path so `{id}`, `:id`, `<id>`, and `${expr}` parameters match uniformly.
pub fn normalize_route_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_origin = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .and_then(|rest| rest.find('/').map(|idx| &rest[idx..]))
        .unwrap_or(trimmed);
    let without_query = without_origin
        .split(['?', '#'])
        .next()
        .unwrap_or(without_origin);
    let mut segments = Vec::new();
    for seg in without_query.split('/') {
        if seg.is_empty() {
            continue;
        }
        let is_param = (seg.starts_with('{') && seg.ends_with('}'))
            || (seg.starts_with("${") && seg.ends_with('}'))
            || (seg.starts_with('<') && seg.ends_with('>'))
            || seg.starts_with(':');
        if is_param {
            segments.push("{param}".to_string());
        } else {
            segments.push(seg.to_string());
        }
    }
    if segments.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segments.join("/"))
    }
}

fn asset_path(node: &SemanticNode) -> &str {
    node.file_path.as_deref().unwrap_or(&node.name)
}

fn is_openapi_asset(node: &SemanticNode) -> bool {
    if node.kind != NodeKind::Asset {
        return false;
    }
    let lower = asset_path(node).to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    matches!(
        file_name,
        "openapi.json"
            | "swagger.json"
            | "openapi.yaml"
            | "openapi.yml"
            | "swagger.yaml"
            | "swagger.yml"
    ) || lower.ends_with(".openapi.json")
        || lower.ends_with(".openapi.yaml")
        || lower.ends_with(".openapi.yml")
}

fn canonical_json_summary(val: &Value) -> String {
    match val {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Array(items) => {
            let rendered: Vec<String> = items.iter().map(canonical_json_summary).collect();
            format!("[{}]", rendered.join(","))
        }
        Value::Object(map) => {
            if let Some(reference) = map.get("$ref").and_then(Value::as_str) {
                return reference
                    .rsplit('/')
                    .next()
                    .unwrap_or(reference)
                    .to_string();
            }
            if let Some(props) = map.get("properties").and_then(Value::as_object) {
                let required: BTreeSet<&str> = map
                    .get("required")
                    .and_then(Value::as_array)
                    .map_or_default(|arr| arr.iter().filter_map(Value::as_str).collect());
                let mut fields: Vec<String> = props
                    .iter()
                    .map(|(k, v)| {
                        let req = if required.contains(k.as_str()) { "!" } else { "?" };
                        let ty = v
                            .get("type")
                            .and_then(Value::as_str)
                            .map_or_else(|| canonical_json_summary(v), String::from);
                        format!("{k}{req}:{ty}")
                    })
                    .collect();
                fields.sort();
                return format!("{{{}}}", fields.join(","));
            }
            if let Some(ty) = map.get("type").and_then(Value::as_str) {
                if ty == "array" {
                    if let Some(items) = map.get("items") {
                        return format!("{}[]", canonical_json_summary(items));
                    }
                }
                return ty.to_string();
            }
            let mut entries: Vec<String> = map
                .iter()
                .map(|(k, v)| format!("{k}:{}", canonical_json_summary(v)))
                .collect();
            entries.sort();
            format!("{{{}}}", entries.join(","))
        }
    }
}

#[derive(Debug, Clone)]
struct ParsedOpenApiRoute {
    method: String,
    path: String,
    norm_path: String,
    operation_id: Option<String>,
    signature: String,
    source_asset_id: NodeId,
    source_path: String,
}

fn parse_openapi_json(asset: &SemanticNode) -> Vec<ParsedOpenApiRoute> {
    let Ok(doc) = serde_json::from_str::<Value>(&asset.body) else {
        return Vec::new();
    };
    let Some(paths) = doc.get("paths").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut routes = Vec::new();
    for (raw_path, path_item) in paths {
        let Some(methods) = path_item.as_object() else {
            continue;
        };
        for (method, op) in methods {
            let method_lower = method.to_ascii_lowercase();
            if !HTTP_METHODS.contains(&method_lower.as_str()) {
                continue;
            }
            let op_id = op
                .get("operationId")
                .and_then(Value::as_str)
                .map(String::from);
            let mut params = Vec::new();
            if let Some(arr) = op.get("parameters").and_then(Value::as_array) {
                for p in arr {
                    let pname = p.get("name").and_then(Value::as_str).unwrap_or("_");
                    let req = p
                        .get("required")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let ty = p
                        .get("schema")
                        .map_or_else(|| "any".to_string(), canonical_json_summary);
                    params.push(format!("{pname}{}:{ty}", if req { "!" } else { "?" }));
                }
            }
            params.sort();
            let body_sig = op
                .pointer("/requestBody/content/application~1json/schema")
                .map_or_else(|| "none".to_string(), canonical_json_summary);
            let mut responses = Vec::new();
            if let Some(res_map) = op.get("responses").and_then(Value::as_object) {
                for (code, res_val) in res_map {
                    let r_schema = res_val
                        .pointer("/content/application~1json/schema")
                        .map_or_else(|| "void".to_string(), canonical_json_summary);
                    responses.push(format!("{code}:{r_schema}"));
                }
            }
            responses.sort();
            let method_upper = method_lower.to_ascii_uppercase();
            let op_label = op_id
                .as_deref()
                .map_or_else(String::new, |id| format!(" op={id}"));
            let signature = format!(
                "openapi:{method_upper} {raw_path}{op_label} params=[{}] body={body_sig} responses=[{}]",
                params.join(","),
                responses.join(",")
            );
            routes.push(ParsedOpenApiRoute {
                method: method_upper,
                path: raw_path.clone(),
                norm_path: normalize_route_path(raw_path),
                operation_id: op_id,
                signature,
                source_asset_id: asset.id.clone(),
                source_path: asset_path(asset).to_string(),
            });
        }
    }
    routes
}

fn strip_yaml_quotes(raw: &str) -> String {
    let t = raw.trim();
    if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn parse_openapi_yaml(asset: &SemanticNode) -> Vec<ParsedOpenApiRoute> {
    let mut routes = Vec::new();
    let mut in_paths = false;
    let mut paths_indent = 0usize;
    let mut current_path: Option<(usize, String)> = None;
    let mut current_method: Option<(usize, String, Vec<String>, Option<String>)> = None;

    let flush_method = |routes: &mut Vec<ParsedOpenApiRoute>,
                        cur_path: &Option<(usize, String)>,
                        cur_method: &mut Option<(usize, String, Vec<String>, Option<String>)>| {
        if let (Some((_, path)), Some((_, method, details, op_id))) = (cur_path, cur_method.take())
        {
            let method_upper = method.to_ascii_uppercase();
            let op_label = op_id
                .as_deref()
                .map_or_else(String::new, |id| format!(" op={id}"));
            let detail_sig = details.join(";");
            let signature = format!("openapi:{method_upper} {path}{op_label} spec=[{detail_sig}]");
            routes.push(ParsedOpenApiRoute {
                method: method_upper,
                path: path.clone(),
                norm_path: normalize_route_path(path),
                operation_id: op_id,
                signature,
                source_asset_id: asset.id.clone(),
                source_path: asset_path(asset).to_string(),
            });
        }
    };

    for raw_line in asset.body.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start().len();
        if !in_paths {
            if trimmed == "paths:" {
                in_paths = true;
                paths_indent = indent;
            }
            continue;
        }
        if indent <= paths_indent && !trimmed.starts_with('-') {
            flush_method(&mut routes, &current_path, &mut current_method);
            break;
        }
        if let Some((m_indent, _, ref mut details, ref mut op_id)) = current_method {
            if indent > m_indent {
                if let Some(rest) = trimmed.strip_prefix("operationId:") {
                    *op_id = Some(strip_yaml_quotes(rest));
                }
                details.push(trimmed.to_string());
                continue;
            }
            flush_method(&mut routes, &current_path, &mut current_method);
        }
        if let Some((p_indent, _)) = &current_path {
            if indent > *p_indent {
                if let Some(key) = trimmed.strip_suffix(':') {
                    let key_clean = strip_yaml_quotes(key).to_ascii_lowercase();
                    if HTTP_METHODS.contains(&key_clean.as_str()) {
                        current_method = Some((indent, key_clean, Vec::new(), None));
                        continue;
                    }
                }
            }
        }
        if let Some(key) = trimmed.strip_suffix(':') {
            let cleaned = strip_yaml_quotes(key);
            if cleaned.starts_with('/') {
                current_path = Some((indent, cleaned));
            }
        }
    }
    flush_method(&mut routes, &current_path, &mut current_method);
    routes
}

fn extract_quoted_string_at(code: &str, start: usize) -> Option<(String, usize)> {
    let bytes = code.as_bytes();
    let mut p = start;
    while p < bytes.len() && bytes[p].is_ascii_whitespace() {
        p += 1;
    }
    if p >= bytes.len() || !matches!(bytes[p], b'"' | b'\'' | b'`') {
        return None;
    }
    let quote = bytes[p];
    p += 1;
    let s_start = p;
    while p < bytes.len() {
        if bytes[p] == b'\\' {
            p += 1;
            if p < bytes.len() {
                p += code[p..].chars().next().map_or(1, char::len_utf8);
            }
            continue;
        }
        if bytes[p] == quote {
            return Some((code[s_start..p].to_string(), p + 1));
        }
        p += 1;
    }
    None
}

fn detect_fetch_method(after_url: &str) -> String {
    let window_end = after_url.floor_char_boundary(after_url.len().min(200));
    let slice = &after_url[..window_end];
    if let Some(idx) = slice.find("method") {
        let rest = &slice[idx + 6..];
        if let Some(colon) = rest.find(':') {
            if let Some((val, _)) = extract_quoted_string_at(rest, colon + 1) {
                let up = val.trim().to_ascii_uppercase();
                if HTTP_METHODS.contains(&up.to_ascii_lowercase().as_str()) {
                    return up;
                }
            }
        }
    }
    "GET".to_string()
}

const HTTP_METHOD_DOT_PATS: &[(&str, &[u8])] = &[
    ("GET", b".get("),
    ("POST", b".post("),
    ("PUT", b".put("),
    ("PATCH", b".patch("),
    ("DELETE", b".delete("),
    ("HEAD", b".head("),
    ("OPTIONS", b".options("),
];

const HTTP_CLIENT_PREFIXES: &[&[u8]] = &[
    b"axios",
    b"client",
    b"Client",
    b"api",
    b"http",
    b"requests",
    b"httpx",
];

const HTTP_ROUTER_PREFIXES: &[&[u8]] = &[b"app", b"router", b"Router", b"server"];

const HTTP_METHOD_ATTR_PATS: &[(&str, &[u8])] = &[
    ("GET", b"#[get("),
    ("POST", b"#[post("),
    ("PUT", b"#[put("),
    ("PATCH", b"#[patch("),
    ("DELETE", b"#[delete("),
    ("HEAD", b"#[head("),
    ("OPTIONS", b"#[options("),
];

const HTTP_METHOD_CALL_PATS: &[(&str, &str)] = &[
    ("GET", "get("),
    ("POST", "post("),
    ("PUT", "put("),
    ("PATCH", "patch("),
    ("DELETE", "delete("),
    ("HEAD", "head("),
    ("OPTIONS", "options("),
];

/// Extract HTTP client calls `(METHOD, normalized_path)` from source code.
pub fn extract_http_client_calls(code: &str) -> Vec<(String, String)> {
    if !code.contains('/') {
        return Vec::new();
    }
    let mut found = BTreeSet::new();
    let bytes = code.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        let b = bytes[i];
        if b == b'f' && bytes[i..].starts_with(b"fetch") {
            let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if prev_ok {
                let mut p = i + 5;
                while p < len && bytes[p].is_ascii_whitespace() {
                    p += 1;
                }
                if p < len && bytes[p] == b'(' {
                    if let Some((url, after)) = extract_quoted_string_at(code, p + 1) {
                        if url.contains('/') {
                            let method = detect_fetch_method(&code[after..]);
                            found.insert((method, normalize_route_path(&url)));
                        }
                    }
                }
            }
        } else if b == b'.' {
            for &(method_upper, pat) in HTTP_METHOD_DOT_PATS {
                if bytes[i..].starts_with(pat) {
                    let is_client = HTTP_CLIENT_PREFIXES
                        .iter()
                        .any(|prefix| bytes[..i].ends_with(prefix));
                    if is_client {
                        if let Some((url, _)) = extract_quoted_string_at(code, i + pat.len()) {
                            if url.contains('/') {
                                found.insert((method_upper.to_string(), normalize_route_path(&url)));
                            }
                        }
                    }
                    break;
                }
            }
        }
        i += 1;
    }
    found.into_iter().collect()
}

fn scan_http_route_handlers_in_str(text: &str, found: &mut BTreeSet<(String, String)>) {
    if !text.contains('/') {
        return;
    }
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        let b = bytes[i];
        if b == b'#' && i + 1 < len && bytes[i + 1] == b'[' {
            for &(method_upper, pat) in HTTP_METHOD_ATTR_PATS {
                if bytes[i..].starts_with(pat) {
                    if let Some((url, _)) = extract_quoted_string_at(text, i + pat.len()) {
                        if url.starts_with('/') {
                            found.insert((method_upper.to_string(), normalize_route_path(&url)));
                        }
                    }
                    break;
                }
            }
        } else if b == b'.' {
            if bytes[i..].starts_with(b".route(") {
                if let Some((url, after)) = extract_quoted_string_at(text, i + 7) {
                    if url.starts_with('/') {
                        let tail_end = text.floor_char_boundary(len.min(after + 48));
                        let tail = &text[after..tail_end];
                        for &(method_upper, call_pat) in HTTP_METHOD_CALL_PATS {
                            if tail.contains(call_pat) {
                                found.insert((method_upper.to_string(), normalize_route_path(&url)));
                            }
                        }
                    }
                }
            } else {
                for &(method_upper, pat) in HTTP_METHOD_DOT_PATS {
                    if bytes[i..].starts_with(pat) {
                        let is_router = HTTP_ROUTER_PREFIXES
                            .iter()
                            .any(|prefix| bytes[..i].ends_with(prefix));
                        if is_router {
                            if let Some((url, _)) = extract_quoted_string_at(text, i + pat.len()) {
                                if url.starts_with('/') {
                                    found.insert((
                                        method_upper.to_string(),
                                        normalize_route_path(&url),
                                    ));
                                }
                            }
                        }
                        break;
                    }
                }
            }
        }
        i += 1;
    }
}

/// Extract backend HTTP route handler annotations `(METHOD, normalized_path)` from parts.
pub fn extract_http_route_handlers_from_parts(
    leading_trivia: Option<&str>,
    body: &str,
) -> Vec<(String, String)> {
    let trivia_has_slash = leading_trivia.is_some_and(|t| t.contains('/'));
    let body_has_slash = body.contains('/');
    if !trivia_has_slash && !body_has_slash {
        return Vec::new();
    }
    let mut found = BTreeSet::new();
    if let Some(trivia) = leading_trivia {
        if trivia.contains(".route(") {
            let combined = format!("{trivia}\n{body}");
            scan_http_route_handlers_in_str(&combined, &mut found);
            return found.into_iter().collect();
        }
        if trivia_has_slash {
            scan_http_route_handlers_in_str(trivia, &mut found);
        }
    }
    if body_has_slash {
        scan_http_route_handlers_in_str(body, &mut found);
    }
    found.into_iter().collect()
}

/// Extract backend HTTP route handler annotations `(METHOD, normalized_path)`.
pub fn extract_http_route_handlers(node: &SemanticNode) -> Vec<(String, String)> {
    extract_http_route_handlers_from_parts(node.leading_trivia.as_deref(), &node.body)
}

/// Precompiled `OpenAPI` / REST route index for single-pass streaming consumer linking.
pub(crate) struct OpenApiContractIndex {
    routes_by_key: HashMap<(String, String), (NodeId, String, String)>,
    routes_by_op: HashMap<String, (NodeId, String, String)>,
}

impl OpenApiContractIndex {
    pub(crate) fn build(graph: &SemanticGraph) -> (Self, PolyglotResourceLinkResult) {
        let mut added_nodes = Vec::new();
        let mut added_edges = Vec::new();
        let mut routes_by_key: BTreeMap<(String, String), SemanticNode> = BTreeMap::new();
        let mut routes_by_op: BTreeMap<String, SemanticNode> = BTreeMap::new();

        for node in graph.nodes.values() {
            if !is_openapi_asset(node) {
                continue;
            }
            let parsed = if std::path::Path::new(asset_path(node))
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
            {
                parse_openapi_json(node)
            } else {
                parse_openapi_yaml(node)
            };
            for route in parsed {
                let route_id: NodeId = format!(
                    "http_route_{}_{}",
                    route.method.to_ascii_lowercase(),
                    sanitize_id_part(&route.norm_path)
                );
                let mut tags = vec![
                    "openapi_route".to_string(),
                    format!("schema_asset:{}", route.source_asset_id),
                ];
                if let Some(ref op_id) = route.operation_id {
                    tags.push(format!("operation_id:{op_id}"));
                }
                let route_node = SemanticNode {
                    id: route_id.clone(),
                    module: "__openapi__".into(),
                    kind: NodeKind::HttpRoute,
                    name: format!("{} {}", route.method, route.path),
                    language: "openapi".into(),
                    file_path: None,
                    directive: None,
                    order_rank: None,
                    leading_trivia: None,
                    previous_names: vec![],
                    exported: true,
                    is_default_export: false,
                    contract: Contract {
                        signature: route.signature.clone(),
                        behavior_tags: tags,
                        signature_spans: vec![],
                    },
                    body: format!(
                        "OpenAPI Route Contract ({})\n{}",
                        route.source_path, route.signature
                    ),
                    edges: vec![],
                    external_imports: ket_core::SharedExternalImports::empty(),
                    symbol_spans: vec![],
                    span_indexed: true,
                    assumptions: vec![],
                    blob_ref: None,
                    secret_metadata: None,
                    confidentiality: None,
                    source_layout: None,
                };
                added_nodes.push(route_node.clone());
                added_edges.push((
                    route.source_asset_id.clone(),
                    Edge {
                        to: route_id.into(),
                        kind: EdgeKind::Implements,
                    },
                ));
                if let Some(op_id) = route.operation_id {
                    routes_by_op.insert(op_id, route_node.clone());
                }
                routes_by_key.insert((route.method, route.norm_path), route_node);
            }
        }

        if routes_by_key.is_empty() {
            return (
                Self {
                    routes_by_key: HashMap::new(),
                    routes_by_op: HashMap::new(),
                },
                PolyglotResourceLinkResult::default(),
            );
        }

        let routes_by_key: HashMap<(String, String), (NodeId, String, String)> = routes_by_key
            .into_iter()
            .map(|(k, n)| {
                let h = hash_contract(&n.contract);
                let s = format_contract_summary(&n.contract);
                (k, (n.id, h, s))
            })
            .collect();
        let routes_by_op: HashMap<String, (NodeId, String, String)> = routes_by_op
            .into_iter()
            .map(|(k, n)| {
                let h = hash_contract(&n.contract);
                let s = format_contract_summary(&n.contract);
                (k, (n.id, h, s))
            })
            .collect();

        (
            Self {
                routes_by_key,
                routes_by_op,
            },
            PolyglotResourceLinkResult {
                added_nodes,
                added_edges,
                added_assumptions: Vec::new(),
            },
        )
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.routes_by_key.is_empty()
    }

    pub(crate) fn link_consumer_node(
        &self,
        node: &SemanticNode,
        local_edges: &mut Vec<(NodeId, Edge)>,
        local_assumptions: &mut Vec<(NodeId, Assumption)>,
    ) {
        if node.kind == NodeKind::Asset
            || node.kind.is_polyglot_resource()
            || node.kind.is_secret()
        {
            return;
        }
        let mut linked_targets = BTreeSet::new();
        for (method, norm_path) in extract_http_route_handlers(node) {
            if let Some((target_id, expected_contract_hash, expected_summary)) =
                self.routes_by_key.get(&(method, norm_path))
            {
                local_edges.push((
                    node.id.clone(),
                    Edge {
                        to: target_id.as_str().into(),
                        kind: EdgeKind::Implements,
                    },
                ));
                if linked_targets.insert(target_id.as_str()) {
                    local_assumptions.push((
                        node.id.clone(),
                        Assumption::Contract {
                            node_id: target_id.clone(),
                            expected_contract_hash: expected_contract_hash.clone(),
                            expected_summary: expected_summary.clone(),
                        },
                    ));
                }
            }
        }
        if let Some((target_id, expected_contract_hash, expected_summary)) =
            self.routes_by_op.get(&node.name)
        {
            if linked_targets.insert(target_id.as_str()) {
                local_edges.push((
                    node.id.clone(),
                    Edge {
                        to: target_id.as_str().into(),
                        kind: EdgeKind::Implements,
                    },
                ));
                local_assumptions.push((
                    node.id.clone(),
                    Assumption::Contract {
                        node_id: target_id.clone(),
                        expected_contract_hash: expected_contract_hash.clone(),
                        expected_summary: expected_summary.clone(),
                    },
                ));
            }
        }
        for (method, norm_path) in extract_http_client_calls(&node.body) {
            if let Some((target_id, expected_contract_hash, expected_summary)) =
                self.routes_by_key.get(&(method, norm_path))
            {
                local_edges.push((
                    node.id.clone(),
                    Edge {
                        to: target_id.as_str().into(),
                        kind: EdgeKind::UsesResource,
                    },
                ));
                if linked_targets.insert(target_id.as_str()) {
                    local_assumptions.push((
                        node.id.clone(),
                        Assumption::Contract {
                            node_id: target_id.clone(),
                            expected_contract_hash: expected_contract_hash.clone(),
                            expected_summary: expected_summary.clone(),
                        },
                    ));
                }
            }
        }
    }
}

/// Cross-language `OpenAPI` / REST contract linker.
pub fn link_openapi_contracts(graph: &SemanticGraph) -> PolyglotResourceLinkResult {
    let (index, mut res) = OpenApiContractIndex::build(graph);
    if index.is_empty() {
        return res;
    }
    let code_nodes: Vec<&SemanticNode> = graph
        .nodes
        .values()
        .filter(|node| {
            node.kind != NodeKind::Asset
                && !node.kind.is_polyglot_resource()
                && !node.kind.is_secret()
        })
        .collect();

    let process_chunk = |chunk: &[&SemanticNode]| -> LinkChunkOutput {
        let mut local_edges = Vec::new();
        let mut local_assumptions = Vec::new();
        for &node in chunk {
            index.link_consumer_node(node, &mut local_edges, &mut local_assumptions);
        }
        (local_edges, local_assumptions)
    };

    if code_nodes.len() >= 4_096 {
        let workers = std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(8)
            .min(code_nodes.len());
        let chunk_size = code_nodes.len().div_ceil(workers);
        let parts: Vec<_> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for chunk in code_nodes.chunks(chunk_size) {
                handles.push(scope.spawn(|| process_chunk(chunk)));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("openapi linker worker"))
                .collect()
        });
        for (le, la) in parts {
            res.added_edges.extend(le);
            res.added_assumptions.extend(la);
        }
    } else {
        let (le, la) = process_chunk(&code_nodes);
        res.added_edges.extend(le);
        res.added_assumptions.extend(la);
    }

    res
}

#[derive(Debug, Clone)]
struct ParsedSchemaTable {
    dialect: &'static str,
    table_name: String,
    columns: Vec<(String, String)>,
    source_asset_id: NodeId,
    source_path: String,
}

fn parse_prisma_schema(asset: &SemanticNode) -> Vec<ParsedSchemaTable> {
    let mut tables = Vec::new();
    let mut current: Option<(String, Vec<(String, String)>)> = None;

    for raw_line in asset.body.lines() {
        let line = raw_line.split("//").next().unwrap_or(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some((ref name, ref mut cols)) = current {
            if line.starts_with('}') {
                tables.push(ParsedSchemaTable {
                    dialect: "prisma",
                    table_name: name.clone(),
                    columns: cols.clone(),
                    source_asset_id: asset.id.clone(),
                    source_path: asset_path(asset).to_string(),
                });
                current = None;
                continue;
            }
            if line.starts_with("@@") {
                continue;
            }
            let mut parts = line.split_whitespace();
            if let (Some(field), Some(ty)) = (parts.next(), parts.next()) {
                let attrs: Vec<&str> = parts.collect();
                let full_ty = if attrs.is_empty() {
                    ty.to_string()
                } else {
                    format!("{ty} {}", attrs.join(" "))
                };
                cols.push((field.to_string(), full_ty));
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("model ") {
            if let Some(model_name) = rest.split_whitespace().next() {
                let clean = model_name.trim_end_matches('{').trim();
                if !clean.is_empty() {
                    current = Some((clean.to_string(), Vec::new()));
                }
            }
        }
    }
    tables
}

fn strip_sql_ident(raw: &str) -> String {
    raw.trim()
        .trim_matches(|c| matches!(c, '"' | '`' | '[' | ']' | '\''))
        .to_string()
}

fn parse_sql_schema(asset: &SemanticNode) -> Vec<ParsedSchemaTable> {
    let mut tables = Vec::new();
    let cleaned_lines: Vec<&str> = asset
        .body
        .lines()
        .map(|l| l.split("--").next().unwrap_or(l))
        .collect();
    let cleaned = cleaned_lines.join("\n");
    let lower = cleaned.to_ascii_lowercase();
    let mut cursor = 0usize;

    while let Some(rel) = lower[cursor..].find("create table") {
        let after_kw = cursor + rel + "create table".len();
        let rest_orig = &cleaned[after_kw..];
        let rest_low = &lower[after_kw..];
        let mut offset = 0usize;
        let trimmed = rest_low.trim_start();
        offset += rest_low.len() - trimmed.len();
        if let Some(after_if) = trimmed.strip_prefix("if not exists") {
            let ws = after_if.len() - after_if.trim_start().len();
            offset += "if not exists".len() + ws;
        }
        let Some(open_rel) = rest_orig[offset..].find('(') else {
            break;
        };
        let raw_table = rest_orig[offset..offset + open_rel].trim();
        let table_name = raw_table
            .rsplit('.')
            .next()
            .map_or_default(strip_sql_ident);
        let body_start = after_kw + offset + open_rel + 1;
        let bytes = cleaned.as_bytes();
        let mut depth = 1usize;
        let mut p = body_start;
        while p < bytes.len() && depth > 0 {
            if bytes[p] == b'(' {
                depth += 1;
            } else if bytes[p] == b')' {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            p += 1;
        }
        let body_slice = &cleaned[body_start..p];
        let mut columns = Vec::new();
        let mut part_start = 0usize;
        let mut paren = 0usize;
        for (idx, ch) in body_slice.char_indices() {
            match ch {
                '(' => paren += 1,
                ')' => paren = paren.saturating_sub(1),
                ',' if paren == 0 => {
                    let seg = body_slice[part_start..idx].trim();
                    push_sql_column(seg, &mut columns);
                    part_start = idx + 1;
                }
                _ => {}
            }
        }
        push_sql_column(body_slice[part_start..].trim(), &mut columns);
        if !table_name.is_empty() && !columns.is_empty() {
            tables.push(ParsedSchemaTable {
                dialect: "sql",
                table_name,
                columns,
                source_asset_id: asset.id.clone(),
                source_path: asset_path(asset).to_string(),
            });
        }
        cursor = (p + 1).min(cleaned.len());
    }
    tables
}

fn push_sql_column(segment: &str, out: &mut Vec<(String, String)>) {
    if segment.is_empty() {
        return;
    }
    let mut tokens = segment.split_whitespace();
    let Some(first) = tokens.next() else {
        return;
    };
    let upper = first.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "PRIMARY" | "FOREIGN" | "UNIQUE" | "CHECK" | "CONSTRAINT" | "INDEX" | "KEY"
    ) {
        return;
    }
    let col_name = strip_sql_ident(first);
    let col_type: Vec<&str> = tokens.collect();
    if !col_name.is_empty() && !col_type.is_empty() {
        out.push((col_name, col_type.join(" ")));
    }
}

fn contains_ident_token(haystack: &str, ident: &str) -> bool {
    if ident.is_empty() {
        return false;
    }
    let bytes = haystack.as_bytes();
    haystack.match_indices(ident).any(|(start, m)| {
        let end = start + m.len();
        let left_ok =
            start == 0 || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        let right_ok =
            end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        left_ok && right_ok
    })
}

fn code_references_table(code: &str, table_name: &str) -> bool {
    let lower_code = code.to_ascii_lowercase();
    let lower_table = table_name.to_ascii_lowercase();
    if lower_code.contains(&format!("prisma.{lower_table}."))
        || lower_code.contains(&format!("tx.{lower_table}."))
        || lower_code.contains(&format!("db.{lower_table}."))
    {
        return true;
    }
    for kw in ["from ", "join ", "into ", "update "] {
        for (idx, _) in lower_code.match_indices(kw) {
            let rest = lower_code[idx + kw.len()..].trim_start();
            let candidate = rest
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '"' || c == '`'))
                .next()
                .map_or_default(strip_sql_ident);
            if candidate == lower_table {
                return true;
            }
        }
    }
    false
}

/// Precompiled SQL/Prisma schema index for single-pass streaming consumer linking.
pub(crate) struct SqlPrismaContractIndex {
    tables: Vec<OwnedSqlTable>,
}

impl SqlPrismaContractIndex {
    pub(crate) fn build(graph: &SemanticGraph) -> (Self, PolyglotResourceLinkResult) {
        let mut added_nodes = Vec::new();
        let mut added_edges = Vec::new();
        let mut tables: Vec<(SemanticNode, Vec<(String, SemanticNode)>)> = Vec::new();

        for node in graph.nodes.values() {
            if node.kind != NodeKind::Asset {
                continue;
            }
            let ext = std::path::Path::new(asset_path(node))
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("");
            let parsed = if ext.eq_ignore_ascii_case("prisma") {
                parse_prisma_schema(node)
            } else if ext.eq_ignore_ascii_case("sql") {
                parse_sql_schema(node)
            } else {
                continue;
            };

            for tbl in parsed {
                let tbl_slug = sanitize_id_part(&tbl.table_name);
                let tbl_id = format!("db_table_{tbl_slug}");
                let col_sigs: Vec<String> = tbl
                    .columns
                    .iter()
                    .map(|(c, t)| format!("{c}:{t}"))
                    .collect();
                let tbl_sig = format!(
                    "{}::table {} ({})",
                    tbl.dialect,
                    tbl.table_name,
                    col_sigs.join(", ")
                );
                let table_node = SemanticNode {
                    id: tbl_id.clone(),
                    module: "__schema__".into(),
                    kind: NodeKind::DbTable,
                    name: tbl.table_name.clone(),
                    language: tbl.dialect.into(),
                    file_path: None,
                    directive: None,
                    order_rank: None,
                    leading_trivia: None,
                    previous_names: vec![],
                    exported: true,
                    is_default_export: false,
                    contract: Contract {
                        signature: tbl_sig.clone(),
                        behavior_tags: vec![
                            format!("{}_table", tbl.dialect),
                            format!("schema_asset:{}", tbl.source_asset_id),
                        ],
                        signature_spans: vec![],
                    },
                    body: format!("DB Table Contract ({})\n{tbl_sig}", tbl.source_path),
                    edges: vec![],
                    external_imports: ket_core::SharedExternalImports::empty(),
                    symbol_spans: vec![],
                    span_indexed: true,
                    assumptions: vec![],
                    blob_ref: None,
                    secret_metadata: None,
                    confidentiality: None,
                    source_layout: None,
                };
                added_nodes.push(table_node.clone());
                added_edges.push((
                    tbl.source_asset_id.clone(),
                    Edge {
                        to: tbl_id.as_str().into(),
                        kind: EdgeKind::Implements,
                    },
                ));

                let mut col_nodes = Vec::new();
                for (col_name, col_type) in &tbl.columns {
                    let col_id = format!("db_col_{tbl_slug}_{}", sanitize_id_part(col_name));
                    let col_sig = format!(
                        "{}::column {}.{col_name}: {col_type}",
                        tbl.dialect, tbl.table_name
                    );
                    let col_node = SemanticNode {
                        id: col_id.clone(),
                        module: "__schema__".into(),
                        kind: NodeKind::DbColumn,
                        name: format!("{}.{col_name}", tbl.table_name),
                        language: tbl.dialect.into(),
                        file_path: None,
                        directive: None,
                        order_rank: None,
                        leading_trivia: None,
                        previous_names: vec![],
                        exported: true,
                        is_default_export: false,
                        contract: Contract {
                            signature: col_sig.clone(),
                            behavior_tags: vec![
                                format!("{}_column", tbl.dialect),
                                format!("table:{tbl_id}"),
                                format!("schema_asset:{}", tbl.source_asset_id),
                            ],
                            signature_spans: vec![],
                        },
                        body: format!("DB Column Contract ({})\n{col_sig}", tbl.source_path),
                        edges: vec![Edge {
                            to: tbl_id.as_str().into(),
                            kind: EdgeKind::Reads,
                        }],
                        external_imports: ket_core::SharedExternalImports::empty(),
                        symbol_spans: vec![],
                        span_indexed: true,
                        assumptions: vec![],
                        blob_ref: None,
                        secret_metadata: None,
                        confidentiality: None,
                        source_layout: None,
                    };
                    added_nodes.push(col_node.clone());
                    added_edges.push((
                        tbl.source_asset_id.clone(),
                        Edge {
                            to: col_id.into(),
                            kind: EdgeKind::Implements,
                        },
                    ));
                    col_nodes.push((col_name.clone(), col_node));
                }
                tables.push((table_node, col_nodes));
            }
        }

        if tables.is_empty() {
            return (
                Self { tables: Vec::new() },
                PolyglotResourceLinkResult::default(),
            );
        }

        let prepared_tables: Vec<OwnedSqlTable> = tables
            .into_iter()
            .map(|(tbl_node, col_nodes)| {
                let lower_table = tbl_node.name.to_ascii_lowercase();
                let prisma_pat = format!("prisma.{lower_table}.");
                let tx_pat = format!("tx.{lower_table}.");
                let db_pat = format!("db.{lower_table}.");
                let hash = hash_contract(&tbl_node.contract);
                let summary = format_contract_summary(&tbl_node.contract);
                let cols = col_nodes
                    .into_iter()
                    .map(|(cname, cnode)| {
                        let ch = hash_contract(&cnode.contract);
                        let cs = format_contract_summary(&cnode.contract);
                        (cname, cnode.id, ch, cs)
                    })
                    .collect();
                OwnedSqlTable {
                    id: tbl_node.id,
                    lower_table,
                    prisma_pat,
                    tx_pat,
                    db_pat,
                    hash,
                    summary,
                    cols,
                }
            })
            .collect();

        (
            Self {
                tables: prepared_tables,
            },
            PolyglotResourceLinkResult {
                added_nodes,
                added_edges,
                added_assumptions: Vec::new(),
            },
        )
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.tables.is_empty()
    }

    pub(crate) fn link_consumer_node(
        &self,
        node: &SemanticNode,
        added_edges: &mut Vec<(NodeId, Edge)>,
        added_assumptions: &mut Vec<(NodeId, Assumption)>,
    ) {
        if node.kind == NodeKind::Asset
            || node.kind.is_polyglot_resource()
            || node.kind.is_secret()
        {
            return;
        }
        let lower_code = node.body.to_ascii_lowercase();
        let has_sql_kw = lower_code.contains("from ")
            || lower_code.contains("join ")
            || lower_code.contains("into ")
            || lower_code.contains("update ");
        let has_orm = lower_code.contains("prisma.")
            || lower_code.contains("tx.")
            || lower_code.contains("db.");
        if !has_sql_kw && !has_orm {
            return;
        }
        let sql_targets: BTreeSet<String> = if has_sql_kw {
            let mut set = BTreeSet::new();
            for kw in ["from ", "join ", "into ", "update "] {
                for (idx, _) in lower_code.match_indices(kw) {
                    let rest = lower_code[idx + kw.len()..].trim_start();
                    let candidate = rest
                        .split(|c: char| {
                            !(c.is_ascii_alphanumeric() || c == '_' || c == '"' || c == '`')
                        })
                        .next()
                        .map_or_default(strip_sql_ident);
                    if !candidate.is_empty() {
                        set.insert(candidate);
                    }
                }
            }
            set
        } else {
            BTreeSet::new()
        };

        for tbl in &self.tables {
            let matched = (has_orm
                && (lower_code.contains(tbl.prisma_pat.as_str())
                    || lower_code.contains(tbl.tx_pat.as_str())
                    || lower_code.contains(tbl.db_pat.as_str())))
                || (has_sql_kw && sql_targets.contains(tbl.lower_table.as_str()));
            if !matched {
                continue;
            }
            added_edges.push((
                node.id.clone(),
                Edge {
                    to: tbl.id.as_str().into(),
                    kind: EdgeKind::UsesResource,
                },
            ));
            added_assumptions.push((
                node.id.clone(),
                Assumption::Contract {
                    node_id: tbl.id.clone(),
                    expected_contract_hash: tbl.hash.clone(),
                    expected_summary: tbl.summary.clone(),
                },
            ));
            for (col_name, col_id, col_hash, col_summary) in &tbl.cols {
                if contains_ident_token(&node.body, col_name) {
                    added_edges.push((
                        node.id.clone(),
                        Edge {
                            to: col_id.as_str().into(),
                            kind: EdgeKind::UsesResource,
                        },
                    ));
                    added_assumptions.push((
                        node.id.clone(),
                        Assumption::Contract {
                            node_id: col_id.clone(),
                            expected_contract_hash: col_hash.clone(),
                            expected_summary: col_summary.clone(),
                        },
                    ));
                }
            }
        }
    }
}

/// Cross-language SQL & Prisma schema contract linker.
pub fn link_sql_prisma_contracts(graph: &SemanticGraph) -> PolyglotResourceLinkResult {
    let (index, mut res) = SqlPrismaContractIndex::build(graph);
    if index.is_empty() {
        return res;
    }
    for node in graph.nodes.values() {
        index.link_consumer_node(node, &mut res.added_edges, &mut res.added_assumptions);
    }
    res
}

#[derive(Debug, Clone)]
struct ParsedGraphQlItem {
    is_operation: bool,
    root_or_kind: String,
    name: String,
    signature: String,
    source_asset_id: NodeId,
    source_path: String,
}

fn parse_graphql_schema(asset: &SemanticNode) -> Vec<ParsedGraphQlItem> {
    let mut items = Vec::new();
    let mut current: Option<(String, String, Vec<String>)> = None;

    for raw_line in asset.body.lines() {
        let line = raw_line.split('#').next().unwrap_or(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some((ref decl_kind, ref type_name, ref mut fields)) = current {
            if line.starts_with('}') {
                if matches!(type_name.as_str(), "Query" | "Mutation" | "Subscription")
                    && decl_kind == "type"
                {
                    for f in fields.iter() {
                        let op_name = f
                            .split(['(', ':'])
                            .next()
                            .unwrap_or("")
                            .trim()
                            .to_string();
                        if !op_name.is_empty() {
                            items.push(ParsedGraphQlItem {
                                is_operation: true,
                                root_or_kind: type_name.clone(),
                                name: op_name,
                                signature: format!("graphql::{type_name}.{f}"),
                                source_asset_id: asset.id.clone(),
                                source_path: asset_path(asset).to_string(),
                            });
                        }
                    }
                } else {
                    items.push(ParsedGraphQlItem {
                        is_operation: false,
                        root_or_kind: decl_kind.clone(),
                        name: type_name.clone(),
                        signature: format!(
                            "graphql::{decl_kind} {type_name} {{ {} }}",
                            fields.join("; ")
                        ),
                        source_asset_id: asset.id.clone(),
                        source_path: asset_path(asset).to_string(),
                    });
                }
                current = None;
                continue;
            }
            fields.push(line.to_string());
            continue;
        }

        for kw in ["type ", "input ", "enum ", "interface "] {
            if let Some(rest) = line.strip_prefix(kw) {
                if let Some(name) = rest.split_whitespace().next() {
                    let clean = name.trim_end_matches('{').trim();
                    if !clean.is_empty() {
                        current = Some((kw.trim().to_string(), clean.to_string(), Vec::new()));
                    }
                }
                break;
            }
        }
    }
    items
}

fn code_has_graphql_usage(code: &str) -> bool {
    code.contains("gql`")
        || code.contains("graphql(")
        || code.contains("useQuery")
        || code.contains("useMutation")
        || code.contains("query ")
        || code.contains("mutation ")
        || code.contains("subscription ")
}

/// Precompiled GraphQL schema index for single-pass streaming consumer linking.
pub(crate) struct GraphQlContractIndex {
    op_entries: Vec<(String, NodeId, String, String)>,
    type_entries: Vec<(String, NodeId, String, String)>,
    op_by_name: HashMap<String, usize>,
    op_by_ident: HashMap<String, usize>,
    op_fallback: Vec<usize>,
    type_by_ident: HashMap<String, usize>,
    type_fallback: Vec<usize>,
}

impl GraphQlContractIndex {
    pub(crate) fn build(graph: &SemanticGraph) -> (Self, PolyglotResourceLinkResult) {
        let mut added_nodes = Vec::new();
        let mut added_edges = Vec::new();
        let mut operations: BTreeMap<String, SemanticNode> = BTreeMap::new();
        let mut gql_types: BTreeMap<String, SemanticNode> = BTreeMap::new();

        for node in graph.nodes.values() {
            if node.kind != NodeKind::Asset {
                continue;
            }
            let is_gql = std::path::Path::new(asset_path(node))
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("graphql") || e.eq_ignore_ascii_case("gql"));
            if !is_gql {
                continue;
            }
            for item in parse_graphql_schema(node) {
                let (id, kind, display_name, tag) = if item.is_operation {
                    (
                        format!(
                            "gql_op_{}_{}",
                            sanitize_id_part(&item.root_or_kind),
                            sanitize_id_part(&item.name)
                        ),
                        NodeKind::GraphQlOperation,
                        format!("{}.{}", item.root_or_kind, item.name),
                        "graphql_operation",
                    )
                } else {
                    (
                        format!("gql_type_{}", sanitize_id_part(&item.name)),
                        NodeKind::GraphQlType,
                        item.name.clone(),
                        "graphql_type",
                    )
                };
                let res_node = SemanticNode {
                    id: id.clone(),
                    module: "__graphql__".into(),
                    kind,
                    name: display_name,
                    language: "graphql".into(),
                    file_path: None,
                    directive: None,
                    order_rank: None,
                    leading_trivia: None,
                    previous_names: vec![],
                    exported: true,
                    is_default_export: false,
                    contract: Contract {
                        signature: item.signature.clone(),
                        behavior_tags: vec![
                            tag.to_string(),
                            format!("schema_asset:{}", item.source_asset_id),
                        ],
                        signature_spans: vec![],
                    },
                    body: format!("GraphQL Contract ({})\n{}", item.source_path, item.signature),
                    edges: vec![],
                    external_imports: ket_core::SharedExternalImports::empty(),
                    symbol_spans: vec![],
                    span_indexed: true,
                    assumptions: vec![],
                    blob_ref: None,
                    secret_metadata: None,
                    confidentiality: None,
                    source_layout: None,
                };
                added_nodes.push(res_node.clone());
                added_edges.push((
                    item.source_asset_id.clone(),
                    Edge {
                        to: id.into(),
                        kind: EdgeKind::Implements,
                    },
                ));
                if item.is_operation {
                    operations.insert(item.name, res_node);
                } else {
                    gql_types.insert(item.name, res_node);
                }
            }
        }

        if operations.is_empty() && gql_types.is_empty() {
            return (
                Self {
                    op_entries: Vec::new(),
                    type_entries: Vec::new(),
                    op_by_name: HashMap::new(),
                    op_by_ident: HashMap::new(),
                    op_fallback: Vec::new(),
                    type_by_ident: HashMap::new(),
                    type_fallback: Vec::new(),
                },
                PolyglotResourceLinkResult::default(),
            );
        }

        let is_ascii_ident = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        };

        let op_entries: Vec<(String, NodeId, String, String)> = operations
            .into_iter()
            .map(|(name, node)| {
                let h = hash_contract(&node.contract);
                let s = format_contract_summary(&node.contract);
                (name, node.id, h, s)
            })
            .collect();
        let type_entries: Vec<(String, NodeId, String, String)> = gql_types
            .into_iter()
            .map(|(name, node)| {
                let h = hash_contract(&node.contract);
                let s = format_contract_summary(&node.contract);
                (name, node.id, h, s)
            })
            .collect();

        let mut op_by_name: HashMap<String, usize> = HashMap::with_capacity(op_entries.len());
        let mut op_by_ident: HashMap<String, usize> = HashMap::with_capacity(op_entries.len());
        let mut op_fallback: Vec<usize> = Vec::new();
        for (idx, (name, _, _, _)) in op_entries.iter().enumerate() {
            op_by_name.insert(name.clone(), idx);
            if is_ascii_ident(name) {
                op_by_ident.insert(name.clone(), idx);
            } else {
                op_fallback.push(idx);
            }
        }

        let mut type_by_ident: HashMap<String, usize> = HashMap::with_capacity(type_entries.len());
        let mut type_fallback: Vec<usize> = Vec::new();
        for (idx, (name, _, _, _)) in type_entries.iter().enumerate() {
            if is_ascii_ident(name) {
                type_by_ident.insert(name.clone(), idx);
            } else {
                type_fallback.push(idx);
            }
        }

        (
            Self {
                op_entries,
                type_entries,
                op_by_name,
                op_by_ident,
                op_fallback,
                type_by_ident,
                type_fallback,
            },
            PolyglotResourceLinkResult {
                added_nodes,
                added_edges,
                added_assumptions: Vec::new(),
            },
        )
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.op_entries.is_empty() && self.type_entries.is_empty()
    }

    pub(crate) fn link_consumer_node(
        &self,
        node: &SemanticNode,
        matched_ops: &mut Vec<usize>,
        matched_types: &mut Vec<usize>,
        local_edges: &mut Vec<(NodeId, Edge)>,
        local_assumptions: &mut Vec<(NodeId, Assumption)>,
    ) {
        if node.kind == NodeKind::Asset
            || node.kind.is_polyglot_resource()
            || node.kind.is_secret()
        {
            return;
        }
        let mut linked: BTreeSet<&str> = BTreeSet::new();
        if let Some(&idx) = self.op_by_name.get(&node.name) {
            let (_, ref op_id, ref expected_contract_hash, ref expected_summary) =
                self.op_entries[idx];
            if linked.insert(op_id.as_str()) {
                local_edges.push((
                    node.id.clone(),
                    Edge {
                        to: op_id.as_str().into(),
                        kind: EdgeKind::Implements,
                    },
                ));
                local_assumptions.push((
                    node.id.clone(),
                    Assumption::Contract {
                        node_id: op_id.clone(),
                        expected_contract_hash: expected_contract_hash.clone(),
                        expected_summary: expected_summary.clone(),
                    },
                ));
            }
        }
        if code_has_graphql_usage(&node.body) {
            matched_ops.clear();
            matched_types.clear();
            let bytes = node.body.as_bytes();
            let len = bytes.len();
            let mut i = 0usize;
            while i < len {
                if bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' {
                    let start = i;
                    i += 1;
                    while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                        i += 1;
                    }
                    let tok = &node.body[start..i];
                    if let Some(&idx) = self.op_by_ident.get(tok) {
                        matched_ops.push(idx);
                    }
                    if let Some(&idx) = self.type_by_ident.get(tok) {
                        matched_types.push(idx);
                    }
                } else {
                    i += 1;
                }
            }
            for &idx in &self.op_fallback {
                if contains_ident_token(&node.body, &self.op_entries[idx].0) {
                    matched_ops.push(idx);
                }
            }
            for &idx in &self.type_fallback {
                if contains_ident_token(&node.body, &self.type_entries[idx].0) {
                    matched_types.push(idx);
                }
            }
            if matched_ops.len() > 1 {
                matched_ops.sort_unstable();
                matched_ops.dedup();
            }
            if matched_types.len() > 1 {
                matched_types.sort_unstable();
                matched_types.dedup();
            }
            for &idx in matched_ops.iter() {
                let (_, ref op_id, ref expected_contract_hash, ref expected_summary) =
                    self.op_entries[idx];
                if linked.insert(op_id.as_str()) {
                    local_edges.push((
                        node.id.clone(),
                        Edge {
                            to: op_id.as_str().into(),
                            kind: EdgeKind::UsesResource,
                        },
                    ));
                    local_assumptions.push((
                        node.id.clone(),
                        Assumption::Contract {
                            node_id: op_id.clone(),
                            expected_contract_hash: expected_contract_hash.clone(),
                            expected_summary: expected_summary.clone(),
                        },
                    ));
                }
            }
            for &idx in matched_types.iter() {
                let (_, ref type_id, ref expected_contract_hash, ref expected_summary) =
                    self.type_entries[idx];
                if linked.insert(type_id.as_str()) {
                    local_edges.push((
                        node.id.clone(),
                        Edge {
                            to: type_id.as_str().into(),
                            kind: EdgeKind::UsesResource,
                        },
                    ));
                    local_assumptions.push((
                        node.id.clone(),
                        Assumption::Contract {
                            node_id: type_id.clone(),
                            expected_contract_hash: expected_contract_hash.clone(),
                            expected_summary: expected_summary.clone(),
                        },
                    ));
                }
            }
        }
    }
}

/// Cross-language GraphQL schema contract linker.
pub fn link_graphql_contracts(graph: &SemanticGraph) -> PolyglotResourceLinkResult {
    let (index, mut res) = GraphQlContractIndex::build(graph);
    if index.is_empty() {
        return res;
    }

    let code_nodes: Vec<&SemanticNode> = graph
        .nodes
        .values()
        .filter(|node| {
            node.kind != NodeKind::Asset
                && !node.kind.is_polyglot_resource()
                && !node.kind.is_secret()
        })
        .collect();

    let process_chunk = |chunk: &[&SemanticNode]| -> LinkChunkOutput {
        let mut local_edges = Vec::new();
        let mut local_assumptions = Vec::new();
        let mut matched_ops: Vec<usize> = Vec::new();
        let mut matched_types: Vec<usize> = Vec::new();
        for &node in chunk {
            index.link_consumer_node(
                node,
                &mut matched_ops,
                &mut matched_types,
                &mut local_edges,
                &mut local_assumptions,
            );
        }
        (local_edges, local_assumptions)
    };

    if code_nodes.len() >= 4_096 {
        let workers = std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(8)
            .min(code_nodes.len());
        let chunk_size = code_nodes.len().div_ceil(workers);
        let parts: Vec<_> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for chunk in code_nodes.chunks(chunk_size) {
                handles.push(scope.spawn(|| process_chunk(chunk)));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("graphql linker worker"))
                .collect()
        });
        for (le, la) in parts {
            res.added_edges.extend(le);
            res.added_assumptions.extend(la);
        }
    } else {
        let (le, la) = process_chunk(&code_nodes);
        res.added_edges.extend(le);
        res.added_assumptions.extend(la);
    }

    res
}

/// Bind outgoing polyglot contract edges and [`Assumption::Contract`] pins for an edited code
/// symbol against existing `HttpRoute`, `DbTable`, `DbColumn`, `GraphQlOperation`, and
/// `GraphQlType` nodes in `graph`.
pub fn bind_polyglot_resource_refs(
    graph: &SemanticGraph,
    node_name: &str,
    body: &str,
    leading_trivia: Option<&str>,
) -> (Vec<Edge>, Vec<Assumption>, Vec<BoundSymbol>) {
    let mut routes_by_key: BTreeMap<(String, String), &SemanticNode> = BTreeMap::new();
    let mut routes_by_op: BTreeMap<&str, &SemanticNode> = BTreeMap::new();
    let mut db_tables: BTreeMap<&str, &SemanticNode> = BTreeMap::new();
    let mut db_cols_by_table: BTreeMap<&str, Vec<(&str, &SemanticNode)>> = BTreeMap::new();
    let mut gql_ops: BTreeMap<&str, &SemanticNode> = BTreeMap::new();
    let mut gql_types: BTreeMap<&str, &SemanticNode> = BTreeMap::new();

    for node in graph.polyglot_resource_nodes() {
        match node.kind {
            NodeKind::HttpRoute => {
                if let Some((method, raw_path)) = node.name.split_once(' ') {
                    routes_by_key.insert(
                        (
                            method.trim().to_ascii_uppercase(),
                            normalize_route_path(raw_path),
                        ),
                        node,
                    );
                }
                for tag in &node.contract.behavior_tags {
                    if let Some(op_id) = tag.strip_prefix("operation_id:") {
                        routes_by_op.insert(op_id, node);
                    }
                }
            }
            NodeKind::DbTable => {
                db_tables.insert(node.id.as_str(), node);
            }
            NodeKind::DbColumn => {
                let col_name = node
                    .name
                    .split_once('.')
                    .map_or(node.name.as_str(), |(_, col)| col);
                for tag in &node.contract.behavior_tags {
                    if let Some(tbl_id) = tag.strip_prefix("table:") {
                        db_cols_by_table
                            .entry(tbl_id)
                            .or_default()
                            .push((col_name, node));
                    }
                }
            }
            NodeKind::GraphQlOperation => {
                let op_name = node
                    .name
                    .split_once('.')
                    .map_or(node.name.as_str(), |(_, op)| op);
                gql_ops.insert(op_name, node);
            }
            NodeKind::GraphQlType => {
                gql_types.insert(node.name.as_str(), node);
            }
            _ => {}
        }
    }

    if routes_by_key.is_empty()
        && routes_by_op.is_empty()
        && db_tables.is_empty()
        && gql_ops.is_empty()
        && gql_types.is_empty()
    {
        return (Vec::new(), Vec::new(), Vec::new());
    }

    let mut edges: Vec<Edge> = Vec::new();
    let mut assumes: Vec<Assumption> = Vec::new();
    let mut bound: Vec<BoundSymbol> = Vec::new();
    let mut seen_assumes: BTreeSet<NodeId> = BTreeSet::new();

    let mut push_ref = |identifier: String, target: &SemanticNode, kind: EdgeKind| {
        if !edges.iter().any(|e| e.to == target.id && e.kind == kind) {
            edges.push(Edge {
                to: target.id.as_str().into(),
                kind: kind.clone(),
            });
            bound.push(BoundSymbol {
                identifier,
                resolved_node_id: target.id.clone(),
                resolved_module: target.module.as_str().to_owned(),
                edge_kind: kind,
            });
        }
        if seen_assumes.insert(target.id.clone()) {
            if let Ok(a) = graph.assume_contract(&target.id) {
                assumes.push(a);
            }
        }
    };

    if !routes_by_key.is_empty() || !routes_by_op.is_empty() {
        for (method, norm_path) in extract_http_route_handlers_from_parts(leading_trivia, body) {
            if let Some(target) = routes_by_key.get(&(method.clone(), norm_path.clone())) {
                push_ref(
                    format!("{method} {norm_path}"),
                    target,
                    EdgeKind::Implements,
                );
            }
        }
        if let Some(target) = routes_by_op.get(node_name) {
            push_ref(node_name.to_owned(), target, EdgeKind::Implements);
        }
        for (method, norm_path) in extract_http_client_calls(body) {
            if let Some(target) = routes_by_key.get(&(method.clone(), norm_path.clone())) {
                push_ref(
                    format!("{method} {norm_path}"),
                    target,
                    EdgeKind::UsesResource,
                );
            }
        }
    }

    if !db_tables.is_empty() {
        for (tbl_id, tbl_node) in &db_tables {
            if !code_references_table(body, &tbl_node.name) {
                continue;
            }
            push_ref(tbl_node.name.clone(), tbl_node, EdgeKind::UsesResource);
            if let Some(cols) = db_cols_by_table.get(tbl_id) {
                for (col_name, col_node) in cols {
                    if contains_ident_token(body, col_name) {
                        push_ref(col_node.name.clone(), col_node, EdgeKind::UsesResource);
                    }
                }
            }
        }
    }

    if !gql_ops.is_empty() || !gql_types.is_empty() {
        if let Some(op_node) = gql_ops.get(node_name) {
            push_ref(op_node.name.clone(), op_node, EdgeKind::Implements);
        }
        if code_has_graphql_usage(body) {
            for (op_name, op_node) in &gql_ops {
                if contains_ident_token(body, op_name) {
                    push_ref(op_node.name.clone(), op_node, EdgeKind::UsesResource);
                }
            }
            for (type_name, type_node) in &gql_types {
                if contains_ident_token(body, type_name) {
                    push_ref(type_node.name.clone(), type_node, EdgeKind::UsesResource);
                }
            }
        }
    }

    (edges, assumes, bound)
}
