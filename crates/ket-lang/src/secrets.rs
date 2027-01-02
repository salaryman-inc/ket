//! Live code <-> `.env` contract linking, client-bundle/integration validation,
//! safe schema-only `.env` projection, and deterministic Loop-1 secret-scanner witness.

use crate::registry::PolyglotResourceLinkResult;
use ket_core::{
    format_contract_summary, hash_contract, validate_env_key_name, validate_scope_id, Assumption,
    Contract, Edge, EdgeKind, NodeId, NodeKind, SecretMetadata, SecretValueKind, SemanticGraph,
    SemanticNode, WitnessResult,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Built-in Vite `import.meta.env` compile-time constants that do not require `.env` declarations.
const VITE_BUILTIN_ENV_KEYS: &[&str] = &["MODE", "DEV", "PROD", "SSR", "BASE_URL"];

/// Witness ID emitted by the deterministic Loop-1 secret scanner.
pub const SECRET_SCANNER_WITNESS_ID: &str = "ket:secret-scanner";

/// Witness ID emitted by the live code <-> `.env` contract validator.
pub const ENV_CONTRACT_WITNESS_ID: &str = "ket:env-contracts";

/// Reference to an environment variable extracted from source code.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvVarReference {
    pub key: String,
    pub expression: String,
    pub via_import_meta: bool,
}

/// Classification of an environment/secret contract violation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvContractViolationKind {
    UndeclaredKey,
    ClientBundleSecretRead,
    MissingTargetTrackValue,
    InvalidSecretSchema,
}

/// Structured violation reported by [`validate_env_contracts`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvContractViolation {
    pub kind: EnvContractViolationKind,
    pub node_id: NodeId,
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_track: Option<String>,
    pub message: String,
}

/// Plaintext secret leak finding detected by the Loop-1 secret scanner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretLeakFinding {
    pub node_id: NodeId,
    pub rule: String,
    pub redacted_preview: String,
    pub message: String,
}

#[derive(Debug, Clone)]
struct DeclaredEnvContract {
    node_id: NodeId,
    key_name: String,
    value_kind: SecretValueKind,
    scope_id: String,
    required_envs: Vec<String>,
    default_value: Option<String>,
    client_exposed: bool,
    contract: Contract,
    is_secret_node: bool,
    encrypted_envs: BTreeSet<String>,
    encrypted_scopes: BTreeSet<String>,
}

/// Declarative track context for `.env` / `SecretNode` contract verification.
#[derive(Debug, Clone, Default)]
pub struct TrackSecretCheckContext<'a> {
    pub target_track: Option<&'a str>,
    pub enforce_referenced_secrets: bool,
    pub secret_scope: Option<&'a str>,
    pub secret_scope_disabled: bool,
}

fn asset_path(node: &SemanticNode) -> &str {
    node.file_path.as_deref().unwrap_or(&node.name)
}

/// Returns `true` when an asset represents a `.env`, `.env.example`, or `.env.*` contract file.
pub fn is_env_asset(node: &SemanticNode) -> bool {
    if node.kind != NodeKind::Asset {
        return false;
    }
    let path = asset_path(node);
    let file_name = path.rsplit('/').next().unwrap_or(path);
    file_name == ".env" || file_name.starts_with(".env.")
}

fn is_public_env_prefix(key: &str) -> bool {
    key.starts_with("NEXT_PUBLIC_")
        || key.starts_with("PUBLIC_")
        || key.starts_with("VITE_")
        || key.starts_with("SVELTE_PUBLIC_")
}

fn looks_like_secret_key_name(key: &str) -> bool {
    if is_public_env_prefix(key) {
        return false;
    }
    let upper = key.to_ascii_uppercase();
    [
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "PRIVATE",
        "API_KEY",
        "ACCESS_KEY",
        "CREDENTIAL",
        "SIGNING_KEY",
        "AUTH_KEY",
        "CLIENT_KEY",
    ]
    .iter()
    .any(|needle| upper.contains(needle))
}

fn parse_inline_annotations(comment: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for token in comment.split_whitespace() {
        let cleaned = token.trim_matches(|c| matches!(c, '(' | ')' | ',' | ';'));
        if let Some((k, v)) = cleaned.split_once('=') {
            if !k.is_empty() && !v.is_empty() {
                map.insert(k.to_ascii_lowercase(), v.to_string());
            }
        }
    }
    map
}

fn parse_env_asset_entries(asset: &SemanticNode) -> Vec<SecretMetadata> {
    let mut out = Vec::new();
    let mut pending_ann: BTreeMap<String, String> = BTreeMap::new();

    for raw_line in asset.body.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            pending_ann.clear();
            continue;
        }
        if let Some(comment) = trimmed.strip_prefix('#') {
            let parsed = parse_inline_annotations(comment);
            if !parsed.is_empty() {
                pending_ann.extend(parsed);
            }
            continue;
        }
        let line = trimmed.strip_prefix("export ").map_or(trimmed, str::trim_start);
        let Some((raw_key, raw_rhs)) = line.split_once('=') else {
            pending_ann.clear();
            continue;
        };
        let key_name = raw_key.trim();
        if validate_env_key_name(key_name).is_err() {
            pending_ann.clear();
            continue;
        }
        let (val_part, inline_comment) = split_env_value_and_comment(raw_rhs);
        let mut ann = std::mem::take(&mut pending_ann);
        if let Some(c) = inline_comment {
            ann.extend(parse_inline_annotations(c));
        }

        let unquoted = strip_env_quotes(val_part.trim());
        let redacted_scope = unquoted
            .strip_prefix("<REDACTED:")
            .and_then(|rest| rest.strip_suffix('>'))
            .map(str::to_string);

        let value_kind = ann
            .get("type")
            .and_then(|t| SecretValueKind::parse_kind(t).ok())
            .unwrap_or_else(|| {
                if redacted_scope.is_some() || looks_like_secret_key_name(key_name) {
                    SecretValueKind::Secret
                } else {
                    SecretValueKind::String
                }
            });

        let scope_id = ann
            .get("scope")
            .cloned()
            .or(redacted_scope)
            .filter(|s| validate_scope_id(s).is_ok())
            .unwrap_or_else(|| "secrets/dev".to_string());

        let required_envs = ann.get("required").map_or_default(|r| {
            r.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        });

        let rotation_ttl_secs = ann
            .get("ttl")
            .and_then(|t| t.trim_end_matches('s').parse::<u64>().ok());

        let client_exposed = if value_kind == SecretValueKind::Secret {
            false
        } else {
            ann.get("client")
                .map_or_else(
                    || is_public_env_prefix(key_name),
                    |c| matches!(c.to_ascii_lowercase().as_str(), "true" | "1" | "yes"),
                )
        };

        let default_value = if value_kind == SecretValueKind::Secret
            || unquoted.is_empty()
            || unquoted.starts_with("<REDACTED:")
        {
            None
        } else {
            Some(unquoted)
        };

        out.push(SecretMetadata {
            key_name: key_name.to_string(),
            value_kind,
            scope_id,
            required_envs,
            rotation_ttl_secs,
            default_value,
            client_exposed,
            description: None,
            encrypted_values: BTreeMap::new(),
        });
    }
    out
}

fn split_env_value_and_comment(rhs: &str) -> (&str, Option<&str>) {
    let trimmed = rhs.trim_start();
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() {
        return ("", None);
    }
    if bytes[0] == b'"' || bytes[0] == b'\'' {
        let q = bytes[0];
        let mut i = 1;
        while i < bytes.len() {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == q {
                let val = &trimmed[..=i];
                let rest = trimmed[i + 1..].trim_start();
                let comment = rest.strip_prefix('#');
                return (val, comment);
            }
            i += 1;
        }
        return (trimmed, None);
    }
    if let Some(idx) = trimmed.find(" #") {
        (&trimmed[..idx], Some(&trimmed[idx + 2..]))
    } else if let Some(rest) = trimmed.strip_prefix('#') {
        ("", Some(rest))
    } else {
        (trimmed, None)
    }
}

fn strip_env_quotes(raw: &str) -> String {
    if (raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2)
        || (raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2)
    {
        raw[1..raw.len() - 1].to_string()
    } else {
        raw.to_string()
    }
}

const fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn extract_quoted_env_key(code: &str, start: usize) -> Option<String> {
    let bytes = code.as_bytes();
    let mut p = start;
    while p < bytes.len() && bytes[p].is_ascii_whitespace() {
        p += 1;
    }
    if p >= bytes.len() || !matches!(bytes[p], b'"' | b'\'') {
        return None;
    }
    let quote = bytes[p];
    p += 1;
    let key_start = p;
    while p < bytes.len() && bytes[p] != quote {
        if bytes[p] == b'\\' {
            return None;
        }
        p += 1;
    }
    if p >= bytes.len() {
        return None;
    }
    let candidate = &code[key_start..p];
    if validate_env_key_name(candidate).is_ok() {
        Some(candidate.to_string())
    } else {
        None
    }
}

fn extract_dot_or_bracket_env_refs(
    code: &str,
    prefix: &str,
    via_import_meta: bool,
    out: &mut BTreeSet<EnvVarReference>,
) {
    let bytes = code.as_bytes();
    for (idx, _) in code.match_indices(prefix) {
        let prev_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
        if !prev_ok {
            continue;
        }
        let after = idx + prefix.len();
        if after >= bytes.len() {
            continue;
        }
        if bytes[after] == b'.' {
            let id_start = after + 1;
            let mut id_end = id_start;
            while id_end < bytes.len() && is_ident_byte(bytes[id_end]) {
                id_end += 1;
            }
            let key = &code[id_start..id_end];
            if validate_env_key_name(key).is_ok() {
                out.insert(EnvVarReference {
                    key: key.to_string(),
                    expression: format!("{prefix}.{key}"),
                    via_import_meta,
                });
            }
        } else if bytes[after] == b'[' {
            if let Some(key) = extract_quoted_env_key(code, after + 1) {
                out.insert(EnvVarReference {
                    expression: format!("{prefix}[\"{key}\"]"),
                    key,
                    via_import_meta,
                });
            }
        }
    }
}

fn extract_js_destructured_env_refs(
    code: &str,
    source_obj: &str,
    via_import_meta: bool,
    out: &mut BTreeSet<EnvVarReference>,
) {
    for line in code.lines() {
        let trimmed = line.trim();
        let Some(eq_idx) = trimmed.find('=') else {
            continue;
        };
        let rhs = trimmed[eq_idx + 1..].trim();
        let rhs_matches = rhs.starts_with(source_obj)
            && rhs.as_bytes()[source_obj.len()..]
                .first()
                .is_none_or(|b| !is_ident_byte(*b) && *b != b'.' && *b != b'[');
        if !rhs_matches {
            continue;
        }
        let lhs = trimmed[..eq_idx].trim();
        let Some(open) = lhs.find('{') else {
            continue;
        };
        let Some(close) = lhs[open + 1..].find('}') else {
            continue;
        };
        let inside = &lhs[open + 1..open + 1 + close];
        for part in inside.split(',') {
            let item = part.trim();
            if item.is_empty() {
                continue;
            }
            let key = item
                .split([':', '='])
                .next()
                .map_or("", str::trim);
            if validate_env_key_name(key).is_ok() {
                out.insert(EnvVarReference {
                    key: key.to_string(),
                    expression: format!("{source_obj}.{key}"),
                    via_import_meta,
                });
            }
        }
    }
}

fn extract_call_env_refs(
    code: &str,
    callee: &str,
    out: &mut BTreeSet<EnvVarReference>,
) {
    let bytes = code.as_bytes();
    for (idx, _) in code.match_indices(callee) {
        let prev_ok = idx == 0 || !(is_ident_byte(bytes[idx - 1]) || bytes[idx - 1] == b':');
        if !prev_ok && !callee.contains("::") && !callee.contains('.') {
            continue;
        }
        let mut p = idx + callee.len();
        while p < bytes.len() && bytes[p].is_ascii_whitespace() {
            p += 1;
        }
        if p >= bytes.len() || bytes[p] != b'(' {
            continue;
        }
        if let Some(key) = extract_quoted_env_key(code, p + 1) {
            out.insert(EnvVarReference {
                expression: format!("{callee}(\"{key}\")"),
                key,
                via_import_meta: false,
            });
        }
    }
}

/// Extract all live environment variable accesses from TS/Svelte, Rust, or Python code.
pub fn extract_env_var_refs(node: &SemanticNode) -> Vec<EnvVarReference> {
    if node.kind == NodeKind::Asset
        || node.kind.is_polyglot_resource()
        || node.kind.is_secret()
        || node.is_confidential()
        || node.kind.is_resource_semantic()
    {
        return Vec::new();
    }
    let code = &node.body;
    let mut found = BTreeSet::new();
    match node.language.as_str() {
        "ts" | "tsx" | "js" | "jsx" | "svelte" => {
            if code.contains("process.env") {
                extract_dot_or_bracket_env_refs(code, "process.env", false, &mut found);
                extract_js_destructured_env_refs(code, "process.env", false, &mut found);
            }
            if code.contains("import.meta.env") {
                extract_dot_or_bracket_env_refs(code, "import.meta.env", true, &mut found);
                extract_js_destructured_env_refs(code, "import.meta.env", true, &mut found);
            }
        }
        "rs" if code.contains("env") => {
            for pat in [
                "std::env::var",
                "std::env::var_os",
                "env::var",
                "env::var_os",
                "option_env!",
                "env!",
            ] {
                if code.contains(pat) {
                    extract_call_env_refs(code, pat, &mut found);
                }
            }
        }
        "py" if code.contains("os.") => {
            if code.contains("os.environ") {
                extract_dot_or_bracket_env_refs(code, "os.environ", false, &mut found);
                extract_call_env_refs(code, "os.environ.get", &mut found);
            }
            if code.contains("os.getenv") {
                extract_call_env_refs(code, "os.getenv", &mut found);
            }
        }
        _ => {}
    }
    found.into_iter().collect()
}

/// Returns `true` when `node` executes in a browser/client bundle (`"use client"` or Svelte client script).
pub fn is_client_bundle_node(node: &SemanticNode) -> bool {
    if let Some(dir) = node.directive.as_deref() {
        let cleaned = dir.trim().trim_matches(|c| matches!(c, '"' | '\'' | ';'));
        if cleaned.eq_ignore_ascii_case("use client") {
            return true;
        }
    }
    let trimmed = node.body.trim_start();
    if trimmed.starts_with("\"use client\"") || trimmed.starts_with("'use client'") {
        return true;
    }
    if node.language == "svelte" {
        let fp = node.file_path.as_deref().unwrap_or("");
        let is_server = fp.contains(".server.") || node.module.ends_with("_server");
        return !is_server;
    }
    false
}

fn collect_declared_env_contracts(
    graph: &SemanticGraph,
) -> (BTreeMap<String, DeclaredEnvContract>, Vec<(SemanticNode, NodeId)>) {
    let mut declared: BTreeMap<String, DeclaredEnvContract> = BTreeMap::new();
    let mut synthesized_env_nodes: Vec<(SemanticNode, NodeId)> = Vec::new();

    for node in graph.nodes.values() {
        if node.kind.is_secret() {
            if let Some(ref meta) = node.secret_metadata {
                declared.insert(
                    meta.key_name.clone(),
                    DeclaredEnvContract {
                        node_id: node.id.clone(),
                        key_name: meta.key_name.clone(),
                        value_kind: meta.value_kind,
                        scope_id: meta.scope_id.clone(),
                        required_envs: meta.required_envs.clone(),
                        default_value: meta.default_value.clone(),
                        client_exposed: meta.client_exposed,
                        contract: node.contract.clone(),
                        is_secret_node: true,
                        encrypted_envs: meta.encrypted_values.keys().cloned().collect(),
                        encrypted_scopes: meta
                            .encrypted_values
                            .values()
                            .map(|e| e.scope_id.clone())
                            .collect(),
                    },
                );
            }
        }
    }

    for node in graph.nodes.values() {
        if !is_env_asset(node) {
            continue;
        }
        for meta in parse_env_asset_entries(node) {
            if declared.contains_key(&meta.key_name) {
                continue;
            }
            let env_node_id = format!("env_var_{}", meta.key_name);
            let contract = meta.public_contract();
            let env_node = SemanticNode {
                id: env_node_id.clone(),
                module: "__env__".into(),
                kind: NodeKind::EnvVar,
                name: meta.key_name.clone(),
                language: "env".into(),
                file_path: None,
                directive: None,
                order_rank: None,
                leading_trivia: None,
                previous_names: vec![],
                exported: true,
                is_default_export: false,
                contract: contract.clone(),
                body: meta.redacted_schema_view(),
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
            declared.insert(
                meta.key_name.clone(),
                DeclaredEnvContract {
                    node_id: env_node_id,
                    key_name: meta.key_name,
                    value_kind: meta.value_kind,
                    scope_id: meta.scope_id,
                    required_envs: meta.required_envs,
                    default_value: meta.default_value,
                    client_exposed: meta.client_exposed,
                    contract,
                    is_secret_node: false,
                    encrypted_envs: BTreeSet::new(),
                    encrypted_scopes: BTreeSet::new(),
                },
            );
            synthesized_env_nodes.push((env_node, node.id.clone()));
        }
    }

    (declared, synthesized_env_nodes)
}

/// Precompiled `.env` / `Secret` contract table for single-pass streaming consumer linking.
pub(crate) struct EnvContractIndex {
    declared: BTreeMap<String, (NodeId, String, String)>,
}

impl EnvContractIndex {
    pub(crate) fn build(graph: &SemanticGraph) -> (Self, PolyglotResourceLinkResult) {
        let (declared_map, synthesized) = collect_declared_env_contracts(graph);
        let mut added_nodes = Vec::new();
        let mut added_edges = Vec::new();

        for (env_node, source_asset_id) in synthesized {
            let env_id = env_node.id.clone();
            added_nodes.push(env_node);
            added_edges.push((
                source_asset_id,
                Edge {
                    to: env_id.into(),
                    kind: EdgeKind::Implements,
                },
            ));
        }

        let declared = declared_map
            .into_iter()
            .map(|(k, decl)| {
                let hash = hash_contract(&decl.contract);
                let summary = format_contract_summary(&decl.contract);
                (k, (decl.node_id, hash, summary))
            })
            .collect();

        (
            Self { declared },
            PolyglotResourceLinkResult {
                added_nodes,
                added_edges,
                added_assumptions: Vec::new(),
            },
        )
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.declared.is_empty()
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
            || node.kind.is_resource_semantic()
        {
            return;
        }
        let refs = extract_env_var_refs(node);
        if refs.is_empty() {
            return;
        }
        let mut linked = BTreeSet::new();
        for env_ref in refs {
            if let Some((target_id, expected_contract_hash, expected_summary)) =
                self.declared.get(&env_ref.key)
            {
                if linked.insert(target_id.as_str()) {
                    added_edges.push((
                        node.id.clone(),
                        Edge {
                            to: target_id.as_str().into(),
                            kind: EdgeKind::UsesResource,
                        },
                    ));
                    added_assumptions.push((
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

/// Cross-language `.env` and `NodeKind::Secret` contract linker.
///
/// Links `process.env.X`, `import.meta.env.X`, `std::env::var("X")`, `os.environ["X"]`,
/// and `os.getenv("X")` in TS/Svelte, Rust, and Python nodes to declared `NodeKind::Secret`
/// or `.env`-derived `NodeKind::EnvVar` nodes via `EdgeKind::UsesResource` + `Assumption::Contract`.
pub fn link_env_contracts(graph: &SemanticGraph) -> PolyglotResourceLinkResult {
    let (index, mut res) = EnvContractIndex::build(graph);
    if index.is_empty() {
        return res;
    }
    for node in graph.nodes.values() {
        index.link_consumer_node(node, &mut res.added_edges, &mut res.added_assumptions);
    }
    res
}

/// Validate live code <-> `.env` contracts across `graph`.
pub fn validate_env_contracts(
    graph: &SemanticGraph,
    target_track: Option<&str>,
) -> Vec<EnvContractViolation> {
    validate_env_contracts_with_context(
        graph,
        &TrackSecretCheckContext {
            target_track,
            enforce_referenced_secrets: false,
            secret_scope: None,
            secret_scope_disabled: false,
        },
    )
}

/// Validate live code <-> `.env` contracts across `graph` using explicit track topology
/// and `secretScope` context.
pub fn validate_env_contracts_with_context(
    graph: &SemanticGraph,
    ctx: &TrackSecretCheckContext<'_>,
) -> Vec<EnvContractViolation> {
    let target_track = ctx.target_track;
    let mut violations = Vec::new();
    let (declared, _) = collect_declared_env_contracts(graph);

    for node in graph.nodes.values() {
        if node.kind.is_secret() {
            match node.secret_metadata.as_ref() {
                Some(meta) => {
                    if let Err(err) = meta.validate_schema() {
                        violations.push(EnvContractViolation {
                            kind: EnvContractViolationKind::InvalidSecretSchema,
                            node_id: node.id.clone(),
                            key: meta.key_name.clone(),
                            target_track: target_track.map(String::from),
                            message: err,
                        });
                    }
                }
                None => {
                    violations.push(EnvContractViolation {
                        kind: EnvContractViolationKind::InvalidSecretSchema,
                        node_id: node.id.clone(),
                        key: node.name.clone(),
                        target_track: target_track.map(String::from),
                        message: format!("Secret node '{}' is missing secretMetadata", node.id),
                    });
                }
            }
        }
    }

    let mut referenced_keys: BTreeSet<String> = BTreeSet::new();
    for node in graph.nodes.values() {
        if node.kind == NodeKind::Asset
            || node.kind.is_polyglot_resource()
            || node.kind.is_secret()
            || node.kind.is_resource_semantic()
        {
            continue;
        }
        let is_client = is_client_bundle_node(node);
        for env_ref in extract_env_var_refs(node) {
            if env_ref.via_import_meta
                && VITE_BUILTIN_ENV_KEYS.contains(&env_ref.key.as_str())
                && !declared.contains_key(&env_ref.key)
            {
                continue;
            }
            match declared.get(&env_ref.key) {
                None => {
                    violations.push(EnvContractViolation {
                        kind: EnvContractViolationKind::UndeclaredKey,
                        node_id: node.id.clone(),
                        key: env_ref.key.clone(),
                        target_track: target_track.map(String::from),
                        message: format!(
                            "Undeclared environment key '{}' read via `{}` in node '{}'",
                            env_ref.key, env_ref.expression, node.id
                        ),
                    });
                }
                Some(decl) => {
                    referenced_keys.insert(decl.key_name.clone());
                    let secret_blocked_in_client =
                        decl.value_kind == SecretValueKind::Secret || !decl.client_exposed;
                    if is_client && secret_blocked_in_client {
                        violations.push(EnvContractViolation {
                            kind: EnvContractViolationKind::ClientBundleSecretRead,
                            node_id: node.id.clone(),
                            key: decl.key_name.clone(),
                            target_track: target_track.map(String::from),
                            message: format!(
                                "Client-bundle node '{}' reads restricted secret/env key '{}' (scope '{}', clientExposed={})",
                                node.id, decl.key_name, decl.scope_id, decl.client_exposed
                            ),
                        });
                    }
                }
            }
        }
    }

    if let Some(track_name) = target_track {
        if !ctx.secret_scope_disabled {
            let enforce_implicit = ctx.enforce_referenced_secrets;
            for decl in declared.values() {
                if !decl.is_secret_node {
                    continue;
                }
                let explicitly_required = decl.required_envs.iter().any(|e| e == track_name);
                let implicitly_required = enforce_implicit
                    && decl.value_kind == SecretValueKind::Secret
                    && (decl.required_envs.is_empty() || referenced_keys.contains(&decl.key_name));
                if !explicitly_required && !implicitly_required {
                    continue;
                }
                let has_encrypted = decl.encrypted_envs.contains(track_name)
                    || ctx
                        .secret_scope
                        .is_some_and(|scope| decl.encrypted_scopes.contains(scope));
                let has_non_secret_default =
                    decl.value_kind != SecretValueKind::Secret && decl.default_value.is_some();
                if !has_encrypted && !has_non_secret_default {
                    let expected_scope = ctx.secret_scope.unwrap_or(&decl.scope_id);
                    violations.push(EnvContractViolation {
                        kind: EnvContractViolationKind::MissingTargetTrackValue,
                        node_id: decl.node_id.clone(),
                        key: decl.key_name.clone(),
                        target_track: Some(track_name.to_string()),
                        message: format!(
                            "Secret '{}' (scope '{expected_scope}') is missing an encrypted value for target track '{track_name}'",
                            decl.key_name
                        ),
                    });
                }
            }
        }
    }

    violations
}

fn redacted_token_preview(token: &str) -> String {
    let prefix: String = token.chars().take(8).collect();
    format!("{prefix}...[REDACTED]")
}

fn scan_prefixed_token(
    text: &str,
    prefix: &str,
    min_tail_len: usize,
    exact_tail_len: Option<usize>,
    tail_predicate: fn(u8) -> bool,
) -> Option<String> {
    let bytes = text.as_bytes();
    for (idx, _) in text.match_indices(prefix) {
        let left_ok = idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
        if !left_ok {
            continue;
        }
        let tail_start = idx + prefix.len();
        let mut p = tail_start;
        while p < bytes.len() && tail_predicate(bytes[p]) {
            p += 1;
        }
        let tail_len = p - tail_start;
        let len_ok = match exact_tail_len {
            Some(exact) => tail_len == exact,
            None => tail_len >= min_tail_len,
        };
        if len_ok {
            return Some(text[idx..p].to_string());
        }
    }
    None
}

const PEM_PRIVATE_KEY_HEADERS: &[&str] = &[
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----",
    "-----BEGIN DSA PRIVATE KEY-----",
    "-----BEGIN PGP PRIVATE KEY BLOCK-----",
];

/// Deterministically scan text for leaked plaintext API keys, tokens, or PEM private key headers.
pub fn scan_text_for_plaintext_secrets(node_id: &str, text: &str) -> Vec<SecretLeakFinding> {
    let mut findings = Vec::new();

    for prefix in ["AKIA", "ASIA"] {
        if let Some(matched) = scan_prefixed_token(text, prefix, 16, Some(16), |b| {
            b.is_ascii_uppercase() || b.is_ascii_digit()
        }) {
            let preview = redacted_token_preview(&matched);
            findings.push(SecretLeakFinding {
                node_id: node_id.to_string(),
                rule: "aws_access_key_id".to_string(),
                redacted_preview: preview.clone(),
                message: format!(
                    "Plaintext AWS Access Key ID ({preview}) detected in non-secret node '{node_id}'; store it via `ket secret set` instead"
                ),
            });
            break;
        }
    }

    for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
        if let Some(matched) =
            scan_prefixed_token(text, prefix, 20, None, |b| b.is_ascii_alphanumeric())
        {
            let preview = redacted_token_preview(&matched);
            findings.push(SecretLeakFinding {
                node_id: node_id.to_string(),
                rule: "github_token".to_string(),
                redacted_preview: preview.clone(),
                message: format!(
                    "Plaintext GitHub token ({preview}) detected in non-secret node '{node_id}'; store it via `ket secret set` instead"
                ),
            });
            break;
        }
    }

    if let Some(matched) = scan_prefixed_token(text, "github_pat_", 20, None, |b| {
        b.is_ascii_alphanumeric() || b == b'_'
    }) {
        let preview = redacted_token_preview(&matched);
        findings.push(SecretLeakFinding {
            node_id: node_id.to_string(),
            rule: "github_fine_grained_pat".to_string(),
            redacted_preview: preview.clone(),
            message: format!(
                "Plaintext GitHub PAT ({preview}) detected in non-secret node '{node_id}'; store it via `ket secret set` instead"
            ),
        });
    }

    for prefix in ["sk_live_", "rk_live_"] {
        if let Some(matched) =
            scan_prefixed_token(text, prefix, 16, None, |b| b.is_ascii_alphanumeric())
        {
            let preview = redacted_token_preview(&matched);
            findings.push(SecretLeakFinding {
                node_id: node_id.to_string(),
                rule: "stripe_live_key".to_string(),
                redacted_preview: preview.clone(),
                message: format!(
                    "Plaintext Stripe live key ({preview}) detected in non-secret node '{node_id}'; store it via `ket secret set` instead"
                ),
            });
            break;
        }
    }

    for header in PEM_PRIVATE_KEY_HEADERS {
        if text.contains(header) {
            findings.push(SecretLeakFinding {
                node_id: node_id.to_string(),
                rule: "pem_private_key".to_string(),
                redacted_preview: (*header).to_string(),
                message: format!(
                    "Plaintext PEM private key header ({header}) detected in non-secret node '{node_id}'; store private keys in encrypted secret scopes instead"
                ),
            });
            break;
        }
    }

    for prefix in ["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"] {
        if let Some(matched) = scan_prefixed_token(text, prefix, 10, None, |b| {
            b.is_ascii_alphanumeric() || b == b'-'
        }) {
            let preview = redacted_token_preview(&matched);
            findings.push(SecretLeakFinding {
                node_id: node_id.to_string(),
                rule: "slack_token".to_string(),
                redacted_preview: preview.clone(),
                message: format!(
                    "Plaintext Slack token ({preview}) detected in non-secret node '{node_id}'"
                ),
            });
            break;
        }
    }

    if let Some(matched) = scan_prefixed_token(text, "AIza", 35, Some(35), |b| {
        b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
    }) {
        let preview = redacted_token_preview(&matched);
        findings.push(SecretLeakFinding {
            node_id: node_id.to_string(),
            rule: "google_api_key".to_string(),
            redacted_preview: preview.clone(),
            message: format!(
                "Plaintext Google API key ({preview}) detected in non-secret node '{node_id}'"
            ),
        });
    }

    for prefix in ["sk-ant-", "sk-proj-"] {
        if let Some(matched) = scan_prefixed_token(text, prefix, 20, None, |b| {
            b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
        }) {
            let preview = redacted_token_preview(&matched);
            findings.push(SecretLeakFinding {
                node_id: node_id.to_string(),
                rule: "ai_provider_api_key".to_string(),
                redacted_preview: preview.clone(),
                message: format!(
                    "Plaintext AI provider API key ({preview}) detected in non-secret node '{node_id}'"
                ),
            });
            break;
        }
    }

    findings
}

/// Deterministic Loop-1 witness scanning all standard non-secret source/text nodes in `graph`
/// for accidentally committed plaintext API keys, tokens, or PEM private key headers.
pub fn scan_graph_for_plaintext_secrets(graph: &SemanticGraph) -> Vec<SecretLeakFinding> {
    let mut findings = Vec::new();
    for node in graph.nodes.values() {
        if node.kind.is_polyglot_resource() || node.is_confidential() {
            continue;
        }
        if node.kind.is_secret() {
            if let Some(ref meta) = node.secret_metadata {
                if let Some(ref def) = meta.default_value {
                    findings.extend(scan_text_for_plaintext_secrets(&node.id, def));
                }
            }
            continue;
        }
        if node.kind == NodeKind::Asset && crate::binary_asset_digest(node).is_some() {
            continue;
        }
        findings.extend(scan_text_for_plaintext_secrets(&node.id, &node.body));
        if let Some(ref trivia) = node.leading_trivia {
            findings.extend(scan_text_for_plaintext_secrets(&node.id, trivia));
        }
    }
    findings
}

/// Run the deterministic Loop-1 secret scanner and live code <-> `.env` contract checks.
///
/// Emits failing [`WitnessResult`] entries only when violations are detected so unaffected
/// repositories incur zero noise.
pub fn evaluate_secret_and_env_witnesses(
    graph: &SemanticGraph,
    target_track: Option<&str>,
) -> Vec<WitnessResult> {
    evaluate_secret_and_env_witnesses_with_context(
        graph,
        &TrackSecretCheckContext {
            target_track,
            enforce_referenced_secrets: false,
            secret_scope: None,
            secret_scope_disabled: false,
        },
    )
}

/// Run Loop-1 secret scanning and `.env` contract checks using explicit track topology context.
pub fn evaluate_secret_and_env_witnesses_with_context(
    graph: &SemanticGraph,
    ctx: &TrackSecretCheckContext<'_>,
) -> Vec<WitnessResult> {
    let mut results = Vec::new();

    let leaks = scan_graph_for_plaintext_secrets(graph);
    if !leaks.is_empty() {
        let messages: Vec<String> = leaks.into_iter().map(|f| f.message).collect();
        results.push(WitnessResult {
            witness_id: SECRET_SCANNER_WITNESS_ID.to_string(),
            description: "Deterministic Loop-1 plaintext secret scanner".to_string(),
            passed: false,
            error: Some(messages.join("; ")),
            sandbox: None,
            counterexample: None,
        });
    }

    let env_violations = validate_env_contracts_with_context(graph, ctx);
    if !env_violations.is_empty() {
        let messages: Vec<String> = env_violations.into_iter().map(|v| v.message).collect();
        results.push(WitnessResult {
            witness_id: ENV_CONTRACT_WITNESS_ID.to_string(),
            description: "Live code <-> .env & secret contract verification".to_string(),
            passed: false,
            error: Some(messages.join("; ")),
            sandbox: None,
            counterexample: None,
        });
    }

    results
}

/// Render a safe schema-only `.env.example` / redacted `.env` view of all `NodeKind::Secret`
/// nodes in `graph` (non-secret defaults + `<REDACTED:scope>` placeholders, zero plaintext secrets).
pub fn render_redacted_env_projection(graph: &SemanticGraph) -> Option<String> {
    let mut metas: Vec<&SecretMetadata> = graph
        .nodes
        .values()
        .filter(|n| n.kind.is_secret())
        .filter_map(|n| n.secret_metadata.as_deref())
        .collect();
    if metas.is_empty() {
        return None;
    }
    metas.sort_by(|a, b| a.key_name.cmp(&b.key_name));
    let mut lines = vec![
        "# Managed by ket (schema-only redacted view; encrypted values live in ML-KEM-1024 scopes)"
            .to_string(),
    ];
    for meta in metas {
        lines.push(meta.schema_comment_line());
        lines.push(meta.redacted_env_line());
    }
    lines.push(String::new());
    Some(lines.join("\n"))
}

/// Replacement marker inserted whenever a known decrypted secret byte sequence is scrubbed
/// from compiler/witness diagnostics or UI logs.
pub const SCRUBBED_SECRET_PLACEHOLDER: &str = ket_core::REDACTED_SECRET_MARKER;

/// Scrub every known decrypted secret byte sequence (raw UTF-8, base64, URL-encoded, and
/// high-confidence token patterns) from `text` before returning diagnostics to agents or UI logs.
pub fn scrub_secrets_from_text(text: &str, secret_values: &[Vec<u8>]) -> String {
    if text.is_empty() || secret_values.is_empty() {
        return text.to_string();
    }
    let mut registry = ket_core::RedactionRegistry::new();
    for raw in secret_values {
        registry.register_secret_bytes(raw);
    }
    registry.redact_text(text)
}

/// Scrub secrets and `OpaqueScope` identifiers from a [`ket_core::VerificationResult`].
///
/// Redacts compiler errors, witness errors, counterexamples, and sandbox telemetry details
/// using the provided [`ket_core::RedactionRegistry`].
pub fn scrub_verification_result_with_registry(
    result: &mut ket_core::VerificationResult,
    registry: &ket_core::RedactionRegistry,
) {
    registry.redact_verification_result(result);
}

/// Scrub every known decrypted secret byte sequence from all compiler errors, witness errors,
/// counterexamples, and sandbox telemetry details inside a [`ket_core::VerificationResult`].
pub fn scrub_verification_result(
    result: &mut ket_core::VerificationResult,
    secret_values: &[Vec<u8>],
) {
    if secret_values.is_empty() {
        return;
    }
    let mut registry = ket_core::RedactionRegistry::new();
    for raw in secret_values {
        registry.register_secret_bytes(raw);
    }
    registry.redact_verification_result(result);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ket_core::EncryptedEnvValue;

    fn code_node(id: &str, lang: &str, directive: Option<&str>, body: &str) -> SemanticNode {
        SemanticNode {
            id: id.to_string(),
            module: "app".into(),
            kind: NodeKind::Function,
            name: id.to_string(),
            language: lang.into(),
            file_path: Some(format!("src/{id}.{lang}").into()),
            directive: directive.map(ket_core::SharedStr::new),
            order_rank: None,
            leading_trivia: None,
            previous_names: vec![],
            exported: true,
            is_default_export: false,
            contract: Contract {
                signature: format!("fn {id}()"),
                behavior_tags: vec![],
                signature_spans: vec![],
            },
            body: body.to_string(),
            edges: vec![],
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: vec![],
            span_indexed: true,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        }
    }

    fn secret_node(
        key: &str,
        kind: SecretValueKind,
        scope: &str,
        required: &[&str],
        client_exposed: bool,
        default_val: Option<&str>,
        encrypted_envs: &[&str],
    ) -> SemanticNode {
        let mut encrypted_values = BTreeMap::new();
        for env in encrypted_envs {
            encrypted_values.insert(
                (*env).to_string(),
                EncryptedEnvValue {
                    version: 1,
                    algorithm: ket_core::SECRET_ENVELOPE_ALGORITHM.to_string(),
                    workspace_id: "ws".to_string(),
                    node_id: format!("secret_{key}"),
                    patch_id: "p1".to_string(),
                    scope_id: scope.to_string(),
                    dek_epoch: 1,
                    contract_hash: "h".to_string(),
                    author: "alice".to_string(),
                    nonce_b64: "bm9uY2UxMjM0NTY=".to_string(),
                    ciphertext_b64: "Y2lwaGVydGV4dA==".to_string(),
                    envelope_sha512: "a".repeat(128),
                    signature: Some("sig".to_string()),
                    updated_at_unix: 1,
                },
            );
        }
        SecretMetadata {
            key_name: key.to_string(),
            value_kind: kind,
            scope_id: scope.to_string(),
            required_envs: required.iter().map(|s| (*s).to_string()).collect(),
            rotation_ttl_secs: Some(86400),
            default_value: default_val.map(String::from),
            client_exposed,
            description: None,
            encrypted_values,
        }
        .to_semantic_node(None)
        .unwrap()
    }

    #[test]
    fn links_ts_svelte_rust_python_env_reads_and_validates_client_and_integration_gates() {
        let db_secret = secret_node(
            "DATABASE_URL",
            SecretValueKind::Secret,
            "secrets/prod",
            &["dev", "staging", "prod"],
            false,
            None,
            &["dev"],
        );
        let pub_api = secret_node(
            "NEXT_PUBLIC_API_URL",
            SecretValueKind::Url,
            "secrets/dev",
            &["dev", "staging", "prod"],
            true,
            Some("https://api.example.com"),
            &[],
        );
        let ts_server = code_node(
            "fn_server_ts",
            "ts",
            None,
            "export function loadDb() { return process.env.DATABASE_URL; }",
        );
        let ts_client_bad = code_node(
            "fn_client_bad",
            "ts",
            Some("use client"),
            "export function BadClient() { return process.env.DATABASE_URL; }",
        );
        let ts_client_ok = code_node(
            "fn_client_ok",
            "ts",
            Some("use client"),
            "export function GoodClient() { return process.env.NEXT_PUBLIC_API_URL; }",
        );
        let svelte_client_bad = code_node(
            "fn_svelte_bad",
            "svelte",
            None,
            "export function load() { return import.meta.env.DATABASE_URL; }",
        );
        let rust_reader = code_node(
            "fn_rs",
            "rs",
            None,
            "pub fn db() -> String { std::env::var(\"DATABASE_URL\").unwrap() }",
        );
        let py_reader = code_node(
            "fn_py",
            "py",
            None,
            "def get_keys():\n    return os.environ[\"DATABASE_URL\"], os.getenv(\"UNDECLARED_TOKEN\")\n",
        );

        let graph = SemanticGraph::new([
            db_secret,
            pub_api,
            ts_server,
            ts_client_bad,
            ts_client_ok,
            svelte_client_bad,
            rust_reader,
            py_reader,
        ]);

        let linked = link_env_contracts(&graph);
        assert!(linked
            .added_edges
            .iter()
            .any(|(from, e)| from == "fn_server_ts" && e.to == "secret_DATABASE_URL" && e.kind == EdgeKind::UsesResource));
        assert!(linked
            .added_edges
            .iter()
            .any(|(from, e)| from == "fn_rs" && e.to == "secret_DATABASE_URL" && e.kind == EdgeKind::UsesResource));
        assert!(linked
            .added_edges
            .iter()
            .any(|(from, e)| from == "fn_py" && e.to == "secret_DATABASE_URL" && e.kind == EdgeKind::UsesResource));
        assert!(linked
            .added_assumptions
            .iter()
            .any(|(from, a)| from == "fn_rs" && matches!(a, Assumption::Contract { node_id, .. } if node_id == "secret_DATABASE_URL")));

        let violations = validate_env_contracts(&graph, Some("prod"));
        assert!(violations.iter().any(|v| {
            v.kind == EnvContractViolationKind::UndeclaredKey
                && v.node_id == "fn_py"
                && v.key == "UNDECLARED_TOKEN"
        }));
        assert!(violations.iter().any(|v| {
            v.kind == EnvContractViolationKind::ClientBundleSecretRead
                && v.node_id == "fn_client_bad"
                && v.key == "DATABASE_URL"
        }));
        assert!(violations.iter().any(|v| {
            v.kind == EnvContractViolationKind::ClientBundleSecretRead
                && v.node_id == "fn_svelte_bad"
                && v.key == "DATABASE_URL"
        }));
        assert!(!violations.iter().any(|v| v.node_id == "fn_client_ok"));
        assert!(violations.iter().any(|v| {
            v.kind == EnvContractViolationKind::MissingTargetTrackValue
                && v.key == "DATABASE_URL"
                && v.target_track.as_deref() == Some("prod")
        }));
    }

    #[test]
    fn secret_scanner_blocks_aws_github_stripe_and_pem_keys() {
        let aws_sample = format!("const k = \"{}{}\";", "AKIA", "IOSFODNN7EXAMPLE");
        let gh_sample = format!(
            "const t = \"{}{}\";",
            "ghp_", "1234567890abcdefghij1234567890abcd"
        );
        let stripe_sample = format!(
            "const s = \"{}{}\";",
            "sk_live_", "51N9x8y7z6a5b4c3d2e1f0g9h"
        );
        let pem_sample = format!(
            "const pem = \"{} RSA {}\\nMIIE...\";",
            "-----BEGIN", "PRIVATE KEY-----"
        );
        let samples = [
            ("aws", aws_sample.as_str(), "aws_access_key_id"),
            ("gh", gh_sample.as_str(), "github_token"),
            ("stripe", stripe_sample.as_str(), "stripe_live_key"),
            ("pem", pem_sample.as_str(), "pem_private_key"),
        ];
        for (name, body, expected_rule) in samples {
            let findings = scan_text_for_plaintext_secrets(name, body);
            assert!(
                findings.iter().any(|f| f.rule == expected_rule),
                "expected {expected_rule} for {name}, got {findings:?}"
            );
        }
        assert!(scan_text_for_plaintext_secrets("clean", "export const x = 42;").is_empty());
    }
}
