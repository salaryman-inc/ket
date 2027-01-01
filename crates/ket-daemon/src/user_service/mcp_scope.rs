//! Workspace-backed MCP actor binding and fail-closed module/node scope enforcement.
//!
//! Ensures every `mcp.tool_call`, `mcp.rpc` (`tools/call`), and workspace inspection operation
//! binds omitted caller fields to the authenticated identity, rejects conflicting or non-string
//! actor fields, and enforces live `CapabilityPolicy` and `CertScope` rules across every single
//! resolved node, nested batch target (`changes`, `symbols`, `nodeIds`, `targetNodes`), and
//! filtered read (`module`, `file`, `callersOf`, `calleesOf`).

use super::operations::{
    infer_module_from_file_path, lookup_mcp_tool_kind, mcp_check_has_edit_payload, DryCheckRequest,
    McpToolKind,
};
use crate::service_ipc::{AgentOperation, ServerOperationPolicy, VerifiedCallerAuthority};
use crate::workspace::{KetWorkspaceServer, LensCheckEditRequest};
use crate::{WorkspaceError, WorkspaceResult};
use ket_core::SemanticNode;
use ket_crypto::{allows_pattern, cert_digest_sha256, CapabilityPolicy, CertScope, ShortLivedCert};
use ket_lang::surgical::{
    effective_file_path, normalize_rel_path, resolve_file_nodes, resolve_symbol_alias,
};
use serde_json::{json, Map, Value};

const ALL_CALLER_ACTOR_FIELDS: [&str; 5] = [
    "actorId",
    "requesterId",
    "author",
    "approverId",
    "integratedBy",
];

const ALL_CERT_FIELDS: [&str; 3] = ["cert", "approverCert", "requesterCert"];

struct ToolActorSpec {
    primary: &'static str,
    aliases: &'static [&'static str],
    non_caller_fields: &'static [&'static str],
}

fn tool_actor_spec(tool: &str) -> ToolActorSpec {
    match tool {
        "ket_excise_actor" => ToolActorSpec {
            primary: "requesterId",
            aliases: &[],
            non_caller_fields: &["actorId"],
        },
        "ket_security_response" => ToolActorSpec {
            primary: "requesterId",
            aliases: &[],
            non_caller_fields: &[],
        },
        "ket_proposal_approve" => ToolActorSpec {
            primary: "approverId",
            aliases: &[],
            non_caller_fields: &[],
        },
        "ket_integrate" => ToolActorSpec {
            primary: "actorId",
            aliases: &["integratedBy"],
            non_caller_fields: &[],
        },
        "ket_proposal_create" | "ket_proposal_combine" => ToolActorSpec {
            primary: "actorId",
            aliases: &["author"],
            non_caller_fields: &[],
        },
        "ket_solve"
        | "ket_withdraw"
        | "ket_track_create"
        | "ket_track_update"
        | "ket_track_set_default"
        | "ket_track_delete"
        | "ket_migration_register"
        | "ket_migration_verify"
        | "ket_migration_cutover" => ToolActorSpec {
            primary: "actorId",
            aliases: &["requesterId"],
            non_caller_fields: &[],
        },
        _ => ToolActorSpec {
            primary: "actorId",
            aliases: &[],
            non_caller_fields: &[],
        },
    }
}

fn caller_policy_and_scope(
    verified: &VerifiedCallerAuthority,
) -> (&CapabilityPolicy, Option<&CertScope>) {
    match verified {
        VerifiedCallerAuthority::Agent(agent) => (
            &agent.effective_policy.policy,
            agent
                .effective_policy
                .cert
                .as_ref()
                .and_then(|c| c.scope.as_ref()),
        ),
        VerifiedCallerAuthority::Human(human) => (&human.policy, None),
    }
}

fn allows_module_pattern(patterns: &[String], module: &str) -> bool {
    if allows_pattern(patterns, module) {
        return true;
    }
    if module.contains("__") {
        let slash = module.replace("__", "/");
        if allows_pattern(patterns, &slash) {
            return true;
        }
    }
    if module.contains('/') {
        let dunder = module.replace('/', "__");
        if allows_pattern(patterns, &dunder) {
            return true;
        }
    }
    false
}

fn ensure_non_empty_read_scope(
    actor_id: &str,
    policy: &CapabilityPolicy,
    cert_scope: Option<&CertScope>,
) -> WorkspaceResult<()> {
    if policy.allowed_read_modules.is_empty()
        || cert_scope.is_some_and(|s| s.allowed_read_modules.is_empty())
    {
        return Err(WorkspaceError::permission_denied(format!(
            "Actor '{actor_id}' has no permitted read modules"
        ))
        .with_details(json!({
            "kind": "capability_denied",
            "operation": "read_module",
        })));
    }
    Ok(())
}

fn ensure_non_empty_write_scope(
    actor_id: &str,
    policy: &CapabilityPolicy,
    cert_scope: Option<&CertScope>,
) -> WorkspaceResult<()> {
    if policy.allowed_nodes.is_empty()
        || cert_scope.is_some_and(|s| s.allowed_modules.is_empty())
    {
        return Err(WorkspaceError::permission_denied(format!(
            "Actor '{actor_id}' has no permitted write scope"
        ))
        .with_details(json!({
            "kind": "capability_denied",
            "operation": "mutate_node",
        })));
    }
    Ok(())
}

fn check_read_module_scope(
    actor_id: &str,
    policy: &CapabilityPolicy,
    cert_scope: Option<&CertScope>,
    module: &str,
) -> WorkspaceResult<()> {
    if !policy.allows_read_module(module)
        || cert_scope.is_some_and(|s| !allows_module_pattern(&s.allowed_read_modules, module))
    {
        return Err(WorkspaceError::permission_denied(format!(
            "Actor '{actor_id}' lacks read access to module '{module}'"
        ))
        .with_details(json!({
            "kind": "capability_denied",
            "operation": "read_module",
            "module": module,
        })));
    }
    Ok(())
}

fn check_track_scope(
    actor_id: &str,
    cert_scope: Option<&CertScope>,
    track: &str,
) -> WorkspaceResult<()> {
    if let Some(scope) = cert_scope {
        if !allows_pattern(&scope.allowed_tracks, track) {
            return Err(WorkspaceError::permission_denied(format!(
                "Actor '{actor_id}' lacks access to track '{track}'"
            ))
            .with_details(json!({
                "kind": "capability_denied",
                "operation": "track_scope",
                "track": track,
            })));
        }
    }
    Ok(())
}

fn check_node_confidentiality(
    actor_id: &str,
    policy: &CapabilityPolicy,
    node: &SemanticNode,
    for_write: bool,
) -> WorkspaceResult<()> {
    if let Some(scope_id) = node.confidentiality_scope() {
        if (for_write || node.is_opaque_scope()) && !policy.allows_secret_scope(scope_id) {
            return Err(WorkspaceError::permission_denied(format!(
                "Actor '{actor_id}' lacks confidentiality scope '{scope_id}' for node '{}'",
                node.id
            ))
            .with_details(json!({
                "kind": "capability_denied",
                "operation": "confidentiality_scope",
                "nodeId": node.id,
                "scopeId": scope_id,
            })));
        }
    }
    if node.kind.is_secret() {
        if let Some(ref meta) = node.secret_metadata {
            if !policy.allows_secret_scope(&meta.scope_id) {
                return Err(WorkspaceError::permission_denied(format!(
                    "Actor '{actor_id}' lacks secret scope '{}' for node '{}'",
                    meta.scope_id, node.id
                ))
                .with_details(json!({
                    "kind": "capability_denied",
                    "operation": "secret_scope",
                    "nodeId": node.id,
                    "scopeId": meta.scope_id,
                })));
            }
        }
    }
    Ok(())
}

fn check_node_read_scope(
    actor_id: &str,
    policy: &CapabilityPolicy,
    cert_scope: Option<&CertScope>,
    node: &SemanticNode,
) -> WorkspaceResult<()> {
    check_read_module_scope(actor_id, policy, cert_scope, &node.module)?;
    check_node_confidentiality(actor_id, policy, node, false)
}

fn check_write_module_and_node_scope(
    actor_id: &str,
    policy: &CapabilityPolicy,
    cert_scope: Option<&CertScope>,
    node_id: &str,
    module: &str,
) -> WorkspaceResult<()> {
    check_read_module_scope(actor_id, policy, cert_scope, module)?;
    if cert_scope.is_some_and(|s| !allows_module_pattern(&s.allowed_modules, module)) {
        return Err(WorkspaceError::permission_denied(format!(
            "Actor '{actor_id}' lacks write capability for module '{module}'"
        ))
        .with_details(json!({
            "kind": "capability_denied",
            "operation": "mutate_node",
            "nodeId": node_id,
            "module": module,
        })));
    }
    if !allows_pattern(&policy.allowed_nodes, node_id) {
        return Err(WorkspaceError::permission_denied(format!(
            "Actor '{actor_id}' lacks write capability for node '{node_id}' in module '{module}'"
        ))
        .with_details(json!({
            "kind": "capability_denied",
            "operation": "mutate_node",
            "nodeId": node_id,
            "module": module,
        })));
    }
    Ok(())
}

fn check_node_write_scope(
    actor_id: &str,
    policy: &CapabilityPolicy,
    cert_scope: Option<&CertScope>,
    node: &SemanticNode,
) -> WorkspaceResult<()> {
    check_write_module_and_node_scope(actor_id, policy, cert_scope, &node.id, &node.module)?;
    check_node_confidentiality(actor_id, policy, node, true)
}

fn optional_non_empty_string_field<'a>(
    obj: &'a Map<String, Value>,
    field: &str,
    tool: &str,
) -> WorkspaceResult<Option<&'a str>> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Err(WorkspaceError::invalid_invocation(format!(
                    "MCP tool '{tool}' field '{field}' must not be empty"
                ))
                .with_details(json!({
                    "kind": "invalid_argument_type",
                    "tool": tool,
                    "field": field,
                })));
            }
            Ok(Some(trimmed))
        }
        Some(_) => Err(WorkspaceError::invalid_invocation(format!(
            "MCP tool '{tool}' field '{field}' must be a string"
        ))
        .with_details(json!({
            "kind": "invalid_argument_type",
            "tool": tool,
            "field": field,
        }))),
    }
}

fn optional_string_array_field<'a>(
    obj: &'a Map<String, Value>,
    field: &str,
    tool: &str,
) -> WorkspaceResult<Vec<&'a str>> {
    let Some(raw) = obj.get(field).filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let arr = raw.as_array().ok_or_else(|| {
        WorkspaceError::invalid_invocation(format!(
            "MCP tool '{tool}' field '{field}' must be an array of strings"
        ))
        .with_details(json!({
            "kind": "invalid_argument_type",
            "tool": tool,
            "field": field,
        }))
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WorkspaceError::invalid_invocation(format!(
                    "MCP tool '{tool}' field '{field}' elements must be non-empty strings"
                ))
                .with_details(json!({
                    "kind": "invalid_argument_type",
                    "tool": tool,
                    "field": field,
                }))
            })?;
        out.push(s);
    }
    Ok(out)
}

fn file_filter_matches(filter: &str, node_path: &str) -> bool {
    let norm_filter = normalize_rel_path(filter);
    let norm_node = normalize_rel_path(node_path);
    if norm_filter == norm_node {
        return true;
    }
    let dir_prefix = norm_filter.trim_end_matches('/');
    if !dir_prefix.is_empty()
        && norm_node
            .strip_prefix(dir_prefix)
            .is_some_and(|rest| rest.starts_with('/'))
    {
        return true;
    }
    allows_pattern(&[norm_filter], &norm_node)
}

fn resolve_graph_nodes_for_file_filter<'a>(
    ws: &'a KetWorkspaceServer,
    file_filter: &str,
) -> Vec<&'a SemanticNode> {
    let (_, exact_nodes) = resolve_file_nodes(&ws.repo.graph, file_filter);
    if !exact_nodes.is_empty() {
        return exact_nodes;
    }
    let mut matched = Vec::new();
    for node in ws.repo.graph.nodes.values() {
        if let Some(path) = effective_file_path(node) {
            if file_filter_matches(file_filter, &path) {
                matched.push(node);
            }
        }
    }
    matched
}

fn resolve_symbol_or_node_targets<'a>(
    ws: &'a KetWorkspaceServer,
    raw_ref: &str,
) -> Vec<&'a SemanticNode> {
    if let Some(resolved_id) = resolve_symbol_alias(&ws.repo.graph, raw_ref) {
        if let Some(node) = ws.repo.graph.get_node(&resolved_id) {
            return vec![node];
        }
    }
    let mut out = Vec::new();
    for meta in ws.repo.graph.find_metas_by_name(raw_ref) {
        if let Some(node) = ws.repo.graph.get_node(&meta.id) {
            out.push(node);
        }
    }
    out
}

fn check_symbol_or_node_ref_scope(
    ws: &KetWorkspaceServer,
    actor_id: &str,
    policy: &CapabilityPolicy,
    cert_scope: Option<&CertScope>,
    raw_ref: &str,
    for_write: bool,
) -> WorkspaceResult<()> {
    if let Some((explicit_module, _)) = raw_ref.split_once("::") {
        if for_write
            && cert_scope
                .is_some_and(|s| !allows_module_pattern(&s.allowed_modules, explicit_module))
        {
            return Err(WorkspaceError::permission_denied(format!(
                "Actor '{actor_id}' lacks write capability for module '{explicit_module}'"
            ))
            .with_details(json!({
                "kind": "capability_denied",
                "operation": "mutate_node",
                "module": explicit_module,
                "target": raw_ref,
            })));
        }
        check_read_module_scope(actor_id, policy, cert_scope, explicit_module)?;
    }

    let nodes = resolve_symbol_or_node_targets(ws, raw_ref);
    if !nodes.is_empty() {
        for node in nodes {
            if for_write {
                check_node_write_scope(actor_id, policy, cert_scope, node)?;
            } else {
                check_node_read_scope(actor_id, policy, cert_scope, node)?;
            }
        }
        return Ok(());
    }

    if for_write {
        let inferred_mod = raw_ref
            .split_once("::")
            .map_or("*", |(module, _)| module);
        check_write_module_and_node_scope(actor_id, policy, cert_scope, raw_ref, inferred_mod)?;
    } else if raw_ref.split_once("::").is_none() {
        ensure_non_empty_read_scope(actor_id, policy, cert_scope)?;
        if !allows_pattern(&policy.allowed_read_modules, "*")
            || cert_scope.is_some_and(|s| !allows_pattern(&s.allowed_read_modules, "*"))
        {
            return Err(WorkspaceError::permission_denied(format!(
                "Actor '{actor_id}' cannot probe unresolved target '{raw_ref}' outside permitted modules"
            ))
            .with_details(json!({
                "kind": "capability_denied",
                "operation": "read_module",
                "target": raw_ref,
            })));
        }
    }
    Ok(())
}

fn check_file_scope(
    ws: &KetWorkspaceServer,
    actor_id: &str,
    policy: &CapabilityPolicy,
    cert_scope: Option<&CertScope>,
    file: &str,
    explicit_module: Option<&str>,
    for_write: bool,
) -> WorkspaceResult<()> {
    if let Some(module) = explicit_module {
        check_read_module_scope(actor_id, policy, cert_scope, module)?;
        if for_write
            && cert_scope.is_some_and(|s| !allows_module_pattern(&s.allowed_modules, module))
        {
            return Err(WorkspaceError::permission_denied(format!(
                "Actor '{actor_id}' lacks write capability for module '{module}'"
            ))
            .with_details(json!({
                "kind": "capability_denied",
                "operation": "mutate_node",
                "module": module,
            })));
        }
    }

    let matched = resolve_graph_nodes_for_file_filter(ws, file);
    if !matched.is_empty() {
        for node in matched {
            if for_write {
                check_node_write_scope(actor_id, policy, cert_scope, node)?;
            } else {
                check_node_read_scope(actor_id, policy, cert_scope, node)?;
            }
        }
        return Ok(());
    }

    let cleaned = file.trim().trim_end_matches('*').trim_end_matches('/');
    let inferred = explicit_module
        .map(str::to_owned)
        .or_else(|| infer_module_from_file_path(cleaned))
        .unwrap_or_else(|| "*".to_owned());
    if for_write {
        let synth_node = format!("{inferred}::*");
        check_write_module_and_node_scope(actor_id, policy, cert_scope, &synth_node, &inferred)?;
    } else {
        check_read_module_scope(actor_id, policy, cert_scope, &inferred)?;
    }
    Ok(())
}

fn check_edit_target_object(
    ws: &KetWorkspaceServer,
    actor_id: &str,
    policy: &CapabilityPolicy,
    cert_scope: Option<&CertScope>,
    obj: &Map<String, Value>,
    tool: &str,
    require_target: bool,
) -> WorkspaceResult<()> {
    let node_id = optional_non_empty_string_field(obj, "nodeId", tool)?;
    let symbol = optional_non_empty_string_field(obj, "symbol", tool)?;
    let file = optional_non_empty_string_field(obj, "file", tool)?;
    let module = optional_non_empty_string_field(obj, "module", tool)?;

    if require_target && node_id.is_none() && symbol.is_none() && file.is_none() && module.is_none()
    {
        return Err(WorkspaceError::invalid_invocation(format!(
            "MCP tool '{tool}' edit target requires at least one of nodeId, symbol, file, or module"
        )));
    }

    if let Some(m) = module {
        check_read_module_scope(actor_id, policy, cert_scope, m)?;
        if cert_scope.is_some_and(|s| !allows_module_pattern(&s.allowed_modules, m)) {
            return Err(WorkspaceError::permission_denied(format!(
                "Actor '{actor_id}' lacks write capability for module '{m}'"
            ))
            .with_details(json!({
                "kind": "capability_denied",
                "operation": "mutate_node",
                "module": m,
            })));
        }
        if node_id.is_none() && symbol.is_none() && file.is_none() {
            let synth_node = format!("{m}::*");
            check_write_module_and_node_scope(actor_id, policy, cert_scope, &synth_node, m)?;
        }
    }
    if let Some(nid) = node_id {
        check_symbol_or_node_ref_scope(ws, actor_id, policy, cert_scope, nid, true)?;
    }
    if let Some(sym) = symbol {
        check_symbol_or_node_ref_scope(ws, actor_id, policy, cert_scope, sym, true)?;
    }
    if let Some(f) = file {
        check_file_scope(ws, actor_id, policy, cert_scope, f, module, true)?;
    }
    Ok(())
}

fn resolve_first_target_for_policy(
    ws: &KetWorkspaceServer,
    args: &Value,
    for_write: bool,
) -> Option<(String, String)> {
    let target_obj = args
        .get("changes")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .unwrap_or(args);

    for key in ["nodeId", "symbol"] {
        if let Some(raw) = target_obj
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Some(node) = resolve_symbol_or_node_targets(ws, raw).into_iter().next() {
                return Some((node.id.clone(), node.module.to_string()));
            }
            if let Some((module, _)) = raw.split_once("::") {
                return Some((raw.to_owned(), module.to_owned()));
            }
        }
    }

    for array_key in ["nodeIds", "symbols", "targetNodes"] {
        if let Some(raw) = args
            .get(array_key)
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Some(node) = resolve_symbol_or_node_targets(ws, raw).into_iter().next() {
                return Some((node.id.clone(), node.module.to_string()));
            }
            if let Some((module, _)) = raw.split_once("::") {
                return Some((raw.to_owned(), module.to_owned()));
            }
        }
    }

    for ref_key in ["callersOf", "calleesOf"] {
        if let Some(raw) = args
            .get(ref_key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Some(node) = resolve_symbol_or_node_targets(ws, raw).into_iter().next() {
                return Some((node.id.clone(), node.module.to_string()));
            }
            if let Some((module, _)) = raw.split_once("::") {
                return Some((raw.to_owned(), module.to_owned()));
            }
        }
    }

    if let Some(file) = target_obj
        .get("file")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(node) = resolve_graph_nodes_for_file_filter(ws, file)
            .into_iter()
            .next()
        {
            return Some((node.id.clone(), node.module.to_string()));
        }
        let cleaned = file.trim_end_matches('*').trim_end_matches('/');
        if let Some(module) = infer_module_from_file_path(cleaned) {
            let node_id = if for_write {
                format!("{module}::*")
            } else {
                "*".to_owned()
            };
            return Some((node_id, module));
        }
    }

    if let Some(module) = target_obj
        .get("module")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let node_id = if for_write {
            format!("{module}::*")
        } else {
            "*".to_owned()
        };
        return Some((node_id, module.to_owned()));
    }

    None
}

/// Refine a stateless [`ServerOperationPolicy`] against the live workspace graph and track
/// catalog so `#410` caller authorization checks real resolved node IDs, modules, and tracks.
pub(crate) fn refine_mcp_operation_policy_with_workspace(
    ws: &KetWorkspaceServer,
    tool: &str,
    args: &Value,
    policy: &mut ServerOperationPolicy,
) {
    let Some(kind) = lookup_mcp_tool_kind(tool) else {
        return;
    };
    match kind {
        McpToolKind::ApproveTrack => {
            let explicit = args
                .get("targetTrack")
                .or_else(|| args.get("track"))
                .or_else(|| args.get("baseTrack"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let resolved_track = explicit.unwrap_or_else(|| {
                args.get("slug")
                    .and_then(Value::as_str)
                    .and_then(|slug| ws.tracks.proposals.get(slug))
                    .map_or_else(
                        || {
                            ws.tracks
                                .default_proposal_base
                                .clone()
                                .unwrap_or_else(|| ws.default_landing_track())
                        },
                        |prop| prop.base_track.clone(),
                    )
            });
            policy.required_operation = AgentOperation::ApproveTrack {
                track: resolved_track,
            };
        }
        McpToolKind::MutatePatch | McpToolKind::MutateWorkspace => {
            if let Some((node_id, module)) = resolve_first_target_for_policy(ws, args, true) {
                policy.required_operation = AgentOperation::MutateNode { node_id, module };
            }
        }
        McpToolKind::ReadOnly | McpToolKind::ReadPrepareCapable => {
            if tool == "ket_check" && mcp_check_has_edit_payload(args) {
                if let Some((node_id, module)) = resolve_first_target_for_policy(ws, args, true) {
                    policy.required_operation = AgentOperation::MutateNode { node_id, module };
                }
                return;
            }
            if let Some((_, module)) = resolve_first_target_for_policy(ws, args, false) {
                policy.required_operation = AgentOperation::ReadModule { module };
            } else if tool == "ket_read"
                && args
                    .get("cursor")
                    .and_then(Value::as_str)
                    .is_some_and(|c| !c.trim().is_empty())
            {
                policy.required_operation = AgentOperation::ReadStatus;
            }
        }
        McpToolKind::ManagePolicy => {}
    }
}

/// Bind omitted caller-identity and certificate fields in MCP tool arguments to `verified`,
/// and reject any conflicting, empty, or non-string actor or certificate fields fail-closed.
pub(crate) fn bind_and_validate_mcp_caller(
    tool: &str,
    args: &mut Value,
    verified: &VerifiedCallerAuthority,
) -> WorkspaceResult<()> {
    if args.is_null() {
        *args = json!({});
    }
    let obj = args.as_object_mut().ok_or_else(|| {
        WorkspaceError::invalid_invocation(format!("MCP tool '{tool}' arguments must be a JSON object"))
    })?;
    let spec = tool_actor_spec(tool);
    let verified_actor = verified.actor_id();

    for field in ALL_CALLER_ACTOR_FIELDS {
        if spec.non_caller_fields.contains(&field) {
            if let Some(raw) = obj.get(field).filter(|v| !v.is_null()) {
                if raw
                    .as_str()
                    .map(str::trim)
                    .is_none_or(str::is_empty)
                {
                    return Err(WorkspaceError::invalid_invocation(format!(
                        "MCP tool '{tool}' target field '{field}' must be a non-empty string"
                    ))
                    .with_details(json!({
                        "kind": "invalid_argument_type",
                        "tool": tool,
                        "field": field,
                    })));
                }
            }
            continue;
        }
        if let Some(raw) = obj.get(field) {
            let Some(claimed) = raw.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                return Err(WorkspaceError::permission_denied(format!(
                    "MCP tool '{tool}' caller field '{field}' must be a non-empty string matching authenticated caller '{verified_actor}'"
                ))
                .with_details(json!({
                    "kind": "invalid_actor_binding",
                    "tool": tool,
                    "field": field,
                    "verifiedActorId": verified_actor,
                })));
            };
            if claimed != verified_actor {
                return Err(WorkspaceError::permission_denied(format!(
                    "MCP tool '{tool}' caller field '{field}' ('{claimed}') does not match authenticated caller '{verified_actor}'"
                ))
                .with_details(json!({
                    "kind": "identity_confusion",
                    "tool": tool,
                    "field": field,
                    "claimedActorId": claimed,
                    "verifiedActorId": verified_actor,
                })));
            }
        }
    }

    if !obj.contains_key(spec.primary) {
        obj.insert(spec.primary.to_owned(), json!(verified_actor));
    }
    for alias in spec.aliases {
        if let Some(raw) = obj.get(*alias) {
            if raw.as_str().map(str::trim) != Some(verified_actor) {
                return Err(WorkspaceError::permission_denied(format!(
                    "MCP tool '{tool}' alias field '{alias}' does not match authenticated caller '{verified_actor}'"
                )));
            }
        }
    }

    match verified {
        VerifiedCallerAuthority::Agent(agent) => {
            let mut has_verified_cert = false;
            for cert_field in ALL_CERT_FIELDS {
                if let Some(val) = obj.get(cert_field) {
                    if val.is_null() {
                        continue;
                    }
                    let cert: ShortLivedCert =
                        serde_json::from_value(val.clone()).map_err(|e| {
                            WorkspaceError::permission_denied(format!(
                                "MCP tool '{tool}' field '{cert_field}' is not a valid certificate: {e}"
                            ))
                            .with_details(json!({
                                "kind": "invalid_certificate_binding",
                                "tool": tool,
                                "field": cert_field,
                            }))
                        })?;
                    let digest = cert_digest_sha256(&cert);
                    if cert.cert_id != agent.cert_id
                        || cert.actor_id != agent.actor_id
                        || digest != agent.cert_digest_sha256
                    {
                        return Err(WorkspaceError::permission_denied(format!(
                            "MCP tool '{tool}' field '{cert_field}' does not match authenticated agent certificate '{}'",
                            agent.cert_id
                        ))
                        .with_details(json!({
                            "kind": "identity_confusion",
                            "tool": tool,
                            "field": cert_field,
                            "expectedCertId": agent.cert_id,
                            "providedCertId": cert.cert_id,
                        })));
                    }
                    has_verified_cert = true;
                }
            }
            if let Some(cert_ref) = obj.get("certRef") {
                if !cert_ref.is_null() {
                    let ref_id = cert_ref.get("certId").and_then(Value::as_str);
                    let ref_digest = cert_ref.get("certDigest").and_then(Value::as_str);
                    if ref_id != Some(agent.cert_id.as_str())
                        || ref_digest != Some(agent.cert_digest_sha256.as_str())
                    {
                        return Err(WorkspaceError::permission_denied(format!(
                            "MCP tool '{tool}' certRef does not match authenticated agent certificate '{}'",
                            agent.cert_id
                        ))
                        .with_details(json!({
                            "kind": "identity_confusion",
                            "tool": tool,
                            "field": "certRef",
                            "expectedCertId": agent.cert_id,
                        })));
                    }
                    has_verified_cert = true;
                }
            }
            if !has_verified_cert {
                if let Some(ref verified_cert) = agent.effective_policy.cert {
                    let cert_val = serde_json::to_value(verified_cert).map_err(|e| {
                        WorkspaceError::general(format!("Encode verified agent certificate: {e}"))
                    })?;
                    obj.remove("certRef");
                    obj.insert("cert".to_owned(), cert_val);
                }
            }
        }
        VerifiedCallerAuthority::Human(_) => {
            for cert_field in ALL_CERT_FIELDS.into_iter().chain(["certRef"]) {
                if obj.get(cert_field).is_some_and(|v| !v.is_null()) {
                    return Err(WorkspaceError::permission_denied(format!(
                        "Enrolled human caller '{verified_actor}' cannot supply agent field '{cert_field}' in '{tool}'"
                    ))
                    .with_details(json!({
                        "kind": "identity_confusion",
                        "tool": tool,
                        "field": cert_field,
                    })));
                }
            }
        }
    }

    Ok(())
}

/// Enforce real live workspace module, node, track, and confidentiality scopes across every
/// top-level target, nested `changes` batch item, target array, and filtered read argument.
pub(crate) fn enforce_mcp_tool_scope_on_workspace(
    ws: &KetWorkspaceServer,
    verified: &VerifiedCallerAuthority,
    tool: &str,
    args: &Value,
) -> WorkspaceResult<()> {
    let Some(kind) = lookup_mcp_tool_kind(tool) else {
        return Err(WorkspaceError::invalid_invocation(format!(
            "Unsupported MCP tool '{tool}'"
        )));
    };
    let obj = args.as_object().ok_or_else(|| {
        WorkspaceError::invalid_invocation(format!("MCP tool '{tool}' arguments must be a JSON object"))
    })?;
    let actor_id = verified.actor_id();
    let (policy, cert_scope) = caller_policy_and_scope(verified);

    match tool {
        "ket_read" => {
            ensure_non_empty_read_scope(actor_id, policy, cert_scope)?;
            let node_id = optional_non_empty_string_field(obj, "nodeId", tool)?;
            let symbol = optional_non_empty_string_field(obj, "symbol", tool)?;
            let file = optional_non_empty_string_field(obj, "file", tool)?;
            let module = optional_non_empty_string_field(obj, "module", tool)?;
            let cursor = optional_non_empty_string_field(obj, "cursor", tool)?;
            let node_ids = optional_string_array_field(obj, "nodeIds", tool)?;
            let symbols = optional_string_array_field(obj, "symbols", tool)?;

            if node_id.is_none()
                && symbol.is_none()
                && file.is_none()
                && module.is_none()
                && cursor.is_none()
                && node_ids.is_empty()
                && symbols.is_empty()
            {
                return Err(WorkspaceError::invalid_invocation(
                    "ket_read requires at least one target (nodeId, symbol, nodeIds, symbols, file, module, or cursor)",
                ));
            }
            if let Some(m) = module {
                check_read_module_scope(actor_id, policy, cert_scope, m)?;
            }
            if let Some(nid) = node_id {
                check_symbol_or_node_ref_scope(ws, actor_id, policy, cert_scope, nid, false)?;
            }
            if let Some(sym) = symbol {
                check_symbol_or_node_ref_scope(ws, actor_id, policy, cert_scope, sym, false)?;
            }
            for nid in node_ids {
                check_symbol_or_node_ref_scope(ws, actor_id, policy, cert_scope, nid, false)?;
            }
            for sym in symbols {
                check_symbol_or_node_ref_scope(ws, actor_id, policy, cert_scope, sym, false)?;
            }
            if let Some(f) = file {
                check_file_scope(ws, actor_id, policy, cert_scope, f, module, false)?;
            }
        }
        "ket_search" | "ket_explore" => {
            ensure_non_empty_read_scope(actor_id, policy, cert_scope)?;
            let module = optional_non_empty_string_field(obj, "module", tool)?;
            let file = optional_non_empty_string_field(obj, "file", tool)?;
            if let Some(m) = module {
                check_read_module_scope(actor_id, policy, cert_scope, m)?;
            }
            if let Some(f) = file {
                check_file_scope(ws, actor_id, policy, cert_scope, f, module, false)?;
            }
            if tool == "ket_search" {
                if let Some(target) = optional_non_empty_string_field(obj, "callersOf", tool)? {
                    check_symbol_or_node_ref_scope(
                        ws, actor_id, policy, cert_scope, target, false,
                    )?;
                }
                if let Some(target) = optional_non_empty_string_field(obj, "calleesOf", tool)? {
                    check_symbol_or_node_ref_scope(
                        ws, actor_id, policy, cert_scope, target, false,
                    )?;
                }
            }
        }
        "ket_changes" => {
            ensure_non_empty_read_scope(actor_id, policy, cert_scope)?;
            let module = optional_non_empty_string_field(obj, "module", tool)?;
            let node_id = optional_non_empty_string_field(obj, "nodeId", tool)?;
            let symbol = optional_non_empty_string_field(obj, "symbol", tool)?;
            let track = optional_non_empty_string_field(obj, "track", tool)?;
            let node_ids = optional_string_array_field(obj, "nodeIds", tool)?;
            let symbols = optional_string_array_field(obj, "symbols", tool)?;
            if let Some(m) = module {
                check_read_module_scope(actor_id, policy, cert_scope, m)?;
            }
            if let Some(t) = track {
                check_track_scope(actor_id, cert_scope, t)?;
            }
            if let Some(nid) = node_id {
                check_symbol_or_node_ref_scope(ws, actor_id, policy, cert_scope, nid, false)?;
            }
            if let Some(sym) = symbol {
                check_symbol_or_node_ref_scope(ws, actor_id, policy, cert_scope, sym, false)?;
            }
            for nid in node_ids {
                check_symbol_or_node_ref_scope(ws, actor_id, policy, cert_scope, nid, false)?;
            }
            for sym in symbols {
                check_symbol_or_node_ref_scope(ws, actor_id, policy, cert_scope, sym, false)?;
            }
        }
        "ket_check" => {
            if let Some(track) = optional_non_empty_string_field(obj, "targetTrack", tool)? {
                check_track_scope(actor_id, cert_scope, track)?;
            }
            if mcp_check_has_edit_payload(args) {
                enforce_edit_or_batch_scope(ws, actor_id, policy, cert_scope, obj, tool)?;
            } else {
                ensure_non_empty_read_scope(actor_id, policy, cert_scope)?;
                let module = optional_non_empty_string_field(obj, "module", tool)?;
                let node_id = optional_non_empty_string_field(obj, "nodeId", tool)?;
                let symbol = optional_non_empty_string_field(obj, "symbol", tool)?;
                let file = optional_non_empty_string_field(obj, "file", tool)?;
                if let Some(m) = module {
                    check_read_module_scope(actor_id, policy, cert_scope, m)?;
                }
                if let Some(nid) = node_id {
                    check_symbol_or_node_ref_scope(ws, actor_id, policy, cert_scope, nid, false)?;
                }
                if let Some(sym) = symbol {
                    check_symbol_or_node_ref_scope(ws, actor_id, policy, cert_scope, sym, false)?;
                }
                if let Some(f) = file {
                    check_file_scope(ws, actor_id, policy, cert_scope, f, module, false)?;
                }
            }
        }
        "ket_edit" | "ket_land" => {
            let target_track = optional_non_empty_string_field(obj, "targetTrack", tool)?
                .map_or_else(|| ws.default_landing_track(), str::to_owned);
            check_track_scope(actor_id, cert_scope, &target_track)?;
            if obj.get("reconcileOnly").and_then(Value::as_bool) != Some(true) {
                if let Some(raw_signed) = obj.get("signedChangeSet").filter(|v| !v.is_null()) {
                    enforce_signed_change_set_scope(
                        ws,
                        actor_id,
                        policy,
                        cert_scope,
                        raw_signed,
                        tool,
                    )?;
                } else {
                    enforce_edit_or_batch_scope(ws, actor_id, policy, cert_scope, obj, tool)?;
                }
            }
        }
        "ket_resolve" | "ket_resolve_superposition" => {
            ensure_non_empty_write_scope(actor_id, policy, cert_scope)?;
            if obj.get("reconcileOnly").and_then(Value::as_bool) != Some(true) {
                if let Some(raw_signed) = obj.get("signedChangeSet").filter(|v| !v.is_null()) {
                    enforce_signed_change_set_scope(
                        ws,
                        actor_id,
                        policy,
                        cert_scope,
                        raw_signed,
                        tool,
                    )?;
                } else {
                    check_edit_target_object(ws, actor_id, policy, cert_scope, obj, tool, true)?;
                }
            }
        }
        "ket_migration_status" => {
            ensure_non_empty_read_scope(actor_id, policy, cert_scope)?;
            if let Some(nid) = optional_non_empty_string_field(obj, "nodeId", tool)? {
                check_symbol_or_node_ref_scope(ws, actor_id, policy, cert_scope, nid, false)?;
            }
            if let Some(sym) = optional_non_empty_string_field(obj, "symbol", tool)? {
                check_symbol_or_node_ref_scope(ws, actor_id, policy, cert_scope, sym, false)?;
            }
        }
        "ket_migration_register" | "ket_migration_verify" | "ket_migration_cutover" => {
            ensure_non_empty_write_scope(actor_id, policy, cert_scope)?;
            check_edit_target_object(ws, actor_id, policy, cert_scope, obj, tool, true)?;
            if let Some(target_mod) = optional_non_empty_string_field(obj, "targetModule", tool)? {
                let synth = format!("{target_mod}::*");
                check_write_module_and_node_scope(actor_id, policy, cert_scope, &synth, target_mod)?;
            }
            if let Some(target_nid) = optional_non_empty_string_field(obj, "targetNodeId", tool)? {
                check_symbol_or_node_ref_scope(ws, actor_id, policy, cert_scope, target_nid, true)?;
            }
            if let Some(target_sym) = optional_non_empty_string_field(obj, "targetSymbol", tool)? {
                check_symbol_or_node_ref_scope(ws, actor_id, policy, cert_scope, target_sym, true)?;
            }
        }
        "ket_pin_counterexample" => {
            ensure_non_empty_write_scope(actor_id, policy, cert_scope)?;
            let target_nodes = optional_string_array_field(obj, "targetNodes", tool)?;
            for target in target_nodes {
                check_symbol_or_node_ref_scope(ws, actor_id, policy, cert_scope, target, true)?;
            }
        }
        "ket_proposal_approve" => {
            let track = optional_non_empty_string_field(obj, "targetTrack", tool)?
                .or(optional_non_empty_string_field(obj, "track", tool)?)
                .or(optional_non_empty_string_field(obj, "baseTrack", tool)?)
                .map_or_else(
                    || {
                        obj.get("slug")
                            .and_then(Value::as_str)
                            .and_then(|slug| ws.tracks.proposals.get(slug))
                            .map_or_else(
                                || {
                                    ws.tracks
                                        .default_proposal_base
                                        .clone()
                                        .unwrap_or_else(|| ws.default_landing_track())
                                },
                                |p| p.base_track.clone(),
                            )
                    },
                    str::to_owned,
                );
            if !policy.can_approve_proposals
                || !allows_pattern(&policy.can_approve_tracks, &track)
                || cert_scope
                    .is_some_and(|s| !s.can_approve_proposals || !allows_pattern(&s.allowed_tracks, &track))
            {
                return Err(WorkspaceError::permission_denied(format!(
                    "Actor '{actor_id}' lacks proposal approval capability for track '{track}'"
                ))
                .with_details(json!({
                    "kind": "capability_denied",
                    "operation": "approve_track",
                    "track": track,
                })));
            }
        }
        "ket_integrate" => {
            ensure_non_empty_write_scope(actor_id, policy, cert_scope)?;
            let track = optional_non_empty_string_field(obj, "toTrack", tool)?
                .map_or_else(
                    || {
                        obj.get("proposalSlug")
                            .and_then(Value::as_str)
                            .and_then(|slug| ws.tracks.proposals.get(slug))
                            .map_or_else(
                                || {
                                    ws.tracks
                                        .default_proposal_base
                                        .clone()
                                        .unwrap_or_else(|| ws.default_landing_track())
                                },
                                |p| p.base_track.clone(),
                            )
                    },
                    str::to_owned,
                );
            check_track_scope(actor_id, cert_scope, &track)?;
        }
        "ket_proposal_create"
        | "ket_proposal_combine"
        | "ket_proposal_revise"
        | "ket_proposal_review"
        | "ket_proposal_withdraw"
        | "ket_proposal_verify" => {
            ensure_non_empty_write_scope(actor_id, policy, cert_scope)?;
            if let Some(base_track) = optional_non_empty_string_field(obj, "baseTrack", tool)? {
                check_track_scope(actor_id, cert_scope, base_track)?;
            }
            for patch_id in optional_string_array_field(obj, "patchIds", tool)? {
                if let Some(patch) = ws.tracks.patch_catalog.get(patch_id) {
                    for op in &patch.mutates {
                        if let ket_core::GraphOp::AddNode { node } = op {
                            check_node_write_scope(actor_id, policy, cert_scope, node)?;
                        } else {
                            let tid = op.target_node_id();
                            if let Some(node) = ws.repo.graph.get_node(tid) {
                                check_node_write_scope(actor_id, policy, cert_scope, node)?;
                            }
                        }
                    }
                }
            }
        }
        "ket_goal_create" | "ket_goal_complete" | "ket_goal_revert" => {
            ensure_non_empty_write_scope(actor_id, policy, cert_scope)?;
            if let Some(track) = optional_non_empty_string_field(obj, "track", tool)? {
                check_track_scope(actor_id, cert_scope, track)?;
            }
            for track in optional_string_array_field(obj, "targetTracks", tool)? {
                check_track_scope(actor_id, cert_scope, track)?;
            }
        }
        "ket_excise_actor" => {
            if !policy.can_manage_policy || !policy.can_excise_actors {
                return Err(WorkspaceError::permission_denied(format!(
                    "Actor '{actor_id}' lacks actor excision capability"
                ))
                .with_details(json!({
                    "kind": "capability_denied",
                    "operation": "manage_policy",
                    "tool": tool,
                })));
            }
        }
        "ket_track_show" => {
            if let Some(name) = optional_non_empty_string_field(obj, "name", tool)? {
                check_track_scope(actor_id, cert_scope, name)?;
            }
        }
        "ket_status" | "ket_list_nodes" | "ket_diff" | "ket_story" => {
            ensure_non_empty_read_scope(actor_id, policy, cert_scope)?;
        }
        _ => match kind {
            McpToolKind::ManagePolicy => {
                if !policy.can_manage_policy {
                    return Err(WorkspaceError::permission_denied(format!(
                        "Actor '{actor_id}' lacks policy management capability for '{tool}'"
                    ))
                    .with_details(json!({
                        "kind": "capability_denied",
                        "operation": "manage_policy",
                        "tool": tool,
                    })));
                }
            }
            McpToolKind::MutateWorkspace | McpToolKind::MutatePatch => {
                ensure_non_empty_write_scope(actor_id, policy, cert_scope)?;
            }
            McpToolKind::ReadOnly | McpToolKind::ReadPrepareCapable | McpToolKind::ApproveTrack => {
            }
        },
    }

    Ok(())
}

fn enforce_signed_change_set_scope(
    ws: &KetWorkspaceServer,
    actor_id: &str,
    policy: &CapabilityPolicy,
    cert_scope: Option<&CertScope>,
    raw_signed: &Value,
    tool: &str,
) -> WorkspaceResult<()> {
    ensure_non_empty_write_scope(actor_id, policy, cert_scope)?;
    let signed: ket_crypto::change_set::SignedChangeSet =
        serde_json::from_value(raw_signed.clone()).map_err(|e| {
            WorkspaceError::invalid_invocation(format!(
                "MCP tool '{tool}' field 'signedChangeSet' is invalid: {e}"
            ))
        })?;
    check_track_scope(
        actor_id,
        cert_scope,
        &signed.envelope.header.authorization_context.target_track,
    )?;
    for member in &signed.members {
        for op in &member.mutates {
            if let ket_core::GraphOp::AddNode { node } = op {
                check_node_write_scope(actor_id, policy, cert_scope, node)?;
            } else {
                let target_id = op.target_node_id();
                if let Some(node) = ws.repo.graph.get_node(target_id) {
                    check_node_write_scope(actor_id, policy, cert_scope, node)?;
                } else {
                    check_symbol_or_node_ref_scope(
                        ws, actor_id, policy, cert_scope, target_id, true,
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn enforce_edit_or_batch_scope(
    ws: &KetWorkspaceServer,
    actor_id: &str,
    policy: &CapabilityPolicy,
    cert_scope: Option<&CertScope>,
    obj: &Map<String, Value>,
    tool: &str,
) -> WorkspaceResult<()> {
    ensure_non_empty_write_scope(actor_id, policy, cert_scope)?;
    if let Some(raw_changes) = obj.get("changes").filter(|v| !v.is_null()) {
        let arr = raw_changes.as_array().ok_or_else(|| {
            WorkspaceError::invalid_invocation(format!(
                "MCP tool '{tool}' field 'changes' must be a non-empty array of change objects"
            ))
        })?;
        if arr.is_empty() {
            return Err(WorkspaceError::invalid_invocation(format!(
                "MCP tool '{tool}' field 'changes' must not be empty"
            )));
        }
        for (idx, item) in arr.iter().enumerate() {
            let item_obj = item.as_object().ok_or_else(|| {
                WorkspaceError::invalid_invocation(format!(
                    "MCP tool '{tool}' changes[{idx}] must be a JSON object"
                ))
            })?;
            check_edit_target_object(ws, actor_id, policy, cert_scope, item_obj, tool, true)?;
        }
        check_edit_target_object(ws, actor_id, policy, cert_scope, obj, tool, false)?;
    } else {
        check_edit_target_object(ws, actor_id, policy, cert_scope, obj, tool, true)?;
    }
    Ok(())
}

/// Bind and validate actor/cert fields on [`DryCheckRequest`] against `verified`.
pub(crate) fn bind_and_validate_dry_check(
    verified: &VerifiedCallerAuthority,
    req: &mut DryCheckRequest,
) -> WorkspaceResult<()> {
    let verified_actor = verified.actor_id();
    if let Some(ref claimed) = req.actor_id {
        if claimed.trim() != verified_actor {
            return Err(WorkspaceError::permission_denied(format!(
                "workspace.dry_check actorId '{claimed}' does not match authenticated caller '{verified_actor}'"
            ))
            .with_details(json!({
                "kind": "identity_confusion",
                "claimedActorId": claimed,
                "verifiedActorId": verified_actor,
            })));
        }
    } else {
        req.actor_id = Some(verified_actor.to_owned());
    }
    match verified {
        VerifiedCallerAuthority::Agent(agent) => {
            if let Some(ref cert) = req.cert {
                if cert.cert_id != agent.cert_id
                    || cert.actor_id != agent.actor_id
                    || cert_digest_sha256(cert) != agent.cert_digest_sha256
                {
                    return Err(WorkspaceError::permission_denied(format!(
                        "workspace.dry_check cert '{}' does not match authenticated agent certificate '{}'",
                        cert.cert_id, agent.cert_id
                    )));
                }
            } else {
                req.cert.clone_from(&agent.effective_policy.cert);
            }
            if let Some(ref track) = req.target_track {
                check_track_scope(
                    verified_actor,
                    agent
                        .effective_policy
                        .cert
                        .as_ref()
                        .and_then(|c| c.scope.as_ref()),
                    track,
                )?;
            }
        }
        VerifiedCallerAuthority::Human(_) => {
            if req.cert.is_some() {
                return Err(WorkspaceError::permission_denied(format!(
                    "Enrolled human caller '{verified_actor}' cannot supply an agent certificate in workspace.dry_check"
                )));
            }
        }
    }
    Ok(())
}

/// Enforce read module scope for [`LensCheckEditRequest`] against live `ws`.
pub(crate) fn enforce_check_edit_scope(
    ws: &KetWorkspaceServer,
    verified: &VerifiedCallerAuthority,
    req: &LensCheckEditRequest,
) -> WorkspaceResult<()> {
    let (policy, cert_scope) = caller_policy_and_scope(verified);
    check_file_scope(
        ws,
        verified.actor_id(),
        policy,
        cert_scope,
        &req.rel_path,
        None,
        false,
    )
}

fn decode_uri_component_simple(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Refine stateless policy for `resources/read` and `resources/subscribe` against the live graph.
pub(crate) fn refine_mcp_resource_policy_with_workspace(
    ws: &KetWorkspaceServer,
    method: &str,
    params: &Value,
    policy: &mut ServerOperationPolicy,
) {
    let Some(uri) = params.get("uri").and_then(Value::as_str) else {
        return;
    };
    let resolved_module = if let Some(node_id) = uri.strip_prefix("ket://node/") {
        ws.repo
            .graph
            .get_node(node_id)
            .map(|n| n.module.to_string())
    } else if let Some(sym_raw) = uri.strip_prefix("ket://symbol/") {
        let sym = decode_uri_component_simple(sym_raw);
        resolve_symbol_or_node_targets(ws, &sym)
            .into_iter()
            .next()
            .map(|n| n.module.to_string())
            .or_else(|| sym.split_once("::").map(|(m, _)| m.to_owned()))
    } else {
        None
    };
    if let Some(module) = resolved_module {
        policy.required_operation = if method == "resources/subscribe" {
            AgentOperation::SubscribeEvents {
                module: Some(module),
            }
        } else {
            AgentOperation::ReadModule { module }
        };
    }
}

/// Bind `actorId` and verified certificate fields on MCP `resources/*` requests to `verified`,
/// rejecting any conflicting or forged caller identity fail-closed.
pub(crate) fn bind_and_validate_mcp_resource_caller(
    method: &str,
    params: &mut Value,
    verified: &VerifiedCallerAuthority,
) -> WorkspaceResult<()> {
    if params.is_null() {
        *params = json!({});
    }
    let obj = params.as_object_mut().ok_or_else(|| {
        WorkspaceError::invalid_invocation(format!(
            "MCP {method} params must be a JSON object"
        ))
    })?;
    let verified_actor = verified.actor_id();
    if let Some(raw) = obj.get("actorId") {
        let Some(claimed) = raw.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(WorkspaceError::permission_denied(format!(
                "MCP {method} actorId must be a non-empty string matching authenticated caller '{verified_actor}'"
            )));
        };
        if claimed != verified_actor {
            return Err(WorkspaceError::permission_denied(format!(
                "MCP {method} actorId '{claimed}' does not match authenticated caller '{verified_actor}'"
            ))
            .with_details(json!({
                "kind": "identity_confusion",
                "method": method,
                "claimedActorId": claimed,
                "verifiedActorId": verified_actor,
            })));
        }
    }
    obj.insert("actorId".to_owned(), json!(verified_actor));

    match verified {
        VerifiedCallerAuthority::Agent(agent) => {
            if let Some(val) = obj.get("cert").filter(|v| !v.is_null()) {
                let cert: ShortLivedCert = serde_json::from_value(val.clone()).map_err(|e| {
                    WorkspaceError::permission_denied(format!(
                        "MCP {method} cert is invalid: {e}"
                    ))
                })?;
                if cert.cert_id != agent.cert_id
                    || cert.actor_id != agent.actor_id
                    || cert_digest_sha256(&cert) != agent.cert_digest_sha256
                {
                    return Err(WorkspaceError::permission_denied(format!(
                        "MCP {method} cert '{}' does not match authenticated agent certificate '{}'",
                        cert.cert_id, agent.cert_id
                    ))
                    .with_details(json!({
                        "kind": "identity_confusion",
                        "method": method,
                    })));
                }
            }
            if let Some(cert_ref) = obj.get("certRef").filter(|v| !v.is_null()) {
                let ref_id = cert_ref.get("certId").and_then(Value::as_str);
                let ref_digest = cert_ref.get("certDigest").and_then(Value::as_str);
                if ref_id != Some(agent.cert_id.as_str())
                    || ref_digest != Some(agent.cert_digest_sha256.as_str())
                {
                    return Err(WorkspaceError::permission_denied(format!(
                        "MCP {method} certRef does not match authenticated agent certificate '{}'",
                        agent.cert_id
                    )));
                }
            }
            obj.remove("certRef");
            if let Some(ref verified_cert) = agent.effective_policy.cert {
                let cert_val = serde_json::to_value(verified_cert).map_err(|e| {
                    WorkspaceError::general(format!("Encode verified agent certificate: {e}"))
                })?;
                obj.insert("cert".to_owned(), cert_val);
            }
        }
        VerifiedCallerAuthority::Human(_) => {
            for field in ["cert", "certRef"] {
                if obj.get(field).is_some_and(|v| !v.is_null()) {
                    return Err(WorkspaceError::permission_denied(format!(
                        "Enrolled human caller '{verified_actor}' cannot supply agent field '{field}' in '{method}'"
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Enforce live read/track/confidentiality scope for MCP `resources/read` and `resources/subscribe`.
pub(crate) fn enforce_mcp_resource_scope_on_workspace(
    ws: &KetWorkspaceServer,
    verified: &VerifiedCallerAuthority,
    method: &str,
    params: &Value,
) -> WorkspaceResult<()> {
    let uri = params
        .get("uri")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            WorkspaceError::invalid_invocation(format!("MCP {method} requires params.uri"))
        })?;
    let actor_id = verified.actor_id();
    let (policy, cert_scope) = caller_policy_and_scope(verified);
    ensure_non_empty_read_scope(actor_id, policy, cert_scope)?;

    if let Some(node_id) = uri.strip_prefix("ket://node/") {
        check_symbol_or_node_ref_scope(ws, actor_id, policy, cert_scope, node_id, false)?;
    } else if let Some(sym_raw) = uri.strip_prefix("ket://symbol/") {
        let sym = decode_uri_component_simple(sym_raw);
        check_symbol_or_node_ref_scope(ws, actor_id, policy, cert_scope, &sym, false)?;
    } else if let Some(track_raw) = uri.strip_prefix("ket://track/") {
        let track = decode_uri_component_simple(track_raw);
        check_track_scope(actor_id, cert_scope, &track)?;
    }
    Ok(())
}

/// Filter and redact a replayed service event for `verified` and optional `module_filter` so
/// disjoint agents never observe restricted modules, nodes, tracks, or sensitive payloads.
pub(crate) fn filter_and_redact_event_for_caller(
    event: &Value,
    verified: &VerifiedCallerAuthority,
    module_filter: Option<&str>,
) -> Option<Value> {
    let (policy, cert_scope) = caller_policy_and_scope(verified);
    let actor_id = verified.actor_id();
    let payload = event.get("payload").unwrap_or(&Value::Null);
    let is_global_reset = payload
        .get("isGlobalReset")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if is_global_reset {
        return Some(json!({
            "seq": event["seq"],
            "type": event["type"],
            "workspaceId": event["workspaceId"],
            "timestampUnix": event["timestampUnix"],
            "payload": {
                "isGlobalReset": true,
                "frontier": payload.get("frontier").cloned().unwrap_or(Value::Null),
                "eventKind": payload.get("eventKind").cloned().unwrap_or_else(|| json!("security.access_changed")),
            },
        }));
    }

    let allows_mod = |m: &str| -> bool {
        let filter_ok = module_filter.is_none_or(|f| allows_module_pattern(&[f.to_owned()], m));
        filter_ok && check_read_module_scope(actor_id, policy, cert_scope, m).is_ok()
    };

    let raw_modules: Vec<String> = payload
        .get("affectedModules")
        .and_then(Value::as_array)
        .map_or_default(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        });
    let raw_tracks: Vec<String> = payload
        .get("affectedTracks")
        .and_then(Value::as_array)
        .map_or_default(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        });

    let allowed_modules: Vec<String> = raw_modules
        .iter()
        .filter(|m| allows_mod(m))
        .cloned()
        .collect();
    if !raw_modules.is_empty() && allowed_modules.is_empty() {
        return None;
    }

    let allowed_tracks: Vec<String> = raw_tracks
        .iter()
        .filter(|t| check_track_scope(actor_id, cert_scope, t).is_ok())
        .cloned()
        .collect();
    if !raw_tracks.is_empty() && allowed_tracks.is_empty() {
        return None;
    }

    if raw_modules.is_empty() {
        if let Some(mf) = module_filter {
            if !allows_mod(mf) {
                return None;
            }
        }
    }

    let mut sanitized_payload = serde_json::Map::new();
    for key in [
        "operation",
        "tool",
        "method",
        "eventKind",
        "frontier",
        "goalId",
    ] {
        if let Some(v) = payload.get(key) {
            if !v.is_null() {
                sanitized_payload.insert(key.to_owned(), v.clone());
            }
        }
    }
    if !allowed_modules.is_empty() {
        sanitized_payload.insert("affectedModules".to_owned(), json!(allowed_modules));
    }
    if !allowed_tracks.is_empty() {
        sanitized_payload.insert("affectedTracks".to_owned(), json!(allowed_tracks));
    }
    if let Some(nodes) = payload.get("affectedNodes").and_then(Value::as_array) {
        let filtered_nodes: Vec<Value> = nodes
            .iter()
            .filter(|n| {
                n.as_str().is_some_and(|nid| {
                    let mod_part = nid.split_once("::").map(|(m, _)| m);
                    mod_part.map_or(
                        raw_modules.is_empty() || !allowed_modules.is_empty(),
                        allows_mod,
                    )
                })
            })
            .cloned()
            .collect();
        if !filtered_nodes.is_empty() {
            sanitized_payload.insert("affectedNodes".to_owned(), json!(filtered_nodes));
        }
    }

    Some(json!({
        "seq": event["seq"],
        "type": event["type"],
        "workspaceId": event["workspaceId"],
        "timestampUnix": event["timestampUnix"],
        "payload": Value::Object(sanitized_payload),
    }))
}
