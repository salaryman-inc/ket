//! On-demand `ket_check` argument parsing, target/witness selection, read-ACL enforcement,
//! and scope-aware diagnostic sanitization.

use super::read::{classify_node_read_access, NodeReadAccess};
use ket_core::{
    NodeId, RedactionRegistry, SemanticGraph, SemanticNode, VerificationResult, Witness,
    REDACTED_OPAQUE_SCOPE_MARKER,
};
use ket_crypto::CapabilityPolicy;
use ket_lang::suites::{discover_suite_infos, TestPolicy};
use ket_lang::surgical::{
    effective_file_path, infer_file_language, infer_module_name, normalize_rel_path,
    resolve_file_nodes, resolve_symbol_alias,
};
use serde_json::Value;
use std::collections::BTreeSet;

const REDACTED_RESTRICTED_DIAGNOSTIC: &str = "[REDACTED: diagnostic in restricted module]";

/// Returns `true` when `args` carries an edit payload (`code`, `edits`, `patch`, or `changes`).
pub(super) fn has_edit_payload(args: &Value) -> bool {
    ["code", "edits", "patch", "changes"]
        .iter()
        .any(|key| args.get(*key).is_some_and(|v| !v.is_null()))
}

/// Fail closed when on-demand-only flags are combined with an edit payload in `ket_check`.
pub(super) fn reject_on_demand_flags_in_edit_mode(args: &Value) -> Result<(), String> {
    for field in ["witnessId", "witnessIds", "testsOnly", "typecheckOnly"] {
        if args.get(field).is_some_and(|v| !v.is_null()) {
            return Err(format!(
                "ket_check cannot combine `{field}` with an edit payload (`code`/`edits`/`patch`/`changes`)"
            ));
        }
    }
    Ok(())
}

/// Parsed options for an on-demand `ket_check` invocation against the live Frontier.
#[derive(Debug, Clone)]
pub(super) struct OnDemandCheckOptions {
    pub(super) tests_only: bool,
    pub(super) typecheck_only: bool,
    pub(super) fresh: bool,
    pub(super) requested_witness_ids: Vec<String>,
    pub(super) node_id: Option<String>,
    pub(super) symbol: Option<String>,
    pub(super) file: Option<String>,
    pub(super) module: Option<String>,
    pub(super) target_track: Option<String>,
}

fn parse_optional_bool(args: &Value, key: &str) -> Result<bool, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("ket_check: `{key}` must be a boolean")),
    }
}

fn parse_optional_non_empty_str(args: &Value, key: &str) -> Result<Option<String>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Err(format!("ket_check: `{key}` must not be empty"));
            }
            Ok(Some(trimmed.to_string()))
        }
        Some(_) => Err(format!("ket_check: `{key}` must be a string")),
    }
}

fn parse_requested_witness_ids(args: &Value) -> Result<Vec<String>, String> {
    let mut ids = Vec::new();
    let mut seen = BTreeSet::new();
    if let Some(single) = parse_optional_non_empty_str(args, "witnessId")? {
        if seen.insert(single.clone()) {
            ids.push(single);
        }
    }
    if let Some(raw) = args.get("witnessIds").filter(|v| !v.is_null()) {
        let arr = raw
            .as_array()
            .ok_or_else(|| "ket_check: `witnessIds` must be an array of witness IDs".to_string())?;
        if arr.is_empty() {
            return Err("ket_check: `witnessIds` must not be empty".to_string());
        }
        for (idx, item) in arr.iter().enumerate() {
            let s = item
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    format!("ket_check: `witnessIds[{idx}]` must be a non-empty string")
                })?;
            if seen.insert(s.to_string()) {
                ids.push(s.to_string());
            }
        }
    }
    Ok(ids)
}

/// Parse and validate all arguments for on-demand `ket_check` mode.
pub(super) fn parse_on_demand_options(args: &Value) -> Result<OnDemandCheckOptions, String> {
    if args.get("removedWitnesses").is_some_and(|v| !v.is_null()) {
        return Err("ket_check: `removedWitnesses` requires an edit payload".to_string());
    }
    if args.get("witnesses").is_some_and(|v| !v.is_null()) {
        return Err(
            "ket_check: inline `witnesses` requires an edit payload; use `witnessId` or `witnessIds` for on-demand execution"
                .to_string(),
        );
    }
    let tests_only = parse_optional_bool(args, "testsOnly")?;
    let typecheck_only = parse_optional_bool(args, "typecheckOnly")?;
    let fresh = parse_optional_bool(args, "fresh")?;
    if tests_only && typecheck_only {
        return Err("ket_check: cannot set both `testsOnly` and `typecheckOnly`".to_string());
    }
    let requested_witness_ids = parse_requested_witness_ids(args)?;
    if typecheck_only && !requested_witness_ids.is_empty() {
        return Err(
            "ket_check: cannot combine `typecheckOnly: true` with `witnessId`/`witnessIds`"
                .to_string(),
        );
    }
    let node_id = parse_optional_non_empty_str(args, "nodeId")?;
    let symbol = parse_optional_non_empty_str(args, "symbol")?;
    let file = parse_optional_non_empty_str(args, "file")?;
    let module = parse_optional_non_empty_str(args, "module")?;
    let target_track = parse_optional_non_empty_str(args, "targetTrack")?;
    Ok(OnDemandCheckOptions {
        tests_only,
        typecheck_only,
        fresh,
        requested_witness_ids,
        node_id,
        symbol,
        file,
        module,
        target_track,
    })
}

/// Resolved scope filter for on-demand `ket_check`.
#[derive(Debug, Clone, Default)]
pub(super) struct OnDemandScope {
    pub(super) has_scope: bool,
    pub(super) target_node_ids: BTreeSet<NodeId>,
    pub(super) target_files: BTreeSet<String>,
    pub(super) target_modules: BTreeSet<String>,
}

fn check_node_visible_for_check(
    node: &SemanticNode,
    actor_policy: Option<&CapabilityPolicy>,
    actor_id: &str,
) -> Result<(), String> {
    if classify_node_read_access(node, actor_policy) == NodeReadAccess::Denied {
        return Err(format!(
            "Actor {actor_id} lacks read access to target node in restricted module"
        ));
    }
    Ok(())
}

/// Resolve optional `nodeId`, `symbol`, `file`, and `module` filters against `graph` while
/// enforcing read ACLs and confidentiality scopes fail-closed.
///
/// Returns `Err` for invalid/unknown targets (JSON-RPC error) and `Ok(Err(reason))` for
/// read-ACL/confidentiality rejections (`security_rejected`).
pub(super) fn resolve_on_demand_scope(
    graph: &SemanticGraph,
    opts: &OnDemandCheckOptions,
    actor_policy: Option<&CapabilityPolicy>,
    actor_id: &str,
) -> Result<Result<OnDemandScope, String>, String> {
    let mut scope = OnDemandScope::default();

    if opts.node_id.is_some() || opts.symbol.is_some() {
        scope.has_scope = true;
        let resolved_node_id = match (&opts.node_id, &opts.symbol) {
            (Some(nid), Some(sym)) => {
                let a = resolve_symbol_alias(graph, nid)
                    .ok_or_else(|| format!("Unknown nodeId: '{nid}'"))?;
                let b = resolve_symbol_alias(graph, sym)
                    .ok_or_else(|| format!("Unknown symbol: '{sym}'"))?;
                if a != b {
                    return Err(format!(
                        "Conflicting `nodeId` ('{nid}') and `symbol` ('{sym}') refer to different nodes"
                    ));
                }
                a
            }
            (Some(nid), None) => resolve_symbol_alias(graph, nid)
                .ok_or_else(|| format!("Unknown nodeId: '{nid}'"))?,
            (None, Some(sym)) => resolve_symbol_alias(graph, sym)
                .ok_or_else(|| format!("Unknown symbol: '{sym}'"))?,
            (None, None) => unreachable!(),
        };
        let node = graph
            .get_node(&resolved_node_id)
            .ok_or_else(|| format!("Unknown nodeId: '{resolved_node_id}'"))?;
        if let Err(reason) = check_node_visible_for_check(node, actor_policy, actor_id) {
            return Ok(Err(reason));
        }
        scope.target_node_ids.insert(node.id.clone());
        scope.target_modules.insert(node.module.to_string());
        if let Some(fp) = effective_file_path(node) {
            scope.target_files.insert(fp);
        }
    }

    if let Some(ref raw_file) = opts.file {
        scope.has_scope = true;
        let (resolved_path, nodes) = resolve_file_nodes(graph, raw_file);
        if nodes.is_empty() {
            if let Some(policy) = actor_policy {
                let inferred_mod = infer_file_language(&resolved_path)
                    .map(|lang| infer_module_name(&resolved_path, lang));
                if let Some(m) = inferred_mod {
                    if !policy.allows_read_module(&m) {
                        return Ok(Err(format!(
                            "Actor {actor_id} lacks read access to module '{m}'"
                        )));
                    }
                }
            }
            return Err(format!("Unknown file: '{raw_file}'"));
        }
        for node in nodes {
            if let Err(reason) = check_node_visible_for_check(node, actor_policy, actor_id) {
                return Ok(Err(reason));
            }
            scope.target_node_ids.insert(node.id.clone());
            scope.target_modules.insert(node.module.to_string());
            if let Some(fp) = effective_file_path(node) {
                scope.target_files.insert(fp);
            }
        }
        scope
            .target_files
            .insert(normalize_rel_path(&resolved_path));
    }

    if let Some(ref module) = opts.module {
        scope.has_scope = true;
        if let Some(policy) = actor_policy {
            if !policy.allows_read_module(module) {
                return Ok(Err(format!(
                    "Actor {actor_id} lacks read access to module '{module}'"
                )));
            }
        }
        let nodes = graph.get_nodes_by_module(module);
        if nodes.is_empty() {
            return Err(format!("Unknown module: '{module}'"));
        }
        for node in nodes {
            if let Err(reason) = check_node_visible_for_check(node, actor_policy, actor_id) {
                return Ok(Err(reason));
            }
            scope.target_node_ids.insert(node.id.clone());
            if let Some(fp) = effective_file_path(node) {
                scope.target_files.insert(fp);
            }
        }
        scope.target_modules.insert(module.clone());
    }

    Ok(Ok(scope))
}

fn is_witness_visible(
    graph: &SemanticGraph,
    witness: &Witness,
    backing_node_id: Option<&str>,
    actor_policy: Option<&CapabilityPolicy>,
) -> bool {
    if let Some(nid) = backing_node_id {
        if graph
            .get_node(nid)
            .is_some_and(|n| classify_node_read_access(n, actor_policy) == NodeReadAccess::Denied)
        {
            return false;
        }
    }
    !witness.target_nodes.iter().any(|tid| {
        graph
            .get_node(tid)
            .is_some_and(|n| classify_node_read_access(n, actor_policy) == NodeReadAccess::Denied)
    })
}

/// Selected registered witnesses and discovered project test suites for an on-demand `ket_check`.
#[derive(Debug, Clone)]
pub(super) struct OnDemandWitnessSelection {
    pub(super) registered_witnesses: Vec<Witness>,
    pub(super) selected_suite_ids: Option<BTreeSet<String>>,
    pub(super) run_suites: bool,
    pub(super) run_static_witnesses: bool,
    pub(super) selected_witness_ids: Vec<String>,
}

/// Select the registered witnesses and project test suites to execute in on-demand `ket_check`,
/// failing closed on unknown `witnessId`, missing suite runners, or unauthorized targets.
#[allow(clippy::too_many_arguments)]
pub(super) fn select_on_demand_witnesses(
    repo: &ket_core::KetRepo,
    registry: &ket_lang::LanguageRegistry,
    tests: &TestPolicy,
    opts: &OnDemandCheckOptions,
    scope: &OnDemandScope,
    actor_policy: Option<&CapabilityPolicy>,
    actor_id: &str,
) -> Result<Result<OnDemandWitnessSelection, String>, String> {
    if opts.typecheck_only {
        return Ok(Ok(OnDemandWitnessSelection {
            registered_witnesses: Vec::new(),
            selected_suite_ids: Some(BTreeSet::new()),
            run_suites: false,
            run_static_witnesses: false,
            selected_witness_ids: Vec::new(),
        }));
    }

    let mut discovered = discover_suite_infos(&repo.graph)?;
    if !tests.runner_plugins.is_empty() {
        let mut seen: BTreeSet<String> = discovered.iter().map(|s| s.witness.id.clone()).collect();
        if let Ok(extra) = ket_lang::test_runner::discover_plugin_suite_infos(tests, registry, &repo.graph) {
            for info in extra {
                if seen.insert(info.witness.id.clone()) {
                    discovered.push(info);
                }
            }
        }
    }

    if !opts.requested_witness_ids.is_empty() {
        let mut selected_registered = Vec::new();
        let mut selected_suites = BTreeSet::new();
        let mut selected_ids = Vec::new();

        for wid in &opts.requested_witness_ids {
            if let Some(w) = repo.registered_witnesses.iter().find(|w| w.id == *wid) {
                if !is_witness_visible(&repo.graph, w, None, actor_policy) {
                    return Ok(Err(format!(
                        "Actor {actor_id} lacks read access to witness '{wid}'"
                    )));
                }
                selected_registered.push(w.clone());
                selected_ids.push(w.id.clone());
            } else if let Some(suite) = discovered.iter().find(|s| s.witness.id == *wid) {
                if !is_witness_visible(
                    &repo.graph,
                    &suite.witness,
                    Some(&suite.node_id),
                    actor_policy,
                ) {
                    return Ok(Err(format!(
                        "Actor {actor_id} lacks read access to test suite '{wid}'"
                    )));
                }
                if !tests.has_runner_for_language(suite.language) {
                    return Err(format!(
                        "Project test suite '{}' has no configured '{}' runner in .ket/config.json",
                        suite.witness.id, suite.language
                    ));
                }
                selected_suites.insert(suite.witness.id.clone());
                selected_ids.push(suite.witness.id.clone());
            } else {
                return Err(format!("Unknown witnessId: '{wid}'"));
            }
        }

        let run_suites = !selected_suites.is_empty();
        return Ok(Ok(OnDemandWitnessSelection {
            registered_witnesses: selected_registered,
            selected_suite_ids: Some(selected_suites),
            run_suites,
            run_static_witnesses: false,
            selected_witness_ids: selected_ids,
        }));
    }

    if scope.has_scope {
        let selected_registered: Vec<Witness> = repo
            .select_affected_witnesses(&repo.graph, &scope.target_node_ids)
            .witnesses
            .into_iter()
            .filter(|w| is_witness_visible(&repo.graph, w, None, actor_policy))
            .cloned()
            .collect();

        let all_suite_witnesses: Vec<Witness> =
            discovered.iter().map(|s| s.witness.clone()).collect();
        let affected_suite_ids: BTreeSet<String> = repo
            .graph
            .select_affected_witnesses(&scope.target_node_ids, &all_suite_witnesses)
            .into_iter()
            .map(|w| w.id.clone())
            .collect();

        let mut selected_suites = BTreeSet::new();
        for suite in &discovered {
            let matches_scope = scope.target_node_ids.contains(&suite.node_id)
                || affected_suite_ids.contains(&suite.witness.id);
            if matches_scope
                && is_witness_visible(
                    &repo.graph,
                    &suite.witness,
                    Some(&suite.node_id),
                    actor_policy,
                )
            {
                selected_suites.insert(suite.witness.id.clone());
            }
        }

        let mut selected_ids: Vec<String> =
            selected_registered.iter().map(|w| w.id.clone()).collect();
        for sid in &selected_suites {
            if !tests.has_configured_runners() {
                continue;
            }
            selected_ids.push(sid.clone());
        }

        let run_suites = tests.has_configured_runners() && !selected_suites.is_empty();
        return Ok(Ok(OnDemandWitnessSelection {
            registered_witnesses: selected_registered,
            selected_suite_ids: Some(selected_suites),
            run_suites,
            run_static_witnesses: false,
            selected_witness_ids: selected_ids,
        }));
    }

    let selected_registered: Vec<Witness> = repo
        .registered_witnesses
        .iter()
        .filter(|w| is_witness_visible(&repo.graph, w, None, actor_policy))
        .cloned()
        .collect();

    let mut allowed_suites = BTreeSet::new();
    let mut denied_any_suite = false;
    for suite in &discovered {
        if is_witness_visible(
            &repo.graph,
            &suite.witness,
            Some(&suite.node_id),
            actor_policy,
        ) {
            allowed_suites.insert(suite.witness.id.clone());
        } else {
            denied_any_suite = true;
        }
    }

    let mut selected_ids: Vec<String> = selected_registered.iter().map(|w| w.id.clone()).collect();
    if tests.has_configured_runners() {
        selected_ids.extend(allowed_suites.iter().cloned());
    }

    let selected_suite_ids = if denied_any_suite {
        Some(allowed_suites)
    } else {
        None
    };

    Ok(Ok(OnDemandWitnessSelection {
        registered_witnesses: selected_registered,
        selected_suite_ids,
        run_suites: true,
        run_static_witnesses: !opts.tests_only,
        selected_witness_ids: selected_ids,
    }))
}

fn contains_token_boundary(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let bytes = haystack.as_bytes();
    let nlen = needle.len();
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(needle) {
        let idx = start + rel;
        let end = idx + nlen;
        let left_ok = idx == 0 || {
            let b = bytes[idx - 1];
            !b.is_ascii_alphanumeric() && b != b'_'
        };
        let right_ok = end == bytes.len() || {
            let b = bytes[end];
            !b.is_ascii_alphanumeric() && b != b'_'
        };
        if left_ok && right_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

fn error_mentions_file(err: &str, file_path: &str) -> bool {
    let norm = normalize_rel_path(file_path);
    if norm.is_empty() {
        return false;
    }
    if contains_token_boundary(err, &norm) {
        return true;
    }
    if let Some((_, base)) = norm.rsplit_once('/') {
        if base.contains('.') && contains_token_boundary(err, base) {
            return true;
        }
    }
    false
}

fn error_mentions_module(err: &str, module: &str) -> bool {
    if module.is_empty() || module == "__assets__" {
        return false;
    }
    let qualified = format!("{module}::");
    if err.contains(&qualified) {
        return true;
    }
    if module.len() >= 3 && contains_token_boundary(err, module) {
        return true;
    }
    false
}

/// Narrow `result.type_errors` to `scope` when an explicit symbol/file/module filter was given,
/// redact any diagnostics referencing restricted or opaque nodes, and recompute `result.ok`.
pub(super) fn sanitize_and_filter_on_demand_result(
    graph: &SemanticGraph,
    scope: &OnDemandScope,
    tests_only: bool,
    actor_policy: Option<&CapabilityPolicy>,
    base_redaction: &RedactionRegistry,
    result: &mut VerificationResult,
) -> RedactionRegistry {
    let mut all_known_files: BTreeSet<String> = BTreeSet::new();
    let mut all_known_modules: BTreeSet<String> = BTreeSet::new();
    let mut denied_files: BTreeSet<String> = BTreeSet::new();
    let mut denied_modules: BTreeSet<String> = BTreeSet::new();
    let mut denied_node_ids: BTreeSet<String> = BTreeSet::new();

    let mut effective_redaction = base_redaction.clone();
    effective_redaction.register_graph_opaque_nodes(graph);

    for node in graph.nodes.values() {
        if let Some(fp) = effective_file_path(node) {
            all_known_files.insert(fp.clone());
            if classify_node_read_access(node, actor_policy) == NodeReadAccess::Denied {
                denied_files.insert(fp.clone());
                effective_redaction.register_opaque_identifier(fp);
            }
        }
        if !node.module.is_empty() && node.module != "__assets__" {
            all_known_modules.insert(node.module.to_string());
        }
        if classify_node_read_access(node, actor_policy) == NodeReadAccess::Denied {
            denied_node_ids.insert(node.id.clone());
            effective_redaction.register_opaque_identifier(&node.id);
            if !node.module.is_empty() && node.module != "__assets__" {
                denied_modules.insert(node.module.to_string());
                effective_redaction
                    .register_opaque_identifier(format!("{}::{}", node.module, node.name));
            }
        }
    }

    if scope.has_scope && !tests_only && !result.type_errors.is_empty() {
        let mut narrowed = Vec::with_capacity(result.type_errors.len());
        for err in std::mem::take(&mut result.type_errors) {
            let matches_target = scope
                .target_files
                .iter()
                .any(|f| error_mentions_file(&err, f))
                || scope
                    .target_modules
                    .iter()
                    .any(|m| error_mentions_module(&err, m));
            if matches_target {
                narrowed.push(err);
                continue;
            }
            let mentions_other_file = all_known_files
                .iter()
                .filter(|f| !scope.target_files.contains(*f))
                .any(|f| error_mentions_file(&err, f))
                || err.contains(REDACTED_OPAQUE_SCOPE_MARKER);
            let mentions_other_mod = all_known_modules
                .iter()
                .filter(|m| !scope.target_modules.contains(*m))
                .any(|m| error_mentions_module(&err, m));
            if !mentions_other_file && !mentions_other_mod {
                narrowed.push(err);
            }
        }
        result.type_errors = narrowed;
    }

    if !denied_node_ids.is_empty() {
        let mut sanitized_errors = Vec::with_capacity(result.type_errors.len());
        let mut emitted_redacted_placeholder = false;
        for err in std::mem::take(&mut result.type_errors) {
            let mentions_denied = denied_files.iter().any(|f| error_mentions_file(&err, f))
                || denied_modules
                    .iter()
                    .any(|m| error_mentions_module(&err, m))
                || denied_node_ids.iter().any(|id| err.contains(id.as_str()))
                || err.contains(REDACTED_OPAQUE_SCOPE_MARKER);
            if mentions_denied {
                if !emitted_redacted_placeholder {
                    sanitized_errors.push(REDACTED_RESTRICTED_DIAGNOSTIC.to_string());
                    emitted_redacted_placeholder = true;
                }
            } else {
                sanitized_errors.push(err);
            }
        }
        result.type_errors = sanitized_errors;
    }

    ket_lang::scrub_verification_result_with_registry(result, &effective_redaction);
    result.ok = result.type_errors.is_empty() && result.witness_results.iter().all(|w| w.passed);
    effective_redaction
}
