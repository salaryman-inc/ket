//! Built-in MCP prompts (`prompts/list` and `prompts/get`) for Ket workflows.

use serde_json::{json, Map, Value};
use std::fmt::Write as _;

const AGENT_WORKFLOW_NAME: &str = "ket-agent-workflow";
const AGENT_WORKFLOW_DESC: &str =
    "Recommended Ket semantic editing workflow (explore -> read -> check -> land -> resolve).";

const RESOLVE_SUPERPOSITION_NAME: &str = "ket-resolve-superposition";
const RESOLVE_SUPERPOSITION_DESC: &str =
    "Inspect competing variants and cleanly resolve an active Ket A ⊕ B superposition.";

/// Return the MCP `prompts/list` result payload.
pub(super) fn list() -> Value {
    json!({
        "prompts": [
            {
                "name": AGENT_WORKFLOW_NAME,
                "description": AGENT_WORKFLOW_DESC,
                "arguments": [
                    {
                        "name": "goalId",
                        "description": "Optional goal identifier to attach to landed patches for narrative grouping.",
                        "required": false
                    },
                    {
                        "name": "module",
                        "description": "Optional module name to focus exploration and edits on.",
                        "required": false
                    }
                ]
            },
            {
                "name": RESOLVE_SUPERPOSITION_NAME,
                "description": RESOLVE_SUPERPOSITION_DESC,
                "arguments": [
                    {
                        "name": "symbol",
                        "description": "Optional symbol (module::name) or nodeId of the superposed node to resolve.",
                        "required": false
                    }
                ]
            }
        ]
    })
}

fn optional_string_arg<'a>(
    args: &'a Map<String, Value>,
    key: &str,
) -> Result<Option<&'a str>, (i32, String)> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed))
            }
        }
        Some(_) => Err((
            -32602,
            format!("Invalid prompt argument '{key}': expected a string"),
        )),
    }
}

/// Resolve an MCP `prompts/get` request and return its result or a JSON-RPC error tuple.
pub(super) fn get(params: &Value) -> Result<Value, (i32, String)> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (-32602, "Invalid params: missing prompt name".to_string()))?;

    let empty_args = Map::new();
    let args = match params.get("arguments") {
        None | Some(Value::Null) => &empty_args,
        Some(Value::Object(map)) => map,
        Some(_) => {
            return Err((
                -32602,
                "Invalid params: prompt arguments must be an object".to_string(),
            ));
        }
    };

    match name {
        AGENT_WORKFLOW_NAME => {
            let goal_id = optional_string_arg(args, "goalId")?;
            let module = optional_string_arg(args, "module")?;
            let mut text = String::from(
                "Use Ket's verified semantic workflow: explore -> search -> read -> check -> land -> resolve.\n\
                 1. Explore: Call `ket_explore` (use `summaryOnly: true` on large repos, or filter by `module`, `file`, `kind`, `query`, `limit`/`cursor`) or read `ket://frontier` and `ket://status` to inspect nodes, active Frontier, and superpositions.\n\
                 2. Search: Call `ket_search` for substring/regex search across rendered code (`query`, `regex`) or graph reference traversal (`callersOf`, `calleesOf`), using snapshot-pinned `nextCursor` (`cursor`, optional `pinSnapshot: true`) for stale-safe pagination.\n\
                 3. Read: Always call `ket_read` before editing so Ket tracks your causal read dependencies at one consistent Frontier. Prefer grouped context reads (`symbols` / `nodeIds` plus optional bounded `depth: 1..=3`, `direction`, `codeMode`, `limit`, `maxBytes`, and snapshot-pinned `cursor`) when planning multi-symbol or cross-file edits so declarations, contracts, callers, and verification context arrive in one call; use single `symbol`/`nodeId` or `file`/`module` for focused reads.\n\
                 4. Check: Call `ket_check({})` (or filter by `symbol`, `nodeId`, `file`, `witnessId`, `testsOnly`, `typecheckOnly`) for on-demand typecheck/test verification of the live Frontier with compiler-style diagnostics, or pass `code`, surgical `edits` (`[{ old, new }]`), a unified `patch`, or an atomic `changes` array to dry-run proposed edits against typechecking, witnesses, and capability policy.\n\
                 5. Land: Call `ket_land` with `code`, surgical `edits`, unified `patch`, or an atomic `changes` batch, a concise `intent`, and optional `goalId`. Prefer surgical `edits` on large symbols/files and atomic `changes` batches for cross-file signature + caller + test refactors. Through `ket agent-proxy`, zero-trust signing is handled automatically.\n\
                 6. Resolve & Monitor: If `ket_land` returns `status: \"superposition\"`, resolve it with `ket_resolve` (see prompt `ket-resolve-superposition`). Subscribe to `ket://status` or `ket://frontier` to monitor tentative behavioral verification (`settled` vs `excised`).",
            );
            if let Some(module) = module {
                let _ = write!(text, "\nFocus module: `{module}`.");
            }
            if let Some(goal_id) = goal_id {
                let _ = write!(
                    text,
                    "\nAttach `goalId: \"{goal_id}\"` to every `ket_land` call for this task."
                );
            }
            Ok(json!({
                "description": AGENT_WORKFLOW_DESC,
                "messages": [
                    {
                        "role": "user",
                        "content": {
                            "type": "text",
                            "text": text
                        }
                    }
                ]
            }))
        }
        RESOLVE_SUPERPOSITION_NAME => {
            let symbol = optional_string_arg(args, "symbol")?;
            let mut text = String::from(
                "Resolve an active Ket A ⊕ B superposition cleanly without losing either side's invariants or witnesses:\n\
                 1. Inspect: Call `ket_explore` or read `ket://superpositions` (or check `activeSuperpositions` from `ket_land` / `ket_read`) to compare the rendered `base` and numbered `variants` (`variant: 1, 2, ...`, `patchId`, `author`, `intent`, rendered `code`, and witness pass/fail summary).\n\
                 2. Choose a resolution strategy:\n\
                    - Accept one variant directly: call `ket_resolve` with `nodeId` or `symbol` and `take: 1` (or `2`, ...) plus a concise `rationale`.\n\
                    - Surgical merge on a variant: call `ket_resolve` with `nodeId` or `symbol`, `baseVariant: 1` (or `2`, ...), and `edits: [{ old: \"...\", new: \"...\" }]` to fold in the other variant's changes without re-emitting the whole symbol.\n\
                    - Full rewrite: dry-run with `ket_check` and call `ket_resolve` with full unified `code` and a clear `rationale`.\n\
                 3. Confirm: Check `ok: true` and that `remainingSuperpositions` decreased.",
            );
            if let Some(symbol) = symbol {
                let _ = write!(text, "\nTarget superposition: `{symbol}`.");
            }
            Ok(json!({
                "description": RESOLVE_SUPERPOSITION_DESC,
                "messages": [
                    {
                        "role": "user",
                        "content": {
                            "type": "text",
                            "text": text
                        }
                    }
                ]
            }))
        }
        _ => Err((-32602, format!("Unknown prompt: {name}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_builtin_prompts_with_optional_arguments() {
        let listed = list();
        let prompts = listed["prompts"].as_array().unwrap();
        assert_eq!(prompts.len(), 2);
        assert_eq!(prompts[0]["name"], AGENT_WORKFLOW_NAME);
        assert_eq!(prompts[1]["name"], RESOLVE_SUPERPOSITION_NAME);
    }

    #[test]
    fn gets_workflow_and_resolve_prompts_with_arguments_and_rejects_invalid_params() {
        let workflow = get(&json!({
            "name": AGENT_WORKFLOW_NAME,
            "arguments": { "goalId": "goal-42", "module": "pricing" }
        }))
        .unwrap();
        let text = workflow["messages"][0]["content"]["text"].as_str().unwrap();
        assert!(text.contains("goal-42"));
        assert!(text.contains("pricing"));

        let resolve = get(&json!({
            "name": RESOLVE_SUPERPOSITION_NAME,
            "arguments": { "symbol": "pricing::price" }
        }))
        .unwrap();
        let rtext = resolve["messages"][0]["content"]["text"].as_str().unwrap();
        assert!(rtext.contains("pricing::price"));

        assert_eq!(
            get(&json!({ "name": "does-not-exist" })).unwrap_err().0,
            -32602
        );
        assert_eq!(get(&json!({})).unwrap_err().0, -32602);
        assert_eq!(
            get(&json!({ "name": AGENT_WORKFLOW_NAME, "arguments": "bad" }))
                .unwrap_err()
                .0,
            -32602
        );
        assert_eq!(
            get(&json!({ "name": AGENT_WORKFLOW_NAME, "arguments": { "goalId": 123 } }))
                .unwrap_err()
                .0,
            -32602
        );
    }
}
