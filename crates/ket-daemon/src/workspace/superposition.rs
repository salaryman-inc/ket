//! Compact, LLM-friendly rendered superposition summaries for MCP tool responses.

use super::discovery::effective_file_path;
use super::read::{classify_node_read_access, render_safe_node_code, NodeReadAccess};
use ket_core::{
    FinalityController, FinalityState, SemanticGraph, SuperpositionNode, SuperpositionVariant,
    VerificationResult,
};
use ket_crypto::CapabilityPolicy;
use serde_json::{json, Value};

fn summarize_variant_witnesses(
    variant: &SuperpositionVariant,
    verification: Option<&VerificationResult>,
    finality: Option<&FinalityController>,
) -> (usize, usize, String) {
    if let Some(ver) = verification {
        if !variant.witnesses.is_empty() {
            let mut matched = 0usize;
            let mut passed = 0usize;
            let mut failed = 0usize;
            for w in &variant.witnesses {
                if let Some(res) = ver.witness_results.iter().find(|r| r.witness_id == w.id) {
                    matched += 1;
                    if res.passed {
                        passed += 1;
                    } else {
                        failed += 1;
                    }
                }
            }
            if matched > 0 {
                let status = if failed > 0 {
                    format!("{passed} passed, {failed} failed")
                } else {
                    format!("{passed} passed")
                };
                return (passed, failed, status);
            }
        }
    }

    if let Some(rec) = finality.and_then(|f| f.records.get(&variant.patch_id)) {
        let state_label = match rec.state {
            FinalityState::Tentative => "tentative",
            FinalityState::Settled => "settled",
            FinalityState::Excised => "excised",
            FinalityState::RolledBack => "rolled_back",
        };
        return match rec.state {
            FinalityState::Tentative | FinalityState::Settled => {
                let passed = variant.witnesses.len();
                let status = if passed > 0 {
                    format!("{passed} passed ({state_label})")
                } else {
                    state_label.to_string()
                };
                (passed, 0, status)
            }
            FinalityState::Excised | FinalityState::RolledBack => {
                let failed = variant.witnesses.len();
                let status = if failed > 0 {
                    format!("{failed} failed ({state_label})")
                } else {
                    state_label.to_string()
                };
                (0, failed, status)
            }
        };
    }

    if variant.witnesses.is_empty() {
        (0, 0, "none".to_string())
    } else {
        (
            0,
            0,
            format!("{} attached (unverified)", variant.witnesses.len()),
        )
    }
}

/// Render a single [`SuperpositionNode`] into a clean, LLM-friendly JSON summary without raw
/// `symbolSpans` or internal edge AST noise, enforcing read ACLs and confidentiality fail-closed.
pub(crate) fn render_superposition(
    sup: &SuperpositionNode,
    graph: &SemanticGraph,
    policy: Option<&CapabilityPolicy>,
    verification: Option<&VerificationResult>,
    finality: Option<&FinalityController>,
) -> Option<Value> {
    let live_node = graph.get_node(&sup.node_id).unwrap_or(&sup.base);
    let access = classify_node_read_access(live_node, policy);
    if access == NodeReadAccess::Denied {
        return None;
    }
    let redacted = matches!(
        access,
        NodeReadAccess::ContractStub | NodeReadAccess::RedactedSecret
    );
    let symbol = format!("{}::{}", sup.base.module, sup.base.name);
    let file = effective_file_path(&sup.base);
    let base_code = render_safe_node_code(&sup.base, graph).unwrap_or_else(|_| {
        if redacted {
            "<REDACTED>".to_string()
        } else {
            sup.base.body.clone()
        }
    });

    let variants: Vec<Value> = sup
        .variants
        .iter()
        .enumerate()
        .map(|(idx, v)| {
            let code = if redacted {
                "<REDACTED>".to_string()
            } else {
                ket_core::render_variant_body(v, graph, &sup.base)
                    .unwrap_or_else(|_| v.body.clone())
            };
            let (witnesses_passed, witnesses_failed, witness_status) =
                summarize_variant_witnesses(v, verification, finality);
            let mut item = json!({
                "variant": idx + 1,
                "patchId": v.patch_id,
                "author": v.author,
                "intent": v.intent,
                "code": code,
                "witnessesPassed": witnesses_passed,
                "witnessesFailed": witnesses_failed,
                "witnessStatus": witness_status,
            });
            if redacted {
                item["redacted"] = json!(true);
            }
            item
        })
        .collect();

    let hint = format!(
        "Resolve with ket_resolve({{ symbol: \"{symbol}\", take: 1 }}) to accept a variant, or ket_resolve({{ symbol: \"{symbol}\", baseVariant: 1, edits: [{{ old: \"...\", new: \"...\" }}] }}) for a surgical merge."
    );

    let mut out = json!({
        "nodeId": sup.node_id,
        "symbol": symbol,
        "file": file,
        "base": base_code,
        "variantCount": variants.len(),
        "variants": variants,
        "hint": hint,
    });
    if redacted {
        out["redacted"] = json!(true);
        out["confidentialityMode"] = json!(live_node.confidentiality_mode().as_str());
    }
    Some(out)
}

/// Serialize raw [`SuperpositionNode`] payloads when `raw: true` is explicitly requested,
/// while still enforcing read ACLs and redacting confidential/secret bodies fail-closed.
pub(crate) fn serialize_raw_superpositions(
    superpositions: &[SuperpositionNode],
    graph: &SemanticGraph,
    policy: Option<&CapabilityPolicy>,
) -> Vec<Value> {
    superpositions
        .iter()
        .filter_map(|sup| {
            let live_node = graph.get_node(&sup.node_id).unwrap_or(&sup.base);
            let access = classify_node_read_access(live_node, policy);
            if access == NodeReadAccess::Denied {
                return None;
            }
            let mut val = serde_json::to_value(sup).ok()?;
            if matches!(
                access,
                NodeReadAccess::ContractStub | NodeReadAccess::RedactedSecret
            ) {
                if let Some(base) = val.get_mut("base").and_then(Value::as_object_mut) {
                    base.insert("body".to_string(), json!("<REDACTED>"));
                }
                if let Some(variants) = val.get_mut("variants").and_then(Value::as_array_mut) {
                    for v in variants {
                        v["body"] = json!("<REDACTED>");
                    }
                }
            }
            Some(val)
        })
        .collect()
}

/// Render active superpositions for MCP responses (compact rendered view by default, or
/// ACL-filtered raw AST nodes when `raw` is `true`).
pub(crate) fn format_superpositions_for_mcp(
    superpositions: &[SuperpositionNode],
    graph: &SemanticGraph,
    policy: Option<&CapabilityPolicy>,
    verification: Option<&VerificationResult>,
    finality: Option<&FinalityController>,
    raw: bool,
) -> Vec<Value> {
    if raw {
        serialize_raw_superpositions(superpositions, graph, policy)
    } else {
        superpositions
            .iter()
            .filter_map(|sup| render_superposition(sup, graph, policy, verification, finality))
            .collect()
    }
}
