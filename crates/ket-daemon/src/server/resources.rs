use super::state::Snapshot;
use serde_json::{json, Value};
use std::collections::BTreeSet;

const RESOURCES: &[(&str, &str)] = &[
    ("ket://goals", "Goals"),
    ("ket://frontier", "Frontier"),
    ("ket://status", "Workspace status"),
    ("ket://superpositions", "Active superpositions"),
    ("ket://releases", "Signed releases"),
    ("ket://tracks", "Tracks and proposals"),
];

pub(super) type Subscriptions = BTreeSet<String>;

pub(super) fn updated(uri: &str) -> Value {
    json!({"jsonrpc":"2.0","method":"notifications/resources/updated","params":{"uri":uri}})
}

fn dispatch(
    view: &Snapshot,
    method: &str,
    params: &Value,
    subscriptions: &mut Subscriptions,
) -> Result<Value, (i32, String)> {
    match method {
        "resources/list" => {
            return Ok(json!({"resources": RESOURCES.iter().map(|(uri,name)| json!({
                "uri":uri, "name":name, "mimeType":"application/json"
            })).collect::<Vec<_>>()}))
        }
        "resources/templates/list" => {
            return Ok(json!({"resourceTemplates":[{
                "uriTemplate":"ket://node/{id}", "name":"Semantic node", "mimeType":"application/json"
            }]}))
        }
        "resources/read" | "resources/subscribe" | "resources/unsubscribe" => (),
        _ => return Err((-32601, format!("Method not found: {method}"))),
    }
    let uri = params["uri"]
        .as_str()
        .ok_or_else(|| (-32602, "Expected a resource URI".into()))?;
    if method == "resources/unsubscribe" {
        subscriptions.remove(uri);
        return Ok(json!({}));
    }
    let node_id = uri.strip_prefix("ket://node/");
    let node = node_id.and_then(|id| view.graph.get_node(id));
    if !RESOURCES.iter().any(|(u, _)| *u == uri) && node.is_none() {
        return Err((-32002, format!("Resource not found: {uri}")));
    }
    if method == "resources/subscribe" {
        subscriptions.insert(uri.to_owned());
        return Ok(json!({}));
    }
    let body = match uri {
        "ket://status" => view.status.clone(),
        "ket://releases" => {
            crate::releases::discovery(&view.releases, &view.release_roots, &Value::Null)
                .map_err(|e| (-32603, e))?
        }
        "ket://tracks" => view.tracks.clone(),
        "ket://goals" => view.goals.clone(),
        "ket://frontier" => json!({"frontier": view.frontier, "tips": view.tips,
            "merkleRoot": view.graph.nodes.merkle_root_hex()}),
        "ket://superpositions" => json!({
            "activeSuperpositions":view.status["activeSuperpositions"],
            "activeCausalConflicts":view.status["activeCausalConflicts"]
        }),
        _ => {
            let node = node.ok_or_else(|| (-32002, "Node no longer exists".to_owned()))?;
            if node.is_opaque_scope() {
                return Err((-32003, "Opaque scope node is not publicly readable".to_owned()));
            }
            let code = crate::workspace::render_safe_node_code(node, &view.graph)
                .map_err(|e| (-32000, e))?;
            let mut safe_node = node.clone();
            if node.is_body_only() || node.kind.is_secret() {
                safe_node.body.clone_from(&code);
            }
            json!({"frontier":view.frontier,"node":safe_node,"code":code})
        }
    };
    Ok(json!({"contents":[{"uri":uri,"mimeType":"application/json","text":body.to_string()}]}))
}

pub(super) fn rpc(view: &Snapshot, req: &Value, subscriptions: &mut Subscriptions) -> Value {
    let method = req["method"].as_str().unwrap_or_default();
    let id = &req["id"];
    match dispatch(view, method, &req["params"], subscriptions) {
        Ok(result) => json!({"jsonrpc":"2.0","id":id,"result":result}),
        Err((code, message)) => {
            json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
        }
    }
}

pub(super) fn affected(uri: &str, event: &str) -> bool {
    match event {
        "frontier" => uri != "ket://superpositions",
        "superposition" => matches!(uri, "ket://status" | "ket://superpositions"),
        "excision" | "reset" | "stream.reset" => true,
        "finality" | "pending" | "frontier.pending" => uri == "ket://status",
        "goal.updated" => uri == "ket://goals",
        e if e.starts_with("release.") => uri == "ket://releases",
        "tracks" => uri == "ket://tracks",
        e if e.starts_with("frontier.") => uri != "ket://superpositions",
        e if e.starts_with("superposition.")
            || e == ket_core::event_types::SUPERPOSITION_ESCALATED =>
        {
            matches!(uri, "ket://status" | "ket://superpositions")
        }
        "security.capability_denial"
        | "security.auth_failure"
        | "security.protected_witness_attempt"
        | "security.effect_escalation"
        | "security.effect_path_introduced"
        | "security.sandbox_violation"
        | "security.canary_leak"
        | "security.read_probe" => uri == "ket://status",
        e if e.starts_with("security.") || e.starts_with("crl.") => true,
        e if e.starts_with("finality.") => uri == "ket://status",
        e if e.starts_with("proposal.") => uri == "ket://tracks",
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::affected;

    #[test]
    fn audit_signals_do_not_invalidate_graph_resources() {
        use crate::security::{signal, Context, Kind};

        for kind in [
            Kind::CapabilityDenial,
            Kind::AuthFailure,
            Kind::ProtectedWitnessAttempt,
            Kind::EffectEscalation,
            Kind::EffectPathIntroduced,
            Kind::SandboxViolation,
            Kind::CanaryLeak,
            Kind::ReadProbe,
        ] {
            let (event, _) = signal(kind, &Context::default(), "test");
            assert!(affected("ket://status", &event));
            for uri in [
                "ket://frontier",
                "ket://superpositions",
                "ket://tracks",
                "ket://node/a",
            ] {
                assert!(!affected(uri, &event), "{event} invalidated {uri}");
            }
        }
    }

    #[test]
    fn finality_changes_status_and_excision_invalidates_all_views() {
        assert!(affected("ket://status", "finality.settled"));
        assert!(!affected("ket://superpositions", "finality.settled"));
        assert!(affected("ket://tracks", "proposal.created"));
        assert!(affected("ket://frontier", "frontier.advanced"));
        assert!(affected("ket://superpositions", "superposition.opened"));
        assert!(affected("ket://superpositions", "superposition_escalated"));
        for uri in [
            "ket://status",
            "ket://frontier",
            "ket://superpositions",
            "ket://tracks",
            "ket://node/a",
        ] {
            assert!(affected(uri, "security.excision"));
            assert!(affected(uri, "crl.excision"));
            assert!(affected(uri, "stream.reset"));
        }
    }
}
