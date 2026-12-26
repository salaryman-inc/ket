//! Local agent signing for Ket MCP clients. The transport sees only public credentials.

mod client;
pub use client::AgentClient;

use ket_core::{
    ActorType, CausalPatch, GraphOp, LandingAuthorization, Principal, SemanticGraph,
    SuperpositionNode,
};
use ket_crypto::{patch_digest_sha512, sign_patch, ActorKeyPair, ShortLivedCert};
use ket_lang::{create_default_language_registry, LanguageBindRequest};
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// A local signing capability bound to exactly one certificate subject.
pub struct AgentSigner {
    key: ActorKeyPair,
    cert: ShortLivedCert,
}

impl std::fmt::Debug for AgentSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentSigner")
            .field("actor", &self.cert.actor_id)
            .finish_non_exhaustive()
    }
}

impl AgentSigner {
    pub fn new(key: ActorKeyPair, cert: ShortLivedCert) -> Result<Self, String> {
        if key.algorithm != "ML-DSA-87"
            || key.actor_id != cert.actor_id
            || key.public_key_b64 != cert.subject_public_key_b64
            || cert.actor_id.is_empty()
            || !key.verify_bytes(
                b"ket-agent-key-check",
                &key.sign_bytes(b"ket-agent-key-check")?,
            )
        {
            return Err("Expected a matching ML-DSA-87 key and certificate".into());
        }
        Ok(Self { key, cert })
    }

    /// Forward one MCP request, preparing and signing writes. `send` must return
    /// the corresponding JSON-RPC response (null for notifications). Never retry
    /// a transport failure since the server may already have committed the edit.
    pub fn forward(
        &self,
        mut request: Value,
        mut send: impl FnMut(&Value) -> Result<Value, String>,
    ) -> Result<Value, String> {
        if request["method"] == "tools/list" {
            let mut response = send(&request)?;
            if let Some(tools) = response
                .pointer_mut("/result/tools")
                .and_then(Value::as_array_mut)
            {
                for tool in tools {
                    if let Some(properties) = tool
                        .pointer_mut("/inputSchema/properties")
                        .and_then(Value::as_object_mut)
                    {
                        properties.remove("actorId");
                    }
                    if matches!(tool["name"].as_str(), Some("ket_land" | "ket_edit")) {
                        tool["description"] = json!("Submit a semantic edit. Supply code and a nodeId, symbol, or module. The local proxy signs the edit.");
                    }
                }
            }
            return Ok(response);
        }
        if request["method"] != "tools/call" {
            return send(&request);
        }
        let name = request["params"]["name"].as_str().unwrap_or_default();
        let resolve = matches!(name, "ket_resolve" | "ket_resolve_superposition");
        let edit = matches!(name, "ket_land" | "ket_edit");
        let read = name == "ket_read";
        if !edit && !resolve && !matches!(name, "ket_read" | "ket_check") {
            return send(&request);
        }
        let args = &mut request["params"]["arguments"];
        if !args.is_object()
            || (!args["actorId"].is_null() && args["actorId"] != self.cert.actor_id)
        {
            return Err("Expected tool arguments for the certificate subject".into());
        }
        args["actorId"] = json!(self.cert.actor_id);
        if read {
            return send(&request);
        }
        if !args["clientSignature"].is_null()
            || !args["cert"].is_null()
            || args["prepareOnly"] == true
        {
            return Err("The proxy manages cert, clientSignature and prepareOnly".into());
        }
        args["cert"] = json!(self.cert);
        if !edit && !resolve {
            return send(&request);
        }
        for attempt in 0..3 {
            let args = &mut request["params"]["arguments"];
            args.as_object_mut().unwrap().remove("clientSignature");
            args["prepareOnly"] = json!(true);
            args["includeBindingContext"] = json!(true);
            let response = send(&request)?;
            if !response["error"].is_null() || response["result"]["isError"] == true {
                return Ok(response);
            }
            let mut prepared = tool_result(&response)?;
            if prepared["ok"] != true {
                return Err("Expected a successful preparation".into());
            }
            let args = &mut request["params"]["arguments"];
            let mut patch: CausalPatch = serde_json::from_value(prepared["unsignedPatch"].take())
                .map_err(|e| format!("Invalid unsigned patch: {e}"))?;
            validate(args, &patch, &mut prepared, resolve)?;
            args["clientSignature"] = json!(sign_patch(&mut patch, &self.key)?);
            args["prepareOnly"] = json!(false);
            let result = send(&request)?;
            if attempt == 2
                || result["result"]["isError"] != true
                || tool_result(&result)?["retryPreparation"] != true
            {
                return Ok(result);
            }
        }
        Err("Stale preparation".into())
    }
}

fn tool_result(response: &Value) -> Result<Value, String> {
    serde_json::from_str(
        response["result"]["content"][0]["text"]
            .as_str()
            .ok_or("Missing tool result")?,
    )
    .map_err(|e| format!("Malformed tool response: {e}"))
}

fn validate(
    args: &Value,
    patch: &CausalPatch,
    prepared: &mut Value,
    resolve: bool,
) -> Result<(), String> {
    let actor = args["actorId"].as_str().ok_or("Missing actor")?;
    let principal = Principal {
        actor_id: actor.to_owned(),
        actor_type: if resolve {
            ActorType::Synthesizer
        } else {
            ActorType::Agent
        },
        delegated_by: "ket-operator".into(),
        session_id: None,
    };
    let intent = if resolve {
        args["rationale"]
            .as_str()
            .unwrap_or("Synthesize superposition")
    } else {
        args["intent"].as_str().unwrap_or("Semantic edit")
    };
    let sequence = if resolve {
        patch.id.strip_prefix("p_synth_")
    } else {
        patch
            .id
            .strip_prefix("p_")
            .and_then(|id| id.strip_suffix(&format!("_{actor}")))
    }
    .and_then(|id| id.parse::<u64>().ok())
    .filter(|n| *n > 0)
    .ok_or("Unexpected patch ID")?;
    let mut expected = CausalPatch {
        id: if resolve {
            format!("p_synth_{sequence}")
        } else {
            format!("p_{sequence}_{actor}")
        },
        author: actor.to_owned(),
        intent: intent.to_owned(),
        goal_id: None,
        base_frontier: prepared["baseFrontier"]
            .as_str()
            .ok_or("Missing base Frontier")?
            .to_owned(),
        parents: vec![],
        assumes: vec![],
        mutates: vec![],
        witnesses: vec![],
        principal: Some(principal),
        signature: None,
        read_deps: vec![],
        removed_witnesses: vec![],
        human_co_signed: args["humanCoSignerId"].is_string()
            && args["humanCoSignature"].is_string(),
        authorization: None,
    };
    let graph: SemanticGraph =
        serde_json::from_value(prepared["bindingGraph"].take()).map_err(|e| e.to_string())?;
    let target = args["nodeId"]
        .as_str()
        .or_else(|| args["symbol"].as_str())
        .map(|id| {
            graph
                .get_node(id)
                .or_else(|| {
                    if let Some((module, name)) = id.split_once("::") {
                        graph.find_by_module_and_name(module, name).or_else(|| {
                            graph
                                .get_nodes_by_module(module)
                                .into_iter()
                                .find(|n| n.previous_names.iter().any(|prev| prev == name))
                        })
                    } else {
                        graph.find_by_name(id).into_iter().next()
                    }
                })
                .ok_or("Unknown edit target")
        })
        .transpose()?;
    let module = target
        .map(|node| node.module.as_str())
        .or_else(|| args["module"].as_str())
        .ok_or("Missing module")?;
    if args["module"].as_str().is_some_and(|m| m != module)
        || args["baseFrontier"]
            .as_str()
            .is_some_and(|f| f != expected.base_frontier)
    {
        return Err("Unexpected module or base Frontier".into());
    }
    let lang = target.map_or_else(
        || args["language"].as_str().unwrap_or("ts"),
        |n| n.language.as_str(),
    );
    if args["nodeId"]
        .as_str()
        .is_some_and(|id| target.is_none_or(|node| node.id != id))
        || args["language"]
            .as_str()
            .is_some_and(|language| language != lang)
    {
        return Err("Unexpected target node or language".into());
    }
    let bound = create_default_language_registry()
        .get_adapter(lang)?
        .bind_edit(
            &graph,
            &LanguageBindRequest {
                module: module.to_owned(),
                code: args["code"].as_str().ok_or("Missing code")?.to_owned(),
                target_node_id: target.map(|n| n.id.clone()),
                behavior_tags: vec![],
            },
        )?;
    expected.assumes = bound.assumes;
    if resolve {
        let node = target.ok_or("Missing resolution target")?;
        let sup: SuperpositionNode =
            serde_json::from_value(prepared["superposition"].take()).map_err(|e| e.to_string())?;
        if sup.node_id != node.id
            || sup.base.id != node.id
            || sup.base.module != module
            || sup.base.language != lang
        {
            return Err("Unexpected resolution target".into());
        }
        let (unified_body, unified_edges, unified_contract) = bound
            .ops
            .into_iter()
            .find_map(|op| match op {
                GraphOp::MutateBody {
                    node_id,
                    new_body,
                    new_edges,
                } if node_id == node.id => Some((new_body, new_edges, sup.base.contract.clone())),
                GraphOp::ChangeContract {
                    node_id,
                    new_body,
                    new_edges,
                    new_contract,
                } if node_id == node.id => Some((new_body, new_edges, new_contract)),
                _ => None,
            })
            .ok_or("Missing unified body")?;
        expected.parents = sup.variants.into_iter().map(|v| v.patch_id).collect();
        if args
            .get("parents")
            .is_some_and(|parents| parents != &json!(expected.parents))
        {
            return Err("Unexpected resolution parents".into());
        }
        expected.mutates = vec![GraphOp::ResolveSuperposition {
            node_id: node.id.clone(),
            unified_body,
            unified_edges,
            unified_contract,
            supersedes: expected.parents.clone(),
        }];
    } else {
        expected.goal_id = args["goalId"].as_str().map(String::from);
        expected.parents = serde_json::from_value(
            args.get("parents")
                .unwrap_or_else(|| &prepared["tips"])
                .clone(),
        )
        .map_err(|e| e.to_string())?;
        expected.read_deps =
            serde_json::from_value(prepared["reads"].take()).map_err(|e| e.to_string())?;
        expected.witnesses =
            serde_json::from_value(args.get("witnesses").cloned().unwrap_or_else(|| json!([])))
                .map_err(|e| e.to_string())?;
        expected.removed_witnesses = serde_json::from_value(
            args.get("removedWitnesses")
                .cloned()
                .unwrap_or_else(|| json!([])),
        )
        .map_err(|e| e.to_string())?;
        expected.mutates = bound.ops;
    }
    let mut unique_parents = BTreeSet::new();
    for parent in &expected.parents {
        if parent.is_empty() || parent == &expected.id || !unique_parents.insert(parent.as_str()) {
            return Err("Invalid causal parent in prepared patch".into());
        }
    }
    let target_env = if resolve {
        "dev"
    } else {
        args["targetEnv"].as_str().unwrap_or("dev")
    };
    let solve_mode = if resolve {
        "immediate"
    } else {
        args["solveMode"].as_str().unwrap_or_else(|| {
            if args["solve"].as_bool() == Some(false) {
                "queue"
            } else {
                "immediate"
            }
        })
    };
    if !matches!(solve_mode, "immediate" | "queue") {
        return Err("Unsupported solveMode".into());
    }
    if let Some(workspace_id) = prepared["workspaceId"].as_str().filter(|id| !id.is_empty()) {
        expected.authorization = Some(LandingAuthorization {
            version: 1,
            patch_digest_sha512: patch_digest_sha512(&expected),
            workspace_id: workspace_id.to_owned(),
            target_env: target_env.to_owned(),
            solve_mode: solve_mode.to_owned(),
            human_cosigner_id: args["humanCoSignerId"].as_str().map(String::from),
            human_cosignature: args["humanCoSignature"].as_str().map(String::from),
        });
    } else if patch.authorization.is_some() {
        return Err("Missing workspaceId for landing authorization".into());
    }
    if expected.mutates.is_empty() || &expected != patch {
        return Err("Prepared patch differs from the requested edit".into());
    }
    Ok(())
}
