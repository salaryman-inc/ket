use ket_daemon::{KetHttpDaemon, KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[test]
fn streamable_http_auth_version_sessions_and_read_only_nodes() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join("m.ts"),
        "export function f() { return 0; }\n",
    )
    .unwrap();
    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Full).unwrap();
    ws.ensure_agent("anonymous").unwrap();
    let shared = Arc::new(Mutex::new(ws));
    let daemon = KetHttpDaemon::start(shared.clone(), 0).unwrap();
    let client: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .into();
    let url = format!("{}/mcp", daemon.addr);
    let auth = format!("Bearer {}", daemon.token());
    let post = || client.post(&url).header("Authorization", &auth);
    let rpc = |method: &str| json!({"jsonrpc":"2.0","id":1,"method":method,"params":{"uri":"ket://node/fn_m_f"}});
    assert_eq!(client.get(&url).call().unwrap().status(), 401);
    assert_eq!(
        post()
            .header("Origin", "https://example.invalid")
            .send_json(rpc("initialize"))
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        post().send_json(rpc("resources/list")).unwrap().status(),
        400
    );
    let mut init = post().send_json(rpc("initialize")).unwrap();
    let session = init.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(!session.is_empty());
    let body: Value = init.body_mut().read_json().unwrap();
    assert_eq!(
        body["result"]["capabilities"]["resources"]["subscribe"],
        true
    );
    assert_eq!(
        body["result"]["capabilities"]["prompts"]["listChanged"],
        false
    );
    let request = || post().header("Mcp-Session-Id", &session);
    assert_eq!(
        request()
            .header("MCP-Protocol-Version", "bad")
            .send_json(rpc("ping"))
            .unwrap()
            .status(),
        400
    );
    let mut read = request()
        .header("Accept", "text/event-stream")
        .send_json(rpc("resources/read"))
        .unwrap();
    assert_eq!(read.headers()["content-type"], "text/event-stream");
    let data = read.body_mut().read_to_string().unwrap();
    let node: Value =
        serde_json::from_str(data.trim().strip_prefix("data:").unwrap().trim()).unwrap();
    assert!(node["result"]["contents"][0]["text"]
        .as_str()
        .unwrap()
        .contains("return 0"));
    let proposal=shared.lock().unwrap().call_tool("ket_land",&json!({
        "actorId":"anonymous","symbol":"f","code":"export function f() { return 1; }","prepareOnly":true
    })).unwrap();
    assert_eq!(proposal["unsignedPatch"]["readDeps"], json!([]));
    let mut unknown = rpc("resources/subscribe");
    unknown["params"]["uri"] = json!("ket://node/absent");
    let err: Value = request()
        .send_json(unknown)
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    assert_eq!(err["error"]["code"], -32002);
    assert_eq!(
        request()
            .send_json(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
            .unwrap()
            .status(),
        202
    );
    assert_eq!(
        client
            .delete(&url)
            .header("Authorization", &auth)
            .header("Mcp-Session-Id", &session)
            .call()
            .unwrap()
            .status(),
        204
    );
    assert_eq!(request().send_json(rpc("ping")).unwrap().status(), 404);
}

fn assert_valid_tool_schemas(tools: &[Value]) {
    assert!(!tools.is_empty());
    for tool in tools {
        let name = tool["name"].as_str().expect("tool name must be string");
        assert!(
            tool["description"].as_str().is_some_and(|d| !d.is_empty()),
            "tool {name} missing description"
        );
        let schema = tool["inputSchema"]
            .as_object()
            .unwrap_or_else(|| panic!("tool {name} missing inputSchema object"));
        assert_eq!(
            schema.get("type").and_then(Value::as_str),
            Some("object"),
            "tool {name} inputSchema.type must be object"
        );
        let properties = schema
            .get("properties")
            .and_then(Value::as_object)
            .unwrap_or_else(|| panic!("tool {name} inputSchema.properties must be object"));
        for (prop_name, prop_schema) in properties {
            let prop_obj = prop_schema
                .as_object()
                .unwrap_or_else(|| panic!("tool {name}.{prop_name} schema must be object"));
            assert!(
                prop_obj.get("type").and_then(Value::as_str).is_some(),
                "tool {name}.{prop_name} missing type"
            );
            assert!(
                prop_obj
                    .get("description")
                    .and_then(Value::as_str)
                    .is_some_and(|d| !d.is_empty()),
                "tool {name}.{prop_name} missing description"
            );
        }
        if let Some(required) = schema.get("required") {
            let req_arr = required
                .as_array()
                .unwrap_or_else(|| panic!("tool {name} required must be array"));
            for field in req_arr {
                let key = field
                    .as_str()
                    .unwrap_or_else(|| panic!("tool {name} required entry must be string"));
                assert!(
                    properties.contains_key(key),
                    "tool {name} required field '{key}' missing from properties"
                );
            }
        }
    }
}

#[test]
fn http_mcp_tools_list_schemas_and_builtin_prompts() {
    for profile in [McpProfile::Agent, McpProfile::Full] {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("m.ts"),
            "export function f() { return 0; }\n",
        )
        .unwrap();
        let ws = KetWorkspaceServer::new(root.path(), None, profile).unwrap();
        let shared = Arc::new(Mutex::new(ws));
        let daemon = KetHttpDaemon::start(shared, 0).unwrap();
        let client: ureq::Agent = ureq::Agent::config_builder()
            .proxy(None)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(10)))
            .build()
            .into();
        let url = format!("{}/mcp", daemon.addr);
        let auth = format!("Bearer {}", daemon.token());

        let mut init = client
            .post(&url)
            .header("Authorization", &auth)
            .send_json(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-06-18" }
            }))
            .unwrap();
        let session = init.headers()["mcp-session-id"]
            .to_str()
            .unwrap()
            .to_owned();
        let init_body: Value = init.body_mut().read_json().unwrap();
        assert_eq!(
            init_body["result"]["capabilities"]["prompts"]["listChanged"],
            false
        );

        let send_rpc = |id: u64, method: &str, params: Option<Value>| -> Value {
            let mut body = json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": method
            });
            if let Some(p) = params {
                body["params"] = p;
            }
            client
                .post(&url)
                .header("Authorization", &auth)
                .header("Mcp-Session-Id", &session)
                .send_json(body)
                .unwrap()
                .body_mut()
                .read_json()
                .unwrap()
        };

        let listed = send_rpc(2, "tools/list", Some(json!({})));
        let tools = listed["result"]["tools"].as_array().unwrap();
        assert_valid_tool_schemas(tools);

        if profile == McpProfile::Agent {
            let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
            assert_eq!(
                names,
                vec![
                    "ket_explore",
                    "ket_search",
                    "ket_read",
                    "ket_changes",
                    "ket_check",
                    "ket_land",
                    "ket_resolve"
                ]
            );
            let explore = tools.iter().find(|t| t["name"] == "ket_explore").unwrap();
            let explore_props = explore["inputSchema"]["properties"].as_object().unwrap();
            for expected in [
                "module",
                "file",
                "kind",
                "query",
                "limit",
                "cursor",
                "summaryOnly",
                "actorId",
                "cert",
            ] {
                assert!(
                    explore_props.contains_key(expected),
                    "direct ket_explore missing property {expected}"
                );
            }

            let changes = tools.iter().find(|t| t["name"] == "ket_changes").unwrap();
            let changes_props = changes["inputSchema"]["properties"].as_object().unwrap();
            for expected in [
                "goalId",
                "track",
                "symbol",
                "symbols",
                "nodeId",
                "nodeIds",
                "module",
                "sinceCursor",
                "sinceSeq",
                "sinceFrontier",
                "sinceMerkleRoot",
                "includeCode",
                "includeEvents",
                "includeSnapshot",
                "limit",
                "maxBytes",
                "pageCursor",
                "actorId",
                "cert",
            ] {
                assert!(
                    changes_props.contains_key(expected),
                    "direct ket_changes missing property {expected}"
                );
            }

            let search = tools.iter().find(|t| t["name"] == "ket_search").unwrap();
            let search_props = search["inputSchema"]["properties"].as_object().unwrap();
            for expected in [
                "query",
                "regex",
                "caseSensitive",
                "callersOf",
                "calleesOf",
                "module",
                "file",
                "kind",
                "limit",
                "actorId",
                "cert",
            ] {
                assert!(
                    search_props.contains_key(expected),
                    "direct ket_search missing property {expected}"
                );
            }

            let land = tools.iter().find(|t| t["name"] == "ket_land").unwrap();
            let land_props = land["inputSchema"]["properties"].as_object().unwrap();
            for expected in [
                "actorId",
                "code",
                "edits",
                "patch",
                "changes",
                "nodeId",
                "symbol",
                "file",
                "module",
                "language",
                "intent",
                "goalId",
                "baseFrontier",
                "parents",
                "solveMode",
                "targetTrack",
                "witnesses",
                "removedWitnesses",
                "cert",
                "prepareOnly",
                "clientSignature",
            ] {
                assert!(
                    land_props.contains_key(expected),
                    "direct ket_land missing property {expected}"
                );
            }
            assert_eq!(land["inputSchema"]["required"], json!(["actorId"]));
            assert_eq!(
                land_props["solveMode"]["enum"],
                json!(["immediate", "queue"])
            );

            let check = tools.iter().find(|t| t["name"] == "ket_check").unwrap();
            let check_props = check["inputSchema"]["properties"].as_object().unwrap();
            for expected in [
                "code",
                "edits",
                "patch",
                "changes",
                "nodeId",
                "symbol",
                "file",
                "module",
                "witnessId",
                "witnessIds",
                "testsOnly",
                "typecheckOnly",
            ] {
                assert!(
                    check_props.contains_key(expected),
                    "direct ket_check missing property {expected}"
                );
            }

            let read = tools.iter().find(|t| t["name"] == "ket_read").unwrap();
            let read_props = read["inputSchema"]["properties"].as_object().unwrap();
            for expected in [
                "nodeId",
                "symbol",
                "symbols",
                "nodeIds",
                "file",
                "module",
                "depth",
                "direction",
                "codeMode",
                "limit",
                "maxBytes",
                "cursor",
                "pinSnapshot",
                "includeContext",
                "actorId",
                "cert",
                "timestamp",
                "readSignature",
            ] {
                assert!(
                    read_props.contains_key(expected),
                    "direct ket_read missing property {expected}"
                );
            }

            let changes = tools.iter().find(|t| t["name"] == "ket_changes").unwrap();
            let changes_props = changes["inputSchema"]["properties"].as_object().unwrap();
            for expected in [
                "goalId",
                "track",
                "symbol",
                "symbols",
                "nodeId",
                "nodeIds",
                "module",
                "sinceCursor",
                "sinceSeq",
                "sinceFrontier",
                "sinceMerkleRoot",
                "includeCode",
                "includeEvents",
                "includeSnapshot",
                "limit",
                "maxBytes",
                "pageCursor",
                "actorId",
                "cert",
            ] {
                assert!(
                    changes_props.contains_key(expected),
                    "direct ket_changes missing property {expected}"
                );
            }

            let search = tools.iter().find(|t| t["name"] == "ket_search").unwrap();
            let search_props = search["inputSchema"]["properties"].as_object().unwrap();
            for expected in [
                "query",
                "callersOf",
                "calleesOf",
                "limit",
                "cursor",
                "pinSnapshot",
            ] {
                assert!(
                    search_props.contains_key(expected),
                    "direct ket_search missing property {expected}"
                );
            }
        } else {
            assert!(tools.len() >= 22);
            assert!(tools.iter().any(|t| t["name"] == "ket_search"));
            assert!(tools
                .iter()
                .all(|t| t["name"] != "ket_preview_set_deployment"));
            for action in ["inspect", "revise", "verify", "review", "withdraw"] {
                let tool = tools
                    .iter()
                    .find(|t| t["name"] == format!("ket_proposal_{action}"))
                    .unwrap();
                let schema = &tool["inputSchema"];
                assert_eq!(schema["properties"]["signature"]["type"], "string");
                if action != "inspect" {
                    assert!(schema["required"]
                        .as_array()
                        .unwrap()
                        .contains(&json!("expectedRevision")));
                }
            }
            let prop_create = tools
                .iter()
                .find(|t| t["name"] == "ket_proposal_create")
                .unwrap();
            assert!(prop_create["inputSchema"]["properties"]
                .as_object()
                .unwrap()
                .contains_key("baseTrack"));
            let integrate = tools.iter().find(|t| t["name"] == "ket_integrate").unwrap();
            assert!(integrate["inputSchema"]["properties"]
                .as_object()
                .unwrap()
                .contains_key("proposalSlug"));
            let diff = tools.iter().find(|t| t["name"] == "ket_diff").unwrap();
            assert!(diff["inputSchema"]["properties"]
                .as_object()
                .unwrap()
                .contains_key("fromFrontier"));
            assert!(diff["inputSchema"]["properties"]
                .as_object()
                .unwrap()
                .contains_key("toFrontier"));
            let pin = tools
                .iter()
                .find(|t| t["name"] == "ket_pin_counterexample")
                .unwrap();
            assert!(pin["inputSchema"]["properties"]
                .as_object()
                .unwrap()
                .contains_key("counterexample"));
        }

        let prompts_resp = send_rpc(3, "prompts/list", None);
        let prompts = prompts_resp["result"]["prompts"].as_array().unwrap();
        let prompt_names: Vec<&str> = prompts
            .iter()
            .map(|p| p["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            prompt_names,
            vec!["ket-agent-workflow", "ket-resolve-superposition"]
        );

        let wf = send_rpc(
            4,
            "prompts/get",
            Some(json!({
                "name": "ket-agent-workflow",
                "arguments": { "goalId": "goal-186", "module": "billing" }
            })),
        );
        let wf_text = wf["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap();
        assert!(wf_text.contains("ket_explore"));
        assert!(wf_text.contains("ket_search"));
        assert!(wf_text.contains("ket_read"));
        assert!(wf_text.contains("ket_check"));
        assert!(wf_text.contains("ket_land"));
        assert!(wf_text.contains("ket_resolve"));
        assert!(wf_text.contains("goal-186"));
        assert!(wf_text.contains("billing"));

        let res_prompt = send_rpc(
            5,
            "prompts/get",
            Some(json!({
                "name": "ket-resolve-superposition",
                "arguments": { "symbol": "billing::price" }
            })),
        );
        let res_text = res_prompt["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap();
        assert!(res_text.contains("ket://superpositions"));
        assert!(res_text.contains("ket_resolve"));
        assert!(res_text.contains("billing::price"));

        let unknown = send_rpc(
            6,
            "prompts/get",
            Some(json!({ "name": "nonexistent-prompt" })),
        );
        assert_eq!(unknown["error"]["code"], -32602);
    }
}
