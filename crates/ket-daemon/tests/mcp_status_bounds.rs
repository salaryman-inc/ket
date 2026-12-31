//! Deterministic PR regression tests verifying bounded MCP `ket_status` and `ket://status`
//! response sizes, bounded metadata work, small-workspace compatibility, deterministic pagination,
//! and authorization/confidentiality enforcement (#457).

use ket_core::{ConfidentialityMode, Contract, NodeKind, SecretValueKind, SemanticNode};
use ket_crypto::{ActorEncryptionKeyPair, ActorKeyPair, CapabilityPolicy};
use ket_daemon::workspace::{SetSecretRequest, DEFAULT_STATUS_INLINE_NODE_THRESHOLD};
use ket_daemon::{init_ket_workspace_in, KetHttpDaemon, KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

const MAX_BOUNDED_SUMMARY_BYTES: usize = 8 * 1024;
const OPAQUE_SECRET_SENTINEL: &str = "OPAQUE_STATUS_SENTINEL_8675309";
const SECRET_VALUE_SENTINEL: &str = "sk_live_status_never_leak_991122";

fn create_packed_status_fixture(root: &Path, num_modules: usize, fns_per_mod: usize) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("assets")).unwrap();
    fs::write(
        root.join("assets/readme.txt"),
        "bounded status asset fixture one\n",
    )
    .unwrap();
    fs::write(
        root.join("assets/config.json"),
        "{\"boundedStatus\": true}\n",
    )
    .unwrap();
    for m in 0..num_modules {
        let mut src = String::new();
        for f in 0..fns_per_mod {
            let _ = writeln!(
                src,
                "pub fn status_fn_{m}_{f}(value: i64) -> i64 {{\n    value + {}\n}}",
                m * 100 + f
            );
        }
        if m == 0 {
            let _ = writeln!(
                src,
                "#[test]\nfn test_status_fn_zero() {{\n    assert_eq!(status_fn_0_0(1), 1);\n}}"
            );
        }
        fs::write(root.join(format!("src/mod_{m:03}.rs")), src).unwrap();
    }
}

fn init_mcp_session(client: &ureq::Agent, url: &str, auth: &str) -> String {
    let init = client
        .post(url)
        .header("Authorization", auth)
        .header("Accept", "application/json, text/event-stream")
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "mcp-status-bounds-test", "version": "1" }
            }
        }))
        .unwrap();
    assert_eq!(init.status(), 200);
    let session = init
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let initialized = client
        .post(url)
        .header("Authorization", auth)
        .header("mcp-session-id", &session)
        .send_json(json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }))
        .unwrap();
    assert_eq!(initialized.status(), 202);
    session
}

fn http_mcp_tool(
    client: &ureq::Agent,
    url: &str,
    auth: &str,
    session: &str,
    id: u64,
    name: &str,
    arguments: &Value,
) -> (Value, usize) {
    let resp = client
        .post(url)
        .header("Authorization", auth)
        .header("mcp-session-id", session)
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        }))
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.into_body().read_json().unwrap();
    assert!(body.get("error").is_none(), "rpc error: {body}");
    let text = body["result"]["content"][0]["text"].as_str().unwrap();
    let bytes = text.len();
    (serde_json::from_str(text).unwrap(), bytes)
}

fn http_mcp_resource(
    client: &ureq::Agent,
    url: &str,
    auth: &str,
    session: &str,
    id: u64,
    uri: &str,
    actor_id: Option<&str>,
) -> (Value, usize) {
    let mut params = json!({ "uri": uri });
    if let Some(actor) = actor_id {
        params["actorId"] = json!(actor);
    }
    let resp = client
        .post(url)
        .header("Authorization", auth)
        .header("mcp-session-id", session)
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "resources/read",
            "params": params
        }))
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.into_body().read_json().unwrap();
    assert!(body.get("error").is_none(), "rpc error: {body}");
    let text = body["result"]["contents"][0]["text"].as_str().unwrap();
    let bytes = text.len();
    (serde_json::from_str(text).unwrap(), bytes)
}

#[test]
fn large_workspace_ket_status_bounds_response_size_and_work_without_enumerating_all_nodes() {
    let mut summary_sizes = Vec::new();
    let mut page1_meta_lookups = Vec::new();
    let mut page2_meta_lookups = Vec::new();

    for num_modules in [44usize, 88usize] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("project");
        let home = tmp.path().join("ket-home");
        create_packed_status_fixture(&root, num_modules, 50);

        init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();
        let mut ws =
            KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home))
                .unwrap();
        assert!(
            ws.repo.graph.is_file_backed(),
            "fixture with {num_modules} modules must be file-backed"
        );
        let expected_total_nodes = ws.repo.graph.nodes.len();
        assert!(expected_total_nodes > DEFAULT_STATUS_INLINE_NODE_THRESHOLD);

        let before_default = ws.repo.graph.read_telemetry();
        let status = ws.call_tool("ket_status", &json!({})).unwrap();
        let default_delta = ws.repo.graph.read_telemetry().delta_since(&before_default);

        assert_eq!(status["ok"], true, "{status}");
        assert_eq!(status["summaryOnly"], true, "{status}");
        assert_eq!(status["nodesOmitted"], true, "{status}");
        assert_eq!(
            status["inlineNodeThreshold"],
            json!(DEFAULT_STATUS_INLINE_NODE_THRESHOLD)
        );
        assert!(
            status.get("nodes").is_none(),
            "default large-workspace ket_status must omit nodes array"
        );
        assert!(
            status.get("testWitnesses").is_none(),
            "default large-workspace ket_status must omit expanded testWitnesses array"
        );
        assert_eq!(status["nodeCount"], json!(expected_total_nodes));
        assert_eq!(status["moduleCount"], json!(num_modules));
        assert!(
            status["assetCount"].as_u64().unwrap() >= 2,
            "expected assetCount >= 2: {status}"
        );
        assert!(
            status["testWitnessCount"].as_u64().unwrap() >= 1,
            "expected testWitnessCount >= 1: {status}"
        );
        assert_eq!(
            status["witnessCount"],
            json!(
                status["registeredWitnessCount"].as_u64().unwrap()
                    + status["testWitnessCount"].as_u64().unwrap()
            )
        );
        assert_eq!(status["pendingPatchCount"], 0);
        assert_eq!(status["quarantinedPatchCount"], 0);
        assert_eq!(status["activeSuperpositionCount"], 0);
        assert_eq!(status["activeCausalConflictCount"], 0);
        assert_eq!(status["totalConflictCount"], 0);
        assert_eq!(status["logIntegrity"]["ok"], true);

        let serialized_bytes = serde_json::to_vec(&status).unwrap().len();
        assert!(
            serialized_bytes <= MAX_BOUNDED_SUMMARY_BYTES,
            "default ket_status payload ({serialized_bytes} bytes) must stay <= {MAX_BOUNDED_SUMMARY_BYTES} bytes"
        );
        summary_sizes.push(serialized_bytes);

        assert_eq!(
            default_delta.meta_lookups, 0,
            "default large-workspace ket_status must not enumerate node metadata: {default_delta:?}"
        );
        assert_eq!(
            default_delta.meta_disk_loads, 0,
            "default large-workspace ket_status must not decode metadata blocks: {default_delta:?}"
        );
        assert_eq!(default_delta.meta_decoded_bytes, 0);
        assert_eq!(default_delta.body_lookups, 0);
        assert_eq!(default_delta.body_disk_loads, 0);
        assert_eq!(default_delta.full_materializations, 0);

        let before_page1 = ws.repo.graph.read_telemetry();
        let page1 = ws.call_tool("ket_status", &json!({ "limit": 20 })).unwrap();
        let p1_delta = ws.repo.graph.read_telemetry().delta_since(&before_page1);
        assert_eq!(page1["ok"], true, "{page1}");
        assert_eq!(page1["summaryOnly"], false);
        assert_eq!(page1["nodeCount"], json!(expected_total_nodes));
        assert_eq!(page1["returnedNodeCount"], 20);
        assert_eq!(page1["totalMatching"], json!(expected_total_nodes));
        assert_eq!(page1["truncated"], true);
        let cursor = page1["nextCursor"].as_str().unwrap().to_string();
        assert_eq!(cursor, "offset:20");
        assert!(
            page1.get("testWitnesses").is_none(),
            "paginated ket_status must keep response bounded by omitting testWitnesses"
        );
        let p1_ids: BTreeSet<String> = page1["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["id"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(p1_ids.len(), 20);
        assert!(
            p1_delta.meta_lookups <= 20,
            "page 1 meta_lookups ({}) must be O(limit)",
            p1_delta.meta_lookups
        );
        assert_eq!(p1_delta.body_lookups, 0);
        assert_eq!(p1_delta.full_materializations, 0);
        page1_meta_lookups.push(p1_delta.meta_lookups);

        let before_page2 = ws.repo.graph.read_telemetry();
        let page2 = ws
            .call_tool("ket_status", &json!({ "limit": 20, "cursor": cursor }))
            .unwrap();
        let p2_delta = ws.repo.graph.read_telemetry().delta_since(&before_page2);
        assert_eq!(page2["ok"], true, "{page2}");
        assert_eq!(page2["returnedNodeCount"], 20);
        assert_eq!(page2["nextCursor"], "offset:40");
        let p2_ids: BTreeSet<String> = page2["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["id"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(p2_ids.len(), 20);
        assert!(
            p1_ids.is_disjoint(&p2_ids),
            "paginated pages must be strictly disjoint"
        );
        assert!(
            p2_delta.meta_lookups <= 20,
            "page 2 meta_lookups ({}) must be O(limit)",
            p2_delta.meta_lookups
        );
        assert_eq!(p2_delta.body_lookups, 0);
        assert_eq!(p2_delta.full_materializations, 0);
        page2_meta_lookups.push(p2_delta.meta_lookups);

        let include_default = ws
            .call_tool("ket_status", &json!({ "includeNodes": true }))
            .unwrap();
        assert_eq!(include_default["returnedNodeCount"], 100);
        assert_eq!(include_default["truncated"], true);
        assert_eq!(include_default["nextCursor"], "offset:100");

        if num_modules == 44 {
            let shared = Arc::new(Mutex::new(ws));
            let mut daemon = KetHttpDaemon::start(shared, 0).unwrap();
            let client: ureq::Agent = ureq::Agent::config_builder().proxy(None).build().into();
            let url = format!("{}/mcp", daemon.addr);
            let auth = format!("Bearer {}", daemon.token());
            let session = init_mcp_session(&client, &url, &auth);

            let (http_status, http_bytes) =
                http_mcp_tool(&client, &url, &auth, &session, 2, "ket_status", &json!({}));
            assert_eq!(http_status["ok"], true);
            assert_eq!(http_status["summaryOnly"], true);
            assert!(http_status.get("nodes").is_none());
            assert_eq!(http_status["nodeCount"], json!(expected_total_nodes));
            assert!(http_bytes <= MAX_BOUNDED_SUMMARY_BYTES);

            let (http_page, _) = http_mcp_tool(
                &client,
                &url,
                &auth,
                &session,
                3,
                "ket_status",
                &json!({ "limit": 15 }),
            );
            assert_eq!(http_page["returnedNodeCount"], 15);
            assert_eq!(http_page["truncated"], true);
            assert_eq!(http_page["nextCursor"], "offset:15");

            let (res_status, res_bytes) =
                http_mcp_resource(&client, &url, &auth, &session, 4, "ket://status", None);
            assert_eq!(res_status["ok"], true);
            assert_eq!(res_status["summaryOnly"], true);
            assert!(res_status.get("nodes").is_none());
            assert_eq!(res_status["nodeCount"], json!(expected_total_nodes));
            assert!(res_bytes <= MAX_BOUNDED_SUMMARY_BYTES);

            let (http_explore, _) =
                http_mcp_tool(&client, &url, &auth, &session, 5, "ket_explore", &json!({}));
            assert_eq!(http_explore["ok"], true, "{http_explore}");
            assert!(http_explore.get("summaryOnly").is_none());
            assert_eq!(http_explore["nodeCount"], json!(expected_total_nodes));
            assert_eq!(
                http_explore["nodes"].as_array().unwrap().len(),
                expected_total_nodes
            );
            let explore_witnesses = http_explore["testWitnesses"].as_array().unwrap();
            assert!(
                !explore_witnesses.is_empty(),
                "unpaginated daemon ket_explore must keep testWitnesses on large workspaces"
            );
            assert_eq!(
                http_status["testWitnessCount"],
                json!(explore_witnesses.len())
            );
            daemon.stop();
        }
    }

    assert!(
        summary_sizes[0].abs_diff(summary_sizes[1]) <= 64,
        "summary payload size must be invariant as repo doubles ({} vs {} bytes)",
        summary_sizes[0],
        summary_sizes[1]
    );
    assert_eq!(
        page1_meta_lookups[0], page1_meta_lookups[1],
        "page 1 meta_lookups must be invariant as repo doubles from 44 to 88 modules"
    );
    assert_eq!(
        page2_meta_lookups[0], page2_meta_lookups[1],
        "page 2 meta_lookups must be invariant as repo doubles from 44 to 88 modules"
    );
}

#[test]
fn small_workspace_ket_status_preserves_inline_compatibility_and_supports_summary_and_pagination() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("small-project");
    let home = tmp.path().join("ket-home");
    create_packed_status_fixture(&root, 3, 3);

    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();
    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home)).unwrap();
    let total_nodes = ws.repo.graph.nodes.len();
    assert!(total_nodes <= DEFAULT_STATUS_INLINE_NODE_THRESHOLD);

    let inline = ws.call_tool("ket_status", &json!({})).unwrap();
    assert_eq!(inline["ok"], true, "{inline}");
    assert_eq!(inline["summaryOnly"], false);
    assert_eq!(inline["nodeCount"], json!(total_nodes));
    assert_eq!(inline["returnedNodeCount"], json!(total_nodes));
    assert_eq!(inline["totalMatching"], json!(total_nodes));
    assert_eq!(inline["truncated"], false);
    assert!(inline["nextCursor"].is_null());
    assert_eq!(inline["moduleCount"], 3);
    assert!(inline["assetCount"].as_u64().unwrap() >= 2);
    let inline_nodes = inline["nodes"].as_array().unwrap();
    assert_eq!(inline_nodes.len(), total_nodes);
    let inline_ids: BTreeSet<String> = inline_nodes
        .iter()
        .map(|n| n["id"].as_str().unwrap().to_string())
        .collect();
    let inline_witnesses = inline["testWitnesses"].as_array().unwrap();
    assert_eq!(inline["testWitnessCount"], json!(inline_witnesses.len()));
    assert!(!inline_witnesses.is_empty());

    for args in [
        json!({ "summaryOnly": true }),
        json!({ "includeNodes": false }),
    ] {
        let summary = ws.call_tool("ket_status", &args).unwrap();
        assert_eq!(summary["ok"], true, "{summary}");
        assert_eq!(summary["summaryOnly"], true);
        assert_eq!(summary["nodesOmitted"], true);
        assert!(summary.get("nodes").is_none());
        assert!(summary.get("testWitnesses").is_none());
        assert_eq!(summary["nodeCount"], json!(total_nodes));
        assert_eq!(summary["moduleCount"], 3);
        assert_eq!(summary["assetCount"], inline["assetCount"]);
        assert_eq!(summary["testWitnessCount"], inline["testWitnessCount"]);
    }

    let mut paginated_ids = BTreeSet::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0usize;
    loop {
        let mut args = json!({ "limit": 3 });
        if let Some(ref c) = cursor {
            args["cursor"] = json!(c);
        }
        let page = ws.call_tool("ket_status", &args).unwrap();
        assert_eq!(page["ok"], true, "{page}");
        assert_eq!(page["nodeCount"], json!(total_nodes));
        assert_eq!(page["totalMatching"], json!(total_nodes));
        let arr = page["nodes"].as_array().unwrap();
        assert!(arr.len() <= 3);
        assert_eq!(page["returnedNodeCount"], json!(arr.len()));
        for item in arr {
            let id = item["id"].as_str().unwrap().to_string();
            assert!(paginated_ids.insert(id), "duplicate node across pages");
        }
        pages += 1;
        if page["truncated"] == true {
            cursor = page["nextCursor"].as_str().map(String::from);
            assert!(cursor.is_some());
        } else {
            assert!(page["nextCursor"].is_null());
            break;
        }
    }
    assert_eq!(paginated_ids, inline_ids);
    assert!(pages >= 4);

    assert!(ws.call_tool("ket_status", &json!({ "limit": 0 })).is_err());
    assert!(ws
        .call_tool("ket_status", &json!({ "cursor": "offset:not-a-num" }))
        .is_err());
    assert!(ws
        .call_tool("ket_status", &json!({ "summaryOnly": true, "limit": 5 }))
        .is_err());
    assert!(ws
        .call_tool(
            "ket_status",
            &json!({ "includeNodes": false, "cursor": "offset:1" })
        )
        .is_err());
    assert!(ws
        .call_tool("ket_status", &json!({ "summaryOnly": "yes" }))
        .is_err());
}

fn opaque_stealth_node() -> SemanticNode {
    SemanticNode {
        id: "fn_stealth_opaqueVaultKernel".to_string(),
        kind: NodeKind::Function,
        module: "stealth_vault".into(),
        name: "opaqueVaultKernel".to_string(),
        previous_names: vec![],
        language: "ts".into(),
        file_path: Some("stealth/vault.ts".into()),
        directive: None,
        order_rank: None,
        leading_trivia: None,
        exported: true,
        is_default_export: false,
        contract: Contract {
            signature: "export function opaqueVaultKernel(): string".to_string(),
            behavior_tags: vec![],
            signature_spans: vec![],
        },
        body: format!("export function opaqueVaultKernel(): string {{ return \"{OPAQUE_SECRET_SENTINEL}\"; }}"),
        edges: vec![],
        external_imports: ket_core::SharedExternalImports::default(),
        symbol_spans: vec![],
        span_indexed: false,
        assumptions: vec![],
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
    }
}

#[test]
fn large_workspace_ket_status_enforces_authorization_and_confidentiality_without_full_scan() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let store = tmp.path().join("store");
    let home = tmp.path().join("ket-home");
    create_packed_status_fixture(&root, 44, 50);

    let (_, _, alice_kp) = init_ket_workspace_in(&store, "alice", Some(&home)).unwrap();
    let alice_enc = ActorEncryptionKeyPair::generate_bound(&alice_kp).unwrap();
    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, Some(store), McpProfile::Full, Some(home))
            .unwrap();

    let bob_kp = ActorKeyPair::generate("bob").unwrap();
    ws.register_public_key_agent(
        "bob",
        &bob_kp.public_key_b64,
        CapabilityPolicy {
            allowed_read_modules: vec!["mod_000".to_string()],
            allowed_secret_scopes: vec![],
            ..CapabilityPolicy::default()
        },
    );

    let rep = ws
        .add_confidential_node(
            "code/stealth",
            &opaque_stealth_node(),
            ConfidentialityMode::OpaqueScope,
            Some(&alice_kp),
            Some(&alice_enc),
        )
        .unwrap();
    assert_eq!(rep.mode, ConfidentialityMode::OpaqueScope);
    ws.set_secret(
        SetSecretRequest {
            scope_id: "secrets/vault".to_string(),
            key_name: "VAULT_API_KEY".to_string(),
            env_name: "prod".to_string(),
            value_kind: SecretValueKind::Secret,
            required_envs: vec!["prod".to_string()],
            rotation_ttl_secs: None,
            default_value: None,
            client_exposed: false,
            description: Some("Vault token".to_string()),
            plaintext_value: SECRET_VALUE_SENTINEL.as_bytes().to_vec(),
        },
        Some(&alice_kp),
        Some(&alice_enc),
    )
    .unwrap();

    assert!(ws.repo.graph.is_file_backed());
    let total_graph_nodes = ws.repo.graph.nodes.len();
    assert!(total_graph_nodes > DEFAULT_STATUS_INLINE_NODE_THRESHOLD);
    let mod_000_count = ws.repo.graph.module_node_count("mod_000");
    assert_eq!(mod_000_count, 51);

    let before_bob = ws.repo.graph.read_telemetry();
    let bob_status = ws
        .call_tool("ket_status", &json!({ "actorId": "bob" }))
        .unwrap();
    let bob_delta = ws.repo.graph.read_telemetry().delta_since(&before_bob);
    assert_eq!(bob_status["ok"], true, "{bob_status}");
    assert_eq!(bob_status["summaryOnly"], true);
    assert_eq!(bob_status["filtered"], true);
    assert!(bob_status.get("nodes").is_none());
    assert_eq!(bob_status["nodeCount"], json!(mod_000_count));
    assert_eq!(bob_status["moduleCount"], 1);
    assert_eq!(bob_status["assetCount"], 0);
    assert!(
        bob_delta.meta_lookups <= 16,
        "restricted ket_status must not scan all graph metadata (got {} lookups)",
        bob_delta.meta_lookups
    );
    assert_eq!(bob_delta.body_lookups, 0);
    assert_eq!(bob_delta.full_materializations, 0);
    let bob_text = serde_json::to_string(&bob_status).unwrap();
    assert!(!bob_text.contains(OPAQUE_SECRET_SENTINEL));
    assert!(!bob_text.contains(SECRET_VALUE_SENTINEL));
    assert!(!bob_text.contains("opaqueVaultKernel"));
    assert!(!bob_text.contains("VAULT_API_KEY"));
    assert!(!bob_text.contains("code/stealth"));
    assert!(!bob_text.contains("secrets/vault"));

    let mut bob_seen = BTreeSet::new();
    let mut cursor: Option<String> = None;
    loop {
        let mut args = json!({ "actorId": "bob", "limit": 20 });
        if let Some(ref c) = cursor {
            args["cursor"] = json!(c);
        }
        let page = ws.call_tool("ket_status", &args).unwrap();
        assert_eq!(page["ok"], true, "{page}");
        assert_eq!(page["filtered"], true);
        assert_eq!(page["nodeCount"], json!(mod_000_count));
        assert_eq!(page["totalMatching"], json!(mod_000_count));
        for node in page["nodes"].as_array().unwrap() {
            assert_eq!(node["module"], "mod_000");
            assert!(bob_seen.insert(node["id"].as_str().unwrap().to_string()));
        }
        if page["truncated"] == true {
            cursor = page["nextCursor"].as_str().map(String::from);
            assert!(cursor.is_some());
        } else {
            assert!(page["nextCursor"].is_null());
            break;
        }
    }
    assert_eq!(bob_seen.len(), mod_000_count);

    let anon_status = ws.call_tool("ket_status", &json!({})).unwrap();
    assert_eq!(anon_status["ok"], true, "{anon_status}");
    assert_eq!(anon_status["summaryOnly"], true);
    assert_eq!(anon_status["nodeCount"], json!(total_graph_nodes - 1));
    let anon_text = serde_json::to_string(&anon_status).unwrap();
    assert!(!anon_text.contains(OPAQUE_SECRET_SENTINEL));
    assert!(!anon_text.contains(SECRET_VALUE_SENTINEL));
    assert!(!anon_text.contains("opaqueVaultKernel"));

    let mut anon_seen = 0usize;
    let mut cursor: Option<String> = None;
    loop {
        let mut args = json!({ "limit": 1000 });
        if let Some(ref c) = cursor {
            args["cursor"] = json!(c);
        }
        let page = ws.call_tool("ket_status", &args).unwrap();
        let text = serde_json::to_string(&page).unwrap();
        assert!(!text.contains("opaqueVaultKernel"));
        assert!(!text.contains(OPAQUE_SECRET_SENTINEL));
        anon_seen += page["returnedNodeCount"].as_u64().unwrap() as usize;
        if page["truncated"] == true {
            cursor = page["nextCursor"].as_str().map(String::from);
        } else {
            break;
        }
    }
    assert_eq!(anon_seen, total_graph_nodes - 1);

    let shared = Arc::new(Mutex::new(ws));
    let mut daemon = KetHttpDaemon::start(shared, 0).unwrap();
    let client: ureq::Agent = ureq::Agent::config_builder().proxy(None).build().into();
    let url = format!("{}/mcp", daemon.addr);
    let auth = format!("Bearer {}", daemon.token());
    let session = init_mcp_session(&client, &url, &auth);

    let (bob_res, bob_res_bytes) = http_mcp_resource(
        &client,
        &url,
        &auth,
        &session,
        2,
        "ket://status",
        Some("bob"),
    );
    assert_eq!(bob_res["ok"], true, "{bob_res}");
    assert_eq!(bob_res["summaryOnly"], true);
    assert_eq!(bob_res["filtered"], true);
    assert_eq!(bob_res["nodeCount"], json!(mod_000_count));
    assert!(bob_res.get("nodes").is_none());
    assert!(bob_res_bytes <= MAX_BOUNDED_SUMMARY_BYTES);

    let (bob_tool, _) = http_mcp_tool(
        &client,
        &url,
        &auth,
        &session,
        3,
        "ket_status",
        &json!({ "actorId": "bob", "limit": 5 }),
    );
    assert_eq!(bob_tool["ok"], true, "{bob_tool}");
    assert_eq!(bob_tool["filtered"], true);
    assert_eq!(bob_tool["totalMatching"], json!(mod_000_count));
    for node in bob_tool["nodes"].as_array().unwrap() {
        assert_eq!(node["module"], "mod_000");
    }
    daemon.stop();
}
