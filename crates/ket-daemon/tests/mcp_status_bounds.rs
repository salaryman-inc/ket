//! Deterministic PR regression tests verifying bounded MCP `ket_status`, `ket://status`, and
//! `ket_explore` response sizes, bounded metadata work, bounded history-scaled sections,
//! small-workspace compatibility, deterministic pagination, authorization/confidentiality
//! enforcement, and blocked-landing counterexample merge coordination (#457, #464, #469).

use ket_core::{
    Assumption, CausalConflict, CausalPatch, ConfidentialityMode, Contract, CounterexampleTrace,
    NodeKind, SecretValueKind, SemanticNode, SuperpositionNode, SuperpositionVariant, Witness,
};
use ket_crypto::{
    envelope::custody::KeyEvent, ActorEncryptionKeyPair, ActorKeyPair, CapabilityPolicy,
};
use ket_daemon::workspace::{
    merge_status_counterexamples, QuarantinedPatch, SetSecretRequest,
    DEFAULT_STATUS_HISTORY_LIMIT, DEFAULT_STATUS_INLINE_NODE_THRESHOLD, DEFAULT_STATUS_NODE_LIMIT,
};
use ket_daemon::{init_ket_workspace_in, KetHttpDaemon, KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

const MAX_BOUNDED_SUMMARY_BYTES: usize = 8 * 1024;
const MAX_BOUNDED_HISTORY_SUMMARY_BYTES: usize = 32 * 1024;
const MAX_BOUNDED_EXPLORE_PAGE_BYTES: usize = 48 * 1024;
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
    let mut explore_default_sizes = Vec::new();
    let mut explore_default_meta_lookups = Vec::new();
    let mut explore_page2_meta_lookups = Vec::new();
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

        let before_explore_default = ws.repo.graph.read_telemetry();
        let explore_default = ws.call_tool("ket_explore", &json!({})).unwrap();
        let explore_default_delta = ws
            .repo
            .graph
            .read_telemetry()
            .delta_since(&before_explore_default);
        assert_eq!(explore_default["ok"], true, "{explore_default}");
        assert!(explore_default.get("summaryOnly").is_none());
        assert_eq!(explore_default["defaultPaged"], true);
        assert_eq!(
            explore_default["nodeCount"],
            json!(DEFAULT_STATUS_NODE_LIMIT)
        );
        assert_eq!(
            explore_default["returnedNodeCount"],
            json!(DEFAULT_STATUS_NODE_LIMIT)
        );
        assert_eq!(
            explore_default["totalMatching"],
            json!(expected_total_nodes)
        );
        assert_eq!(explore_default["truncated"], true);
        assert_eq!(
            explore_default["nextCursor"],
            json!(format!("offset:{DEFAULT_STATUS_NODE_LIMIT}"))
        );
        assert!(
            explore_default.get("testWitnesses").is_none(),
            "large-workspace ket_explore must omit expanded testWitnesses"
        );
        assert_eq!(
            explore_default["testWitnessCount"],
            status["testWitnessCount"]
        );
        let explore_p1_ids: BTreeSet<String> = explore_default["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["id"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(explore_p1_ids.len(), DEFAULT_STATUS_NODE_LIMIT);
        let explore_default_bytes = serde_json::to_vec(&explore_default).unwrap().len();
        assert!(
            explore_default_bytes <= MAX_BOUNDED_EXPLORE_PAGE_BYTES,
            "default large-workspace ket_explore payload ({explore_default_bytes} bytes) must stay <= {MAX_BOUNDED_EXPLORE_PAGE_BYTES} bytes"
        );
        assert!(
            explore_default_delta.meta_lookups <= DEFAULT_STATUS_NODE_LIMIT as u64,
            "default large-workspace ket_explore meta_lookups ({}) must be O(limit)",
            explore_default_delta.meta_lookups
        );
        assert_eq!(explore_default_delta.body_lookups, 0);
        assert_eq!(explore_default_delta.full_materializations, 0);
        explore_default_sizes.push(explore_default_bytes);
        explore_default_meta_lookups.push(explore_default_delta.meta_lookups);

        let before_explore_p2 = ws.repo.graph.read_telemetry();
        let explore_p2 = ws
            .call_tool(
                "ket_explore",
                &json!({ "cursor": explore_default["nextCursor"] }),
            )
            .unwrap();
        let explore_p2_delta = ws
            .repo
            .graph
            .read_telemetry()
            .delta_since(&before_explore_p2);
        assert_eq!(explore_p2["ok"], true, "{explore_p2}");
        assert_eq!(explore_p2["defaultPaged"], true);
        assert_eq!(explore_p2["nodeCount"], json!(DEFAULT_STATUS_NODE_LIMIT));
        assert_eq!(explore_p2["totalMatching"], json!(expected_total_nodes));
        assert_eq!(explore_p2["truncated"], true);
        assert_eq!(
            explore_p2["nextCursor"],
            json!(format!("offset:{}", DEFAULT_STATUS_NODE_LIMIT * 2))
        );
        let explore_p2_ids: BTreeSet<String> = explore_p2["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["id"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(explore_p2_ids.len(), DEFAULT_STATUS_NODE_LIMIT);
        assert!(
            explore_p1_ids.is_disjoint(&explore_p2_ids),
            "large-workspace ket_explore pages must be strictly disjoint"
        );
        assert!(
            explore_p2_delta.meta_lookups <= DEFAULT_STATUS_NODE_LIMIT as u64,
            "page 2 ket_explore meta_lookups ({}) must be O(limit)",
            explore_p2_delta.meta_lookups
        );
        assert_eq!(explore_p2_delta.body_lookups, 0);
        assert_eq!(explore_p2_delta.full_materializations, 0);
        explore_page2_meta_lookups.push(explore_p2_delta.meta_lookups);

        let broad_kind_explore = ws
            .call_tool("ket_explore", &json!({ "kind": "function" }))
            .unwrap();
        assert_eq!(broad_kind_explore["ok"], true, "{broad_kind_explore}");
        assert_eq!(broad_kind_explore["defaultPaged"], true);
        assert_eq!(
            broad_kind_explore["nodeCount"],
            json!(DEFAULT_STATUS_NODE_LIMIT)
        );
        assert_eq!(broad_kind_explore["truncated"], true);
        assert_eq!(
            broad_kind_explore["nextCursor"],
            json!(format!("offset:{DEFAULT_STATUS_NODE_LIMIT}"))
        );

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

            let (http_explore, http_explore_bytes) =
                http_mcp_tool(&client, &url, &auth, &session, 5, "ket_explore", &json!({}));
            assert_eq!(http_explore["ok"], true, "{http_explore}");
            assert!(http_explore.get("summaryOnly").is_none());
            assert_eq!(http_explore["defaultPaged"], true);
            assert_eq!(http_explore["nodeCount"], json!(DEFAULT_STATUS_NODE_LIMIT));
            assert_eq!(
                http_explore["totalMatching"],
                json!(expected_total_nodes)
            );
            assert_eq!(http_explore["truncated"], true);
            assert_eq!(
                http_explore["nextCursor"],
                json!(format!("offset:{DEFAULT_STATUS_NODE_LIMIT}"))
            );
            assert_eq!(
                http_explore["nodes"].as_array().unwrap().len(),
                DEFAULT_STATUS_NODE_LIMIT
            );
            assert!(http_explore.get("testWitnesses").is_none());
            assert_eq!(
                http_status["testWitnessCount"],
                http_explore["testWitnessCount"]
            );
            assert!(http_explore_bytes <= MAX_BOUNDED_EXPLORE_PAGE_BYTES);

            let (http_test_witnesses, _) = http_mcp_tool(
                &client,
                &url,
                &auth,
                &session,
                6,
                "ket_status",
                &json!({ "section": "testWitnesses" }),
            );
            assert_eq!(http_test_witnesses["ok"], true, "{http_test_witnesses}");
            assert_eq!(http_test_witnesses["section"], "testWitnesses");
            assert_eq!(
                http_test_witnesses["testWitnesses"].as_array().unwrap().len() as u64,
                http_status["testWitnessCount"].as_u64().unwrap()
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
    assert!(
        explore_default_sizes[0].abs_diff(explore_default_sizes[1]) <= 256,
        "default large-workspace ket_explore payload size must be invariant as repo doubles ({} vs {} bytes)",
        explore_default_sizes[0],
        explore_default_sizes[1]
    );
    assert_eq!(
        explore_default_meta_lookups[0], explore_default_meta_lookups[1],
        "default ket_explore meta_lookups must be invariant as repo doubles from 44 to 88 modules"
    );
    assert_eq!(
        explore_page2_meta_lookups[0], explore_page2_meta_lookups[1],
        "page 2 ket_explore meta_lookups must be invariant as repo doubles from 44 to 88 modules"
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

    let inline_explore = ws.call_tool("ket_explore", &json!({})).unwrap();
    assert_eq!(inline_explore["ok"], true, "{inline_explore}");
    assert!(inline_explore.get("summaryOnly").is_none());
    assert!(inline_explore.get("defaultPaged").is_none());
    assert_eq!(inline_explore["nodeCount"], json!(total_nodes));
    assert_eq!(inline_explore["totalMatching"], json!(total_nodes));
    assert_eq!(inline_explore["truncated"], false);
    assert!(inline_explore["nextCursor"].is_null());
    assert_eq!(
        inline_explore["nodes"].as_array().unwrap().len(),
        total_nodes
    );
    assert_eq!(
        inline_explore["testWitnesses"].as_array().unwrap().len(),
        inline_witnesses.len()
    );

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
            &json!({ "summaryOnly": true, "section": "finality" })
        )
        .is_err());
    assert!(ws
        .call_tool(
            "ket_status",
            &json!({ "summaryOnly": true, "includeDetails": true })
        )
        .is_err());
    assert!(ws
        .call_tool(
            "ket_status",
            &json!({ "includeNodes": false, "cursor": "offset:1" })
        )
        .is_err());
    assert!(ws
        .call_tool(
            "ket_status",
            &json!({ "includeNodes": true, "section": "finality" })
        )
        .is_err());
    assert!(ws
        .call_tool("ket_status", &json!({ "section": "unknown_section" }))
        .is_err());
    assert!(ws
        .call_tool("ket_status", &json!({ "summaryOnly": "yes" }))
        .is_err());
    assert!(ws
        .call_tool("ket_status", &json!({ "includeDetails": "yes" }))
        .is_err());
    assert!(ws
        .call_tool("ket_explore", &json!({ "summaryOnly": "yes" }))
        .is_err());
    assert!(ws
        .call_tool("ket_explore", &json!({ "includeDetails": "yes" }))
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
    assert_eq!(
        anon_status["secretAudit"]["lifecycleSignaturesOmitted"],
        true
    );
    let anon_bytes = serde_json::to_vec(&anon_status).unwrap().len();
    assert!(
        anon_bytes <= MAX_BOUNDED_SUMMARY_BYTES,
        "admin/anonymous ket_status with secret lifecycle events ({anon_bytes} bytes) must stay <= {MAX_BOUNDED_SUMMARY_BYTES} bytes"
    );
    let anon_text = serde_json::to_string(&anon_status).unwrap();
    assert!(!anon_text.contains(OPAQUE_SECRET_SENTINEL));
    assert!(!anon_text.contains(SECRET_VALUE_SENTINEL));
    assert!(!anon_text.contains("opaqueVaultKernel"));

    for bob_args in [
        json!({ "actorId": "bob", "section": "secretLifecycle" }),
        json!({ "actorId": "bob", "section": "secretAudit" }),
        json!({ "actorId": "bob", "includeDetails": true }),
    ] {
        let res = ws.call_tool("ket_status", &bob_args).unwrap();
        assert_eq!(res["ok"], true, "{res}");
        assert_eq!(res["filtered"], true, "{res}");
        let wire = serde_json::to_string(&res).unwrap();
        assert!(!wire.contains(OPAQUE_SECRET_SENTINEL));
        assert!(!wire.contains(SECRET_VALUE_SENTINEL));
        assert!(!wire.contains("opaqueVaultKernel"));
        assert!(!wire.contains("VAULT_API_KEY"));
        assert!(!wire.contains("code/stealth"));
        assert!(!wire.contains("secrets/vault"));
    }

    let bob_explore = ws
        .call_tool("ket_explore", &json!({ "actorId": "bob" }))
        .unwrap();
    assert_eq!(bob_explore["ok"], true, "{bob_explore}");
    assert_eq!(bob_explore["filtered"], true);
    assert_eq!(bob_explore["totalMatching"], json!(mod_000_count));
    for node in bob_explore["nodes"].as_array().unwrap() {
        assert_eq!(node["module"], "mod_000");
    }
    let bob_explore_wire = serde_json::to_string(&bob_explore).unwrap();
    assert!(!bob_explore_wire.contains("opaqueVaultKernel"));
    assert!(!bob_explore_wire.contains("VAULT_API_KEY"));
    assert!(!bob_explore_wire.contains("code/stealth"));
    assert!(!bob_explore_wire.contains("secrets/vault"));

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

fn synthetic_counterexample(idx: usize, target_nodes: Vec<String>) -> CounterexampleTrace {
    CounterexampleTrace {
        runner_kind: "proptest".to_string(),
        probe_id: Some(format!("probe_{idx}")),
        property_name: Some(format!("prop_invariant_{idx}")),
        seed: Some(format!("seed_{idx}")),
        minimal_input: Some(format!("x = -{}", idx + 1)),
        steps: vec![],
        shrunk: true,
        invariant_violated: Some(format!("value() > {idx}")),
        spec_file: Some("tests/invariants.rs".to_string()),
        target_nodes,
        replay_code: Some(format!("assert!(status_fn_0_0({idx}) > 0);")),
        raw_excerpt: Some(format!("failing minimal input for case {idx}")),
    }
}

fn synthetic_pending_patch(idx: usize) -> CausalPatch {
    CausalPatch {
        id: format!("p_pending_{idx:03}_alice"),
        author: "alice".to_string(),
        intent: format!("queued edit {idx}"),
        goal_id: None,
        metadata: BTreeMap::new(),
        base_frontier: "F0".to_string(),
        parents: vec![],
        assumes: vec![],
        mutates: vec![],
        witnesses: vec![],
        principal: None,
        signature: None,
        read_deps: vec![],
        removed_witnesses: vec![],
        co_signed: false,
        authorization: None,
    }
}

fn populate_large_history(
    ws: &mut KetWorkspaceServer,
    alice_kp: &ActorKeyPair,
    alice_enc: &ActorEncryptionKeyPair,
    bob_enc: &ActorEncryptionKeyPair,
    history_items: usize,
    rotations: usize,
) {
    ws.set_secret(
        SetSecretRequest {
            scope_id: "secrets/history".to_string(),
            key_name: "ROTATING_API_KEY".to_string(),
            env_name: "prod".to_string(),
            value_kind: SecretValueKind::Secret,
            required_envs: vec!["prod".to_string()],
            rotation_ttl_secs: None,
            default_value: None,
            client_exposed: false,
            description: Some("Rotating secret for history bounds test".to_string()),
            plaintext_value: b"sk_live_rotation_initial_never_leak".to_vec(),
        },
        Some(alice_kp),
        Some(alice_enc),
    )
    .unwrap();

    for r in 0..rotations {
        ws.grant_secret_scope(
            "secrets/history",
            "bob",
            Some(bob_enc.clone()),
            Some(alice_kp),
            Some(alice_enc),
        )
        .unwrap();
        ws.revoke_secret_scope("secrets/history", "bob", Some(alice_kp))
            .unwrap();
        ws.set_secret(
            SetSecretRequest {
                scope_id: "secrets/history".to_string(),
                key_name: "ROTATING_API_KEY".to_string(),
                env_name: "prod".to_string(),
                value_kind: SecretValueKind::Secret,
                required_envs: vec!["prod".to_string()],
                rotation_ttl_secs: None,
                default_value: None,
                client_exposed: false,
                description: Some("Rotating secret for history bounds test".to_string()),
                plaintext_value: format!("sk_live_rotation_{r}_never_leak").into_bytes(),
            },
            Some(alice_kp),
            Some(alice_enc),
        )
        .unwrap();
    }

    ws.finality.records.clear();
    for i in 1..=history_items {
        let pid = format!("p_{i}_alice");
        if i == 2 {
            ws.finality.mark_tentative(&pid);
        } else if i % 4 == 0 {
            ws.finality.roll_back(
                &pid,
                &format!("probe failed at patch {i}"),
                Some(synthetic_counterexample(i, vec![])),
            );
        } else {
            ws.finality
                .settle_with_reason(&pid, &format!("settled patch {i}"));
        }
    }

    let sample_node = ws
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.kind == NodeKind::Function)
        .cloned()
        .unwrap();
    for i in 0..history_items {
        ws.repo.pending_patches.push(synthetic_pending_patch(i));
        ws.quarantined_patches.push(QuarantinedPatch {
            patch_id: format!("p_quar_{i:03}_mallory"),
            author: "mallory".to_string(),
            reason: format!("policy_hold_{i}"),
            quarantined_at: 1_700_000_000 + i as u64,
        });
        ws.repo.active_superpositions.push(SuperpositionNode {
            resolution: None,
            node_id: sample_node.id.clone(),
            base: sample_node.clone(),
            variants: vec![SuperpositionVariant {
                goal_id: None,
                session_id: None,
                metadata: BTreeMap::new(),
                patch_id: format!("p_sup_{i:03}_alice"),
                author: "alice".to_string(),
                intent: format!("variant {i}"),
                base_frontier: Some("F0".to_string()),
                contract: sample_node.contract.clone(),
                body: format!("pub fn status_fn_0_0(value: i64) -> i64 {{ value + {i} }}"),
                edges: vec![],
                witnesses: vec![],
                symbol_spans: None,
                blob_ref: None,
            }],
        });
        ws.repo.active_causal_conflicts.push(CausalConflict {
            patch_id: format!("p_conf_{i:03}_bob"),
            caused_by_patch_ids: vec![format!("p_{}_alice", i + 1)],
            assumption: Assumption::BehaviorTag {
                node_id: sample_node.id.clone(),
                tag: format!("invariant_{i}"),
                expected_present: true,
            },
            reason: format!("behavior tag drift {i}"),
            old_reality: "present".to_string(),
            new_reality: "absent".to_string(),
        });
        ws.repo.registered_witnesses.register(Witness {
            id: format!("w_reg_{i:03}"),
            description: format!("registered witness {i}"),
            code: format!("assert_eq!(status_fn_0_0({i}), {i});"),
            target_nodes: vec![sample_node.id.clone()],
        });
    }
}

#[test]
fn history_scaled_status_and_explore_stay_bounded_and_support_section_pagination() {
    let mut default_status_sizes = Vec::new();
    let mut default_explore_sizes = Vec::new();

    for &(history_items, rotations) in &[(24usize, 4usize), (72usize, 12usize)] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("project");
        let store = tmp.path().join("store");
        let home = tmp.path().join("ket-home");
        create_packed_status_fixture(&root, 3, 3);

        let (_, _, alice_kp) = init_ket_workspace_in(&store, "alice", Some(&home)).unwrap();
        let alice_enc = ActorEncryptionKeyPair::generate_bound(&alice_kp).unwrap();
        let mut ws =
            KetWorkspaceServer::new_with_key_home(&root, Some(store), McpProfile::Full, Some(home))
                .unwrap();

        let bob_kp = ActorKeyPair::generate("bob").unwrap();
        let bob_enc = ActorEncryptionKeyPair::generate_bound(&bob_kp).unwrap();
        ws.register_public_key_agent(
            "bob",
            &bob_kp.public_key_b64,
            CapabilityPolicy {
                allowed_read_modules: vec!["mod_000".to_string()],
                allowed_secret_scopes: vec![],
                ..CapabilityPolicy::default()
            },
        );

        populate_large_history(
            &mut ws,
            &alice_kp,
            &alice_enc,
            &bob_enc,
            history_items,
            rotations,
        );

        let expected_ce_count = history_items / 4;
        let expected_lifecycle_count = ws.audit_secrets().unwrap().lifecycle.len();
        assert!(
            expected_lifecycle_count >= rotations * 2,
            "expected >= {} lifecycle events, got {}",
            rotations * 2,
            expected_lifecycle_count
        );

        let status = ws.call_tool("ket_status", &json!({})).unwrap();
        let status_bytes = serde_json::to_vec(&status).unwrap().len();
        assert_eq!(status["ok"], true, "{status}");
        assert_eq!(status["historyLimit"], json!(DEFAULT_STATUS_HISTORY_LIMIT));
        assert_eq!(status["historyTruncated"], true);
        assert_eq!(status["finalityCount"], json!(history_items));
        assert_eq!(status["finalityByState"]["tentative"], 1);
        assert_eq!(status["finalityByState"]["rolledBack"], json!(expected_ce_count));
        assert_eq!(status["finalityTruncated"], true);
        let finality_obj = status["finality"].as_object().unwrap();
        assert_eq!(finality_obj.len(), DEFAULT_STATUS_HISTORY_LIMIT);
        assert!(
            finality_obj.contains_key("p_2_alice"),
            "tentative patch must be prioritized in bounded finality slice: {finality_obj:?}"
        );
        assert!(
            finality_obj.contains_key(&format!("p_{history_items}_alice")),
            "most recent patch must appear in bounded finality slice: {finality_obj:?}"
        );

        assert_eq!(status["counterexampleCount"], json!(expected_ce_count));
        let ce_obj = status["counterexamples"].as_object().unwrap();
        assert!(ce_obj.len() <= DEFAULT_STATUS_HISTORY_LIMIT);
        assert_eq!(
            status["counterexamplesTruncated"],
            json!(expected_ce_count > DEFAULT_STATUS_HISTORY_LIMIT)
        );
        assert!(
            ce_obj.contains_key(&format!("p_{history_items}_alice")),
            "most recent counterexample must appear in bounded slice: {ce_obj:?}"
        );

        assert_eq!(status["pendingPatchCount"], json!(history_items));
        assert_eq!(
            status["pendingPatches"].as_array().unwrap().len(),
            DEFAULT_STATUS_HISTORY_LIMIT
        );
        assert_eq!(status["pendingPatchesTruncated"], true);

        assert_eq!(status["quarantinedPatchCount"], json!(history_items));
        assert_eq!(
            status["quarantinedPatches"].as_array().unwrap().len(),
            DEFAULT_STATUS_HISTORY_LIMIT
        );
        assert_eq!(status["quarantinedPatchesTruncated"], true);

        assert_eq!(status["activeSuperpositionCount"], json!(history_items));
        assert_eq!(
            status["activeSuperpositions"].as_array().unwrap().len(),
            DEFAULT_STATUS_HISTORY_LIMIT
        );
        assert_eq!(status["activeSuperpositionsTruncated"], true);

        assert_eq!(status["activeCausalConflictCount"], json!(history_items));
        assert_eq!(
            status["activeCausalConflicts"].as_array().unwrap().len(),
            DEFAULT_STATUS_HISTORY_LIMIT
        );
        assert_eq!(status["activeCausalConflictsTruncated"], true);

        assert_eq!(status["registeredWitnessCount"], json!(history_items));
        assert_eq!(
            status["registeredWitnesses"].as_array().unwrap().len(),
            DEFAULT_STATUS_HISTORY_LIMIT
        );
        assert_eq!(status["registeredWitnessesTruncated"], true);

        assert_eq!(
            status["secretAudit"]["lifecycleCount"],
            json!(expected_lifecycle_count)
        );
        assert_eq!(status["secretAudit"]["lifecycleSignaturesOmitted"], true);
        let lifecycle_arr = status["secretAudit"]["lifecycle"].as_array().unwrap();
        assert!(lifecycle_arr.len() <= DEFAULT_STATUS_HISTORY_LIMIT);
        for ev in lifecycle_arr {
            assert!(ev.get("signature").is_none(), "signature must be omitted in bounded summary: {ev}");
            assert_eq!(ev["signatureOmitted"], true);
        }

        assert!(
            status_bytes <= MAX_BOUNDED_HISTORY_SUMMARY_BYTES,
            "bounded ket_status with {history_items} history items and {rotations} rotations ({status_bytes} bytes) must stay <= {MAX_BOUNDED_HISTORY_SUMMARY_BYTES} bytes"
        );
        default_status_sizes.push(status_bytes);

        let explore = ws.call_tool("ket_explore", &json!({})).unwrap();
        let explore_bytes = serde_json::to_vec(&explore).unwrap().len();
        assert_eq!(explore["ok"], true, "{explore}");
        assert_eq!(explore["historyTruncated"], true);
        assert_eq!(explore["finalityCount"], json!(history_items));
        assert_eq!(
            explore["finality"].as_object().unwrap().len(),
            DEFAULT_STATUS_HISTORY_LIMIT
        );
        assert_eq!(
            explore["pendingPatches"].as_array().unwrap().len(),
            DEFAULT_STATUS_HISTORY_LIMIT
        );
        assert!(
            explore_bytes <= MAX_BOUNDED_HISTORY_SUMMARY_BYTES,
            "bounded ket_explore with large history ({explore_bytes} bytes) must stay <= {MAX_BOUNDED_HISTORY_SUMMARY_BYTES} bytes"
        );
        default_explore_sizes.push(explore_bytes);

        if history_items == 72 {
            let details = ws
                .call_tool("ket_status", &json!({ "includeDetails": true }))
                .unwrap();
            let details_bytes = serde_json::to_vec(&details).unwrap().len();
            assert_eq!(details["ok"], true);
            assert_eq!(details["historyTruncated"], false);
            assert_eq!(details["finality"].as_object().unwrap().len(), history_items);
            assert_eq!(
                details["counterexamples"].as_object().unwrap().len(),
                expected_ce_count
            );
            assert_eq!(
                details["pendingPatches"].as_array().unwrap().len(),
                history_items
            );
            assert_eq!(
                details["quarantinedPatches"].as_array().unwrap().len(),
                history_items
            );
            assert_eq!(
                details["activeCausalConflicts"].as_array().unwrap().len(),
                history_items
            );
            assert_eq!(
                details["registeredWitnesses"].as_array().unwrap().len(),
                history_items
            );
            assert_eq!(
                details["secretAudit"]["lifecycle"].as_array().unwrap().len(),
                expected_lifecycle_count
            );
            assert!(
                details["secretAudit"]["lifecycle"][0]["signature"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty()),
                "includeDetails: true must preserve ML-DSA signatures"
            );
            assert!(
                details_bytes > status_bytes * 5,
                "expected untruncated includeDetails ({details_bytes} bytes) to be much larger than bounded default ({status_bytes} bytes)"
            );

            let mut finality_seen = BTreeSet::new();
            let mut cursor: Option<String> = None;
            loop {
                let mut args = json!({ "section": "finality", "limit": 17 });
                if let Some(ref c) = cursor {
                    args["cursor"] = json!(c);
                }
                let page = ws.call_tool("ket_status", &args).unwrap();
                assert_eq!(page["ok"], true, "{page}");
                assert_eq!(page["section"], "finality");
                assert_eq!(page["totalMatching"], json!(history_items));
                for k in page["finality"].as_object().unwrap().keys() {
                    assert!(finality_seen.insert(k.clone()), "duplicate finality key {k}");
                }
                if page["truncated"] == true {
                    cursor = page["nextCursor"].as_str().map(String::from);
                    assert!(cursor.is_some());
                } else {
                    assert!(page["nextCursor"].is_null());
                    break;
                }
            }
            assert_eq!(finality_seen.len(), history_items);

            let mut ce_seen = BTreeSet::new();
            let mut cursor: Option<String> = None;
            loop {
                let mut args = json!({ "section": "counterexamples", "limit": 7 });
                if let Some(ref c) = cursor {
                    args["cursor"] = json!(c);
                }
                let page = ws.call_tool("ket_status", &args).unwrap();
                assert_eq!(page["ok"], true, "{page}");
                assert_eq!(page["totalMatching"], json!(expected_ce_count));
                for k in page["counterexamples"].as_object().unwrap().keys() {
                    assert!(ce_seen.insert(k.clone()), "duplicate counterexample key {k}");
                }
                if page["truncated"] == true {
                    cursor = page["nextCursor"].as_str().map(String::from);
                } else {
                    break;
                }
            }
            assert_eq!(ce_seen.len(), expected_ce_count);

            for (section, field) in [
                ("pendingPatches", "pendingPatches"),
                ("quarantinedPatches", "quarantinedPatches"),
                ("activeSuperpositions", "activeSuperpositions"),
                ("activeCausalConflicts", "activeCausalConflicts"),
                ("registeredWitnesses", "registeredWitnesses"),
            ] {
                let mut collected = 0usize;
                let mut cursor: Option<String> = None;
                loop {
                    let mut args = json!({ "section": section, "limit": 19 });
                    if let Some(ref c) = cursor {
                        args["cursor"] = json!(c);
                    }
                    let page = ws.call_tool("ket_status", &args).unwrap();
                    assert_eq!(page["ok"], true, "{page}");
                    assert_eq!(page["section"], section);
                    assert_eq!(page["totalMatching"], json!(history_items));
                    let arr = page[field].as_array().unwrap();
                    assert!(arr.len() <= 19);
                    collected += arr.len();
                    if page["truncated"] == true {
                        cursor = page["nextCursor"].as_str().map(String::from);
                    } else {
                        break;
                    }
                }
                assert_eq!(collected, history_items, "section {section} total mismatch");
            }

            let mut lifecycle_events: Vec<KeyEvent> = Vec::new();
            let mut cursor: Option<String> = None;
            loop {
                let mut args = json!({ "section": "secretLifecycle", "limit": 5 });
                if let Some(ref c) = cursor {
                    args["cursor"] = json!(c);
                }
                let page = ws.call_tool("ket_status", &args).unwrap();
                assert_eq!(page["ok"], true, "{page}");
                assert_eq!(page["section"], "secretLifecycle");
                assert_eq!(page["totalMatching"], json!(expected_lifecycle_count));
                for item in page["secretLifecycle"].as_array().unwrap() {
                    let ev: KeyEvent = serde_json::from_value(item.clone()).unwrap();
                    assert!(!ev.signature.is_empty());
                    lifecycle_events.push(ev);
                }
                if page["truncated"] == true {
                    cursor = page["nextCursor"].as_str().map(String::from);
                } else {
                    break;
                }
            }
            assert_eq!(lifecycle_events.len(), expected_lifecycle_count);
            KeyEvent::verify_chain(&lifecycle_events, &ws.keys).unwrap();

            let secret_audit_page = ws
                .call_tool(
                    "ket_status",
                    &json!({ "section": "secretAudit", "limit": 3 }),
                )
                .unwrap();
            assert_eq!(secret_audit_page["ok"], true, "{secret_audit_page}");
            assert_eq!(secret_audit_page["section"], "secretAudit");
            assert_eq!(
                secret_audit_page["secretAudit"]["lifecycle"]
                    .as_array()
                    .unwrap()
                    .len(),
                3
            );
            assert_eq!(secret_audit_page["truncated"], true);

            let shared = Arc::new(Mutex::new(ws));
            let mut daemon = KetHttpDaemon::start(shared, 0).unwrap();
            let client: ureq::Agent = ureq::Agent::config_builder().proxy(None).build().into();
            let url = format!("{}/mcp", daemon.addr);
            let auth = format!("Bearer {}", daemon.token());
            let session = init_mcp_session(&client, &url, &auth);

            let (http_status, http_bytes) =
                http_mcp_tool(&client, &url, &auth, &session, 2, "ket_status", &json!({}));
            assert_eq!(http_status["ok"], true);
            assert_eq!(http_status["historyTruncated"], true);
            assert_eq!(http_status["finalityCount"], json!(history_items));
            assert!(http_bytes <= MAX_BOUNDED_HISTORY_SUMMARY_BYTES);

            let (res_status, res_bytes) =
                http_mcp_resource(&client, &url, &auth, &session, 3, "ket://status", None);
            assert_eq!(res_status["ok"], true);
            assert_eq!(res_status["historyTruncated"], true);
            assert!(res_bytes <= MAX_BOUNDED_HISTORY_SUMMARY_BYTES);

            let (http_fin_page, _) = http_mcp_tool(
                &client,
                &url,
                &auth,
                &session,
                4,
                "ket_status",
                &json!({ "section": "finality", "limit": 5 }),
            );
            assert_eq!(http_fin_page["ok"], true);
            assert_eq!(http_fin_page["returnedCount"], 5);
            assert_eq!(http_fin_page["totalMatching"], json!(history_items));
            daemon.stop();
        }
    }

    assert!(
        default_status_sizes[0].abs_diff(default_status_sizes[1]) <= 2048,
        "default ket_status payload size must stay O(1) invariant as history triples ({} vs {} bytes)",
        default_status_sizes[0],
        default_status_sizes[1]
    );
    assert!(
        default_explore_sizes[0].abs_diff(default_explore_sizes[1]) <= 2048,
        "default ket_explore payload size must stay O(1) invariant as history triples ({} vs {} bytes)",
        default_explore_sizes[0],
        default_explore_sizes[1]
    );
}

#[test]
fn blocked_landing_counterexample_merge_preserves_diagnostics_within_bounds() {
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
    let opaque_node_id = rep.encrypted_node_ids[0].clone();

    for i in 1..=25 {
        ws.finality.roll_back(
            &format!("p_{i}_alice"),
            &format!("historical probe failure {i}"),
            Some(synthetic_counterexample(i, vec![])),
        );
    }
    ws.finality.roll_back(
        "p_99_stealth",
        "opaque target failure",
        Some(synthetic_counterexample(99, vec![opaque_node_id])),
    );

    let bob_status = ws
        .call_tool("ket_status", &json!({ "actorId": "bob" }))
        .unwrap();
    assert_eq!(bob_status["filtered"], true);
    assert!(
        !bob_status["counterexamples"]
            .as_object()
            .unwrap()
            .contains_key("p_99_stealth"),
        "counterexample targeting unauthorized opaque node must be hidden from bob"
    );
    assert_eq!(bob_status["counterexampleCount"], 25);

    let mut summary = ws.call_tool("ket_status", &json!({})).unwrap();
    assert_eq!(summary["summaryOnly"], true);
    assert!(
        summary["counterexamples"].is_object(),
        "summary mode must keep counterexamples as a JSON object for #469 blocked-landing traces"
    );
    assert_eq!(
        summary["counterexamples"].as_object().unwrap().len(),
        DEFAULT_STATUS_HISTORY_LIMIT
    );
    assert_eq!(summary["counterexampleCount"], 25);

    let blocked_a = synthetic_counterexample(501, vec!["fn_mod_000_status_fn_0_0".to_string()]);
    let blocked_b = synthetic_counterexample(502, vec!["fn_mod_000_status_fn_0_0".to_string()]);
    merge_status_counterexamples(
        &mut summary,
        vec![
            ("p_501_dev".to_string(), blocked_a.clone()),
            ("p_502_dev".to_string(), blocked_b),
        ],
        false,
    );
    let traces = summary["counterexamples"].as_object().unwrap();
    assert_eq!(traces.len(), DEFAULT_STATUS_HISTORY_LIMIT);
    assert!(
        traces.contains_key("p_501_dev") && traces.contains_key("p_502_dev"),
        "blocked landing counterexamples must never be dropped when finality counterexamples exceed limit: {traces:?}"
    );
    assert_eq!(summary["counterexampleCount"], 27);
    assert_eq!(summary["counterexamplesTruncated"], true);

    let mut direct_insert_status = ws.call_tool("ket_status", &json!({})).unwrap();
    direct_insert_status["counterexamples"]
        .as_object_mut()
        .expect("counterexamples must support direct #469 object mutation")
        .entry("p_600_dev".to_string())
        .or_insert_with(|| json!(blocked_a));
    assert!(
        direct_insert_status["counterexamples"]
            .as_object()
            .unwrap()
            .contains_key("p_600_dev")
    );
}
