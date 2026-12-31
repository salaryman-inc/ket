//! Deterministic PR regression tests verifying bounded MCP `ket_status`, `ket://status`,
//! `ket_explore` (default, paginated, `summaryOnly`, and `goals`), `ket_list_nodes`, and
//! history-scaled MCP resources (`ket://goals`, `ket://tracks`, `ket://superpositions`,
//! `ket://releases`) response sizes, bounded metadata work, small-workspace compatibility,
//! deterministic pagination, authorization/confidentiality enforcement, and blocked-landing
//! counterexample merge coordination (#457, #464, #469, #479).

use ket_core::{
    Assumption, CausalConflict, CausalPatch, ConfidentialityMode, Contract, CounterexampleTrace,
    NodeKind, Proposal, ProposalEvent, ProposalEventKind, SecretValueKind, SemanticNode,
    SuperpositionNode, SuperpositionVariant, Witness,
};
use ket_crypto::{
    envelope::custody::KeyEvent, ActorEncryptionKeyPair, ActorKeyPair, CapabilityPolicy,
    LmsReleaseAttestation, LmsReleasePublicKey, ReleaseManifest,
};
use ket_daemon::releases::{
    Details as ReleaseDetails, Proof as ReleaseProof, Release, Snapshot as ReleaseSnapshot,
};
use ket_daemon::workspace::{
    merge_status_counterexamples, GoalRecord, QuarantinedPatch, SetSecretRequest,
    DEFAULT_EXPLORE_SUMMARY_MODULE_LIMIT, DEFAULT_STATUS_HISTORY_LIMIT,
    DEFAULT_STATUS_INLINE_NODE_THRESHOLD, DEFAULT_STATUS_NODE_LIMIT,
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

fn synthetic_goal_record(
    goal_id: &str,
    status: &str,
    created_at: u64,
    patch_count: usize,
    affected_modules: &[&str],
) -> GoalRecord {
    let patch_ids: Vec<String> = (1..=patch_count)
        .map(|i| format!("p_{goal_id}_{i}"))
        .collect();
    serde_json::from_value(json!({
        "goalId": goal_id,
        "title": format!("Goal {goal_id}"),
        "description": format!("Description for {goal_id}"),
        "metadata": null,
        "status": status,
        "createdBy": "alice",
        "createdAt": created_at,
        "targetTracks": ["dev"],
        "patchIds": patch_ids,
        "excised": [],
        "repairRequired": false,
        "authors": ["alice"],
        "affectedModules": affected_modules,
        "integrationHistory": [],
        "version": 1
    }))
    .unwrap()
}

fn synthetic_release(label: &str, issued_at_unix: u64) -> Release {
    Release {
        snapshot: ReleaseSnapshot {
            repository: "demo/repo".to_string(),
            track: Some("dev".to_string()),
            batches: vec![],
            history_sha512: "0".repeat(128),
            details: ReleaseDetails::default(),
        },
        proof: ReleaseProof {
            issuer: "alice".to_string(),
            public_key: LmsReleasePublicKey {
                key_id: "release-key-1".to_string(),
                algorithm: "HSS-LMS".to_string(),
                levels: 2,
                heights: vec![5, 5],
                lms_types: vec!["LMS_SHA256_M32_H5".to_string(); 2],
                lmots_types: vec!["LMOTS_SHA256_N32_W8".to_string(); 2],
                total_capacity: 1024,
                hss_public_key_hex: "aa".repeat(32),
                root_hex: "cc".repeat(32),
            },
            attestation: LmsReleaseAttestation {
                algorithm: "HSS-LMS".to_string(),
                key_id: "release-key-1".to_string(),
                leaf_index: 0,
                hss_signature_hex: "bb".repeat(32),
                manifest: ReleaseManifest {
                    release_tag: label.to_string(),
                    frontier_id: "dev@F0".to_string(),
                    graph_sha512: "1".repeat(128),
                    log_tip_sha512: "2".repeat(128),
                    sha512_sums_sha512: None,
                    issued_at_unix,
                },
            },
            actor_signature: "sig".to_string(),
        },
        withdrawal: None,
    }
}

fn http_mcp_resource_raw(
    client: &ureq::Agent,
    url: &str,
    auth: &str,
    session: &str,
    id: u64,
    params: &Value,
) -> Value {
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
    resp.into_body().read_json().unwrap()
}

#[test]
fn large_workspace_ket_list_nodes_and_explore_summary_only_bound_size_and_metadata_work() {
    let mut summary_sizes = Vec::new();
    let mut list_default_sizes = Vec::new();
    let mut list_default_meta_lookups = Vec::new();
    let mut list_page_meta_lookups = Vec::new();

    for num_modules in [60usize, 120usize] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("project");
        let home = tmp.path().join("ket-home");
        create_packed_status_fixture(&root, num_modules, 40);

        init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();
        let mut ws =
            KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home))
                .unwrap();
        assert!(
            ws.repo.graph.is_file_backed(),
            "fixture with {num_modules} modules must be file-backed"
        );
        let expected_total_nodes = ws.repo.graph.nodes.len();
        let expected_total_modules = ws.repo.graph.get_modules().len();
        assert!(expected_total_nodes > DEFAULT_STATUS_INLINE_NODE_THRESHOLD);
        assert!(expected_total_modules > DEFAULT_EXPLORE_SUMMARY_MODULE_LIMIT);

        let before_summary = ws.repo.graph.read_telemetry();
        let summary = ws
            .call_tool("ket_explore", &json!({ "summaryOnly": true }))
            .unwrap();
        let summary_delta = ws.repo.graph.read_telemetry().delta_since(&before_summary);
        let summary_bytes = serde_json::to_string(&summary).unwrap().len();
        summary_sizes.push(summary_bytes);

        assert_eq!(summary["ok"], true, "{summary}");
        assert_eq!(summary["summaryOnly"], true);
        assert_eq!(summary["summaryMode"], "module_index");
        assert_eq!(summary["byKindOmitted"], true);
        assert_eq!(summary["filesOmitted"], true);
        assert_eq!(summary["defaultPaged"], true);
        assert_eq!(summary["truncated"], true);
        assert_eq!(summary["modulesTruncated"], true);
        assert_eq!(summary["nodeCount"], json!(expected_total_nodes));
        assert_eq!(summary["totalMatching"], json!(expected_total_nodes));
        assert_eq!(summary["moduleCount"], json!(expected_total_modules));
        assert_eq!(
            summary["returnedModuleCount"],
            json!(DEFAULT_EXPLORE_SUMMARY_MODULE_LIMIT)
        );
        assert_eq!(
            summary["modules"].as_array().unwrap().len(),
            DEFAULT_EXPLORE_SUMMARY_MODULE_LIMIT
        );
        assert_eq!(
            summary["nextCursor"],
            json!(format!("offset:{DEFAULT_EXPLORE_SUMMARY_MODULE_LIMIT}"))
        );
        assert!(summary.get("nodes").is_none());
        assert_eq!(
            summary_delta.meta_lookups, 0,
            "large-workspace summaryOnly explore must not scan node metadata: {summary_delta:?}"
        );
        assert_eq!(
            summary_delta.body_lookups, 0,
            "large-workspace summaryOnly explore must not decode node bodies: {summary_delta:?}"
        );
        assert_eq!(summary_delta.full_materializations, 0);
        assert!(
            summary_bytes <= MAX_BOUNDED_SUMMARY_BYTES,
            "summaryOnly explore exceeded {MAX_BOUNDED_SUMMARY_BYTES} bytes: {summary_bytes}"
        );

        let before_mod_pages = ws.repo.graph.read_telemetry();
        let mut cursor: Option<String> = None;
        let mut seen_modules = BTreeSet::new();
        let mut sum_mod_nodes = 0usize;
        loop {
            let mut args = json!({ "summaryOnly": true, "limit": 35 });
            if let Some(ref c) = cursor {
                args["cursor"] = json!(c);
            }
            let page = ws.call_tool("ket_explore", &args).unwrap();
            assert_eq!(page["ok"], true, "{page}");
            for m in page["modules"].as_array().unwrap() {
                let name = m["module"].as_str().unwrap().to_string();
                assert!(seen_modules.insert(name), "duplicate module page entry");
                sum_mod_nodes += m["nodeCount"].as_u64().unwrap() as usize;
            }
            if page["truncated"] == true {
                cursor = page["nextCursor"].as_str().map(str::to_string);
                assert!(cursor.is_some());
            } else {
                assert!(page["nextCursor"].is_null());
                break;
            }
        }
        let mod_pages_delta = ws.repo.graph.read_telemetry().delta_since(&before_mod_pages);
        assert_eq!(seen_modules.len(), expected_total_modules);
        assert_eq!(sum_mod_nodes, expected_total_nodes);
        assert_eq!(
            mod_pages_delta.meta_lookups, 0,
            "paginating summaryOnly module index must not scan node metadata: {mod_pages_delta:?}"
        );

        let narrow_mod = ws
            .call_tool(
                "ket_explore",
                &json!({ "module": "mod_000", "summaryOnly": true }),
            )
            .unwrap();
        assert_eq!(narrow_mod["ok"], true, "{narrow_mod}");
        assert_eq!(narrow_mod["moduleCount"], 1);
        assert!(
            narrow_mod["byKind"]["function"].as_u64().unwrap() >= 40,
            "narrow small-scope module filter on large repo should keep rich byKind summary: {narrow_mod}"
        );

        let before_list = ws.repo.graph.read_telemetry();
        let list_default = ws.call_tool("ket_list_nodes", &json!({})).unwrap();
        let list_delta = ws.repo.graph.read_telemetry().delta_since(&before_list);
        let list_bytes = serde_json::to_string(&list_default).unwrap().len();
        list_default_sizes.push(list_bytes);
        list_default_meta_lookups.push(list_delta.meta_lookups);

        assert_eq!(list_default["ok"], true, "{list_default}");
        assert_eq!(list_default["defaultPaged"], true);
        assert_eq!(list_default["truncated"], true);
        assert_eq!(list_default["nodeCount"], json!(DEFAULT_STATUS_NODE_LIMIT));
        assert_eq!(
            list_default["returnedNodeCount"],
            json!(DEFAULT_STATUS_NODE_LIMIT)
        );
        assert_eq!(list_default["totalMatching"], json!(expected_total_nodes));
        assert_eq!(
            list_default["nextCursor"],
            json!(format!("offset:{DEFAULT_STATUS_NODE_LIMIT}"))
        );
        assert_eq!(
            list_default["nodes"].as_array().unwrap().len(),
            DEFAULT_STATUS_NODE_LIMIT
        );
        assert_eq!(
            list_delta.body_lookups, 0,
            "ket_list_nodes must not decode heavy node bodies: {list_delta:?}"
        );
        assert_eq!(list_delta.full_materializations, 0);
        assert!(
            list_delta.meta_lookups <= DEFAULT_STATUS_NODE_LIMIT as u64 + 16,
            "default ket_list_nodes must do O(limit) metadata reads, got {list_delta:?}"
        );
        assert!(
            list_bytes <= MAX_BOUNDED_EXPLORE_PAGE_BYTES,
            "default large-workspace ket_list_nodes exceeded {MAX_BOUNDED_EXPLORE_PAGE_BYTES} bytes: {list_bytes}"
        );

        let before_page = ws.repo.graph.read_telemetry();
        let list_page = ws
            .call_tool(
                "ket_list_nodes",
                &json!({ "limit": 25, "cursor": "offset:100" }),
            )
            .unwrap();
        let page_delta = ws.repo.graph.read_telemetry().delta_since(&before_page);
        list_page_meta_lookups.push(page_delta.meta_lookups);

        assert_eq!(list_page["ok"], true, "{list_page}");
        assert_eq!(list_page["nodeCount"], 25);
        assert_eq!(list_page["returnedNodeCount"], 25);
        assert_eq!(list_page["totalMatching"], json!(expected_total_nodes));
        assert_eq!(list_page["truncated"], true);
        assert_eq!(list_page["nextCursor"], "offset:125");
        assert_eq!(page_delta.body_lookups, 0);
        assert_eq!(page_delta.full_materializations, 0);
        assert!(
            page_delta.meta_lookups <= 40,
            "paginated ket_list_nodes must do O(limit) metadata reads, got {page_delta:?}"
        );

        let page0_ids: BTreeSet<&str> = list_default["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|n| n["id"].as_str())
            .collect();
        let page1_ids: BTreeSet<&str> = list_page["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|n| n["id"].as_str())
            .collect();
        assert!(page0_ids.is_disjoint(&page1_ids));

        assert!(ws
            .call_tool("ket_list_nodes", &json!({ "limit": 0 }))
            .is_err());
        assert!(ws
            .call_tool("ket_list_nodes", &json!({ "cursor": "offset:nope" }))
            .is_err());

        let shared = Arc::new(Mutex::new(ws));
        let mut daemon = KetHttpDaemon::start(shared, 0).unwrap();
        let client: ureq::Agent = ureq::Agent::config_builder().proxy(None).build().into();
        let url = format!("{}/mcp", daemon.addr);
        let auth = format!("Bearer {}", daemon.token());
        let session = init_mcp_session(&client, &url, &auth);

        let (http_list, http_list_bytes) = http_mcp_tool(
            &client,
            &url,
            &auth,
            &session,
            2,
            "ket_list_nodes",
            &json!({}),
        );
        assert_eq!(http_list["ok"], true);
        assert_eq!(http_list["defaultPaged"], true);
        assert_eq!(http_list["nodeCount"], json!(DEFAULT_STATUS_NODE_LIMIT));
        assert_eq!(http_list["totalMatching"], json!(expected_total_nodes));
        assert!(http_list_bytes <= MAX_BOUNDED_EXPLORE_PAGE_BYTES);

        let (http_summary, http_summary_bytes) = http_mcp_tool(
            &client,
            &url,
            &auth,
            &session,
            3,
            "ket_explore",
            &json!({ "summaryOnly": true }),
        );
        assert_eq!(http_summary["ok"], true);
        assert_eq!(http_summary["summaryMode"], "module_index");
        assert_eq!(http_summary["moduleCount"], json!(expected_total_modules));
        assert_eq!(
            http_summary["returnedModuleCount"],
            json!(DEFAULT_EXPLORE_SUMMARY_MODULE_LIMIT)
        );
        assert!(http_summary_bytes <= MAX_BOUNDED_SUMMARY_BYTES);
        daemon.stop();
    }

    assert!(
        summary_sizes[0].abs_diff(summary_sizes[1]) <= 256,
        "summaryOnly explore size must stay O(1) invariant as modules double ({} vs {} bytes)",
        summary_sizes[0],
        summary_sizes[1]
    );
    assert!(
        list_default_sizes[0].abs_diff(list_default_sizes[1]) <= 1024,
        "default ket_list_nodes size must stay O(1) invariant as graph doubles ({} vs {} bytes)",
        list_default_sizes[0],
        list_default_sizes[1]
    );
    assert_eq!(
        list_default_meta_lookups[0], list_default_meta_lookups[1],
        "default ket_list_nodes meta lookups must be O(limit) invariant: {list_default_meta_lookups:?}"
    );
    assert_eq!(
        list_page_meta_lookups[0], list_page_meta_lookups[1],
        "paginated ket_list_nodes meta lookups must be O(limit) invariant: {list_page_meta_lookups:?}"
    );
}

#[test]
fn small_workspace_ket_list_nodes_and_large_summary_preserve_compatibility_and_acl() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("small");
    let store = tmp.path().join("small-store");
    let home = tmp.path().join("ket-home");
    create_packed_status_fixture(&root, 2, 4);

    let (_, _, alice_kp) = init_ket_workspace_in(&store, "alice", Some(&home)).unwrap();
    let alice_enc = ActorEncryptionKeyPair::generate_bound(&alice_kp).unwrap();
    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, Some(store), McpProfile::Full, Some(home))
            .unwrap();
    assert!(ws.repo.graph.nodes.len() <= DEFAULT_STATUS_INLINE_NODE_THRESHOLD);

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
    ws.add_confidential_node(
        "code/stealth",
        &opaque_stealth_node(),
        ConfidentialityMode::OpaqueScope,
        Some(&alice_kp),
        Some(&alice_enc),
    )
    .unwrap();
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
            description: Some("Vault key".to_string()),
            plaintext_value: SECRET_VALUE_SENTINEL.as_bytes().to_vec(),
        },
        Some(&alice_kp),
        Some(&alice_enc),
    )
    .unwrap();

    let all_list = ws.call_tool("ket_list_nodes", &json!({})).unwrap();
    assert_eq!(all_list["ok"], true, "{all_list}");
    assert_eq!(all_list["truncated"], false);
    assert!(all_list["nextCursor"].is_null());
    assert!(all_list.get("defaultPaged").is_none());
    let all_text = serde_json::to_string(&all_list).unwrap();
    assert!(!all_text.contains(OPAQUE_SECRET_SENTINEL));
    assert!(!all_text.contains(SECRET_VALUE_SENTINEL));

    let bob_list = ws
        .call_tool("ket_list_nodes", &json!({ "actorId": "bob" }))
        .unwrap();
    assert_eq!(bob_list["ok"], true, "{bob_list}");
    assert_eq!(bob_list["filtered"], true);
    assert_eq!(bob_list["truncated"], false);
    let bob_nodes = bob_list["nodes"].as_array().unwrap();
    assert!(!bob_nodes.is_empty());
    assert!(bob_nodes
        .iter()
        .all(|n| n["module"].as_str() == Some("mod_000") && n["kind"] != "secret"));
    let bob_text = serde_json::to_string(&bob_list).unwrap();
    assert!(!bob_text.contains(OPAQUE_SECRET_SENTINEL));
    assert!(!bob_text.contains(SECRET_VALUE_SENTINEL));

    let bob_page1 = ws
        .call_tool("ket_list_nodes", &json!({ "actorId": "bob", "limit": 2 }))
        .unwrap();
    assert_eq!(bob_page1["nodeCount"], 2);
    assert_eq!(bob_page1["truncated"], true);
    let bob_page2 = ws
        .call_tool(
            "ket_list_nodes",
            &json!({ "actorId": "bob", "limit": 2, "cursor": bob_page1["nextCursor"] }),
        )
        .unwrap();
    assert_eq!(bob_page2["ok"], true);
    assert_ne!(bob_page1["nodes"][0]["id"], bob_page2["nodes"][0]["id"]);

    let large_tmp = tempfile::tempdir().unwrap();
    let large_root = large_tmp.path().join("large");
    let large_store = large_tmp.path().join("large-store");
    let large_home = large_tmp.path().join("large-home");
    create_packed_status_fixture(&large_root, 60, 10);

    let (_, _, l_alice_kp) = init_ket_workspace_in(&large_store, "alice", Some(&large_home)).unwrap();
    let l_alice_enc = ActorEncryptionKeyPair::generate_bound(&l_alice_kp).unwrap();
    let mut lws = KetWorkspaceServer::new_with_key_home(
        &large_root,
        Some(large_store),
        McpProfile::Full,
        Some(large_home),
    )
    .unwrap();
    let l_bob_kp = ActorKeyPair::generate("bob").unwrap();
    lws.register_public_key_agent(
        "bob",
        &l_bob_kp.public_key_b64,
        CapabilityPolicy {
            allowed_read_modules: vec!["mod_00*".to_string()],
            allowed_secret_scopes: vec![],
            ..CapabilityPolicy::default()
        },
    );
    lws.add_confidential_node(
        "code/stealth",
        &opaque_stealth_node(),
        ConfidentialityMode::OpaqueScope,
        Some(&l_alice_kp),
        Some(&l_alice_enc),
    )
    .unwrap();

    let bob_large_summary = lws
        .call_tool(
            "ket_explore",
            &json!({ "actorId": "bob", "summaryOnly": true, "limit": 5 }),
        )
        .unwrap();
    assert_eq!(bob_large_summary["ok"], true, "{bob_large_summary}");
    assert_eq!(bob_large_summary["filtered"], true);
    assert_eq!(bob_large_summary["summaryMode"], "module_index");
    assert_eq!(bob_large_summary["moduleCount"], 10);
    assert_eq!(bob_large_summary["returnedModuleCount"], 5);
    assert_eq!(bob_large_summary["modulesTruncated"], true);
    let bob_large_text = serde_json::to_string(&bob_large_summary).unwrap();
    assert!(!bob_large_text.contains("stealth"));
    assert!(!bob_large_text.contains(OPAQUE_SECRET_SENTINEL));
    assert!(!bob_large_text.contains("mod_050"));
}

#[test]
fn history_scaled_mcp_resources_and_explore_goals_stay_bounded_paginatable_and_acl_filtered() {
    let mut goals_res_sizes = Vec::new();
    let mut tracks_res_sizes = Vec::new();
    let mut sups_res_sizes = Vec::new();
    let mut releases_res_sizes = Vec::new();
    let mut explore_goals_sizes = Vec::new();

    for history_items in [25usize, 75usize] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("project");
        let store = tmp.path().join("store");
        let home = tmp.path().join("ket-home");
        create_packed_status_fixture(&root, 2, 4);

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

        for i in 1..=history_items {
            let status = if i <= 3 {
                "open"
            } else if i <= 6 {
                "degraded"
            } else {
                "complete"
            };
            let mods: &[&str] = if i % 5 == 0 {
                &["mod_000"]
            } else {
                &["mod_001"]
            };
            let patch_count = if i == 1 { 30 } else { 2 };
            let gid = format!("goal-{i:03}");
            ws.goals.insert(
                gid.clone(),
                synthetic_goal_record(&gid, status, 1_700_000_000 + i as u64, patch_count, mods),
            );
        }

        let base_node = ws
            .repo
            .graph
            .get_nodes_by_module_arc("mod_000")
            .into_iter()
            .next()
            .unwrap();
        let stealth_base = ws
            .repo
            .graph
            .get_node_arc(&opaque_node_id)
            .unwrap();

        for i in 1..=history_items {
            ws.repo.active_superpositions.push(SuperpositionNode {
                node_id: base_node.id.clone(),
                base: (*base_node).clone(),
                variants: vec![SuperpositionVariant {
                    goal_id: None,
                    session_id: None,
                    metadata: BTreeMap::new(),
                    patch_id: format!("p_sup_{i:03}_alice"),
                    author: "alice".to_string(),
                    intent: format!("variant {i}"),
                    base_frontier: Some("F0".to_string()),
                    contract: base_node.contract.clone(),
                    body: format!("pub fn status_fn_0_0(value: i64) -> i64 {{ value + {i} }}"),
                    edges: vec![],
                    witnesses: vec![],
                    symbol_spans: None,
                    blob_ref: None,
                }],
                resolution: None,
            });
            ws.repo.active_causal_conflicts.push(CausalConflict {
                patch_id: format!("p_conf_{i:03}_alice"),
                caused_by_patch_ids: vec![format!("p_{i}_alice")],
                assumption: Assumption::BehaviorTag {
                    node_id: base_node.id.clone(),
                    tag: format!("invariant_{i}"),
                    expected_present: true,
                },
                reason: format!("conflict reason {i}"),
                old_reality: "present".to_string(),
                new_reality: "absent".to_string(),
            });
        }
        ws.repo.active_superpositions.push(SuperpositionNode {
            node_id: opaque_node_id.clone(),
            base: (*stealth_base).clone(),
            variants: vec![SuperpositionVariant {
                goal_id: None,
                session_id: None,
                metadata: BTreeMap::new(),
                patch_id: "p_sup_stealth".to_string(),
                author: "alice".to_string(),
                intent: OPAQUE_SECRET_SENTINEL.to_string(),
                base_frontier: Some("F0".to_string()),
                contract: stealth_base.contract.clone(),
                body: OPAQUE_SECRET_SENTINEL.to_string(),
                edges: vec![],
                witnesses: vec![],
                symbol_spans: None,
                blob_ref: None,
            }],
            resolution: None,
        });
        ws.repo.active_causal_conflicts.push(CausalConflict {
            patch_id: "p_conf_stealth".to_string(),
            caused_by_patch_ids: vec!["p_stealth".to_string()],
            assumption: Assumption::BehaviorTag {
                node_id: opaque_node_id,
                tag: "stealth_tag".to_string(),
                expected_present: true,
            },
            reason: OPAQUE_SECRET_SENTINEL.to_string(),
            old_reality: "present".to_string(),
            new_reality: "absent".to_string(),
        });

        let default_track = ws.default_landing_track();
        let existing_track_patches = ws
            .tracks
            .tracks
            .get(&default_track)
            .map_or(0, |t| t.patch_ids.len());
        if let Some(track) = ws.tracks.tracks.get_mut(&default_track) {
            for i in 1..=history_items {
                track.patch_ids.push(format!("p_track_{i:03}_alice"));
            }
        }
        for i in 1..=history_items {
            let slug = format!("prop-{i:03}");
            ws.tracks.proposals.insert(
                slug.clone(),
                Proposal {
                    admission_digest: None,
                    revision: Some(i as u64),
                    slug: slug.clone(),
                    author: "alice".to_string(),
                    authors: vec!["alice".to_string()],
                    base_track: default_track.clone(),
                    base_frontier: format!("F{i}"),
                    patch_ids: (1..=15).map(|j| format!("p_{slug}_{j}")).collect(),
                    rebase_count: 0,
                    approved_by: vec![],
                    approvals: vec![],
                    clean: true,
                    conflict_count: 0,
                },
            );
            ws.tracks.emitted_events.push(ProposalEvent {
                kind: ProposalEventKind::Created,
                slug,
                base_track: default_track.clone(),
                base_frontier: format!("F{i}"),
                patch_ids: vec![format!("p_ev_{i:03}")],
                rebase_count: 0,
                git_ref: None,
            });
        }

        for i in 1..=history_items {
            let label = format!("v0.{i:03}.0");
            ws.releases.insert(
                label.clone(),
                synthetic_release(&label, 1_700_000_000 + i as u64),
            );
        }

        let shared = Arc::new(Mutex::new(ws));
        let mut daemon = KetHttpDaemon::start(shared, 0).unwrap();
        let client: ureq::Agent = ureq::Agent::config_builder().proxy(None).build().into();
        let url = format!("{}/mcp", daemon.addr);
        let auth = format!("Bearer {}", daemon.token());
        let session = init_mcp_session(&client, &url, &auth);

        // 1) ket_explore.goals bounded + prioritized + paginated + ACL-filtered
        let (explore_summary, explore_bytes) = http_mcp_tool(
            &client,
            &url,
            &auth,
            &session,
            10,
            "ket_explore",
            &json!({ "summaryOnly": true }),
        );
        explore_goals_sizes.push(explore_bytes);
        assert_eq!(explore_summary["goalCount"], json!(history_items));
        assert_eq!(explore_summary["goalsTruncated"], true);
        assert_eq!(
            explore_summary["goalsNextCursor"],
            json!(format!("offset:{DEFAULT_STATUS_HISTORY_LIMIT}"))
        );
        let explore_goals = explore_summary["goals"].as_array().unwrap();
        assert_eq!(explore_goals.len(), DEFAULT_STATUS_HISTORY_LIMIT);
        assert_eq!(explore_goals[0]["status"], "open");
        let goal_001 = explore_goals
            .iter()
            .find(|g| g["goalId"] == "goal-001")
            .expect("open goal-001 must be prioritized in first page");
        assert_eq!(
            goal_001["patchIds"].as_array().unwrap().len(),
            DEFAULT_STATUS_HISTORY_LIMIT
        );
        assert_eq!(goal_001["patchCount"], 30);
        assert_eq!(goal_001["patchIdsTruncated"], true);

        let (bob_explore, _) = http_mcp_tool(
            &client,
            &url,
            &auth,
            &session,
            11,
            "ket_explore",
            &json!({ "actorId": "bob", "summaryOnly": true }),
        );
        assert!(
            bob_explore.get("goals").is_none(),
            "restricted actor must not receive unrestricted goals in ket_explore: {bob_explore}"
        );

        let (explore_goal_page2, _) = http_mcp_tool(
            &client,
            &url,
            &auth,
            &session,
            12,
            "ket_explore",
            &json!({ "summaryOnly": true, "goalLimit": 10, "goalCursor": "offset:10" }),
        );
        assert_eq!(explore_goal_page2["goals"].as_array().unwrap().len(), 10);
        assert_ne!(
            explore_goals[0]["goalId"],
            explore_goal_page2["goals"][0]["goalId"]
        );

        // 2) ket://goals bounded + URI-query paginated + ACL-filtered
        let (goals_res, goals_bytes) =
            http_mcp_resource(&client, &url, &auth, &session, 20, "ket://goals", None);
        goals_res_sizes.push(goals_bytes);
        assert_eq!(goals_res["goalCount"], json!(history_items));
        assert_eq!(goals_res["returnedCount"], json!(DEFAULT_STATUS_HISTORY_LIMIT));
        assert_eq!(goals_res["goalsTruncated"], true);
        assert_eq!(goals_res["truncated"], true);
        assert_eq!(
            goals_res["nextCursor"],
            json!(format!("offset:{DEFAULT_STATUS_HISTORY_LIMIT}"))
        );
        assert_eq!(
            goals_res["goals"].as_array().unwrap().len(),
            DEFAULT_STATUS_HISTORY_LIMIT
        );
        assert!(goals_bytes <= MAX_BOUNDED_HISTORY_SUMMARY_BYTES);

        let mut seen_goal_ids = BTreeSet::new();
        let mut g_cursor: Option<String> = None;
        loop {
            let uri = match g_cursor {
                Some(ref c) => format!("ket://goals?limit=20&cursor={c}"),
                None => "ket://goals?limit=20".to_string(),
            };
            let (page, _) = http_mcp_resource(&client, &url, &auth, &session, 21, &uri, None);
            for g in page["goals"].as_array().unwrap() {
                assert!(seen_goal_ids.insert(g["goalId"].as_str().unwrap().to_string()));
            }
            if page["truncated"] == true {
                g_cursor = page["nextCursor"].as_str().map(str::to_string);
            } else {
                break;
            }
        }
        assert_eq!(seen_goal_ids.len(), history_items);

        let (bob_goals, _) = http_mcp_resource(
            &client,
            &url,
            &auth,
            &session,
            22,
            "ket://goals?limit=50",
            Some("bob"),
        );
        assert_eq!(bob_goals["filtered"], true);
        let expected_bob_goals = history_items / 5;
        assert_eq!(bob_goals["goalCount"], json!(expected_bob_goals));
        for g in bob_goals["goals"].as_array().unwrap() {
            assert_eq!(g["affectedModules"], json!(["mod_000"]));
        }

        // 3) ket://tracks bounded + section pagination + includeDetails
        let (tracks_res, tracks_bytes) =
            http_mcp_resource(&client, &url, &auth, &session, 30, "ket://tracks", None);
        tracks_res_sizes.push(tracks_bytes);
        assert_eq!(tracks_res["historyTruncated"], true);
        assert_eq!(tracks_res["truncated"], true);
        assert_eq!(tracks_res["proposalCount"], json!(history_items));
        assert_eq!(
            tracks_res["proposals"].as_array().unwrap().len(),
            DEFAULT_STATUS_HISTORY_LIMIT
        );
        assert_eq!(tracks_res["proposalsTruncated"], true);
        assert_eq!(tracks_res["emittedEventCount"], json!(history_items));
        assert_eq!(
            tracks_res["emittedEvents"].as_array().unwrap().len(),
            DEFAULT_STATUS_HISTORY_LIMIT
        );
        assert_eq!(tracks_res["emittedEventsTruncated"], true);
        let dev_track = tracks_res["tracks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == default_track)
            .unwrap();
        assert_eq!(
            dev_track["patchIds"].as_array().unwrap().len(),
            DEFAULT_STATUS_HISTORY_LIMIT
        );
        assert_eq!(
            dev_track["patchCount"],
            json!(existing_track_patches + history_items)
        );
        assert_eq!(dev_track["patchIdsTruncated"], true);
        assert!(tracks_bytes <= MAX_BOUNDED_HISTORY_SUMMARY_BYTES);

        let mut seen_props = BTreeSet::new();
        let mut p_cursor: Option<String> = None;
        loop {
            let uri = match p_cursor {
                Some(ref c) => format!("ket://tracks?section=proposals&limit=20&cursor={c}"),
                None => "ket://tracks?section=proposals&limit=20".to_string(),
            };
            let (page, _) = http_mcp_resource(&client, &url, &auth, &session, 31, &uri, None);
            for p in page["proposals"].as_array().unwrap() {
                assert!(seen_props.insert(p["slug"].as_str().unwrap().to_string()));
            }
            if page["truncated"] == true {
                p_cursor = page["nextCursor"].as_str().map(str::to_string);
            } else {
                break;
            }
        }
        assert_eq!(seen_props.len(), history_items);

        let (tracks_full, _) = http_mcp_resource(
            &client,
            &url,
            &auth,
            &session,
            32,
            "ket://tracks?includeDetails=true",
            None,
        );
        assert_eq!(tracks_full["historyTruncated"], false);
        assert_eq!(
            tracks_full["proposals"].as_array().unwrap().len(),
            history_items
        );
        assert_eq!(
            tracks_full["emittedEvents"].as_array().unwrap().len(),
            history_items
        );

        // 4) ket://superpositions bounded + paginated + ACL-filtered
        let (sups_res, sups_bytes) = http_mcp_resource(
            &client,
            &url,
            &auth,
            &session,
            40,
            "ket://superpositions",
            None,
        );
        sups_res_sizes.push(sups_bytes);
        assert_eq!(sups_res["activeSuperpositionCount"], json!(history_items));
        assert_eq!(
            sups_res["activeSuperpositions"].as_array().unwrap().len(),
            DEFAULT_STATUS_HISTORY_LIMIT
        );
        assert_eq!(sups_res["activeSuperpositionsTruncated"], true);
        assert_eq!(sups_res["activeCausalConflictCount"], json!(history_items));
        assert_eq!(
            sups_res["activeCausalConflicts"].as_array().unwrap().len(),
            DEFAULT_STATUS_HISTORY_LIMIT
        );
        assert_eq!(sups_res["activeCausalConflictsTruncated"], true);
        assert_eq!(sups_res["truncated"], true);
        assert!(sups_bytes <= MAX_BOUNDED_HISTORY_SUMMARY_BYTES);
        let sups_text = serde_json::to_string(&sups_res).unwrap();
        assert!(
            !sups_text.contains(OPAQUE_SECRET_SENTINEL),
            "opaque superposition/conflict leaked into anonymous ket://superpositions"
        );

        let (bob_sups, _) = http_mcp_resource(
            &client,
            &url,
            &auth,
            &session,
            41,
            "ket://superpositions?limit=20",
            Some("bob"),
        );
        assert_eq!(bob_sups["filtered"], true);
        assert_eq!(bob_sups["activeSuperpositionCount"], json!(history_items));
        assert_eq!(bob_sups["activeCausalConflictCount"], json!(history_items));
        let bob_sups_text = serde_json::to_string(&bob_sups).unwrap();
        assert!(!bob_sups_text.contains(OPAQUE_SECRET_SENTINEL));

        let mut seen_conflict_patches = BTreeSet::new();
        let mut c_cursor: Option<String> = None;
        loop {
            let uri = match c_cursor {
                Some(ref c) => {
                    format!("ket://superpositions?section=activeCausalConflicts&limit=20&cursor={c}")
                }
                None => "ket://superpositions?section=activeCausalConflicts&limit=20".to_string(),
            };
            let (page, _) = http_mcp_resource(&client, &url, &auth, &session, 42, &uri, None);
            for c in page["activeCausalConflicts"].as_array().unwrap() {
                assert!(seen_conflict_patches.insert(c["patchId"].as_str().unwrap().to_string()));
            }
            if page["truncated"] == true {
                c_cursor = page["nextCursor"].as_str().map(str::to_string);
            } else {
                break;
            }
        }
        assert_eq!(seen_conflict_patches.len(), history_items);

        // 5) ket://releases & ket_releases bounded + paginated + single-label lookup
        let (rel_res, rel_bytes) =
            http_mcp_resource(&client, &url, &auth, &session, 50, "ket://releases", None);
        releases_res_sizes.push(rel_bytes);
        assert_eq!(rel_res["releaseCount"], json!(history_items));
        assert_eq!(
            rel_res["returnedCount"],
            json!(DEFAULT_STATUS_HISTORY_LIMIT)
        );
        assert_eq!(rel_res["releasesTruncated"], true);
        assert_eq!(rel_res["truncated"], true);
        assert_eq!(
            rel_res["nextCursor"],
            json!(format!("offset:{DEFAULT_STATUS_HISTORY_LIMIT}"))
        );
        let newest_label = format!("v0.{history_items:03}.0");
        assert_eq!(rel_res["releases"][0]["label"], json!(newest_label));
        assert!(rel_bytes <= MAX_BOUNDED_SUMMARY_BYTES);

        let mut seen_releases = BTreeSet::new();
        let mut r_cursor: Option<String> = None;
        loop {
            let uri = match r_cursor {
                Some(ref c) => format!("ket://releases?limit=20&cursor={c}"),
                None => "ket://releases?limit=20".to_string(),
            };
            let (page, _) = http_mcp_resource(&client, &url, &auth, &session, 51, &uri, None);
            for r in page["releases"].as_array().unwrap() {
                assert!(seen_releases.insert(r["label"].as_str().unwrap().to_string()));
            }
            if page["truncated"] == true {
                r_cursor = page["nextCursor"].as_str().map(str::to_string);
            } else {
                break;
            }
        }
        assert_eq!(seen_releases.len(), history_items);

        let (single_rel, _) = http_mcp_tool(
            &client,
            &url,
            &auth,
            &session,
            52,
            "ket_releases",
            &json!({ "label": "v0.001.0" }),
        );
        assert_eq!(single_rel["label"], "v0.001.0");

        // Invalid query params fail closed with -32602
        for bad_uri in [
            "ket://goals?limit=0",
            "ket://tracks?section=invalid",
            "ket://releases?unknownParam=1",
            "ket://superpositions?includeDetails=maybe",
        ] {
            let err_resp = http_mcp_resource_raw(
                &client,
                &url,
                &auth,
                &session,
                60,
                &json!({ "uri": bad_uri }),
            );
            assert_eq!(
                err_resp["error"]["code"], -32602,
                "expected -32602 for {bad_uri}: {err_resp}"
            );
        }

        daemon.stop();
    }

    // Small-history compatibility: <= 10 goals on ket://goals stays a legacy JSON array
    {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("small-goals");
        let home = tmp.path().join("small-goals-home");
        create_packed_status_fixture(&root, 1, 2);
        init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();
        let mut ws =
            KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home))
                .unwrap();
        ws.goals.insert(
            "pricing".to_string(),
            synthetic_goal_record("pricing", "open", 1_700_000_001, 2, &["mod_000"]),
        );
        let shared = Arc::new(Mutex::new(ws));
        let mut daemon = KetHttpDaemon::start(shared, 0).unwrap();
        let client: ureq::Agent = ureq::Agent::config_builder().proxy(None).build().into();
        let url = format!("{}/mcp", daemon.addr);
        let auth = format!("Bearer {}", daemon.token());
        let session = init_mcp_session(&client, &url, &auth);

        let (small_goals, _) =
            http_mcp_resource(&client, &url, &auth, &session, 2, "ket://goals", None);
        assert!(
            small_goals.is_array(),
            "small-history ket://goals must remain a JSON array: {small_goals}"
        );
        assert_eq!(small_goals[0]["goalId"], "pricing");
        daemon.stop();
    }

    for (name, sizes) in [
        ("ket_explore.goals", &explore_goals_sizes),
        ("ket://goals", &goals_res_sizes),
        ("ket://tracks", &tracks_res_sizes),
        ("ket://superpositions", &sups_res_sizes),
        ("ket://releases", &releases_res_sizes),
    ] {
        assert!(
            sizes[0].abs_diff(sizes[1]) <= 1024,
            "{name} response size must stay O(1) invariant as history triples ({} vs {} bytes)",
            sizes[0],
            sizes[1]
        );
    }
}
