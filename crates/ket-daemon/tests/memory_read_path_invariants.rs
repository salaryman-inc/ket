//! Deterministic integration tests for #329 read-path memory optimizations:
//! streaming checkpoint pack/manifest loading (canonical fast path, non-canonical fallback,
//! corrupt-pack blob fallback, fail-closed schema validation), structural node sharing across
//! delta checkpoints and read-only snapshots, direct filtered/summary `ket_explore` parity under
//! ACLs/confidentiality/witnesses (stdio + HTTP), and streaming search + deferred witness index
//! invalidation across edits and reopens.

use ket_core::{ConfidentialityMode, SecretValueKind, VerificationResult, VerificationTimings};
use ket_crypto::{sign_patch, ActorEncryptionKeyPair, ActorKeyPair, CapabilityPolicy};
use ket_daemon::{
    KetHttpDaemon, KetWorkspaceServer, McpProfile, ReadOnlyWorkspaceSnapshot, SetSecretRequest,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn attach_fast_verifier(ws: &mut KetWorkspaceServer) {
    ws.set_custom_verifier(Some(Arc::new(|_, _| VerificationResult {
        ok: true,
        type_errors: vec![],
        witness_results: vec![],
        timings: VerificationTimings::default(),
        sandbox: None,
    })));
}

fn signed_land(ws: &mut KetWorkspaceServer, args: Value, signer: &ActorKeyPair) -> Value {
    let mut prep_args = args.clone();
    prep_args["prepareOnly"] = json!(true);
    let prepared = ws.call_tool("ket_land", &prep_args).unwrap();
    assert_eq!(prepared["ok"], true, "prepare failed: {prepared}");
    let mut patch: ket_core::CausalPatch =
        serde_json::from_value(prepared["unsignedPatch"].clone()).unwrap();
    let sig = sign_patch(&mut patch, signer).unwrap();
    let mut commit_args = args;
    commit_args["prepareOnly"] = json!(false);
    commit_args["clientSignature"] = json!(sig);
    ws.call_tool("ket_land", &commit_args).unwrap()
}

fn http_mcp_session(daemon: &KetHttpDaemon) -> (ureq::Agent, String, String, String) {
    let client: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .into();
    let url = format!("{}/mcp", daemon.addr);
    let auth = format!("Bearer {}", daemon.token());
    let init = client
        .post(&url)
        .header("Authorization", &auth)
        .send_json(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}))
        .unwrap();
    assert_eq!(init.status(), 200);
    let session = init.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned();
    (client, url, auth, session)
}

fn http_call_tool(
    client: &ureq::Agent,
    url: &str,
    auth: &str,
    session: &str,
    id: u64,
    name: &str,
    arguments: &Value,
) -> Value {
    let mut resp = client
        .post(url)
        .header("Authorization", auth)
        .header("Mcp-Session-Id", session)
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments
            }
        }))
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.body_mut().read_json().unwrap();
    assert!(body.get("error").is_none(), "rpc error: {body}");
    let text = body["result"]["content"][0]["text"].as_str().unwrap();
    serde_json::from_str(text).unwrap()
}

#[test]
fn streaming_checkpoint_pack_handles_canonical_noncanonical_fallback_and_rejects_bad_schema() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("src/math.ts"),
        "export function alpha(x: number): number { return x + 1; }\n\
         export function beta(x: number): number { return alpha(x) * 2; }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/strings.ts"),
        "export function greet(name: string): string { return `hi ${name} \"quoted\"`; }\n",
    )
    .unwrap();

    let ws_init = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    let expected_root = ws_init.repo.graph.merkle_root_hex();
    let expected_nodes = ws_init.repo.graph.nodes.len();
    drop(ws_init);

    let checkpoints_dir = root.path().join(".ket").join("checkpoints");
    let genesis_pack = checkpoints_dir.join("genesis.pack");
    let genesis_json = checkpoints_dir.join("genesis.json");
    let original_pack = fs::read_to_string(&genesis_pack).unwrap();
    let original_json = fs::read_to_string(&genesis_json).unwrap();

    let ws_fast = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    assert_eq!(ws_fast.repo.graph.merkle_root_hex(), expected_root);
    assert_eq!(ws_fast.repo.graph.nodes.len(), expected_nodes);
    drop(ws_fast);

    let parsed_pack: Value = serde_json::from_str(&original_pack).unwrap();
    let pretty_pack = serde_json::to_string_pretty(&parsed_pack).unwrap();
    fs::write(&genesis_pack, &pretty_pack).unwrap();
    let ws_pretty = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    assert_eq!(ws_pretty.repo.graph.merkle_root_hex(), expected_root);
    assert_eq!(ws_pretty.repo.graph.nodes.len(), expected_nodes);
    drop(ws_pretty);

    let mut reordered = serde_json::Map::new();
    reordered.insert("nodes".to_string(), parsed_pack["nodes"].clone());
    reordered.insert(
        "merkleRootHex".to_string(),
        parsed_pack["merkleRootHex"].clone(),
    );
    reordered.insert(
        "schemaVersion".to_string(),
        parsed_pack["schemaVersion"].clone(),
    );
    fs::write(&genesis_pack, serde_json::to_string(&reordered).unwrap()).unwrap();
    let ws_reordered = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    assert_eq!(ws_reordered.repo.graph.merkle_root_hex(), expected_root);
    assert_eq!(ws_reordered.repo.graph.nodes.len(), expected_nodes);
    drop(ws_reordered);

    fs::write(&genesis_pack, "{not valid json").unwrap();
    let latest_pack = checkpoints_dir.join("latest.pack");
    if latest_pack.exists() {
        fs::write(&latest_pack, "{not valid json").unwrap();
    }
    let ws_fallback = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    assert_eq!(ws_fallback.repo.graph.merkle_root_hex(), expected_root);
    assert_eq!(ws_fallback.repo.graph.nodes.len(), expected_nodes);
    drop(ws_fallback);

    let future_pack = original_pack.replacen("\"schemaVersion\":1", "\"schemaVersion\":999", 1);
    fs::write(&genesis_pack, &future_pack).unwrap();
    if latest_pack.exists() {
        fs::write(&latest_pack, &future_pack).unwrap();
    }
    let err_future = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap_err();
    assert!(
        err_future.contains("schemaVersion") || err_future.contains("999"),
        "expected fail-closed future schemaVersion error, got: {err_future}"
    );

    let null_pack = original_pack.replacen("\"schemaVersion\":1", "\"schemaVersion\":null", 1);
    fs::write(&genesis_pack, &null_pack).unwrap();
    if latest_pack.exists() {
        fs::write(&latest_pack, &null_pack).unwrap();
    }
    let err_null = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap_err();
    assert!(
        err_null.contains("schemaVersion") || err_null.contains("integer"),
        "expected fail-closed null schemaVersion error, got: {err_null}"
    );

    let dup_pack = original_pack.replacen(
        "\"schemaVersion\":1,",
        "\"schemaVersion\":1,\"schemaVersion\":999,",
        1,
    );
    fs::write(&genesis_pack, &dup_pack).unwrap();
    if latest_pack.exists() {
        fs::write(&latest_pack, &dup_pack).unwrap();
    }
    let err_dup = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap_err();
    assert!(
        err_dup.contains("schemaVersion") || err_dup.contains("duplicate"),
        "expected fail-closed duplicate schemaVersion error, got: {err_dup}"
    );

    fs::write(&genesis_pack, &original_pack).unwrap();
    if latest_pack.exists() {
        fs::write(&latest_pack, &original_pack).unwrap();
    }
    let future_json = original_json.replacen("\"schemaVersion\":1", "\"schemaVersion\":999", 1);
    fs::write(&genesis_json, &future_json).unwrap();
    let err_manifest = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap_err();
    assert!(
        err_manifest.contains("schemaVersion") || err_manifest.contains("999"),
        "expected fail-closed manifest schemaVersion error, got: {err_manifest}"
    );
}

#[test]
fn delta_checkpoint_reopen_and_readonly_snapshot_preserve_structural_sharing_and_history() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();

    let mut shared_src = String::new();
    for idx in 0..16 {
        let _ = writeln!(
            shared_src,
            "export function helper_{idx}(x: number): number {{ return x + {idx}; }}"
        );
    }
    fs::write(root.path().join("src/helpers.ts"), &shared_src).unwrap();
    fs::write(
        root.path().join("src/target.ts"),
        "export function computeRate(x: number): number { return x * 2; }\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    attach_fast_verifier(&mut ws);
    let alice = ActorKeyPair::generate("alice").unwrap();
    ws.register_public_key_agent(
        "alice",
        &alice.public_key_b64,
        CapabilityPolicy::operator_full(),
    );
    drop(ws);

    let ws_f0 = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    assert_eq!(ws_f0.repo.frontier_id(), "F0");
    assert!(!ws_f0.genesis_graph.nodes.is_empty());
    for g_arc in ws_f0.genesis_graph.nodes.values_arc() {
        let cur_arc = ws_f0
            .repo
            .graph
            .nodes
            .get_arc(&g_arc.id)
            .expect("live graph must contain genesis node");
        assert!(
            Arc::ptr_eq(&g_arc, &cur_arc),
            "at F0, repo.graph and genesis_graph must share Arc<SemanticNode> for {}",
            g_arc.id
        );
    }
    drop(ws_f0);

    let ro_f0 = ReadOnlyWorkspaceSnapshot::load(root.path()).unwrap();
    assert_eq!(ro_f0.frontier, "F0");
    for g_arc in ro_f0.genesis_graph.nodes.values_arc() {
        let cur_arc = ro_f0.graph.nodes.get_arc(&g_arc.id).unwrap();
        assert!(
            Arc::ptr_eq(&g_arc, &cur_arc),
            "ReadOnlyWorkspaceSnapshot at F0 must share Arc<SemanticNode> for {}",
            g_arc.id
        );
    }

    let mut ws_edit = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    attach_fast_verifier(&mut ws_edit);
    ws_edit.register_public_key_agent(
        "alice",
        &alice.public_key_b64,
        CapabilityPolicy::operator_full(),
    );
    let landed = signed_land(
        &mut ws_edit,
        json!({
            "actorId": "alice",
            "module": "src__target",
            "code": "export function computeRate(x: number): number { return x * 10; }\n",
            "intent": "raise multiplier"
        }),
        &alice,
    );
    assert_eq!(landed["ok"], true, "land failed: {landed}");
    ws_edit.persist_all().unwrap();
    let latest_meta = ws_edit
        .object_store
        .load_raw_checkpoint("latest")
        .unwrap()
        .expect("latest checkpoint should exist");
    assert_eq!(
        latest_meta.base_checkpoint.as_deref(),
        Some("genesis"),
        "single-node edit on 17-node graph must emit a delta checkpoint over genesis"
    );
    drop(ws_edit);

    let mut ws_f1 = KetWorkspaceServer::new(root.path(), None, McpProfile::Full).unwrap();
    assert_eq!(ws_f1.repo.frontier_id(), "F1");
    let mut shared_count = 0usize;
    let mut changed_count = 0usize;
    for g_arc in ws_f1.genesis_graph.nodes.values_arc() {
        let cur_arc = ws_f1.repo.graph.nodes.get_arc(&g_arc.id).unwrap();
        if Arc::ptr_eq(&g_arc, &cur_arc) {
            shared_count += 1;
        } else {
            changed_count += 1;
            assert_eq!(cur_arc.module, "src__target");
        }
    }
    assert!(
        shared_count >= 16,
        "expected >=16 structurally shared untouched nodes, got {shared_count}"
    );
    assert_eq!(changed_count, 1, "expected exactly 1 unshared edited node");

    let f0_node = ws_f1
        .genesis_graph
        .find_by_module_and_name("src__target", "computeRate")
        .into_iter()
        .next()
        .expect("F0 genesis_graph must retain original computeRate");
    assert!(
        f0_node.body.contains("x * 2"),
        "historical F0 genesis_graph must preserve original body: {}",
        f0_node.body
    );

    let diff_f0_f1 = ws_f1
        .call_tool(
            "ket_diff",
            &json!({ "fromFrontier": "F0", "toFrontier": "F1" }),
        )
        .unwrap();
    assert_eq!(diff_f0_f1["ok"], true, "{diff_f0_f1}");
    let changes = diff_f0_f1["changes"].as_array().unwrap();
    assert_eq!(changes.len(), 1, "{diff_f0_f1}");
    assert_eq!(changes[0]["status"], "modified");
    assert!(changes[0]["beforeCode"].as_str().unwrap().contains("x * 2"));
    assert!(changes[0]["afterCode"].as_str().unwrap().contains("x * 10"));

    let read_f1 = ws_f1
        .call_tool(
            "ket_read",
            &json!({ "symbol": "src__target::computeRate" }),
        )
        .unwrap();
    assert_eq!(read_f1["ok"], true, "{read_f1}");
    assert!(
        read_f1["code"].as_str().unwrap().contains("x * 10"),
        "live F1 read must return updated body: {read_f1}"
    );
    let registry = Arc::clone(&ws_f1.registry);
    drop(ws_f1);

    let ro_f1 = ReadOnlyWorkspaceSnapshot::load(root.path()).unwrap();
    assert_eq!(ro_f1.frontier, "F1");
    let ro_f0_replayed = ro_f1
        .load_frontier_graph(&registry, "F0")
        .unwrap()
        .expect("read-only F0 snapshot must resolve");
    let ro_f0_node = ro_f0_replayed
        .find_by_module_and_name("src__target", "computeRate")
        .into_iter()
        .next()
        .unwrap();
    assert!(ro_f0_node.body.contains("x * 2"));
    let mut ro_shared = 0usize;
    let mut ro_changed = 0usize;
    for g_arc in ro_f1.genesis_graph.nodes.values_arc() {
        let cur_arc = ro_f1.graph.nodes.get_arc(&g_arc.id).unwrap();
        if Arc::ptr_eq(&g_arc, &cur_arc) {
            ro_shared += 1;
        } else {
            ro_changed += 1;
            assert!(cur_arc.body.contains("x * 10"));
        }
    }
    assert_eq!(ro_shared, shared_count);
    assert_eq!(ro_changed, 1);
}

#[test]
fn direct_ket_explore_matches_status_across_filters_acl_confidentiality_and_http() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("src/public.ts"),
        "export function publicAdd(a: number, b: number): number { return a + b; }\n\
         export function publicSub(a: number, b: number): number { return a - b; }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/engine.rs"),
        "pub fn engine_step(v: i64) -> i64 { v + 1 }\n\
         #[test]\n\
         fn test_engine_step() { assert_eq!(engine_step(1), 2); }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/body_secret.ts"),
        "export function bodySecretFn(x: number): number { return x * 424242; }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/opaque_vault.ts"),
        "export function opaqueVaultKernel(): number { return 777666555; }\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    attach_fast_verifier(&mut ws);

    let alice_kp = ActorKeyPair::generate("alice").unwrap();
    let alice_enc = ActorEncryptionKeyPair::generate_bound(&alice_kp).unwrap();
    ws.register_public_key_agent(
        "alice",
        &alice_kp.public_key_b64,
        CapabilityPolicy {
            can_manage_scopes: true,
            allowed_secret_scopes: vec!["*".to_string()],
            ..CapabilityPolicy::default()
        },
    );
    ws.register_actor_encryption_key(&alice_enc, Some(&alice_kp))
        .unwrap();

    let bob_kp = ActorKeyPair::generate("bob").unwrap();
    ws.register_public_key_agent(
        "bob",
        &bob_kp.public_key_b64,
        CapabilityPolicy {
            allowed_read_modules: vec!["src__public".to_string()],
            allowed_secret_scopes: vec![],
            ..CapabilityPolicy::default()
        },
    );

    ws.set_module_confidentiality(
        "code/body-secret",
        "src__body_secret",
        ConfidentialityMode::BodyOnly,
        Some(&alice_kp),
        Some(&alice_enc),
        None,
    )
    .unwrap();
    ws.set_module_confidentiality(
        "code/opaque-vault",
        "src__opaque_vault",
        ConfidentialityMode::OpaqueScope,
        Some(&alice_kp),
        Some(&alice_enc),
        None,
    )
    .unwrap();
    ws.set_secret(
        SetSecretRequest {
            scope_id: "secrets/api".to_string(),
            key_name: "STRIPE_LIVE_TOKEN".to_string(),
            env_name: "prod".to_string(),
            value_kind: SecretValueKind::Secret,
            required_envs: vec!["prod".to_string()],
            rotation_ttl_secs: None,
            default_value: None,
            client_exposed: false,
            description: Some("Payment API key".to_string()),
            plaintext_value: b"sk_live_never_leak_direct_explore".to_vec(),
        },
        Some(&alice_kp),
        Some(&alice_enc),
    )
    .unwrap();

    let full_status = ws.call_tool("ket_explore", &json!({})).unwrap();
    let summary_direct = ws
        .call_tool("ket_explore", &json!({ "summaryOnly": true }))
        .unwrap();
    assert_eq!(summary_direct["ok"], true, "{summary_direct}");
    assert_eq!(summary_direct["summaryOnly"], true);
    assert!(summary_direct.get("nodes").is_none());
    assert_eq!(
        summary_direct["nodeCount"],
        json!(full_status["nodes"].as_array().unwrap().len())
    );
    assert_eq!(summary_direct["frontier"], full_status["frontier"]);
    assert_eq!(summary_direct["merkleRoot"], full_status["merkleRoot"]);
    let full_witness_count = full_status["registeredWitnesses"]
        .as_array()
        .map_or(0, Vec::len)
        + full_status["testWitnesses"]
            .as_array()
            .map_or(0, Vec::len);
    assert_eq!(summary_direct["witnessCount"], json!(full_witness_count));

    let summary_text = serde_json::to_string(&summary_direct).unwrap();
    assert!(
        !summary_text.contains("sk_live_never_leak_direct_explore"),
        "secret value leaked into summaryOnly explore: {summary_text}"
    );
    assert!(
        !summary_text.contains("777666555") && !summary_text.contains("opaqueVaultKernel"),
        "opaque scope symbol leaked into summaryOnly explore: {summary_text}"
    );

    let mod_summary = ws
        .call_tool(
            "ket_explore",
            &json!({ "module": "src/public", "summaryOnly": true }),
        )
        .unwrap();
    assert_eq!(mod_summary["ok"], true, "{mod_summary}");
    assert_eq!(mod_summary["nodeCount"], 2);
    assert_eq!(mod_summary["modules"].as_array().unwrap().len(), 1);
    assert_eq!(mod_summary["modules"][0]["module"], "src__public");

    let page1 = ws
        .call_tool(
            "ket_explore",
            &json!({ "module": "src/public", "limit": 1 }),
        )
        .unwrap();
    assert_eq!(page1["ok"], true, "{page1}");
    assert_eq!(page1["nodeCount"], 1);
    assert_eq!(page1["totalMatching"], 2);
    assert_eq!(page1["truncated"], true);
    let cursor = page1["nextCursor"].as_str().unwrap().to_string();
    let page2 = ws
        .call_tool(
            "ket_explore",
            &json!({ "module": "src/public", "limit": 1, "cursor": cursor }),
        )
        .unwrap();
    assert_eq!(page2["ok"], true, "{page2}");
    assert_eq!(page2["nodeCount"], 1);
    assert_eq!(page2["truncated"], false);
    let mut seen_names = BTreeSet::new();
    seen_names.insert(page1["nodes"][0]["name"].as_str().unwrap().to_string());
    seen_names.insert(page2["nodes"][0]["name"].as_str().unwrap().to_string());
    assert_eq!(
        seen_names,
        BTreeSet::from(["publicAdd".to_string(), "publicSub".to_string()])
    );

    let query_opaque = ws
        .call_tool("ket_explore", &json!({ "query": "opaque" }))
        .unwrap();
    assert_eq!(query_opaque["ok"], true, "{query_opaque}");
    assert_eq!(
        query_opaque["nodeCount"], 0,
        "opaque symbol must not match direct query for unauthorized caller: {query_opaque}"
    );

    let bob_summary = ws
        .call_tool(
            "ket_explore",
            &json!({ "actorId": "bob", "summaryOnly": true }),
        )
        .unwrap();
    assert_eq!(bob_summary["ok"], true, "{bob_summary}");
    assert_eq!(bob_summary["filtered"], true);
    assert_eq!(bob_summary["nodeCount"], 2);
    assert_eq!(bob_summary["witnessCount"], 0);
    assert_eq!(bob_summary["modules"].as_array().unwrap().len(), 1);
    assert_eq!(bob_summary["modules"][0]["module"], "src__public");

    let bob_denied_mod = ws
        .call_tool(
            "ket_explore",
            &json!({ "actorId": "bob", "module": "src/engine", "limit": 10 }),
        )
        .unwrap();
    assert_eq!(bob_denied_mod["ok"], true, "{bob_denied_mod}");
    assert_eq!(bob_denied_mod["nodeCount"], 0);

    let shared = Arc::new(Mutex::new(ws));
    let daemon = KetHttpDaemon::start(shared, 0).unwrap();
    let (client, url, auth, session) = http_mcp_session(&daemon);

    let http_summary = http_call_tool(
        &client,
        &url,
        &auth,
        &session,
        2,
        "ket_explore",
        &json!({ "summaryOnly": true }),
    );
    assert_eq!(http_summary["nodeCount"], summary_direct["nodeCount"]);
    assert_eq!(http_summary["witnessCount"], summary_direct["witnessCount"]);
    assert_eq!(http_summary["modules"], summary_direct["modules"]);

    let http_bob = http_call_tool(
        &client,
        &url,
        &auth,
        &session,
        3,
        "ket_explore",
        &json!({ "actorId": "bob", "summaryOnly": true }),
    );
    assert_eq!(http_bob["nodeCount"], 2);
    assert_eq!(http_bob["witnessCount"], 0);
    assert_eq!(http_bob["modules"], bob_summary["modules"]);

    let http_file = http_call_tool(
        &client,
        &url,
        &auth,
        &session,
        4,
        "ket_explore",
        &json!({ "file": "src/engine.rs", "kind": "function" }),
    );
    assert_eq!(http_file["ok"], true, "{http_file}");
    assert!(
        http_file["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["name"] == "engine_step"),
        "expected engine_step in HTTP file+kind explore: {http_file}"
    );
}

#[test]
fn streaming_search_index_and_deferred_witness_edit_metadata_survive_reopen_and_edits() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();

    let mut ts_src = String::new();
    for idx in 0..75 {
        let _ = writeln!(
            ts_src,
            "export function batchWidget_{idx:03}(n: number): number {{ return n + {idx}; }}"
        );
    }
    fs::write(root.path().join("src/widgets.ts"), &ts_src).unwrap();
    fs::write(
        root.path().join("src/calc.rs"),
        "pub fn double_val(v: i64) -> i64 { v * 2 }\n\
         #[test]\n\
         fn test_double_val() { assert_eq!(double_val(3), 6); }\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    attach_fast_verifier(&mut ws);
    let alice = ActorKeyPair::generate("alice").unwrap();
    ws.register_public_key_agent(
        "alice",
        &alice.public_key_b64,
        CapabilityPolicy::operator_full(),
    );

    let cold_search = ws
        .call_tool(
            "ket_search",
            &json!({ "query": "batchWidget_", "limit": 100 }),
        )
        .unwrap();
    assert_eq!(cold_search["ok"], true, "{cold_search}");
    assert_eq!(cold_search["totalMatching"], 75, "{cold_search}");
    assert_eq!(cold_search["count"], 75, "{cold_search}");
    assert!(root.path().join(".ket/search/index.v1.bin").is_file());

    let cold_ctx = ws
        .call_tool(
            "ket_read",
            &json!({ "symbol": "calc::double_val", "includeContext": true }),
        )
        .unwrap();
    assert_eq!(cold_ctx["ok"], true, "{cold_ctx}");
    let cold_witnesses: BTreeSet<String> = cold_ctx["context"]["witnesses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["id"].as_str().unwrap().to_string())
        .collect();
    assert!(
        cold_witnesses.iter().any(|id| id.contains("test_double_val")),
        "expected test_double_val witness: {cold_ctx}"
    );
    assert!(root.path().join(".ket/witness-index.bin").is_file());

    let f0 = ws.repo.frontier_id();
    let landed_same_session = signed_land(
        &mut ws,
        json!({
            "actorId": "alice",
            "file": "src/calc.rs",
            "baseFrontier": f0,
            "code": "pub fn double_val(v: i64) -> i64 { v * 2 }\n\
                     pub fn triple_val(v: i64) -> i64 { v * 3 }\n\
                     #[test]\n\
                     fn test_double_val() { assert_eq!(double_val(3), 6); }\n\
                     #[test]\n\
                     fn test_triple_val() { assert_eq!(triple_val(3), 9); }\n",
            "intent": "add triple_val and test"
        }),
        &alice,
    );
    assert_eq!(landed_same_session["ok"], true, "{landed_same_session}");

    let post_edit_ctx = ws
        .call_tool(
            "ket_read",
            &json!({ "symbol": "calc::triple_val", "includeContext": true }),
        )
        .unwrap();
    assert_eq!(post_edit_ctx["ok"], true, "{post_edit_ctx}");
    let post_witnesses: BTreeSet<String> = post_edit_ctx["context"]["witnesses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["id"].as_str().unwrap().to_string())
        .collect();
    assert!(
        post_witnesses.iter().any(|id| id.contains("test_triple_val")),
        "deferred witness metadata must update cleanly on post-edit invalidation: {post_edit_ctx}"
    );
    drop(ws);

    let mut ws_reopened = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    let warm_search = ws_reopened
        .call_tool(
            "ket_search",
            &json!({ "query": "batchWidget_", "limit": 100 }),
        )
        .unwrap();
    assert_eq!(warm_search["ok"], true, "{warm_search}");
    assert_eq!(warm_search["totalMatching"], 75, "{warm_search}");
    assert_eq!(warm_search["count"], 75, "{warm_search}");

    let warm_search_new = ws_reopened
        .call_tool("ket_search", &json!({ "query": "triple_val", "limit": 10 }))
        .unwrap();
    assert_eq!(warm_search_new["ok"], true, "{warm_search_new}");
    assert_eq!(warm_search_new["totalMatching"], 2, "{warm_search_new}");

    let warm_ctx = ws_reopened
        .call_tool(
            "ket_read",
            &json!({ "symbol": "calc::triple_val", "includeContext": true }),
        )
        .unwrap();
    assert_eq!(warm_ctx["ok"], true, "{warm_ctx}");
    let warm_witnesses: BTreeSet<String> = warm_ctx["context"]["witnesses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(warm_witnesses, post_witnesses);
}
