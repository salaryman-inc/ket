//! Deterministic integration tests for #344 startup memory release and worker lifecycle:
//! verifying fresh startup releases lazy graph indexes and retires idle language workers,
//! preserving language pins, sandbox isolation, pending work, and search/read/edit/land/reopen/recovery
//! parity across worker retirement, concurrent requests, stdio + managed daemon, and streaming
//! search index persistence.

use ket_core::{VerificationResult, VerificationTimings};
use ket_crypto::{sign_patch, ActorKeyPair, CapabilityPolicy};
use ket_daemon::{init_ket_workspace_in, KetHttpDaemon, KetWorkspaceServer, McpProfile};
use ket_lang::{
    create_default_language_registry, ExternalLanguagePluginPin, LanguageBindRequest, SandboxPolicy,
};
use serde_json::{json, Value};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

static WORKER_TEST_GUARD: Mutex<()> = Mutex::new(());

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
        .timeout_global(Some(Duration::from_secs(15)))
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

fn write_polyglot_repo(root: &Path) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("web")).unwrap();
    fs::create_dir_all(root.join("py")).unwrap();
    fs::write(
        root.join("src/math.rs"),
        "pub fn compute_rs(x: i32) -> i32 {\n    x + 1\n}\n\n\
         #[test]\n\
         fn test_compute_rs() {\n    assert_eq!(compute_rs(2), 3);\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("web/calc.ts"),
        "export function computeTs(x: number): number {\n  return x * 2;\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("web/calc.test.ts"),
        "import { computeTs } from './calc';\nconsole.log(computeTs(2));\n",
    )
    .unwrap();
    fs::write(
        root.join("py/helper.py"),
        "def compute_py(x: int) -> int:\n    return x + 10\n",
    )
    .unwrap();
    fs::write(
        root.join("py/test_helper.py"),
        "from py.helper import compute_py\nassert compute_py(1) == 11\n",
    )
    .unwrap();
    fs::write(
        root.join("README.md"),
        "# Polyglot Repo\nSee `compute_rs` and [calc](web/calc.ts).\n",
    )
    .unwrap();
}

#[test]
fn fresh_startup_releases_lazy_indexes_and_retires_idle_workers_with_full_parity() {
    let _serial = WORKER_TEST_GUARD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let home = tmp.path().join("home");
    write_polyglot_repo(&root);
    let (_, _, signer) = init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let mut fresh =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Agent, Some(home.clone()))
            .unwrap();
    attach_fast_verifier(&mut fresh);

    assert_eq!(
        fresh.genesis_graph.lazy_index_state(),
        (false, false, false),
        "fresh startup must release initialization-only lazy indexes on genesis_graph"
    );
    assert_eq!(
        fresh.repo.graph.lazy_index_state(),
        (false, false, false),
        "fresh startup must not inherit materialized lazy indexes into repo.graph"
    );
    assert!(
        !ket_lang::official::has_live_worker("rs")
            && !ket_lang::official::has_live_worker("ts")
            && !ket_lang::official::has_live_worker("py"),
        "fresh startup must retire idle bundled language workers after genesis ingest"
    );

    let search_fresh = fresh
        .call_tool("ket_search", &json!({ "query": "compute", "limit": 10 }))
        .unwrap();
    assert_eq!(search_fresh["ok"], true);
    assert!(search_fresh["totalMatching"].as_u64().unwrap() >= 3);

    let rs_read_plain = fresh
        .call_tool(
            "ket_read",
            &json!({ "symbol": "math::compute_rs", "includeContext": false }),
        )
        .unwrap();
    assert_eq!(rs_read_plain["ok"], true);
    let rs_read_ctx = fresh
        .call_tool(
            "ket_read",
            &json!({ "symbol": "math::compute_rs", "includeContext": true }),
        )
        .unwrap();
    assert_eq!(rs_read_ctx["ok"], true);
    assert!(
        !rs_read_ctx["context"]["witnesses"]
            .as_array()
            .unwrap()
            .is_empty(),
        "contextual read must surface persisted Rust test witness"
    );

    let ts_read_ctx = fresh
        .call_tool(
            "ket_read",
            &json!({ "symbol": "web__calc::computeTs", "includeContext": true }),
        )
        .unwrap();
    assert_eq!(ts_read_ctx["ok"], true);
    assert!(
        !ts_read_ctx["context"]["witnesses"]
            .as_array()
            .unwrap()
            .is_empty(),
        "contextual read must surface persisted TypeScript test witness resolved without by_module HAMT"
    );

    assert!(
        !ket_lang::official::has_live_worker("rs") && !ket_lang::official::has_live_worker("ts"),
        "search and contextual reads must not spawn language workers"
    );

    let rs_node_id = rs_read_plain["nodeId"].as_str().unwrap().to_owned();
    let rust_land = signed_land(
        &mut fresh,
        json!({
            "actorId": "dev",
            "nodeId": rs_node_id,
            "code": "pub fn compute_rs(x: i32) -> i32 {\n    x + 42\n}",
            "intent": "restart retired rust worker on edit"
        }),
        &signer,
    );
    assert_eq!(rust_land["ok"], true, "Rust land failed: {rust_land}");

    let ts_node_id = ts_read_ctx["nodeId"].as_str().unwrap().to_owned();
    let typescript_land = signed_land(
        &mut fresh,
        json!({
            "actorId": "dev",
            "nodeId": ts_node_id,
            "code": "export function computeTs(x: number): number {\n  return x * 9;\n}",
            "intent": "restart retired ts worker on edit"
        }),
        &signer,
    );
    assert_eq!(typescript_land["ok"], true, "TS land failed: {typescript_land}");

    let retired = fresh.registry.retire_idle_workers();
    assert!(retired >= 2, "expected Rust and TS workers to retire cleanly");
    assert!(
        !ket_lang::official::has_live_worker("rs") && !ket_lang::official::has_live_worker("ts")
    );

    let expected_root = fresh.repo.graph.merkle_root_hex();
    let expected_frontier = fresh.repo.frontier_id();
    let expected_search = fresh
        .call_tool("ket_search", &json!({ "query": "compute", "limit": 10 }))
        .unwrap();
    drop(fresh);

    let mut reopened =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Agent, Some(home)).unwrap();
    assert_eq!(reopened.repo.frontier_id(), expected_frontier);
    assert_eq!(reopened.repo.graph.merkle_root_hex(), expected_root);
    assert_eq!(reopened.repo.graph.lazy_index_state(), (false, false, false));

    let reopen_search = reopened
        .call_tool("ket_search", &json!({ "query": "compute", "limit": 10 }))
        .unwrap();
    assert_eq!(reopen_search["totalMatching"], expected_search["totalMatching"]);
    assert_eq!(reopen_search["matches"], expected_search["matches"]);

    let reopened_rust = reopened
        .call_tool(
            "ket_read",
            &json!({ "symbol": "math::compute_rs", "includeContext": true }),
        )
        .unwrap();
    assert!(reopened_rust["code"].as_str().unwrap().contains("x + 42"));
    let reopened_typescript = reopened
        .call_tool(
            "ket_read",
            &json!({ "symbol": "web__calc::computeTs", "includeContext": true }),
        )
        .unwrap();
    assert!(reopened_typescript["code"]
        .as_str()
        .unwrap()
        .contains("x * 9"));
}

#[test]
fn external_plugin_worker_retirement_preserves_pins_isolation_and_concurrent_requests() {
    let _serial = WORKER_TEST_GUARD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let tmp = tempfile::tempdir().unwrap();
    let plugin_path = tmp.path().join("instance_tracking_v2.py");
    let script = r#"import json, os, sys

instance = os.urandom(16).hex()
ctx = {}
for line in sys.stdin:
    req = json.loads(line)
    m = req["method"]
    p = req["params"]
    if m == "plugin/capabilities":
        res = {
            "protocol": "ket.plugin/v2",
            "id": "toy",
            "extensions": [".toy"],
            "spanIndexed": True,
            "packageContext": True,
            "sourceModel": "ket.source/v1",
            "boundedParse": True,
        }
    elif m == "plugin/parse_begin":
        res = {"ok": True}
    elif m == "plugin/parse_index":
        res = {"indexed": len(p["files"])}
    elif m in ("plugin/parse_emit", "plugin/parse_files"):
        out = []
        for idx, f in enumerate(p["files"]):
            mod = f["module"]
            fp = f["filePath"]
            src = f["source"]
            node = {
                "id": f"toy_{mod}",
                "module": mod,
                "filePath": fp,
                "name": "val",
                "kind": "function",
                "language": "toy",
                "contract": {"signature": "fn val()", "behaviorTags": []},
                "body": src,
                "exported": True,
                "isDefaultExport": False,
                "edges": [],
                "spanIndexed": True,
                "symbolSpans": [],
            }
            out.append({"fileIndex": idx, "nodes": [node], "complete": True})
        res = {"files": out, "more": False}
    elif m == "plugin/parse_finish":
        res = {"ok": True}
    elif m == "plugin/bind_edit":
        if "nodes" in p and p["nodes"] is not None:
            ctx = {n["id"]: n for n in p["nodes"]}
        else:
            if not ctx:
                print(json.dumps({"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32602, "message": "missing initial context"}}), flush=True)
                continue
            for nid in p.get("remove", []):
                ctx.pop(nid, None)
            for n in p.get("upsert", []):
                ctx[n["id"]] = n
        target = p.get("targetNodeId") or next(iter(ctx.keys()))
        code = f"{p['code']} # instance={instance} ctx={len(ctx)}"
        res = {
            "ops": [{"kind": "MutateBody", "nodeId": target, "newBody": code, "newEdges": [], "newSymbolSpans": []}],
            "assumes": [],
            "boundSymbols": [],
        }
    else:
        res = {}
    print(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": res}), flush=True)
"#;
    fs::write(&plugin_path, script).unwrap();
    let pin = ExternalLanguagePluginPin {
        id: "toy".into(),
        extensions: vec![".toy".into()],
        entry_path: plugin_path.display().to_string(),
        expected_sha512: ket_lang::sha512_hex(script.as_bytes()),
    };

    let mut registry = create_default_language_registry();
    registry
        .register_external_plugin(pin, SandboxPolicy::for_timeout(Duration::from_secs(10)))
        .unwrap();

    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    for i in 0..4 {
        fs::write(
            repo_dir.join(format!("m{i}.toy")),
            format!("fn val() {{ {i} }}\n"),
        )
        .unwrap();
    }

    let graph = Arc::new(registry.ingest_polyglot_repo(&repo_dir).unwrap().graph);
    let adapter = registry.get_adapter("toy").unwrap();
    let worker_adapter = Arc::clone(&adapter).source_worker().unwrap();

    let _ = registry.retire_idle_workers();
    assert!(
        !worker_adapter.has_live_worker(),
        "explicit retirement must stop idle external plugin worker"
    );

    let request = LanguageBindRequest {
        module: "m0".into(),
        code: "fn val() { 10 }".into(),
        target_node_id: Some("toy_m0".into()),
        behavior_tags: vec![],
    };
    let first_bind = thread::scope(|scope| {
        scope.spawn(|| adapter.bind_edit(&graph, &request)).join().unwrap().unwrap()
    });
    let first_body = match &first_bind.ops[0] {
        ket_core::GraphOp::MutateBody { new_body, .. } => new_body.clone(),
        other => panic!("unexpected op: {other:?}"),
    };
    assert!(first_body.contains("ctx=4"), "unexpected bind body: {first_body}");
    assert!(worker_adapter.has_live_worker());

    let handoff = adapter.bind_edit(&graph, &request).unwrap();
    assert_eq!(
        handoff.ops, first_bind.ops,
        "request thread exit must preserve the worker instance and bind context"
    );
    assert!(registry.retire_idle_workers() >= 1);
    assert!(!worker_adapter.has_live_worker());

    let second_bind = adapter.bind_edit(&graph, &request).unwrap();
    let second_body = match &second_bind.ops[0] {
        ket_core::GraphOp::MutateBody { new_body, .. } => new_body.clone(),
        other => panic!("unexpected op: {other:?}"),
    };
    assert!(second_body.contains("ctx=4"), "restarted worker must receive full context");
    assert_ne!(
        first_body, second_body,
        "restarted worker must have a fresh instance token even when sandbox PIDs repeat"
    );

    let registry = Arc::new(registry);
    let stop = Arc::new(AtomicBool::new(false));
    let barrier = Arc::new(Barrier::new(5));
    let mut handles = Vec::new();
    for worker_idx in 0..4 {
        let reg = Arc::clone(&registry);
        let g = Arc::clone(&graph);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let ad = reg.get_adapter("toy").unwrap();
            b.wait();
            for iter in 0..10 {
                let res = ad
                    .bind_edit(
                        &g,
                        &LanguageBindRequest {
                            module: format!("m{worker_idx}"),
                            code: format!("fn val() {{ {} }}", worker_idx * 100 + iter),
                            target_node_id: Some(format!("toy_m{worker_idx}")),
                            behavior_tags: vec![],
                        },
                    )
                    .unwrap();
                assert_eq!(res.ops.len(), 1);
            }
        }));
    }
    let retire_reg = Arc::clone(&registry);
    let retire_stop = Arc::clone(&stop);
    let retire_barrier = Arc::clone(&barrier);
    let retirer = thread::spawn(move || {
        retire_barrier.wait();
        while !retire_stop.load(Ordering::Relaxed) {
            let _ = retire_reg.retire_idle_workers();
            thread::sleep(Duration::from_millis(2));
        }
    });
    for h in handles {
        h.join().unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    retirer.join().unwrap();

    let _ = registry.retire_idle_workers();
    assert!(!worker_adapter.has_live_worker());

    fs::write(&plugin_path, format!("{script}\n# tampered\n")).unwrap();
    let tamper_err = adapter
        .bind_edit(
            &graph,
            &LanguageBindRequest {
                module: "m0".into(),
                code: "fn val() { 99 }".into(),
                target_node_id: Some("toy_m0".into()),
                behavior_tags: vec![],
            },
        )
        .unwrap_err();
    assert!(
        tamper_err.contains("SHA-512 mismatch"),
        "restarting a retired worker must re-verify its SHA-512 pin: {tamper_err}"
    );
}

#[test]
fn managed_daemon_concurrent_reads_edits_worker_retirement_and_recovery_parity() {
    let _serial = WORKER_TEST_GUARD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let home = tmp.path().join("home");
    write_polyglot_repo(&root);
    let (_, _, signer) = init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Agent, Some(home.clone()))
            .unwrap();
    attach_fast_verifier(&mut ws);
    assert_eq!(ws.repo.graph.lazy_index_state(), (false, false, false));

    let registry_ref = Arc::clone(&ws.registry);
    let shared_ws = Arc::new(Mutex::new(ws));
    let mut daemon = KetHttpDaemon::start(Arc::clone(&shared_ws), 0).unwrap();

    let (client, url, auth, session) = http_mcp_session(&daemon);
    let initial_search = http_call_tool(
        &client,
        &url,
        &auth,
        &session,
        2,
        "ket_search",
        &json!({ "query": "compute", "limit": 10 }),
    );
    assert_eq!(initial_search["ok"], true);

    let read_before = http_call_tool(
        &client,
        &url,
        &auth,
        &session,
        3,
        "ket_read",
        &json!({ "symbol": "math::compute_rs", "includeContext": true }),
    );
    let rs_node_id = read_before["nodeId"].as_str().unwrap().to_owned();

    let stop = Arc::new(AtomicBool::new(false));
    let retire_stop = Arc::clone(&stop);
    let retire_reg = Arc::clone(&registry_ref);
    let retirer = thread::spawn(move || {
        while !retire_stop.load(Ordering::Relaxed) {
            let _ = retire_reg.retire_idle_workers();
            thread::sleep(Duration::from_millis(5));
        }
    });

    let addr = daemon.addr.clone();
    let token = daemon.token().to_owned();
    let mut reader_handles = Vec::new();
    for tid in 0..3 {
        let daemon_addr = addr.clone();
        let daemon_token = token.clone();
        reader_handles.push(thread::spawn(move || {
            let http_client: ureq::Agent = ureq::Agent::config_builder()
                .proxy(None)
                .http_status_as_error(false)
                .timeout_global(Some(Duration::from_secs(15)))
                .build()
                .into();
            let mcp_url = format!("{daemon_addr}/mcp");
            let auth_hdr = format!("Bearer {daemon_token}");
            let init = http_client
                .post(&mcp_url)
                .header("Authorization", &auth_hdr)
                .send_json(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}))
                .unwrap();
            let sid = init.headers()["mcp-session-id"]
                .to_str()
                .unwrap()
                .to_owned();
            for step in 0..6 {
                let search_resp = http_call_tool(
                    &http_client,
                    &mcp_url,
                    &auth_hdr,
                    &sid,
                    (tid * 100 + step + 2) as u64,
                    "ket_search",
                    &json!({ "query": "compute", "limit": 5 }),
                );
                assert_eq!(search_resp["ok"], true);
            }
        }));
    }

    let prep = http_call_tool(
        &client,
        &url,
        &auth,
        &session,
        10,
        "ket_land",
        &json!({
            "actorId": "dev",
            "nodeId": rs_node_id,
            "code": "pub fn compute_rs(x: i32) -> i32 {\n    x + 77\n}",
            "intent": "daemon edit across worker retirement",
            "prepareOnly": true
        }),
    );
    assert_eq!(prep["ok"], true, "daemon prepareOnly failed: {prep}");
    let mut patch: ket_core::CausalPatch =
        serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    let sig = sign_patch(&mut patch, &signer).unwrap();
    let landed = http_call_tool(
        &client,
        &url,
        &auth,
        &session,
        11,
        "ket_land",
        &json!({
            "actorId": "dev",
            "nodeId": rs_node_id,
            "code": "pub fn compute_rs(x: i32) -> i32 {\n    x + 77\n}",
            "intent": "daemon edit across worker retirement",
            "prepareOnly": false,
            "clientSignature": sig
        }),
    );
    assert_eq!(landed["ok"], true, "daemon land failed: {landed}");

    for h in reader_handles {
        h.join().unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    retirer.join().unwrap();

    let expected_root = shared_ws.lock().unwrap().repo.graph.merkle_root_hex();
    daemon.stop();
    drop(shared_ws);

    let ket_dir = root.join(".ket");
    let tx_payload = json!({
        "schemaVersion": ket_crypto::schema::VERSION,
        "config": fs::read_to_string(ket_dir.join("config.json")).unwrap(),
        "state": fs::read_to_string(ket_dir.join("state.json")).unwrap(),
        "log": fs::read_to_string(ket_dir.join("log.jsonl")).unwrap(),
        "metrics": fs::read_to_string(ket_dir.join("metrics.jsonl")).unwrap_or_default(),
    });
    fs::write(
        ket_dir.join("transaction.json"),
        serde_json::to_vec(&tx_payload).unwrap(),
    )
    .unwrap();
    let _ = fs::remove_file(ket_dir.join("checkpoints/latest.json"));
    let _ = fs::remove_file(ket_dir.join("checkpoints/latest.pack"));
    let _ = fs::remove_file(ket_dir.join("witness-index.bin"));

    let mut recovered =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Agent, Some(home)).unwrap();
    assert!(!ket_dir.join("transaction.json").exists());
    assert_eq!(recovered.repo.graph.merkle_root_hex(), expected_root);
    let read_after = recovered
        .call_tool(
            "ket_read",
            &json!({ "symbol": "math::compute_rs", "includeContext": true }),
        )
        .unwrap();
    assert!(read_after["code"].as_str().unwrap().contains("x + 77"));
    let search_after = recovered
        .call_tool("ket_search", &json!({ "query": "compute_rs", "limit": 5 }))
        .unwrap();
    assert_eq!(search_after["ok"], true);
    assert!(search_after["totalMatching"].as_u64().unwrap() >= 1);
}

#[test]
fn streaming_search_index_v2_round_trip_and_corruption_fallback() {
    let _serial = WORKER_TEST_GUARD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(root.join("src")).unwrap();
    for m in 0..80 {
        let mut src = String::new();
        for f in 0..30 {
            let _ = writeln!(
                src,
                "export function stream_target_{m}_{f}(value: number): number {{ return value + {}; }}",
                m * 100 + f
            );
        }
        fs::write(root.join(format!("src/mod_{m:03}.ts")), src).unwrap();
    }
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let mut fresh =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
            .unwrap();
    let reader = ActorKeyPair::generate("reader").unwrap();
    fresh.register_public_key_agent(
        "reader",
        &reader.public_key_b64,
        CapabilityPolicy {
            allowed_read_modules: vec!["src__mod_000".to_string()],
            ..CapabilityPolicy::default()
        },
    );
    fresh.persist_all().unwrap();

    let fresh_unrestricted = fresh
        .call_tool(
            "ket_search",
            &json!({ "query": "stream_target_", "limit": 10 }),
        )
        .unwrap();
    assert_eq!(fresh_unrestricted["totalMatching"], json!(2400));
    let fresh_restricted = fresh
        .call_tool(
            "ket_search",
            &json!({ "query": "stream_target_", "limit": 10, "actorId": "reader" }),
        )
        .unwrap();
    assert_eq!(fresh_restricted["totalMatching"], json!(30));
    assert_eq!(fresh_restricted["filtered"], json!(true));
    drop(fresh);

    let index_path = root.join(".ket/search/index.v1.bin");
    assert!(index_path.is_file());

    let mut reopened =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
            .unwrap();
    let reopen_unrestricted = reopened
        .call_tool(
            "ket_search",
            &json!({ "query": "stream_target_", "limit": 10 }),
        )
        .unwrap();
    assert_eq!(
        reopen_unrestricted["totalMatching"],
        fresh_unrestricted["totalMatching"]
    );
    assert_eq!(reopen_unrestricted["matches"], fresh_unrestricted["matches"]);
    let reopen_restricted = reopened
        .call_tool(
            "ket_search",
            &json!({ "query": "stream_target_", "limit": 10, "actorId": "reader" }),
        )
        .unwrap();
    assert_eq!(
        reopen_restricted["totalMatching"],
        fresh_restricted["totalMatching"]
    );
    assert_eq!(reopen_restricted["matches"], fresh_restricted["matches"]);
    drop(reopened);

    let mut raw = fs::read(&index_path).unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 0xff;
    fs::write(&index_path, &raw).unwrap();

    let mut rebuilt =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home)).unwrap();
    let rebuilt_all = rebuilt
        .call_tool(
            "ket_search",
            &json!({ "query": "stream_target_", "limit": 10 }),
        )
        .unwrap();
    assert_eq!(rebuilt_all["totalMatching"], json!(2400));
}
