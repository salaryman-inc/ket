//! Deterministic correctness, eviction, concurrency, invalidation, attribution, and
//! no-source-leakage tests for bounded evictable workspace caches (#349).

use ket_core::{
    ConfidentialityMode, VerificationResult, VerificationTimings, WorkspaceCacheBudgets,
};
use ket_crypto::{
    issue_signed_cert, sign_patch, ActorEncryptionKeyPair, ActorKeyPair,
};
use ket_daemon::workspace::ActorRole;
use ket_daemon::{init_ket_workspace_in, KetHttpDaemon, KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

const SENTINEL_SECRET_BODY: &str = "SENTINEL_NEVER_LOG_SOURCE_TOKEN_987654321";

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

fn create_packed_workspace_fixture(root: &Path, num_modules: usize, fns_per_mod: usize) {
    fs::create_dir_all(root.join("src")).unwrap();
    for m in 0..num_modules {
        let mut src = String::new();
        for f in 0..fns_per_mod {
            let marker = if m == 0 && f == 0 {
                SENTINEL_SECRET_BODY
            } else {
                "regular_payload_marker"
            };
            let _ = writeln!(
                src,
                "pub fn cache_fn_{m}_{f}(value: i64) -> i64 {{\n    let _tag = \"{marker}\";\n    value + {}\n}}",
                m * 100 + f
            );
        }
        if m == 0 {
            let _ = writeln!(
                src,
                "#[test]\nfn test_cache_fn_zero() {{\n    assert_eq!(cache_fn_0_0(1), 1);\n}}"
            );
        }
        fs::write(root.join(format!("src/mod_{m:03}.rs")), src).unwrap();
    }
}

fn http_mcp_call(
    client: &ureq::Agent,
    url: &str,
    auth: &str,
    session: &str,
    id: u64,
    name: &str,
    arguments: &Value,
) -> Value {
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
    serde_json::from_str(text).unwrap()
}

#[test]
fn baseline_vs_evictable_attribution_avoids_materialization_and_never_logs_source() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    create_packed_workspace_fixture(&root, 44, 50);

    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();
    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home)).unwrap();
    assert!(
        ws.repo.graph.is_file_backed(),
        "fixture must exceed PACK_OBJECT_THRESHOLD so file-backed graph is active"
    );

    let before_report = ws.memory_attribution();
    assert!(before_report.baseline.total_baseline_bytes > 0);
    assert!(before_report.baseline.graph_backing_directory_bytes > 0);

    let status = ws.call_tool("ket_status", &json!({})).unwrap();
    assert_eq!(status["ok"], true);
    assert!(status["nodeCount"].as_u64().unwrap() >= 2200);
    assert_eq!(
        ws.repo.graph.read_telemetry().full_materializations,
        0,
        "ket_status must stream metadata without triggering full body materialization"
    );

    let search = ws
        .call_tool(
            "ket_search",
            &json!({ "query": "cache_fn_0_0", "limit": 5, "file": "src/mod_000.rs" }),
        )
        .unwrap();
    assert_eq!(search["ok"], true);
    let sym = search["matches"][0]["symbol"].as_str().unwrap().to_owned();
    let read_plain = ws
        .call_tool("ket_read", &json!({ "symbol": sym, "includeContext": false }))
        .unwrap();
    assert_eq!(read_plain["ok"], true);
    let read_ctx = ws
        .call_tool("ket_read", &json!({ "symbol": sym, "includeContext": true }))
        .unwrap();
    assert_eq!(read_ctx["ok"], true);

    let metrics = ws.call_tool("ket_metrics", &json!({})).unwrap();
    assert_eq!(metrics["ok"], true);
    let attr = &metrics["memoryAttribution"];
    assert!(attr["baseline"]["totalBaselineBytes"].as_u64().unwrap() > 0);
    assert!(attr["totalCacheBudgetBytes"].as_u64().unwrap() > 0);
    let caches = attr["caches"].as_array().unwrap();
    let names: BTreeSet<&str> = caches
        .iter()
        .filter_map(|c| c["name"].as_str())
        .collect();
    for required in [
        "graph_nodes",
        "graph_kpack_blocks",
        "graph_meta_blocks",
        "graph_index_blocks",
        "search_doc_blocks",
        "search_trigram_blocks",
        "search_buckets",
        "witness_blocks",
        "frontier_snapshots",
        "pack_catalog",
    ] {
        assert!(names.contains(required), "missing cache metric {required}");
    }

    let serialized = serde_json::to_string(&metrics).unwrap();
    assert!(
        !serialized.contains(SENTINEL_SECRET_BODY),
        "cache telemetry must never log or expose source content"
    );
    assert!(
        !serialized.contains("cache_fn_0_0"),
        "cache telemetry must never leak symbol names"
    );
    let prom = ws.memory_attribution().render_prometheus();
    assert!(prom.contains("ket_workspace_baseline_bytes"));
    assert!(prom.contains("ket_cache_resident_bytes"));
    assert!(!prom.contains(SENTINEL_SECRET_BODY));
    assert!(!prom.contains("cache_fn_0_0"));
}

#[test]
fn deterministic_eviction_small_limits_pinned_readers_and_over_budget_conditions() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    create_packed_workspace_fixture(&root, 44, 50);

    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();
    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home)).unwrap();
    assert!(ws.repo.graph.is_file_backed());

    let tight = WorkspaceCacheBudgets {
        graph_node_bytes: 8192,
        graph_kpack_block_bytes: 4096,
        graph_meta_block_bytes: 4096,
        graph_index_bytes: 4096,
        search_doc_block_bytes: 4096,
        search_trigram_block_bytes: 4096,
        search_bucket_bytes: 2048,
        witness_block_bytes: 4096,
        witness_snapshot_bytes: 2048,
        frontier_snapshot_bytes: 2048,
        snapshot_view_bytes: 2048,
        pack_catalog_bytes: 2048,
        verification_cache_bytes: 64 * 1024,
    };
    ws.set_cache_budgets(tight);

    let mut symbols = Vec::new();
    for m in 0..20 {
        let q = format!("cache_fn_{m}_0");
        let res = ws
            .call_tool("ket_search", &json!({ "query": q, "limit": 5 }))
            .unwrap();
        assert_eq!(res["ok"], true);
        if let Some(sym) = res["matches"][0]["symbol"].as_str() {
            symbols.push(sym.to_owned());
        }
    }
    assert!(symbols.len() >= 10);

    let first_id = ws
        .call_tool("ket_read", &json!({ "symbol": symbols[0], "includeContext": false }))
        .unwrap()["nodeId"]
        .as_str()
        .unwrap()
        .to_owned();
    let pinned_node = ws
        .repo
        .graph
        .get_node_arc(&first_id)
        .expect("pinned node arc");

    for sym in &symbols {
        let r = ws
            .call_tool("ket_read", &json!({ "symbol": sym, "includeContext": false }))
            .unwrap();
        assert_eq!(r["ok"], true);
    }
    for sym in &symbols[..6] {
        let r = ws
            .call_tool("ket_read", &json!({ "symbol": sym, "includeContext": false }))
            .unwrap();
        assert_eq!(r["ok"], true);
    }

    let report_while_pinned = ws.memory_attribution();
    let node_cache_pinned = report_while_pinned
        .caches
        .iter()
        .find(|c| c.name == "graph_nodes")
        .unwrap();
    assert!(
        node_cache_pinned.evictions > 0,
        "expected deterministic LRU evictions under tight graph_node_bytes: {node_cache_pinned:?}"
    );
    assert!(
        node_cache_pinned.resident_bytes <= node_cache_pinned.budget_bytes,
        "resident bytes must stay within budget: {node_cache_pinned:?}"
    );
    assert!(
        node_cache_pinned.pinned_resident_bytes > 0 || node_cache_pinned.pinned_evicted_bytes > 0,
        "pinned reader must be accounted while Arc<SemanticNode> is held: {node_cache_pinned:?}"
    );
    assert!(
        report_while_pinned.total_over_budget_events > 0,
        "tight budgets should record oversized bypass / over-budget pressure events"
    );

    drop(pinned_node);
    let report_after_drop = ws.memory_attribution();
    let node_cache_after = report_after_drop
        .caches
        .iter()
        .find(|c| c.name == "graph_nodes")
        .unwrap();
    assert_eq!(
        node_cache_after.pinned_evicted_bytes, 0,
        "pinned-evicted bytes must clear once reader drops Arc"
    );
    assert!(!node_cache_after.is_over_budget);
    assert!(node_cache_after.resident_bytes <= node_cache_after.budget_bytes);

    ws.set_cache_budgets(WorkspaceCacheBudgets::from_total_memory_bytes(0));
    let zero_read = ws
        .call_tool("ket_read", &json!({ "symbol": symbols[0], "includeContext": true }))
        .unwrap();
    assert_eq!(zero_read["ok"], true);
    let zero_report = ws.memory_attribution();
    for c in &zero_report.caches {
        if c.name != "verification_cache" && c.name != "verified_certs" {
            assert_eq!(
                c.resident_bytes, 0,
                "zero-budget pass-through cache {} must hold zero resident bytes",
                c.name
            );
        }
    }
}

#[test]
fn never_evicts_authoritative_or_unsaved_state_and_reloads_evicted_history() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "pub fn alpha(x: i64) -> i64 { x + 1 }\npub fn beta(x: i64) -> i64 { x + 2 }\n",
    )
    .unwrap();

    let (_, _, signer) = init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();
    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home)).unwrap();
    attach_fast_verifier(&mut ws);

    let mut frontier_roots = Vec::new();
    frontier_roots.push(("F0".to_string(), ws.repo.graph.merkle_root_hex()));

    for step in 1..=6 {
        let base_f = ws.repo.frontier_id();
        let res = signed_land(
            &mut ws,
            json!({
                "actorId": "dev",
                "intent": format!("step {step}"),
                "baseFrontier": base_f,
                "symbol": "lib::alpha",
                "code": format!("pub fn alpha(x: i64) -> i64 {{ x + {} }}", step + 1),
            }),
            &signer,
        );
        assert_eq!(res["ok"], true, "land {step} failed: {res}");
        frontier_roots.push((
            ws.repo.frontier_id(),
            ws.repo.graph.merkle_root_hex(),
        ));
    }

    let pending_base = "F3".to_string();
    let edit = ws
        .call_tool(
            "ket_edit",
            &json!({
                "actorId": "dev",
                "intent": "unsaved pending edit",
                "baseFrontier": pending_base,
                "symbol": "lib::beta",
                "code": "pub fn beta(x: i64) -> i64 { x + 999 }",
                "prepareOnly": true,
            }),
        )
        .unwrap();
    assert_eq!(edit["ok"], true, "prepare edit failed: {edit}");
    let mut pending_patch: ket_core::CausalPatch =
        serde_json::from_value(edit["unsignedPatch"].clone()).unwrap();
    sign_patch(&mut pending_patch, &signer).unwrap();
    ws.repo.submit_patch(pending_patch);
    assert!(!ws.repo.pending_patches.is_empty());

    let mut tiny = WorkspaceCacheBudgets::from_total_memory_bytes(4096);
    tiny.frontier_snapshot_bytes = 1024;
    ws.set_cache_budgets(tiny);

    assert!(ws.repo.frontier_snapshots.contains_key("F0"));
    assert!(ws.repo.frontier_snapshots.contains_key(&ws.repo.frontier_id()));
    assert!(
        ws.repo.frontier_snapshots.contains_key(&pending_base),
        "frontier referenced by unsaved pending patch must never be evicted"
    );
    assert_eq!(
        ws.repo.pending_patches.len(),
        1,
        "unsaved pending patch must never be evicted"
    );
    assert!(
        !ws.repo.frontier_snapshots.contains_key("F2"),
        "persisted intermediate frontier F2 should be evicted under tiny budget"
    );

    let f2_diff = ws
        .call_tool(
            "ket_diff",
            &json!({ "fromFrontier": "F2", "toFrontier": "F6" }),
        )
        .unwrap();
    assert_eq!(f2_diff["ok"], true, "reloading evicted F2 via ket_diff failed: {f2_diff}");
    let changes = f2_diff["changes"].as_array().unwrap();
    assert!(
        changes.iter().any(|c| {
            c["beforeCode"]
                .as_str()
                .is_some_and(|s| s.contains("x + 3"))
                && c["afterCode"]
                    .as_str()
                    .is_some_and(|s| s.contains("x + 7"))
        }),
        "reloaded F2->F6 diff must match exact historical state: {f2_diff}"
    );
    let generous = WorkspaceCacheBudgets {
        frontier_snapshot_bytes: 8 * 1024 * 1024,
        ..Default::default()
    };
    ws.set_cache_budgets(generous);
    let reloaded_diff = ws
        .call_tool(
            "ket_diff",
            &json!({ "fromFrontier": "F2", "toFrontier": "F6" }),
        )
        .unwrap();
    assert_eq!(reloaded_diff["ok"], true);
    let f2_graph = ws.repo.graph_at_frontier("F2").unwrap();
    assert_eq!(f2_graph.merkle_root_hex(), frontier_roots[2].1);

    ws.invalidate_evictable_caches();
    assert!(ws.repo.frontier_snapshots.contains_key("F0"));
    assert!(ws.repo.frontier_snapshots.contains_key(&pending_base));
    assert_eq!(ws.repo.pending_patches.len(), 1);

    let report = ws.memory_attribution();
    let f_metrics = report
        .caches
        .iter()
        .find(|c| c.name == "frontier_snapshots")
        .unwrap();
    assert!(f_metrics.evictions >= 1, "expected frontier evictions: {f_metrics:?}");
    assert!(f_metrics.reloads >= 1, "expected frontier reloads: {f_metrics:?}");
    assert!(f_metrics.invalidations >= 1, "expected frontier invalidations: {f_metrics:?}");
    assert!(f_metrics.misses >= 1);
}

#[test]
fn invalidation_after_land_and_rights_changes_enforces_fresh_access_control() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/public_mod.rs"),
        "pub fn open_fn() -> i64 { 10 }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/secret_mod.rs"),
        "pub fn guarded_fn() -> i64 { 42 }\n",
    )
    .unwrap();

    let (_, _, admin_signer) = init_ket_workspace_in(&root, "admin", Some(&home)).unwrap();
    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home)).unwrap();
    attach_fast_verifier(&mut ws);

    let ca_keys = ActorKeyPair::generate("ca-root").unwrap();
    ws.add_trusted_ca(&ca_keys);
    let reader_keys = ActorKeyPair::generate("reader-agent").unwrap();
    ws.enroll_actor(&reader_keys, ActorRole::Agent).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cert = issue_signed_cert(
        &ca_keys,
        "cert-reader-1",
        &reader_keys.actor_id,
        &reader_keys.public_key_b64,
        now.saturating_sub(60),
        now + 3600,
        vec![],
    )
    .unwrap();

    let read_ok = ws
        .call_tool(
            "ket_read",
            &json!({
                "symbol": "secret_mod::guarded_fn",
                "actorId": "reader-agent",
                "cert": cert,
                "includeContext": false,
            }),
        )
        .unwrap();
    assert_eq!(read_ok["ok"], true, "initial authorized read failed: {read_ok}");
    assert!(ws.verified_cert_cache_len() >= 1);

    ws.update_policy("reader-agent", |pol, _| {
        pol.allowed_read_modules = vec!["public_mod".into()];
    })
    .unwrap();
    assert_eq!(
        ws.verified_cert_cache_len(),
        0,
        "policy change must invalidate verified cert cache"
    );

    let read_after_attenuation = ws
        .call_tool(
            "ket_read",
            &json!({
                "symbol": "secret_mod::guarded_fn",
                "actorId": "reader-agent",
                "cert": cert,
                "includeContext": false,
            }),
        )
        .unwrap();
    assert_eq!(
        read_after_attenuation["ok"], false,
        "attenuated actor must be denied immediately after policy update: {read_after_attenuation}"
    );

    ws.revoke_actor("reader-agent").unwrap();
    let read_after_revoke = ws
        .call_tool(
            "ket_read",
            &json!({
                "symbol": "public_mod::open_fn",
                "actorId": "reader-agent",
                "cert": cert,
                "includeContext": false,
            }),
        )
        .unwrap();
    assert_eq!(read_after_revoke["ok"], false);
    assert_eq!(read_after_revoke["reason"], "actor_revoked");

    let enc_key = ActorEncryptionKeyPair::generate_bound(&admin_signer).unwrap();
    ws.set_module_confidentiality(
        "restricted/payroll",
        "secret_mod",
        ConfidentialityMode::OpaqueScope,
        Some(&admin_signer),
        Some(&enc_key),
        None,
    )
    .unwrap();
    let search_after_conf = ws
        .call_tool("ket_search", &json!({ "query": "guarded_fn", "limit": 10 }))
        .unwrap();
    assert_eq!(search_after_conf["ok"], true);
    assert_eq!(
        search_after_conf["matches"].as_array().unwrap().len(),
        0,
        "opaque-scoped module must disappear from public search immediately after confidentiality change"
    );

    let writer_keys = ActorKeyPair::generate("public-writer").unwrap();
    ws.enroll_actor(&writer_keys, ActorRole::Agent).unwrap();
    let base_f = ws.repo.frontier_id();
    let landed = signed_land(
        &mut ws,
        json!({
            "actorId": "public-writer",
            "intent": "update open_fn after rights change",
            "baseFrontier": base_f,
            "symbol": "public_mod::open_fn",
            "code": "pub fn open_fn() -> i64 { 777 }",
        }),
        &writer_keys,
    );
    assert_eq!(landed["ok"], true);
    let read_landed = ws
        .call_tool(
            "ket_read",
            &json!({ "symbol": "public_mod::open_fn", "includeContext": false }),
        )
        .unwrap();
    assert!(read_landed["code"].as_str().unwrap().contains("777"));
}

#[test]
fn concurrent_http_requests_and_multi_workspace_churn_stay_bounded() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    create_packed_workspace_fixture(&root, 44, 50);

    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();
    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home)).unwrap();
    ws.set_cache_budgets(WorkspaceCacheBudgets::from_total_memory_bytes(256 * 1024));

    let daemon = KetHttpDaemon::start(Arc::new(Mutex::new(ws)), 0).unwrap();
    let mcp_url = format!("{}/mcp", daemon.addr);
    let metrics_url = format!("{}/api/metrics", daemon.addr);
    let auth = format!("Bearer {}", daemon.token());

    let init_client = ureq::Agent::new_with_defaults();
    let init_resp = init_client
        .post(&mcp_url)
        .header("Authorization", &auth)
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "cache-concurrency-test", "version": "1.0" }
            }
        }))
        .unwrap();
    assert_eq!(init_resp.status(), 200);
    let session_id = init_resp
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let threads = 6usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::new();
    for tid in 0..threads {
        let b = Arc::clone(&barrier);
        let url = mcp_url.clone();
        let murl = metrics_url.clone();
        let auth_hdr = auth.clone();
        let sess = session_id.clone();
        handles.push(thread::spawn(move || {
            let client = ureq::Agent::new_with_defaults();
            b.wait();
            for step in 0..6 {
                let mod_idx = (tid * 5 + step) % 40;
                let q = format!("cache_fn_{mod_idx}_0");
                let s = http_mcp_call(
                    &client,
                    &url,
                    &auth_hdr,
                    &sess,
                    (tid * 100 + step * 3 + 1) as u64,
                    "ket_search",
                    &json!({ "query": q, "limit": 5 }),
                );
                assert_eq!(s["ok"], true);
                let sym = s["matches"][0]["symbol"].as_str().unwrap();
                let r = http_mcp_call(
                    &client,
                    &url,
                    &auth_hdr,
                    &sess,
                    (tid * 100 + step * 3 + 2) as u64,
                    "ket_read",
                    &json!({ "symbol": sym, "includeContext": step % 2 == 0 }),
                );
                assert_eq!(r["ok"], true);
            }
            let mresp = client
                .get(&murl)
                .header("Authorization", &auth_hdr)
                .call()
                .unwrap();
            assert_eq!(mresp.status(), 200);
            let mjson: Value = mresp.into_body().read_json().unwrap();
            assert_eq!(mjson["ok"], true);
            assert!(
                !serde_json::to_string(&mjson)
                    .unwrap()
                    .contains(SENTINEL_SECRET_BODY)
            );
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let prom_resp = init_client
        .get(&format!("{metrics_url}?format=prometheus"))
        .header("Authorization", &auth)
        .call()
        .unwrap();
    assert_eq!(prom_resp.status(), 200);
    let prom_text = prom_resp.into_body().read_to_string().unwrap();
    assert!(prom_text.contains("ket_cache_resident_bytes"));
    assert!(prom_text.contains("ket_workspace_baseline_bytes"));
    assert!(!prom_text.contains(SENTINEL_SECRET_BODY));

    let final_resp = init_client
        .get(&metrics_url)
        .header("Authorization", &auth)
        .call()
        .unwrap();
    let final_json: Value = final_resp.into_body().read_json().unwrap();
    let attr = &final_json["memoryAttribution"];
    let caches = attr["caches"].as_array().unwrap();
    for c in caches {
        let name = c["name"].as_str().unwrap();
        if name != "verification_cache" && name != "verified_certs" {
            let resident = c["residentBytes"].as_u64().unwrap();
            let budget = c["budgetBytes"].as_u64().unwrap();
            assert!(
                resident <= budget,
                "cache {name} exceeded budget after concurrent requests: resident={resident} budget={budget}"
            );
        }
    }
}
