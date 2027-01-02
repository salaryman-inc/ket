//! Deterministic PR CI tests for Issue #381: shared workspace cache capacity borrowing,
//! locked 48/80/128 MiB host defaults, explicit hard limits, zero-cache mode, pinned readers,
//! in-flight reservations & backpressure, dirty authoritative state safety, concurrent readers
//! and writers, phase changes, oversized entries, and multi-workspace churn under `#412`.

use ket_core::{
    CacheHardLimits, CacheSlotId, ResolvedWorkspaceCacheConfig, VerificationResult,
    VerificationTimings, WorkspaceCacheBudgets, WorkspaceCacheMode,
    LOCKED_WORKSPACE_CACHE_BUDGET_16GIB_BYTES, LOCKED_WORKSPACE_CACHE_BUDGET_32PLUS_GIB_BYTES,
    LOCKED_WORKSPACE_CACHE_BUDGET_8GIB_BYTES,
};
use ket_crypto::{sign_patch, ActorKeyPair};
use ket_daemon::{init_ket_workspace_in, KetHttpDaemon, KetWorkspaceServer, McpProfile};
use ket_workspace_host::{
    AggregateBudgetConfig, CanonicalStoreId, DisposableRegistry, HostEvictionPolicy, LeaseKind,
    LocalOpenOptions, LocalWorkspaceHost,
};
use serde_json::{json, Value};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

const SENTINEL_SECRET: &str = "SENTINEL_381_NEVER_LOG_PAYLOAD_TOKEN";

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

fn create_packed_workspace(root: &Path, tag: &str, num_modules: usize, fns_per_mod: usize) {
    fs::create_dir_all(root.join("src")).unwrap();
    for m in 0..num_modules {
        let mut src = String::new();
        for f in 0..fns_per_mod {
            let marker = if m == 0 && f == 0 {
                SENTINEL_SECRET
            } else {
                tag
            };
            let _ = writeln!(
                src,
                "pub fn {tag}_fn_{m}_{f}(value: i64) -> i64 {{\n    let _m = \"{marker}_{m}_{f}\";\n    value + {}\n}}",
                m * 100 + f
            );
        }
        if m == 0 {
            let _ = writeln!(
                src,
                "#[test]\nfn test_{tag}_zero() {{\n    assert_eq!({tag}_fn_0_0(1), 1);\n}}"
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

fn assert_pool_conservation_and_bounds(report: &ket_core::WorkspaceMemoryReport) {
    let slot_budget_sum: u64 = report
        .caches
        .iter()
        .filter(|c| CacheSlotId::from_name(&c.name).is_some())
        .map(|c| c.budget_bytes)
        .sum();
    assert_eq!(
        slot_budget_sum, report.cache_pool.effective_budget_bytes,
        "12 in-memory cache effective budgets must conserve exact pool budget: {report:?}"
    );
    let slot_resident_sum: u64 = report
        .caches
        .iter()
        .filter(|c| CacheSlotId::from_name(&c.name).is_some())
        .map(|c| c.resident_bytes)
        .sum();
    assert!(
        slot_resident_sum <= report.cache_pool.effective_budget_bytes,
        "aggregate in-memory resident bytes ({slot_resident_sum}) must stay <= effective pool budget ({})",
        report.cache_pool.effective_budget_bytes
    );
}

#[test]
fn locked_defaults_and_static_vs_adaptive_borrowing_reduce_reloads_with_parity() {
    let gib = 1024_u64 * 1024 * 1024;
    assert_eq!(
        WorkspaceCacheBudgets::for_host_ram_bytes(8 * gib).total_memory_budget_bytes(),
        LOCKED_WORKSPACE_CACHE_BUDGET_8GIB_BYTES
    );
    assert_eq!(
        WorkspaceCacheBudgets::for_host_ram_bytes(16 * gib).total_memory_budget_bytes(),
        LOCKED_WORKSPACE_CACHE_BUDGET_16GIB_BYTES
    );
    assert_eq!(
        WorkspaceCacheBudgets::for_host_ram_bytes(32 * gib).total_memory_budget_bytes(),
        LOCKED_WORKSPACE_CACHE_BUDGET_32PLUS_GIB_BYTES
    );

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let home = tmp.path().join("home");
    create_packed_workspace(&root, "alpha", 48, 50);
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    for budget_opt in [
        Some(4 * 1024 * 1024),
        Some(16 * 1024 * 1024),
        Some(64 * 1024 * 1024),
        None,
    ] {
        let budgets = budget_opt.map_or_else(
            WorkspaceCacheBudgets::default,
            WorkspaceCacheBudgets::from_total_memory_bytes,
        );
        let mut ws_static =
            KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
                .unwrap();
        ws_static.set_cache_policy(ResolvedWorkspaceCacheConfig {
            budgets,
            hard_limits: CacheHardLimits::none(),
            mode: WorkspaceCacheMode::Static,
        });
        let mut ws_adaptive =
            KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
                .unwrap();
        ws_adaptive.set_cache_policy(ResolvedWorkspaceCacheConfig {
            budgets,
            hard_limits: CacheHardLimits::none(),
            mode: WorkspaceCacheMode::Adaptive,
        });

        let r_static = ws_static
            .call_tool(
                "ket_search",
                &json!({ "query": "alpha_fn", "file": "src/mod_000.rs", "limit": 5 }),
            )
            .unwrap();
        let r_adaptive = ws_adaptive
            .call_tool(
                "ket_search",
                &json!({ "query": "alpha_fn", "file": "src/mod_000.rs", "limit": 5 }),
            )
            .unwrap();
        assert_eq!(r_static["totalMatching"], r_adaptive["totalMatching"]);
        assert_eq!(r_static["matches"], r_adaptive["matches"]);

        assert_pool_conservation_and_bounds(&ws_static.memory_attribution());
        assert_pool_conservation_and_bounds(&ws_adaptive.memory_attribution());
    }

    let skewed_budget = WorkspaceCacheBudgets::from_total_memory_bytes(4 * 1024 * 1024);
    let mut ws_static =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
            .unwrap();
    ws_static.set_cache_policy(ResolvedWorkspaceCacheConfig {
        budgets: skewed_budget,
        hard_limits: CacheHardLimits::none(),
        mode: WorkspaceCacheMode::Static,
    });
    let mut ws_adaptive =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home)).unwrap();
    ws_adaptive.set_cache_policy(ResolvedWorkspaceCacheConfig {
        budgets: skewed_budget,
        hard_limits: CacheHardLimits::none(),
        mode: WorkspaceCacheMode::Adaptive,
    });

    let mut symbols = Vec::new();
    for m in 0..40 {
        for f in 0..4 {
            symbols.push(format!("mod_{m:03}::alpha_fn_{m}_{f}"));
        }
    }
    for _round in 0..3 {
        for sym in &symbols {
            let rs = ws_static
                .call_tool("ket_read", &json!({ "symbol": sym, "includeContext": false }))
                .unwrap();
            let ra = ws_adaptive
                .call_tool("ket_read", &json!({ "symbol": sym, "includeContext": false }))
                .unwrap();
            assert_eq!(rs["ok"], true);
            assert_eq!(ra["ok"], true);
            assert_eq!(rs["code"], ra["code"], "static/adaptive parity mismatch for {sym}");
        }
    }

    let static_report = ws_static.memory_attribution();
    let adaptive_report = ws_adaptive.memory_attribution();
    assert_pool_conservation_and_bounds(&static_report);
    assert_pool_conservation_and_bounds(&adaptive_report);

    let static_meta = static_report
        .caches
        .iter()
        .find(|c| c.name == "graph_meta_blocks")
        .unwrap();
    let adaptive_meta = adaptive_report
        .caches
        .iter()
        .find(|c| c.name == "graph_meta_blocks")
        .unwrap();
    let static_nodes = static_report
        .caches
        .iter()
        .find(|c| c.name == "graph_nodes")
        .unwrap();
    let adaptive_nodes = adaptive_report
        .caches
        .iter()
        .find(|c| c.name == "graph_nodes")
        .unwrap();
    assert!(
        adaptive_report.cache_pool.total_borrowed_bytes > 0
            && adaptive_report.cache_pool.total_borrow_grants > 0,
        "adaptive pool must borrow unused capacity for hot caches: {:?}",
        adaptive_report.cache_pool
    );
    assert!(
        adaptive_meta.reloads < static_meta.reloads,
        "adaptive graph_meta_blocks reloads ({}) should be strictly lower than static ({})",
        adaptive_meta.reloads,
        static_meta.reloads
    );
    assert!(
        adaptive_nodes.reloads <= static_nodes.reloads,
        "adaptive graph_nodes reloads ({}) should not regress vs static ({})",
        adaptive_nodes.reloads,
        static_nodes.reloads
    );
    assert!(
        adaptive_report.total_reloads < static_report.total_reloads,
        "adaptive total reloads ({}) should be strictly lower than static ({})",
        adaptive_report.total_reloads,
        static_report.total_reloads
    );
}

#[test]
fn explicit_hard_limits_and_zero_cache_mode_enforced_under_adaptive_borrowing() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let home = tmp.path().join("home");
    create_packed_workspace(&root, "beta", 44, 50);
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home)).unwrap();
    let budgets = WorkspaceCacheBudgets::from_total_memory_bytes(4 * 1024 * 1024);
    let hard_limits = CacheHardLimits::none()
        .with_limit(CacheSlotId::GraphNodes, 0)
        .with_limit(CacheSlotId::SearchBuckets, 24 * 1024);
    ws.set_cache_policy(ResolvedWorkspaceCacheConfig {
        budgets,
        hard_limits,
        mode: WorkspaceCacheMode::Adaptive,
    });

    for m in 0..16 {
        let f = format!("src/mod_{m:03}.rs");
        let sr = ws
            .call_tool("ket_search", &json!({ "query": "beta_fn", "file": f, "limit": 5 }))
            .unwrap();
        assert_eq!(sr["ok"], true);
        let sym = format!("mod_{m:03}::beta_fn_{m}_0");
        let rr = ws
            .call_tool("ket_read", &json!({ "symbol": sym, "includeContext": false }))
            .unwrap();
        assert_eq!(rr["ok"], true);
        assert!(rr["code"].as_str().unwrap().contains(&format!("beta_fn_{m}_0")));
    }

    let report = ws.memory_attribution();
    assert_pool_conservation_and_bounds(&report);
    let nodes = report
        .caches
        .iter()
        .find(|c| c.name == "graph_nodes")
        .unwrap();
    assert_eq!(nodes.hard_limit_bytes, Some(0));
    assert_eq!(nodes.budget_bytes, 0);
    assert_eq!(nodes.resident_bytes, 0);
    assert!(nodes.oversized_bypasses > 0);

    let buckets = report
        .caches
        .iter()
        .find(|c| c.name == "search_buckets")
        .unwrap();
    assert_eq!(buckets.hard_limit_bytes, Some(24 * 1024));
    assert!(buckets.budget_bytes <= 24 * 1024);
    assert!(buckets.resident_bytes <= 24 * 1024);
    assert_eq!(buckets.borrowed_bytes, 0);

    ws.set_cache_budgets(WorkspaceCacheBudgets::from_total_memory_bytes(0));
    let zero_read = ws
        .call_tool(
            "ket_read",
            &json!({ "symbol": "mod_000::beta_fn_0_0", "includeContext": true }),
        )
        .unwrap();
    assert_eq!(zero_read["ok"], true);
    let zero_report = ws.memory_attribution();
    assert_eq!(zero_report.cache_pool.effective_budget_bytes, 0);
    assert_eq!(zero_report.cache_pool.total_resident_bytes, 0);
    for c in &zero_report.caches {
        if CacheSlotId::from_name(&c.name).is_some() {
            assert_eq!(c.resident_bytes, 0, "zero-cache {} must stay empty", c.name);
        }
    }
}

#[test]
fn phase_change_pinned_readers_and_in_flight_backpressure_stay_bounded() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let home = tmp.path().join("home");
    create_packed_workspace(&root, "gamma", 44, 50);
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home)).unwrap();
    let pool_bytes = 384 * 1024;
    ws.set_cache_policy(ResolvedWorkspaceCacheConfig {
        budgets: WorkspaceCacheBudgets::from_total_memory_bytes(pool_bytes),
        hard_limits: CacheHardLimits::none(),
        mode: WorkspaceCacheMode::Adaptive,
    });
    let pool = ws.cache_pool();
    pool.set_backpressure_wait(Duration::from_millis(2));

    for m in 0..40 {
        let q = format!("gamma_fn_{m}_");
        let sr = ws
            .call_tool("ket_search", &json!({ "query": q, "limit": 5 }))
            .unwrap();
        assert_eq!(sr["ok"], true);
    }

    let first_id = ws
        .call_tool(
            "ket_read",
            &json!({ "symbol": "mod_000::gamma_fn_0_0", "includeContext": false }),
        )
        .unwrap()["nodeId"]
        .as_str()
        .unwrap()
        .to_owned();
    let pinned_arc = ws
        .repo
        .graph
        .get_node_arc(&first_id)
        .expect("pinned node arc");

    let held_reservation =
        pool.reserve_in_flight(CacheSlotId::GraphMetaBlocks, pool_bytes - 32 * 1024);
    assert!(!held_reservation.should_bypass_admission());
    assert!(pool.summary().total_in_flight_reserved_bytes >= (pool_bytes - 32 * 1024) as u64);

    let read_under_pressure = ws
        .call_tool(
            "ket_read",
            &json!({ "symbol": "mod_005::gamma_fn_5_0", "includeContext": false }),
        )
        .unwrap();
    assert_eq!(read_under_pressure["ok"], true);
    assert!(read_under_pressure["code"]
        .as_str()
        .unwrap()
        .contains("gamma_fn_5_0"));

    let mid_report = ws.memory_attribution();
    assert!(
        mid_report.total_backpressure_events > 0 || mid_report.total_pressure_bypasses > 0,
        "saturated in-flight reservation must record backpressure or pressure bypass: {mid_report:?}"
    );
    assert!(mid_report.total_cache_pinned_bytes > 0);

    drop(held_reservation);
    drop(pinned_arc);

    for _round in 0..2 {
        for m in 0..35 {
            let sym = format!("mod_{m:03}::gamma_fn_{m}_0");
            let rr = ws
                .call_tool("ket_read", &json!({ "symbol": sym, "includeContext": false }))
                .unwrap();
            assert_eq!(rr["ok"], true);
        }
    }

    let final_report = ws.memory_attribution();
    assert_pool_conservation_and_bounds(&final_report);
    assert_eq!(final_report.total_in_flight_reserved_bytes, 0);
    assert_eq!(final_report.cache_pool.total_in_flight_reserved_bytes, 0);

    let prom = final_report.render_prometheus();
    assert!(prom.contains("ket_cache_reload_us_total"));
    assert!(prom.contains("ket_cache_bypasses_total"));
    assert!(prom.contains("ket_cache_borrowed_bytes"));
    assert!(prom.contains("ket_cache_pressure_score"));
    assert!(prom.contains("ket_workspace_cache_pool_budget_bytes"));
    assert!(!prom.contains(SENTINEL_SECRET));
    let json_str = serde_json::to_string(&final_report).unwrap();
    assert!(!json_str.contains(SENTINEL_SECRET));
}

#[test]
fn dirty_authoritative_state_is_preserved_under_borrowing_and_aggregate_reclaim() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let home = tmp.path().join("home");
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

    let mut roots = vec![("F0".to_owned(), ws.repo.graph.merkle_root_hex())];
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
        roots.push((ws.repo.frontier_id(), ws.repo.graph.merkle_root_hex()));
    }

    let edit = ws
        .call_tool(
            "ket_edit",
            &json!({
                "actorId": "dev",
                "intent": "unsaved dirty patch",
                "baseFrontier": "F3",
                "symbol": "lib::beta",
                "code": "pub fn beta(x: i64) -> i64 { x + 777 }",
                "prepareOnly": true,
            }),
        )
        .unwrap();
    assert_eq!(edit["ok"], true);
    let mut pending: ket_core::CausalPatch =
        serde_json::from_value(edit["unsignedPatch"].clone()).unwrap();
    sign_patch(&mut pending, &signer).unwrap();
    ws.repo.submit_patch(pending);

    let pool = ws.cache_pool();
    let _ = pool.set_external_cap_bytes(Some(4 * 1024));
    let _ = pool.reclaim_bytes(usize::MAX);
    ws.set_cache_budgets(WorkspaceCacheBudgets::from_total_memory_bytes(4 * 1024));

    assert!(ws.repo.frontier_snapshots.contains_key("F0"));
    assert!(ws.repo.frontier_snapshots.contains_key(&ws.repo.frontier_id()));
    assert!(ws.repo.frontier_snapshots.contains_key("F3"));
    assert_eq!(ws.repo.pending_patches.len(), 1);

    let _ = pool.set_external_cap_bytes(None);
    ws.set_cache_budgets(WorkspaceCacheBudgets::default());
    let diff = ws
        .call_tool(
            "ket_diff",
            &json!({ "fromFrontier": "F2", "toFrontier": "F6" }),
        )
        .unwrap();
    assert_eq!(diff["ok"], true, "evicted persisted history must reload cleanly: {diff}");
    assert_eq!(
        ws.repo.graph_at_frontier("F2").unwrap().merkle_root_hex(),
        roots[2].1
    );
}

#[test]
fn concurrent_readers_and_writers_have_no_starvation_deadlock_or_stale_results() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let home = tmp.path().join("home");
    create_packed_workspace(&root, "delta", 44, 50);

    let (_, _, signer) = init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();
    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home)).unwrap();
    attach_fast_verifier(&mut ws);
    ws.set_cache_policy(ResolvedWorkspaceCacheConfig {
        budgets: WorkspaceCacheBudgets::from_total_memory_bytes(256 * 1024),
        hard_limits: CacheHardLimits::none(),
        mode: WorkspaceCacheMode::Adaptive,
    });

    let ws_arc = Arc::new(Mutex::new(ws));
    let mut daemon = KetHttpDaemon::start(Arc::clone(&ws_arc), 0).unwrap();
    let url = format!("{}/mcp", daemon.addr);
    let auth = format!("Bearer {}", daemon.token());

    let client = ureq::Agent::new_with_defaults();
    let init = client
        .post(&url)
        .header("Authorization", &auth)
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "test-381", "version": "1.0" }
            }
        }))
        .unwrap();
    let session = init
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let barrier = Arc::new(Barrier::new(5));
    let writer_done = Arc::new(AtomicBool::new(false));
    let reader_ops = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();

    for tid in 0..4usize {
        let start_barrier = Arc::clone(&barrier);
        let endpoint_url = url.clone();
        let auth_header = auth.clone();
        let session_id = session.clone();
        let ops = Arc::clone(&reader_ops);
        handles.push(thread::spawn(move || {
            let agent = ureq::Agent::new_with_defaults();
            start_barrier.wait();
            for step in 0..20usize {
                let mod_idx = (tid * 7 + step) % 30;
                let sr = http_mcp_call(
                    &agent,
                    &endpoint_url,
                    &auth_header,
                    &session_id,
                    (tid * 1000 + step * 2 + 10) as u64,
                    "ket_search",
                    &json!({ "query": format!("delta_fn_{mod_idx}_"), "limit": 5 }),
                );
                assert_eq!(sr["ok"], true);
                let rr = http_mcp_call(
                    &agent,
                    &endpoint_url,
                    &auth_header,
                    &session_id,
                    (tid * 1000 + step * 2 + 11) as u64,
                    "ket_read",
                    &json!({ "symbol": format!("mod_{mod_idx:03}::delta_fn_{mod_idx}_0"), "includeContext": false }),
                );
                assert_eq!(rr["ok"], true);
                ops.fetch_add(2, Ordering::Relaxed);
            }
        }));
    }

    {
        let b = Arc::clone(&barrier);
        let u = url.clone();
        let a = auth.clone();
        let s = session.clone();
        let done = Arc::clone(&writer_done);
        handles.push(thread::spawn(move || {
            let agent = ureq::Agent::new_with_defaults();
            b.wait();
            for step in 1..=3usize {
                let status = http_mcp_call(&agent, &u, &a, &s, 9000 + step as u64, "ket_status", &json!({}));
                let base_f = status["frontier"].as_str().unwrap().to_owned();
                let new_code = format!(
                    "pub fn delta_fn_0_1(value: i64) -> i64 {{\n    let _m = \"updated_v{step}\";\n    value + {}\n}}",
                    1000 + step
                );
                let prep = http_mcp_call(
                    &agent,
                    &u,
                    &a,
                    &s,
                    9100 + step as u64,
                    "ket_land",
                    &json!({
                        "actorId": "dev",
                        "intent": format!("concurrent update {step}"),
                        "baseFrontier": base_f,
                        "symbol": "mod_000::delta_fn_0_1",
                        "code": new_code,
                        "prepareOnly": true,
                    }),
                );
                assert_eq!(prep["ok"], true, "prepare {step} failed: {prep}");
                let mut patch: ket_core::CausalPatch =
                    serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
                let sig = sign_patch(&mut patch, &signer).unwrap();
                let committed = http_mcp_call(
                    &agent,
                    &u,
                    &a,
                    &s,
                    9200 + step as u64,
                    "ket_land",
                    &json!({
                        "actorId": "dev",
                        "intent": format!("concurrent update {step}"),
                        "baseFrontier": base_f,
                        "symbol": "mod_000::delta_fn_0_1",
                        "code": new_code,
                        "prepareOnly": false,
                        "clientSignature": sig,
                    }),
                );
                assert_eq!(committed["ok"], true, "commit {step} failed: {committed}");
            }
            done.store(true, Ordering::SeqCst);
        }));
    }

    for h in handles {
        h.join().expect("reader/writer thread must not panic or deadlock");
    }
    assert!(writer_done.load(Ordering::SeqCst));
    assert_eq!(reader_ops.load(Ordering::Relaxed), 4 * 20 * 2);

    let fresh_read = http_mcp_call(
        &client,
        &url,
        &auth,
        &session,
        9999,
        "ket_read",
        &json!({ "symbol": "mod_000::delta_fn_0_1", "includeContext": false }),
    );
    assert_eq!(fresh_read["ok"], true);
    assert!(
        fresh_read["code"].as_str().unwrap().contains("updated_v3"),
        "post-commit read must never return stale cached body: {fresh_read}"
    );

    let metrics_resp = client
        .get(&format!("{}/api/metrics", daemon.addr))
        .header("Authorization", &auth)
        .call()
        .unwrap();
    let metrics_json: Value = metrics_resp.into_body().read_json().unwrap();
    let attr = &metrics_json["memoryAttribution"];
    assert_eq!(attr["cachePool"]["mode"], "adaptive");
    assert!(
        attr["cachePool"]["totalResidentBytes"].as_u64().unwrap()
            <= attr["cachePool"]["effectiveBudgetBytes"].as_u64().unwrap()
    );
    assert!(!serde_json::to_string(&metrics_json)
        .unwrap()
        .contains(SENTINEL_SECRET));

    daemon.stop();
}

#[test]
fn multi_workspace_pooled_churn_respects_aggregate_cap_and_isolates_pools() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let mut store_ids = Vec::new();
    for idx in 0..4usize {
        let root = tmp.path().join(format!("ws_{idx}"));
        create_packed_workspace(&root, &format!("repo{idx}"), 44, 50);
        init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();
        store_ids.push(CanonicalStoreId::local(fs::canonicalize(&root).unwrap()));
    }

    let aggregate_cap = 2 * 1024 * 1024u64;
    let agg_cfg = AggregateBudgetConfig::custom(
        aggregate_cap,
        16 * 1024 * 1024,
        32 * 1024 * 1024,
    );
    let policy = HostEvictionPolicy {
        max_total_attributed_bytes: Some(aggregate_cap),
        ..HostEvictionPolicy::default()
    };

    let host = LocalWorkspaceHost::with_clock_and_budget(
        policy,
        Arc::new(ket_daemon::server::SystemClock::new()),
        DisposableRegistry::in_memory(),
        agg_cfg,
    );

    let per_ws_budget = WorkspaceCacheBudgets::from_total_memory_bytes(4 * 1024 * 1024);
    let open_opts = LocalOpenOptions {
        profile: McpProfile::Full,
        key_home_override: Some(home),
        cache_budgets: Some(per_ws_budget),
        cache_mode: Some(WorkspaceCacheMode::Adaptive),
        ..LocalOpenOptions::default()
    };

    let mut active_leases = Vec::new();
    for (idx, id) in store_ids.iter().enumerate() {
        let lease = host
            .acquire_lease(id, &open_opts, LeaseKind::ReadSession, format!("churn-{idx}"))
            .unwrap();
        active_leases.push(lease);
    }

    let mut pool_ptrs = Vec::new();
    let mut sum_effective_budgets = 0usize;
    for (idx, lease) in active_leases.iter().enumerate() {
        let pool = lease.runtime().cache_pool();
        let ptr = Arc::as_ptr(&pool) as usize;
        assert!(
            !pool_ptrs.contains(&ptr),
            "every workspace must own an isolated WorkspaceCachePool"
        );
        pool_ptrs.push(ptr);
        let eff = pool.effective_budget_bytes();
        let cfg = pool.configured_budget_bytes();
        assert!(eff <= cfg, "effective budget ({eff}) must stay <= #377 per-workspace configured ({cfg})");
        sum_effective_budgets = sum_effective_budgets.saturating_add(eff);

        let tag = format!("repo{idx}");
        let res = lease
            .runtime()
            .with_workspace(|ws| {
                ws.call_tool(
                    "ket_search",
                    &json!({ "query": format!("{tag}_fn_0_0"), "limit": 5 }),
                )
            })
            .unwrap();
        assert_eq!(res["ok"], true);
        let first_sym = res["matches"][0]["symbol"].as_str().unwrap();
        assert!(
            first_sym.contains(&tag),
            "workspace {idx} must only see its own isolated symbols, got {first_sym}"
        );
        for other in 0..4usize {
            if other != idx {
                assert!(!first_sym.contains(&format!("repo{other}")));
            }
        }
    }

    assert!(
        (sum_effective_budgets as u64) <= aggregate_cap,
        "sum of per-workspace effective budgets ({sum_effective_budgets}) must never multiply past aggregate cap ({aggregate_cap})"
    );

    let reclaim = host.reclaim_pressure(Some(&store_ids[0]), 256 * 1024);
    assert!(
        reclaim.evicted_stores.is_empty(),
        "leased workspaces must not be unloaded during pressure reclamation"
    );

    let initial_eff_ws0 = active_leases[0].runtime().cache_pool().effective_budget_bytes();
    let l3 = active_leases.pop().unwrap();
    let l2 = active_leases.pop().unwrap();
    drop(l3);
    drop(l2);
    host.try_unload(&store_ids[3]).unwrap();
    host.try_unload(&store_ids[2]).unwrap();

    let expanded_eff = active_leases[0].runtime().cache_pool().effective_budget_bytes();
    assert!(
        expanded_eff > initial_eff_ws0,
        "remaining active workspace should regain effective capacity after sibling unload ({expanded_eff} vs initial {initial_eff_ws0})"
    );
    assert!(
        (expanded_eff as u64) <= aggregate_cap / 2,
        "expanded effective budget ({expanded_eff}) must stay within baseline-adjusted aggregate share ({})",
        aggregate_cap / 2
    );
    assert!(expanded_eff <= per_ws_budget.total_memory_budget_bytes());
}
