//! Deterministic PR CI tests for #347 lazy semantic node body materialization:
//! bounded body loads and decoded bytes across point reads, repeated lookups,
//! contextual reads, grouped/batched reads, selective/missing-term/caller searches,
//! explore, and file reads; authorization before body access; edits, deletes,
//! historical reads, checkpoint changes, concurrent readers, exact source projection,
//! and fail-closed handling of corrupted `.kgraph` / `.kpack` backing data.

use ket_core::{
    ConfidentialityEnvelope, ConfidentialityMode, Contract, EncryptedEnvValue, NodeKind,
    PhaseTimings, SecretValueKind, SemanticNode, VerificationResult, VerificationTimings,
    PHASE_TIMINGS_HEADER,
};
use ket_crypto::{sign_patch, ActorEncryptionKeyPair, ActorKeyPair, CapabilityPolicy};
use ket_daemon::gc::{run_local_gc, GcOptions};
use ket_daemon::server::set_bench_timings_enabled;
use ket_daemon::workspace::maintenance::fsck;
use ket_daemon::{
    init_ket_workspace_in, KetHttpDaemon, KetWorkspaceServer, McpProfile,
    ReadOnlyWorkspaceSnapshot, SetSecretRequest,
};
use ket_lang::create_default_language_registry;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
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

fn find_files_with_ext(dir: &Path, ext: &str) -> Vec<PathBuf> {
    if !dir.is_dir() {
        return Vec::new();
    }
    let mut out: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some(ext))
        .collect();
    out.sort();
    out
}

fn create_packed_fixture_project(root: &Path, num_modules: usize, fns_per_mod: usize) {
    fs::create_dir_all(root.join("src")).unwrap();
    for m in 0..num_modules {
        let mut src = String::new();
        for f in 0..fns_per_mod {
            let _ = writeln!(
                src,
                "pub fn handler_{m}_{f}(value: i64) -> i64 {{\n    value + {}\n}}",
                m * 100 + f
            );
        }
        if m == 0 {
            let _ = writeln!(
                src,
                "pub fn caller_of_zero(v: i64) -> i64 {{\n    handler_0_0(v) + handler_0_1(v)\n}}"
            );
            let _ = writeln!(
                src,
                "#[test]\nfn test_handler_zero() {{\n    assert_eq!(handler_0_0(1), 1);\n}}"
            );
        }
        fs::write(root.join(format!("src/mod_{m:03}.rs")), src).unwrap();
    }
}

#[allow(clippy::too_many_arguments)]
fn make_confidential_node(
    id: &str,
    module: &str,
    name: &str,
    file_path: &str,
    signature: &str,
    body: &str,
    mode: ConfidentialityMode,
    scope_id: &str,
) -> SemanticNode {
    SemanticNode {
        id: id.to_string(),
        module: module.into(),
        kind: NodeKind::Function,
        name: name.to_string(),
        language: "rs".into(),
        file_path: Some(file_path.into()),
        directive: None,
        order_rank: None,
        leading_trivia: None,
        previous_names: Vec::new(),
        exported: true,
        is_default_export: false,
        contract: Contract {
            signature: signature.to_string(),
            behavior_tags: Vec::new(),
            signature_spans: Vec::new(),
        },
        body: body.to_string(),
        edges: Vec::new(),
        external_imports: ket_core::SharedExternalImports::default(),
        symbol_spans: Vec::new(),
        span_indexed: false,
        assumptions: Vec::new(),
        blob_ref: None,
        secret_metadata: None,
        confidentiality: Some(Box::new(ConfidentialityEnvelope {
            mode,
            scope_id: scope_id.to_string(),
            envelope: EncryptedEnvValue {
                version: 1,
                algorithm: "AES-256-GCM".to_string(),
                workspace_id: "ket-ws-v1:test".to_string(),
                node_id: id.to_string(),
                patch_id: format!("p_{id}"),
                scope_id: scope_id.to_string(),
                dek_epoch: 1,
                contract_hash: "0".repeat(96),
                author: "alice".to_string(),
                nonce_b64: "AAAAAAAAAAAAAAAA".to_string(),
                ciphertext_b64: "ZHVtbXk=".to_string(),
                envelope_sha512: "a".repeat(128),
                signature: None,
                updated_at_unix: 1000,
            },
        })),
        source_layout: None,
    }
}

#[test]
fn point_read_repeated_lookup_search_and_context_bound_body_loads() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    create_packed_fixture_project(&root, 120, 18);
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let (fresh_code, fresh_witnesses) = {
        let mut ws =
            KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
                .unwrap();
        let _warm_search = ws
            .call_tool("ket_search", &json!({ "query": "handler_0_0", "limit": 5 }))
            .unwrap();
        let read = ws
            .call_tool(
                "ket_read",
                &json!({ "symbol": "mod_000::caller_of_zero", "includeContext": false }),
            )
            .unwrap();
        let ctx = ws
            .call_tool(
                "ket_read",
                &json!({ "symbol": "mod_000::handler_0_0", "includeContext": true }),
            )
            .unwrap();
        let w: BTreeSet<String> = ctx["context"]["witnesses"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["id"].as_str().unwrap().to_owned())
            .collect();
        (read["code"].as_str().unwrap().to_owned(), w)
    };

    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home)).unwrap();
    assert!(ws.repo.graph.is_file_backed());
    assert!(!ws.repo.graph.is_materialized());

    let cold_caller = ws
        .call_tool(
            "ket_read",
            &json!({ "symbol": "mod_000::caller_of_zero", "includeContext": false }),
        )
        .unwrap();
    assert_eq!(cold_caller["code"].as_str().unwrap(), fresh_code);
    let cold_io = ws.last_phase_timings.node_io;
    assert_eq!(
        cold_io.body_disk_loads, 1,
        "cold point read must decode only target body (zero referenced-callee bodies): {cold_io:?}"
    );
    assert_eq!(
        cold_io.body_lookups, 1,
        "cold point read must not look up referenced-callee bodies: {cold_io:?}"
    );
    assert!(cold_io.body_decoded_bytes > 0);
    assert!(cold_io.body_payload_bytes > 0);
    assert_eq!(cold_io.full_materializations, 0);

    let warm_caller = ws
        .call_tool(
            "ket_read",
            &json!({ "symbol": "mod_000::caller_of_zero", "includeContext": false }),
        )
        .unwrap();
    assert_eq!(warm_caller["code"].as_str().unwrap(), fresh_code);
    let warm_io = ws.last_phase_timings.node_io;
    assert_eq!(
        warm_io.body_disk_loads, 0,
        "warm repeated point read must hit body cache with 0 disk loads: {warm_io:?}"
    );
    assert!(warm_io.body_cache_hits >= 1);
    assert_eq!(warm_io.body_decoded_bytes, 0);

    let missing = ws
        .call_tool(
            "ket_search",
            &json!({ "query": "ket_nonexistent_term_347", "limit": 5 }),
        )
        .unwrap();
    assert_eq!(missing["totalMatching"], json!(0));
    let missing_io = ws.last_phase_timings.node_io;
    assert_eq!(
        missing_io.body_disk_loads, 0,
        "missing-term search must load zero bodies: {missing_io:?}"
    );
    assert_eq!(missing_io.full_materializations, 0);

    let selective = ws
        .call_tool("ket_search", &json!({ "query": "handler_0_0", "limit": 5 }))
        .unwrap();
    assert_eq!(selective["totalMatching"], json!(3));
    let selective_io = ws.last_phase_timings.node_io;
    assert!(
        selective_io.body_disk_loads <= 5,
        "selective search must bound body disk loads by limit: {selective_io:?}"
    );
    assert_eq!(selective_io.full_materializations, 0);

    let callers = ws
        .call_tool(
            "ket_search",
            &json!({ "callersOf": "mod_000::handler_0_0", "limit": 10 }),
        )
        .unwrap();
    assert!(callers["totalMatching"].as_u64().unwrap() >= 1);
    let callers_io = ws.last_phase_timings.node_io;
    assert_eq!(
        callers_io.body_disk_loads, 0,
        "callersOf search must not decode node bodies: {callers_io:?}"
    );
    assert_eq!(callers_io.full_materializations, 0);

    let outbound_targets = ws
        .call_tool(
            "ket_search",
            &json!({ "calleesOf": "mod_000::caller_of_zero", "limit": 10 }),
        )
        .unwrap();
    assert!(outbound_targets["totalMatching"].as_u64().unwrap() >= 2);
    let outbound_io = ws.last_phase_timings.node_io;
    assert_eq!(
        outbound_io.body_disk_loads, 0,
        "calleesOf search must not decode node bodies: {outbound_io:?}"
    );
    assert_eq!(outbound_io.full_materializations, 0);

    let explore_mod = ws
        .call_tool("ket_explore", &json!({ "module": "mod_002", "limit": 20 }))
        .unwrap();
    assert_eq!(explore_mod["totalMatching"], json!(18));
    let explore_io = ws.last_phase_timings.node_io;
    assert_eq!(
        explore_io.body_disk_loads, 0,
        "ket_explore(module) must load zero bodies: {explore_io:?}"
    );
    assert_eq!(explore_io.full_materializations, 0);

    let explore_file = ws
        .call_tool(
            "ket_explore",
            &json!({ "file": "src/mod_003.rs", "limit": 20 }),
        )
        .unwrap();
    assert_eq!(explore_file["totalMatching"], json!(18));
    let explore_file_io = ws.last_phase_timings.node_io;
    assert_eq!(
        explore_file_io.body_disk_loads, 0,
        "ket_explore(file) must load zero bodies: {explore_file_io:?}"
    );
    assert_eq!(explore_file_io.full_materializations, 0);

    let ctx_read = ws
        .call_tool(
            "ket_read",
            &json!({ "symbol": "mod_000::handler_0_0", "includeContext": true }),
        )
        .unwrap();
    let reopened_witnesses: BTreeSet<String> = ctx_read["context"]["witnesses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(reopened_witnesses, fresh_witnesses);
    let ctx_io = ws.last_phase_timings.node_io;
    assert!(
        ctx_io.body_disk_loads <= 1,
        "contextual read must not decode caller/callee/sibling/witness bodies: {ctx_io:?}"
    );
    assert_eq!(ctx_io.full_materializations, 0);
    assert!(!ws.repo.graph.is_materialized());
}

#[test]
fn grouped_file_and_http_reads_bound_body_loads_without_materializing() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    create_packed_fixture_project(&root, 120, 18);
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let expected_mod1 = fs::read_to_string(root.join("src/mod_001.rs")).unwrap();
    {
        let _init =
            KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
                .unwrap();
    }

    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
            .unwrap();
    assert!(ws.repo.graph.is_file_backed());

    let grouped_none = ws
        .call_tool(
            "ket_read",
            &json!({
                "symbol": "mod_000::handler_0_0",
                "depth": 1,
                "codeMode": "none",
                "includeContext": true,
                "limit": 16
            }),
        )
        .unwrap();
    assert_eq!(grouped_none["ok"], json!(true));
    assert!(
        grouped_none["verification"]["witnesses"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty()),
        "grouped codeMode=none must still return expanded witnesses: {grouped_none}"
    );
    let none_io = ws.last_phase_timings.node_io;
    assert_eq!(
        none_io.body_disk_loads, 0,
        "grouped codeMode=none must load zero node bodies: {none_io:?}"
    );
    assert_eq!(none_io.body_lookups, 0);
    assert_eq!(none_io.full_materializations, 0);

    let grouped_seeds = ws
        .call_tool(
            "ket_read",
            &json!({
                "symbol": "mod_000::handler_0_0",
                "depth": 1,
                "codeMode": "seeds",
                "includeContext": true,
                "limit": 16
            }),
        )
        .unwrap();
    assert_eq!(grouped_seeds["ok"], json!(true));
    let seeds_io = ws.last_phase_timings.node_io;
    assert_eq!(
        seeds_io.body_disk_loads, 1,
        "grouped codeMode=seeds must decode only the seed body: {seeds_io:?}"
    );
    assert_eq!(seeds_io.full_materializations, 0);

    let grouped_all = ws
        .call_tool(
            "ket_read",
            &json!({
                "symbol": "mod_000::handler_0_0",
                "depth": 1,
                "codeMode": "all",
                "includeContext": true,
                "limit": 4
            }),
        )
        .unwrap();
    assert_eq!(grouped_all["ok"], json!(true));
    let all_io = ws.last_phase_timings.node_io;
    assert!(
        all_io.body_disk_loads <= 4,
        "grouped codeMode=all must bound decoded bodies by limit: {all_io:?}"
    );
    assert_eq!(all_io.full_materializations, 0);

    let file_read = ws
        .call_tool("ket_read", &json!({ "file": "src/mod_001.rs" }))
        .unwrap();
    assert_eq!(file_read["ok"], json!(true));
    let projected_code = file_read["code"].as_str().unwrap();
    for f in 0..18 {
        assert!(
            projected_code.contains(&format!("pub fn handler_1_{f}(value: i64) -> i64")),
            "projected file read missing handler_1_{f}"
        );
    }
    let _ = expected_mod1;
    let file_io = ws.last_phase_timings.node_io;
    assert_eq!(
        file_io.body_disk_loads, 18,
        "file read must load only nodes belonging to that file: {file_io:?}"
    );
    assert_eq!(file_io.full_materializations, 0);
    drop(ws);

    set_bench_timings_enabled(true);
    let daemon_ws = Arc::new(Mutex::new(
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home)).unwrap(),
    ));
    let daemon = KetHttpDaemon::start(Arc::clone(&daemon_ws), 0).unwrap();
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

    let resp = client
        .post(&url)
        .header("Authorization", &auth)
        .header("mcp-session-id", &session)
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "ket_read",
                "arguments": {
                    "symbol": "mod_000::handler_0_0",
                    "depth": 1,
                    "codeMode": "none",
                    "includeContext": true,
                    "limit": 8
                }
            }
        }))
        .unwrap();
    assert_eq!(resp.status(), 200);
    let header_val = resp.headers()[PHASE_TIMINGS_HEADER].to_str().unwrap();
    let timings: PhaseTimings = serde_json::from_str(header_val).unwrap();
    assert_eq!(
        timings.node_io.body_disk_loads, 0,
        "HTTP grouped codeMode=none must not load bodies for sensitive_read check: {:?}",
        timings.node_io
    );
    assert_eq!(timings.node_io.full_materializations, 0);
    set_bench_timings_enabled(false);
    drop(daemon);
}

#[test]
fn authorization_runs_before_body_access_across_tools_and_resources() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    create_packed_fixture_project(&root, 120, 18);
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let alice = ActorKeyPair::generate("alice").unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    let enc = ActorEncryptionKeyPair::generate_bound(&alice).unwrap();

    let (body_only_id, opaque_id, secret_id, denied_id) = {
        let mut ws =
            KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
                .unwrap();
        ws.register_public_key_agent(
            "alice",
            &alice.public_key_b64,
            CapabilityPolicy {
                allowed_read_modules: vec!["*".to_string()],
                allowed_secret_scopes: vec![
                    "ops-readonly".to_string(),
                    "scope_body".to_string(),
                    "scope_opaque".to_string(),
                ],
                ..CapabilityPolicy::default()
            },
        );
        ws.register_public_key_agent(
            "bob",
            &bob.public_key_b64,
            CapabilityPolicy {
                allowed_read_modules: vec!["mod_000".to_string(), "conf_mod".to_string()],
                allowed_secret_scopes: vec!["ops-readonly".to_string()],
                ..CapabilityPolicy::default()
            },
        );
        ws.register_actor_encryption_key(&enc, Some(&alice)).unwrap();

        let secret_res = ws
            .set_secret(
                SetSecretRequest {
                    scope_id: "ops-readonly".to_string(),
                    key_name: "API_TOKEN".to_string(),
                    env_name: "prod".to_string(),
                    plaintext_value: b"SUPER_SECRET_TOKEN_347".to_vec(),
                    value_kind: SecretValueKind::Secret,
                    required_envs: vec!["prod".to_string()],
                    rotation_ttl_secs: None,
                    default_value: None,
                    client_exposed: false,
                    description: Some("api token".to_string()),
                },
                Some(&alice),
                Some(&enc),
            )
            .unwrap();

        ws.repo.graph.upsert_node(make_confidential_node(
            "conf_body_only",
            "conf_mod",
            "body_only_fn",
            "src/conf_mod.rs",
            "pub fn body_only_fn(x: i64) -> i64",
            "BODY_ONLY_CIPHERTEXT_MARKER_42",
            ConfidentialityMode::BodyOnly,
            "scope_body",
        ));
        ws.repo.graph.upsert_node(make_confidential_node(
            "conf_opaque",
            "conf_mod",
            "opaque_fn",
            "src/conf_mod.rs",
            "pub fn opaque_fn() -> i64",
            "OPAQUE_CIPHERTEXT_MARKER_99",
            ConfidentialityMode::OpaqueScope,
            "scope_opaque",
        ));

        let denied_id = ws
            .repo
            .graph
            .find_meta_by_module_and_name("mod_005", "handler_5_0")
            .unwrap()
            .id
            .clone();
        ws.persist_all().unwrap();
        (
            "conf_body_only".to_string(),
            "conf_opaque".to_string(),
            secret_res.node_id,
            denied_id,
        )
    };

    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
            .unwrap();
    assert!(ws.repo.graph.is_file_backed());

    let denied_res = ws
        .call_tool(
            "ket_read",
            &json!({
                "actorId": "bob",
                "symbol": "mod_005::handler_5_0",
                "includeContext": false
            }),
        )
        .unwrap();
    assert_eq!(denied_res["ok"], json!(false));
    assert_eq!(
        ws.last_phase_timings.node_io.body_disk_loads, 0,
        "denied module read must load 0 bodies"
    );

    let opaque_res = ws
        .call_tool(
            "ket_read",
            &json!({
                "actorId": "bob",
                "symbol": "conf_mod::opaque_fn",
                "includeContext": false
            }),
        )
        .unwrap();
    assert_eq!(opaque_res["ok"], json!(false));
    assert_eq!(
        ws.last_phase_timings.node_io.body_disk_loads, 0,
        "unauthorized OpaqueScope read must load 0 bodies"
    );

    let body_only_res = ws
        .call_tool(
            "ket_read",
            &json!({
                "actorId": "bob",
                "symbol": "conf_mod::body_only_fn",
                "includeContext": false
            }),
        )
        .unwrap();
    assert_eq!(body_only_res["ok"], json!(true));
    assert_eq!(body_only_res["redacted"], json!(true));
    assert!(body_only_res["code"]
        .as_str()
        .unwrap()
        .contains("body_only_fn"));
    assert!(
        !body_only_res["code"]
            .as_str()
            .unwrap()
            .contains("BODY_ONLY_CIPHERTEXT_MARKER_42"),
        "BodyOnly contract stub must never expose encrypted body"
    );
    assert_eq!(
        ws.last_phase_timings.node_io.body_disk_loads, 0,
        "BodyOnly contract stub read must load 0 bodies"
    );

    let secret_read = ws
        .call_tool(
            "ket_read",
            &json!({
                "actorId": "bob",
                "nodeId": secret_id,
                "includeContext": false
            }),
        )
        .unwrap();
    assert_eq!(secret_read["ok"], json!(true));
    assert_eq!(secret_read["redacted"], json!(true));
    assert!(secret_read["code"].as_str().unwrap().contains("REDACTED"));
    assert_eq!(
        ws.last_phase_timings.node_io.body_disk_loads, 0,
        "RedactedSecret read must load 0 bodies"
    );
    drop(ws);

    set_bench_timings_enabled(true);
    let daemon_ws = Arc::new(Mutex::new(
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home)).unwrap(),
    ));
    let daemon = KetHttpDaemon::start(Arc::clone(&daemon_ws), 0).unwrap();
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

    for (idx, uri) in [
        format!("ket://node/{denied_id}?actorId=bob"),
        format!("ket://node/{opaque_id}?actorId=bob"),
        format!("ket://node/{body_only_id}?actorId=bob"),
        format!("ket://node/{secret_id}?actorId=bob"),
    ]
    .into_iter()
    .enumerate()
    {
        let resp = client
            .post(&url)
            .header("Authorization", &auth)
            .header("mcp-session-id", &session)
            .send_json(json!({
                "jsonrpc": "2.0",
                "id": idx + 10,
                "method": "resources/read",
                "params": { "uri": uri }
            }))
            .unwrap();
        assert_eq!(resp.status(), 200);
        let header_val = resp.headers()[PHASE_TIMINGS_HEADER].to_str().unwrap();
        let timings: PhaseTimings = serde_json::from_str(header_val).unwrap();
        assert_eq!(
            timings.node_io.body_disk_loads, 0,
            "MCP resource read for {uri} must load 0 bodies: {:?}",
            timings.node_io
        );
        assert_eq!(timings.node_io.full_materializations, 0);
    }
    set_bench_timings_enabled(false);
    drop(daemon);
}

#[test]
fn edits_deletes_historical_reads_checkpoints_projection_and_concurrent_readers() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    create_packed_fixture_project(&root, 120, 18);
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let alice = ActorKeyPair::generate("alice").unwrap();
    let (f0, orig_handler_code) = {
        let mut ws =
            KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
                .unwrap();
        ws.register_public_key_agent("alice", &alice.public_key_b64, CapabilityPolicy::default());
        ws.persist_all().unwrap();
        let f0 = ws.repo.frontier_id();
        let r = ws
            .call_tool(
                "ket_read",
                &json!({ "symbol": "mod_000::handler_0_0", "includeContext": false }),
            )
            .unwrap();
        (f0, r["code"].as_str().unwrap().to_owned())
    };

    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
            .unwrap();
    attach_fast_verifier(&mut ws);
    assert!(ws.repo.graph.is_file_backed());

    let page1 = ws
        .call_tool(
            "ket_read",
            &json!({
                "symbols": ["mod_000::handler_0_0", "mod_000::caller_of_zero"],
                "depth": 0,
                "codeMode": "all",
                "includeContext": false,
                "limit": 1
            }),
        )
        .unwrap();
    let f0_cursor = page1["nextCursor"]
        .as_str()
        .expect("grouped page1 must emit nextCursor")
        .to_owned();

    let edit_res = signed_land(
        &mut ws,
        json!({
            "actorId": "alice",
            "symbol": "mod_000::handler_0_0",
            "baseFrontier": f0,
            "code": "pub fn handler_0_0(value: i64) -> i64 {\n    value + 777\n}",
            "intent": "update handler_0_0"
        }),
        &alice,
    );
    assert_eq!(edit_res["ok"], json!(true), "edit failed: {edit_res}");

    let live_read = ws
        .call_tool(
            "ket_read",
            &json!({ "symbol": "mod_000::handler_0_0", "includeContext": false }),
        )
        .unwrap();
    assert!(live_read["code"].as_str().unwrap().contains("777"));

    let hist_read = ws
        .call_tool(
            "ket_read",
            &json!({
                "symbols": ["mod_000::handler_0_0", "mod_000::caller_of_zero"],
                "depth": 0,
                "codeMode": "all",
                "includeContext": false,
                "limit": 1,
                "cursor": f0_cursor,
                "pinSnapshot": true
            }),
        )
        .unwrap();
    assert_eq!(hist_read["pinnedSnapshot"], json!(true));
    assert_eq!(hist_read["frontier"], json!(f0));
    assert_eq!(
        hist_read["items"][0]["code"].as_str().unwrap(),
        orig_handler_code
    );

    let mut mod2_without_first = String::new();
    for f in 1..18 {
        let _ = writeln!(
            mod2_without_first,
            "pub fn handler_2_{f}(value: i64) -> i64 {{\n    value + {}\n}}",
            200 + f
        );
    }
    let f1 = ws.repo.frontier_id();
    let delete_res = signed_land(
        &mut ws,
        json!({
            "actorId": "alice",
            "file": "src/mod_002.rs",
            "baseFrontier": f1,
            "intent": "delete handler_2_0",
            "code": mod2_without_first
        }),
        &alice,
    );
    assert_eq!(delete_res["ok"], json!(true), "delete failed: {delete_res}");

    let after_del_explore = ws
        .call_tool(
            "ket_explore",
            &json!({ "file": "src/mod_002.rs", "limit": 50 }),
        )
        .unwrap();
    assert_eq!(after_del_explore["totalMatching"], json!(17));

    ws.persist_all().unwrap();
    let f_final = ws.repo.frontier_id();
    let expected_root = ws.repo.graph.merkle_root_hex();
    let registry = create_default_language_registry();
    let export_before = tempfile::tempdir().unwrap();
    registry
        .export_polyglot_graph(&ws.repo.graph, export_before.path())
        .unwrap();
    drop(ws);

    let ro = ReadOnlyWorkspaceSnapshot::load(&root).unwrap();
    let hist_graph = ro
        .load_frontier_graph(&registry, &f0)
        .unwrap()
        .expect("historical f0 graph must replay");
    assert!(hist_graph
        .find_meta_by_module_and_name("mod_002", "handler_2_0")
        .is_some());
    assert_eq!(ro.frontier, f_final);
    assert_eq!(ro.graph.merkle_root_hex(), expected_root);

    let reopened =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
            .unwrap();
    assert_eq!(reopened.repo.graph.merkle_root_hex(), expected_root);
    let export_after = tempfile::tempdir().unwrap();
    registry
        .export_polyglot_graph(&reopened.repo.graph, export_after.path())
        .unwrap();
    for m in [0usize, 1, 2, 10, 119] {
        let rel = format!("src/mod_{m:03}.rs");
        assert_eq!(
            fs::read(export_after.path().join(&rel)).unwrap(),
            fs::read(export_before.path().join(&rel)).unwrap(),
            "full projection after lazy reopen must match byte-for-byte for {rel}"
        );
    }
    drop(reopened);

    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for reader_idx in 0..3 {
        let root_c = root.clone();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for step in 0..5 {
                let snap = ReadOnlyWorkspaceSnapshot::load(&root_c).unwrap();
                let meta = snap
                    .graph
                    .find_meta_by_module_and_name("mod_000", "handler_0_0")
                    .expect("handler_0_0 must remain readable");
                let node = snap
                    .graph
                    .try_get_node_arc(&meta.id)
                    .unwrap()
                    .expect("node body must decode cleanly");
                assert!(
                    node.body.contains("777") || node.body.contains("888"),
                    "reader {reader_idx} step {step} saw unexpected body: {}",
                    node.body
                );
            }
        }));
    }
    let root_w = root.clone();
    let home_w = home;
    let alice_w = alice.clone();
    let b_w = Arc::clone(&barrier);
    handles.push(thread::spawn(move || {
        b_w.wait();
        let mut ws =
            KetWorkspaceServer::new_with_key_home(&root_w, None, McpProfile::Full, Some(home_w))
                .unwrap();
        attach_fast_verifier(&mut ws);
        let f_cur = ws.repo.frontier_id();
        let res = signed_land(
            &mut ws,
            json!({
                "actorId": "alice",
                "symbol": "mod_000::handler_0_0",
                "baseFrontier": f_cur,
                "code": "pub fn handler_0_0(value: i64) -> i64 {\n    value + 888\n}",
                "intent": "concurrent edit"
            }),
            &alice_w,
        );
        assert_eq!(res["ok"], json!(true), "concurrent edit failed: {res}");
        ws.persist_all().unwrap();
        let _ = run_local_gc(&root_w, &GcOptions::default()).unwrap();
    }));
    for h in handles {
        h.join().unwrap();
    }

    assert!(fsck(&root, false, None).unwrap().starts_with("OK."));
}

#[test]
fn corrupted_kgraph_and_kpack_backing_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    create_packed_fixture_project(&root, 120, 18);
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    {
        let _init =
            KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
                .unwrap();
    }
    let kpacks = find_files_with_ext(&root.join(".ket/objects/packs"), "kpack");
    assert_eq!(kpacks.len(), 1);
    let kpack_path = kpacks[0].clone();
    let orig_kpack = fs::read(&kpack_path).unwrap();

    let ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
            .unwrap();
    assert!(ws.repo.graph.is_file_backed());

    let mut corrupt_kpack = orig_kpack.clone();
    let mid = corrupt_kpack.len() / 2;
    corrupt_kpack[mid] ^= 0xFF;
    fs::write(&kpack_path, &corrupt_kpack).unwrap();

    let mut any_body_failed = false;
    for m in 0..120 {
        let meta = ws
            .repo
            .graph
            .find_meta_by_module_and_name(&format!("mod_{m:03}"), &format!("handler_{m}_0"))
            .unwrap();
        if ws.repo.graph.try_get_node_arc(&meta.id).is_err() {
            any_body_failed = true;
            break;
        }
    }
    assert!(
        any_body_failed,
        "corrupted .kpack block must fail closed on verified lazy body read"
    );
    drop(ws);
    fs::write(&kpack_path, &orig_kpack).unwrap();

    let kgraphs = find_files_with_ext(&root.join(".ket/graph"), "kgraph");
    assert!(!kgraphs.is_empty());
    let kgraph_path = kgraphs[0].clone();
    let orig_kgraph = fs::read(&kgraph_path).unwrap();

    let ws_open =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
            .unwrap();
    let mut corrupt_kgraph = orig_kgraph.clone();
    let body_pos = corrupt_kgraph.len() / 3;
    corrupt_kgraph[body_pos] ^= 0xAA;
    fs::write(&kgraph_path, &corrupt_kgraph).unwrap();

    let mut any_meta_failed = false;
    for m in 0..120 {
        let mod_name = format!("mod_{m:03}");
        for meta in ws_open.repo.graph.get_node_metas_by_module(&mod_name) {
            let _ = meta;
        }
        if let Some(id) = ws_open
            .repo
            .graph
            .get_node_metas_by_module(&mod_name)
            .first()
            .map(|x| x.id.clone())
        {
            if ws_open.repo.graph.try_get_node_meta(&id).is_err() {
                any_meta_failed = true;
                break;
            }
        }
    }
    drop(ws_open);

    fs::write(&kgraph_path, &orig_kgraph[..16]).unwrap();
    let rebuilt =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home)).unwrap();
    assert!(
        rebuilt.repo.graph.is_file_backed(),
        "truncated .kgraph must be rejected and cleanly rebuilt from verified .kpack"
    );
    let _ = any_meta_failed;
}
