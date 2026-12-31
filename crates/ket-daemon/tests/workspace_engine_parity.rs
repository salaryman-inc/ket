//! Parity tests verifying that `ket-daemon` (`KetHttpDaemon` + `DaemonClient`) and the
//! extracted `ket-workspace` engine (`KetWorkspaceServer`, `HostedWorkspaceEngine`,
//! `ReadOnlyWorkspaceSnapshot`) preserve on-disk/wire compatibility and equivalent results.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{CausalPatch, SemanticGraph, VerificationResult, VerificationTimings, Witness};
use ket_crypto::{sign_patch, ActorKeyPair, CapabilityPolicy};
use ket_daemon::server::DaemonClient;
use ket_daemon::{
    init_ket_workspace_in, land_human_lens_with_options, open_human_lens, sign_read_args,
    HostedWorkspaceEngine, KetHttpDaemon, KetWorkspaceServer, LensLandOptions, McpProfile,
    ReadOnlyWorkspaceSnapshot, WorkspaceHistoryApi, WorkspaceSubmissionTransport,
};
use ket_lang::verify_ts_syntax_and_witnesses;
use serde_json::{json, Value};
use std::fs;
use std::sync::{Arc, Mutex};

fn attach_fast_verifier(ws: &mut KetWorkspaceServer) {
    ws.set_custom_verifier(Some(Arc::new(
        |graph: &SemanticGraph, witnesses: &[Witness]| {
            verify_ts_syntax_and_witnesses(graph, witnesses).unwrap_or_else(|e| {
                VerificationResult {
                    ok: false,
                    type_errors: vec![e],
                    witness_results: vec![],
                    timings: VerificationTimings {
                        projection_ms: 0.0,
                        typecheck_ms: 0.0,
                        witnesses_ms: 0.0,
                        total_ms: 0.0,
                        ..VerificationTimings::default()
                    },
                    sandbox: None,
                }
            })
        },
    )));
}

#[test]
fn daemon_http_adapter_and_embedded_engine_maintain_frontier_and_permission_parity() {
    let repo = tempfile::tempdir().unwrap();
    let key_home = tempfile::tempdir().unwrap();
    let lens_dir = tempfile::tempdir().unwrap();
    fs::write(
        repo.path().join("math.py"),
        "def add_tax(x):\n    return x + 1\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("private_ops.py"),
        "def internal_rate():\n    return 42\n",
    )
    .unwrap();

    let (_, _, owner_key) =
        init_ket_workspace_in(repo.path(), "owner", Some(key_home.path())).unwrap();
    let restricted = ActorKeyPair::generate("reader").unwrap();
    let reader_policy = CapabilityPolicy {
        allowed_read_modules: vec!["math".into()],
        ..CapabilityPolicy::default()
    };

    let mut embedded = KetWorkspaceServer::new_with_key_home(
        repo.path(),
        None,
        McpProfile::Full,
        Some(key_home.path().to_path_buf()),
    )
    .unwrap();
    attach_fast_verifier(&mut embedded);
    embedded.register_public_key_agent("reader", &restricted.public_key_b64, reader_policy);
    embedded.persist_all().unwrap();

    // Start local loopback daemon hosting a hosted-mode engine (zero caller signing keys).
    let mut daemon_ws = HostedWorkspaceEngine::open_with_key_home(
        repo.path(),
        None,
        McpProfile::Full,
        Some(key_home.path().to_path_buf()),
    )
    .unwrap();
    attach_fast_verifier(daemon_ws.workspace_mut());
    assert!(!daemon_ws.has_caller_signing_keys());
    let daemon =
        KetHttpDaemon::start(Arc::new(Mutex::new(daemon_ws.into_workspace())), 0).unwrap();
    let client = DaemonClient::discover(repo.path())
        .unwrap()
        .expect("live daemon descriptor must be discovered");
    assert_eq!(client.submission_lock_name(), Some("daemon.land.lock"));

    // Land a lens edit through DaemonClient (implementing WorkspaceSubmissionTransport).
    open_human_lens(&embedded.registry, &embedded.repo.graph, lens_dir.path(), "F0").unwrap();
    fs::write(
        lens_dir.path().join("math.py"),
        "def add_tax(x):\n    return x + 2\n",
    )
    .unwrap();
    let report = land_human_lens_with_options(
        lens_dir.path(),
        &mut embedded,
        "owner",
        "Bump tax via daemon transport",
        Some(&client),
        &LensLandOptions {
            signer: Some(owner_key.clone()),
            ..LensLandOptions::default()
        },
    )
    .unwrap();
    assert_eq!(report.landed_patches.len(), 1, "{report:?}");

    // Also land a second patch via DaemonClient::call_tool (prepareOnly -> client sign -> land).
    let mut args = json!({
        "actorId": "owner",
        "symbol": "math::add_tax",
        "code": "def add_tax(x):\n    return x + 3\n",
        "prepareOnly": true,
    });
    let prep = client.call_tool("ket_land", &args).unwrap();
    assert_eq!(prep["ok"], true, "{prep}");
    let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    args["prepareOnly"] = json!(false);
    args["clientSignature"] = json!(sign_patch(&mut patch, &owner_key).unwrap());
    let rpc_land = client.call_tool("ket_land", &args).unwrap();
    assert_eq!(rpc_land["ok"], true, "{rpc_land}");

    // Reload embedded + read-only snapshot and verify exact frontier & permission parity.
    drop(embedded.lock_current().unwrap());
    let ro = ReadOnlyWorkspaceSnapshot::load(repo.path()).unwrap();

    assert_eq!(embedded.frontier_id(), "F2");
    assert_eq!(ro.frontier_id(), "F2");
    assert_eq!(ro.merkle_root_hex(), embedded.merkle_root_hex());
    assert_eq!(
        ro.replay_frontier_graph("F1")
            .unwrap()
            .unwrap()
            .merkle_root_hex(),
        embedded
            .replay_frontier_graph("F1")
            .unwrap()
            .unwrap()
            .merkle_root_hex()
    );

    // Verify wire read/permission parity between daemon HTTP RPC and direct engine.
    let allowed_args =
        sign_read_args(&restricted, json!({ "symbol": "math::add_tax" }), None).unwrap();
    let denied_args = sign_read_args(
        &restricted,
        json!({ "symbol": "private_ops::internal_rate" }),
        None,
    )
    .unwrap();

    let daemon_allowed: Value = client.call_tool("ket_read", &allowed_args).unwrap();
    let embedded_allowed: Value = embedded.call_tool("ket_read", &allowed_args).unwrap();
    assert_eq!(daemon_allowed["ok"], true, "{daemon_allowed}");
    assert_eq!(daemon_allowed["nodeId"], embedded_allowed["nodeId"]);
    assert_eq!(daemon_allowed["code"], embedded_allowed["code"]);
    assert_eq!(daemon_allowed["frontier"], embedded_allowed["frontier"]);

    let daemon_denied: Value = client.call_tool("ket_read", &denied_args).unwrap();
    let embedded_denied: Value = embedded.call_tool("ket_read", &denied_args).unwrap();
    assert_eq!(daemon_denied["ok"], false, "{daemon_denied}");
    assert_eq!(embedded_denied["ok"], false, "{embedded_denied}");

    // Sanity check base64/B64 import unused check is avoided by verifying non-empty code.
    assert!(!B64.encode(daemon_allowed["code"].as_str().unwrap()).is_empty());

    drop(daemon);
}
