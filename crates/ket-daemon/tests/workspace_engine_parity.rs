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
    HostedWorkspaceEngine, KetHttpDaemon, KetWorkspaceServer, LensLandOptions, ManualClock,
    McpProfile, ReadOnlyWorkspaceSnapshot, WorkspaceHistoryApi, WorkspaceLifecyclePolicy,
    WorkspaceResidencyState, WorkspaceSubmissionTransport,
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

    assert!(!B64.encode(daemon_allowed["code"].as_str().unwrap()).is_empty());

    drop(daemon);
}

#[test]
fn http_daemon_start_enforces_hosted_mode_strips_keys_across_wake_and_preserves_client_signing() {
    use std::time::Duration;

    let repo = tempfile::tempdir().unwrap();
    let key_home = tempfile::tempdir().unwrap();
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

    let (_, key_path, owner_key) =
        init_ket_workspace_in(repo.path(), "owner", Some(key_home.path())).unwrap();
    let restricted = ActorKeyPair::generate("reader").unwrap();
    let reader_policy = CapabilityPolicy {
        allowed_read_modules: vec!["math".into()],
        ..CapabilityPolicy::default()
    };
    let leaked_ca = ActorKeyPair::generate("leaked-ca").unwrap();

    let mut embedded = KetWorkspaceServer::new_with_key_home(
        repo.path(),
        None,
        McpProfile::Full,
        Some(key_home.path().to_path_buf()),
    )
    .unwrap();
    attach_fast_verifier(&mut embedded);
    let (enc_path, _) = embedded.ensure_local_encryption_key(&owner_key).unwrap();
    embedded.register_public_key_agent("reader", &restricted.public_key_b64, reader_policy);
    embedded.persist_all().unwrap();

    assert!(!embedded.is_hosted_mode());
    assert!(embedded.local_signer().is_ok());
    assert!(embedded.local_encryption_key().is_ok());

    embedded.keys.keys.insert("owner".into(), owner_key.clone());
    embedded
        .trusted_cas
        .insert(leaked_ca.actor_id.clone(), leaked_ca.clone());
    assert!(embedded.has_caller_signing_keys());

    let shared = Arc::new(Mutex::new(embedded));
    let clock = Arc::new(ManualClock::new(1_766_650_000));
    let policy = WorkspaceLifecyclePolicy {
        foreground: false,
        idle_unload_after: Duration::from_secs(5),
        pressure_unload_after: Duration::from_secs(5),
        min_residency_after_wake: Duration::ZERO,
        thrash_window: Duration::ZERO,
        max_unload_backoff: Duration::ZERO,
        idle_exit_after: Duration::from_secs(300),
        ..WorkspaceLifecyclePolicy::foreground_default()
    };
    let wake_key_home = key_home.path().to_path_buf();
    let wake_owner = owner_key.clone();
    let wake_ca = leaked_ca;
    let wake_hook: ket_daemon::WorkspaceWakeHook = Arc::new(move |src, store, profile| {
        let mut reopened = KetWorkspaceServer::new_with_key_home(
            src,
            Some(store.to_path_buf()),
            profile,
            Some(wake_key_home.clone()),
        )?;
        attach_fast_verifier(&mut reopened);
        reopened.keys.keys.insert("owner".into(), wake_owner.clone());
        reopened
            .trusted_cas
            .insert(wake_ca.actor_id.clone(), wake_ca.clone());
        Ok(reopened)
    });

    let mut daemon = KetHttpDaemon::start_with_lifecycle_and_wake_hook(
        Arc::clone(&shared),
        0,
        None,
        64,
        policy,
        clock.clone(),
        Some(wake_hook),
    )
    .unwrap();

    {
        let locked = shared.lock().unwrap();
        assert!(locked.is_hosted_mode());
        assert!(!locked.has_caller_signing_keys());
        assert!(locked
            .local_signer()
            .unwrap_err()
            .contains("hosted workspace mode"));
        assert!(locked
            .signer_at(&key_path)
            .unwrap_err()
            .contains("hosted workspace mode"));
        assert!(locked
            .local_encryption_key()
            .unwrap_err()
            .contains("hosted workspace mode"));
        assert!(locked
            .encryption_key_at(&enc_path)
            .unwrap_err()
            .contains("hosted workspace mode"));
    }

    let client = DaemonClient::discover(repo.path())
        .unwrap()
        .expect("live daemon descriptor");

    let unsigned = client
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "owner",
                "symbol": "math::add_tax",
                "code": "def add_tax(x):\n    return x + 999\n",
            }),
        )
        .unwrap();
    assert_eq!(unsigned["ok"], false, "{unsigned}");

    let mut args = json!({
        "actorId": "owner",
        "symbol": "math::add_tax",
        "code": "def add_tax(x):\n    return x + 10\n",
        "prepareOnly": true,
    });
    let prep = client.call_tool("ket_land", &args).unwrap();
    assert_eq!(prep["ok"], true, "{prep}");
    let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    args["prepareOnly"] = json!(false);
    args["clientSignature"] = json!(sign_patch(&mut patch, &owner_key).unwrap());
    let landed = client.call_tool("ket_land", &args).unwrap();
    assert_eq!(landed["ok"], true, "{landed}");

    let http_agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let diff_ok = http_agent
        .get(format!("{}/api/diff?from=F0&to=F1", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .call()
        .unwrap();
    assert_eq!(diff_ok.status().as_u16(), 200);
    let diff_json: Value = diff_ok.into_body().read_json().unwrap();
    assert_eq!(diff_json["from"], "F0");
    assert_eq!(diff_json["to"], "F1");
    assert_eq!(diff_json["changes"].as_array().unwrap().len(), 1);

    let diff_reader = http_agent
        .get(format!("{}/api/diff?from=F0&to=F1", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .header("x-ket-actor", "reader")
        .call()
        .unwrap();
    assert_eq!(diff_reader.status().as_u16(), 200);

    let diff_unknown = http_agent
        .get(format!("{}/api/diff?from=F0&to=F1", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .header("x-ket-actor", "ghost-actor")
        .call()
        .unwrap();
    assert_eq!(diff_unknown.status().as_u16(), 403);

    clock.advance(Duration::from_secs(10));
    let _ = daemon.poll_lifecycle();
    assert_eq!(daemon.residency_state(), WorkspaceResidencyState::Dormant);

    let mut args2 = json!({
        "actorId": "owner",
        "symbol": "private_ops::internal_rate",
        "code": "def internal_rate():\n    return 84\n",
        "prepareOnly": true,
    });
    let prep2 = client.call_tool("ket_land", &args2).unwrap();
    assert_eq!(prep2["ok"], true, "{prep2}");
    let mut patch2: CausalPatch = serde_json::from_value(prep2["unsignedPatch"].clone()).unwrap();
    args2["prepareOnly"] = json!(false);
    args2["clientSignature"] = json!(sign_patch(&mut patch2, &owner_key).unwrap());
    let landed2 = client.call_tool("ket_land", &args2).unwrap();
    assert_eq!(landed2["ok"], true, "{landed2}");
    assert_eq!(daemon.residency_state(), WorkspaceResidencyState::Active);

    let diff_filtered_after_wake = http_agent
        .get(format!("{}/api/diff?from=F1&to=F2", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .header("x-ket-actor", "reader")
        .call()
        .unwrap();
    assert_eq!(diff_filtered_after_wake.status().as_u16(), 200);
    let filtered_body: Value = diff_filtered_after_wake.into_body().read_json().unwrap();
    assert!(
        filtered_body["changes"].as_array().unwrap().is_empty(),
        "restricted reader must not observe private_ops changes in /api/diff: {filtered_body}"
    );

    daemon.stop();

    let hosted_engine = HostedWorkspaceEngine::open_with_key_home(
        repo.path(),
        None,
        McpProfile::Full,
        Some(key_home.path().to_path_buf()),
    )
    .unwrap();
    assert!(!hosted_engine.has_caller_signing_keys());
    let mut hosted_daemon = KetHttpDaemon::start_hosted(hosted_engine, 0).unwrap();
    let hosted_client = DaemonClient::discover(repo.path()).unwrap().unwrap();
    let status = hosted_client.call_tool("ket_status", &json!({})).unwrap();
    assert_eq!(status["frontier"], "F2");
    hosted_daemon.stop();

    let standalone = KetWorkspaceServer::new_with_key_home(
        repo.path(),
        None,
        McpProfile::Full,
        Some(key_home.path().to_path_buf()),
    )
    .unwrap();
    assert!(!standalone.is_hosted_mode());
    assert_eq!(standalone.local_signer().unwrap().actor_id, "owner");
    assert!(standalone.local_encryption_key().is_ok());
    let standalone_diff = standalone
        .range_diff(&ket_core::diff::DiffQuery {
            from: "F0".into(),
            to: "F2".into(),
            ..ket_core::diff::DiffQuery::default()
        })
        .unwrap();
    assert_eq!(standalone_diff.diff.changes.len(), 2);
}
