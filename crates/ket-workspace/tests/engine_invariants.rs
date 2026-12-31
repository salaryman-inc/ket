//! Integration tests proving `ket-workspace` operates cleanly as a standalone,
//! transport-independent workspace engine with zero local listener or daemon
//! service dependency:
//! - Caller signing keys stay strictly outside hosting interfaces (`HostedWorkspaceEngine`).
//! - Read-only review runs without disk writes, locks, or background workers.
//! - Crash/failure transaction recovery and historical frontier replay maintain parity.
//! - Permissions, authorization, reconciliation, and verification work across adapters.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{CausalPatch, SemanticGraph, VerificationResult, VerificationTimings, Witness};
use ket_crypto::{
    issue_signed_cert, sign_patch, ActorKeyPair, CapabilityPolicy, ShortLivedCert,
};
use ket_lang::verify_ts_syntax_and_witnesses;
use ket_workspace::workspace::{
    load_webhook_outbox, NodeReadAccess, WebhookOutbox, WebhookOutboxEntry, WebhookOutboxStatus,
};
use ket_workspace::{
    has_pending_transaction, init_ket_workspace_in, land_human_lens_with_transport,
    open_human_lens, recover_workspace_transaction, sign_read_args, workspace_revision_id,
    HostedWorkspaceEngine, KetWorkspaceServer, LensCheckEditRequest, LensLandOptions,
    LensPatchOutcome, McpProfile, ProposalReviewContext, ReadOnlyWorkspaceSnapshot,
    WorkspaceAuthorizationApi, WorkspaceDirFingerprint, WorkspaceHistoryApi,
    WorkspaceReconciliationApi, WorkspaceSubmissionTransport, WorkspaceTransactionApi,
    WorkspaceVerificationApi,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha512};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;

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

fn signed_call(
    ws: &mut KetWorkspaceServer,
    tool: &str,
    mut args: Value,
    key: &ActorKeyPair,
) -> Value {
    args["prepareOnly"] = json!(true);
    let prep = ws.call_tool(tool, &args).unwrap();
    if prep["ok"] != true {
        return prep;
    }
    args["prepareOnly"] = json!(false);
    if prep["unsignedPatch"].is_null() {
        let payload = B64
            .decode(prep["canonicalPayloadB64"].as_str().unwrap())
            .unwrap();
        let sig = key.sign_bytes(&payload).unwrap();
        args["nonce"] = prep["nonce"].clone();
        args["timestamp"] = prep["timestamp"].clone();
        match tool {
            "ket_proposal_approve" => args["approverSignature"] = json!(sig),
            "ket_excise_actor" => args["requesterSignature"] = json!(sig),
            _ => args["signature"] = json!(sig),
        }
    } else {
        let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
        args["clientSignature"] = json!(sign_patch(&mut patch, key).unwrap());
    }
    ws.call_tool(tool, &args).unwrap()
}

fn write_python_fixture(root: &Path) {
    fs::write(
        root.join("pricing.py"),
        "def compute_tax(cents):\n    return cents // 10\n\ndef compute_tip(cents):\n    return cents // 5\n",
    )
    .unwrap();
    fs::write(
        root.join("secret_billing.py"),
        "def secret_margin(cents):\n    return cents // 4\n",
    )
    .unwrap();
}

/// Pure in-process [`WorkspaceSubmissionTransport`] proving lens reconciliation can
/// target any host without a local TCP listener or `ket-daemon` service.
struct InProcessHostedTransport<'a> {
    host: RefCell<&'a mut HostedWorkspaceEngine>,
    landed_calls: RefCell<usize>,
}

impl WorkspaceSubmissionTransport for InProcessHostedTransport<'_> {
    fn land_signed_patch(
        &self,
        patch: &CausalPatch,
        cert: Option<&ShortLivedCert>,
    ) -> Result<LensPatchOutcome, String> {
        *self.landed_calls.borrow_mut() += 1;
        self.host
            .borrow_mut()
            .submit_signed_lens_patch(patch.clone(), cert)
    }

    fn call_tool(&self, name: &str, args: &Value) -> Result<Value, String> {
        self.host.borrow_mut().call_tool(name, args)
    }
}

#[test]
fn hosted_engine_keeps_caller_signing_keys_outside_hosting_boundary() {
    let repo = tempfile::tempdir().unwrap();
    let key_home = tempfile::tempdir().unwrap();
    write_python_fixture(repo.path());

    let (_cfg, key_path, owner_key) =
        init_ket_workspace_in(repo.path(), "owner", Some(key_home.path())).unwrap();

    // Embedded open has access to caller signing keys via key_home.
    let mut embedded = KetWorkspaceServer::new_with_key_home(
        repo.path(),
        None,
        McpProfile::Full,
        Some(key_home.path().to_path_buf()),
    )
    .unwrap();
    assert!(!embedded.is_hosted_mode());
    assert_eq!(embedded.local_signer().unwrap().actor_id, "owner");

    // Hosted engine strips private key access and refuses local_signer() and signer_at(),
    // even when given the trust-anchor key_home directory.
    let mut hosted = HostedWorkspaceEngine::open_with_key_home(
        repo.path(),
        None,
        McpProfile::Full,
        Some(key_home.path().to_path_buf()),
    )
    .unwrap();
    assert!(hosted.workspace().is_hosted_mode());
    assert!(!hosted.has_caller_signing_keys());
    let err = hosted.workspace().local_signer().unwrap_err();
    assert!(
        err.contains("hosted workspace mode"),
        "expected hosted-mode refusal, got: {err}"
    );
    assert!(hosted.workspace().signer_at(&key_path).is_err());

    // Caller-signed mutations still succeed through the hosted engine.
    let landed = signed_call(
        hosted.workspace_mut(),
        "ket_land",
        json!({
            "actorId": "owner",
            "symbol": "pricing::compute_tax",
            "code": "def compute_tax(cents):\n    return cents // 8\n",
        }),
        &owner_key,
    );
    assert_eq!(landed["ok"], true, "{landed}");
    assert_eq!(hosted.frontier_id(), "F1");
    assert!(!hosted.has_caller_signing_keys());

    // Out-of-process commit triggers disk reload in hosted engine; hosted isolation persists.
    let landed2 = signed_call(
        &mut embedded,
        "ket_land",
        json!({
            "actorId": "owner",
            "symbol": "pricing::compute_tip",
            "code": "def compute_tip(cents):\n    return cents // 4\n",
        }),
        &owner_key,
    );
    assert_eq!(landed2["ok"], true, "{landed2}");

    let _lock = hosted.lock_current_transaction().unwrap();
    assert_eq!(hosted.frontier_id(), "F2");
    assert!(hosted.workspace().is_hosted_mode());
    assert!(!hosted.has_caller_signing_keys());
    assert!(hosted.workspace().local_signer().is_err());
}

#[test]
fn readonly_review_runs_without_disk_writes_locks_or_workers_and_matches_live_review() {
    let src_dir = tempfile::tempdir().unwrap();
    let dst_dir = tempfile::tempdir().unwrap();
    let src_home = tempfile::tempdir().unwrap();
    let dst_home = tempfile::tempdir().unwrap();
    write_python_fixture(src_dir.path());
    write_python_fixture(dst_dir.path());

    let (_, _, contributor_key) =
        init_ket_workspace_in(src_dir.path(), "contributor", Some(src_home.path())).unwrap();
    let (_, _, _owner_key) =
        init_ket_workspace_in(dst_dir.path(), "owner", Some(dst_home.path())).unwrap();

    let mut src = KetWorkspaceServer::new_with_key_home(
        src_dir.path(),
        None,
        McpProfile::Full,
        Some(src_home.path().to_path_buf()),
    )
    .unwrap();
    let dst = KetWorkspaceServer::new_with_key_home(
        dst_dir.path(),
        None,
        McpProfile::Full,
        Some(dst_home.path().to_path_buf()),
    )
    .unwrap();

    let land_res = signed_call(
        &mut src,
        "ket_land",
        json!({
            "actorId": "contributor",
            "symbol": "pricing::compute_tax",
            "code": "def compute_tax(cents):\n    return cents // 5\n",
        }),
        &contributor_key,
    );
    assert_eq!(land_res["ok"], true, "{land_res}");
    let patch_id = land_res["patchId"].as_str().unwrap().to_owned();
    let created = signed_call(
        &mut src,
        "ket_proposal_create",
        json!({
            "actorId": "contributor",
            "slug": "tax-update",
            "patchIds": [patch_id],
        }),
        &contributor_key,
    );
    assert_eq!(created["ok"], true, "{created}");
    let (bundle_bytes, _receipt) = src.signed_proposal("tax-update").unwrap();

    // Seed a pending webhook outbox entry in destination `.ket/` to verify review opens
    // do not start background webhook workers or mutate outbox state.
    let outbox_path = dst_dir.path().join(".ket").join("webhook_outbox.json");
    let outbox = WebhookOutbox {
        last_seq: 1,
        entries: vec![WebhookOutboxEntry {
            id: "evt-review-no-worker".into(),
            url: "http://127.0.0.1:9/never-dispatch".into(),
            event_kind: "proposal.submitted".into(),
            payload_json: json!({"event": "proposal.submitted"}).to_string(),
            created_at_unix: 1,
            attempts: 0,
            max_attempts: 3,
            next_attempt_at_unix: 0,
            status: WebhookOutboxStatus::Pending,
            last_error: None,
            last_status_code: None,
            delivered_at_unix: None,
        }],
    };
    fs::write(&outbox_path, ket_crypto::schema::encode(&outbox).unwrap()).unwrap();
    let outbox_before = fs::read(&outbox_path).unwrap();

    // Remove `.ket/lock` so we can assert `ReadOnlyWorkspaceSnapshot::load` never creates it.
    let lock_path = dst_dir.path().join(".ket").join("lock");
    let _ = fs::remove_file(&lock_path);
    let fp_before = WorkspaceDirFingerprint::capture(dst_dir.path());

    let policy = CapabilityPolicy::operator_full();
    let ro = ReadOnlyWorkspaceSnapshot::load(dst_dir.path()).unwrap();
    let ro_offer = ro
        .review_proposal_bundle(&bundle_bytes, "staging", &[], &policy)
        .unwrap();
    let ctx_offer = ProposalReviewContext::from_readonly_snapshot(&ro)
        .review_offer(&bundle_bytes, "staging", &[], &policy)
        .unwrap();
    let persisted_offer = ProposalReviewContext::from_persisted_state(
        dst.genesis_graph.clone(),
        dst.repo.graph.clone(),
        dst.tracks.export_persisted_state(),
        dst.excised_patch_ids.clone(),
    )
    .review_offer(&bundle_bytes, "staging", &[], &policy)
    .unwrap();
    let live_offer = dst.hosted_offer(&bundle_bytes, "staging", &policy).unwrap();

    assert!(
        !lock_path.exists(),
        "ReadOnlyWorkspaceSnapshot must never create .ket/lock"
    );
    assert_eq!(
        WorkspaceDirFingerprint::capture(dst_dir.path()),
        fp_before,
        "ReadOnlyWorkspaceSnapshot must not mutate .ket/ files"
    );

    // Every review surface must agree bit-for-bit on view, selected patches, and author keys.
    assert_eq!(ro_offer.view, live_offer.view);
    assert_eq!(ctx_offer.view, live_offer.view);
    assert_eq!(persisted_offer.view, live_offer.view);
    assert_eq!(ro_offer.patches, live_offer.patches);
    assert_eq!(persisted_offer.patches, live_offer.patches);
    assert_eq!(ro_offer.keys, live_offer.keys);
    assert_eq!(persisted_offer.keys, live_offer.keys);

    // Hosted review-only open must also hold zero signing keys and leave pending outbox untouched.
    let review_host =
        HostedWorkspaceEngine::open_review_only(dst_dir.path(), None, McpProfile::Full).unwrap();
    assert!(review_host.workspace().is_hosted_mode());
    assert!(!review_host.has_caller_signing_keys());
    assert!(review_host.workspace().local_signer().is_err());
    let host_offer = review_host
        .proposal_review_context()
        .review_offer(&bundle_bytes, "staging", &[], &policy)
        .unwrap();
    assert_eq!(host_offer.view, live_offer.view);

    // Give any accidental background thread a brief moment, then confirm outbox stayed pending.
    std::thread::sleep(std::time::Duration::from_millis(50));
    let outbox_after = load_webhook_outbox(&dst_dir.path().join(".ket")).unwrap();
    assert_eq!(outbox_after.pending_count(), 1);
    assert_eq!(outbox_after.entries[0].attempts, 0);
    assert_eq!(fs::read(&outbox_path).unwrap(), outbox_before);

    // Restricted read policy rejects proposals touching hidden modules across all review paths.
    let mut restricted = CapabilityPolicy::operator_full();
    restricted.allowed_read_modules = vec!["secret_billing".into()];
    assert!(ro
        .review_proposal_bundle(&bundle_bytes, "staging", &[], &restricted)
        .is_err());
    assert!(ProposalReviewContext::from_persisted_state(
        dst.genesis_graph.clone(),
        dst.repo.graph.clone(),
        dst.tracks.export_persisted_state(),
        dst.excised_patch_ids.clone(),
    )
    .review_offer(&bundle_bytes, "staging", &[], &restricted)
    .is_err());
    assert!(dst.hosted_offer(&bundle_bytes, "staging", &restricted).is_err());
}

#[test]
fn transaction_failure_recovery_and_historical_replay_parity() {
    let repo = tempfile::tempdir().unwrap();
    let key_home = tempfile::tempdir().unwrap();
    write_python_fixture(repo.path());

    let (_, _, owner_key) =
        init_ket_workspace_in(repo.path(), "owner", Some(key_home.path())).unwrap();
    let mut ws = KetWorkspaceServer::new_with_key_home(
        repo.path(),
        None,
        McpProfile::Full,
        Some(key_home.path().to_path_buf()),
    )
    .unwrap();

    // Commit F1 and capture the pre-F2 durable files.
    let f1 = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "owner",
            "symbol": "pricing::compute_tax",
            "code": "def compute_tax(cents):\n    return cents // 8\n",
        }),
        &owner_key,
    );
    assert_eq!(f1["ok"], true, "{f1}");
    let ket_dir = repo.path().join(".ket");
    let log_f1 = fs::read(ket_dir.join("log.jsonl")).unwrap();
    let metrics_f1 = fs::read(ket_dir.join("metrics.jsonl")).unwrap();
    let state_f1 = fs::read(ket_dir.join("state.json")).unwrap();
    let config_f1 = fs::read(ket_dir.join("config.json")).unwrap();
    let rev_f1 = workspace_revision_id(repo.path()).unwrap();

    // Commit F2 and capture the F2 durable files.
    let f2 = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "owner",
            "symbol": "pricing::compute_tip",
            "code": "def compute_tip(cents):\n    return cents // 3\n",
        }),
        &owner_key,
    );
    assert_eq!(f2["ok"], true, "{f2}");
    let expected_f0_root = ws.replay_frontier_graph("F0").unwrap().unwrap().merkle_root_hex();
    let expected_f1_root = ws.replay_frontier_graph("F1").unwrap().unwrap().merkle_root_hex();
    let expected_f2_root = ws.merkle_root_hex();
    let expected_entries = ws.committed_log_entries().unwrap();
    assert_eq!(expected_entries.len(), 2);

    let log_f2 = fs::read(ket_dir.join("log.jsonl")).unwrap();
    let metrics_f2 = fs::read(ket_dir.join("metrics.jsonl")).unwrap();
    let state_f2 = fs::read_to_string(ket_dir.join("state.json")).unwrap();
    let config_f2 = fs::read_to_string(ket_dir.join("config.json")).unwrap();

    // Simulate a crash mid-commit: roll back files to F1 with a torn trailing garbage tail
    // in log.jsonl, while leaving an authoritative append-journal transaction.json for F2.
    let log_suffix = String::from_utf8(log_f2[log_f1.len()..].to_vec()).unwrap();
    let metrics_suffix = String::from_utf8(metrics_f2[metrics_f1.len()..].to_vec()).unwrap();
    let tx_json = json!({
        "schemaVersion": 1,
        "config": config_f2,
        "state": state_f2,
        "log": {
            "prev_len": log_f1.len(),
            "prev_sha512": hex::encode(Sha512::digest(&log_f1)),
            "new_sha512": hex::encode(Sha512::digest(&log_f2)),
            "appended_suffix": log_suffix,
        },
        "metrics": {
            "prev_len": metrics_f1.len(),
            "prev_sha512": hex::encode(Sha512::digest(&metrics_f1)),
            "new_sha512": hex::encode(Sha512::digest(&metrics_f2)),
            "appended_suffix": metrics_suffix,
        },
    });
    let mut torn_log = log_f1;
    torn_log.extend_from_slice(b"{\"partial_torn_write\":");
    fs::write(ket_dir.join("log.jsonl"), &torn_log).unwrap();
    fs::write(ket_dir.join("metrics.jsonl"), &metrics_f1).unwrap();
    fs::write(ket_dir.join("state.json"), &state_f1).unwrap();
    fs::write(ket_dir.join("config.json"), &config_f1).unwrap();
    fs::write(
        ket_dir.join("transaction.json"),
        serde_json::to_vec(&tx_json).unwrap(),
    )
    .unwrap();

    assert!(has_pending_transaction(repo.path()));
    recover_workspace_transaction(repo.path(), Some(key_home.path())).unwrap();
    assert!(!has_pending_transaction(repo.path()));
    assert_ne!(workspace_revision_id(repo.path()).unwrap(), rev_f1);

    // Check full replay & frontier parity across embedded, hosted, and read-only engines.
    let recovered_embedded = KetWorkspaceServer::new_with_key_home(
        repo.path(),
        None,
        McpProfile::Full,
        Some(key_home.path().to_path_buf()),
    )
    .unwrap();
    let recovered_hosted =
        HostedWorkspaceEngine::open(repo.path(), None, McpProfile::Full).unwrap();
    let recovered_ro = ReadOnlyWorkspaceSnapshot::load(repo.path()).unwrap();

    for (label, f_id, f_idx, root, f0, f1_r, f2_r, count) in [
        (
            "embedded",
            recovered_embedded.frontier_id(),
            recovered_embedded.frontier_index(),
            recovered_embedded.merkle_root_hex(),
            recovered_embedded
                .replay_frontier_graph("F0")
                .unwrap()
                .unwrap()
                .merkle_root_hex(),
            recovered_embedded
                .replay_frontier_graph("F1")
                .unwrap()
                .unwrap()
                .merkle_root_hex(),
            recovered_embedded
                .replay_frontier_graph("F2")
                .unwrap()
                .unwrap()
                .merkle_root_hex(),
            recovered_embedded.committed_log_entries().unwrap().len(),
        ),
        (
            "hosted",
            recovered_hosted.frontier_id(),
            recovered_hosted.frontier_index(),
            recovered_hosted.merkle_root_hex(),
            recovered_hosted
                .replay_frontier_graph("F0")
                .unwrap()
                .unwrap()
                .merkle_root_hex(),
            recovered_hosted
                .replay_frontier_graph("F1")
                .unwrap()
                .unwrap()
                .merkle_root_hex(),
            recovered_hosted
                .replay_frontier_graph("F2")
                .unwrap()
                .unwrap()
                .merkle_root_hex(),
            recovered_hosted.committed_log_entries().unwrap().len(),
        ),
        (
            "readonly",
            recovered_ro.frontier_id(),
            recovered_ro.frontier_index(),
            recovered_ro.merkle_root_hex(),
            recovered_ro
                .replay_frontier_graph("F0")
                .unwrap()
                .unwrap()
                .merkle_root_hex(),
            recovered_ro
                .replay_frontier_graph("F1")
                .unwrap()
                .unwrap()
                .merkle_root_hex(),
            recovered_ro
                .replay_frontier_graph("F2")
                .unwrap()
                .unwrap()
                .merkle_root_hex(),
            recovered_ro.committed_log_entries().unwrap().len(),
        ),
    ] {
        assert_eq!(f_id, "F2", "{label} frontier id mismatch");
        assert_eq!(f_idx, 2, "{label} frontier index mismatch");
        assert_eq!(root, expected_f2_root, "{label} latest root mismatch");
        assert_eq!(f0, expected_f0_root, "{label} F0 replay mismatch");
        assert_eq!(f1_r, expected_f1_root, "{label} F1 replay mismatch");
        assert_eq!(f2_r, expected_f2_root, "{label} F2 replay mismatch");
        assert_eq!(count, expected_entries.len(), "{label} log count mismatch");
    }

    // Corrupt transaction prefix must fail closed without erasing committed log.jsonl.
    let bad_tx = json!({
        "schemaVersion": 1,
        "config": config_f2,
        "state": state_f2,
        "log": {
            "prev_len": log_f2.len(),
            "prev_sha512": "00".repeat(64),
            "appended_suffix": "",
        },
        "metrics": {
            "prev_len": metrics_f2.len(),
            "prev_sha512": hex::encode(Sha512::digest(&metrics_f2)),
            "appended_suffix": "",
        },
    });
    fs::write(
        ket_dir.join("transaction.json"),
        serde_json::to_vec(&bad_tx).unwrap(),
    )
    .unwrap();
    let err = recover_workspace_transaction(repo.path(), Some(key_home.path())).unwrap_err();
    assert!(
        err.contains("prefix SHA-512 mismatch"),
        "expected fail-closed corruption error, got: {err}"
    );
    assert_eq!(
        fs::read(ket_dir.join("log.jsonl")).unwrap(),
        log_f2,
        "failed recovery must preserve committed log.jsonl bytes"
    );
}

#[test]
fn transport_independent_reconciliation_permissions_and_verification() {
    let repo = tempfile::tempdir().unwrap();
    let key_home = tempfile::tempdir().unwrap();
    let lens_dir = tempfile::tempdir().unwrap();
    write_python_fixture(repo.path());

    let (_, _, owner_key) =
        init_ket_workspace_in(repo.path(), "owner", Some(key_home.path())).unwrap();

    let mut embedded = KetWorkspaceServer::new_with_key_home(
        repo.path(),
        None,
        McpProfile::Agent,
        Some(key_home.path().to_path_buf()),
    )
    .unwrap();
    attach_fast_verifier(&mut embedded);

    // Register a restricted agent + short-lived CA cert to verify WorkspaceAuthorizationApi.
    let ca = ActorKeyPair::generate("org-ca").unwrap();
    embedded.add_trusted_ca(&ca.public_only());

    let agent = ActorKeyPair::generate("restricted-agent").unwrap();
    let restricted_policy = CapabilityPolicy {
        allowed_nodes: vec!["fn_pricing_*".into()],
        allowed_read_modules: vec!["pricing".into()],
        can_land_lens: true,
        ..CapabilityPolicy::default()
    };
    embedded.register_public_key_agent(
        "restricted-agent",
        &agent.public_key_b64,
        restricted_policy,
    );
    embedded.persist_workspace_transaction().unwrap();

    let now = ket_workspace::workspace::unix_now_secs();
    let valid_cert = issue_signed_cert(
        &ca,
        "cert-valid-1",
        "restricted-agent",
        &agent.public_key_b64,
        now.saturating_sub(60),
        now + 3600,
        vec!["fn_pricing_*".into()],
    )
    .unwrap();
    let expired_cert = issue_signed_cert(
        &ca,
        "cert-expired-1",
        "restricted-agent",
        &agent.public_key_b64,
        now.saturating_sub(3600),
        now.saturating_sub(60),
        vec!["fn_pricing_*".into()],
    )
    .unwrap();

    // Authorization checks via WorkspaceAuthorizationApi.
    assert!(embedded.authorize_tool("ket_read").is_ok());
    assert!(embedded.authorize_tool("ket_excise_actor").is_err());

    let resolved = embedded
        .resolve_actor_policy("restricted-agent", &json!({ "cert": valid_cert }))
        .unwrap();
    let pricing_id =
        ket_workspace::workspace::resolve_symbol_alias(&embedded.repo.graph, "pricing::compute_tax")
            .unwrap();
    let secret_id = ket_workspace::workspace::resolve_symbol_alias(
        &embedded.repo.graph,
        "secret_billing::secret_margin",
    )
    .unwrap();
    let pricing_node = embedded.repo.graph.get_node(&pricing_id).unwrap();
    let secret_node = embedded.repo.graph.get_node(&secret_id).unwrap();
    assert_eq!(
        embedded.classify_node_read(pricing_node, Some(&resolved)),
        NodeReadAccess::Full
    );
    assert_ne!(
        embedded.classify_node_read(secret_node, Some(&resolved)),
        NodeReadAccess::Full
    );
    assert!(embedded
        .resolve_actor_policy("restricted-agent", &json!({ "cert": expired_cert }))
        .is_err());

    // Read tool enforces the same module permissions.
    let read_allowed = embedded
        .call_tool(
            "ket_read",
            &sign_read_args(&agent, json!({ "symbol": "pricing::compute_tax" }), Some(&valid_cert))
                .unwrap(),
        )
        .unwrap();
    assert_eq!(read_allowed["ok"], true, "{read_allowed}");
    let read_denied = embedded
        .call_tool(
            "ket_read",
            &sign_read_args(
                &agent,
                json!({ "symbol": "secret_billing::secret_margin" }),
                Some(&valid_cert),
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(read_denied["ok"], false, "{read_denied}");

    // Exercise WorkspaceReconciliationApi & custom WorkspaceSubmissionTransport -> HostedWorkspaceEngine.
    open_human_lens(&embedded.registry, &embedded.repo.graph, lens_dir.path(), "F0").unwrap();
    fs::write(
        lens_dir.path().join("pricing.py"),
        "def compute_tax(cents):\n    return cents // 7\n\ndef compute_tip(cents):\n    return cents // 5\n",
    )
    .unwrap();

    let dry_check = embedded
        .dry_check_lens(lens_dir.path(), Some("owner"), true)
        .unwrap();
    assert!(dry_check.ok && !dry_check.clean, "{dry_check:?}");

    let mut hosted = HostedWorkspaceEngine::open_with_key_home(
        repo.path(),
        None,
        McpProfile::Full,
        Some(key_home.path().to_path_buf()),
    )
    .unwrap();
    attach_fast_verifier(hosted.workspace_mut());
    assert!(!hosted.has_caller_signing_keys());

    let transport = InProcessHostedTransport {
        host: RefCell::new(&mut hosted),
        landed_calls: RefCell::new(0),
    };
    let report = land_human_lens_with_transport(
        lens_dir.path(),
        &mut embedded,
        "owner",
        "Update tax via transport-independent hosted engine",
        Some(&transport),
        &LensLandOptions {
            signer: Some(owner_key),
            ..LensLandOptions::default()
        },
    )
    .unwrap();
    assert_eq!(report.landed_patches.len(), 1, "{report:?}");
    assert_eq!(*transport.landed_calls.borrow(), 1);
    assert_eq!(hosted.frontier_id(), "F1");
    assert!(!hosted.has_caller_signing_keys());

    // Exercise check_lens_edit & WorkspaceVerificationApi on hosted engine.
    let check_edit = hosted
        .check_lens_edit(&LensCheckEditRequest {
            rel_path: "pricing.py".into(),
            file_content_b64: Some(B64.encode("def compute_tax(cents):\n    return cents // 6\n")),
            file_sha512: None,
            base_frontier: "F0".into(),
            base_file_nodes: BTreeMap::new(),
            base_node_names: BTreeMap::new(),
            base_declarations: BTreeMap::new(),
            preserved_node_bases: BTreeMap::new(),
            preserved_file_base: None,
            is_lazy_asset: false,
            expected_file_hash: None,
        })
        .unwrap();
    assert_eq!(check_edit.live_frontier, "F1");

    let verify_frontier = hosted.verify_current_frontier().unwrap();
    assert!(verify_frontier.ok, "{verify_frontier:?}");

    let check_res = hosted
        .verify_on_demand(&json!({ "typecheckOnly": true }))
        .unwrap();
    assert_eq!(check_res["ok"], true, "{check_res}");
}
