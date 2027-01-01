//! End-to-end integration tests for Issue #415:
//! - Scoped filtered semantic events (`symbol`, `dependency`, `verification`, `proposal`, `lens_drift`)
//!   over the optional per-user local service.
//! - Committed-state-only ordering, durable per-store event sequencing, bounded replay,
//!   backpressure (`maxEvents`, `maxBytes`, `hasMore`), slow-consumer eviction and gap recovery.
//! - Disconnect, store unload (`sweep_idle`), external commit while unloaded, service restart,
//!   and deterministic duplicate delivery deduplication.
//! - Live permission rechecks after policy changes, confidentiality changes, cert scope
//!   narrowing, excision, and revocation.
//! - Strict privacy and cross-workspace isolation (no restricted identities, paths, or counts
//!   across or within workspaces) and full MCP compatibility (`ket_changes`, `resources/*`).

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use base64::Engine as _;
use ket_core::{CausalPatch, ConfidentialityEnvelope, ConfidentialityMode, EncryptedEnvValue};
use ket_crypto::{sign_cert, sign_patch, ActorKeyPair, CapabilityPolicy, CertScope, ShortLivedCert};
use ket_daemon::server::{DaemonSyncWorktreeRequest, LifecycleClock, ManualClock};
use ket_daemon::service_ipc::{
    sign_resume_agent_credential_with_options, sign_resume_agent_credential_with_wait,
    BoundServiceRequest, BoundedWaitPolicy, CallerBinding, CanonicalStoreIdentity,
    CursorResetReason, DrainReason, NegotiationOffer, ResumeSubscriptionRequest,
    ResumeSubscriptionResponse, SemanticEventCategory, ServiceCapability, ServiceModePolicy,
    StoreRequestBinding, SubscriptionFilter, DEFAULT_RESUME_WAIT_TIMEOUT_MS,
    MAX_RESUME_WAIT_TIMEOUT_MS,
};
use ket_daemon::user_service::{
    connect_or_select_user_service, opaque_lens_id, resolve_local_store_identity, CallerSigner,
    HostEvictionPolicy, LensOpenRequest, ServiceConsumerState, ServiceEventBatch,
    ServiceEventConsumer, SubscriberCancelSignal, UserServiceBackend, UserServiceClient,
    UserServiceConfig, UserServiceServer,
};
use ket_daemon::{
    init_ket_workspace_in, open_human_lens, register_lens, KetWorkspaceServer, LensRegistryEntry,
    McpProfile, WorkspaceErrorCode, OPERATION_ID_METADATA_KEY,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn real_now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn init_multi_module_repo(
    root: &Path,
    key_home: &Path,
    actor: &str,
    files: &[(&str, &str)],
) -> (ActorKeyPair, CanonicalStoreIdentity) {
    fs::create_dir_all(root).unwrap();
    for (rel, content) in files {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    }
    let (_, _, human_key) = init_ket_workspace_in(root, actor, Some(key_home)).unwrap();
    let ws = KetWorkspaceServer::new_with_key_home(
        root,
        None,
        McpProfile::Full,
        Some(key_home.to_path_buf()),
    )
    .unwrap();
    open_human_lens(&ws.registry, &ws.repo.graph, root, &ws.repo.frontier_id()).unwrap();
    ws.persist_all().unwrap();
    let identity = resolve_local_store_identity(root).unwrap();
    drop(ws);
    (human_key, identity)
}

fn connect_client(
    state_dir: &Path,
    client_id: &str,
    caller_id: &str,
    clock: &ManualClock,
) -> UserServiceClient {
    match connect_or_select_user_service(
        state_dir,
        ServiceModePolicy::Enabled,
        client_id,
        caller_id,
        &NegotiationOffer::default_v1(),
        clock,
        BoundedWaitPolicy {
            readiness_timeout_ms: 30_000,
            ..BoundedWaitPolicy::default()
        },
        false,
    )
    .unwrap()
    {
        UserServiceBackend::Service(client) => *client,
        UserServiceBackend::Embedded => panic!("expected service backend when enabled"),
    }
}

#[allow(clippy::too_many_arguments)]
fn sign_mcp_tool(
    client: &UserServiceClient,
    store: &CanonicalStoreIdentity,
    caller: &CallerSigner,
    signing_key: &ActorKeyPair,
    tool: &str,
    mut args: Value,
    request_id: &str,
    clock: &ManualClock,
) -> Value {
    args["metadata"] = json!({ OPERATION_ID_METADATA_KEY: request_id });
    args["prepareOnly"] = json!(true);
    let prep = client
        .call_tool(store, caller, None, tool, args.clone(), clock)
        .unwrap();
    assert_eq!(prep["ok"], true, "prepareOnly failed for {tool}: {prep}");
    args["prepareOnly"] = json!(false);
    let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    let sig = sign_patch(&mut patch, signing_key).unwrap();
    args["clientSignature"] = json!(sig);
    client
        .call_tool(store, caller, Some(request_id.to_owned()), tool, args, clock)
        .unwrap()
}

#[allow(clippy::too_many_arguments)]
fn sign_rpc_action_tool(
    client: &UserServiceClient,
    store: &CanonicalStoreIdentity,
    caller: &CallerSigner,
    signing_key: &ActorKeyPair,
    tool: &str,
    mut args: Value,
    sig_field: &str,
    request_id: &str,
    clock: &ManualClock,
) -> Value {
    args["prepareOnly"] = json!(true);
    let prep = client
        .call_tool(store, caller, None, tool, args.clone(), clock)
        .unwrap();
    assert_eq!(prep["ok"], true, "prepareOnly failed for {tool}: {prep}");
    let sig = ket_daemon::workspace::sign_rpc_action(
        tool,
        prep["workspaceId"].as_str().unwrap(),
        prep["frontier"].as_str().unwrap(),
        signing_key,
        &prep["target"],
        prep["nonce"].as_str().unwrap(),
        prep["timestamp"].as_u64().unwrap(),
    )
    .unwrap();
    args["prepareOnly"] = json!(false);
    args["nonce"] = prep["nonce"].clone();
    args["timestamp"] = prep["timestamp"].clone();
    args[sig_field] = json!(sig);
    client
        .call_tool(store, caller, Some(request_id.to_owned()), tool, args, clock)
        .unwrap()
}

fn sign_agent_cert(
    ca: &ActorKeyPair,
    subject: &ActorKeyPair,
    cert_id: &str,
    now: u64,
    scope: CertScope,
) -> ShortLivedCert {
    sign_cert(
        ca,
        ShortLivedCert {
            cert_id: cert_id.to_owned(),
            actor_id: subject.actor_id.clone(),
            issuer_id: ca.actor_id.clone(),
            not_before: now.saturating_sub(60),
            not_after: now + 3600,
            subject_public_key_b64: subject.public_key_b64.clone(),
            allowed_nodes: vec!["*".to_owned()],
            scope: Some(scope),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap()
}

fn assert_strictly_monotonic_seqs(events: &[Value]) {
    let mut prev = 0u64;
    for ev in events {
        let seq = ev["seq"].as_u64().expect("event must carry numeric seq");
        assert!(
            seq > prev,
            "events must have strictly monotonic seq: prev={prev}, curr={seq}, events={events:?}"
        );
        assert!(
            ev["eventId"].as_str().is_some_and(|s| s.starts_with("evt_")),
            "event must carry stable evt_ eventId: {ev}"
        );
        prev = seq;
    }
}

#[test]
fn scoped_filters_symbol_dependency_verification_proposal_and_lens_drift_events() {
    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("state");
    let repo = tmp.path().join("repo");
    let detached_lens = tmp.path().join("my-secret-local-lens-dir");

    let (owner_key, store_id) = init_multi_module_repo(
        &repo,
        &key_home,
        "owner",
        &[
            (
                "pricing.py",
                "def calcFee(amount):\n    return amount * 0.02\n\ndef calcTax(amount):\n    return amount * 0.08\n",
            ),
            ("orders.py", "def checkout(amount):\n    return amount\n"),
            ("other.py", "def noop():\n    return 0\n"),
        ],
    );
    let signer = CallerSigner::human(owner_key.clone()).unwrap();

    let clock = Arc::new(ManualClock::new(real_now_unix()));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    cfg.open_options.key_home_override = Some(key_home);
    let server = UserServiceServer::start(cfg).unwrap();
    let client = connect_client(&state_dir, "automation-client", "owner", &clock);

    let open_resp = client
        .open_lens(
            &store_id,
            &signer,
            &LensOpenRequest {
                work_dir: detached_lens.clone(),
            },
            &*clock,
        )
        .unwrap();
    assert!(open_resp["baseFrontier"].is_string(), "{open_resp}");
    let canon_lens = detached_lens.canonicalize().unwrap();
    let expected_lens_id = opaque_lens_id(&store_id.workspace_id, &canon_lens);

    let sym_filter = SubscriptionFilter {
        module: Some("pricing".to_owned()),
        categories: BTreeSet::from([SemanticEventCategory::Symbol]),
        ..SubscriptionFilter::default()
    };
    let dep_filter = SubscriptionFilter {
        categories: BTreeSet::from([SemanticEventCategory::Dependency]),
        ..SubscriptionFilter::default()
    };
    let ver_filter = SubscriptionFilter {
        categories: BTreeSet::from([SemanticEventCategory::Verification]),
        ..SubscriptionFilter::default()
    };
    let ws_ctx = client.workspace_context(&store_id, &signer, &*clock).unwrap();
    let base_track = ws_ctx.default_landing_track;
    let prop_filter = SubscriptionFilter {
        track: Some(base_track.clone()),
        categories: BTreeSet::from([SemanticEventCategory::Proposal]),
        ..SubscriptionFilter::default()
    };
    let drift_filter = SubscriptionFilter {
        lens_id: Some(expected_lens_id.clone()),
        categories: BTreeSet::from([SemanticEventCategory::LensDrift]),
        ..SubscriptionFilter::default()
    };

    let mut sym_consumer = ServiceEventConsumer::new(sym_filter);
    let mut dep_consumer = ServiceEventConsumer::new(dep_filter);
    let mut ver_consumer = ServiceEventConsumer::new(ver_filter);
    let mut prop_consumer = ServiceEventConsumer::new(prop_filter);
    let mut drift_consumer = ServiceEventConsumer::new(drift_filter);

    let sym_sub = sym_consumer.subscribe(&client, &store_id, &signer, &*clock).unwrap();
    dep_consumer.subscribe(&client, &store_id, &signer, &*clock).unwrap();
    ver_consumer.subscribe(&client, &store_id, &signer, &*clock).unwrap();
    prop_consumer.subscribe(&client, &store_id, &signer, &*clock).unwrap();
    drift_consumer.subscribe(&client, &store_id, &signer, &*clock).unwrap();

    let bad_land = sign_mcp_tool(
        &client,
        &store_id,
        &signer,
        &owner_key,
        "ket_land",
        json!({
            "actorId": "owner",
            "symbol": "pricing::calcTax",
            "code": "def calcTax(amount):\n    return (((broken syntax\n",
            "intent": "uncommitted bad syntax",
        }),
        "op-bad-syntax-1",
        &clock,
    );
    assert_eq!(bad_land["ok"], false, "invalid syntax must fail landing: {bad_land}");

    match sym_consumer.poll_batch(&client, &store_id, &signer, &*clock).unwrap() {
        ServiceEventBatch::Events {
            events, latest_seq, ..
        } => {
            assert!(events.is_empty(), "uncommitted failure must emit zero events");
            assert_eq!(latest_seq, sym_sub.latest_seq);
        }
        other => panic!("expected empty Events batch after rejected edit, got {other:?}"),
    }

    let edit1 = sign_mcp_tool(
        &client,
        &store_id,
        &signer,
        &owner_key,
        "ket_land",
        json!({
            "actorId": "owner",
            "symbol": "pricing::calcTax",
            "code": "def calcTax(amount):\n    return amount * 0.10\n",
            "intent": "Adjust tax rate",
            "goalId": "goal_checkout",
        }),
        "op-sym-1",
        &clock,
    );
    assert_eq!(edit1["ok"], true, "{edit1}");
    assert_eq!(edit1["frontier"], "F1");

    match sym_consumer.poll_batch(&client, &store_id, &signer, &*clock).unwrap() {
        ServiceEventBatch::Events { events, .. } => {
            assert_eq!(events.len(), 1, "expected 1 pricing symbol.changed: {events:?}");
            assert_strictly_monotonic_seqs(&events);
            assert_eq!(events[0]["type"], "symbol.changed");
            assert_eq!(events[0]["category"], "symbol");
            assert_eq!(events[0]["payload"]["changes"][0]["symbol"], "pricing::calcTax");
            assert_eq!(events[0]["payload"]["changes"][0]["changeKind"], "modified");
        }
        other => panic!("expected symbol.changed batch, got {other:?}"),
    }

    match dep_consumer.poll_batch(&client, &store_id, &signer, &*clock).unwrap() {
        ServiceEventBatch::Events { events, .. } => {
            assert!(
                events.is_empty(),
                "body-only edit without edge/import change must emit zero dependency events: {events:?}"
            );
        }
        other => panic!("expected empty dependency batch, got {other:?}"),
    }

    match ver_consumer.poll_batch(&client, &store_id, &signer, &*clock).unwrap() {
        ServiceEventBatch::Events { events, .. } => {
            assert!(
                events.iter().any(|ev| ev["type"] == "finality.settled"),
                "expected finality.settled verification event: {events:?}"
            );
            assert_strictly_monotonic_seqs(&events);
        }
        other => panic!("expected verification batch, got {other:?}"),
    }

    match drift_consumer.poll_batch(&client, &store_id, &signer, &*clock).unwrap() {
        ServiceEventBatch::Events { events, .. } => {
            assert_eq!(events.len(), 1, "expected 1 lens.drift event: {events:?}");
            assert_eq!(events[0]["type"], "lens.drift");
            assert_eq!(events[0]["category"], "lens_drift");
            assert_eq!(events[0]["payload"]["lensId"], expected_lens_id);
            assert_eq!(events[0]["payload"]["state"], "behind");
            assert_eq!(events[0]["payload"]["drifted"], true);
            assert_eq!(events[0]["payload"]["behindFrontiers"], 1);
            assert_eq!(events[0]["payload"]["baselineFrontier"], "F0");
            assert_eq!(events[0]["payload"]["localFrontier"], "F1");
            let wire = serde_json::to_string(&events[0]).unwrap();
            assert!(
                !wire.contains("my-secret-local-lens-dir"),
                "lens.drift must never expose raw filesystem path: {wire}"
            );
        }
        other => panic!("expected lens.drift batch, got {other:?}"),
    }

    let edit2 = sign_mcp_tool(
        &client,
        &store_id,
        &signer,
        &owner_key,
        "ket_land",
        json!({
            "actorId": "owner",
            "symbol": "orders::checkout",
            "code": "def checkout(amount):\n    return calcTax(amount) + calcFee(amount)\n",
            "intent": "Add pricing call dependencies to checkout",
        }),
        "op-dep-1",
        &clock,
    );
    assert_eq!(edit2["ok"], true, "{edit2}");
    assert_eq!(edit2["frontier"], "F2");

    match sym_consumer.poll_batch(&client, &store_id, &signer, &*clock).unwrap() {
        ServiceEventBatch::Events { events, .. } => {
            assert!(
                events.is_empty(),
                "pricing symbol subscriber must not receive orders symbol edits: {events:?}"
            );
        }
        other => panic!("expected empty pricing symbol batch, got {other:?}"),
    }

    match dep_consumer.poll_batch(&client, &store_id, &signer, &*clock).unwrap() {
        ServiceEventBatch::Events { events, .. } => {
            assert_eq!(events.len(), 1, "expected 1 dependency.changed event: {events:?}");
            assert_eq!(events[0]["type"], "dependency.changed");
            assert_eq!(events[0]["category"], "dependency");
            let deps = events[0]["payload"]["dependencies"].as_array().unwrap();
            assert!(
                deps.iter().any(|d| {
                    d["changeKind"] == "added"
                        && d["edgeKind"] == "calls"
                        && d["fromSymbol"] == "orders::checkout"
                        && d["toSymbol"] == "pricing::calcTax"
                }),
                "expected calls dependency orders::checkout -> pricing::calcTax: {deps:?}"
            );
        }
        other => panic!("expected dependency.changed batch, got {other:?}"),
    }

    let sync_resp = client
        .sync_worktree(
            &store_id,
            &signer,
            &DaemonSyncWorktreeRequest {
                work_dir: detached_lens,
                ensure_in_place: false,
                only_if_behind: false,
                refresh_conflicts: false,
                expected_revision: None,
            },
            &*clock,
        )
        .unwrap();
    assert_eq!(sync_resp.frontier, "F2");

    match drift_consumer.poll_batch(&client, &store_id, &signer, &*clock).unwrap() {
        ServiceEventBatch::Events { events, .. } => {
            assert_strictly_monotonic_seqs(&events);
            assert!(
                events.iter().any(|ev| ev["payload"]["state"] == "behind"
                    && ev["payload"]["behindFrontiers"] == 2),
                "expected behind(2) transition: {events:?}"
            );
            let last = events.last().unwrap();
            assert_eq!(last["type"], "lens.drift");
            assert_eq!(last["payload"]["state"], "up_to_date");
            assert_eq!(last["payload"]["drifted"], false);
            assert_eq!(last["payload"]["baselineFrontier"], "F2");
            assert_eq!(last["payload"]["localFrontier"], "F2");
        }
        other => panic!("expected lens.drift resolution batch, got {other:?}"),
    }

    let goal_complete = sign_rpc_action_tool(
        &client,
        &store_id,
        &signer,
        &owner_key,
        "ket_goal_complete",
        json!({
            "actorId": "owner",
            "goalId": "goal_checkout",
            "summary": "Tax adjustment complete",
        }),
        "signature",
        "op-goal-complete-1",
        &clock,
    );
    assert_eq!(goal_complete["ok"], true, "{goal_complete}");

    let prop_create = sign_rpc_action_tool(
        &client,
        &store_id,
        &signer,
        &owner_key,
        "ket_proposal_create",
        json!({
            "actorId": "owner",
            "slug": "checkout-tax-update",
            "baseTrack": base_track,
            "patchIds": [edit1["patchId"].as_str().unwrap()],
            "goalId": "goal_checkout",
            "complete": true,
        }),
        "signature",
        "op-prop-create-1",
        &clock,
    );
    assert_eq!(prop_create["ok"], true, "{prop_create}");

    match prop_consumer.poll_batch(&client, &store_id, &signer, &*clock).unwrap() {
        ServiceEventBatch::Events { events, .. } => {
            assert_strictly_monotonic_seqs(&events);
            assert!(
                events.iter().any(|ev| ev["type"] == "proposal.created"),
                "expected proposal.created: {events:?}"
            );
            assert!(
                events
                    .iter()
                    .any(|ev| ev["type"] == "proposal.approved" || ev["type"] == "proposal.integrated"),
                "expected proposal.approved or proposal.integrated: {events:?}"
            );
        }
        other => panic!("expected proposal events batch, got {other:?}"),
    }

    let events_file = store_id
        .canonical_store_root
        .join(".ket")
        .join("service-events.json");
    assert!(events_file.is_file(), "durable .ket/service-events.json must exist");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&events_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "service-events.json must be 0600 private");
    }

    server
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
}

#[test]
fn bounded_replay_backpressure_slow_consumer_eviction_duplicate_delivery_and_pop_tampering() {
    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("state");
    let repo = tmp.path().join("repo-bounded");

    let (owner_key, store_id) = init_multi_module_repo(
        &repo,
        &key_home,
        "owner",
        &[("pricing.py", "def calcPrice(x):\n    return x + 1\n")],
    );
    let signer = CallerSigner::human(owner_key.clone()).unwrap();

    let clock = Arc::new(ManualClock::new(real_now_unix()));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    cfg.open_options.key_home_override = Some(key_home);
    cfg.event_replay_capacity = 6;
    let server = UserServiceServer::start(cfg).unwrap();
    let client = connect_client(&state_dir, "bp-client", "owner", &clock);

    let sym_filter = SubscriptionFilter {
        categories: BTreeSet::from([SemanticEventCategory::Symbol]),
        ..SubscriptionFilter::default()
    };

    let mut paged_consumer =
        ServiceEventConsumer::new(sym_filter.clone()).with_bounds(Some(1), Some(65_536));
    let sub_initial = paged_consumer
        .subscribe(&client, &store_id, &signer, &*clock)
        .unwrap();

    let mut slow_consumer = ServiceEventConsumer::new(sym_filter.clone());
    slow_consumer
        .subscribe(&client, &store_id, &signer, &*clock)
        .unwrap();

    for i in 2..=3 {
        let res = sign_mcp_tool(
            &client,
            &store_id,
            &signer,
            &owner_key,
            "ket_land",
            json!({
                "actorId": "owner",
                "symbol": "pricing::calcPrice",
                "code": format!("def calcPrice(x):\n    return x + {i}\n"),
                "intent": format!("Bump {i}"),
            }),
            &format!("op-bp-{i}"),
            &clock,
        );
        assert_eq!(res["ok"], true, "{res}");
    }

    let first_page = paged_consumer
        .poll_batch(&client, &store_id, &signer, &*clock)
        .unwrap();
    let (first_ev, first_id) = match first_page {
        ServiceEventBatch::Events {
            events,
            has_more,
            truncated,
            ..
        } => {
            assert_eq!(events.len(), 1, "max_events=1 must cap batch to 1 event");
            assert!(has_more, "expected has_more=true when second symbol event remains");
            assert!(truncated, "expected truncated=true when capped by max_events");
            let id = events[0]["eventId"].as_str().unwrap().to_owned();
            (events[0].clone(), id)
        }
        other => panic!("expected first paginated batch, got {other:?}"),
    };

    let saved_cursor = paged_consumer.cursor_token().unwrap().to_owned();
    paged_consumer.set_cursor_token(sub_initial.cursor_token.clone());
    let dup_replay = paged_consumer
        .poll_batch(&client, &store_id, &signer, &*clock)
        .unwrap();
    match dup_replay {
        ServiceEventBatch::Events {
            events,
            duplicates_ignored,
            ..
        } => {
            assert!(
                events.is_empty(),
                "replaying already-seen cursor must yield 0 unique events"
            );
            assert_eq!(duplicates_ignored, 1);
            assert_eq!(paged_consumer.duplicates_ignored(), 1);
        }
        other => panic!("expected deduplicated replay batch, got {other:?}"),
    }

    let raw_dup = client
        .resume_subscription_with_options(
            &store_id,
            &signer,
            sub_initial.cursor_token,
            Some(sym_filter.clone()),
            Some(1),
            None,
            &*clock,
        )
        .unwrap();
    match raw_dup {
        ResumeSubscriptionResponse::Replay { events, .. } => {
            assert_eq!(events.len(), 1);
            assert_eq!(events[0]["eventId"].as_str().unwrap(), first_id);
            assert_eq!(events[0]["seq"], first_ev["seq"]);
        }
        other @ ResumeSubscriptionResponse::ResetRequired { .. } => {
            panic!("expected deterministic Replay on duplicate cursor, got {other:?}")
        }
    }

    paged_consumer.set_cursor_token(saved_cursor);
    let second_page = paged_consumer
        .poll_batch(&client, &store_id, &signer, &*clock)
        .unwrap();
    match second_page {
        ServiceEventBatch::Events {
            events,
            has_more,
            truncated,
            ..
        } => {
            assert_eq!(events.len(), 1);
            assert!(!has_more, "expected has_more=false after draining all symbol events");
            assert!(!truncated);
            assert!(events[0]["seq"].as_u64().unwrap() > first_ev["seq"].as_u64().unwrap());
        }
        other => panic!("expected second paginated batch, got {other:?}"),
    }

    for i in 4..=7 {
        let res = sign_mcp_tool(
            &client,
            &store_id,
            &signer,
            &owner_key,
            "ket_land",
            json!({
                "actorId": "owner",
                "symbol": "pricing::calcPrice",
                "code": format!("def calcPrice(x):\n    return x + {i}\n"),
                "intent": format!("Overflow capacity {i}"),
            }),
            &format!("op-evict-{i}"),
            &clock,
        );
        assert_eq!(res["ok"], true, "{res}");
    }

    let slow_outcome = slow_consumer
        .poll_batch(&client, &store_id, &signer, &*clock)
        .unwrap();
    match slow_outcome {
        ServiceEventBatch::ResetRequired {
            reason: CursorResetReason::WindowEvicted {
                earliest_available_seq,
                latest_seq,
                ..
            },
            current_frontier,
            ..
        } => {
            assert!(earliest_available_seq > 1);
            assert!(latest_seq >= earliest_available_seq);
            assert_eq!(current_frontier, "F6");
            assert!(matches!(
                slow_consumer.state(),
                ServiceConsumerState::Stale {
                    reason: CursorResetReason::WindowEvicted { .. }
                }
            ));
        }
        other => panic!("expected WindowEvicted reset for slow consumer, got {other:?}"),
    }
    slow_consumer.mark_reconciled();
    assert_eq!(slow_consumer.state(), &ServiceConsumerState::Synchronized);

    let edit_after_reset = sign_mcp_tool(
        &client,
        &store_id,
        &signer,
        &owner_key,
        "ket_land",
        json!({
            "actorId": "owner",
            "symbol": "pricing::calcPrice",
            "code": "def calcPrice(x):\n    return x + 99\n",
            "intent": "Post-reset edit",
        }),
        "op-post-reset-1",
        &clock,
    );
    assert_eq!(edit_after_reset["ok"], true, "{edit_after_reset}");

    match slow_consumer
        .poll_batch(&client, &store_id, &signer, &*clock)
        .unwrap()
    {
        ServiceEventBatch::Events { events, .. } => {
            assert_eq!(events.len(), 1);
            assert_eq!(events[0]["frontier"], "F7");
        }
        other => panic!("expected post-reset recovery events, got {other:?}"),
    }

    let ca_key = ActorKeyPair::generate("tamper-ca").unwrap();
    let agent_key = ActorKeyPair::generate("tamper-agent").unwrap();
    let now = clock.now_unix_secs();
    let agent_cert = sign_agent_cert(
        &ca_key,
        &agent_key,
        "tamper-cert-1",
        now,
        CertScope {
            allowed_modules: vec!["pricing".to_owned()],
            allowed_read_modules: vec!["pricing".to_owned()],
            allowed_tracks: vec!["*".to_owned()],
            ..CertScope::default()
        },
    );
    {
        let sid = ket_workspace_host::CanonicalStoreId::local(store_id.canonical_store_root.clone());
        let leased = server
            .host()
            .acquire_lease(
                &sid,
                &ket_daemon::user_service::LocalOpenOptions::default(),
                ket_workspace_host::LeaseKind::WriteOperation,
                "enroll-tamper-agent",
            )
            .unwrap();
        leased
            .runtime()
            .with_workspace(|ws| {
                ws.add_trusted_ca(&ca_key.public_only());
                ws.register_public_key_agent(
                    "tamper-agent",
                    &agent_key.public_key_b64,
                    CapabilityPolicy {
                        allowed_nodes: vec!["*".to_owned()],
                        allowed_read_modules: vec!["pricing".to_owned()],
                        ..CapabilityPolicy::default()
                    },
                );
                ws.persist_all()
            })
            .unwrap();
    }
    let agent_client = connect_client(&state_dir, "tamper-cli", "tamper-agent", &clock);
    let agent_signer = CallerSigner::agent(agent_key.clone(), agent_cert.clone()).unwrap();
    let agent_sub = agent_client
        .subscribe_filtered(&store_id, &agent_signer, sym_filter.clone(), &*clock)
        .unwrap();

    let bound_req = BoundServiceRequest {
        protocol_version: agent_client.protocol_version(),
        service_epoch: agent_client.service_epoch(),
        request_id: "op-tamper-max-events".to_owned(),
        operation: "subscription.resume".to_owned(),
        store: StoreRequestBinding::from(&store_id),
        caller: CallerBinding {
            caller_id: "tamper-agent".to_owned(),
            client_id: "tamper-cli".to_owned(),
        },
        expected_frontier: None,
        payload: json!({}),
    };
    let signed_cred = sign_resume_agent_credential_with_options(
        &agent_key,
        agent_cert,
        &store_id,
        &bound_req,
        &agent_sub.cursor_token,
        None,
        Some(&sym_filter),
        Some(1),
        None,
        &*clock,
    )
    .unwrap();
    let tampered_req = ResumeSubscriptionRequest {
        request: bound_req,
        cursor_token: agent_sub.cursor_token,
        module_filter: None,
        filter: Some(sym_filter),
        max_events: Some(50),
        max_bytes: None,
        wait_timeout_ms: None,
        credential: signed_cred,
    };
    let tamper_err = agent_client
        .ipc()
        .resume_subscription(&tampered_req, &*clock)
        .unwrap_err();
    assert_eq!(
        tamper_err.code,
        WorkspaceErrorCode::PermissionDenied,
        "tampering with max_events after signing PoP must fail closed"
    );

    server
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
}

#[test]
fn disconnect_unload_external_commit_and_restart_preserve_durable_order() {
    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("state");
    let repo = tmp.path().join("repo-durable");

    let (owner_key, store_id) = init_multi_module_repo(
        &repo,
        &key_home,
        "owner",
        &[("pricing.py", "def calcPrice(x):\n    return x + 1\n")],
    );
    let signer = CallerSigner::human(owner_key.clone()).unwrap();

    let clock = Arc::new(ManualClock::new(real_now_unix()));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    cfg.open_options.key_home_override = Some(key_home.clone());
    cfg.host_policy = HostEvictionPolicy::default();
    cfg.host_policy.workspace.idle_unload_after = Duration::from_secs(30);
    cfg.host_policy.workspace.min_residency_after_wake = Duration::from_secs(5);
    let server1 = UserServiceServer::start(cfg.clone()).unwrap();
    let epoch1 = server1.descriptor().service_epoch;

    let sym_filter = SubscriptionFilter {
        categories: BTreeSet::from([SemanticEventCategory::Symbol]),
        ..SubscriptionFilter::default()
    };

    let client1 = connect_client(&state_dir, "cli-disconnect-1", "owner", &clock);
    let mut consumer = ServiceEventConsumer::new(sym_filter);
    let sub = consumer
        .subscribe(&client1, &store_id, &signer, &*clock)
        .unwrap();
    let initial_stream_epoch = sub.cursor.stream_epoch;

    let res1 = sign_mcp_tool(
        &client1,
        &store_id,
        &signer,
        &owner_key,
        "ket_land",
        json!({
            "actorId": "owner",
            "symbol": "pricing::calcPrice",
            "code": "def calcPrice(x):\n    return x + 2\n",
            "intent": "Edit 1",
        }),
        "op-dur-1",
        &clock,
    );
    assert_eq!(res1["ok"], true);
    drop(client1);

    let client2 = connect_client(&state_dir, "cli-disconnect-2", "owner", &clock);
    let seq1 = match consumer
        .poll_batch(&client2, &store_id, &signer, &*clock)
        .unwrap()
    {
        ServiceEventBatch::Events {
            events, latest_seq, ..
        } => {
            assert_eq!(events.len(), 1);
            assert_eq!(events[0]["streamEpoch"], initial_stream_epoch);
            assert_eq!(events[0]["frontier"], "F1");
            latest_seq
        }
        other => panic!("expected replay after disconnect/reconnect, got {other:?}"),
    };

    clock.advance(Duration::from_secs(60));
    let sweep = server1.sweep_idle();
    assert!(!sweep.unloaded_stores.is_empty(), "expected idle unload");
    assert_eq!(server1.status_report().host.resident_count, 0);

    let res2 = sign_mcp_tool(
        &client2,
        &store_id,
        &signer,
        &owner_key,
        "ket_land",
        json!({
            "actorId": "owner",
            "symbol": "pricing::calcPrice",
            "code": "def calcPrice(x):\n    return x + 3\n",
            "intent": "Edit 2 after unload",
        }),
        "op-dur-2",
        &clock,
    );
    assert_eq!(res2["ok"], true);

    let seq2 = match consumer
        .poll_batch(&client2, &store_id, &signer, &*clock)
        .unwrap()
    {
        ServiceEventBatch::Events {
            events, latest_seq, ..
        } => {
            assert_eq!(events.len(), 1);
            assert_eq!(events[0]["streamEpoch"], initial_stream_epoch);
            assert_eq!(events[0]["frontier"], "F2");
            assert!(
                events[0]["seq"].as_u64().unwrap() > seq1,
                "durable seq must stay strictly monotonic across store unload"
            );
            latest_seq
        }
        other => panic!("expected seamless replay across store unload, got {other:?}"),
    };

    clock.advance(Duration::from_secs(60));
    let sweep2 = server1.sweep_idle();
    assert!(!sweep2.unloaded_stores.is_empty());
    assert_eq!(server1.status_report().host.resident_count, 0);

    {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &repo,
            None,
            McpProfile::Full,
            Some(key_home),
        )
        .unwrap();
        let prep = ws
            .call_tool(
                "ket_land",
                &json!({
                    "actorId": "owner",
                    "symbol": "pricing::calcPrice",
                    "code": "def calcPrice(x):\n    return x + 4\n",
                    "intent": "External standalone commit while unloaded",
                    "prepareOnly": true,
                }),
            )
            .unwrap();
        let mut patch: CausalPatch =
            serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
        let sig = sign_patch(&mut patch, &owner_key).unwrap();
        let landed = ws
            .call_tool(
                "ket_land",
                &json!({
                    "actorId": "owner",
                    "symbol": "pricing::calcPrice",
                    "code": "def calcPrice(x):\n    return x + 4\n",
                    "intent": "External standalone commit while unloaded",
                    "prepareOnly": false,
                    "clientSignature": sig,
                }),
            )
            .unwrap();
        assert_eq!(landed["ok"], true, "{landed}");
        assert_eq!(landed["frontier"], "F3");
    }

    let seq3 = match consumer
        .poll_batch(&client2, &store_id, &signer, &*clock)
        .unwrap()
    {
        ServiceEventBatch::Events {
            events, latest_seq, ..
        } => {
            assert_eq!(events.len(), 1, "external commit while unloaded must emit symbol.changed");
            assert_eq!(events[0]["frontier"], "F3");
            assert!(latest_seq > seq2);
            latest_seq
        }
        other => panic!("expected replay of external commit after unload, got {other:?}"),
    };

    server1
        .begin_drain_and_wait(DrainReason::Restart, BoundedWaitPolicy::default())
        .unwrap();
    server1
        .stop_intentionally(BoundedWaitPolicy::default())
        .unwrap();

    let server2 = UserServiceServer::start(cfg).unwrap();
    let epoch2 = server2.descriptor().service_epoch;
    assert!(epoch2 > epoch1);

    let client3 = connect_client(&state_dir, "cli-after-restart", "owner", &clock);
    match consumer
        .poll_batch(&client3, &store_id, &signer, &*clock)
        .unwrap()
    {
        ServiceEventBatch::ResetRequired {
            reason:
                CursorResetReason::EpochRolledOver {
                    previous_service_epoch,
                    current_service_epoch,
                    ..
                },
            current_frontier,
            latest_seq,
            ..
        } => {
            assert_eq!(previous_service_epoch, epoch1);
            assert_eq!(current_service_epoch, epoch2);
            assert_eq!(current_frontier, "F3");
            assert!(
                latest_seq >= seq3,
                "durable latest_seq must not regress across restart: {latest_seq} < {seq3}"
            );
        }
        other => panic!("expected EpochRolledOver reset after restart, got {other:?}"),
    }
    consumer.mark_reconciled();

    let res4 = sign_mcp_tool(
        &client3,
        &store_id,
        &signer,
        &owner_key,
        "ket_land",
        json!({
            "actorId": "owner",
            "symbol": "pricing::calcPrice",
            "code": "def calcPrice(x):\n    return x + 5\n",
            "intent": "Edit 4 after restart",
        }),
        "op-dur-4",
        &clock,
    );
    assert_eq!(res4["ok"], true);

    match consumer
        .poll_batch(&client3, &store_id, &signer, &*clock)
        .unwrap()
    {
        ServiceEventBatch::Events {
            events, latest_seq, ..
        } => {
            assert_eq!(events.len(), 1);
            assert_eq!(events[0]["frontier"], "F4");
            assert_eq!(events[0]["streamEpoch"], initial_stream_epoch);
            assert!(latest_seq > seq3);
        }
        other => panic!("expected post-restart event with durable monotonic seq, got {other:?}"),
    }

    server2
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
}

#[test]
fn live_permission_rechecks_policy_change_confidentiality_cert_narrowing_excision_and_revocation() {
    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("state");
    let repo = tmp.path().join("repo-perms");

    let (owner_key, store_id) = init_multi_module_repo(
        &repo,
        &key_home,
        "owner",
        &[
            ("alpha.py", "def calcAlpha(x):\n    return x + 1\n"),
            ("beta.py", "def calcBeta(y):\n    return y * 2\n"),
        ],
    );
    let owner_signer = CallerSigner::human(owner_key.clone()).unwrap();

    let ca_key = ActorKeyPair::generate("perm-ca").unwrap();
    let alice_key = ActorKeyPair::generate("alice-agent").unwrap();
    let bob_key = ActorKeyPair::generate("bob-agent").unwrap();
    let clock = Arc::new(ManualClock::new(real_now_unix()));
    let now = clock.now_unix_secs();

    let alice_cert_wide = sign_agent_cert(
        &ca_key,
        &alice_key,
        "alice-cert-wide",
        now,
        CertScope {
            allowed_modules: vec!["alpha".to_owned(), "beta".to_owned()],
            allowed_read_modules: vec!["alpha".to_owned(), "beta".to_owned()],
            allowed_tracks: vec!["*".to_owned()],
            ..CertScope::default()
        },
    );
    let bob_cert = sign_agent_cert(
        &ca_key,
        &bob_key,
        "bob-cert-1",
        now,
        CertScope {
            allowed_modules: vec!["beta".to_owned()],
            allowed_read_modules: vec!["beta".to_owned()],
            allowed_tracks: vec!["*".to_owned()],
            ..CertScope::default()
        },
    );

    {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &repo,
            None,
            McpProfile::Full,
            Some(key_home.clone()),
        )
        .unwrap();
        ws.add_trusted_ca(&ca_key.public_only());
        ws.register_public_key_agent(
            "alice-agent",
            &alice_key.public_key_b64,
            CapabilityPolicy {
                allowed_nodes: vec!["*".to_owned()],
                allowed_read_modules: vec!["alpha".to_owned(), "beta".to_owned()],
                ..CapabilityPolicy::default()
            },
        );
        ws.register_public_key_agent(
            "bob-agent",
            &bob_key.public_key_b64,
            CapabilityPolicy {
                allowed_nodes: vec!["*".to_owned()],
                allowed_read_modules: vec!["beta".to_owned()],
                ..CapabilityPolicy::default()
            },
        );
        ws.persist_all().unwrap();
    }

    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    cfg.open_options.key_home_override = Some(key_home);
    cfg.host_policy = HostEvictionPolicy::default();
    cfg.host_policy.workspace.idle_unload_after = Duration::from_secs(30);
    cfg.host_policy.workspace.min_residency_after_wake = Duration::from_secs(5);
    let server = UserServiceServer::start(cfg).unwrap();

    let owner_client = connect_client(&state_dir, "owner-cli", "owner", &clock);
    let alice_client = connect_client(&state_dir, "alice-cli", "alice-agent", &clock);
    let bob_client = connect_client(&state_dir, "bob-cli", "bob-agent", &clock);
    let alice_signer_wide = CallerSigner::agent(alice_key.clone(), alice_cert_wide).unwrap();
    let bob_signer = CallerSigner::agent(bob_key.clone(), bob_cert).unwrap();

    let mut alice_consumer = ServiceEventConsumer::new(SubscriptionFilter::default());
    alice_consumer
        .subscribe(&alice_client, &store_id, &alice_signer_wide, &*clock)
        .unwrap();

    {
        let sid = ket_workspace_host::CanonicalStoreId::local(store_id.canonical_store_root.clone());
        let leased = server
            .host()
            .acquire_lease(
                &sid,
                &ket_daemon::user_service::LocalOpenOptions::default(),
                ket_workspace_host::LeaseKind::WriteOperation,
                "narrow-alice-policy",
            )
            .unwrap();
        leased
            .runtime()
            .with_workspace(|ws| {
                ws.policies.get_mut("alice-agent").unwrap().allowed_read_modules =
                    vec!["alpha".to_owned()];
                ws.persist_all()
            })
            .unwrap();
    }

    match alice_consumer
        .poll_batch(&alice_client, &store_id, &alice_signer_wide, &*clock)
        .unwrap()
    {
        ServiceEventBatch::ResetRequired {
            reason: CursorResetReason::ScopeChanged,
            ..
        } => {}
        other => panic!("expected ScopeChanged reset after policy narrowing, got {other:?}"),
    }
    alice_consumer.mark_reconciled();

    let beta_sub_err = alice_client
        .subscribe_filtered(
            &store_id,
            &alice_signer_wide,
            SubscriptionFilter {
                module: Some("beta".to_owned()),
                ..SubscriptionFilter::default()
            },
            &*clock,
        )
        .unwrap_err();
    assert_eq!(beta_sub_err.code, WorkspaceErrorCode::PermissionDenied);

    let bob_edit = sign_mcp_tool(
        &bob_client,
        &store_id,
        &bob_signer,
        &bob_key,
        "ket_land",
        json!({
            "actorId": "bob-agent",
            "symbol": "beta::calcBeta",
            "code": "def calcBeta(y):\n    return y * 10\n",
            "intent": "Bob edits beta",
        }),
        "op-bob-beta-1",
        &clock,
    );
    assert_eq!(bob_edit["ok"], true, "{bob_edit}");

    match alice_consumer
        .poll_batch(&alice_client, &store_id, &alice_signer_wide, &*clock)
        .unwrap()
    {
        ServiceEventBatch::Events { events, .. } => {
            assert!(
                events.is_empty(),
                "alice must not see beta edits after policy narrowing: {events:?}"
            );
        }
        other => panic!("expected empty Events batch for narrowed alice, got {other:?}"),
    }

    let alice_cert_narrow_track = sign_agent_cert(
        &ca_key,
        &alice_key,
        "alice-cert-narrow-track",
        now,
        CertScope {
            allowed_modules: vec!["alpha".to_owned()],
            allowed_read_modules: vec!["alpha".to_owned()],
            allowed_tracks: vec!["main".to_owned()],
            ..CertScope::default()
        },
    );
    let alice_signer_narrow =
        CallerSigner::agent(alice_key, alice_cert_narrow_track).unwrap();
    match alice_consumer
        .poll_batch(&alice_client, &store_id, &alice_signer_narrow, &*clock)
        .unwrap()
    {
        ServiceEventBatch::ResetRequired {
            reason: CursorResetReason::ScopeChanged,
            ..
        } => {}
        other => panic!("expected ScopeChanged reset after cert scope narrowing, got {other:?}"),
    }
    alice_consumer.mark_reconciled();

    {
        let sid = ket_workspace_host::CanonicalStoreId::local(store_id.canonical_store_root.clone());
        let leased = server
            .host()
            .acquire_lease(
                &sid,
                &ket_daemon::user_service::LocalOpenOptions::default(),
                ket_workspace_host::LeaseKind::WriteOperation,
                "mark-alpha-opaque",
            )
            .unwrap();
        leased
            .runtime()
            .with_workspace(|ws| {
                let nid = ws.resolve_symbol_alias("alpha::calcAlpha").unwrap();
                let mut node = ws.repo.graph.get_node(&nid).unwrap().clone();
                node.confidentiality = Some(Box::new(ConfidentialityEnvelope {
                    mode: ConfidentialityMode::OpaqueScope,
                    scope_id: "top_secret".to_owned(),
                    envelope: EncryptedEnvValue {
                        version: 1,
                        algorithm: ket_core::SECRET_ENVELOPE_ALGORITHM.to_owned(),
                        workspace_id: ws.workspace_id(),
                        node_id: nid,
                        patch_id: "p_opaque".to_owned(),
                        scope_id: "top_secret".to_owned(),
                        dek_epoch: 1,
                        contract_hash: "00".repeat(48),
                        author: "owner".to_owned(),
                        nonce_b64: "AAAAAAAAAAAAAAAA".to_owned(),
                        ciphertext_b64: "AAAA".to_owned(),
                        envelope_sha512: "00".repeat(64),
                        signature: None,
                        updated_at_unix: now,
                    },
                }));
                ws.repo.graph.upsert_node(node);
                ws.persist_all()
            })
            .unwrap();
    }

    match alice_consumer
        .poll_batch(&alice_client, &store_id, &alice_signer_narrow, &*clock)
        .unwrap()
    {
        ServiceEventBatch::ResetRequired {
            reason: CursorResetReason::ScopeChanged,
            ..
        } => {}
        other => panic!("expected ScopeChanged reset when alpha node became Opaque, got {other:?}"),
    }
    alice_consumer.mark_reconciled();

    let excise_res = sign_rpc_action_tool(
        &owner_client,
        &store_id,
        &owner_signer,
        &owner_key,
        "ket_excise_actor",
        json!({
            "requesterId": "owner",
            "actorId": "bob-agent",
            "reason": "test excision",
        }),
        "requesterSignature",
        "op-excise-bob-1",
        &clock,
    );
    assert_eq!(excise_res["ok"], true, "{excise_res}");

    match alice_consumer
        .poll_batch(&alice_client, &store_id, &alice_signer_narrow, &*clock)
        .unwrap()
    {
        ServiceEventBatch::ResetRequired {
            reason: CursorResetReason::HistoryExcised,
            ..
        } => {}
        other => panic!("expected HistoryExcised reset after actor excision, got {other:?}"),
    }
    alice_consumer.mark_reconciled();

    {
        let sid = ket_workspace_host::CanonicalStoreId::local(store_id.canonical_store_root.clone());
        let leased = server
            .host()
            .acquire_lease(
                &sid,
                &ket_daemon::user_service::LocalOpenOptions::default(),
                ket_workspace_host::LeaseKind::WriteOperation,
                "revoke-alice",
            )
            .unwrap();
        leased
            .runtime()
            .with_workspace(|ws| {
                ws.revoke_actor("alice-agent")?;
                ws.persist_all()
            })
            .unwrap();
    }

    match alice_consumer
        .poll_batch(&alice_client, &store_id, &alice_signer_narrow, &*clock)
        .unwrap()
    {
        ServiceEventBatch::Revoked { .. } => {
            assert!(matches!(
                alice_consumer.state(),
                ServiceConsumerState::Revoked { .. }
            ));
        }
        other => panic!("expected Revoked after revoking alice-agent, got {other:?}"),
    }

    clock.advance(Duration::from_secs(60));
    let _ = server.sweep_idle();
    assert_eq!(server.status_report().host.resident_count, 0);

    match alice_consumer
        .poll_batch(&alice_client, &store_id, &alice_signer_narrow, &*clock)
        .unwrap()
    {
        ServiceEventBatch::Revoked { .. } => {}
        other => panic!("revoked actor must remain denied after store unload, got {other:?}"),
    }

    server
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
}

#[test]
#[allow(clippy::similar_names)]
fn privacy_and_cross_workspace_isolation_hide_restricted_identities_paths_edges_lenses_and_counts() {
    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("state");
    let repo_a = tmp.path().join("workspace-alpha-secret-root");
    let repo_b = tmp.path().join("workspace-beta-isolated-root");

    let (owner_a, store_a) = init_multi_module_repo(
        &repo_a,
        &key_home,
        "owner-a",
        &[
            ("alpha.py", "def calcAlpha(x):\n    return x + 1\n"),
            ("beta.py", "def secretCalc(y):\n    return y * 7\n"),
        ],
    );
    let (owner_b, store_b) = init_multi_module_repo(
        &repo_b,
        &key_home,
        "owner-b",
        &[("other.py", "def workspaceBFn(z):\n    return z + 100\n")],
    );

    let ca_key = ActorKeyPair::generate("iso-ca").unwrap();
    let alpha_key = ActorKeyPair::generate("alpha-only-agent").unwrap();
    let beta_key = ActorKeyPair::generate("beta-only-agent").unwrap();
    let clock = Arc::new(ManualClock::new(real_now_unix()));
    let now = clock.now_unix_secs();

    let alpha_cert = sign_agent_cert(
        &ca_key,
        &alpha_key,
        "alpha-iso-cert",
        now,
        CertScope {
            allowed_modules: vec!["alpha".to_owned()],
            allowed_read_modules: vec!["alpha".to_owned()],
            allowed_tracks: vec!["*".to_owned()],
            ..CertScope::default()
        },
    );
    let beta_cert = sign_agent_cert(
        &ca_key,
        &beta_key,
        "beta-iso-cert",
        now,
        CertScope {
            allowed_modules: vec!["beta".to_owned()],
            allowed_read_modules: vec!["beta".to_owned()],
            allowed_tracks: vec!["*".to_owned()],
            ..CertScope::default()
        },
    );

    let alpha_lens_dir = tmp.path().join("alpha-private-lens-path");
    let beta_lens_dir = tmp.path().join("beta-topsecret-lens-path");
    {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &repo_a,
            None,
            McpProfile::Full,
            Some(key_home.clone()),
        )
        .unwrap();
        ws.add_trusted_ca(&ca_key.public_only());
        ws.register_public_key_agent(
            "alpha-only-agent",
            &alpha_key.public_key_b64,
            CapabilityPolicy {
                allowed_nodes: vec!["*".to_owned()],
                allowed_read_modules: vec!["alpha".to_owned()],
                ..CapabilityPolicy::default()
            },
        );
        ws.register_public_key_agent(
            "beta-only-agent",
            &beta_key.public_key_b64,
            CapabilityPolicy {
                allowed_nodes: vec!["*".to_owned()],
                allowed_read_modules: vec!["beta".to_owned()],
                ..CapabilityPolicy::default()
            },
        );
        open_human_lens(&ws.registry, &ws.repo.graph, &alpha_lens_dir, &ws.repo.frontier_id())
            .unwrap();
        open_human_lens(&ws.registry, &ws.repo.graph, &beta_lens_dir, &ws.repo.frontier_id())
            .unwrap();
        register_lens(
            &ws.store_root,
            LensRegistryEntry {
                path: alpha_lens_dir,
                actor_id: Some("alpha-only-agent".to_owned()),
                goal_id: Some("goal_alpha".to_owned()),
                cert_id: Some("alpha-iso-cert".to_owned()),
                cert_file: None,
                key_file: None,
                allowed_modules: vec!["alpha".to_owned()],
                allowed_tracks: vec!["main".to_owned()],
                created_at: now,
            },
        )
        .unwrap();
        register_lens(
            &ws.store_root,
            LensRegistryEntry {
                path: beta_lens_dir,
                actor_id: Some("beta-only-agent".to_owned()),
                goal_id: Some("goal_beta_secret".to_owned()),
                cert_id: Some("beta-iso-cert".to_owned()),
                cert_file: None,
                key_file: None,
                allowed_modules: vec!["beta".to_owned()],
                allowed_tracks: vec!["main".to_owned()],
                created_at: now,
            },
        )
        .unwrap();
        ws.persist_all().unwrap();
    }

    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    cfg.open_options.key_home_override = Some(key_home);
    let server = UserServiceServer::start(cfg).unwrap();

    let owner_a_client = connect_client(&state_dir, "owner-a-cli", "owner-a", &clock);
    let owner_b_client = connect_client(&state_dir, "owner-b-cli", "owner-b", &clock);
    let alpha_client = connect_client(&state_dir, "alpha-cli", "alpha-only-agent", &clock);
    let beta_client = connect_client(&state_dir, "beta-cli", "beta-only-agent", &clock);

    let owner_a_signer = CallerSigner::human(owner_a.clone()).unwrap();
    let owner_b_signer = CallerSigner::human(owner_b.clone()).unwrap();
    let alpha_signer = CallerSigner::agent(alpha_key, alpha_cert).unwrap();
    let beta_signer = CallerSigner::agent(beta_key.clone(), beta_cert).unwrap();

    let alpha_sub = alpha_client
        .subscribe_filtered(&store_a, &alpha_signer, SubscriptionFilter::default(), &*clock)
        .unwrap();
    let beta_sub = beta_client
        .subscribe_filtered(&store_a, &beta_signer, SubscriptionFilter::default(), &*clock)
        .unwrap();
    let owner_a_sub = owner_a_client
        .subscribe(&store_a, &owner_a_signer, None, &*clock)
        .unwrap();

    let ws_b_edit = sign_mcp_tool(
        &owner_b_client,
        &store_b,
        &owner_b_signer,
        &owner_b,
        "ket_land",
        json!({
            "actorId": "owner-b",
            "symbol": "other::workspaceBFn",
            "code": "def workspaceBFn(z):\n    return z + 999\n",
            "intent": "Edit in workspace B",
        }),
        "op-ws-b-1",
        &clock,
    );
    assert_eq!(ws_b_edit["ok"], true, "{ws_b_edit}");

    match owner_a_client
        .resume_subscription(&store_a, &owner_a_signer, owner_a_sub.cursor_token.clone(), None, &*clock)
        .unwrap()
    {
        ResumeSubscriptionResponse::Replay {
            events, latest_seq, ..
        } => {
            assert!(events.is_empty(), "workspace B activity must never appear in workspace A");
            assert_eq!(
                latest_seq, owner_a_sub.latest_seq,
                "workspace B activity must never advance workspace A seq"
            );
        }
        other @ ResumeSubscriptionResponse::ResetRequired { .. } => {
            panic!("expected empty replay on workspace A, got {other:?}")
        }
    }

    let cross_ws_err = owner_b_client
        .resume_subscription(&store_b, &owner_b_signer, owner_a_sub.cursor_token, None, &*clock)
        .unwrap_err();
    assert_eq!(cross_ws_err.code, WorkspaceErrorCode::PermissionDenied);

    let multi_mod = sign_mcp_tool(
        &owner_a_client,
        &store_a,
        &owner_a_signer,
        &owner_a,
        "ket_land",
        json!({
            "actorId": "owner-a",
            "changes": [
                {
                    "file": "alpha.py",
                    "code": "from beta import secretCalc\ndef calcAlpha(x):\n    return secretCalc(x) + 1\n"
                },
                {
                    "symbol": "beta::secretCalc",
                    "code": "def secretCalc(y):\n    return y * 8\n"
                }
            ],
            "intent": "Cross-module change touching alpha and beta",
        }),
        "op-multi-mod-1",
        &clock,
    );
    assert_eq!(multi_mod["ok"], true, "{multi_mod}");

    let alpha_cursor_2 = match alpha_client
        .resume_subscription_with_options(
            &store_a,
            &alpha_signer,
            alpha_sub.cursor_token,
            None,
            None,
            None,
            &*clock,
        )
        .unwrap()
    {
        ResumeSubscriptionResponse::Replay {
            events,
            next_cursor_token,
            ..
        } => {
            let serialized = serde_json::to_string(&events).unwrap();
            assert!(
                events.iter().any(|ev| ev["type"] == "symbol.changed"),
                "alpha should receive authorized symbol.changed: {events:?}"
            );
            assert!(
                events.iter().any(|ev| ev["type"] == "lens.drift"),
                "alpha should receive its own lens.drift: {events:?}"
            );
            assert!(serialized.contains("alpha::calcAlpha"));
            assert!(!serialized.contains("secretCalc"), "must not leak beta symbol: {serialized}");
            assert!(!serialized.contains("beta-only-agent"), "must not leak beta actor: {serialized}");
            assert!(!serialized.contains("goal_beta_secret"), "must not leak beta goal: {serialized}");
            assert!(
                !serialized.contains("beta-topsecret-lens-path"),
                "must not leak beta lens path: {serialized}"
            );
            assert!(
                !serialized.contains("alpha-private-lens-path"),
                "must not leak host lens path: {serialized}"
            );
            assert!(
                !serialized.contains("workspace-alpha-secret-root"),
                "must not leak store root path: {serialized}"
            );
            assert!(
                !serialized.contains("workspace-beta-isolated-root"),
                "must not leak workspace B path: {serialized}"
            );
            for ev in &events {
                if ev["type"] == "dependency.changed" {
                    let deps = ev["payload"]["dependencies"].as_array().unwrap();
                    assert!(
                        deps.iter().all(|d| d["toModule"].as_str() != Some("beta")),
                        "cross-module dependency pointing into restricted beta must be stripped: {deps:?}"
                    );
                }
            }
            next_cursor_token
        }
        other @ ResumeSubscriptionResponse::ResetRequired { .. } => {
            panic!("expected Replay for alpha-only-agent, got {other:?}")
        }
    };

    let beta_res = beta_client
        .resume_subscription(&store_a, &beta_signer, beta_sub.cursor_token, None, &*clock)
        .unwrap();
    match beta_res {
        ResumeSubscriptionResponse::Replay { events, .. } => {
            let serialized = serde_json::to_string(&events).unwrap();
            assert!(serialized.contains("beta::secretCalc"));
            assert!(!serialized.contains("calcAlpha"), "must not leak alpha symbol: {serialized}");
            assert!(!serialized.contains("alpha-only-agent"), "must not leak alpha actor: {serialized}");
            assert!(!serialized.contains("goal_alpha"), "must not leak alpha goal: {serialized}");
        }
        other @ ResumeSubscriptionResponse::ResetRequired { .. } => {
            panic!("expected Replay for beta-only-agent, got {other:?}")
        }
    }

    let alpha_edit_1 = sign_mcp_tool(
        &owner_a_client,
        &store_a,
        &owner_a_signer,
        &owner_a,
        "ket_land",
        json!({
            "actorId": "owner-a",
            "symbol": "alpha::calcAlpha",
            "code": "def calcAlpha(x):\n    return x + 42\n",
            "intent": "One alpha edit",
        }),
        "op-alpha-one",
        &clock,
    );
    assert_eq!(alpha_edit_1["ok"], true);

    for i in 1..=3 {
        let beta_only = sign_mcp_tool(
            &beta_client,
            &store_a,
            &beta_signer,
            &beta_key,
            "ket_land",
            json!({
                "actorId": "beta-only-agent",
                "symbol": "beta::secretCalc",
                "code": format!("def secretCalc(y):\n    return y * {}\n", 10 + i),
                "intent": format!("Beta-only edit {i}"),
            }),
            &format!("op-beta-tail-{i}"),
            &clock,
        );
        assert_eq!(beta_only["ok"], true);
    }

    let alpha_sym_sub = alpha_client
        .subscribe_filtered(
            &store_a,
            &alpha_signer,
            SubscriptionFilter {
                categories: BTreeSet::from([SemanticEventCategory::Symbol]),
                ..SubscriptionFilter::default()
            },
            &*clock,
        )
        .unwrap();
    let _ = alpha_cursor_2;

    let alpha_edit_2 = sign_mcp_tool(
        &owner_a_client,
        &store_a,
        &owner_a_signer,
        &owner_a,
        "ket_land",
        json!({
            "actorId": "owner-a",
            "symbol": "alpha::calcAlpha",
            "code": "def calcAlpha(x):\n    return x + 43\n",
            "intent": "Alpha edit before beta tail",
        }),
        "op-alpha-before-tail",
        &clock,
    );
    assert_eq!(alpha_edit_2["ok"], true);
    let beta_tail_after = sign_mcp_tool(
        &beta_client,
        &store_a,
        &beta_signer,
        &beta_key,
        "ket_land",
        json!({
            "actorId": "beta-only-agent",
            "symbol": "beta::secretCalc",
            "code": "def secretCalc(y):\n    return y * 99\n",
            "intent": "Trailing beta edit",
        }),
        "op-beta-after-alpha",
        &clock,
    );
    assert_eq!(beta_tail_after["ok"], true);

    match alpha_client
        .resume_subscription_with_options(
            &store_a,
            &alpha_signer,
            alpha_sym_sub.cursor_token,
            Some(SubscriptionFilter {
                categories: BTreeSet::from([SemanticEventCategory::Symbol]),
                ..SubscriptionFilter::default()
            }),
            Some(1),
            None,
            &*clock,
        )
        .unwrap()
    {
        ResumeSubscriptionResponse::Replay {
            events,
            has_more,
            truncated,
            ..
        } => {
            assert_eq!(events.len(), 1);
            assert!(
                !has_more && !truncated,
                "trailing restricted beta events must NOT cause has_more=true side channel"
            );
        }
        other @ ResumeSubscriptionResponse::ResetRequired { .. } => {
            panic!("expected Replay with no restricted has_more leak, got {other:?}")
        }
    }

    server
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
}

#[test]
fn mcp_compatibility_shares_durable_stream_epoch_seq_and_surfaces_new_semantic_events() {
    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("state");
    let repo = tmp.path().join("repo-mcp-compat");
    let detached_lens = tmp.path().join("mcp-lens");

    let (owner_key, store_id) = init_multi_module_repo(
        &repo,
        &key_home,
        "owner",
        &[(
            "pricing.py",
            "def calcFee(amount):\n    return amount * 0.02\n\ndef calcTax(amount):\n    return amount * 0.08\n",
        )],
    );
    let signer = CallerSigner::human(owner_key.clone()).unwrap();
    let clock = Arc::new(ManualClock::new(real_now_unix()));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    cfg.open_options.key_home_override = Some(key_home);
    let server = UserServiceServer::start(cfg).unwrap();
    let client = connect_client(&state_dir, "mcp-compat-cli", "owner", &clock);

    client
        .open_lens(
            &store_id,
            &signer,
            &LensOpenRequest {
                work_dir: detached_lens,
            },
            &*clock,
        )
        .unwrap();

    let sub = client.subscribe(&store_id, &signer, None, &*clock).unwrap();

    let frontier_rpc = client
        .call_mcp_rpc(
            &store_id,
            &signer,
            None,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "resources/read",
                "params": { "uri": "ket://frontier" }
            }),
            &*clock,
        )
        .unwrap();
    assert!(frontier_rpc["error"].is_null(), "{frontier_rpc}");
    let frontier_body: Value = serde_json::from_str(
        frontier_rpc["result"]["contents"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        frontier_body["streamEpoch"].as_str(),
        Some(sub.cursor.stream_epoch.as_str()),
        "MCP ket://frontier and service subscription must share streamEpoch"
    );
    assert_eq!(frontier_body["latestSeq"].as_u64(), Some(sub.latest_seq));
    let initial_mcp_cursor = frontier_body["cursor"].as_str().unwrap().to_owned();

    let edit = sign_mcp_tool(
        &client,
        &store_id,
        &signer,
        &owner_key,
        "ket_land",
        json!({
            "actorId": "owner",
            "symbol": "pricing::calcTax",
            "code": "def calcTax(amount):\n    return calcFee(amount) + amount * 0.08\n",
            "intent": "Add calcFee call dependency",
        }),
        "op-mcp-dep-1",
        &clock,
    );
    assert_eq!(edit["ok"], true, "{edit}");

    let changes = client
        .call_tool(
            &store_id,
            &signer,
            None,
            "ket_changes",
            json!({
                "actorId": "owner",
                "sinceCursor": initial_mcp_cursor,
                "sinceFrontier": "F0",
            }),
            &*clock,
        )
        .unwrap();
    assert_eq!(changes["ok"], true, "{changes}");
    assert_eq!(changes["mode"], "delta");
    assert_eq!(changes["frontier"], "F1");
    assert_eq!(changes["frontierChanged"], true);
    assert_eq!(
        changes["streamEpoch"].as_str(),
        Some(sub.cursor.stream_epoch.as_str())
    );
    assert!(
        !changes["dependencyChanges"].as_array().unwrap().is_empty(),
        "ket_changes must surface dependency.changed: {changes}"
    );
    assert!(
        !changes["lensDriftChanges"].as_array().unwrap().is_empty(),
        "ket_changes must surface lens.drift: {changes}"
    );

    match client
        .resume_subscription(&store_id, &signer, sub.cursor_token, None, &*clock)
        .unwrap()
    {
        ResumeSubscriptionResponse::Replay {
            events, latest_seq, ..
        } => {
            assert_strictly_monotonic_seqs(&events);
            assert_eq!(
                Some(latest_seq),
                changes["latestSeq"].as_u64(),
                "MCP ket_changes and service subscription must share identical latestSeq"
            );
        }
        other @ ResumeSubscriptionResponse::ResetRequired { .. } => {
            panic!("expected Replay matching MCP ket_changes, got {other:?}")
        }
    }

    server
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
}

#[test]
fn oversize_single_event_returns_bounded_explicit_recovery_without_skip_or_spin() {
    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("state");
    let repo = tmp.path().join("repo-oversize");

    let (owner_key, store_id) = init_multi_module_repo(
        &repo,
        &key_home,
        "owner",
        &[(
            "pricing.py",
            "def sym_alpha_one(x):\n    return x + 1\n\n\
             def sym_alpha_two(x):\n    return x + 2\n\n\
             def sym_alpha_three(x):\n    return x + 3\n\n\
             def sym_alpha_four(x):\n    return x + 4\n\n\
             def sym_alpha_five(x):\n    return x + 5\n\n\
             def sym_alpha_six(x):\n    return x + 6\n",
        )],
    );
    let signer = CallerSigner::human(owner_key.clone()).unwrap();

    let clock = Arc::new(ManualClock::new(real_now_unix()));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    cfg.open_options.key_home_override = Some(key_home);
    let server = UserServiceServer::start(cfg).unwrap();
    let client = connect_client(&state_dir, "oversize-cli", "owner", &clock);

    let sym_filter = SubscriptionFilter {
        categories: BTreeSet::from([SemanticEventCategory::Symbol]),
        ..SubscriptionFilter::default()
    };

    let sub_initial = client
        .subscribe_filtered(&store_id, &signer, sym_filter.clone(), &*clock)
        .unwrap();

    let big_edit = sign_mcp_tool(
        &client,
        &store_id,
        &signer,
        &owner_key,
        "ket_land",
        json!({
            "actorId": "owner",
            "changes": [
                {"symbol": "pricing::sym_alpha_one", "code": "def sym_alpha_one(x):\n    return x + 101\n"},
                {"symbol": "pricing::sym_alpha_two", "code": "def sym_alpha_two(x):\n    return x + 102\n"},
                {"symbol": "pricing::sym_alpha_three", "code": "def sym_alpha_three(x):\n    return x + 103\n"},
                {"symbol": "pricing::sym_alpha_four", "code": "def sym_alpha_four(x):\n    return x + 104\n"},
                {"symbol": "pricing::sym_alpha_five", "code": "def sym_alpha_five(x):\n    return x + 105\n"},
                {"symbol": "pricing::sym_alpha_six", "code": "def sym_alpha_six(x):\n    return x + 106\n"},
            ],
            "intent": "Multi-symbol commit producing single event > 1000 bytes",
        }),
        "op-oversize-big-1",
        &clock,
    );
    assert_eq!(big_edit["ok"], true, "{big_edit}");

    let (required_bytes, fresh_token) = match client
        .resume_subscription_with_options(
            &store_id,
            &signer,
            sub_initial.cursor_token.clone(),
            Some(sym_filter.clone()),
            None,
            Some(512),
            &*clock,
        )
        .unwrap()
    {
        ResumeSubscriptionResponse::ResetRequired {
            reason:
                CursorResetReason::EventExceedsByteBudget {
                    required_bytes,
                    max_bytes,
                },
            current_frontier,
            fresh_cursor_token,
            ..
        } => {
            assert_eq!(max_bytes, 512);
            assert!(
                required_bytes > 512,
                "required_bytes ({required_bytes}) must exceed max_bytes (512)"
            );
            assert_eq!(current_frontier, "F1");
            (required_bytes, fresh_cursor_token)
        }
        other => panic!(
            "oversize first event must return explicit EventExceedsByteBudget reset, got {other:?}"
        ),
    };

    match client
        .resume_subscription_with_options(
            &store_id,
            &signer,
            sub_initial.cursor_token,
            Some(sym_filter.clone()),
            None,
            Some(required_bytes + 64),
            &*clock,
        )
        .unwrap()
    {
        ResumeSubscriptionResponse::Replay {
            events,
            has_more,
            truncated,
            ..
        } => {
            assert_eq!(events.len(), 1);
            assert!(!has_more && !truncated);
            assert_eq!(events[0]["payload"]["changes"].as_array().unwrap().len(), 6);
        }
        other @ ResumeSubscriptionResponse::ResetRequired { .. } => {
            panic!("retrying with larger max_bytes must deliver exact event, got {other:?}")
        }
    }

    match client
        .resume_subscription_with_options(
            &store_id,
            &signer,
            fresh_token,
            Some(sym_filter.clone()),
            None,
            Some(512),
            &*clock,
        )
        .unwrap()
    {
        ResumeSubscriptionResponse::Replay {
            events,
            has_more,
            truncated,
            ..
        } => {
            assert!(events.is_empty());
            assert!(
                !has_more && !truncated,
                "fresh_cursor after EventExceedsByteBudget must not spin"
            );
        }
        other @ ResumeSubscriptionResponse::ResetRequired { .. } => {
            panic!("expected idle Replay on fresh_cursor without spin, got {other:?}")
        }
    }

    let mut consumer = ServiceEventConsumer::new(sym_filter).with_bounds(None, Some(1400));
    consumer.subscribe(&client, &store_id, &signer, &*clock).unwrap();

    let small_edit = sign_mcp_tool(
        &client,
        &store_id,
        &signer,
        &owner_key,
        "ket_land",
        json!({
            "actorId": "owner",
            "symbol": "pricing::sym_alpha_one",
            "code": "def sym_alpha_one(x):\n    return x + 201\n",
            "intent": "Small single-symbol edit",
        }),
        "op-oversize-small-2",
        &clock,
    );
    assert_eq!(small_edit["ok"], true, "{small_edit}");

    let big_edit_2 = sign_mcp_tool(
        &client,
        &store_id,
        &signer,
        &owner_key,
        "ket_land",
        json!({
            "actorId": "owner",
            "changes": [
                {"symbol": "pricing::sym_alpha_one", "code": "def sym_alpha_one(x):\n    return x + 301\n"},
                {"symbol": "pricing::sym_alpha_two", "code": "def sym_alpha_two(x):\n    return x + 302\n"},
                {"symbol": "pricing::sym_alpha_three", "code": "def sym_alpha_three(x):\n    return x + 303\n"},
                {"symbol": "pricing::sym_alpha_four", "code": "def sym_alpha_four(x):\n    return x + 304\n"},
                {"symbol": "pricing::sym_alpha_five", "code": "def sym_alpha_five(x):\n    return x + 305\n"},
                {"symbol": "pricing::sym_alpha_six", "code": "def sym_alpha_six(x):\n    return x + 306\n"},
            ],
            "intent": "Second oversize event after small event",
        }),
        "op-oversize-big-3",
        &clock,
    );
    assert_eq!(big_edit_2["ok"], true, "{big_edit_2}");

    match consumer.poll_batch(&client, &store_id, &signer, &*clock).unwrap() {
        ServiceEventBatch::Events {
            events,
            has_more,
            truncated,
            ..
        } => {
            assert_eq!(events.len(), 1, "first small event must fit inside 1400B budget");
            assert!(has_more && truncated);
            assert_eq!(events[0]["frontier"], "F2");
        }
        other => panic!("expected first small event batch, got {other:?}"),
    }

    match consumer.poll_batch(&client, &store_id, &signer, &*clock).unwrap() {
        ServiceEventBatch::ResetRequired {
            reason:
                CursorResetReason::EventExceedsByteBudget {
                    required_bytes,
                    max_bytes,
                },
            ..
        } => {
            assert_eq!(max_bytes, 1400);
            assert!(required_bytes > 1400);
            assert!(matches!(
                consumer.state(),
                ServiceConsumerState::Stale {
                    reason: CursorResetReason::EventExceedsByteBudget { .. }
                }
            ));
        }
        other => panic!("expected EventExceedsByteBudget on second oversize event, got {other:?}"),
    }
    consumer.mark_reconciled();

    let small_edit_after = sign_mcp_tool(
        &client,
        &store_id,
        &signer,
        &owner_key,
        "ket_land",
        json!({
            "actorId": "owner",
            "symbol": "pricing::sym_alpha_one",
            "code": "def sym_alpha_one(x):\n    return x + 401\n",
            "intent": "Post-recovery small edit",
        }),
        "op-oversize-small-4",
        &clock,
    );
    assert_eq!(small_edit_after["ok"], true, "{small_edit_after}");

    match consumer.poll_batch(&client, &store_id, &signer, &*clock).unwrap() {
        ServiceEventBatch::Events { events, .. } => {
            assert_eq!(events.len(), 1);
            assert_eq!(events[0]["frontier"], "F4");
        }
        other => panic!("expected post-recovery small event, got {other:?}"),
    }

    server
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
}

#[test]
#[allow(clippy::similar_names)]
fn restricted_subscriber_cannot_infer_hidden_counts_tokens_wire_seqs_or_hidden_goals() {
    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("state");
    let repo = tmp.path().join("repo-no-count-leak");

    let (owner_key, store_id) = init_multi_module_repo(
        &repo,
        &key_home,
        "owner",
        &[
            ("alpha.py", "def calcAlpha(x):\n    return x + 1\n"),
            ("beta.py", "def secretBeta(y):\n    return y * 2\n"),
        ],
    );
    let ca_key = ActorKeyPair::generate("priv-ca").unwrap();
    let alpha_key = ActorKeyPair::generate("alpha-reader").unwrap();
    let beta_key = ActorKeyPair::generate("beta-writer").unwrap();
    let clock = Arc::new(ManualClock::new(real_now_unix()));
    let now = clock.now_unix_secs();

    let alpha_cert = sign_agent_cert(
        &ca_key,
        &alpha_key,
        "alpha-priv-cert",
        now,
        CertScope {
            allowed_modules: vec!["alpha".to_owned()],
            allowed_read_modules: vec!["alpha".to_owned()],
            allowed_tracks: vec!["*".to_owned()],
            ..CertScope::default()
        },
    );
    let beta_cert = sign_agent_cert(
        &ca_key,
        &beta_key,
        "beta-priv-cert",
        now,
        CertScope {
            allowed_modules: vec!["beta".to_owned()],
            allowed_read_modules: vec!["beta".to_owned()],
            allowed_tracks: vec!["*".to_owned()],
            ..CertScope::default()
        },
    );

    {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &repo,
            None,
            McpProfile::Full,
            Some(key_home.clone()),
        )
        .unwrap();
        ws.add_trusted_ca(&ca_key.public_only());
        ws.register_public_key_agent(
            "alpha-reader",
            &alpha_key.public_key_b64,
            CapabilityPolicy {
                allowed_nodes: vec!["*".to_owned()],
                allowed_read_modules: vec!["alpha".to_owned()],
                ..CapabilityPolicy::default()
            },
        );
        ws.register_public_key_agent(
            "beta-writer",
            &beta_key.public_key_b64,
            CapabilityPolicy {
                allowed_nodes: vec!["*".to_owned()],
                allowed_read_modules: vec!["beta".to_owned()],
                ..CapabilityPolicy::default()
            },
        );
        ws.persist_all().unwrap();
    }

    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    cfg.open_options.key_home_override = Some(key_home);
    cfg.event_replay_capacity = 64;
    let server = UserServiceServer::start(cfg).unwrap();

    let owner_client = connect_client(&state_dir, "owner-priv-cli", "owner", &clock);
    let alpha_client = connect_client(&state_dir, "alpha-priv-cli", "alpha-reader", &clock);
    let beta_client = connect_client(&state_dir, "beta-priv-cli", "beta-writer", &clock);
    let owner_signer = CallerSigner::human(owner_key.clone()).unwrap();
    let alpha_signer = CallerSigner::agent(alpha_key, alpha_cert).unwrap();
    let beta_signer = CallerSigner::agent(beta_key.clone(), beta_cert).unwrap();

    let alpha_sub_before = alpha_client
        .subscribe_filtered(&store_id, &alpha_signer, SubscriptionFilter::default(), &*clock)
        .unwrap();
    assert!(
        alpha_sub_before.cursor_token.starts_with("ket-cur-v2."),
        "restricted subscriber must receive sealed ket-cur-v2. token: {}",
        alpha_sub_before.cursor_token
    );
    assert_eq!(alpha_sub_before.cursor.seq, 0);
    assert_eq!(alpha_sub_before.earliest_available_seq, 0);
    assert_eq!(alpha_sub_before.latest_seq, 0);
    assert_eq!(alpha_sub_before.current_frontier, "scoped");

    let decoded_envelope_bytes = B64_URL
        .decode(
            alpha_sub_before
                .cursor_token
                .strip_prefix("ket-cur-v2.")
                .unwrap(),
        )
        .unwrap();
    let decoded_envelope: Value = serde_json::from_slice(&decoded_envelope_bytes).unwrap();
    assert!(decoded_envelope.get("seq").is_none());
    assert!(decoded_envelope.get("storeSeq").is_none());
    assert!(decoded_envelope.get("frontier").is_none());
    assert!(decoded_envelope.get("streamEpoch").is_none());
    assert!(decoded_envelope.get("scopeDigestSha256").is_none());

    let forged_v1 = alpha_sub_before.cursor.encode_token().unwrap();
    let forged_err = alpha_client
        .resume_subscription(&store_id, &alpha_signer, forged_v1, None, &*clock)
        .unwrap_err();
    assert_eq!(
        forged_err.code,
        WorkspaceErrorCode::IntegrityError,
        "re-encoding display cursor as ket-cur-v1. must fail closed"
    );

    let mut tampered_env = decoded_envelope;
    let mut ct = B64_URL
        .decode(tampered_env["c"].as_str().unwrap())
        .unwrap();
    ct[0] ^= 0xFF;
    tampered_env["c"] = json!(B64_URL.encode(ct));
    let tampered_v2 = format!(
        "ket-cur-v2.{}",
        B64_URL.encode(serde_json::to_vec(&tampered_env).unwrap())
    );
    let tamper_err = alpha_client
        .resume_subscription(&store_id, &alpha_signer, tampered_v2, None, &*clock)
        .unwrap_err();
    assert_eq!(tamper_err.code, WorkspaceErrorCode::IntegrityError);

    let owner_sub = owner_client
        .subscribe(&store_id, &owner_signer, None, &*clock)
        .unwrap();

    let mut beta_patches = Vec::new();
    for i in 1..=5 {
        let res = sign_mcp_tool(
            &beta_client,
            &store_id,
            &beta_signer,
            &beta_key,
            "ket_land",
            json!({
                "actorId": "beta-writer",
                "symbol": "beta::secretBeta",
                "code": format!("def secretBeta(y):\n    return y * {}\n", i + 2),
                "intent": format!("Hidden beta edit {i}"),
                "goalId": "goal_beta_hidden",
            }),
            &format!("op-hidden-beta-{i}"),
            &clock,
        );
        assert_eq!(res["ok"], true, "{res}");
        beta_patches.push(res["patchId"].as_str().unwrap().to_owned());
    }
    let complete_hidden_goal = sign_rpc_action_tool(
        &owner_client,
        &store_id,
        &owner_signer,
        &owner_key,
        "ket_goal_complete",
        json!({
            "actorId": "owner",
            "goalId": "goal_beta_hidden",
            "summary": "Hidden beta goal done",
        }),
        "signature",
        "op-hidden-goal-complete",
        &clock,
    );
    assert_eq!(complete_hidden_goal["ok"], true, "{complete_hidden_goal}");

    let ws_ctx = owner_client
        .workspace_context(&store_id, &owner_signer, &*clock)
        .unwrap();
    let hidden_prop = sign_rpc_action_tool(
        &owner_client,
        &store_id,
        &owner_signer,
        &owner_key,
        "ket_proposal_create",
        json!({
            "actorId": "owner",
            "slug": "beta-hidden-proposal",
            "baseTrack": ws_ctx.default_landing_track,
            "patchIds": beta_patches,
            "goalId": "goal_beta_hidden",
            "complete": true,
        }),
        "signature",
        "op-hidden-prop-create",
        &clock,
    );
    assert_eq!(hidden_prop["ok"], true, "{hidden_prop}");

    let owner_replay_after_hidden = owner_client
        .resume_subscription(&store_id, &owner_signer, owner_sub.cursor_token, None, &*clock)
        .unwrap();
    let (owner_cursor_after_hidden, global_seq_after_hidden) = match owner_replay_after_hidden {
        ResumeSubscriptionResponse::Replay {
            latest_seq,
            next_cursor_token,
            ..
        } => {
            assert!(
                latest_seq >= 15,
                "expected >= 15 internal events from hidden beta activity, got {latest_seq}"
            );
            (next_cursor_token, latest_seq)
        }
        other @ ResumeSubscriptionResponse::ResetRequired { .. } => {
            panic!("expected owner Replay, got {other:?}")
        }
    };

    let alpha_after_only_hidden = alpha_client
        .resume_subscription(
            &store_id,
            &alpha_signer,
            alpha_sub_before.cursor_token.clone(),
            None,
            &*clock,
        )
        .unwrap();
    let alpha_cursor_after_hidden = match &alpha_after_only_hidden {
        ResumeSubscriptionResponse::Replay {
            events,
            next_cursor,
            next_cursor_token,
            has_more,
            truncated,
            earliest_available_seq,
            latest_seq,
        } => {
            assert!(events.is_empty(), "only-hidden changes must emit 0 events: {events:?}");
            assert_eq!(next_cursor.seq, 0, "next_cursor.seq must stay 0 after only-hidden changes");
            assert_eq!(next_cursor.frontier, "scoped");
            assert_eq!(*earliest_available_seq, 0);
            assert_eq!(*latest_seq, 0, "latest_seq must stay 0 after only-hidden changes");
            assert!(!*has_more && !*truncated);
            assert!(next_cursor_token.starts_with("ket-cur-v2."));
            assert_eq!(
                next_cursor_token.len(),
                alpha_sub_before.cursor_token.len(),
                "padded sealed cursor token length must not leak internal seq growth"
            );
            let mut wire_val = serde_json::to_value(&alpha_after_only_hidden).unwrap();
            wire_val["nextCursorToken"] = json!("<sealed>");
            let wire = serde_json::to_string(&wire_val).unwrap();
            assert!(!wire.contains("beta"), "must not leak beta: {wire}");
            assert!(!wire.contains("goal_beta_hidden"), "must not leak hidden goalId: {wire}");
            assert!(!wire.contains("\"F5\""), "must not leak global frontier F5: {wire}");
            next_cursor_token.clone()
        }
        other @ ResumeSubscriptionResponse::ResetRequired { .. } => {
            panic!("expected empty Replay after only-hidden changes, got {other:?}")
        }
    };

    let alpha_fresh_sub = alpha_client
        .subscribe_filtered(&store_id, &alpha_signer, SubscriptionFilter::default(), &*clock)
        .unwrap();
    assert_eq!(alpha_fresh_sub.cursor.seq, 0);
    assert_eq!(alpha_fresh_sub.earliest_available_seq, 0);
    assert_eq!(alpha_fresh_sub.latest_seq, 0);
    assert_eq!(alpha_fresh_sub.current_frontier, "scoped");

    let cross_edit = sign_mcp_tool(
        &owner_client,
        &store_id,
        &owner_signer,
        &owner_key,
        "ket_land",
        json!({
            "actorId": "owner",
            "changes": [
                {"symbol": "alpha::calcAlpha", "code": "def calcAlpha(x):\n    return x + 50\n"},
                {"symbol": "beta::secretBeta", "code": "def secretBeta(y):\n    return y * 50\n"},
            ],
            "intent": "Cross-module edit under hidden goal",
            "goalId": "goal_cross_hidden",
        }),
        "op-cross-hidden-goal",
        &clock,
    );
    assert_eq!(cross_edit["ok"], true, "{cross_edit}");

    let complete_cross_goal = sign_rpc_action_tool(
        &owner_client,
        &store_id,
        &owner_signer,
        &owner_key,
        "ket_goal_complete",
        json!({
            "actorId": "owner",
            "goalId": "goal_cross_hidden",
            "summary": "Cross-module goal done",
        }),
        "signature",
        "op-cross-goal-complete",
        &clock,
    );
    assert_eq!(complete_cross_goal["ok"], true, "{complete_cross_goal}");

    let owner_cross_events = match owner_client
        .resume_subscription(&store_id, &owner_signer, owner_cursor_after_hidden, None, &*clock)
        .unwrap()
    {
        ResumeSubscriptionResponse::Replay { events, .. } => events,
        other @ ResumeSubscriptionResponse::ResetRequired { .. } => {
            panic!("expected owner Replay for cross edit, got {other:?}")
        }
    };
    let owner_sym_ev = owner_cross_events
        .iter()
        .find(|ev| ev["type"] == "symbol.changed")
        .unwrap();
    let owner_sym_internal_id = owner_sym_ev["eventId"].as_str().unwrap().to_owned();
    assert!(owner_sym_ev["seq"].as_u64().unwrap() > global_seq_after_hidden);

    let alpha_cross_resp = alpha_client
        .resume_subscription(
            &store_id,
            &alpha_signer,
            alpha_cursor_after_hidden.clone(),
            None,
            &*clock,
        )
        .unwrap();
    let (alpha_cursor_after_cross, alpha_sym_scoped_id) = match &alpha_cross_resp {
        ResumeSubscriptionResponse::Replay {
            events,
            next_cursor,
            next_cursor_token,
            earliest_available_seq,
            latest_seq,
            ..
        } => {
            assert!(!events.is_empty());
            for (idx, ev) in events.iter().enumerate() {
                let expected_seq = (idx as u64) + 1;
                assert_eq!(
                    ev["seq"].as_u64(),
                    Some(expected_seq),
                    "restricted wire event seq must be caller-local 1..=N, not global: {events:?}"
                );
                assert_eq!(ev["frontier"], "scoped");
                assert!(
                    ev.get("goalId").is_none() && ev["payload"].get("goalId").is_none(),
                    "cross-module goal touching restricted beta must be stripped: {ev}"
                );
            }
            assert_eq!(next_cursor.seq, events.len() as u64);
            assert_eq!(*earliest_available_seq, 0);
            assert_eq!(*latest_seq, events.len() as u64);
            let sym_ev = events
                .iter()
                .find(|ev| ev["type"] == "symbol.changed")
                .unwrap();
            let scoped_id = sym_ev["eventId"].as_str().unwrap().to_owned();
            assert_ne!(
                scoped_id, owner_sym_internal_id,
                "restricted subscriber must receive caller-scoped opaque eventId, not internal eventId"
            );
            let mut wire_val = serde_json::to_value(&alpha_cross_resp).unwrap();
            wire_val["nextCursorToken"] = json!("<sealed>");
            let wire = serde_json::to_string(&wire_val).unwrap();
            assert!(!wire.contains("goal_cross_hidden"), "leaked cross hidden goalId: {wire}");
            assert!(!wire.contains("goal_beta_hidden"), "leaked beta hidden goalId: {wire}");
            assert!(!wire.contains("secretBeta"), "leaked beta symbol: {wire}");
            assert!(!wire.contains("\"F6\""), "leaked global frontier F6: {wire}");
            (next_cursor_token.clone(), scoped_id)
        }
        other @ ResumeSubscriptionResponse::ResetRequired { .. } => {
            panic!("expected Replay for alpha cross edit, got {other:?}")
        }
    };

    match alpha_client
        .resume_subscription(
            &store_id,
            &alpha_signer,
            alpha_cursor_after_hidden,
            None,
            &*clock,
        )
        .unwrap()
    {
        ResumeSubscriptionResponse::Replay { events, .. } => {
            let sym_ev = events
                .iter()
                .find(|ev| ev["type"] == "symbol.changed")
                .unwrap();
            assert_eq!(
                sym_ev["eventId"].as_str(),
                Some(alpha_sym_scoped_id.as_str()),
                "replaying same sealed cursor must yield deterministic caller-scoped eventId"
            );
        }
        other @ ResumeSubscriptionResponse::ResetRequired { .. } => {
            panic!("expected deterministic replay, got {other:?}")
        }
    }

    let alpha_pub_edit = sign_mcp_tool(
        &owner_client,
        &store_id,
        &owner_signer,
        &owner_key,
        "ket_land",
        json!({
            "actorId": "owner",
            "symbol": "alpha::calcAlpha",
            "code": "def calcAlpha(x):\n    return x + 51\n",
            "intent": "Alpha-only edit under alpha goal",
            "goalId": "goal_alpha_visible",
        }),
        "op-alpha-visible-goal",
        &clock,
    );
    assert_eq!(alpha_pub_edit["ok"], true, "{alpha_pub_edit}");
    let complete_alpha_goal = sign_rpc_action_tool(
        &owner_client,
        &store_id,
        &owner_signer,
        &owner_key,
        "ket_goal_complete",
        json!({
            "actorId": "owner",
            "goalId": "goal_alpha_visible",
            "summary": "Alpha goal complete",
        }),
        "signature",
        "op-alpha-visible-goal-complete",
        &clock,
    );
    assert_eq!(complete_alpha_goal["ok"], true, "{complete_alpha_goal}");

    match alpha_client
        .resume_subscription(&store_id, &alpha_signer, alpha_cursor_after_cross, None, &*clock)
        .unwrap()
    {
        ResumeSubscriptionResponse::Replay { events, .. } => {
            assert!(
                events.iter().any(|ev| {
                    ev["type"] == "symbol.changed" && ev["goalId"] == "goal_alpha_visible"
                }),
                "alpha-only goal must remain visible to alpha subscriber: {events:?}"
            );
            assert!(
                events.iter().any(|ev| {
                    ev["type"] == "goal.updated" && ev["goalId"] == "goal_alpha_visible"
                }),
                "alpha-only goal.updated must be delivered to alpha subscriber: {events:?}"
            );
        }
        other @ ResumeSubscriptionResponse::ResetRequired { .. } => {
            panic!("expected alpha-only goal Replay, got {other:?}")
        }
    }

    let alpha_changes = alpha_client
        .call_tool(
            &store_id,
            &alpha_signer,
            None,
            "ket_changes",
            json!({
                "actorId": "alpha-reader",
                "includeSnapshot": true,
            }),
            &*clock,
        )
        .unwrap();
    assert_eq!(alpha_changes["ok"], true, "{alpha_changes}");
    let mcp_wire = serde_json::to_string(&alpha_changes).unwrap();
    assert!(mcp_wire.contains("alpha::calcAlpha"));
    assert!(!mcp_wire.contains("secretBeta"));
    assert!(!mcp_wire.contains("goal_beta_hidden"));
    assert!(!mcp_wire.contains("goal_cross_hidden"));

    server
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();

    let state_dir_evict = tmp.path().join("state-evict");
    let mut cfg_evict = UserServiceConfig::new(&state_dir_evict);
    cfg_evict.clock = clock.clone();
    cfg_evict.open_options.key_home_override = Some(tmp.path().join("keys"));
    cfg_evict.event_replay_capacity = 4;
    let server_evict = UserServiceServer::start(cfg_evict).unwrap();
    let alpha_cli_ev = connect_client(&state_dir_evict, "alpha-ev-cli", "alpha-reader", &clock);
    let beta_cli_ev = connect_client(&state_dir_evict, "beta-ev-cli", "beta-writer", &clock);

    let sub_ev = alpha_cli_ev
        .subscribe_filtered(&store_id, &alpha_signer, SubscriptionFilter::default(), &*clock)
        .unwrap();
    for i in 1..=5 {
        let res = sign_mcp_tool(
            &beta_cli_ev,
            &store_id,
            &beta_signer,
            &beta_key,
            "ket_land",
            json!({
                "actorId": "beta-writer",
                "symbol": "beta::secretBeta",
                "code": format!("def secretBeta(y):\n    return y * {}\n", 80 + i),
                "intent": format!("Hidden churn eviction {i}"),
            }),
            &format!("op-evict-hidden-{i}"),
            &clock,
        );
        assert_eq!(res["ok"], true, "{res}");
    }

    let cross_actor_err = beta_cli_ev
        .resume_subscription(
            &store_id,
            &beta_signer,
            sub_ev.cursor_token.clone(),
            None,
            &*clock,
        )
        .unwrap_err();
    assert_eq!(cross_actor_err.code, WorkspaceErrorCode::PermissionDenied);

    let evict_resp = alpha_cli_ev
        .resume_subscription(&store_id, &alpha_signer, sub_ev.cursor_token, None, &*clock)
        .unwrap();
    let fresh_after_evict = match &evict_resp {
        ResumeSubscriptionResponse::ResetRequired {
            reason:
                CursorResetReason::WindowEvicted {
                    requested_seq,
                    earliest_available_seq: r_ear,
                    latest_seq: r_lat,
                },
            current_frontier,
            earliest_available_seq,
            latest_seq,
            fresh_cursor,
            fresh_cursor_token,
        } => {
            assert_eq!(*requested_seq, 0);
            assert_eq!(*r_ear, 0);
            assert_eq!(*r_lat, 0);
            assert_eq!(current_frontier, "scoped");
            assert_eq!(*earliest_available_seq, 0);
            assert_eq!(*latest_seq, 0);
            assert_eq!(fresh_cursor.seq, 0);
            assert_eq!(fresh_cursor.frontier, "scoped");
            assert!(fresh_cursor_token.starts_with("ket-cur-v2."));
            fresh_cursor_token.clone()
        }
        other => panic!("expected redacted WindowEvicted reset, got {other:?}"),
    };

    let epoch_before_restart = server_evict.descriptor().service_epoch;
    server_evict
        .begin_drain_and_wait(DrainReason::Restart, BoundedWaitPolicy::default())
        .unwrap();
    server_evict
        .stop_intentionally(BoundedWaitPolicy::default())
        .unwrap();

    let mut cfg_evict_2 = UserServiceConfig::new(&state_dir_evict);
    cfg_evict_2.clock = clock.clone();
    cfg_evict_2.open_options.key_home_override = Some(tmp.path().join("keys"));
    cfg_evict_2.event_replay_capacity = 4;
    let server_evict_2 = UserServiceServer::start(cfg_evict_2).unwrap();
    let epoch_after_restart = server_evict_2.descriptor().service_epoch;
    assert!(epoch_after_restart > epoch_before_restart);
    let alpha_cli_ev_2 =
        connect_client(&state_dir_evict, "alpha-ev-cli-2", "alpha-reader", &clock);
    match alpha_cli_ev_2
        .resume_subscription(&store_id, &alpha_signer, fresh_after_evict, None, &*clock)
        .unwrap()
    {
        ResumeSubscriptionResponse::ResetRequired {
            reason:
                CursorResetReason::EpochRolledOver {
                    previous_service_epoch,
                    current_service_epoch,
                    previous_frontier,
                    ..
                },
            current_frontier,
            earliest_available_seq,
            latest_seq,
            fresh_cursor,
            fresh_cursor_token,
        } => {
            assert_eq!(previous_service_epoch, epoch_before_restart);
            assert_eq!(current_service_epoch, epoch_after_restart);
            assert_eq!(previous_frontier, "scoped");
            assert_eq!(current_frontier, "scoped");
            assert_eq!(earliest_available_seq, 0);
            assert_eq!(latest_seq, 0);
            assert_eq!(fresh_cursor.seq, 0);
            assert!(fresh_cursor_token.starts_with("ket-cur-v2."));
        }
        other => panic!("expected redacted EpochRolledOver reset across restart, got {other:?}"),
    }

    server_evict_2
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
}

#[test]
fn offline_proposal_and_verification_transitions_on_reload_emit_explicit_gap_reset() {
    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("state");
    let repo = tmp.path().join("repo-offline-gap");

    let (owner_key, store_id) = init_multi_module_repo(
        &repo,
        &key_home,
        "owner",
        &[("pricing.py", "def calcPrice(x):\n    return x + 1\n")],
    );
    let signer = CallerSigner::human(owner_key.clone()).unwrap();

    let clock = Arc::new(ManualClock::new(real_now_unix()));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    cfg.open_options.key_home_override = Some(key_home.clone());
    cfg.host_policy = HostEvictionPolicy::default();
    cfg.host_policy.workspace.idle_unload_after = Duration::from_secs(30);
    cfg.host_policy.workspace.min_residency_after_wake = Duration::from_secs(5);
    let server = UserServiceServer::start(cfg).unwrap();
    let client = connect_client(&state_dir, "offline-gap-cli", "owner", &clock);

    let ws_ctx = client.workspace_context(&store_id, &signer, &*clock).unwrap();
    let base_track = ws_ctx.default_landing_track;

    let edit1 = sign_mcp_tool(
        &client,
        &store_id,
        &signer,
        &owner_key,
        "ket_land",
        json!({
            "actorId": "owner",
            "symbol": "pricing::calcPrice",
            "code": "def calcPrice(x):\n    return x + 2\n",
            "intent": "Seed patch for offline proposal/verification tests",
        }),
        "op-offline-seed-1",
        &clock,
    );
    assert_eq!(edit1["ok"], true, "{edit1}");
    let seed_patch_id = edit1["patchId"].as_str().unwrap().to_owned();

    let mut prop_ver_consumer = ServiceEventConsumer::new(SubscriptionFilter {
        categories: BTreeSet::from([
            SemanticEventCategory::Proposal,
            SemanticEventCategory::Verification,
        ]),
        ..SubscriptionFilter::default()
    });
    prop_ver_consumer
        .subscribe(&client, &store_id, &signer, &*clock)
        .unwrap();

    let mcp_snap = client
        .call_tool(
            &store_id,
            &signer,
            None,
            "ket_changes",
            json!({ "actorId": "owner", "includeSnapshot": true }),
            &*clock,
        )
        .unwrap();
    let mcp_cursor_before_offline = mcp_snap["cursor"].as_str().unwrap().to_owned();

    clock.advance(Duration::from_secs(60));
    let sweep1 = server.sweep_idle();
    assert!(!sweep1.unloaded_stores.is_empty());
    assert_eq!(server.status_report().host.resident_count, 0);

    {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &repo,
            None,
            McpProfile::Full,
            Some(key_home.clone()),
        )
        .unwrap();
        let mut args = json!({
            "actorId": "owner",
            "slug": "offline-created-proposal",
            "baseTrack": base_track,
            "patchIds": [seed_patch_id],
            "complete": false,
            "prepareOnly": true,
        });
        let prep = ws.call_tool("ket_proposal_create", &args).unwrap();
        assert_eq!(prep["ok"], true, "{prep}");
        let sig = ket_daemon::workspace::sign_rpc_action(
            "ket_proposal_create",
            prep["workspaceId"].as_str().unwrap(),
            prep["frontier"].as_str().unwrap(),
            &owner_key,
            &prep["target"],
            prep["nonce"].as_str().unwrap(),
            prep["timestamp"].as_u64().unwrap(),
        )
        .unwrap();
        args["prepareOnly"] = json!(false);
        args["nonce"] = prep["nonce"].clone();
        args["timestamp"] = prep["timestamp"].clone();
        args["signature"] = json!(sig);
        let created = ws.call_tool("ket_proposal_create", &args).unwrap();
        assert_eq!(created["ok"], true, "{created}");
    }

    match prop_ver_consumer
        .poll_batch(&client, &store_id, &signer, &*clock)
        .unwrap()
    {
        ServiceEventBatch::ResetRequired {
            reason: CursorResetReason::OfflineGap,
            ..
        } => {
            assert!(matches!(
                prop_ver_consumer.state(),
                ServiceConsumerState::Stale {
                    reason: CursorResetReason::OfflineGap
                }
            ));
        }
        other => panic!(
            "offline proposal transition while unloaded must emit OfflineGap reset, got {other:?}"
        ),
    }
    prop_ver_consumer.mark_reconciled();

    let mcp_after_offline = client
        .call_tool(
            &store_id,
            &signer,
            None,
            "ket_changes",
            json!({
                "actorId": "owner",
                "sinceCursor": mcp_cursor_before_offline,
            }),
            &*clock,
        )
        .unwrap();
    assert_eq!(mcp_after_offline["stale"], true, "{mcp_after_offline}");
    assert_eq!(
        mcp_after_offline["resetRequired"], true,
        "{mcp_after_offline}"
    );
    assert_eq!(
        mcp_after_offline["resetReason"], "stream_reset",
        "{mcp_after_offline}"
    );

    clock.advance(Duration::from_secs(60));
    let sweep2 = server.sweep_idle();
    assert!(!sweep2.unloaded_stores.is_empty());
    assert_eq!(server.status_report().host.resident_count, 0);

    {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &repo,
            None,
            McpProfile::Full,
            Some(key_home.clone()),
        )
        .unwrap();
        ws.finality
            .settle_with_reason(&seed_patch_id, "Offline verifier re-settled patch");
        ws.persist_all().unwrap();
    }

    match prop_ver_consumer
        .poll_batch(&client, &store_id, &signer, &*clock)
        .unwrap()
    {
        ServiceEventBatch::ResetRequired {
            reason: CursorResetReason::OfflineGap,
            ..
        } => {}
        other => panic!(
            "offline finality/verification transition while unloaded must emit OfflineGap reset, got {other:?}"
        ),
    }
    prop_ver_consumer.mark_reconciled();

    clock.advance(Duration::from_secs(600));
    let sweep3 = server.sweep_idle();
    assert!(!sweep3.unloaded_stores.is_empty());
    assert_eq!(server.status_report().host.resident_count, 0);

    {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &repo,
            None,
            McpProfile::Full,
            Some(key_home),
        )
        .unwrap();
        ws.quarantined_patches.push(ket_daemon::QuarantinedPatch {
            patch_id: "p_offline_quarantined".to_owned(),
            author: "owner".to_owned(),
            reason: "offline verification quarantine".to_owned(),
            quarantined_at: clock.now_unix_secs(),
        });
        ws.persist_all().unwrap();
    }

    match prop_ver_consumer
        .poll_batch(&client, &store_id, &signer, &*clock)
        .unwrap()
    {
        ServiceEventBatch::ResetRequired {
            reason: CursorResetReason::OfflineGap,
            ..
        } => {}
        other => panic!(
            "offline quarantined patch while unloaded must emit OfflineGap reset, got {other:?}"
        ),
    }
    prop_ver_consumer.mark_reconciled();

    let edit_after_recovery = sign_mcp_tool(
        &client,
        &store_id,
        &signer,
        &owner_key,
        "ket_land",
        json!({
            "actorId": "owner",
            "symbol": "pricing::calcPrice",
            "code": "def calcPrice(x):\n    return x + 99\n",
            "intent": "Post-offline-gap online commit",
        }),
        "op-offline-after-recovery",
        &clock,
    );
    assert_eq!(edit_after_recovery["ok"], true, "{edit_after_recovery}");

    match prop_ver_consumer
        .poll_batch(&client, &store_id, &signer, &*clock)
        .unwrap()
    {
        ServiceEventBatch::Events { events, .. } => {
            assert!(
                events.iter().any(|ev| ev["type"] == "finality.settled"),
                "consumer must resume cleanly after OfflineGap recovery: {events:?}"
            );
        }
        other => panic!("expected online Replay after OfflineGap recovery, got {other:?}"),
    }

    server
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
}

#[test]
fn blocking_delivery_wakes_immediately_on_commit_respects_bound_and_rejects_oversized_or_tampered_wait() {
    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");
    let repo = tmp.path().join("repo-blocking-active");

    let (owner_key, store_id) = init_multi_module_repo(
        &repo,
        &key_home,
        "owner",
        &[("pricing.py", "def calcPrice(x):\n    return x + 1\n")],
    );

    let now = real_now_unix();
    let ca_key = ActorKeyPair::generate("ca-blocking").unwrap();
    let agent_key = ActorKeyPair::generate("agent-blocking").unwrap();
    let agent_cert = sign_agent_cert(
        &ca_key,
        &agent_key,
        "cert-blocking-1",
        now,
        CertScope {
            allowed_modules: vec!["pricing".to_owned()],
            allowed_read_modules: vec!["pricing".to_owned()],
            allowed_tracks: vec!["*".to_owned()],
            ..CertScope::default()
        },
    );
    {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &repo,
            None,
            McpProfile::Full,
            Some(key_home.clone()),
        )
        .unwrap();
        ws.add_trusted_ca(&ca_key.public_only());
        ws.register_public_key_agent(
            "agent-blocking",
            &agent_key.public_key_b64,
            CapabilityPolicy {
                allowed_nodes: vec!["*".to_owned()],
                allowed_read_modules: vec!["pricing".to_owned()],
                ..CapabilityPolicy::default()
            },
        );
        ws.persist_all().unwrap();
    }

    let clock = Arc::new(ManualClock::new(now));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    cfg.open_options.key_home_override = Some(key_home);
    let server = UserServiceServer::start(cfg).unwrap();

    let owner_client = connect_client(&state_dir, "cli-owner-block", "owner", &clock);
    let agent_client = connect_client(&state_dir, "cli-agent-block", "agent-blocking", &clock);
    assert!(agent_client.supports_blocking_subscription_delivery());
    assert!(agent_client
        .ipc()
        .session()
        .contract
        .supports(&ServiceCapability::BlockingSubscriptionDelivery));

    let owner_signer = CallerSigner::human(owner_key.clone()).unwrap();
    let agent_signer = CallerSigner::agent(agent_key.clone(), agent_cert.clone()).unwrap();

    let sub = agent_client
        .subscribe(&store_id, &agent_signer, None, &*clock)
        .unwrap();

    // 1. Oversized waitTimeoutMs fails closed with InvalidInvocation.
    let oversized_err = agent_client
        .resume_subscription_blocking(
            &store_id,
            &agent_signer,
            sub.cursor_token.clone(),
            None,
            None,
            None,
            Some(MAX_RESUME_WAIT_TIMEOUT_MS + 1),
            &*clock,
            None,
        )
        .unwrap_err();
    assert_eq!(oversized_err.code, WorkspaceErrorCode::InvalidInvocation);

    // 2. Tampering with waitTimeoutMs after signing PoP fails closed with PermissionDenied.
    let bound_req = BoundServiceRequest {
        protocol_version: agent_client.protocol_version(),
        store: StoreRequestBinding::from(&store_id),
        caller: CallerBinding {
            caller_id: "agent-blocking".to_owned(),
            client_id: "cli-agent-block".to_owned(),
        },
        service_epoch: agent_client.service_epoch(),
        request_id: "req-tamper-wait-1".to_owned(),
        operation: "subscription.resume".to_owned(),
        expected_frontier: None,
        payload: json!({}),
    };
    let signed_cred = sign_resume_agent_credential_with_wait(
        &agent_key,
        agent_cert,
        &store_id,
        &bound_req,
        &sub.cursor_token,
        None,
        None,
        None,
        None,
        Some(500),
        &*clock,
    )
    .unwrap();
    let tampered_req = ResumeSubscriptionRequest {
        request: bound_req,
        cursor_token: sub.cursor_token,
        module_filter: None,
        filter: None,
        max_events: None,
        max_bytes: None,
        wait_timeout_ms: Some(2_000),
        credential: signed_cred,
    };
    let tamper_err = agent_client
        .ipc()
        .resume_subscription(&tampered_req, &*clock)
        .unwrap_err();
    assert_eq!(
        tamper_err.code,
        WorkspaceErrorCode::PermissionDenied,
        "tampering with waitTimeoutMs after signing PoP must fail closed"
    );

    // 3. Idle bounded wait blocks for ~wait_timeout_ms and returns empty Replay cleanly.
    let mut consumer = ServiceEventConsumer::new(SubscriptionFilter::default());
    consumer
        .subscribe(&agent_client, &store_id, &agent_signer, &*clock)
        .unwrap();
    let idle_start = std::time::Instant::now();
    let idle_batch = consumer
        .wait_batch(&agent_client, &store_id, &agent_signer, 200, &*clock, None)
        .unwrap();
    let idle_elapsed = idle_start.elapsed();
    assert!(
        idle_elapsed >= Duration::from_millis(150),
        "bounded blocking wait returned too early ({idle_elapsed:?})"
    );
    assert!(
        idle_elapsed < Duration::from_secs(3),
        "bounded blocking wait exceeded bound ({idle_elapsed:?})"
    );
    match idle_batch {
        ServiceEventBatch::Events { events, .. } => assert!(events.is_empty()),
        other => panic!("expected empty Events batch on idle timeout, got {other:?}"),
    }

    // 4. Active delivery wakes immediately on commit rather than waiting for 15s bound.
    let store_bg = store_id.clone();
    let clock_bg = Arc::clone(&clock);
    let mut consumer_bg = consumer.clone();
    let waiter = std::thread::spawn(move || {
        let started = std::time::Instant::now();
        let batch = consumer_bg
            .wait_batch(
                &agent_client,
                &store_bg,
                &agent_signer,
                15_000,
                &*clock_bg,
                None,
            )
            .unwrap();
        (started.elapsed(), batch, consumer_bg)
    });

    std::thread::sleep(Duration::from_millis(80));
    let commit_started = std::time::Instant::now();
    let landed = sign_mcp_tool(
        &owner_client,
        &store_id,
        &owner_signer,
        &owner_key,
        "ket_land",
        json!({
            "actorId": "owner",
            "symbol": "pricing::calcPrice",
            "code": "def calcPrice(x):\n    return x + 42\n",
            "intent": "Active delivery commit while subscriber is blocked",
        }),
        "op-blocking-active-1",
        &clock,
    );
    assert_eq!(landed["ok"], true, "{landed}");

    let (total_wait, active_batch, _consumer_after) = waiter.join().unwrap();
    let delivery_after_commit = commit_started.elapsed();
    assert!(
        total_wait < Duration::from_secs(5),
        "blocking subscriber must wake immediately on commit instead of waiting 15s (waited {total_wait:?})"
    );
    assert!(
        delivery_after_commit < Duration::from_secs(2),
        "active delivery latency after commit was too high ({delivery_after_commit:?})"
    );
    match active_batch {
        ServiceEventBatch::Events { events, .. } => {
            assert!(
                !events.is_empty(),
                "expected delivered events on active commit"
            );
            assert!(
                events.iter().any(|ev| ev["type"] == "symbol.changed"),
                "expected symbol.changed event, got {events:?}"
            );
        }
        other => panic!("expected Events batch on active commit, got {other:?}"),
    }

    server
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
}

#[test]
fn blocking_delivery_rechecks_revocation_policy_narrowing_cert_expiry_and_hides_forbidden_events() {
    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");
    let repo = tmp.path().join("repo-blocking-auth");

    let (owner_key, store_id) = init_multi_module_repo(
        &repo,
        &key_home,
        "owner",
        &[
            ("alpha.py", "def alphaFn(x):\n    return x + 1\n"),
            ("beta.py", "def betaFn(x):\n    return x * 2\n"),
        ],
    );

    let now = real_now_unix();
    let ca_key = ActorKeyPair::generate("ca-auth-block").unwrap();
    let alpha_key = ActorKeyPair::generate("alpha-agent").unwrap();
    let dual_key = ActorKeyPair::generate("dual-agent").unwrap();
    let short_key = ActorKeyPair::generate("short-agent").unwrap();

    let alpha_cert = sign_agent_cert(
        &ca_key,
        &alpha_key,
        "cert-alpha-block",
        now,
        CertScope {
            allowed_modules: vec!["alpha".to_owned()],
            allowed_read_modules: vec!["alpha".to_owned()],
            allowed_tracks: vec!["*".to_owned()],
            ..CertScope::default()
        },
    );
    let dual_cert = sign_agent_cert(
        &ca_key,
        &dual_key,
        "cert-dual-block",
        now,
        CertScope {
            allowed_modules: vec!["alpha".to_owned(), "beta".to_owned()],
            allowed_read_modules: vec!["alpha".to_owned(), "beta".to_owned()],
            allowed_tracks: vec!["*".to_owned()],
            ..CertScope::default()
        },
    );

    {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &repo,
            None,
            McpProfile::Full,
            Some(key_home.clone()),
        )
        .unwrap();
        ws.add_trusted_ca(&ca_key.public_only());
        ws.register_public_key_agent(
            "alpha-agent",
            &alpha_key.public_key_b64,
            CapabilityPolicy {
                allowed_nodes: vec!["*".to_owned()],
                allowed_read_modules: vec!["alpha".to_owned()],
                ..CapabilityPolicy::default()
            },
        );
        ws.register_public_key_agent(
            "dual-agent",
            &dual_key.public_key_b64,
            CapabilityPolicy {
                allowed_nodes: vec!["*".to_owned()],
                allowed_read_modules: vec!["alpha".to_owned(), "beta".to_owned()],
                ..CapabilityPolicy::default()
            },
        );
        ws.register_public_key_agent(
            "short-agent",
            &short_key.public_key_b64,
            CapabilityPolicy {
                allowed_nodes: vec!["*".to_owned()],
                allowed_read_modules: vec!["alpha".to_owned()],
                ..CapabilityPolicy::default()
            },
        );
        ws.persist_all().unwrap();
    }

    let clock = Arc::new(ket_daemon::SystemClock::new());
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    cfg.open_options.key_home_override = Some(key_home);
    let server = UserServiceServer::start(cfg).unwrap();

    let connect_sys = |client_id: &str, caller_id: &str| -> UserServiceClient {
        match connect_or_select_user_service(
            &state_dir,
            ServiceModePolicy::Enabled,
            client_id,
            caller_id,
            &NegotiationOffer::default_v1(),
            clock.as_ref(),
            BoundedWaitPolicy::default(),
            false,
        )
        .unwrap()
        {
            UserServiceBackend::Service(c) => *c,
            UserServiceBackend::Embedded => panic!("expected service"),
        }
    };

    let owner_client = connect_sys("cli-owner-auth", "owner");
    let alpha_client = connect_sys("cli-alpha-auth", "alpha-agent");
    let dual_client = connect_sys("cli-dual-auth", "dual-agent");
    let short_client = connect_sys("cli-short-auth", "short-agent");

    let owner_signer = CallerSigner::human(owner_key.clone()).unwrap();
    let alpha_signer = CallerSigner::agent(alpha_key, alpha_cert).unwrap();
    let dual_signer = CallerSigner::agent(dual_key, dual_cert).unwrap();

    let sign_land_sys = |symbol: &str, code: &str, op_id: &str| {
        let mut args = json!({
            "actorId": "owner",
            "symbol": symbol,
            "code": code,
            "intent": op_id,
            "metadata": { OPERATION_ID_METADATA_KEY: op_id },
            "prepareOnly": true,
        });
        let prep = owner_client
            .call_tool(&store_id, &owner_signer, None, "ket_land", args.clone(), clock.as_ref())
            .unwrap();
        assert_eq!(prep["ok"], true, "{prep}");
        args["prepareOnly"] = json!(false);
        let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
        args["clientSignature"] = json!(sign_patch(&mut patch, &owner_key).unwrap());
        let res = owner_client
            .call_tool(
                &store_id,
                &owner_signer,
                Some(op_id.to_owned()),
                "ket_land",
                args,
                clock.as_ref(),
            )
            .unwrap();
        assert_eq!(res["ok"], true, "{res}");
    };

    // 1. Restricted alpha subscriber MUST NOT wake early when forbidden beta commits (no timing oracle).
    let mut alpha_consumer = ServiceEventConsumer::new(SubscriptionFilter::default());
    alpha_consumer
        .subscribe(&alpha_client, &store_id, &alpha_signer, clock.as_ref())
        .unwrap();

    let store_bg = store_id.clone();
    let clock_bg = Arc::clone(&clock);
    let alpha_signer_bg = alpha_signer.clone();
    let alpha_client_t1 = connect_sys("cli-alpha-auth-t1", "alpha-agent");
    let mut alpha_consumer_t1 = alpha_consumer.clone();
    let silent_waiter = std::thread::spawn(move || {
        let t0 = std::time::Instant::now();
        let batch = alpha_consumer_t1
            .wait_batch(
                &alpha_client_t1,
                &store_bg,
                &alpha_signer_bg,
                400,
                clock_bg.as_ref(),
                None,
            )
            .unwrap();
        (t0.elapsed(), batch, alpha_consumer_t1)
    });
    std::thread::sleep(Duration::from_millis(60));
    sign_land_sys(
        "beta::betaFn",
        "def betaFn(x):\n    return x * 3\n",
        "op-hidden-beta-1",
    );
    let (silent_elapsed, silent_batch, mut alpha_consumer) = silent_waiter.join().unwrap();
    assert!(
        silent_elapsed >= Duration::from_millis(330),
        "restricted subscriber woke early on hidden beta event ({silent_elapsed:?}) — timing leak!"
    );
    match silent_batch {
        ServiceEventBatch::Events {
            events, latest_seq, ..
        } => {
            assert!(events.is_empty(), "hidden beta event leaked: {events:?}");
            assert_eq!(latest_seq, 0, "hidden beta event leaked sequence number");
        }
        other => panic!("expected empty silent Replay, got {other:?}"),
    }

    // 2. While waiting, forbidden beta commits followed by authorized alpha -> delivers ONLY alpha.
    let store_bg2 = store_id.clone();
    let clock_bg2 = Arc::clone(&clock);
    let alpha_signer_bg2 = alpha_signer.clone();
    let alpha_waiter2 = std::thread::spawn(move || {
        let t0 = std::time::Instant::now();
        let batch = alpha_consumer
            .wait_batch(
                &alpha_client,
                &store_bg2,
                &alpha_signer_bg2,
                15_000,
                clock_bg2.as_ref(),
                None,
            )
            .unwrap();
        (t0.elapsed(), batch)
    });
    std::thread::sleep(Duration::from_millis(50));
    sign_land_sys(
        "beta::betaFn",
        "def betaFn(x):\n    return x * 4\n",
        "op-hidden-beta-2",
    );
    std::thread::sleep(Duration::from_millis(50));
    sign_land_sys(
        "alpha::alphaFn",
        "def alphaFn(x):\n    return x + 10\n",
        "op-visible-alpha-1",
    );
    let (alpha_elapsed, alpha_batch2) = alpha_waiter2.join().unwrap();
    assert!(alpha_elapsed < Duration::from_secs(5));
    match alpha_batch2 {
        ServiceEventBatch::Events { events, .. } => {
            assert!(!events.is_empty());
            let serialized = serde_json::to_string(&events).unwrap();
            assert!(
                !serialized.contains("betaFn"),
                "restricted subscriber received forbidden beta symbol: {serialized}"
            );
            assert!(serialized.contains("alphaFn"));
        }
        other => panic!("expected alpha Events, got {other:?}"),
    }

    // 3. Mid-wait policy narrowing: dual-agent loses beta read permission -> ScopeChanged reset.
    let mut dual_consumer = ServiceEventConsumer::new(SubscriptionFilter::default());
    dual_consumer
        .subscribe(&dual_client, &store_id, &dual_signer, clock.as_ref())
        .unwrap();
    let store_bg3 = store_id.clone();
    let clock_bg3 = Arc::clone(&clock);
    let dual_signer_bg = dual_signer.clone();
    let dual_client_t1 = connect_sys("cli-dual-auth-t1", "dual-agent");
    let dual_waiter = std::thread::spawn(move || {
        let t0 = std::time::Instant::now();
        let batch = dual_consumer
            .wait_batch(
                &dual_client_t1,
                &store_bg3,
                &dual_signer_bg,
                15_000,
                clock_bg3.as_ref(),
                None,
            )
            .unwrap();
        (t0.elapsed(), batch, dual_consumer)
    });
    std::thread::sleep(Duration::from_millis(80));
    {
        let sid = ket_workspace_host::CanonicalStoreId::local(&store_id.canonical_store_root);
        let leased = server
            .host()
            .acquire_lease(
                &sid,
                &ket_daemon::user_service::LocalOpenOptions::default(),
                ket_workspace_host::LeaseKind::WriteOperation,
                "narrow-dual-agent",
            )
            .unwrap();
        leased
            .runtime()
            .with_workspace(|ws| {
                if let Some(pol) = ws.policies.get_mut("dual-agent") {
                    pol.allowed_read_modules = vec!["alpha".to_owned()];
                }
                ws.persist_all()
            })
            .unwrap();
    }
    // Trigger a store event so the waiter wakes and revalidates against the narrowed policy.
    sign_land_sys(
        "beta::betaFn",
        "def betaFn(x):\n    return x * 5\n",
        "op-beta-after-narrow",
    );
    let (dual_elapsed, dual_batch, mut dual_consumer) = dual_waiter.join().unwrap();
    assert!(dual_elapsed < Duration::from_secs(5));
    assert!(
        matches!(
            dual_batch,
            ServiceEventBatch::ResetRequired {
                reason: CursorResetReason::ScopeChanged,
                ..
            }
        ),
        "mid-wait policy narrowing must trigger ScopeChanged reset without leaking beta event, got {dual_batch:?}"
    );
    dual_consumer.mark_reconciled();

    // 4. Mid-wait actor revocation wakes immediately and fails closed with Revoked/PermissionDenied.
    let store_bg4 = store_id.clone();
    let clock_bg4 = Arc::clone(&clock);
    let revoke_waiter = std::thread::spawn(move || {
        let t0 = std::time::Instant::now();
        let batch = dual_consumer
            .wait_batch(
                &dual_client,
                &store_bg4,
                &dual_signer,
                15_000,
                clock_bg4.as_ref(),
                None,
            )
            .unwrap();
        (t0.elapsed(), batch)
    });
    std::thread::sleep(Duration::from_millis(80));
    {
        let sid = ket_workspace_host::CanonicalStoreId::local(&store_id.canonical_store_root);
        let leased = server
            .host()
            .acquire_lease(
                &sid,
                &ket_daemon::user_service::LocalOpenOptions::default(),
                ket_workspace_host::LeaseKind::WriteOperation,
                "revoke-dual-agent",
            )
            .unwrap();
        leased
            .runtime()
            .with_workspace(|ws| {
                ws.revoke_actor("dual-agent")?;
                ws.persist_all()
            })
            .unwrap();
    }
    let _ = server
        .handler()
        .revoke_actor_on_store(&store_id, "dual-agent", None);
    let (revoke_elapsed, revoke_batch) = revoke_waiter.join().unwrap();
    assert!(
        revoke_elapsed < Duration::from_secs(5),
        "revocation must wake blocked waiter immediately (waited {revoke_elapsed:?})"
    );
    assert!(
        matches!(revoke_batch, ServiceEventBatch::Revoked { .. }),
        "revoked mid-wait subscriber must fail closed with Revoked, got {revoke_batch:?}"
    );

    // 5. Short-lived cert expiring during a 25s blocking wait is clamped and rejected promptly.
    let exp_now = real_now_unix();
    let short_cert = sign_cert(
        &ca_key,
        ShortLivedCert {
            cert_id: "cert-short-exp-1".to_owned(),
            actor_id: "short-agent".to_owned(),
            issuer_id: ca_key.actor_id.clone(),
            not_before: exp_now.saturating_sub(5),
            not_after: exp_now + 2,
            subject_public_key_b64: short_key.public_key_b64.clone(),
            allowed_nodes: vec!["*".to_owned()],
            scope: Some(CertScope {
                allowed_modules: vec!["alpha".to_owned()],
                allowed_read_modules: vec!["alpha".to_owned()],
                allowed_tracks: vec!["*".to_owned()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();
    let short_signer = CallerSigner::agent(short_key, short_cert).unwrap();
    let short_sub = short_client
        .subscribe(&store_id, &short_signer, None, clock.as_ref())
        .unwrap();
    let exp_start = std::time::Instant::now();
    let exp_err = short_client
        .resume_subscription_blocking(
            &store_id,
            &short_signer,
            short_sub.cursor_token,
            None,
            None,
            None,
            Some(DEFAULT_RESUME_WAIT_TIMEOUT_MS),
            clock.as_ref(),
            None,
        )
        .unwrap_err();
    let exp_elapsed = exp_start.elapsed();
    assert_eq!(
        exp_err.code,
        WorkspaceErrorCode::PermissionDenied,
        "expired short-lived cert must fail closed on clamped blocking wakeup"
    );
    assert!(
        exp_elapsed < Duration::from_secs(6),
        "cert expiry wait must be clamped to not_after instead of waiting 25s (waited {exp_elapsed:?})"
    );

    server
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
}

#[test]
fn blocking_delivery_returns_cursor_gaps_eviction_and_backpressure_immediately() {
    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");
    let repo = tmp.path().join("repo-blocking-gaps");

    let (owner_key, store_id) = init_multi_module_repo(
        &repo,
        &key_home,
        "owner",
        &[("pricing.py", "def calcPrice(x):\n    return x + 1\n")],
    );

    let clock = Arc::new(ManualClock::new(real_now_unix()));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    cfg.event_replay_capacity = 3;
    cfg.open_options.key_home_override = Some(key_home);
    let server = UserServiceServer::start(cfg).unwrap();

    let client = connect_client(&state_dir, "cli-gaps-block", "owner", &clock);
    let signer = CallerSigner::human(owner_key.clone()).unwrap();

    let old_sub = client.subscribe(&store_id, &signer, None, &*clock).unwrap();
    let mut paged_consumer =
        ServiceEventConsumer::new(SubscriptionFilter::default()).with_bounds(Some(1), None);
    paged_consumer
        .subscribe(&client, &store_id, &signer, &*clock)
        .unwrap();

    // Commit enough updates to overflow replay capacity=3.
    for i in 1..=5 {
        let res = sign_mcp_tool(
            &client,
            &store_id,
            &signer,
            &owner_key,
            "ket_land",
            json!({
                "actorId": "owner",
                "symbol": "pricing::calcPrice",
                "code": format!("def calcPrice(x):\n    return x + {i}\n"),
                "intent": format!("Gap commit {i}"),
            }),
            &format!("op-gap-{i}"),
            &clock,
        );
        assert_eq!(res["ok"], true, "{res}");
    }

    // 1. Evicted cursor must return ResetRequired(WindowEvicted) immediately even with 20s wait.
    let evict_start = std::time::Instant::now();
    let evict_resp = client
        .resume_subscription_blocking(
            &store_id,
            &signer,
            old_sub.cursor_token,
            None,
            None,
            None,
            Some(20_000),
            &*clock,
            None,
        )
        .unwrap();
    assert!(
        evict_start.elapsed() < Duration::from_secs(2),
        "WindowEvicted must return immediately without blocking"
    );
    assert!(
        matches!(
            evict_resp,
            ResumeSubscriptionResponse::ResetRequired {
                reason: CursorResetReason::WindowEvicted { .. },
                ..
            }
        ),
        "expected WindowEvicted, got {evict_resp:?}"
    );

    // 2. Backpressure max_events=1 returns has_more=true immediately even with 20s wait.
    let fresh_sub = client.subscribe(&store_id, &signer, None, &*clock).unwrap();
    let mut bp_consumer =
        ServiceEventConsumer::new(SubscriptionFilter::default()).with_bounds(Some(1), None);
    bp_consumer.set_cursor_token(fresh_sub.cursor_token);
    let _ = sign_mcp_tool(
        &client,
        &store_id,
        &signer,
        &owner_key,
        "ket_land",
        json!({
            "actorId": "owner",
            "symbol": "pricing::calcPrice",
            "code": "def calcPrice(x):\n    return x + 100\n",
            "intent": "Backpressure commit",
        }),
        "op-bp-1",
        &clock,
    );
    let bp_start = std::time::Instant::now();
    match bp_consumer
        .wait_batch(&client, &store_id, &signer, 20_000, &*clock, None)
        .unwrap()
    {
        ServiceEventBatch::Events {
            events,
            has_more,
            truncated,
            ..
        } => {
            assert!(bp_start.elapsed() < Duration::from_secs(2));
            assert_eq!(events.len(), 1);
            assert!(has_more);
            assert!(truncated);
        }
        other => panic!("expected truncated Events batch, got {other:?}"),
    }

    server
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
}

#[test]
fn blocking_delivery_cancels_promptly_releases_subscription_lease_and_recovers_across_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let key_home = tmp.path().join("keys");
    let state_dir = tmp.path().join("service-state");
    let repo_sub = tmp.path().join("repo-cancel-sub");
    let repo_cold = tmp.path().join("repo-cancel-cold");

    let (owner_key, store_sub) = init_multi_module_repo(
        &repo_sub,
        &key_home,
        "owner",
        &[("pricing.py", "def calcPrice(x):\n    return x + 1\n")],
    );
    let _ = init_multi_module_repo(
        &repo_cold,
        &key_home,
        "owner",
        &[("cold.py", "def coldFn(x):\n    return x\n")],
    );

    let clock = Arc::new(ManualClock::new(real_now_unix()));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    cfg.host_policy = HostEvictionPolicy::default();
    cfg.host_policy.workspace.idle_unload_after = Duration::from_secs(20);
    cfg.host_policy.workspace.min_residency_after_wake = Duration::from_secs(2);
    cfg.open_options.key_home_override = Some(key_home.clone());
    let server = UserServiceServer::start(cfg).unwrap();
    let _ = server
        .register_local_store(&repo_cold, ket_daemon::user_service::DiscoveryTrigger::Clone)
        .unwrap();

    let client = connect_client(&state_dir, "cli-cancel-sub", "owner", &clock);
    let signer = CallerSigner::human(owner_key.clone()).unwrap();
    let sub = client
        .subscribe(&store_sub, &signer, None, &*clock)
        .unwrap();

    // 1. Client-side cancellation aborts a 25s blocking wait in <1s and releases LeaseKind::Subscription.
    let cancel = SubscriberCancelSignal::new();
    let cancel_bg = cancel.clone();
    let client_bg = connect_client(&state_dir, "cli-cancel-bg", "owner", &clock);
    let store_bg = store_sub.clone();
    let signer_bg = signer.clone();
    let token_bg = sub.cursor_token;
    let clock_bg = Arc::clone(&clock);
    let blocked = std::thread::spawn(move || {
        let t0 = std::time::Instant::now();
        let res = client_bg.resume_subscription_blocking(
            &store_bg,
            &signer_bg,
            token_bg,
            None,
            None,
            None,
            Some(DEFAULT_RESUME_WAIT_TIMEOUT_MS),
            &*clock_bg,
            Some(&cancel_bg),
        );
        (t0.elapsed(), res)
    });

    std::thread::sleep(Duration::from_millis(100));
    // While blocked, store_sub is protected by LeaseKind::Subscription and cold sibling stays cold.
    clock.advance(Duration::from_secs(30));
    let sweep_during = server.sweep_idle();
    assert!(sweep_during.unloaded_stores.is_empty());
    assert_eq!(server.status_report().host.resident_count, 1);
    assert_eq!(server.status_report().host.cold_count, 1);

    let cancel_sent = std::time::Instant::now();
    cancel.cancel();
    let (blocked_total, cancel_res) = blocked.join().unwrap();
    assert!(
        cancel_sent.elapsed() < Duration::from_secs(2),
        "cancellation must abort blocking wait promptly"
    );
    assert!(blocked_total < Duration::from_secs(5));
    assert!(
        cancel_res.is_err(),
        "cancelled blocking wait should return Err, got {cancel_res:?}"
    );

    // Wait briefly for server disconnect cancel guard to drop its LeaseKind::Subscription,
    // then verify idle unload evicts the store cleanly back to cold.
    let mut unloaded = false;
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(50));
        clock.advance(Duration::from_secs(30));
        let sweep_after = server.sweep_idle();
        if !sweep_after.unloaded_stores.is_empty() && server.status_report().host.resident_count == 0
        {
            unloaded = true;
            break;
        }
    }
    assert!(
        unloaded,
        "after cancellation releases LeaseKind::Subscription, idle sweep must unload the store back to cold"
    );

    // 2. Service stop/restart unblocks active 25s waiters immediately and emits EpochRolledOver.
    let sub_before_restart = client
        .subscribe(&store_sub, &signer, None, &*clock)
        .unwrap();
    let client_restart_waiter = connect_client(&state_dir, "cli-restart-waiter", "owner", &clock);
    let store_r = store_sub.clone();
    let signer_r = signer.clone();
    let token_r = sub_before_restart.cursor_token.clone();
    let clock_r = Arc::clone(&clock);
    let waiter_before_stop = std::thread::spawn(move || {
        client_restart_waiter.resume_subscription_blocking(
            &store_r,
            &signer_r,
            token_r,
            None,
            None,
            None,
            Some(DEFAULT_RESUME_WAIT_TIMEOUT_MS),
            &*clock_r,
            None,
        )
    });

    std::thread::sleep(Duration::from_millis(100));
    let stop_start = std::time::Instant::now();
    server
        .stop_intentionally(BoundedWaitPolicy::default())
        .unwrap();
    let stop_elapsed = stop_start.elapsed();
    assert!(
        stop_elapsed < Duration::from_secs(3),
        "stop_intentionally must unblock active blocking subscription waiters promptly (took {stop_elapsed:?})"
    );
    let waiter_err = waiter_before_stop.join().unwrap().unwrap_err();
    assert_eq!(waiter_err.code, WorkspaceErrorCode::ServiceUnavailable);

    // Restart service on same state_dir (new monotonic service_epoch).
    let mut cfg2 = UserServiceConfig::new(&state_dir);
    cfg2.clock = clock.clone();
    cfg2.open_options.key_home_override = Some(key_home);
    let server2 = UserServiceServer::start(cfg2).unwrap();
    let client2 = connect_client(&state_dir, "cli-after-restart", "owner", &clock);

    let rollover_start = std::time::Instant::now();
    let rollover = client2
        .resume_subscription_blocking(
            &store_sub,
            &signer,
            sub_before_restart.cursor_token,
            None,
            None,
            None,
            Some(20_000),
            &*clock,
            None,
        )
        .unwrap();
    assert!(rollover_start.elapsed() < Duration::from_secs(2));
    let fresh_token = match rollover {
        ResumeSubscriptionResponse::ResetRequired {
            reason: CursorResetReason::EpochRolledOver { .. },
            fresh_cursor_token,
            ..
        } => fresh_cursor_token,
        other => panic!("expected EpochRolledOver after restart, got {other:?}"),
    };

    // Blocking delivery works immediately on the restarted service epoch.
    let client2_wait = connect_client(&state_dir, "cli-after-restart-wait", "owner", &clock);
    let store_r2 = store_sub.clone();
    let signer_r2 = signer.clone();
    let clock_r2 = Arc::clone(&clock);
    let post_restart_waiter = std::thread::spawn(move || {
        let t0 = std::time::Instant::now();
        let resp = client2_wait
            .resume_subscription_blocking(
                &store_r2,
                &signer_r2,
                fresh_token,
                None,
                None,
                None,
                Some(15_000),
                &*clock_r2,
                None,
            )
            .unwrap();
        (t0.elapsed(), resp)
    });
    std::thread::sleep(Duration::from_millis(80));
    let landed2 = sign_mcp_tool(
        &client2,
        &store_sub,
        &signer,
        &owner_key,
        "ket_land",
        json!({
            "actorId": "owner",
            "symbol": "pricing::calcPrice",
            "code": "def calcPrice(x):\n    return x + 777\n",
            "intent": "Post-restart blocking delivery commit",
        }),
        "op-post-restart-1",
        &clock,
    );
    assert_eq!(landed2["ok"], true, "{landed2}");
    let (post_elapsed, post_resp) = post_restart_waiter.join().unwrap();
    assert!(post_elapsed < Duration::from_secs(5));
    match post_resp {
        ResumeSubscriptionResponse::Replay { events, .. } => {
            assert!(!events.is_empty(), "expected post-restart event delivery");
        }
        other @ ResumeSubscriptionResponse::ResetRequired { .. } => {
            panic!("expected Replay after post-restart commit, got {other:?}");
        }
    }

    server2
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
}
