//! End-to-end integration tests for Issue #303:
//! - Distinction between event cursor and semantic Frontier (including non-Frontier
//!   verification/finality and Proposal updates without advancing Frontier).
//! - Goal, Track, and symbol scoped MCP resource subscriptions and bounded paginated `ket_changes`.
//! - Coalesced notifications, lag, reconnect with `Last-Event-ID`, expired cursors, and
//!   incompatible history with explicit stale state until authorized snapshot recovery completes.
//! - Parity between incremental `ScopedConsumer` and clean reload after concurrent edits,
//!   superposition resolution, excision, duplicate events, scope changes, and revocation.

use ket_agent::{
    AgentClient, AgentSigner, CatchUpOutcome, ConsumerState, ScopedConsumer, SubscriptionScope,
};
use ket_core::{ConfidentialityMode, FinalityState};
use ket_crypto::{
    sign_cert, ActorEncryptionKeyPair, ActorKeyPair, CapabilityPolicy, CertScope, ShortLivedCert,
};
use ket_workspace::workspace::ActorRole;
use ket_daemon::KetHttpDaemon;
use ket_workspace::{init_ket_workspace_in, KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn make_cert(
    ca: &ActorKeyPair,
    actor: &ActorKeyPair,
    cert_id: &str,
    scope: CertScope,
) -> ShortLivedCert {
    let now = now_unix();
    sign_cert(
        ca,
        ShortLivedCert {
            cert_id: cert_id.to_owned(),
            actor_id: actor.actor_id.clone(),
            issuer_id: ca.actor_id.clone(),
            not_before: now.saturating_sub(10),
            not_after: now + 3600,
            allowed_nodes: vec!["*".to_owned()],
            subject_public_key_b64: actor.public_key_b64.clone(),
            scope: Some(scope),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap()
}

fn connect_agent(
    daemon: &KetHttpDaemon,
    key: ActorKeyPair,
    cert: ShortLivedCert,
) -> (AgentClient, mpsc::Receiver<Value>) {
    let (tx, rx) = mpsc::channel();
    let signer = AgentSigner::new(key, cert).unwrap();
    let mut client = AgentClient::new(&daemon.addr, daemon.token(), signer, move |ev| {
        let _ = tx.send(ev);
    })
    .unwrap();
    let init = client
        .request(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "test-303", "version": "0.2.0" }
            }
        }))
        .unwrap();
    assert!(init["error"].is_null(), "init failed: {init}");
    client
        .request(json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }))
        .unwrap();
    (client, rx)
}

#[allow(clippy::needless_pass_by_value)]
fn tool_call(client: &mut AgentClient, id: u64, name: &str, args: Value) -> Value {
    let resp = client
        .request(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": args }
        }))
        .unwrap();
    assert!(resp["error"].is_null(), "RPC error for {name}: {resp}");
    let text = resp
        .pointer("/result/content/0/text")
        .and_then(Value::as_str)
        .unwrap();
    serde_json::from_str(text).unwrap()
}

fn wait_for_update_uris(
    rx: &mpsc::Receiver<Value>,
    expected_uris: &[&str],
    timeout: Duration,
) -> std::collections::BTreeMap<String, Value> {
    let deadline = Instant::now() + timeout;
    let mut found = std::collections::BTreeMap::new();
    while found.len() < expected_uris.len() && Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        if let Ok(msg) = rx.recv_timeout(rem) {
            if msg["method"] == "notifications/resources/updated" {
                if let Some(uri) = msg["params"]["uri"].as_str() {
                    if expected_uris.contains(&uri) {
                        found.entry(uri.to_owned()).or_insert(msg);
                    }
                }
            }
        }
    }
    assert_eq!(
        found.len(),
        expected_uris.len(),
        "Timed out waiting for notifications on {expected_uris:?}; received {:?}",
        found.keys().collect::<Vec<_>>()
    );
    found
}

fn wait_for_update_uri(rx: &mpsc::Receiver<Value>, expected_uri: &str, timeout: Duration) -> Value {
    wait_for_update_uris(rx, &[expected_uri], timeout)
        .remove(expected_uri)
        .unwrap()
}

fn read_sse_events(
    resp: ureq::http::Response<ureq::Body>,
    max_events: usize,
) -> Vec<(Option<String>, Value)> {
    let mut reader = BufReader::new(resp.into_body().into_reader());
    let mut out = Vec::new();
    let mut id: Option<String> = None;
    let mut data_lines = Vec::new();
    let mut line = String::new();
    while out.len() < max_events {
        line.clear();
        let Ok(n) = reader.read_line(&mut line) else {
            break;
        };
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            if !data_lines.is_empty() {
                if let Ok(v) = serde_json::from_str::<Value>(&data_lines.join("\n")) {
                    out.push((id.take(), v));
                }
                data_lines.clear();
            }
        } else if let Some(rest) = trimmed.strip_prefix("id:") {
            id = Some(rest.trim().to_owned());
        } else if let Some(rest) = trimmed.strip_prefix("data:") {
            data_lines.push(rest.trim_start().to_owned());
        }
    }
    out
}

#[test]
fn scoped_subscriptions_paginated_deltas_and_non_frontier_verification_and_proposal_updates() {
    let src = tempfile::tempdir().unwrap();
    let store = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::create_dir_all(src.path().join("src")).unwrap();
    fs::write(
        src.path().join("src/pricing.ts"),
        "export function calcTax(amount: number): number {\n  return amount * 0.08;\n}\n\
         export function calcFee(amount: number): number {\n  return amount * 0.02;\n}\n",
    )
    .unwrap();
    fs::write(
        src.path().join("src/unrelated.ts"),
        "export function helper(): number {\n  return 1;\n}\n",
    )
    .unwrap();

    let (_, _, owner) = init_ket_workspace_in(store.path(), "owner", Some(home.path())).unwrap();
    let mut ws = KetWorkspaceServer::new(
        src.path(),
        Some(store.path().to_path_buf()),
        McpProfile::Full,
    )
    .unwrap()
    .with_key_home(home.path());
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));

    let alice = ActorKeyPair::generate("alice").unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    ws.enroll_actor(&alice, ActorRole::Agent).unwrap();
    ws.enroll_actor(&bob, ActorRole::Agent).unwrap();
    ws.policies.insert(
        "alice".to_owned(),
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allowed_read_modules: vec!["*".into()],
            ..CapabilityPolicy::default()
        },
    );
    ws.policies.insert(
        "bob".to_owned(),
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allowed_read_modules: vec!["*".into()],
            can_approve_proposals: true,
            can_approve_tracks: vec!["*".into()],
            ..CapabilityPolicy::default()
        },
    );

    let full_scope = CertScope {
        allowed_modules: vec!["*".into()],
        allowed_read_modules: vec!["*".into()],
        allowed_tracks: vec!["*".into()],
        can_approve_proposals: true,
        can_approve_tracks: vec!["*".into()],
        ..CertScope::default()
    };
    let alice_cert = ws
        .issue_agent_cert(&alice, 3600, vec!["*".into()], full_scope.clone())
        .unwrap();
    let bob_cert = ws
        .issue_agent_cert(&bob, 3600, vec!["*".into()], full_scope)
        .unwrap();

    let proposal_track = ws.default_proposal_base();
    let shared = Arc::new(Mutex::new(ws));
    let mut daemon = KetHttpDaemon::start_with_auth(shared.clone(), 0, None).unwrap();

    let (mut alice_client, alice_rx) = connect_agent(&daemon, alice.clone(), alice_cert.clone());
    let (mut bob_client, bob_rx) = connect_agent(&daemon, bob, bob_cert);
    let (mut unrelated_client, unrelated_rx) = connect_agent(&daemon, alice.clone(), alice_cert);

    let templates = alice_client
        .request(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "resources/templates/list",
            "params": {}
        }))
        .unwrap();
    let tmpl_uris: Vec<&str> = templates["result"]["resourceTemplates"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["uriTemplate"].as_str())
        .collect();
    assert_eq!(tmpl_uris[0], "ket://node/{id}");
    assert!(tmpl_uris.contains(&"ket://symbol/{symbol}"));
    assert!(tmpl_uris.contains(&"ket://goal/{goalId}"));
    assert!(tmpl_uris.contains(&"ket://track/{track}"));

    let frontier_res = alice_client
        .request(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "resources/read",
            "params": { "uri": "ket://frontier" }
        }))
        .unwrap();
    let frontier_json: Value = serde_json::from_str(
        frontier_res["result"]["contents"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(frontier_json["frontier"], "F0");
    assert!(frontier_json["cursor"]
        .as_str()
        .unwrap()
        .starts_with("evt:v1:"));
    assert!(frontier_json["streamEpoch"].as_str().is_some());
    assert_eq!(frontier_json["cursorSeq"], 0);

    let mut goal_consumer = ScopedConsumer::new(SubscriptionScope::Goal("goal-checkout".into()));
    let mut track_consumer = ScopedConsumer::new(SubscriptionScope::Track(proposal_track.clone()));
    let mut symbol_consumer =
        ScopedConsumer::new(SubscriptionScope::Symbol("src__pricing::calcTax".into()));
    let unrelated_consumer =
        ScopedConsumer::new(SubscriptionScope::Symbol("src__unrelated::helper".into()));

    goal_consumer.subscribe(&mut alice_client).unwrap();
    symbol_consumer.subscribe(&mut alice_client).unwrap();
    track_consumer.subscribe(&mut bob_client).unwrap();
    unrelated_consumer.subscribe(&mut unrelated_client).unwrap();

    goal_consumer
        .reconcile(&mut alice_client, "bootstrap")
        .unwrap();
    symbol_consumer
        .reconcile(&mut alice_client, "bootstrap")
        .unwrap();
    track_consumer
        .reconcile(&mut bob_client, "bootstrap")
        .unwrap();
    assert!(!goal_consumer.state().is_stale());
    assert!(!symbol_consumer.state().is_stale());
    assert!(!track_consumer.state().is_stale());

    let read_res = tool_call(
        &mut alice_client,
        10,
        "ket_read",
        json!({ "symbols": ["src__pricing::calcTax", "src__pricing::calcFee"] }),
    );
    assert_eq!(read_res["ok"], true, "{read_res}");

    let landed = tool_call(
        &mut alice_client,
        11,
        "ket_land",
        json!({
            "goalId": "goal-checkout",
            "intent": "Update tax and fee rates",
            "changes": [
                { "symbol": "src__pricing::calcTax", "edits": [{ "old": "0.08", "new": "0.09" }] },
                { "symbol": "src__pricing::calcFee", "edits": [{ "old": "0.02", "new": "0.03" }] }
            ]
        }),
    );
    assert_eq!(landed["ok"], true, "{landed}");
    let patch_id = landed["patchId"].as_str().unwrap().to_owned();
    let f1 = landed["frontier"].as_str().unwrap().to_owned();
    assert_eq!(f1, "F1");

    let alice_notifs = wait_for_update_uris(
        &alice_rx,
        &[
            "ket://symbol/src__pricing::calcTax",
            "ket://goal/goal-checkout",
        ],
        Duration::from_secs(5),
    );
    assert!(
        alice_notifs["ket://symbol/src__pricing::calcTax"]["params"]["cursorSeq"]
            .as_u64()
            .unwrap()
            >= 1
    );
    assert!(
        unrelated_rx
            .recv_timeout(Duration::from_millis(250))
            .is_err(),
        "unrelated symbol subscriber must not receive notifications for pricing edits"
    );

    let sym_outcome = symbol_consumer.catch_up(&mut alice_client).unwrap();
    assert!(matches!(
        sym_outcome,
        CatchUpOutcome::Delta {
            frontier_changed: true,
            changed_nodes: 1,
            ..
        }
    ));
    let goal_outcome = goal_consumer.catch_up(&mut alice_client).unwrap();
    assert!(matches!(
        goal_outcome,
        CatchUpOutcome::Delta {
            frontier_changed: true,
            changed_nodes: 2,
            ..
        }
    ));

    let page1 = tool_call(
        &mut alice_client,
        12,
        "ket_changes",
        json!({
            "goalId": "goal-checkout",
            "sinceFrontier": "F0",
            "limit": 1
        }),
    );
    assert_eq!(page1["ok"], true, "{page1}");
    assert_eq!(page1["changedNodes"].as_array().unwrap().len(), 1);
    assert_eq!(page1["hasMore"], true);
    assert_eq!(page1["truncated"], true);
    let page2 = tool_call(
        &mut alice_client,
        13,
        "ket_changes",
        json!({
            "goalId": "goal-checkout",
            "sinceFrontier": "F0",
            "limit": 1,
            "pageCursor": page1["nextPageCursor"]
        }),
    );
    assert_eq!(page2["ok"], true, "{page2}");
    assert_eq!(page2["changedNodes"].as_array().unwrap().len(), 1);
    assert_eq!(page2["hasMore"], false);
    assert_ne!(
        page1["changedNodes"][0]["nodeId"],
        page2["changedNodes"][0]["nodeId"]
    );

    track_consumer
        .reconcile(&mut bob_client, "sync-f1")
        .unwrap();
    let cursor_before_prop = track_consumer.cursor().unwrap().to_owned();
    let seq_before_prop = track_consumer.cursor_seq();
    let frontier_before_prop = track_consumer.frontier().unwrap().to_owned();

    let prop = tool_call(
        &mut alice_client,
        20,
        "ket_proposal_create",
        json!({
            "slug": "checkout-tax-prop",
            "baseTrack": proposal_track,
            "patchIds": [patch_id],
            "goalId": "goal-checkout",
            "complete": true
        }),
    );
    assert_eq!(prop["ok"], true, "{prop}");

    let _track_notif = wait_for_update_uri(
        &bob_rx,
        &format!("ket://track/{proposal_track}"),
        Duration::from_secs(5),
    );
    let prop_delta = tool_call(
        &mut bob_client,
        21,
        "ket_changes",
        json!({
            "track": proposal_track,
            "sinceCursor": cursor_before_prop,
            "sinceFrontier": frontier_before_prop
        }),
    );
    assert_eq!(prop_delta["ok"], true, "{prop_delta}");
    assert_eq!(
        prop_delta["frontierChanged"], false,
        "Proposal creation/verification must not require a Frontier advance: {prop_delta}"
    );
    assert_eq!(prop_delta["cursorAdvanced"], true, "{prop_delta}");
    assert!(
        prop_delta["cursorSeq"].as_u64().unwrap() > seq_before_prop,
        "{prop_delta}"
    );
    assert!(
        !prop_delta["proposalChanges"].as_array().unwrap().is_empty(),
        "Expected proposalChanges without Frontier advance: {prop_delta}"
    );

    let seq_before_fin = goal_consumer.cursor_seq();
    let cursor_before_fin = goal_consumer.cursor().unwrap().to_owned();
    let frontier_before_fin = goal_consumer.frontier().unwrap().to_owned();
    {
        let mut locked = shared.lock().unwrap();
        locked.finality.mark_tentative(&patch_id);
        locked.finality.settle(&patch_id);
        locked.persist_all().unwrap();
    }
    let fin_delta = tool_call(
        &mut alice_client,
        22,
        "ket_changes",
        json!({
            "goalId": "goal-checkout",
            "sinceCursor": cursor_before_fin,
            "sinceFrontier": frontier_before_fin
        }),
    );
    assert_eq!(fin_delta["ok"], true, "{fin_delta}");
    assert_eq!(
        fin_delta["frontierChanged"], false,
        "Finality settlement must not advance Frontier: {fin_delta}"
    );
    assert_eq!(fin_delta["cursorAdvanced"], true, "{fin_delta}");
    assert!(fin_delta["cursorSeq"].as_u64().unwrap() > seq_before_fin);
    assert!(
        fin_delta["verificationChanges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|ev| ev["type"] == "finality.settled"),
        "Expected finality.settled in verificationChanges: {fin_delta}"
    );
    assert_eq!(
        fin_delta["status"]["finality"][&patch_id]["state"],
        json!(FinalityState::Settled)
    );

    let _ = owner;
    drop(alice_client);
    drop(bob_client);
    drop(unrelated_client);
    daemon.stop();
}

#[test]
fn lag_coalescing_reconnect_expired_cursor_and_incompatible_history_recover_via_stale_state() {
    let src = tempfile::tempdir().unwrap();
    let store = tempfile::tempdir().unwrap();
    fs::create_dir_all(src.path().join("src")).unwrap();
    fs::write(
        src.path().join("src/pricing.ts"),
        "export function rate(): number {\n  return 1;\n}\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(
        src.path(),
        Some(store.path().to_path_buf()),
        McpProfile::Agent,
    )
    .unwrap();
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
    let ca = ActorKeyPair::generate("ca").unwrap();
    ws.add_trusted_ca(&ca);
    let alice = ActorKeyPair::generate("alice").unwrap();
    ws.register_public_key_agent("alice", &alice.public_key_b64, CapabilityPolicy::default());
    let alice_cert = make_cert(&ca, &alice, "cert-alice-lag", CertScope::default());
    ws.persist_all().unwrap();

    let shared = Arc::new(Mutex::new(ws));
    let mut daemon = KetHttpDaemon::start_with_event_capacity(shared, 0, None, 3).unwrap();

    let (mut client, _rx) = connect_agent(&daemon, alice.clone(), alice_cert.clone());
    let mut consumer = ScopedConsumer::new(SubscriptionScope::Module("src__pricing".into()));
    consumer.reconcile(&mut client, "initial").unwrap();
    assert_eq!(*consumer.state(), ConsumerState::Synchronized);
    let old_cursor = consumer.cursor().unwrap().to_owned();
    let old_frontier = consumer.frontier().unwrap().to_owned();

    let _ = tool_call(
        &mut client,
        10,
        "ket_read",
        json!({ "symbol": "src__pricing::rate" }),
    );
    for n in 2..=7 {
        let landed = tool_call(
            &mut client,
            10 + n,
            "ket_land",
            json!({
                "symbol": "src__pricing::rate",
                "code": format!("export function rate(): number {{\n  return {n};\n}}\n"),
                "intent": format!("Update rate to {n}")
            }),
        );
        assert_eq!(landed["ok"], true, "{landed}");
    }

    let expired = tool_call(
        &mut client,
        30,
        "ket_changes",
        json!({
            "module": "src__pricing",
            "sinceCursor": old_cursor,
            "sinceFrontier": old_frontier
        }),
    );
    assert_eq!(expired["ok"], true, "{expired}");
    assert_eq!(expired["stale"], true, "{expired}");
    assert_eq!(expired["resetRequired"], true, "{expired}");
    assert_eq!(expired["resetReason"], "cursor_expired", "{expired}");
    assert_eq!(expired["recovery"], "snapshot_reconcile", "{expired}");

    let mut observed_stale: Option<ConsumerState> = None;
    let outcome = consumer
        .catch_up_or_reconcile(&mut client, |state| {
            assert!(state.is_stale());
            observed_stale = Some(state.clone());
        })
        .unwrap();
    assert_eq!(
        outcome,
        CatchUpOutcome::ResetRequired {
            reason: "cursor_expired".to_owned()
        }
    );
    assert_eq!(
        observed_stale,
        Some(ConsumerState::Stale {
            reason: "cursor_expired".to_owned()
        })
    );
    assert_eq!(*consumer.state(), ConsumerState::Synchronized);
    assert_eq!(consumer.reconcile_count(), 2);

    let mut clean = ScopedConsumer::new(SubscriptionScope::Module("src__pricing".into()));
    clean.reconcile(&mut client, "clean").unwrap();
    assert_eq!(consumer.canonical_view(), clean.canonical_view());

    let http: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(5)))
        .build()
        .into();
    let url = format!("{}/mcp", daemon.addr);
    let auth = format!("Bearer {}", daemon.token());
    let mut init = http
        .post(&url)
        .header("Authorization", &auth)
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-06-18" }
        }))
        .unwrap();
    let sess_id = init.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let _ = init.body_mut().read_to_string();
    let sub_resp = http
        .post(&url)
        .header("Authorization", &auth)
        .header("Mcp-Session-Id", &sess_id)
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "resources/subscribe",
            "params": { "uri": "ket://symbol/src__pricing::rate" }
        }))
        .unwrap();
    assert_eq!(sub_resp.status(), 200);

    let sse_expired = http
        .get(&url)
        .header("Authorization", &auth)
        .header("Accept", "text/event-stream")
        .header("Mcp-Session-Id", &sess_id)
        .header("Last-Event-ID", "1")
        .call()
        .unwrap();
    assert_eq!(sse_expired.status(), 200);
    let evs = read_sse_events(sse_expired, 1);
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].1["params"]["uri"], "ket://symbol/src__pricing::rate");
    assert_eq!(evs[0].1["params"]["stale"], true);
    assert_eq!(evs[0].1["params"]["resetRequired"], true);
    assert_eq!(evs[0].1["params"]["reason"], "cursor_expired");

    let ahead = tool_call(
        &mut client,
        31,
        "ket_changes",
        json!({
            "module": "src__pricing",
            "sinceCursor": format!(
                "evt:v1:{}:{}:999999",
                consumer.stream_epoch().unwrap(),
                consumer.cursor().unwrap().split(':').nth(3).unwrap()
            )
        }),
    );
    assert_eq!(ahead["resetRequired"], true);
    assert_eq!(ahead["resetReason"], "cursor_ahead_of_stream");

    let malformed = tool_call(
        &mut client,
        32,
        "ket_changes",
        json!({ "sinceCursor": "not-a-valid-cursor" }),
    );
    assert_eq!(malformed["resetRequired"], true);
    assert_eq!(malformed["resetReason"], "invalid_cursor");

    let wrong_root = tool_call(
        &mut client,
        33,
        "ket_changes",
        json!({
            "module": "src__pricing",
            "sinceFrontier": "F0",
            "sinceMerkleRoot": "00000000000000000000000000000000"
        }),
    );
    assert_eq!(wrong_root["resetRequired"], true);
    assert_eq!(wrong_root["resetReason"], "incompatible_history");

    let saved_cursor_before_restart = consumer.cursor().unwrap().to_owned();
    drop(client);
    daemon.stop();

    let ws_reopened = KetWorkspaceServer::new(
        src.path(),
        Some(store.path().to_path_buf()),
        McpProfile::Agent,
    )
    .unwrap();
    let mut daemon2 =
        KetHttpDaemon::start_with_auth(Arc::new(Mutex::new(ws_reopened)), 0, None).unwrap();
    let (mut client2, _rx2) = connect_agent(&daemon2, alice, alice_cert);
    consumer.override_cursor(saved_cursor_before_restart);
    let incompat = consumer.catch_up(&mut client2).unwrap();
    assert_eq!(
        incompat,
        CatchUpOutcome::ResetRequired {
            reason: "incompatible_history".to_owned()
        }
    );
    assert_eq!(
        *consumer.state(),
        ConsumerState::Stale {
            reason: "incompatible_history".to_owned()
        }
    );
    consumer
        .reconcile(&mut client2, "incompatible_history")
        .unwrap();
    assert_eq!(*consumer.state(), ConsumerState::Synchronized);
    let mut clean2 = ScopedConsumer::new(SubscriptionScope::Module("src__pricing".into()));
    clean2.reconcile(&mut client2, "clean2").unwrap();
    assert_eq!(consumer.canonical_view(), clean2.canonical_view());

    drop(client2);
    daemon2.stop();
}

#[test]
fn parity_after_concurrent_edits_excision_duplicates_scope_changes_and_revocation() {
    let src = tempfile::tempdir().unwrap();
    let store = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::create_dir_all(src.path().join("src")).unwrap();
    fs::write(
        src.path().join("src/pricing.ts"),
        "export function price(x: number): number {\n  return x * 10;\n}\n",
    )
    .unwrap();
    fs::write(
        src.path().join("src/orders.ts"),
        "export function orderFee(x: number): number {\n  return x + 1;\n}\n",
    )
    .unwrap();
    fs::write(
        src.path().join("src/vault.ts"),
        "export function vaultSecret(): string {\n  return \"TOP_SECRET_VALUE\";\n}\n",
    )
    .unwrap();

    let (_, _, owner) = init_ket_workspace_in(store.path(), "owner", Some(home.path())).unwrap();
    let owner_enc = ActorEncryptionKeyPair::generate_bound(&owner).unwrap();
    let mut ws = KetWorkspaceServer::new(
        src.path(),
        Some(store.path().to_path_buf()),
        McpProfile::Full,
    )
    .unwrap()
    .with_key_home(home.path());
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));

    let alice = ActorKeyPair::generate("alice").unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    let charlie = ActorKeyPair::generate("charlie").unwrap();
    ws.enroll_actor(&alice, ActorRole::Agent).unwrap();
    ws.enroll_actor(&bob, ActorRole::Agent).unwrap();
    ws.enroll_actor(&charlie, ActorRole::Agent).unwrap();

    ws.policies.insert(
        "alice".to_owned(),
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allowed_read_modules: vec!["src__pricing".into(), "src__orders".into()],
            ..CapabilityPolicy::default()
        },
    );
    ws.policies.insert(
        "bob".to_owned(),
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allowed_read_modules: vec!["*".into()],
            allowed_secret_scopes: vec!["*".into()],
            can_excise_actors: true,
            ..CapabilityPolicy::default()
        },
    );
    ws.policies.insert(
        "charlie".to_owned(),
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allowed_read_modules: vec!["src__orders".into()],
            ..CapabilityPolicy::default()
        },
    );

    ws.set_module_confidentiality(
        "secrets/vault",
        "src__vault",
        ConfidentialityMode::OpaqueScope,
        Some(&owner),
        Some(&owner_enc),
        None,
    )
    .unwrap();

    let alice_cert = ws
        .issue_agent_cert(
            &alice,
            3600,
            vec!["*".into()],
            CertScope {
                allowed_modules: vec!["src__pricing".into(), "src__orders".into()],
                allowed_read_modules: vec!["src__pricing".into(), "src__orders".into()],
                allowed_tracks: vec!["*".into()],
                ..CertScope::default()
            },
        )
        .unwrap();
    let bob_cert = ws
        .issue_agent_cert(
            &bob,
            3600,
            vec!["*".into()],
            CertScope {
                allowed_modules: vec!["*".into()],
                allowed_read_modules: vec!["*".into()],
                allowed_secret_scopes: vec!["*".into()],
                allowed_tracks: vec!["*".into()],
                can_excise_actors: true,
                ..CertScope::default()
            },
        )
        .unwrap();
    let charlie_cert = ws
        .issue_agent_cert(
            &charlie,
            3600,
            vec!["*".into()],
            CertScope {
                allowed_modules: vec!["src__orders".into()],
                allowed_read_modules: vec!["src__orders".into()],
                allowed_tracks: vec!["*".into()],
                ..CertScope::default()
            },
        )
        .unwrap();

    let shared = Arc::new(Mutex::new(ws));
    let mut daemon = KetHttpDaemon::start_with_auth(shared.clone(), 0, None).unwrap();

    let (mut alice_client, _alice_rx) = connect_agent(&daemon, alice.clone(), alice_cert);
    let (mut bob_client, _bob_rx) = connect_agent(&daemon, bob.clone(), bob_cert.clone());
    let (mut charlie_client, _charlie_rx) = connect_agent(&daemon, charlie, charlie_cert);

    let mut alice_inc = ScopedConsumer::new(SubscriptionScope::Workspace);
    alice_inc.reconcile(&mut alice_client, "bootstrap").unwrap();
    assert!(
        !alice_inc
            .canonical_view()
            .nodes
            .keys()
            .any(|k| k.contains("vault")),
        "OpaqueScope vault must never appear in Alice's permitted view"
    );

    let _ = tool_call(
        &mut alice_client,
        10,
        "ket_read",
        json!({ "symbol": "src__pricing::price" }),
    );
    let _ = tool_call(
        &mut bob_client,
        10,
        "ket_read",
        json!({ "symbol": "src__pricing::price" }),
    );
    let _ = tool_call(
        &mut charlie_client,
        10,
        "ket_read",
        json!({ "symbol": "src__orders::orderFee" }),
    );

    let l_alice = tool_call(
        &mut alice_client,
        11,
        "ket_land",
        json!({
            "symbol": "src__pricing::price",
            "edits": [{ "old": "x * 10", "new": "x * 12" }],
            "intent": "Alice updates price"
        }),
    );
    assert_eq!(l_alice["ok"], true, "{l_alice}");

    let l_bob_sup = tool_call(
        &mut bob_client,
        11,
        "ket_land",
        json!({
            "symbol": "src__pricing::price",
            "edits": [{ "old": "x * 10", "new": "x * 15" }],
            "intent": "Bob concurrent edit causing superposition"
        }),
    );
    assert_eq!(l_bob_sup["status"], "superposition", "{l_bob_sup}");

    let l_bob_res = tool_call(
        &mut bob_client,
        12,
        "ket_resolve",
        json!({
            "symbol": "src__pricing::price",
            "take": 2,
            "rationale": "Take 15"
        }),
    );
    assert_eq!(l_bob_res["ok"], true, "{l_bob_res}");

    let l_charlie = tool_call(
        &mut charlie_client,
        11,
        "ket_land",
        json!({
            "symbol": "src__orders::orderFee",
            "edits": [{ "old": "x + 1", "new": "x + 99" }],
            "intent": "Charlie malicious edit"
        }),
    );
    assert_eq!(l_charlie["ok"], true, "{l_charlie}");

    let raw_delta = tool_call(
        &mut alice_client,
        20,
        "ket_changes",
        json!({
            "sinceCursor": alice_inc.cursor().unwrap(),
            "sinceFrontier": alice_inc.frontier().unwrap()
        }),
    );
    assert_eq!(raw_delta["ok"], true, "{raw_delta}");
    assert!(!raw_delta.to_string().contains("TOP_SECRET_VALUE"));
    let first_apply = alice_inc.apply_delta_payload(&raw_delta);
    assert!(matches!(first_apply, CatchUpOutcome::Delta { .. }));
    let second_apply = alice_inc.apply_delta_payload(&raw_delta);
    assert!(matches!(
        second_apply,
        CatchUpOutcome::Delta {
            events_applied: 0,
            ..
        }
    ));
    assert!(alice_inc.duplicate_events_ignored() > 0);

    let mut clean_reload = ScopedConsumer::new(SubscriptionScope::Workspace);
    clean_reload.reconcile(&mut alice_client, "clean").unwrap();
    assert_eq!(alice_inc.canonical_view(), clean_reload.canonical_view());

    {
        let mut locked = shared.lock().unwrap();
        let req_args = json!({
            "actorId": "charlie",
            "requesterId": "bob",
            "cert": bob_cert,
            "prepareOnly": true
        });
        let prep = locked.call_tool("ket_excise_actor", &req_args).unwrap();
        assert_eq!(prep["ok"], true, "{prep}");
        let sig = ket_workspace::workspace::sign_rpc_action(
            "ket_excise_actor",
            prep["workspaceId"].as_str().unwrap(),
            prep["frontier"].as_str().unwrap(),
            &bob,
            &prep["target"],
            prep["nonce"].as_str().unwrap(),
            prep["timestamp"].as_u64().unwrap(),
        )
        .unwrap();
        let excised = locked
            .call_tool(
                "ket_excise_actor",
                &json!({
                    "actorId": "charlie",
                    "requesterId": "bob",
                    "cert": bob_cert,
                    "nonce": prep["nonce"],
                    "timestamp": prep["timestamp"],
                    "requesterSignature": sig,
                    "prepareOnly": false
                }),
            )
            .unwrap();
        assert_eq!(excised["ok"], true, "{excised}");
    }

    let mut saw_excision_stale = false;
    let exc_outcome = alice_inc
        .catch_up_or_reconcile(&mut alice_client, |st| {
            if matches!(st, ConsumerState::Stale { reason } if reason == "history_excised") {
                saw_excision_stale = true;
            }
        })
        .unwrap();
    assert_eq!(
        exc_outcome,
        CatchUpOutcome::ResetRequired {
            reason: "history_excised".to_owned()
        }
    );
    assert!(saw_excision_stale);
    assert_eq!(*alice_inc.state(), ConsumerState::Synchronized);
    let mut clean_after_excision = ScopedConsumer::new(SubscriptionScope::Workspace);
    clean_after_excision
        .reconcile(&mut alice_client, "clean-excision")
        .unwrap();
    assert_eq!(
        alice_inc.canonical_view(),
        clean_after_excision.canonical_view()
    );
    assert!(
        alice_inc.canonical_view().nodes["fn_src__orders_orderFee"]["code"]
            .as_str()
            .unwrap()
            .contains("x + 1"),
        "Excised edit by Charlie must be reverted in Alice's reconciled view"
    );

    let narrowed_alice_cert = {
        let mut locked = shared.lock().unwrap();
        locked
            .update_policy("alice", |p, _| {
                p.allowed_read_modules = vec!["src__pricing".into()];
            })
            .unwrap();
        locked
            .issue_cert_by(
                &owner,
                None,
                &alice,
                3600,
                vec!["*".into()],
                CertScope {
                    allowed_modules: vec!["src__pricing".into()],
                    allowed_read_modules: vec!["src__pricing".into()],
                    allowed_tracks: vec!["*".into()],
                    ..CertScope::default()
                },
            )
            .unwrap()
    };
    let (mut alice_narrowed_client, _) = connect_agent(&daemon, alice.clone(), narrowed_alice_cert);
    let scope_outcome = alice_inc
        .catch_up_or_reconcile(&mut alice_narrowed_client, |st| {
            assert!(st.is_stale());
        })
        .unwrap();
    assert!(
        matches!(
            scope_outcome,
            CatchUpOutcome::ResetRequired { ref reason }
                if reason == "scope_changed" || reason == "access_changed"
        ),
        "Expected scope/access reset, got {scope_outcome:?}"
    );
    assert_eq!(*alice_inc.state(), ConsumerState::Synchronized);
    assert!(
        !alice_inc
            .canonical_view()
            .nodes
            .contains_key("fn_src__orders_orderFee"),
        "Narrowed scope must drop newly unauthorized src__orders node"
    );
    let mut clean_narrowed = ScopedConsumer::new(SubscriptionScope::Workspace);
    clean_narrowed
        .reconcile(&mut alice_narrowed_client, "clean-narrowed")
        .unwrap();
    assert_eq!(alice_inc.canonical_view(), clean_narrowed.canonical_view());

    {
        let mut locked = shared.lock().unwrap();
        locked.revoke_actor("alice").unwrap();
    }
    let rev_outcome = alice_inc.catch_up(&mut alice_narrowed_client).unwrap();
    assert!(
        matches!(rev_outcome, CatchUpOutcome::Revoked { .. }),
        "Revoked actor must fail closed on catch_up: {rev_outcome:?}"
    );
    assert!(alice_inc.state().is_revoked());
    assert!(alice_inc.state().is_stale());
    assert!(alice_inc.canonical_view().nodes.is_empty());

    let denied_read = tool_call(
        &mut alice_narrowed_client,
        99,
        "ket_read",
        json!({ "symbol": "src__pricing::price" }),
    );
    assert_eq!(denied_read["ok"], false);
    assert_eq!(denied_read["status"], "security_rejected");

    drop(alice_client);
    drop(alice_narrowed_client);
    drop(bob_client);
    drop(charlie_client);
    daemon.stop();
}

#[test]
fn reconnect_with_in_window_last_event_id_coalesces_without_reset_and_body_only_reconciles() {
    let src = tempfile::tempdir().unwrap();
    let store = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::create_dir_all(src.path().join("src")).unwrap();
    fs::write(
        src.path().join("src/pricing.ts"),
        "export function rate(): number {\n  return 1;\n}\n",
    )
    .unwrap();

    let (_, _, owner) = init_ket_workspace_in(store.path(), "owner", Some(home.path())).unwrap();
    let owner_enc = ActorEncryptionKeyPair::generate_bound(&owner).unwrap();
    let mut ws = KetWorkspaceServer::new(
        src.path(),
        Some(store.path().to_path_buf()),
        McpProfile::Agent,
    )
    .unwrap()
    .with_key_home(home.path());
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
    let alice = ActorKeyPair::generate("alice").unwrap();
    ws.enroll_actor(&alice, ActorRole::Agent).unwrap();
    ws.policies.insert(
        "alice".to_owned(),
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allowed_read_modules: vec!["src__pricing".into()],
            ..CapabilityPolicy::default()
        },
    );
    let alice_cert = ws
        .issue_agent_cert(
            &alice,
            3600,
            vec!["*".into()],
            CertScope {
                allowed_modules: vec!["src__pricing".into()],
                allowed_read_modules: vec!["src__pricing".into()],
                allowed_tracks: vec!["*".into()],
                ..CertScope::default()
            },
        )
        .unwrap();

    let shared = Arc::new(Mutex::new(ws));
    let mut daemon = KetHttpDaemon::start_with_event_capacity(shared.clone(), 0, None, 32).unwrap();

    let http: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(5)))
        .build()
        .into();
    let url = format!("{}/mcp", daemon.addr);
    let auth = format!("Bearer {}", daemon.token());

    let mut init = http
        .post(&url)
        .header("Authorization", &auth)
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-06-18" }
        }))
        .unwrap();
    let sess_id = init.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let _ = init.body_mut().read_to_string();
    assert_eq!(
        http.post(&url)
            .header("Authorization", &auth)
            .header("Mcp-Session-Id", &sess_id)
            .send_json(json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "resources/subscribe",
                "params": { "uri": "ket://symbol/src__pricing::rate" }
            }))
            .unwrap()
            .status(),
        200
    );

    let (mut client, _rx) = connect_agent(&daemon, alice, alice_cert);
    let mut consumer = ScopedConsumer::new(SubscriptionScope::Symbol("src__pricing::rate".into()));
    consumer.reconcile(&mut client, "bootstrap").unwrap();

    let _ = tool_call(
        &mut client,
        10,
        "ket_read",
        json!({ "symbol": "src__pricing::rate" }),
    );
    for n in 2..=4 {
        let landed = tool_call(
            &mut client,
            10 + n,
            "ket_land",
            json!({
                "symbol": "src__pricing::rate",
                "code": format!("export function rate(): number {{\n  return {n};\n}}\n"),
                "intent": format!("Burst rate {n}")
            }),
        );
        assert_eq!(landed["ok"], true, "{landed}");
    }

    let sse_replay = http
        .get(&url)
        .header("Authorization", &auth)
        .header("Accept", "text/event-stream")
        .header("Mcp-Session-Id", &sess_id)
        .header("Last-Event-ID", "0")
        .call()
        .unwrap();
    assert_eq!(sse_replay.status(), 200);
    let evs = read_sse_events(sse_replay, 1);
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].1["params"]["uri"], "ket://symbol/src__pricing::rate");
    assert!(
        evs[0].1["params"]["coalescedCount"].as_u64().unwrap_or(0) >= 3,
        "Expected coalesced burst on Last-Event-ID replay: {:?}",
        evs[0]
    );
    assert!(evs[0].1["params"].get("resetRequired").is_none());

    let delta = consumer.catch_up(&mut client).unwrap();
    assert!(matches!(
        delta,
        CatchUpOutcome::Delta {
            frontier_changed: true,
            changed_nodes: 1,
            ..
        }
    ));

    {
        let mut locked = shared.lock().unwrap();
        locked
            .set_module_confidentiality(
                "secrets/pricing",
                "src__pricing",
                ConfidentialityMode::BodyOnly,
                Some(&owner),
                Some(&owner_enc),
                None,
            )
            .unwrap();
    }

    let conf_outcome = consumer
        .catch_up_or_reconcile(&mut client, |st| {
            assert!(st.is_stale());
        })
        .unwrap();
    assert_eq!(
        conf_outcome,
        CatchUpOutcome::ResetRequired {
            reason: "access_changed".to_owned()
        }
    );
    assert_eq!(*consumer.state(), ConsumerState::Synchronized);
    let node = &consumer.canonical_view().nodes["fn_src__pricing_rate"];
    assert_eq!(node["redacted"], true, "{node}");
    assert_eq!(node["confidentialityMode"], "body_only", "{node}");
    assert!(
        !node["code"].as_str().unwrap().contains("return 4"),
        "BodyOnly confidentiality must redact body after reconciliation: {node}"
    );
    let mut clean = ScopedConsumer::new(SubscriptionScope::Symbol("src__pricing::rate".into()));
    clean.reconcile(&mut client, "clean-body-only").unwrap();
    assert_eq!(consumer.canonical_view(), clean.canonical_view());

    drop(client);
    daemon.stop();
}
