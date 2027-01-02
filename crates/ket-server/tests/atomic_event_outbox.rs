//! End-to-end tests for Issue #299 atomic repository event outbox persistence,
//! ordered resumable replay across restarts and replicas, bounded non-blocking delivery,
//! retention/reset to an authorized snapshot with a consistent cursor, live revocation,
//! current-permission filtering, migration preservation, and backlog metrics.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{
    event_types, ConfidentialityMode, Contract, GraphOp, KetEvent, NodeKind, PersistedTrackState,
    SemanticNode, SseCursor,
};
use ket_crypto::{
    canonical_proposal_approval_payload, sign_cert, sign_cert_pop_request, ActorEncryptionKeyPair,
    ActorKeyPair, CapabilityPolicy, CertScope, OrgCapabilityPolicy, RepoCapabilityOverride,
    ShortLivedCert,
};
use ket_workspace::remote::{self, RemoteAuth, SyncRefsResponse};
use ket_workspace::{init_ket_workspace_in, KetWorkspaceServer, McpProfile};
use ket_server::{
    hosted_workspace_id, migrate_json_dir_to_metadata_store, open_metadata_store_from_url,
    ApproveProposalRequest, CreateProposalRequest, InMemorySqlBackend, KetServerConfig,
    KetServerHandle, LocalFsObjectStore, LocalJsonMetadataStore, MetadataStore, OutboxRetention,
    PendingRepoEvent, RepoRecord, SqliteSqlBackend, StorageError, StructuredSqlMetadataStore,
    SyncCommit, TenantCaller,
};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::tempdir;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_idle_connections(0)
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .into()
}

fn open_workspace(dir: &Path) -> KetWorkspaceServer {
    let root = dir.join("project");
    let _ = fs::create_dir_all(&root);
    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(dir.join("ket-home"));
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
    ws
}

fn start_sqlite_replica(shared_dir: &Path, db_path: &Path, admin_token: &str) -> KetServerHandle {
    let mut cfg = KetServerConfig::local(shared_dir, "127.0.0.1:0", admin_token).unwrap();
    cfg.object_store = Arc::new(LocalFsObjectStore::open(shared_dir.join("objects")).unwrap());
    cfg.metadata_store =
        open_metadata_store_from_url(&format!("sqlite://{}", db_path.display())).unwrap();
    KetServerHandle::start(cfg).unwrap()
}

fn open_sse_bearer(
    base_url: &str,
    org: &str,
    repo: &str,
    token: &str,
    last_event_id: Option<&str>,
    since: Option<&str>,
    read_timeout: Duration,
) -> BufReader<TcpStream> {
    let host_port = base_url.strip_prefix("http://").unwrap();
    let path = match since {
        Some(q) => format!("/v1/repos/{org}/{repo}/events?since={q}"),
        None => format!("/v1/repos/{org}/{repo}/events"),
    };
    let mut stream = TcpStream::connect(host_port).unwrap();
    stream.set_read_timeout(Some(read_timeout)).unwrap();
    let last_id_hdr = match last_event_id {
        Some(id) => format!("Last-Event-ID: {id}\r\n"),
        None => String::new(),
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\nAuthorization: Bearer {token}\r\n{last_id_hdr}Accept: text/event-stream\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).unwrap();
    assert!(
        status_line.contains("200"),
        "expected HTTP 200 SSE response, got: {status_line}"
    );
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).unwrap();
        assert!(n > 0);
        if line == "\r\n" {
            break;
        }
    }
    reader
}

#[allow(clippy::too_many_arguments)]
fn open_sse_cert(
    base_url: &str,
    org: &str,
    repo: &str,
    cert: &ShortLivedCert,
    key: &ActorKeyPair,
    nonce: &str,
    last_event_id: Option<&str>,
    read_timeout: Duration,
) -> BufReader<TcpStream> {
    let host_port = base_url.strip_prefix("http://").unwrap();
    let path = format!("/v1/repos/{org}/{repo}/events");
    let ts = unix_now();
    let sig = sign_cert_pop_request(key, cert, "GET", &path, b"", ts, nonce).unwrap();
    let cert_b64 = B64.encode(serde_json::to_vec(cert).unwrap());
    let mut stream = TcpStream::connect(host_port).unwrap();
    stream.set_read_timeout(Some(read_timeout)).unwrap();
    let last_id_hdr = match last_event_id {
        Some(id) => format!("Last-Event-ID: {id}\r\n"),
        None => String::new(),
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\nX-Ket-Cert: {cert_b64}\r\nX-Ket-Cert-Timestamp: {ts}\r\nX-Ket-Cert-Nonce: {nonce}\r\nX-Ket-Cert-Signature: {sig}\r\n{last_id_hdr}Accept: text/event-stream\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).unwrap();
    assert!(
        status_line.contains("200"),
        "expected HTTP 200 SSE response, got: {status_line}"
    );
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).unwrap();
        assert!(n > 0);
        if line == "\r\n" {
            break;
        }
    }
    reader
}

fn read_sse_frame(reader: &mut BufReader<TcpStream>) -> Option<(Option<u64>, String, KetEvent)> {
    let mut id = None;
    let mut event_name = String::new();
    let mut data_lines = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return None,
            Ok(_) => {
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    if !data_lines.is_empty() {
                        let raw = data_lines.join("\n");
                        let ev: KetEvent = serde_json::from_str(&raw).unwrap();
                        return Some((id, event_name, ev));
                    }
                } else if let Some(v) = trimmed.strip_prefix("id:") {
                    id = v.trim().parse::<u64>().ok();
                } else if let Some(v) = trimmed.strip_prefix("event:") {
                    event_name = v.trim().to_string();
                } else if let Some(v) = trimmed.strip_prefix("data:") {
                    data_lines.push(v.strip_prefix(' ').unwrap_or(v).to_string());
                }
            }
        }
    }
}

fn read_until_event(
    reader: &mut BufReader<TcpStream>,
    wanted_type: &str,
) -> (Option<u64>, KetEvent) {
    let mut seen = Vec::new();
    for _ in 0..32 {
        let Some((id, name, ev)) = read_sse_frame(reader) else {
            panic!("SSE stream ended before '{wanted_type}'; saw {seen:?}");
        };
        assert_eq!(name, ev.event_type);
        if name == wanted_type {
            return (id, ev);
        }
        seen.push((ev.seq, name));
    }
    panic!("did not observe '{wanted_type}'; saw {seen:?}");
}

fn wait_for_stream_close(reader: &mut BufReader<TcpStream>) -> Vec<KetEvent> {
    let mut seen = Vec::new();
    let mut line = String::new();
    let mut data_lines = Vec::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => return seen,
            Ok(_) => {
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    if !data_lines.is_empty() {
                        let raw = data_lines.join("\n");
                        data_lines.clear();
                        if let Ok(ev) = serde_json::from_str::<KetEvent>(&raw) {
                            seen.push(ev);
                        }
                    }
                } else if let Some(v) = trimmed.strip_prefix("data:") {
                    data_lines.push(v.strip_prefix(' ').unwrap_or(v).to_string());
                }
            }
            Err(e) => panic!("expected clean EOF after revocation, got error: {e}; saw {seen:?}"),
        }
    }
}

fn sample_repo(org: &str, repo: &str) -> RepoRecord {
    serde_json::from_value(json!({
        "org": org,
        "repo": repo,
        "version": 0,
        "repoOverride": RepoCapabilityOverride::default(),
        "latestFrontier": "F0",
        "auditEntryCount": 0,
        "trackState": PersistedTrackState::default(),
        "createdAt": 1_700_000_000u64,
    }))
    .unwrap()
}

#[test]
fn atomic_outbox_rollback_publishes_nothing_across_all_backends() {
    let tmp = tempdir().unwrap();
    let stores: Vec<(&str, Arc<dyn MetadataStore>)> = vec![
        (
            "sqlite",
            Arc::new(StructuredSqlMetadataStore::new(
                SqliteSqlBackend::open(tmp.path().join("rollback.sqlite")).unwrap(),
            )),
        ),
        (
            "local_json",
            Arc::new(LocalJsonMetadataStore::open(tmp.path().join("json_meta")).unwrap()),
        ),
        (
            "in_memory",
            Arc::new(StructuredSqlMetadataStore::new(
                InMemorySqlBackend::default(),
            )),
        ),
    ];

    for (label, store) in stores {
        store
            .upsert_org(ket_server::OrgRecord {
                org_id: "acme".into(),
                display_name: "Acme".into(),
                version: 0,
                policy: OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full()),
                retention_policy: ket_server::RetentionQuotaPolicy::default(),
                created_at: 100,
            })
            .unwrap();
        assert!(store
            .create_repo_if_absent(sample_repo("acme", "svc"))
            .unwrap());

        let repo0 = store.get_repo("acme", "svc").unwrap().unwrap();
        let mut r1 = repo0.clone();
        r1.latest_frontier = Some("F1".into());
        let (committed_repo, committed_events) = store
            .compare_and_swap_repo_with_events(
                0,
                r1,
                vec![PendingRepoEvent::public(
                    "acme/svc",
                    event_types::PROPOSAL_CREATED,
                    Some("alice".into()),
                    None,
                    json!({"slug": "p1"}),
                )],
                OutboxRetention::default(),
            )
            .unwrap();
        assert_eq!(committed_repo.version, 1, "{label}");
        assert_eq!(committed_events.len(), 1, "{label}");
        assert_eq!(committed_events[0].event.seq, 1, "{label}");

        let mut stale_cas = repo0.clone();
        stale_cas.latest_frontier = Some("F_STALE".into());
        let err = store
            .compare_and_swap_repo_with_events(
                0,
                stale_cas,
                vec![PendingRepoEvent::public(
                    "acme/svc",
                    event_types::PROPOSAL_CREATED,
                    Some("mallory".into()),
                    None,
                    json!({"slug": "rolled-back"}),
                )],
                OutboxRetention::default(),
            )
            .unwrap_err();
        assert!(matches!(err, StorageError::Conflict(_)), "{label}: {err}");

        let sync_err = store
            .commit_sync_atomic_with_events(
                SyncCommit {
                    expected_version: 0,
                    expected_head_manifest: None,
                    updated_repo: repo0,
                    new_audit_entries: vec![],
                },
                vec![PendingRepoEvent::public(
                    "acme/svc",
                    event_types::FRONTIER_ADVANCED,
                    Some("mallory".into()),
                    None,
                    json!({"frontier": "F_ROLLED_BACK"}),
                )],
                OutboxRetention::default(),
            )
            .unwrap_err();
        assert!(
            matches!(sync_err, StorageError::Conflict(_)),
            "{label}: {sync_err}"
        );

        let (revoked, rev_events) = store
            .revoke_tenant_token_with_events(
                "acme",
                "svc",
                "nonexistent-token",
                unix_now(),
                vec![PendingRepoEvent::public(
                    "acme/svc",
                    event_types::SECURITY_ACCESS_CHANGED,
                    Some("admin".into()),
                    None,
                    json!({"action": "token_revoked"}),
                )],
                OutboxRetention::default(),
            )
            .unwrap();
        assert!(!revoked, "{label}");
        assert!(rev_events.is_empty(), "{label}");

        let snapshot = ket_server::TenantTokenRecord {
            token_sha256: "a".repeat(64),
            token_id: "token1".into(),
            org: "acme".into(),
            repo: "svc".into(),
            actor_id: "alice".into(),
            can_write: true,
            can_manage_policy: false,
            created_at: 1,
            expires_at: None,
            revoked: false,
            revoked_at: None,
        };
        store.register_tenant_token(snapshot.clone()).unwrap();
        assert!(store.revoke_tenant_token("acme", "svc", "token1", 2).unwrap());
        let stale = store.revoke_tenant_token_if_current(
            "acme",
            "svc",
            "token1",
            Some(&snapshot),
            3,
            vec![PendingRepoEvent::public(
                "acme/svc",
                event_types::SECURITY_ACCESS_CHANGED,
                Some("admin".into()),
                None,
                json!({"action": "token_revoked"}),
            )],
            OutboxRetention::default(),
        );
        assert!(matches!(stale, Err(StorageError::Conflict(_))), "{label}");
        let current = store.find_tenant_token(&snapshot.token_sha256).unwrap().unwrap();
        assert_eq!(current.revoked_at, Some(2), "{label}");

        let (window, events) = store.read_repo_events_after("acme", "svc", 0, 64).unwrap();
        assert_eq!(window.latest_seq, 1, "{label}");
        assert_eq!(events.len(), 1, "{label}");
        assert_eq!(events[0].event.payload["slug"], "p1", "{label}");

        let mut r2 = committed_repo;
        r2.latest_frontier = Some("F2".into());
        let (_, next_events) = store
            .compare_and_swap_repo_with_events(
                1,
                r2,
                vec![PendingRepoEvent::public(
                    "acme/svc",
                    event_types::PROPOSAL_APPROVED,
                    Some("bob".into()),
                    None,
                    json!({"slug": "p1"}),
                )],
                OutboxRetention::default(),
            )
            .unwrap();
        assert_eq!(
            next_events[0].event.seq, 2,
            "{label}: rolled-back attempts must not create sequence gaps"
        );
    }
}

#[test]
fn concurrent_writers_and_cas_retries_preserve_strict_gapless_ordering() {
    let tmp = tempdir().unwrap();
    let db_path = tmp.path().join("concurrent.sqlite");
    let store_a = Arc::new(StructuredSqlMetadataStore::new(
        SqliteSqlBackend::open(&db_path).unwrap(),
    ));
    let store_b = Arc::new(StructuredSqlMetadataStore::new(
        SqliteSqlBackend::open(&db_path).unwrap(),
    ));

    store_a
        .upsert_org(ket_server::OrgRecord {
            org_id: "acme".into(),
            display_name: "Acme".into(),
            version: 0,
            policy: OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full()),
            retention_policy: ket_server::RetentionQuotaPolicy::default(),
            created_at: 100,
        })
        .unwrap();
    assert!(store_a
        .create_repo_if_absent(sample_repo("acme", "race"))
        .unwrap());

    let workers = 6usize;
    let commits_per_worker = 5usize;
    let total_expected = workers * commits_per_worker;

    thread::scope(|scope| {
        for worker_idx in 0..workers {
            let store = if worker_idx % 2 == 0 {
                Arc::clone(&store_a)
            } else {
                Arc::clone(&store_b)
            };
            scope.spawn(move || {
                for step in 0..commits_per_worker {
                    loop {
                        let mut repo = store.get_repo("acme", "race").unwrap().unwrap();
                        let expected_version = repo.version;
                        repo.latest_frontier = Some(format!("F_{worker_idx}_{step}"));
                        match store.compare_and_swap_repo_with_events(
                            expected_version,
                            repo,
                            vec![PendingRepoEvent::public(
                                "acme/race",
                                event_types::PROPOSAL_UPDATED,
                                Some(format!("worker-{worker_idx}")),
                                None,
                                json!({"worker": worker_idx, "step": step}),
                            )],
                            OutboxRetention::default(),
                        ) {
                            Ok((_, evs)) => {
                                assert_eq!(evs.len(), 1);
                                break;
                            }
                            Err(StorageError::Conflict(_)) => {
                                thread::yield_now();
                            }
                            Err(other) => panic!("unexpected storage error: {other}"),
                        }
                    }
                }
            });
        }
    });

    let final_repo = store_a.get_repo("acme", "race").unwrap().unwrap();
    assert_eq!(final_repo.version, total_expected as u64);

    let (window, events) = store_b
        .read_repo_events_after("acme", "race", 0, 128)
        .unwrap();
    assert_eq!(window.latest_seq, total_expected as u64);
    assert_eq!(window.earliest_available_seq, 1);
    assert_eq!(events.len(), total_expected);

    let mut seen_ids = std::collections::BTreeSet::new();
    for (idx, ev) in events.iter().enumerate() {
        assert_eq!(ev.event.seq, (idx + 1) as u64);
        assert!(
            seen_ids.insert(ev.event.event_id.clone()),
            "duplicate eventId detected"
        );
    }
}

#[test]
fn crash_after_commit_before_broadcast_process_restart_and_replica_switch() {
    let shared_dir = tempdir().unwrap();
    let db_path = shared_dir.path().join("meta.sqlite");
    let admin_token = "outbox-crash-admin";

    let mut replica_a = start_sqlite_replica(shared_dir.path(), &db_path, admin_token);
    let mut replica_b = start_sqlite_replica(shared_dir.path(), &db_path, admin_token);

    let mut org_cap = CapabilityPolicy::operator_full();
    org_cap.can_attest_verification = true;
    replica_a
        .manager
        .create_or_update_org(
            "acme",
            "Acme Corp",
            OrgCapabilityPolicy::new("acme", org_cap.clone()),
        )
        .unwrap();
    replica_a
        .manager
        .create_repo("acme", "app", RepoCapabilityOverride::default())
        .unwrap();

    let ws_dir = tempdir().unwrap();
    let root = ws_dir.path().join("project");
    let home = ws_dir.path().join("ket-home");
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join("lib.ts"),
        "export function greet(): string { return 'v0'; }\n",
    )
    .unwrap();
    let (_, _, alice_kp) = init_ket_workspace_in(&root, "alice", Some(&home)).unwrap();
    let bob_kp = ActorKeyPair::generate("bob").unwrap();

    replica_a
        .manager
        .enroll_repo_actor(
            "acme",
            "app",
            "alice",
            &alice_kp.public_key_b64,
            Some(org_cap.clone()),
        )
        .unwrap();
    replica_a
        .manager
        .enroll_repo_actor("acme", "app", "bob", &bob_kp.public_key_b64, Some(org_cap))
        .unwrap();
    let alice_tok = replica_a
        .manager
        .issue_tenant_token_with_options("acme", "app", "alice", true, true, 3600)
        .unwrap()
        .token;
    let verifier_tok = replica_a
        .manager
        .issue_tenant_token_with_options("acme", "app", "bob", true, true, 3600)
        .unwrap()
        .token;

    let mut ws = open_workspace(ws_dir.path());
    let repo_url_a = format!("{}/v1/repos/acme/app", replica_a.addr);
    let auth = RemoteAuth::bearer(&alice_tok);
    remote::push_url(&ws, &repo_url_a, Some(&auth)).unwrap();

    let mut sse_a = open_sse_bearer(
        &replica_a.addr,
        "acme",
        "app",
        &alice_tok,
        None,
        None,
        Duration::from_secs(3),
    );
    let (_, connected_ev) = read_until_event(&mut sse_a, event_types::STREAM_CONNECTED);
    let cursor_before_crash = connected_ev.seq;
    assert!(cursor_before_crash >= 1);
    drop(sse_a);

    let mut sse_b_live = open_sse_bearer(
        &replica_b.addr,
        "acme",
        "app",
        &alice_tok,
        Some(&cursor_before_crash.to_string()),
        None,
        Duration::from_secs(4),
    );

    let seq_before_ephemeral = replica_a
        .manager
        .metadata
        .read_repo_events_after("acme", "app", i64::MAX as u64, 1)
        .unwrap()
        .0
        .latest_seq;
    let verifier_caller = TenantCaller {
        actor_id: "bob".into(),
        org: "acme".into(),
        repo: "app".into(),
        can_write: true,
        can_manage_policy: true,
        is_admin: false,
        cert: None,
        cert_chain: vec![],
    };
    replica_a
        .manager
        .verifier_rpc(&verifier_caller, "register", &json!({}))
        .unwrap();
    replica_a
        .manager
        .verifier_rpc(&verifier_caller, "heartbeat", &json!({}))
        .unwrap();
    let seq_after_ephemeral = replica_a
        .manager
        .metadata
        .read_repo_events_after("acme", "app", i64::MAX as u64, 1)
        .unwrap()
        .0
        .latest_seq;
    assert_eq!(
        seq_before_ephemeral, seq_after_ephemeral,
        "ephemeral verifier register/heartbeat must not persist outbox events"
    );

    replica_a.manager.set_suppress_live_broadcast(true);
    let mut local_rx_a = replica_a.manager.subscribe_repo_events("acme", "app");

    let node = ws.repo.graph.get_node("fn_lib_greet").unwrap().clone();
    ws.land_ops_patch_with_signer(
        "alice",
        "Update greet to v1",
        ws.repo.frontier_id(),
        vec![],
        vec![GraphOp::MutateBody {
            node_id: node.id.clone(),
            new_body: "export function @{self}(): string { return 'v1'; }".into(),
            new_edges: node.edges,
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        Some(&alice_kp),
    )
    .unwrap();
    ws.persist_all().unwrap();
    remote::push_url(&ws, &repo_url_a, Some(&auth)).unwrap();

    let patch_id = ws.log.entries.last().unwrap().patch.id.clone();
    let alice_caller = TenantCaller {
        actor_id: "alice".into(),
        org: "acme".into(),
        repo: "app".into(),
        can_write: true,
        can_manage_policy: true,
        is_admin: false,
        cert: None,
        cert_chain: vec![],
    };
    let prop = replica_a
        .manager
        .create_proposal(
            &alice_caller,
            CreateProposalRequest {
                slug: "prop-crash".into(),
                author: "alice".into(),
                base_track: None,
                patch_ids: vec![patch_id],
            },
        )
        .unwrap();
    let ts = unix_now();
    let nonce = "approve-nonce-1".to_string();
    let payload = canonical_proposal_approval_payload(
        &hosted_workspace_id("acme", "app"),
        &prop.slug,
        &prop.base_track,
        &prop.base_frontier,
        &prop.patch_ids_digest(),
        "bob",
        None,
        &nonce,
        ts,
    )
    .unwrap();
    let sig = bob_kp.sign_bytes(&payload).unwrap();
    replica_a
        .manager
        .approve_proposal(
            &verifier_caller,
            &prop.slug,
            &ApproveProposalRequest {
                approver_id: "bob".into(),
                target_track: Some(prop.base_track.clone()),
                nonce,
                timestamp: ts,
                approver_signature: sig,
                approver_cert: None,
                approver_cert_chain: vec![],
            },
        )
        .unwrap();
    replica_a
        .manager
        .verifier_rpc(
            &verifier_caller,
            "configure",
            &json!({"tests": ket_lang::suites::TestPolicy::default()}),
        )
        .unwrap();
    replica_a
        .manager
        .update_repo_policy("acme", "app", RepoCapabilityOverride::default())
        .unwrap();

    assert!(
        local_rx_a.try_recv().is_err(),
        "suppressed broadcast simulates crash immediately after commit and before broadcast"
    );
    let metrics_before_crash = replica_a.manager.event_outbox_metrics();
    assert!(
        metrics_before_crash.pending_relay_events >= 5,
        "backlog metric must reflect committed-but-unrelayed events: {metrics_before_crash:?}"
    );

    replica_a.stop();

    let (b_f_id, b_frontier) = read_until_event(&mut sse_b_live, event_types::FRONTIER_ADVANCED);
    assert_eq!(b_f_id, Some(b_frontier.seq));
    let (_, b_prop_created) = read_until_event(&mut sse_b_live, event_types::PROPOSAL_CREATED);
    let (_, b_prop_approved) = read_until_event(&mut sse_b_live, event_types::PROPOSAL_APPROVED);
    let (_, b_verify_cfg) =
        read_until_event(&mut sse_b_live, event_types::ATTESTATION_POLICY_UPDATED);
    let (_, b_access) = read_until_event(&mut sse_b_live, event_types::SECURITY_ACCESS_CHANGED);
    assert!(b_frontier.seq < b_prop_created.seq);
    assert!(b_prop_created.seq < b_prop_approved.seq);
    assert!(b_prop_approved.seq < b_verify_cfg.seq);
    assert!(b_verify_cfg.seq < b_access.seq);
    assert_eq!(b_access.payload["action"], "repo_policy_updated");
    drop(sse_b_live);

    let mut restarted_a = start_sqlite_replica(shared_dir.path(), &db_path, admin_token);
    let mut replay_after_restart = open_sse_bearer(
        &restarted_a.addr,
        "acme",
        "app",
        &verifier_tok,
        Some(&cursor_before_crash.to_string()),
        None,
        Duration::from_secs(3),
    );
    let (_, r_frontier) =
        read_until_event(&mut replay_after_restart, event_types::FRONTIER_ADVANCED);
    let (_, r_prop_created) =
        read_until_event(&mut replay_after_restart, event_types::PROPOSAL_CREATED);
    let (_, r_prop_approved) =
        read_until_event(&mut replay_after_restart, event_types::PROPOSAL_APPROVED);
    let (_, r_verify_cfg) = read_until_event(
        &mut replay_after_restart,
        event_types::ATTESTATION_POLICY_UPDATED,
    );
    let (_, r_access) = read_until_event(
        &mut replay_after_restart,
        event_types::SECURITY_ACCESS_CHANGED,
    );

    assert_eq!(r_frontier.seq, b_frontier.seq);
    assert_eq!(r_frontier.event_id, b_frontier.event_id);
    assert_eq!(r_prop_created.event_id, b_prop_created.event_id);
    assert_eq!(r_prop_approved.event_id, b_prop_approved.event_id);
    assert_eq!(r_verify_cfg.event_id, b_verify_cfg.event_id);
    assert_eq!(r_access.event_id, b_access.event_id);
    drop(replay_after_restart);

    let mut metrics_resp = http_agent()
        .get(format!("{}/v1/metrics", restarted_a.addr))
        .header("Authorization", format!("Bearer {admin_token}"))
        .call()
        .unwrap();
    assert_eq!(metrics_resp.status().as_u16(), 200);
    let metrics_json: Value = metrics_resp.body_mut().read_json().unwrap();
    assert!(
        metrics_json["eventOutbox"]["retainedEvents"]
            .as_u64()
            .unwrap()
            >= 5
    );
    assert!(
        metrics_json["eventOutbox"]["replayedTotal"]
            .as_u64()
            .unwrap()
            >= 5
    );

    let mut prom_resp = http_agent()
        .get(format!("{}/v1/metrics?format=prometheus", restarted_a.addr))
        .header("Authorization", format!("Bearer {admin_token}"))
        .call()
        .unwrap();
    assert_eq!(prom_resp.status().as_u16(), 200);
    let prom_body = prom_resp.body_mut().read_to_string().unwrap();
    assert!(prom_body.contains("ket_event_outbox_retained_events"));
    assert!(prom_body.contains("ket_event_outbox_pending_relay_events"));
    assert!(prom_body.contains("ket_event_outbox_replayed_total"));

    restarted_a.stop();
    replica_b.stop();
}

#[test]
fn retention_expiry_and_reset_recover_via_authorized_snapshot_with_consistent_cursor() {
    let shared_dir = tempdir().unwrap();
    let db_path = shared_dir.path().join("retention.sqlite");
    let admin_token = "retention-admin";
    let mut server = start_sqlite_replica(shared_dir.path(), &db_path, admin_token);
    let base_url = server.addr.clone();

    server
        .manager
        .create_or_update_org(
            "acme",
            "Acme",
            OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full()),
        )
        .unwrap();
    server
        .manager
        .create_repo("acme", "ret", RepoCapabilityOverride::default())
        .unwrap();

    let ws_dir = tempdir().unwrap();
    let root = ws_dir.path().join("project");
    let home = ws_dir.path().join("ket-home");
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join("public_api.ts"),
        "export function pubFn(): number { return 1; }\n",
    )
    .unwrap();
    fs::write(
        root.join("secret_core.ts"),
        "export function secFn(): number { return 9999 + 314159; }\n",
    )
    .unwrap();
    let (_, _, alice_kp) = init_ket_workspace_in(&root, "alice", Some(&home)).unwrap();
    let limited_kp = ActorKeyPair::generate("limited-reader").unwrap();
    let mut ws = open_workspace(ws_dir.path());

    server
        .manager
        .enroll_repo_actor(
            "acme",
            "ret",
            "alice",
            &alice_kp.public_key_b64,
            Some(CapabilityPolicy::operator_full()),
        )
        .unwrap();
    server
        .manager
        .enroll_repo_actor(
            "acme",
            "ret",
            "limited-reader",
            &limited_kp.public_key_b64,
            Some(CapabilityPolicy {
                allowed_read_modules: vec!["public_api".into()],
                allowed_secret_scopes: vec![],
                can_manage_policy: false,
                ..CapabilityPolicy::operator_full()
            }),
        )
        .unwrap();
    let alice_tok = server
        .manager
        .issue_tenant_token_with_options("acme", "ret", "alice", true, true, 3600)
        .unwrap()
        .token;
    let limited_tok = server
        .manager
        .issue_tenant_token_with_options("acme", "ret", "limited-reader", false, false, 3600)
        .unwrap()
        .token;

    let repo_url = format!("{base_url}/v1/repos/acme/ret");
    let auth = RemoteAuth::bearer(&alice_tok);
    server.manager.set_event_replay_capacity(2);

    remote::push_url(&ws, &repo_url, Some(&auth)).unwrap();
    for version in 2..=4 {
        let node = ws
            .repo
            .graph
            .get_node("fn_public_api_pubFn")
            .unwrap()
            .clone();
        ws.land_ops_patch_with_signer(
            "alice",
            &format!("pub v{version}"),
            ws.repo.frontier_id(),
            vec![],
            vec![GraphOp::MutateBody {
                node_id: node.id,
                new_body: format!("export function @{{self}}(): number {{ return {version}; }}"),
                new_edges: node.edges,
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
            Some(&alice_kp),
        )
        .unwrap();
        ws.persist_all().unwrap();
        remote::push_url(&ws, &repo_url, Some(&auth)).unwrap();
    }

    let mut lagged = open_sse_bearer(
        &base_url,
        "acme",
        "ret",
        &limited_tok,
        Some("1"),
        None,
        Duration::from_secs(3),
    );
    let (_, reset_ev) = read_until_event(&mut lagged, event_types::STREAM_RESET);
    assert_eq!(reset_ev.payload["reason"], "cursor_evicted");
    let latest_at_reset = reset_ev.payload["latestSeq"].as_u64().unwrap();
    let earliest_at_reset = reset_ev.payload["earliestAvailableSeq"].as_u64().unwrap();
    assert_eq!(latest_at_reset - earliest_at_reset + 1, 2);
    drop(lagged);

    let mut snap_resp = http_agent()
        .get(format!("{repo_url}/sync/refs"))
        .header("Authorization", format!("Bearer {limited_tok}"))
        .call()
        .unwrap();
    assert_eq!(snap_resp.status().as_u16(), 200);
    let header_seq: u64 = snap_resp
        .headers()
        .get("x-ket-event-seq")
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let snap_wire = snap_resp.body_mut().read_to_string().unwrap();
    assert!(
        !snap_wire.contains("secFn") && !snap_wire.contains("9999 + 314159"),
        "reset snapshot must be read-filtered for limited-reader"
    );
    let snap: SyncRefsResponse = serde_json::from_str(&snap_wire).unwrap();
    let visible = snap.filtered_nodes.as_ref().expect("filtered snapshot nodes");
    assert!(visible.iter().any(|node| node.id == "fn_public_api_pubFn"));
    assert!(visible.iter().all(|node| node.module.as_str() != "secret_core"));
    assert_eq!(snap.filtered, Some(true));
    assert_eq!(snap.event_seq, Some(header_seq));
    assert_eq!(header_seq, latest_at_reset);

    let sec_node = ws
        .repo
        .graph
        .get_node("fn_secret_core_secFn")
        .unwrap()
        .clone();
    ws.land_ops_patch_with_signer(
        "alice",
        "secret update",
        ws.repo.frontier_id(),
        vec![],
        vec![GraphOp::MutateBody {
            node_id: sec_node.id,
            new_body: "export function @{self}(): number { return 8888; }".into(),
            new_edges: sec_node.edges,
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        Some(&alice_kp),
    )
    .unwrap();
    ws.persist_all().unwrap();
    remote::push_url(&ws, &repo_url, Some(&auth)).unwrap();

    let pub_node = ws
        .repo
        .graph
        .get_node("fn_public_api_pubFn")
        .unwrap()
        .clone();
    ws.land_ops_patch_with_signer(
        "alice",
        "pub v5",
        ws.repo.frontier_id(),
        vec![],
        vec![GraphOp::MutateBody {
            node_id: pub_node.id,
            new_body: "export function @{self}(): number { return 5; }".into(),
            new_edges: pub_node.edges,
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        Some(&alice_kp),
    )
    .unwrap();
    ws.persist_all().unwrap();
    remote::push_url(&ws, &repo_url, Some(&auth)).unwrap();

    let mut resumed = open_sse_bearer(
        &base_url,
        "acme",
        "ret",
        &limited_tok,
        Some(&header_seq.to_string()),
        None,
        Duration::from_secs(3),
    );
    let (_, after_snap_ev) = read_until_event(&mut resumed, event_types::FRONTIER_ADVANCED);
    assert_eq!(after_snap_ev.seq, header_seq + 2);
    drop(resumed);

    server.manager.set_event_retention_secs(Some(60));
    let pruned = server
        .manager
        .prune_repo_events("acme", "ret", Some(unix_now() + 120))
        .unwrap();
    assert_eq!(pruned, 2);

    let mut expired_replay = open_sse_bearer(
        &base_url,
        "acme",
        "ret",
        &limited_tok,
        Some(&header_seq.to_string()),
        None,
        Duration::from_secs(3),
    );
    let (_, age_reset) = read_until_event(&mut expired_replay, event_types::STREAM_RESET);
    assert_eq!(age_reset.payload["reason"], "cursor_evicted");
    assert_eq!(age_reset.payload["earliestAvailableSeq"], 0);
    assert_eq!(age_reset.payload["latestSeq"], after_snap_ev.seq);
    drop(expired_replay);

    let sub_at_latest = server.manager.subscribe_repo_events_with_cursor(
        "acme",
        "ret",
        SseCursor::Seq(after_snap_ev.seq),
        "F6".into(),
        &CapabilityPolicy::operator_full(),
    );
    assert!(
        sub_at_latest.initial.is_empty(),
        "cursor pinned at latest_seq after age expiry must not trigger reset"
    );

    server.stop();
}

#[test]
fn live_revocation_and_current_permissions_filter_live_and_replayed_histories_across_replicas() {
    let shared_dir = tempdir().unwrap();
    let db_path = shared_dir.path().join("perms.sqlite");
    let admin_token = "perms-admin";
    let mut replica_a = start_sqlite_replica(shared_dir.path(), &db_path, admin_token);
    let mut replica_b = start_sqlite_replica(shared_dir.path(), &db_path, admin_token);
    let ca_kp = KetServerConfig::local(shared_dir.path(), "127.0.0.1:0", admin_token)
        .unwrap()
        .ca_keys;

    replica_a
        .manager
        .create_or_update_org(
            "acme",
            "Acme",
            OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full()),
        )
        .unwrap();
    replica_a
        .manager
        .create_repo("acme", "sec", RepoCapabilityOverride::default())
        .unwrap();

    let ws_dir = tempdir().unwrap();
    let root = ws_dir.path().join("project");
    let home = ws_dir.path().join("ket-home");
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join("public_api.ts"),
        "export function pub(): number { return 1; }\n",
    )
    .unwrap();
    fs::write(
        root.join("restricted_mod.ts"),
        "export function restricted(): number { return 777; }\n",
    )
    .unwrap();
    let (_, _, alice_kp) = init_ket_workspace_in(&root, "alice", Some(&home)).unwrap();
    let alice_enc = ActorEncryptionKeyPair::generate_bound(&alice_kp).unwrap();
    let bob_kp = ActorKeyPair::generate("bob").unwrap();
    let carol_kp = ActorKeyPair::generate("carol").unwrap();

    let mut ws = open_workspace(ws_dir.path());
    ws.add_trusted_ca(&ca_kp);

    replica_a
        .manager
        .enroll_repo_actor(
            "acme",
            "sec",
            "alice",
            &alice_kp.public_key_b64,
            Some(CapabilityPolicy::operator_full()),
        )
        .unwrap();
    replica_a
        .manager
        .enroll_repo_actor(
            "acme",
            "sec",
            "bob",
            &bob_kp.public_key_b64,
            Some(CapabilityPolicy::operator_full()),
        )
        .unwrap();
    replica_a
        .manager
        .enroll_repo_actor(
            "acme",
            "sec",
            "carol",
            &carol_kp.public_key_b64,
            Some(CapabilityPolicy::operator_full()),
        )
        .unwrap();
    let alice_tok = replica_a
        .manager
        .issue_tenant_token_with_options("acme", "sec", "alice", true, true, 3600)
        .unwrap()
        .token;
    let bob_issued = replica_a
        .manager
        .issue_tenant_token_with_options("acme", "sec", "bob", false, false, 3600)
        .unwrap();
    let bob_tok = bob_issued.token;

    let now = unix_now();
    let carol_cert = sign_cert(
        &ca_kp,
        ShortLivedCert {
            cert_id: "cert-carol-stream".into(),
            actor_id: "carol".into(),
            issuer_id: ca_kp.actor_id.clone(),
            not_before: now - 10,
            not_after: now + 600,
            allowed_nodes: vec!["*".into()],
            subject_public_key_b64: carol_kp.public_key_b64.clone(),
            issuer_cert_id: None,
            scope: Some(CertScope {
                allowed_repos: vec!["acme/sec".into()],
                allowed_tracks: vec!["*".into()],
                allowed_modules: vec!["*".into()],
                allowed_read_modules: vec!["*".into()],
                allowed_secret_scopes: vec!["*".into()],
                can_sync_remote: true,
                ..CertScope::default()
            }),
            issuer_signature: None,
        },
    )
    .unwrap();

    let repo_url_a = format!("{}/v1/repos/acme/sec", replica_a.addr);
    let auth_a = RemoteAuth::bearer(&alice_tok);
    remote::push_url(&ws, &repo_url_a, Some(&auth_a)).unwrap();

    let stealth_node = SemanticNode {
        id: "fn_stealth_secret".into(),
        kind: NodeKind::Function,
        module: "restricted_mod".into(),
        name: "hiddenFn".into(),
        previous_names: vec![],
        language: "ts".into(),
        file_path: Some("restricted/hidden.ts".into()),
        directive: None,
        order_rank: None,
        leading_trivia: None,
        exported: true,
        is_default_export: false,
        contract: Contract {
            signature: "export function hiddenFn(): number".into(),
            behavior_tags: vec![],
            signature_spans: vec![],
        },
        body: "export function hiddenFn(): number { return 12345; }".into(),
        edges: vec![],
        external_imports: ket_core::SharedExternalImports::default(),
        symbol_spans: vec![],
        span_indexed: false,
        assumptions: vec![],
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
    };
    ws.add_confidential_node(
        "code/top-secret",
        &stealth_node,
        ConfidentialityMode::OpaqueScope,
        Some(&alice_kp),
        Some(&alice_enc),
    )
    .unwrap();
    ws.persist_all().unwrap();
    remote::push_url(&ws, &repo_url_a, Some(&auth_a)).unwrap();

    let pub_node = ws.repo.graph.get_node("fn_public_api_pub").unwrap().clone();
    ws.land_ops_patch_with_signer(
        "alice",
        "pub change",
        ws.repo.frontier_id(),
        vec![],
        vec![GraphOp::MutateBody {
            node_id: pub_node.id.clone(),
            new_body: "export function @{self}(): number { return 2; }".into(),
            new_edges: pub_node.edges,
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        Some(&alice_kp),
    )
    .unwrap();
    ws.persist_all().unwrap();
    remote::push_url(&ws, &repo_url_a, Some(&auth_a)).unwrap();

    let narrowed_bob = CapabilityPolicy {
        allowed_read_modules: vec!["public_api".into()],
        allowed_secret_scopes: vec![],
        can_manage_policy: false,
        ..CapabilityPolicy::operator_full()
    };
    replica_a
        .manager
        .enroll_repo_actor(
            "acme",
            "sec",
            "bob",
            &bob_kp.public_key_b64,
            Some(narrowed_bob.clone()),
        )
        .unwrap();

    let bob_replay = replica_b.manager.subscribe_repo_events_with_cursor(
        "acme",
        "sec",
        SseCursor::Seq(0),
        "F3".into(),
        &narrowed_bob,
    );
    assert!(
        bob_replay
            .initial
            .iter()
            .all(|ev| ev.opaque_scopes.is_empty() && !ev.event.event_type.starts_with("security.")),
        "replay must enforce Bob's CURRENT narrowed permissions and hide historical opaque/security events"
    );
    assert!(
        bob_replay
            .initial
            .iter()
            .any(|ev| ev.event.event_type == event_types::FRONTIER_ADVANCED
                && ev.touched_modules.contains("public_api")),
        "replay must still deliver permitted public events"
    );

    let mut bob_stream = open_sse_bearer(
        &replica_b.addr,
        "acme",
        "sec",
        &bob_tok,
        None,
        None,
        Duration::from_secs(3),
    );
    read_until_event(&mut bob_stream, event_types::STREAM_CONNECTED);

    let mut carol_stream = open_sse_cert(
        &replica_b.addr,
        "acme",
        "sec",
        &carol_cert,
        &carol_kp,
        "nonce-carol-live-1",
        None,
        Duration::from_secs(3),
    );
    read_until_event(&mut carol_stream, event_types::STREAM_CONNECTED);

    replica_a
        .manager
        .revoke_tenant_token("acme", "sec", &bob_issued.token_id)
        .unwrap();
    let bob_after_revoke = wait_for_stream_close(&mut bob_stream);
    assert!(
        bob_after_revoke.is_empty(),
        "revoked tenant token stream must close immediately without leaking post-revocation events: {bob_after_revoke:?}"
    );

    let revoke_resp = http_agent()
        .post(format!("{}/v1/ca/revoke", replica_a.addr))
        .header("Authorization", format!("Bearer {admin_token}"))
        .send_json(json!({
            "certId": carol_cert.cert_id,
            "actorId": "carol",
            "org": "acme",
            "reason": "compromised"
        }))
        .unwrap();
    assert_eq!(revoke_resp.status().as_u16(), 200);
    let carol_after_revoke = wait_for_stream_close(&mut carol_stream);
    assert!(
        carol_after_revoke.is_empty(),
        "revoked cert stream on Replica B must close immediately without leaking post-revocation events: {carol_after_revoke:?}"
    );

    replica_a.stop();
    replica_b.stop();
}

#[test]
fn slow_or_stalled_subscribers_never_block_writes_and_recover_from_outbox() {
    let tmp = tempdir().unwrap();
    let db_path = tmp.path().join("bounded.sqlite");
    let mut server = start_sqlite_replica(tmp.path(), &db_path, "bounded-admin");
    server.manager.set_event_replay_capacity(300);

    server
        .manager
        .create_or_update_org(
            "acme",
            "Acme",
            OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full()),
        )
        .unwrap();
    server
        .manager
        .create_repo("acme", "burst", RepoCapabilityOverride::default())
        .unwrap();
    let tok = server
        .manager
        .issue_tenant_token_with_options("acme", "burst", "watcher", false, true, 3600)
        .unwrap()
        .token;

    let mut stalled_http = open_sse_bearer(
        &server.addr,
        "acme",
        "burst",
        &tok,
        None,
        None,
        Duration::from_secs(3),
    );
    let (_, connected) = read_until_event(&mut stalled_http, event_types::STREAM_CONNECTED);
    let start_seq = connected.seq;

    let mut lagged_sub = server.manager.subscribe_repo_events_with_cursor(
        "acme",
        "burst",
        SseCursor::None,
        "F0".into(),
        &CapabilityPolicy::operator_full(),
    );

    let burst = 200usize;
    for i in 0..burst {
        let mut repo = server
            .manager
            .metadata
            .get_repo("acme", "burst")
            .unwrap()
            .unwrap();
        let expected_version = repo.version;
        repo.latest_frontier = Some(format!("F{i}"));
        let (_, committed) = server
            .manager
            .metadata
            .compare_and_swap_repo_with_events(
                expected_version,
                repo,
                vec![PendingRepoEvent::public(
                    "acme/burst",
                    event_types::PROPOSAL_UPDATED,
                    Some("writer".into()),
                    None,
                    json!({"index": i}),
                )],
                server.manager.outbox_retention(),
            )
            .unwrap();
        server.manager.relay_repo_events("acme", "burst").unwrap();
        assert_eq!(committed.len(), 1);
    }

    let lag_err = lagged_sub.rx.try_recv().unwrap_err();
    assert!(
        matches!(
            lag_err,
            tokio::sync::broadcast::error::TryRecvError::Lagged(_)
        ),
        "stalled receiver must lag rather than blocking writes: {lag_err:?}"
    );
    let policy = CapabilityPolicy::operator_full();
    let (page1, mut cursor, mut more) = lagged_sub
        .hub
        .recover_after_lag(lagged_sub.last_seq, &policy);
    assert!(
        more,
        "200-event recovery should paginate in bounded batches"
    );
    let mut lagged_seqs: Vec<u64> = page1.into_iter().map(|ev| ev.event.seq).collect();
    while more {
        let (page, next_cursor, next_more) = lagged_sub.hub.next_replay_page(
            cursor,
            &policy,
            ket_server::DEFAULT_OUTBOX_REPLAY_BATCH_SIZE,
            None,
        );
        lagged_seqs.extend(page.into_iter().map(|ev| ev.event.seq));
        cursor = next_cursor;
        more = next_more;
    }
    assert_eq!(lagged_seqs.len(), burst);
    assert_eq!(lagged_seqs[0], start_seq + 1);
    assert_eq!(*lagged_seqs.last().unwrap(), start_seq + burst as u64);

    let mut recovered = Vec::new();
    for _ in 0..burst {
        let Some((_, _, ev)) = read_sse_frame(&mut stalled_http) else {
            break;
        };
        if ev.event_type == event_types::PROPOSAL_UPDATED {
            recovered.push(ev.seq);
        }
    }
    assert_eq!(recovered.len(), burst);
    assert_eq!(recovered[0], start_seq + 1);
    assert_eq!(*recovered.last().unwrap(), start_seq + burst as u64);

    let metrics = server.manager.event_outbox_metrics();
    assert!(
        metrics.subscriber_lags_total >= 1 && metrics.replayed_total >= burst as u64,
        "stalled subscriber should trigger bounded outbox recovery: {metrics:?}"
    );
    drop(lagged_sub);
    drop(stalled_http);
    server.stop();
}

#[test]
fn json_to_sqlite_migration_preserves_outbox_history_and_monotonic_cursors() {
    let tmp = tempdir().unwrap();
    let json_store = LocalJsonMetadataStore::open(tmp.path().join("meta-json")).unwrap();
    json_store
        .upsert_org(ket_server::OrgRecord {
            org_id: "acme".into(),
            display_name: "Acme".into(),
            version: 0,
            policy: OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full()),
            retention_policy: ket_server::RetentionQuotaPolicy::default(),
            created_at: 100,
        })
        .unwrap();
    json_store
        .create_repo_if_absent(sample_repo("acme", "mig"))
        .unwrap();

    let mut committed_ids = Vec::new();
    for i in 0..3u64 {
        let mut repo = json_store.get_repo("acme", "mig").unwrap().unwrap();
        repo.latest_frontier = Some(format!("F{}", i + 1));
        let (_, evs) = json_store
            .compare_and_swap_repo_with_events(
                i,
                repo,
                vec![PendingRepoEvent::public(
                    "acme/mig",
                    event_types::PROPOSAL_CREATED,
                    Some("alice".into()),
                    None,
                    json!({"slug": format!("p-{i}")}),
                )],
                OutboxRetention::default(),
            )
            .unwrap();
        committed_ids.push(evs[0].event.event_id.clone());
    }

    let sqlite_store = StructuredSqlMetadataStore::new(
        SqliteSqlBackend::open(tmp.path().join("meta.sqlite")).unwrap(),
    );
    let report =
        migrate_json_dir_to_metadata_store(tmp.path().join("meta-json"), &sqlite_store).unwrap();
    assert_eq!(report.orgs, 1);
    assert_eq!(report.repos, 1);
    assert_eq!(report.event_outbox_entries, 3);

    let (window, migrated_events) = sqlite_store
        .read_repo_events_after("acme", "mig", 0, 16)
        .unwrap();
    assert_eq!(window.latest_seq, 3);
    assert_eq!(window.earliest_available_seq, 1);
    assert_eq!(migrated_events.len(), 3);
    for (idx, ev) in migrated_events.iter().enumerate() {
        assert_eq!(ev.event.seq, (idx + 1) as u64);
        assert_eq!(ev.event.event_id, committed_ids[idx]);
    }

    let mut repo = sqlite_store.get_repo("acme", "mig").unwrap().unwrap();
    repo.latest_frontier = Some("F4".into());
    let (_, next) = sqlite_store
        .compare_and_swap_repo_with_events(
            repo.version,
            repo,
            vec![PendingRepoEvent::public(
                "acme/mig",
                event_types::PROPOSAL_APPROVED,
                Some("bob".into()),
                None,
                json!({"slug": "p-2"}),
            )],
            OutboxRetention::default(),
        )
        .unwrap();
    assert_eq!(
        next[0].event.seq, 4,
        "migrated SQLite store must continue monotonic seq without resetting"
    );
}
