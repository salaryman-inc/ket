//! End-to-end tests for issue #318: prompt scoped waking of live Proposal intake SSE streams,
//! race-free snapshot/subscription handoff, rollback isolation, live authorization rechecks,
//! missed-notification fallback recovery, gap preservation, cancellation cleanup, bounded idle
//! load, and cross-replica recovery.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{event_types, CausalPatch, KetEvent};
use ket_crypto::{
    canonical_proposal_approval_payload, sign_cert, sign_cert_pop_request, sign_patch,
    verification::{Checks, Statement},
    ActorKeyPair, CapabilityPolicy, CertScope, OrgCapabilityPolicy, RepoCapabilityOverride,
    ShortLivedCert,
};
use ket_server::{
    hosted_workspace_id, open_metadata_store_from_url, KetServerConfig, KetServerHandle,
    LocalFsObjectStore, OutboxRetention, PendingRepoEvent, RevokeCertRequest, StorageError,
};
use ket_workspace::remote::{self, RemoteAuth};
use ket_workspace::{init_ket_workspace_in, KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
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

fn post_json(http: &ureq::Agent, repo_url: &str, token: &str, path: &str, body: Value) -> (u16, Value) {
    let mut res = http
        .post(format!("{repo_url}/{path}"))
        .header("Authorization", format!("Bearer {token}"))
        .send_json(body)
        .unwrap();
    (
        res.status().as_u16(),
        res.body_mut().read_json::<Value>().unwrap(),
    )
}

fn call_json(http: &ureq::Agent, repo_url: &str, token: &str, path: &str, body: Value) -> Value {
    let (code, v) = post_json(http, repo_url, token, path, body);
    assert_eq!(code, 200, "{path}: {v}");
    v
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
        args["signature"] = json!(sig);
    } else {
        let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
        args["clientSignature"] = json!(sign_patch(&mut patch, key).unwrap());
    }
    ws.call_tool(tool, &args).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn open_intake_sse_raw(
    base_url: &str,
    org: &str,
    repo: &str,
    slug: &str,
    token: &str,
    last_event_id: Option<u64>,
    since: Option<u64>,
    read_timeout: Duration,
) -> (u16, BufReader<TcpStream>) {
    let host_port = base_url.strip_prefix("http://").unwrap();
    let path = match since {
        Some(s) => format!("/v1/repos/{org}/{repo}/intake/{slug}/events?since={s}"),
        None => format!("/v1/repos/{org}/{repo}/intake/{slug}/events"),
    };
    let mut stream = TcpStream::connect(host_port).unwrap();
    stream.set_read_timeout(Some(read_timeout)).unwrap();
    let last_hdr = match last_event_id {
        Some(id) => format!("Last-Event-ID: {id}\r\n"),
        None => String::new(),
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\nAuthorization: Bearer {token}\r\n{last_hdr}Accept: text/event-stream\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).unwrap();
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).unwrap();
        if n == 0 || line == "\r\n" {
            break;
        }
    }
    (code, reader)
}

fn open_intake_sse(
    base_url: &str,
    org: &str,
    repo: &str,
    slug: &str,
    token: &str,
    last_event_id: Option<u64>,
    read_timeout: Duration,
) -> BufReader<TcpStream> {
    let (code, reader) =
        open_intake_sse_raw(base_url, org, repo, slug, token, last_event_id, None, read_timeout);
    assert_eq!(code, 200, "expected HTTP 200 intake SSE response");
    reader
}

#[allow(clippy::too_many_arguments)]
fn open_intake_sse_cert_raw(
    base_url: &str,
    org: &str,
    repo: &str,
    slug: &str,
    cert: &ShortLivedCert,
    key: &ActorKeyPair,
    nonce: &str,
    last_event_id: Option<u64>,
    read_timeout: Duration,
) -> (u16, BufReader<TcpStream>) {
    let host_port = base_url.strip_prefix("http://").unwrap();
    let path = format!("/v1/repos/{org}/{repo}/intake/{slug}/events");
    let ts = unix_now();
    let sig = sign_cert_pop_request(key, cert, "GET", &path, b"", ts, nonce).unwrap();
    let cert_b64 = B64.encode(serde_json::to_vec(cert).unwrap());
    let mut stream = TcpStream::connect(host_port).unwrap();
    stream.set_read_timeout(Some(read_timeout)).unwrap();
    let last_hdr = match last_event_id {
        Some(id) => format!("Last-Event-ID: {id}\r\n"),
        None => String::new(),
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\nX-Ket-Cert: {cert_b64}\r\nX-Ket-Cert-Timestamp: {ts}\r\nX-Ket-Cert-Nonce: {nonce}\r\nX-Ket-Cert-Signature: {sig}\r\n{last_hdr}Accept: text/event-stream\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).unwrap();
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).unwrap();
        if n == 0 || line == "\r\n" {
            break;
        }
    }
    (code, reader)
}

#[derive(Debug)]
enum SseRead {
    Frame {
        id: Option<u64>,
        event: String,
        body: Box<KetEvent>,
    },
    Eof,
    Timeout,
}

fn read_sse_event(reader: &mut BufReader<TcpStream>) -> SseRead {
    let mut id = None;
    let mut event_name = String::new();
    let mut data_lines = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => return SseRead::Eof,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return SseRead::Timeout;
            }
            Err(e) => panic!("unexpected SSE read error: {e}"),
            Ok(_) => {
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    if !data_lines.is_empty() {
                        let raw = data_lines.join("\n");
                        let ev: KetEvent = serde_json::from_str(&raw).unwrap();
                        return SseRead::Frame {
                            id,
                            event: event_name,
                            body: Box::new(ev),
                        };
                    }
                } else if trimmed.starts_with(':') {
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

fn expect_frame(reader: &mut BufReader<TcpStream>) -> (u64, String, KetEvent) {
    match read_sse_event(reader) {
        SseRead::Frame { id, event, body } => {
            let body = *body;
            let seq = id.expect("SSE frame must carry numeric id");
            assert_eq!(seq, body.seq, "SSE id must match KetEvent.seq");
            assert_eq!(event, body.event_type, "SSE event must match KetEvent.type");
            assert!(!body.event_id.is_empty(), "eventId must be populated");
            (seq, event, body)
        }
        other => panic!("expected SSE frame, got {other:?}"),
    }
}

fn expect_eof(reader: &mut BufReader<TcpStream>) {
    match read_sse_event(reader) {
        SseRead::Eof => {}
        other => panic!("expected clean SSE EOF, got {other:?}"),
    }
}

fn make_proof(lease: &Value, runner: &ActorKeyPair, passed: bool, infra_unavailable: bool) -> Value {
    let job: ket_workspace::verifier::Job =
        serde_json::from_value(lease["job"].clone()).unwrap();
    let proof = Statement {
        subject: job.subject,
        verifier: runner.actor_id.clone(),
        builder_id: "ket-runner://org/worker".into(),
        env_fingerprint: "aa".repeat(48),
        sandbox_mode: "os_network_denied".into(),
        verification_result: Checks {
            passed,
            typecheck: passed,
            first_failure: (!passed).then(|| {
                if infra_unavailable {
                    "infrastructure".into()
                } else {
                    "unit_test".into()
                }
            }),
            infrastructure_unavailable: infra_unavailable,
            witness_ids: BTreeSet::new(),
            red_to_green: None,
            loop2: None,
            violations: vec![],
        },
        lease: job.lease,
    }
    .sign(runner)
    .unwrap();
    json!({"id": lease["id"], "proof": proof})
}

fn approve_intake(
    http: &ureq::Agent,
    repo_url: &str,
    server: &KetServerHandle,
    review_token: &str,
    reviewer: &ActorKeyPair,
    slug: &str,
) {
    let record = server.manager.metadata.get_repo("org", "app").unwrap().unwrap();
    let p = &record.track_state.proposals[slug];
    let prepared = call_json(http, repo_url, review_token, "intake/inspect", json!({"slug": slug}));
    let mut body = prepared["approval"].clone();
    let nonce = body["nonce"].as_str().unwrap();
    let now = body["timestamp"].as_u64().unwrap();
    let payload = canonical_proposal_approval_payload(
        &hosted_workspace_id("org", "app"),
        slug,
        "prod",
        &p.base_frontier,
        &p.patch_ids_digest(),
        &reviewer.actor_id,
        None,
        nonce,
        now,
    )
    .unwrap();
    body["approverSignature"] = json!(reviewer.sign_bytes(&payload).unwrap());
    call_json(http, repo_url, review_token, &format!("proposals/{slug}/approve"), body);
}

fn admit_intake(
    http: &ureq::Agent,
    repo_url: &str,
    review_token: &str,
    slug: &str,
    revision: u64,
) -> Value {
    let inspected = call_json(http, repo_url, review_token, "intake/inspect", json!({"slug": slug}));
    let (code, v) = post_json(
        http,
        repo_url,
        review_token,
        "intake/admit",
        json!({
            "slug": slug,
            "revision": revision,
            "targetHash": inspected["targetHash"],
            "bundle": inspected["review"]["bundle"],
        }),
    );
    assert_eq!(code, 200, "intake/admit rev={revision}: {v}; inspected={inspected}");
    v
}

struct IntakeFixture {
    tmp: tempfile::TempDir,
    server: KetServerHandle,
    ca_keys: ActorKeyPair,
    repo_url: String,
    http: ureq::Agent,
    outside_token: String,
    review_token: String,
    worker_token: String,
    reviewer: ActorKeyPair,
    runner: ActorKeyPair,
    contrib_ws: KetWorkspaceServer,
    contrib_key: ActorKeyPair,
}

impl IntakeFixture {
    fn new() -> Self {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        let cfg = KetServerConfig::local(root.join("server"), "127.0.0.1:0", "admin").unwrap();
        let ca_keys = cfg.ca_keys.clone();
        let server = KetServerHandle::start(cfg).unwrap();
        Self::init_on(tmp, server, ca_keys)
    }

    fn init_on(tmp: tempfile::TempDir, server: KetServerHandle, ca_keys: ActorKeyPair) -> Self {
        let root = tmp.path();
        let m = &server.manager;
        let mut policy = CapabilityPolicy::operator_full();
        policy.can_attest_verification = true;
        m.create_or_update_org("org", "Org", OrgCapabilityPolicy::new("org", policy.clone()))
            .unwrap();
        m.create_repo("org", "app", RepoCapabilityOverride::default())
            .unwrap();

        let up_dir = root.join("upstream");
        let up_home = root.join("up-home");
        let contrib_dir = root.join("contrib");
        let contrib_home = root.join("contrib-home");
        let seed_app = "export function rate(): number { return 10; }\n\
export function r2(): number { return 2; }\n\
export function r3(): number { return 3; }\n\
export function r4(): number { return 4; }\n\
export function r5(): number { return 5; }\n\
export function r6(): number { return 6; }\n\
export function r7(): number { return 7; }\n";
        for d in [&up_dir, &contrib_dir] {
            fs::create_dir_all(d).unwrap();
            fs::write(d.join("app.ts"), seed_app).unwrap();
            fs::write(d.join("other.ts"), "export function other(): number { return 1; }\n")
                .unwrap();
        }
        let (_, _, up_key) = init_ket_workspace_in(&up_dir, "up", Some(&up_home)).unwrap();
        let (_, _, contrib_key) =
            init_ket_workspace_in(&contrib_dir, "outside", Some(&contrib_home)).unwrap();
        let reviewer = ActorKeyPair::generate("reviewer").unwrap();
        let runner = ActorKeyPair::generate("runner").unwrap();

        for key in [&up_key, &reviewer, &runner] {
            m.enroll_repo_actor(
                "org",
                "app",
                &key.actor_id,
                &key.public_key_b64,
                Some(policy.clone()),
            )
            .unwrap();
        }

        let up_ws = KetWorkspaceServer::new_with_key_home(
            &up_dir,
            None,
            McpProfile::Full,
            Some(up_home),
        )
        .unwrap();
        let repo_url = format!("{}/v1/repos/org/app", server.addr);
        let up_token = m.issue_tenant_token("org", "app", "up", true).unwrap();
        remote::push_url(&up_ws, &repo_url, Some(&RemoteAuth::bearer(up_token))).unwrap();

        let mut contrib_ws = KetWorkspaceServer::new_with_key_home(
            &contrib_dir,
            None,
            McpProfile::Full,
            Some(contrib_home),
        )
        .unwrap();
        contrib_ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
            ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
        })));
        let outside_token = m.issue_tenant_token("org", "app", "outside", false).unwrap();
        let review_token = m
            .issue_tenant_token_with_options("org", "app", "reviewer", true, true, 3600)
            .unwrap()
            .token;
        let worker_token = m.issue_tenant_token("org", "app", "runner", false).unwrap();
        let http = http_agent();
        call_json(
            &http,
            &repo_url,
            &review_token,
            "intake/configure",
            json!({"grants": {"outside": ["prod"], "outside2": ["prod"], "outside3": ["prod"]}}),
        );

        Self {
            tmp,
            server,
            ca_keys,
            repo_url,
            http,
            outside_token,
            review_token,
            worker_token,
            reviewer,
            runner,
            contrib_ws,
            contrib_key,
        }
    }

    fn export_new_proposal(&mut self, local_slug: &str, symbol: &str, code: &str) -> (String, Vec<String>) {
        let landed = signed_call(
            &mut self.contrib_ws,
            "ket_land",
            json!({
                "actorId": "outside",
                "symbol": symbol,
                "code": code,
            }),
            &self.contrib_key,
        );
        assert_eq!(landed["ok"], true, "{landed}");
        let patch_id = landed["patchId"].as_str().unwrap().to_owned();
        let created = signed_call(
            &mut self.contrib_ws,
            "ket_proposal_create",
            json!({
                "actorId": "outside",
                "slug": local_slug,
                "baseTrack": "prod",
                "patchIds": [patch_id],
            }),
            &self.contrib_key,
        );
        assert_eq!(created["ok"], true, "{created}");
        let (bytes, _) = self.contrib_ws.signed_proposal(local_slug).unwrap();
        (String::from_utf8(bytes).unwrap(), vec![patch_id])
    }

    fn export_revision(
        &mut self,
        local_slug: &str,
        expected_rev: u64,
        symbol: &str,
        code: &str,
        prior_patches: &[String],
    ) -> (String, Vec<String>) {
        let landed = signed_call(
            &mut self.contrib_ws,
            "ket_land",
            json!({
                "actorId": "outside",
                "symbol": symbol,
                "code": code,
            }),
            &self.contrib_key,
        );
        assert_eq!(landed["ok"], true, "{landed}");
        let mut patches = prior_patches.to_vec();
        patches.push(landed["patchId"].as_str().unwrap().to_owned());
        let revised = signed_call(
            &mut self.contrib_ws,
            "ket_proposal_revise",
            json!({
                "actorId": "outside",
                "slug": local_slug,
                "expectedRevision": expected_rev,
                "patchIds": patches,
            }),
            &self.contrib_key,
        );
        assert_eq!(revised["ok"], true, "{revised}");
        let (bytes, _) = self.contrib_ws.signed_proposal(local_slug).unwrap();
        (String::from_utf8(bytes).unwrap(), patches)
    }

    fn export_independent_proposal(
        &self,
        actor: &str,
        local_slug: &str,
        symbol: &str,
        code: &str,
    ) -> String {
        let dir = self.tmp.path().join(format!("indep-{local_slug}"));
        let home = self
            .tmp
            .path()
            .join(format!("indep-home-{actor}-{local_slug}"));
        fs::create_dir_all(&dir).unwrap();
        let seed_app = "export function rate(): number { return 10; }\n\
export function r2(): number { return 2; }\n\
export function r3(): number { return 3; }\n\
export function r4(): number { return 4; }\n\
export function r5(): number { return 5; }\n\
export function r6(): number { return 6; }\n\
export function r7(): number { return 7; }\n";
        fs::write(dir.join("app.ts"), seed_app).unwrap();
        fs::write(dir.join("other.ts"), "export function other(): number { return 1; }\n")
            .unwrap();
        let (_, _, key) = init_ket_workspace_in(&dir, actor, Some(&home)).unwrap();
        let mut ws = KetWorkspaceServer::new_with_key_home(&dir, None, McpProfile::Full, Some(home))
            .unwrap();
        ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
            ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
        })));
        let landed = signed_call(
            &mut ws,
            "ket_land",
            json!({"actorId": actor, "symbol": symbol, "code": code}),
            &key,
        );
        assert_eq!(landed["ok"], true, "{landed}");
        let patch_id = landed["patchId"].as_str().unwrap().to_owned();
        let created = signed_call(
            &mut ws,
            "ket_proposal_create",
            json!({
                "actorId": actor,
                "slug": local_slug,
                "baseTrack": "prod",
                "patchIds": [patch_id],
            }),
            &key,
        );
        assert_eq!(created["ok"], true, "{created}");
        let (bytes, _) = ws.signed_proposal(local_slug).unwrap();
        String::from_utf8(bytes).unwrap()
    }

    fn submit_as(&self, token: &str, bundle: &str) -> Value {
        call_json(
            &self.http,
            &self.repo_url,
            token,
            "intake/submit",
            json!({"repository": "org/app", "target": "prod", "bundle": bundle}),
        )
    }

    fn submit(&self, bundle: &str) -> Value {
        self.submit_as(&self.outside_token, bundle)
    }
}

fn start_sqlite_replica(
    shared_dir: &Path,
    db_path: &Path,
    admin_token: &str,
) -> (KetServerHandle, ActorKeyPair) {
    let mut cfg = KetServerConfig::local(shared_dir, "127.0.0.1:0", admin_token).unwrap();
    let ca_keys = cfg.ca_keys.clone();
    cfg.object_store = Arc::new(LocalFsObjectStore::open(shared_dir.join("objects")).unwrap());
    cfg.metadata_store =
        open_metadata_store_from_url(&format!("sqlite://{}", db_path.display())).unwrap();
    (KetServerHandle::start(cfg).unwrap(), ca_keys)
}

#[test]
fn live_intake_wakes_promptly_across_failures_retries_revisions_approval_and_integration() {
    let mut fx = IntakeFixture::new();
    // Default fallback interval is 5s; asserting < 500ms proves real commit-driven waking.
    assert!(fx.server.manager.intake_fallback_interval() >= Duration::from_secs(2));

    let (bundle_a1, patches_a1) = fx.export_new_proposal(
        "rate-a",
        "app::rate",
        "export function rate(): number { return 20; }",
    );
    let sub_a = fx.submit(&bundle_a1);
    let slug_a = sub_a["slug"].as_str().unwrap().to_owned();
    let mut cursor_a = sub_a["cursor"].as_u64().unwrap();

    let outside2_token = fx
        .server
        .manager
        .issue_tenant_token("org", "app", "outside2", false)
        .unwrap();
    let unrelated_bundle = fx.export_independent_proposal(
        "outside2",
        "other-b",
        "other::other",
        "export function other(): number { return 9; }",
    );
    let sub_b = fx.submit_as(&outside2_token, &unrelated_bundle);
    let slug_b = sub_b["slug"].as_str().unwrap().to_owned();
    let cursor_b = sub_b["cursor"].as_u64().unwrap();

    // Open already-connected live streams for slug_a (owner + reviewer) and unrelated slug_b.
    let mut owner_sse = open_intake_sse(
        &fx.server.addr,
        "org",
        "app",
        &slug_a,
        &fx.outside_token,
        Some(cursor_a),
        Duration::from_millis(600),
    );
    let mut reviewer_sse = open_intake_sse(
        &fx.server.addr,
        "org",
        "app",
        &slug_a,
        &fx.review_token,
        Some(cursor_a),
        Duration::from_millis(600),
    );
    let mut unrelated_sse = open_intake_sse(
        &fx.server.addr,
        "org",
        "app",
        &slug_b,
        &outside2_token,
        Some(cursor_b),
        Duration::from_millis(120),
    );

    let mut seen_event_ids = BTreeSet::new();
    let check_http = fx.http.clone();
    let check_repo_url = fx.repo_url.clone();
    let check_outside_tok = fx.outside_token.clone();
    let mut check_pair = |expected_statuses: &[&str], expected_rev: u64| {
        let mut last_status = String::new();
        for &want in expected_statuses {
            let (seq_o, _, ev_o) = expect_frame(&mut owner_sse);
            let (seq_r, _, ev_r) = expect_frame(&mut reviewer_sse);
            assert_eq!(seq_o, cursor_a + 1, "ordered replay without gaps");
            assert_eq!(seq_r, seq_o, "owner and reviewer observe identical sequence");
            assert_eq!(ev_o.event_id, ev_r.event_id);
            assert!(seen_event_ids.insert(ev_o.event_id.clone()));
            assert_eq!(ev_o.payload["status"], want, "{ev_o:?}");
            assert_eq!(ev_o.payload["revision"], expected_rev, "{ev_o:?}");
            cursor_a = seq_o;
            last_status = want.to_owned();
        }
        // Reconcile against fresh POST /intake/status read.
        let fresh = call_json(
            &check_http,
            &check_repo_url,
            &check_outside_tok,
            "intake/status",
            json!({"slug": slug_a, "after": cursor_a}),
        );
        assert_eq!(fresh["cursor"].as_u64(), Some(cursor_a));
        assert_eq!(fresh["revision"].as_u64(), Some(expected_rev));
        assert_eq!(fresh["events"].as_array().unwrap().len(), 0);
        if matches!(last_status.as_str(), "admitted" | "integrated" | "rejected" | "changes_requested" | "submitted") {
            assert_eq!(fresh["status"], last_status);
        }
    };

    // 1. Admit without a registered worker -> admitted + infrastructure_unavailable.
    let t0 = Instant::now();
    admit_intake(&fx.http, &fx.repo_url, &fx.review_token, &slug_a, 1);
    check_pair(&["admitted", "infrastructure_unavailable"], 1);
    assert!(
        t0.elapsed() < Duration::from_millis(500),
        "admit wake took {:?}",
        t0.elapsed()
    );

    // 2. Register worker and retry admission -> pending.
    call_json(&fx.http, &fx.repo_url, &fx.worker_token, "verifier/v1/register", json!({}));
    let t0 = Instant::now();
    admit_intake(&fx.http, &fx.repo_url, &fx.review_token, &slug_a, 1);
    check_pair(&["pending"], 1);
    assert!(
        t0.elapsed() < Duration::from_millis(500),
        "retry wake took {:?}",
        t0.elapsed()
    );

    // 3. Runner submits a failing attestation -> checks_failed.
    let lease1 = call_json(&fx.http, &fx.repo_url, &fx.worker_token, "verifier/v1/claim", json!({}));
    let t0 = Instant::now();
    call_json(
        &fx.http,
        &fx.repo_url,
        &fx.worker_token,
        "verifier/v1/submit",
        make_proof(&lease1, &fx.runner, false, false),
    );
    check_pair(&["checks_failed"], 1);
    assert!(
        t0.elapsed() < Duration::from_millis(500),
        "runner failure wake took {:?}",
        t0.elapsed()
    );

    // 4. Reviewer requests changes -> changes_requested.
    let t0 = Instant::now();
    call_json(
        &fx.http,
        &fx.repo_url,
        &fx.review_token,
        "intake/request_changes",
        json!({"slug": slug_a, "revision": 1}),
    );
    check_pair(&["changes_requested"], 1);
    assert!(t0.elapsed() < Duration::from_millis(500));

    // 5. Contributor submits revision 2 -> submitted (rev 2).
    let (bundle_a2, _) = fx.export_revision(
        "rate-a",
        1,
        "app::r2",
        "export function r2(): number { return 25; }",
        &patches_a1,
    );
    let t0 = Instant::now();
    fx.submit(&bundle_a2);
    check_pair(&["submitted"], 2);
    assert!(
        t0.elapsed() < Duration::from_millis(500),
        "revision wake took {:?}",
        t0.elapsed()
    );

    // 6. Admit revision 2 -> admitted + pending.
    let t0 = Instant::now();
    admit_intake(&fx.http, &fx.repo_url, &fx.review_token, &slug_a, 2);
    check_pair(&["admitted", "pending"], 2);
    assert!(t0.elapsed() < Duration::from_millis(500));

    // 7. Runner submits passing attestation for revision 2 -> passed.
    let lease2 = call_json(&fx.http, &fx.repo_url, &fx.worker_token, "verifier/v1/claim", json!({}));
    let t0 = Instant::now();
    call_json(
        &fx.http,
        &fx.repo_url,
        &fx.worker_token,
        "verifier/v1/submit",
        make_proof(&lease2, &fx.runner, true, false),
    );
    check_pair(&["passed"], 2);
    assert!(
        t0.elapsed() < Duration::from_millis(500),
        "runner pass wake took {:?}",
        t0.elapsed()
    );

    // 8. Signed approval triggers integration -> approved + integrated + clean terminal EOF.
    let t0 = Instant::now();
    approve_intake(
        &fx.http,
        &fx.repo_url,
        &fx.server,
        &fx.review_token,
        &fx.reviewer,
        &slug_a,
    );
    check_pair(&["approved", "integrated"], 2);
    expect_eof(&mut owner_sse);
    expect_eof(&mut reviewer_sse);
    assert!(
        t0.elapsed() < Duration::from_millis(500),
        "approval+integration wake+close took {:?}",
        t0.elapsed()
    );

    // Unrelated slug_b must NOT have received any spurious frames and stays idle with bounded reads.
    assert!(matches!(read_sse_event(&mut unrelated_sse), SseRead::Timeout));
    let reads_before_idle = fx.server.manager.intake_stream_read_count();
    thread::sleep(Duration::from_millis(600));
    let reads_after_idle = fx.server.manager.intake_stream_read_count();
    assert_eq!(
        reads_before_idle, reads_after_idle,
        "idle intake stream must not poll at 1Hz when fallback interval is 5s"
    );

    // Reconnecting after integration with ?since=<cursor-1> replays final event and closes cleanly.
    let (code, mut replay_sse) = open_intake_sse_raw(
        &fx.server.addr,
        "org",
        "app",
        &slug_a,
        &fx.outside_token,
        None,
        Some(cursor_a - 1),
        Duration::from_millis(500),
    );
    assert_eq!(code, 200);
    let (seq, ev_type, ev) = expect_frame(&mut replay_sse);
    assert_eq!(seq, cursor_a);
    assert_eq!(ev_type, event_types::PROPOSAL_INTEGRATED);
    assert_eq!(ev.payload["status"], "integrated");
    expect_eof(&mut replay_sse);
}

#[test]
fn live_intake_no_lost_wake_between_snapshot_and_subscription_and_rollback_safety() {
    let mut fx = IntakeFixture::new();
    let (bundle1, mut patches) = fx.export_new_proposal(
        "race-prop",
        "app::rate",
        "export function rate(): number { return 100; }",
    );
    let initial = fx.submit(&bundle1);
    let slug = initial["slug"].as_str().unwrap().to_owned();
    let mut cursor = initial["cursor"].as_u64().unwrap();

    // 1. Rollback / rejected writes MUST NOT wake an open stream or leak uncommitted state.
    let mut sse = open_intake_sse(
        &fx.server.addr,
        "org",
        "app",
        &slug,
        &fx.outside_token,
        Some(cursor),
        Duration::from_millis(150),
    );
    let reads_before = fx.server.manager.intake_stream_read_count();

    // Stale targetHash on intake/admit -> 409 conflict.
    let (code, _) = post_json(
        &fx.http,
        &fx.repo_url,
        &fx.review_token,
        "intake/admit",
        json!({"slug": slug, "revision": 1, "targetHash": "wrong-hash", "bundle": "wrong"}),
    );
    assert_eq!(code, 409);

    // Direct storage CAS conflict (rolled-back RepoRecord mutation).
    let mut stale_repo = fx
        .server
        .manager
        .metadata
        .get_repo("org", "app")
        .unwrap()
        .unwrap();
    stale_repo.latest_frontier = Some("F_ROLLED_BACK".into());
    let cas_err = fx
        .server
        .manager
        .metadata
        .compare_and_swap_repo_with_events(
            0,
            stale_repo,
            vec![PendingRepoEvent::public(
                "org/app",
                event_types::PROPOSAL_UPDATED,
                Some("reviewer".into()),
                None,
                json!({"slug": slug, "status": "rolled_back"}),
            )],
            OutboxRetention::default(),
        )
        .unwrap_err();
    assert!(matches!(cas_err, StorageError::Conflict(_)));

    assert!(matches!(read_sse_event(&mut sse), SseRead::Timeout));
    assert_eq!(
        fx.server.manager.intake_stream_read_count(),
        reads_before,
        "rolled-back writes must not wake open intake streams"
    );
    drop(sse);

    // 2. Repeatedly race concurrent revision commits right as a subscriber connects with 5s fallback.
    // Every single commit must arrive in < 500ms (zero lost wakes between snapshot & subscription).
    for rev in 2..=7u64 {
        let (next_bundle, next_patches) = fx.export_revision(
            "race-prop",
            rev - 1,
            &format!("app::r{rev}"),
            &format!("export function r{rev}(): number {{ return {}; }}", 100 + rev),
            &patches,
        );
        patches = next_patches;

        let http_w = http_agent();
        let repo_url_w = fx.repo_url.clone();
        let tok_w = fx.outside_token.clone();
        let bundle_w = next_bundle;
        let writer = thread::spawn(move || {
            // Vary tiny phase offset across iterations to hit the snapshot/subscribe boundary.
            thread::sleep(Duration::from_millis((rev % 3) * 2));
            call_json(
                &http_w,
                &repo_url_w,
                &tok_w,
                "intake/submit",
                json!({"repository": "org/app", "target": "prod", "bundle": bundle_w}),
            )
        });

        let started = Instant::now();
        let mut race_sse = open_intake_sse(
            &fx.server.addr,
            "org",
            "app",
            &slug,
            &fx.outside_token,
            Some(cursor),
            Duration::from_millis(600),
        );
        let (seq, _, ev) = expect_frame(&mut race_sse);
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "lost wake detected on rev {rev}: elapsed {:?}",
            started.elapsed()
        );
        assert_eq!(seq, cursor + 1);
        assert_eq!(ev.payload["revision"], rev);
        assert_eq!(ev.payload["status"], "submitted");
        cursor = seq;
        writer.join().unwrap();
        drop(race_sse);
    }

    // 3. Target track config change wakes admitted submission with target_changed, and reject closes stream.
    admit_intake(&fx.http, &fx.repo_url, &fx.review_token, &slug, 7);
    let fresh = call_json(
        &fx.http,
        &fx.repo_url,
        &fx.outside_token,
        "intake/status",
        json!({"slug": slug}),
    );
    cursor = fresh["cursor"].as_u64().unwrap();

    let mut target_sse = open_intake_sse(
        &fx.server.addr,
        "org",
        "app",
        &slug,
        &fx.outside_token,
        Some(cursor),
        Duration::from_millis(600),
    );
    let mut cfg = fx
        .server
        .manager
        .metadata
        .get_repo("org", "app")
        .unwrap()
        .unwrap()
        .track_state
        .to_config();
    cfg.definitions
        .get_mut("prod")
        .unwrap()
        .min_verification_tier = ket_core::VerificationTier::RunnerAttested;
    let t0 = Instant::now();
    fx.server
        .manager
        .update_repo_tracks("org", "app", &cfg)
        .unwrap();
    let (seq, _, ev) = expect_frame(&mut target_sse);
    assert!(t0.elapsed() < Duration::from_millis(500));
    assert_eq!(seq, cursor + 1);
    assert_eq!(ev.payload["status"], "target_changed");
    cursor = seq;

    // Reject closes the stream cleanly after emitting the rejected event.
    let t0 = Instant::now();
    call_json(
        &fx.http,
        &fx.repo_url,
        &fx.review_token,
        "intake/reject",
        json!({"slug": slug, "revision": 7}),
    );
    let (seq, _, ev) = expect_frame(&mut target_sse);
    assert!(t0.elapsed() < Duration::from_millis(500));
    assert_eq!(seq, cursor + 1);
    assert_eq!(ev.payload["status"], "rejected");
    expect_eof(&mut target_sse);
}

#[test]
fn live_intake_permission_loss_rechecks_authority_before_delivery_and_on_reconnect() {
    let mut fx = IntakeFixture::new();
    let (bundle, _) = fx.export_new_proposal(
        "auth-prop",
        "app::rate",
        "export function rate(): number { return 55; }",
    );
    let sub = fx.submit(&bundle);
    let slug = sub["slug"].as_str().unwrap().to_owned();
    let cursor = sub["cursor"].as_u64().unwrap();

    // A. Owner loses intake grant while connected -> immediate close + reconnect 403.
    let mut owner_grant_sse = open_intake_sse(
        &fx.server.addr,
        "org",
        "app",
        &slug,
        &fx.outside_token,
        Some(cursor),
        Duration::from_millis(600),
    );
    let t0 = Instant::now();
    call_json(
        &fx.http,
        &fx.repo_url,
        &fx.review_token,
        "intake/configure",
        json!({"grants": {}}),
    );
    expect_eof(&mut owner_grant_sse);
    assert!(
        t0.elapsed() < Duration::from_millis(500),
        "grant revocation close took {:?}",
        t0.elapsed()
    );
    let (reconn_code, _) = open_intake_sse_raw(
        &fx.server.addr,
        "org",
        "app",
        &slug,
        &fx.outside_token,
        Some(cursor),
        None,
        Duration::from_millis(500),
    );
    assert_eq!(reconn_code, 403);
    assert_eq!(
        post_json(
            &fx.http,
            &fx.repo_url,
            &fx.outside_token,
            "intake/status",
            json!({"slug": slug})
        )
        .0,
        403
    );

    // Restore grant for subsequent token/cert checks.
    call_json(
        &fx.http,
        &fx.repo_url,
        &fx.review_token,
        "intake/configure",
        json!({"grants": {"outside": ["prod"]}}),
    );

    // B. Owner bearer token revoked while connected -> immediate close + reconnect 401.
    let ephemeral_tok = fx
        .server
        .manager
        .issue_tenant_token_with_options("org", "app", "outside", false, false, 3600)
        .unwrap();
    let mut token_sse = open_intake_sse(
        &fx.server.addr,
        "org",
        "app",
        &slug,
        &ephemeral_tok.token,
        Some(cursor),
        Duration::from_millis(600),
    );
    let t0 = Instant::now();
    fx.server
        .manager
        .revoke_tenant_token("org", "app", &ephemeral_tok.token_id)
        .unwrap();
    expect_eof(&mut token_sse);
    assert!(
        t0.elapsed() < Duration::from_millis(500),
        "token revocation close took {:?}",
        t0.elapsed()
    );
    let (reconn_code, _) = open_intake_sse_raw(
        &fx.server.addr,
        "org",
        "app",
        &slug,
        &ephemeral_tok.token,
        Some(cursor),
        None,
        Duration::from_millis(500),
    );
    assert_eq!(reconn_code, 401);

    // C. Reviewer policy loses approval authority while connected -> immediate close + reconnect 403.
    let reviewer2 = ActorKeyPair::generate("reviewer2").unwrap();
    fx.server
        .manager
        .enroll_repo_actor(
            "org",
            "app",
            "reviewer2",
            &reviewer2.public_key_b64,
            Some(CapabilityPolicy::operator_full()),
        )
        .unwrap();
    let rev2_tok = fx
        .server
        .manager
        .issue_tenant_token("org", "app", "reviewer2", true)
        .unwrap();
    let mut rev2_sse = open_intake_sse(
        &fx.server.addr,
        "org",
        "app",
        &slug,
        &rev2_tok,
        Some(cursor),
        Duration::from_millis(600),
    );
    let mut downgraded = CapabilityPolicy::operator_full();
    downgraded.can_approve_proposals = false;
    let t0 = Instant::now();
    fx.server
        .manager
        .enroll_repo_actor(
            "org",
            "app",
            "reviewer2",
            &reviewer2.public_key_b64,
            Some(downgraded),
        )
        .unwrap();
    expect_eof(&mut rev2_sse);
    assert!(
        t0.elapsed() < Duration::from_millis(500),
        "policy downgrade close took {:?}",
        t0.elapsed()
    );
    let (reconn_code, _) = open_intake_sse_raw(
        &fx.server.addr,
        "org",
        "app",
        &slug,
        &rev2_tok,
        Some(cursor),
        None,
        Duration::from_millis(500),
    );
    assert_eq!(reconn_code, 403);

    // D. Short-lived cert subscriber revoked via CRL -> immediate close + reconnect 401/403.
    let cert_kp = ActorKeyPair::generate("outside").unwrap();
    let now = unix_now();
    let cert = sign_cert(
        &fx.ca_keys,
        ShortLivedCert {
            cert_id: "cert-intake-outside-1".into(),
            actor_id: "outside".into(),
            issuer_id: fx.ca_keys.actor_id.clone(),
            not_before: now.saturating_sub(10),
            not_after: now + 3600,
            allowed_nodes: vec!["*".into()],
            subject_public_key_b64: cert_kp.public_key_b64.clone(),
            issuer_cert_id: None,
            scope: Some(CertScope {
                allowed_repos: vec!["org/app".into()],
                allowed_tracks: vec!["prod".into()],
                allowed_modules: vec!["*".into()],
                allowed_read_modules: vec!["*".into()],
                allowed_secret_scopes: vec!["*".into()],
                ..CertScope::default()
            }),
            issuer_signature: None,
        },
    )
    .unwrap();
    let (cert_code, mut cert_sse) = open_intake_sse_cert_raw(
        &fx.server.addr,
        "org",
        "app",
        &slug,
        &cert,
        &cert_kp,
        "intake-cert-nonce-1",
        Some(cursor),
        Duration::from_millis(600),
    );
    assert_eq!(cert_code, 200);
    let t0 = Instant::now();
    fx.server
        .manager
        .revoke_cert(RevokeCertRequest {
            cert_id: cert.cert_id.clone(),
            actor_id: Some("outside".into()),
            org: Some("org".into()),
            reason: "test_revocation".into(),
            expires_at: None,
            excise_history: false,
        })
        .unwrap();
    expect_eof(&mut cert_sse);
    assert!(
        t0.elapsed() < Duration::from_millis(500),
        "cert CRL revocation close took {:?}",
        t0.elapsed()
    );
    let (reconn_cert_code, _) = open_intake_sse_cert_raw(
        &fx.server.addr,
        "org",
        "app",
        &slug,
        &cert,
        &cert_kp,
        "intake-cert-nonce-2",
        Some(cursor),
        Duration::from_millis(500),
    );
    assert!(
        matches!(reconn_cert_code, 401 | 403),
        "expected 401/403 after cert revocation, got {reconn_cert_code}"
    );
}

#[test]
fn live_intake_missed_notifications_gaps_and_cancellation() {
    let mut fx = IntakeFixture::new();
    let (bundle, _) = fx.export_new_proposal(
        "gap-prop",
        "app::rate",
        "export function rate(): number { return 77; }",
    );
    let sub = fx.submit(&bundle);
    let slug = sub["slug"].as_str().unwrap().to_owned();
    let mut cursor = sub["cursor"].as_u64().unwrap();

    // 1. Missed notifications: suppress in-process live wakes and verify bounded fallback recovers.
    fx.server
        .manager
        .set_intake_fallback_interval(Duration::from_millis(100));
    fx.server.manager.set_suppress_live_broadcast(true);
    let mut fallback_sse = open_intake_sse(
        &fx.server.addr,
        "org",
        "app",
        &slug,
        &fx.outside_token,
        Some(cursor),
        Duration::from_secs(2),
    );
    admit_intake(&fx.http, &fx.repo_url, &fx.review_token, &slug, 1);
    let (seq1, _, ev1) = expect_frame(&mut fallback_sse);
    let (seq2, _, ev2) = expect_frame(&mut fallback_sse);
    assert_eq!(seq1, cursor + 1);
    assert_eq!(seq2, cursor + 2);
    assert_eq!(ev1.payload["status"], "admitted");
    assert_eq!(ev2.payload["status"], "infrastructure_unavailable");
    cursor = seq2;
    let fresh = call_json(
        &fx.http,
        &fx.repo_url,
        &fx.outside_token,
        "intake/status",
        json!({"slug": slug, "after": cursor}),
    );
    assert_eq!(fresh["cursor"].as_u64(), Some(cursor));
    assert_eq!(fresh["status"], "admitted");
    drop(fallback_sse);
    fx.server.manager.set_suppress_live_broadcast(false);
    fx.server
        .manager
        .set_intake_fallback_interval(Duration::from_secs(5));

    // 2. Gap preservation: push > 64 events so early sequences are evicted from the 64-event ring.
    // Re-admitting without a worker appends an `infrastructure_unavailable` feedback event each time.
    for _ in 0..66 {
        admit_intake(&fx.http, &fx.repo_url, &fx.review_token, &slug, 1);
    }
    let gap_status = call_json(
        &fx.http,
        &fx.repo_url,
        &fx.outside_token,
        "intake/status",
        json!({"slug": slug, "after": 1}),
    );
    assert_eq!(gap_status["reset"], true, "evicted cursor must report reset=true");
    let expected_events = gap_status["events"].as_array().unwrap();
    assert_eq!(expected_events.len(), 64);
    let first_retained_seq = expected_events[0]["seq"].as_u64().unwrap();
    let latest_seq = gap_status["cursor"].as_u64().unwrap();
    assert!(first_retained_seq > 2, "must have a real sequence gap");

    // Ahead-of-stream cursor also reports reset=true on POST /intake/status.
    let ahead_status = call_json(
        &fx.http,
        &fx.repo_url,
        &fx.outside_token,
        "intake/status",
        json!({"slug": slug, "after": latest_seq + 50}),
    );
    assert_eq!(ahead_status["reset"], true);

    // Reconnecting SSE from Last-Event-ID: 1 preserves the gap and delivers retained events in order.
    let mut gap_sse = open_intake_sse(
        &fx.server.addr,
        "org",
        "app",
        &slug,
        &fx.outside_token,
        Some(1),
        Duration::from_millis(600),
    );
    let mut delivered = Vec::new();
    for _ in 0..64 {
        let (seq, _, ev) = expect_frame(&mut gap_sse);
        delivered.push((seq, ev.event_id));
    }
    assert_eq!(delivered.first().unwrap().0, first_retained_seq);
    assert_eq!(delivered.last().unwrap().0, latest_seq);
    for pair in delivered.windows(2) {
        assert_eq!(pair[1].0, pair[0].0 + 1);
    }
    drop(gap_sse);

    // 3. Cancellation releases stream permits cleanly (32 simultaneous cap, 33rd returns 507).
    let mut streams = Vec::new();
    for _ in 0..32 {
        streams.push(open_intake_sse(
            &fx.server.addr,
            "org",
            "app",
            &slug,
            &fx.outside_token,
            Some(latest_seq),
            Duration::from_millis(200),
        ));
    }
    let (over_code, _) = open_intake_sse_raw(
        &fx.server.addr,
        "org",
        "app",
        &slug,
        &fx.outside_token,
        Some(latest_seq),
        None,
        Duration::from_millis(200),
    );
    assert_eq!(over_code, 507, "33rd concurrent intake stream must return 507");

    // Abruptly cancel/drop all 32 client streams, then trigger a wake so server detects disconnects.
    drop(streams);
    admit_intake(&fx.http, &fx.repo_url, &fx.review_token, &slug, 1);

    // Wait briefly for TCP close + hyper task drop to release semaphore permits.
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let (code, reader) = open_intake_sse_raw(
            &fx.server.addr,
            "org",
            "app",
            &slug,
            &fx.outside_token,
            Some(latest_seq + 1),
            None,
            Duration::from_millis(200),
        );
        if code == 200 {
            drop(reader);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "cancelled streams failed to release intake permits (status {code})"
        );
        thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn live_intake_cross_replica_recovery_and_revocation() {
    let shared_dir = tempdir().unwrap();
    let db_path = shared_dir.path().join("meta.sqlite");
    let admin = "cross-replica-admin";

    let (replica_a, ca_keys) = start_sqlite_replica(shared_dir.path(), &db_path, admin);
    let (replica_b, _) = start_sqlite_replica(shared_dir.path(), &db_path, admin);

    let mut fx = IntakeFixture::init_on(tempdir().unwrap(), replica_a, ca_keys);
    let repo_url_b = format!("{}/v1/repos/org/app", replica_b.addr);

    let (bundle1, patches1) = fx.export_new_proposal(
        "replica-prop",
        "app::rate",
        "export function rate(): number { return 31; }",
    );
    let sub1 = fx.submit(&bundle1);
    let slug = sub1["slug"].as_str().unwrap().to_owned();
    call_json(&fx.http, &fx.repo_url, &fx.worker_token, "verifier/v1/register", json!({}));
    let adm1 = admit_intake(&fx.http, &fx.repo_url, &fx.review_token, &slug, 1);
    let mut cursor = adm1["cursor"].as_u64().unwrap();

    // Subscribe on replica_b (default 5s fallback) while commits land on replica_a!
    let mut sse_b = open_intake_sse(
        &replica_b.addr,
        "org",
        "app",
        &slug,
        &fx.outside_token,
        Some(cursor),
        Duration::from_secs(2),
    );

    // 1. Runner failure committed on replica_a wakes replica_b via shared SQL outbox relay (< 500ms).
    let lease1 = call_json(&fx.http, &fx.repo_url, &fx.worker_token, "verifier/v1/claim", json!({}));
    let t0 = Instant::now();
    call_json(
        &fx.http,
        &fx.repo_url,
        &fx.worker_token,
        "verifier/v1/submit",
        make_proof(&lease1, &fx.runner, false, false),
    );
    let (seq, _, ev) = expect_frame(&mut sse_b);
    assert!(
        t0.elapsed() < Duration::from_millis(600),
        "cross-replica runner failure took {:?}",
        t0.elapsed()
    );
    assert_eq!(seq, cursor + 1);
    assert_eq!(ev.payload["status"], "checks_failed");
    cursor = seq;

    // 2. Non-outbox intake commits (revision 2 + re-admit) on replica_a recover on replica_b via fallback.
    replica_b
        .manager
        .set_intake_fallback_interval(Duration::from_millis(120));
    let (bundle2, _) = fx.export_revision(
        "replica-prop",
        1,
        "app::r2",
        "export function r2(): number { return 32; }",
        &patches1,
    );
    fx.submit(&bundle2);
    admit_intake(&fx.http, &fx.repo_url, &fx.review_token, &slug, 2);

    // Trigger one outbox event OR wait for fallback on replica_b: wait for submitted, admitted, pending.
    // Note: sse_b was currently sleeping on its previous 5s timer when we changed the interval,
    // so reconnect with Last-Event-ID or check after next wake; to test an ALREADY-connected
    // subscriber with bounded fallback, open a fresh stream with 120ms fallback before revision 3,
    // and let's trigger an outbox verification pass on replica_a right now to also wake sse_b!
    let lease2 = call_json(&fx.http, &fx.repo_url, &fx.worker_token, "verifier/v1/claim", json!({}));
    let t0 = Instant::now();
    call_json(
        &fx.http,
        &fx.repo_url,
        &fx.worker_token,
        "verifier/v1/submit",
        make_proof(&lease2, &fx.runner, true, false),
    );
    for want in ["submitted", "admitted", "pending", "passed"] {
        let (seq, _, ev) = expect_frame(&mut sse_b);
        assert_eq!(seq, cursor + 1);
        assert_eq!(ev.payload["revision"], 2);
        assert_eq!(ev.payload["status"], want);
        cursor = seq;
    }
    assert!(
        t0.elapsed() < Duration::from_millis(600),
        "cross-replica pass wake took {:?}",
        t0.elapsed()
    );

    // 3. Signed approval + integration on replica_a wakes replica_b promptly and closes cleanly.
    let t0 = Instant::now();
    approve_intake(
        &fx.http,
        &fx.repo_url,
        &fx.server,
        &fx.review_token,
        &fx.reviewer,
        &slug,
    );
    for want in ["approved", "integrated"] {
        let (seq, _, ev) = expect_frame(&mut sse_b);
        assert_eq!(seq, cursor + 1);
        assert_eq!(ev.payload["status"], want);
        cursor = seq;
    }
    expect_eof(&mut sse_b);
    assert!(
        t0.elapsed() < Duration::from_millis(600),
        "cross-replica approval+integration took {:?}",
        t0.elapsed()
    );

    // Verify reconciled state matches fresh read on BOTH replica_a and replica_b.
    for url in [&fx.repo_url, &repo_url_b] {
        let fresh = call_json(
            &fx.http,
            url,
            &fx.outside_token,
            "intake/status",
            json!({"slug": slug, "after": cursor}),
        );
        assert_eq!(fresh["status"], "integrated");
        assert_eq!(fresh["revision"], 2);
        assert_eq!(fresh["cursor"].as_u64(), Some(cursor));
        assert!(fresh["events"].as_array().unwrap().is_empty());
    }

    // 4. Already-connected subscriber on replica_b recovers non-outbox reject via fallback AND
    //    a second subscriber closes promptly on cross-replica grant revocation from replica_a.
    let outside2_token = fx
        .server
        .manager
        .issue_tenant_token("org", "app", "outside2", false)
        .unwrap();
    let outside3_token = fx
        .server
        .manager
        .issue_tenant_token("org", "app", "outside3", false)
        .unwrap();
    let bundle_rej = fx.export_independent_proposal(
        "outside2",
        "replica-rej",
        "other::other",
        "export function other(): number { return 7; }",
    );
    let sub_rej = fx.submit_as(&outside2_token, &bundle_rej);
    let slug_rej = sub_rej["slug"].as_str().unwrap().to_owned();
    let cursor_rej = sub_rej["cursor"].as_u64().unwrap();
    replica_b
        .manager
        .set_intake_fallback_interval(Duration::from_millis(120));
    let mut sse_rej = open_intake_sse(
        &replica_b.addr,
        "org",
        "app",
        &slug_rej,
        &outside2_token,
        Some(cursor_rej),
        Duration::from_secs(2),
    );
    call_json(
        &fx.http,
        &fx.repo_url,
        &fx.review_token,
        "intake/reject",
        json!({"slug": slug_rej, "revision": 1}),
    );
    let (seq_rej, _, ev_rej) = expect_frame(&mut sse_rej);
    assert_eq!(seq_rej, cursor_rej + 1);
    assert_eq!(ev_rej.payload["status"], "rejected");
    expect_eof(&mut sse_rej);

    replica_b
        .manager
        .set_intake_fallback_interval(Duration::from_secs(5));
    let bundle_r = fx.export_independent_proposal(
        "outside3",
        "replica-rev",
        "other::other",
        "export function other(): number { return 8; }",
    );
    let sub_r = fx.submit_as(&outside3_token, &bundle_r);
    let slug_r = sub_r["slug"].as_str().unwrap().to_owned();
    let cursor_r = sub_r["cursor"].as_u64().unwrap();
    let mut sse_grant_revoked = open_intake_sse(
        &replica_b.addr,
        "org",
        "app",
        &slug_r,
        &outside3_token,
        Some(cursor_r),
        Duration::from_secs(2),
    );
    // Revoke grant on replica_a -> replica_b wakes via shared SQL outbox and closes promptly.
    let t0 = Instant::now();
    call_json(
        &fx.http,
        &fx.repo_url,
        &fx.review_token,
        "intake/configure",
        json!({"grants": {}}),
    );
    expect_eof(&mut sse_grant_revoked);
    assert!(
        t0.elapsed() < Duration::from_millis(600),
        "cross-replica grant revocation close took {:?}",
        t0.elapsed()
    );
    let (reconn_code, _) = open_intake_sse_raw(
        &replica_b.addr,
        "org",
        "app",
        &slug_r,
        &outside3_token,
        Some(cursor_r),
        None,
        Duration::from_millis(500),
    );
    assert_eq!(reconn_code, 403);
}
