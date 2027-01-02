//! End-to-end tests for #302: compact credential references (`certRef`),
//! cross-frontier digest-verified binding context deltas, cache isolation/eviction,
//! policy and signer-rotation invalidation, bounded retries, and lost-response
//! reconciliation with zero duplicate mutations.

use ket_agent::{
    AgentClient, AgentSigner, CertRenewalConfig, CertRenewalContext, CertRenewalError, CertRenewer,
    RenewedCredential,
};
use ket_core::{ConfidentialityEnvelope, ConfidentialityMode, EncryptedEnvValue};
use ket_crypto::{
    cert_digest_sha256, sign_cert, ActorKeyPair, CapabilityPolicy, CertScope, ShortLivedCert,
};
use ket_daemon::KetHttpDaemon;
use ket_workspace::{KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::fs;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn issue_cert_for(
    ca: &ActorKeyPair,
    actor_key: &ActorKeyPair,
    cert_id: &str,
    modules: Vec<String>,
    read_modules: Vec<String>,
    not_after: u64,
    track: &str,
) -> ShortLivedCert {
    sign_cert(
        ca,
        ShortLivedCert {
            cert_id: cert_id.to_owned(),
            actor_id: actor_key.actor_id.clone(),
            issuer_id: ca.actor_id.clone(),
            not_before: 0,
            not_after,
            subject_public_key_b64: actor_key.public_key_b64.clone(),
            allowed_nodes: vec!["*".into()],
            scope: Some(CertScope {
                allowed_modules: modules,
                allowed_read_modules: if read_modules.is_empty() {
                    vec!["*".into()]
                } else {
                    read_modules
                },
                allowed_tracks: vec![track.to_owned()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap()
}

fn parse_tool_json(rpc: &Value) -> Value {
    let text = rpc
        .pointer("/result/content/0/text")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("missing tool text in {rpc}"));
    serde_json::from_str(text).unwrap_or_else(|e| panic!("invalid tool JSON: {e}\n{text}"))
}

fn open_client(daemon: &KetHttpDaemon, signer: AgentSigner) -> AgentClient {
    let mut client = AgentClient::new(&daemon.addr, daemon.token(), signer, |_| {})
        .unwrap()
        .with_request_timeout(Duration::from_secs(20));
    let (init, _) = client
        .request_with_timings(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "test-302", "version": "1.0" }
            }
        }))
        .unwrap();
    assert_eq!(
        init["result"]["capabilities"]["experimental"]["ketCertRef"],
        true
    );
    assert_eq!(
        init["result"]["capabilities"]["experimental"]["ketReconcile"],
        true
    );
    let _ = client
        .request_with_timings(json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }))
        .unwrap();
    client
}

fn setup_py_workspace() -> (tempfile::TempDir, KetWorkspaceServer, ActorKeyPair, String) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("ws");
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join("billing.py"),
        "def base_rate() -> int:\n    return 10\n\ndef compute_total() -> int:\n    return base_rate() + 5\n",
    )
    .unwrap();
    fs::write(
        root.join("secret_ops.py"),
        "def vault_code() -> int:\n    return 42\n",
    )
    .unwrap();
    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Agent).unwrap();
    let ca = ActorKeyPair::generate("test-ca").unwrap();
    ws.add_trusted_ca(&ca);
    ws.persist_all().unwrap();
    let track = ws.default_landing_track();
    (dir, ws, ca, track)
}

#[test]
fn cert_ref_reduces_wire_bytes_and_recovers_after_cache_eviction_with_full_validation() {
    let (_dir, ws, ca, track) = setup_py_workspace();
    let shared = Arc::new(Mutex::new(ws));
    let mut daemon = KetHttpDaemon::start(Arc::clone(&shared), 0).unwrap();

    let key_a = ActorKeyPair::generate("agent-a").unwrap();
    let cert_a = issue_cert_for(
        &ca,
        &key_a,
        "cert-a-1",
        vec!["billing".into()],
        vec![],
        u64::MAX,
        &track,
    );
    let key_b = ActorKeyPair::generate("agent-b").unwrap();
    let cert_b = issue_cert_for(
        &ca,
        &key_b,
        "cert-b-1",
        vec!["billing".into()],
        vec![],
        u64::MAX,
        &track,
    );

    let mut client_a = open_client(&daemon, AgentSigner::new(key_a, cert_a).unwrap());
    let mut client_b = open_client(&daemon, AgentSigner::new(key_b, cert_b).unwrap());

    let (r1, t1) = client_a
        .request_with_timings(json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": { "name": "ket_read", "arguments": { "symbol": "billing::base_rate" } }
        }))
        .unwrap();
    assert_eq!(parse_tool_json(&r1)["ok"], true);
    assert!(
        t1.request_bytes > 10_000,
        "cold read should transmit full ML-DSA-87 cert: {t1:?}"
    );

    let (r2, t2) = client_a
        .request_with_timings(json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": { "name": "ket_read", "arguments": { "symbol": "billing::base_rate" } }
        }))
        .unwrap();
    assert_eq!(parse_tool_json(&r2)["ok"], true);
    assert!(
        t2.request_bytes + 8_000 < t1.request_bytes,
        "warm read with certRef should avoid resending full cert: cold={} warm={}",
        t1.request_bytes,
        t2.request_bytes
    );

    {
        let ws = shared.lock().unwrap();
        ws.set_verified_cert_cache_capacity(1);
    }

    let (rb, _) = client_b
        .request_with_timings(json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": { "name": "ket_read", "arguments": { "symbol": "billing::base_rate" } }
        }))
        .unwrap();
    assert_eq!(parse_tool_json(&rb)["ok"], true);

    let (r3, t3) = client_a
        .request_with_timings(json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": { "name": "ket_read", "arguments": { "symbol": "billing::base_rate" } }
        }))
        .unwrap();
    assert_eq!(parse_tool_json(&r3)["ok"], true);
    assert!(
        t3.round_trips >= 2,
        "evicted certRef must trigger bounded full-cert fallback: {t3:?}"
    );
    assert!(
        t3.request_bytes > 10_000,
        "fallback after eviction must resend full cert for complete ML-DSA-87 validation: {t3:?}"
    );

    {
        let ws = shared.lock().unwrap();
        ws.set_verified_cert_cache_capacity(16);
        ws.clear_verified_cert_cache();
    }

    let (land_resp, land_t) = client_a
        .request_with_timings(json!({
            "jsonrpc": "2.0",
            "id": 14,
            "method": "tools/call",
            "params": {
                "name": "ket_land",
                "arguments": {
                    "symbol": "billing::base_rate",
                    "code": "def base_rate() -> int:\n    return 11",
                    "intent": "eviction fallback land"
                }
            }
        }))
        .unwrap();
    let land_json = parse_tool_json(&land_resp);
    assert_eq!(land_json["status"], "collapsed", "{land_json}");
    assert!(
        land_t.round_trips >= 3,
        "evicted certRef on prepare must fall back to full cert and still land cleanly: {land_t:?}"
    );

    daemon.stop();
}

#[test]
fn cert_ref_rejects_cross_actor_tampered_expired_and_revoked_without_fallback() {
    let (_dir, mut ws, ca, track) = setup_py_workspace();
    let key_a = ActorKeyPair::generate("agent-a").unwrap();
    let cert_a = issue_cert_for(
        &ca,
        &key_a,
        "cert-a-sec",
        vec!["billing".into()],
        vec![],
        u64::MAX,
        &track,
    );
    let digest_a = cert_digest_sha256(&cert_a);

    let key_b = ActorKeyPair::generate("agent-b").unwrap();
    let cert_b = issue_cert_for(
        &ca,
        &key_b,
        "cert-b-sec",
        vec!["billing".into()],
        vec![],
        u64::MAX,
        &track,
    );

    let warm_ok = ws
        .call_tool(
            "ket_read",
            &json!({
                "symbol": "billing::base_rate",
                "actorId": "agent-a",
                "cert": cert_a,
            }),
        )
        .unwrap();
    assert_eq!(warm_ok["ok"], true, "{warm_ok}");

    let cross_actor = ws
        .call_tool(
            "ket_read",
            &json!({
                "symbol": "billing::base_rate",
                "actorId": "agent-b",
                "certRef": { "certId": "cert-a-sec", "certDigest": digest_a },
            }),
        )
        .unwrap();
    assert_eq!(cross_actor["ok"], false, "{cross_actor}");
    assert_eq!(cross_actor["status"], "security_rejected");
    assert_eq!(cross_actor["reason"], "cert_actor_mismatch");
    assert!(
        cross_actor["retryWithFullCert"].is_null(),
        "cross-actor certRef must not request fallback: {cross_actor}"
    );

    let tampered = ws
        .call_tool(
            "ket_read",
            &json!({
                "symbol": "billing::base_rate",
                "actorId": "agent-a",
                "certRef": { "certId": "cert-a-sec", "certDigest": "0".repeat(64) },
            }),
        )
        .unwrap();
    assert_eq!(tampered["ok"], false);
    assert_eq!(tampered["reason"], "cert_ref_unknown");

    ws.revoke_cert("cert-a-sec");
    let revoked = ws
        .call_tool(
            "ket_read",
            &json!({
                "symbol": "billing::base_rate",
                "actorId": "agent-a",
                "certRef": { "certId": "cert-a-sec", "certDigest": digest_a },
            }),
        )
        .unwrap();
    assert_eq!(revoked["ok"], false, "{revoked}");
    assert_eq!(revoked["status"], "security_rejected");
    assert!(
        revoked["retryWithFullCert"].is_null(),
        "revoked certRef must fail closed immediately without retryWithFullCert: {revoked}"
    );

    let expiring = issue_cert_for(
        &ca,
        &key_b,
        "cert-b-short",
        vec!["billing".into()],
        vec![],
        unix_now() + 2,
        &track,
    );
    let exp_digest = cert_digest_sha256(&expiring);
    let before_exp = ws
        .call_tool(
            "ket_read",
            &json!({
                "symbol": "billing::base_rate",
                "actorId": "agent-b",
                "cert": expiring,
            }),
        )
        .unwrap();
    assert_eq!(before_exp["ok"], true, "{before_exp}");

    std::thread::sleep(Duration::from_secs(3));
    let after_exp = ws
        .call_tool(
            "ket_read",
            &json!({
                "symbol": "billing::base_rate",
                "actorId": "agent-b",
                "certRef": { "certId": "cert-b-short", "certDigest": exp_digest },
            }),
        )
        .unwrap();
    assert_eq!(after_exp["ok"], false, "{after_exp}");
    assert_eq!(after_exp["status"], "security_rejected");
    assert!(
        after_exp["retryWithFullCert"].is_null(),
        "expired certRef must fail closed immediately without fallback: {after_exp}"
    );
    let _ = cert_b;
}

#[test]
fn binding_context_cross_frontier_delta_rejects_tampered_incomplete_and_recovers_on_eviction() {
    let (_dir, ws, ca, track) = setup_py_workspace();
    let shared = Arc::new(Mutex::new(ws));

    let key = ActorKeyPair::generate("agent-delta").unwrap();
    let cert = issue_cert_for(
        &ca,
        &key,
        "cert-delta",
        vec!["billing".into()],
        vec![],
        u64::MAX,
        &track,
    );
    let signer = AgentSigner::new(key, cert).unwrap();
    signer.enable_compact_protocol();

    let mut rpc_id = 1u64;
    let send_ws = |msg: &Value| -> Result<Value, String> {
        let tool = msg["params"]["name"].as_str().unwrap_or_default();
        let args = &msg["params"]["arguments"];
        let result = shared.lock().unwrap().call_tool(tool, args)?;
        Ok(json!({
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {
                "content": [{ "type": "text", "text": result.to_string() }]
            }
        }))
    };

    rpc_id += 1;
    let (r1, _) = signer
        .forward_with_timings(
            json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "method": "tools/call",
                "params": {
                    "name": "ket_land",
                    "arguments": {
                        "symbol": "billing::compute_total",
                        "code": "def compute_total() -> int:\n    return base_rate() + 6",
                        "intent": "cold edit 1"
                    }
                }
            }),
            &send_ws,
        )
        .unwrap();
    assert_eq!(parse_tool_json(&r1)["status"], "collapsed");

    let mut saw_omitted_stub = false;
    rpc_id += 1;
    let (r2, _) = signer
        .forward_with_timings(
            json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "method": "tools/call",
                "params": {
                    "name": "ket_land",
                    "arguments": {
                        "symbol": "billing::compute_total",
                        "code": "def compute_total() -> int:\n    return base_rate() + 7",
                        "intent": "warm cross-frontier delta edit 2"
                    }
                }
            }),
            |msg| {
                let resp = send_ws(msg)?;
                if msg["params"]["arguments"]["prepareOnly"] == true {
                    let payload = parse_tool_json(&resp);
                    if payload["bindingContext"]["omittedStubIds"]
                        .as_array()
                        .is_some_and(|arr| !arr.is_empty())
                    {
                        saw_omitted_stub = true;
                    }
                }
                Ok(resp)
            },
        )
        .unwrap();
    assert_eq!(parse_tool_json(&r2)["status"], "collapsed");
    assert!(
        saw_omitted_stub,
        "expected cross-frontier delta to omit unchanged base_rate stub by digest"
    );

    rpc_id += 1;
    let tampered_digest_err = signer
        .forward_with_timings(
            json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "method": "tools/call",
                "params": {
                    "name": "ket_land",
                    "arguments": {
                        "symbol": "billing::compute_total",
                        "code": "def compute_total() -> int:\n    return base_rate() + 8",
                        "intent": "tampered stub digest must fail closed"
                    }
                }
            }),
            |msg| {
                let mut resp = send_ws(msg)?;
                if msg["params"]["arguments"]["prepareOnly"] == true {
                    let mut payload = parse_tool_json(&resp);
                    if let Some(digests) =
                        payload["bindingContext"]["omittedStubDigests"].as_object_mut()
                    {
                        for v in digests.values_mut() {
                            *v = json!("deadbeefdeadbeefdeadbeefdeadbeef");
                        }
                    }
                    resp["result"]["content"][0]["text"] = json!(payload.to_string());
                }
                Ok(resp)
            },
        )
        .expect_err("substituted omittedStubDigests must fail closed before signing");
    assert!(
        tampered_digest_err.contains("digest mismatch")
            || tampered_digest_err.contains("Binding context"),
        "unexpected error: {tampered_digest_err}"
    );

    rpc_id += 1;
    let incomplete_err = signer
        .forward_with_timings(
            json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "method": "tools/call",
                "params": {
                    "name": "ket_land",
                    "arguments": {
                        "symbol": "billing::compute_total",
                        "code": "def compute_total() -> int:\n    return base_rate() + 9",
                        "intent": "incomplete omittedStubDigests must fail closed"
                    }
                }
            }),
            |msg| {
                let mut resp = send_ws(msg)?;
                if msg["params"]["arguments"]["prepareOnly"] == true {
                    let mut payload = parse_tool_json(&resp);
                    if let Some(bc) = payload["bindingContext"].as_object_mut() {
                        bc.remove("omittedStubDigests");
                    }
                    resp["result"]["content"][0]["text"] = json!(payload.to_string());
                }
                Ok(resp)
            },
        )
        .expect_err("incomplete binding context omitting digest must fail closed");
    assert!(
        incomplete_err.contains("digest") || incomplete_err.contains("Binding context"),
        "unexpected error: {incomplete_err}"
    );

    signer.clear_cache();
    let mut saw_full_after_eviction = false;
    rpc_id += 1;
    let (r3, _) = signer
        .forward_with_timings(
            json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "method": "tools/call",
                "params": {
                    "name": "ket_land",
                    "arguments": {
                        "symbol": "billing::compute_total",
                        "code": "def compute_total() -> int:\n    return base_rate() + 10",
                        "intent": "full fallback after cache eviction"
                    }
                }
            }),
            |msg| {
                let resp = send_ws(msg)?;
                if msg["params"]["arguments"]["prepareOnly"] == true {
                    let payload = parse_tool_json(&resp);
                    let stubs_len = payload["bindingContext"]["stubs"]
                        .as_array()
                        .map_or(0, Vec::len);
                    let omitted_len = payload["bindingContext"]["omittedStubIds"]
                        .as_array()
                        .map_or(0, Vec::len);
                    if stubs_len >= 1 && omitted_len == 0 {
                        saw_full_after_eviction = true;
                    }
                }
                Ok(resp)
            },
        )
        .unwrap();
    assert_eq!(parse_tool_json(&r3)["status"], "collapsed");
    assert!(
        saw_full_after_eviction,
        "after eviction, client must request and validate full binding context"
    );
}

#[test]
fn policy_narrowing_confidentiality_and_scope_isolation_invalidate_caches() {
    let (_dir, mut ws, ca, track) = setup_py_workspace();
    let secret_id = ws
        .repo
        .graph
        .find_by_module_and_name("secret_ops", "vault_code")
        .unwrap()
        .id
        .clone();
    if let Some(mut node) = ws.repo.graph.get_node(&secret_id).cloned() {
        node.confidentiality = Some(Box::new(ConfidentialityEnvelope {
            mode: ConfidentialityMode::OpaqueScope,
            scope_id: "vault-tier-1".into(),
            envelope: EncryptedEnvValue {
                version: 1,
                algorithm: ket_core::SECRET_ENVELOPE_ALGORITHM.into(),
                workspace_id: ws.workspace_id(),
                node_id: secret_id.clone(),
                patch_id: "p_0".into(),
                scope_id: "vault-tier-1".into(),
                dek_epoch: 1,
                contract_hash: "0".repeat(16),
                author: "operator".into(),
                nonce_b64: "AAAA".into(),
                ciphertext_b64: "BBBB".into(),
                envelope_sha512: "0".repeat(128),
                signature: None,
                updated_at_unix: 1,
            },
        }));
        ws.repo.graph.upsert_node(node);
    }

    let key_priv = ActorKeyPair::generate("priv-actor").unwrap();
    let priv_policy = CapabilityPolicy {
        allowed_secret_scopes: vec!["vault-tier-1".into()],
        ..CapabilityPolicy::default()
    };
    ws.register_public_key_agent("priv-actor", &key_priv.public_key_b64, priv_policy);

    let cert_priv = sign_cert(
        &ca,
        ShortLivedCert {
            cert_id: "cert-priv-1".into(),
            actor_id: "priv-actor".into(),
            issuer_id: ca.actor_id.clone(),
            not_before: 0,
            not_after: u64::MAX,
            subject_public_key_b64: key_priv.public_key_b64.clone(),
            allowed_nodes: vec!["*".into()],
            scope: Some(CertScope {
                allowed_modules: vec!["billing".into(), "secret_ops".into()],
                allowed_read_modules: vec!["billing".into(), "secret_ops".into()],
                allowed_secret_scopes: vec!["vault-tier-1".into()],
                allowed_tracks: vec![track.clone()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();
    let digest_priv = cert_digest_sha256(&cert_priv);

    let read_before = ws
        .call_tool(
            "ket_read",
            &json!({
                "symbol": "secret_ops::vault_code",
                "actorId": "priv-actor",
                "cert": cert_priv,
            }),
        )
        .unwrap();
    assert_eq!(read_before["ok"], true, "{read_before}");

    let narrowed = CapabilityPolicy {
        allowed_read_modules: vec!["billing".into()],
        allowed_secret_scopes: vec![],
        ..CapabilityPolicy::default()
    };
    ws.register_public_key_agent("priv-actor", &key_priv.public_key_b64, narrowed);

    let read_after_narrow_ref = ws
        .call_tool(
            "ket_read",
            &json!({
                "symbol": "secret_ops::vault_code",
                "actorId": "priv-actor",
                "certRef": { "certId": "cert-priv-1", "certDigest": digest_priv },
            }),
        )
        .unwrap();
    assert_eq!(
        read_after_narrow_ref["ok"], false,
        "narrowed policy must invalidate VerifiedCertCache key via authority_fingerprint: {read_after_narrow_ref}"
    );

    let read_after_narrow_full = ws
        .call_tool(
            "ket_read",
            &json!({
                "symbol": "secret_ops::vault_code",
                "actorId": "priv-actor",
                "cert": cert_priv,
            }),
        )
        .unwrap();
    assert_eq!(
        read_after_narrow_full["ok"], false,
        "narrowed policy must deny opaque secret_ops read even with full cert: {read_after_narrow_full}"
    );

    let key_unpriv = ActorKeyPair::generate("unpriv-actor").unwrap();
    let cert_unpriv = issue_cert_for(
        &ca,
        &key_unpriv,
        "cert-unpriv-1",
        vec!["billing".into()],
        vec!["billing".into()],
        u64::MAX,
        &track,
    );
    let unpriv_read = ws
        .call_tool(
            "ket_read",
            &json!({
                "symbol": "secret_ops::vault_code",
                "actorId": "unpriv-actor",
                "cert": cert_unpriv,
            }),
        )
        .unwrap();
    assert_eq!(unpriv_read["ok"], false, "{unpriv_read}");
}

#[derive(Debug)]
struct RotatingCaRenewer {
    ca: ActorKeyPair,
    actor_key: ActorKeyPair,
    track: String,
    seq: AtomicUsize,
}

impl CertRenewer for RotatingCaRenewer {
    fn renew(&self, _req: &CertRenewalContext) -> Result<RenewedCredential, CertRenewalError> {
        let n = self.seq.fetch_add(1, Ordering::SeqCst) + 2;
        let cert = issue_cert_for(
            &self.ca,
            &self.actor_key,
            &format!("cert-rot-{n}"),
            vec!["billing".into()],
            vec![],
            unix_now() + 600 + (n as u64) * 60,
            &self.track,
        );
        Ok(RenewedCredential {
            cert,
            chain: vec![],
            crl: None,
            ca_public_key: Some(self.ca.public_only()),
        })
    }
}

#[test]
fn signer_rotation_barrier_clears_caches_and_forces_fresh_validation() {
    let (_dir, ws, ca, track) = setup_py_workspace();
    let shared = Arc::new(Mutex::new(ws));
    let mut daemon = KetHttpDaemon::start(Arc::clone(&shared), 0).unwrap();

    let key = ActorKeyPair::generate("agent-rot").unwrap();
    let cert1 = issue_cert_for(
        &ca,
        &key,
        "cert-rot-1",
        vec!["billing".into()],
        vec![],
        unix_now() + 600,
        &track,
    );
    let renewer = Arc::new(RotatingCaRenewer {
        ca: ca.clone(),
        actor_key: key.clone(),
        track,
        seq: AtomicUsize::new(0),
    });
    let signer = AgentSigner::new(key, cert1).unwrap().with_cert_renewal(
        renewer,
        CertRenewalConfig::default()
            .with_trusted_ca(&ca.public_only())
            .with_max_jitter(Duration::ZERO),
    );
    let mut client = open_client(&daemon, signer);

    let (r1, t1) = client
        .request_with_timings(json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": { "name": "ket_read", "arguments": { "symbol": "billing::base_rate" } }
        }))
        .unwrap();
    assert_eq!(parse_tool_json(&r1)["ok"], true);
    assert!(t1.request_bytes > 10_000);

    let (r2, t2) = client
        .request_with_timings(json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": { "name": "ket_read", "arguments": { "symbol": "billing::base_rate" } }
        }))
        .unwrap();
    assert_eq!(parse_tool_json(&r2)["ok"], true);
    assert!(
        t2.request_bytes < 7_000,
        "warm read should use certRef: {t2:?}"
    );

    let rotated = client.signer().renew_now().unwrap();
    assert_eq!(rotated.cert_id, "cert-rot-2");
    assert_eq!(client.signer().renewal_count(), 1);

    let (r3, t3) = client
        .request_with_timings(json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "tools/call",
            "params": { "name": "ket_read", "arguments": { "symbol": "billing::base_rate" } }
        }))
        .unwrap();
    assert_eq!(parse_tool_json(&r3)["ok"], true);
    assert!(
        t3.request_bytes > 10_000,
        "post-rotation request must transmit full new cert after #301 rotation barrier: {t3:?}"
    );

    let (land_resp, _) = client
        .request_with_timings(json!({
            "jsonrpc": "2.0",
            "id": 23,
            "method": "tools/call",
            "params": {
                "name": "ket_land",
                "arguments": {
                    "symbol": "billing::base_rate",
                    "code": "def base_rate() -> int:\n    return 22",
                    "intent": "post-rotation land"
                }
            }
        }))
        .unwrap();
    assert_eq!(parse_tool_json(&land_resp)["status"], "collapsed");

    daemon.stop();
}

#[test]
fn conflicting_edits_bound_retries_and_create_superposition_cleanly() {
    let (_dir, ws, ca, track) = setup_py_workspace();
    let shared = Arc::new(Mutex::new(ws));

    let key = ActorKeyPair::generate("agent-retry").unwrap();
    let cert = issue_cert_for(
        &ca,
        &key,
        "cert-retry",
        vec!["billing".into()],
        vec![],
        u64::MAX,
        &track,
    );
    let signer = AgentSigner::new(key, cert).unwrap();
    signer.enable_compact_protocol();

    let submit_calls = AtomicUsize::new(0);
    let bounded_err = signer
        .forward_with_timings(
            json!({
                "jsonrpc": "2.0",
                "id": 30,
                "method": "tools/call",
                "params": {
                    "name": "ket_land",
                    "arguments": {
                        "symbol": "billing::base_rate",
                        "code": "def base_rate() -> int:\n    return 99",
                        "intent": "always stale race"
                    }
                }
            }),
            |msg| {
                let args = &msg["params"]["arguments"];
                if args["prepareOnly"] == true {
                    let res = shared.lock().unwrap().call_tool("ket_land", args)?;
                    return Ok(json!({
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": { "content": [{ "type": "text", "text": res.to_string() }] }
                    }));
                }
                submit_calls.fetch_add(1, Ordering::SeqCst);
                Ok(json!({
                    "jsonrpc": "2.0",
                    "id": msg["id"],
                    "result": {
                        "isError": true,
                        "content": [{
                            "type": "text",
                            "text": json!({
                                "ok": false,
                                "status": "security_rejected",
                                "reason": "stale frontier",
                                "retryPreparation": true
                            }).to_string()
                        }]
                    }
                }))
            },
        )
        .unwrap();
    assert_eq!(
        submit_calls.load(Ordering::SeqCst),
        3,
        "retries must be strictly bounded to MAX_EDIT_ATTEMPTS=3"
    );
    assert_eq!(parse_tool_json(&bounded_err.0)["ok"], false);

    let key_a = ActorKeyPair::generate("race-a").unwrap();
    let cert_a = issue_cert_for(
        &ca,
        &key_a,
        "cert-race-a",
        vec!["billing".into()],
        vec![],
        u64::MAX,
        &track,
    );
    let key_b = ActorKeyPair::generate("race-b").unwrap();
    let cert_b = issue_cert_for(
        &ca,
        &key_b,
        "cert-race-b",
        vec!["billing".into()],
        vec![],
        u64::MAX,
        &track,
    );
    let mut daemon = KetHttpDaemon::start(Arc::clone(&shared), 0).unwrap();
    let mut client_a = open_client(&daemon, AgentSigner::new(key_a, cert_a).unwrap());
    let mut client_b = open_client(&daemon, AgentSigner::new(key_b, cert_b).unwrap());

    let (ra, _) = client_a
        .request_with_timings(json!({
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {
                "name": "ket_land",
                "arguments": {
                    "symbol": "billing::base_rate",
                    "code": "def base_rate() -> int:\n    return 101",
                    "baseFrontier": "F0",
                    "intent": "writer A at F0"
                }
            }
        }))
        .unwrap();
    assert_eq!(parse_tool_json(&ra)["status"], "collapsed");

    let (rb, _) = client_b
        .request_with_timings(json!({
            "jsonrpc": "2.0",
            "id": 32,
            "method": "tools/call",
            "params": {
                "name": "ket_land",
                "arguments": {
                    "symbol": "billing::base_rate",
                    "code": "def base_rate() -> int:\n    return 202",
                    "baseFrontier": "F0",
                    "intent": "conflicting writer B at F0"
                }
            }
        }))
        .unwrap();
    assert_eq!(parse_tool_json(&rb)["status"], "superposition");

    daemon.stop();
}

#[test]
fn lost_submission_response_reconciles_without_duplicate_mutation_across_memory_log_and_failures() {
    let (_dir, ws, ca, track) = setup_py_workspace();
    let ws_root = ws.source_dir.clone();
    let shared = Arc::new(Mutex::new(ws));

    let key_a = ActorKeyPair::generate("agent-reconcile").unwrap();
    let cert_a = issue_cert_for(
        &ca,
        &key_a,
        "cert-rec-a",
        vec!["billing".into()],
        vec![],
        u64::MAX,
        &track,
    );
    let signer_a = AgentSigner::new(key_a, cert_a.clone()).unwrap();
    signer_a.enable_compact_protocol();

    let dropped_once = AtomicBool::new(false);
    let submit_forwards = AtomicUsize::new(0);
    let reconcile_forwards = AtomicUsize::new(0);

    let (resp_committed, timings_committed) = signer_a
        .forward_with_timings(
            json!({
                "jsonrpc": "2.0",
                "id": 100,
                "method": "tools/call",
                "params": {
                    "name": "ket_land",
                    "arguments": {
                        "symbol": "billing::base_rate",
                        "code": "def base_rate() -> int:\n    return 301",
                        "operationId": "op-commit-001",
                        "intent": "lost response after server commit"
                    }
                }
            }),
            |msg| {
                let args = &msg["params"]["arguments"];
                let is_prepare = args["prepareOnly"] == true;
                let is_reconcile = args["reconcileOnly"] == true;
                if is_reconcile {
                    reconcile_forwards.fetch_add(1, Ordering::SeqCst);
                } else if !is_prepare {
                    submit_forwards.fetch_add(1, Ordering::SeqCst);
                }
                let result = shared.lock().unwrap().call_tool("ket_land", args)?;
                if !is_prepare && !is_reconcile && !dropped_once.swap(true, Ordering::SeqCst) {
                    return Err("simulated connection reset after server commit".into());
                }
                Ok(json!({
                    "jsonrpc": "2.0",
                    "id": msg["id"],
                    "result": { "content": [{ "type": "text", "text": result.to_string() }] }
                }))
            },
        )
        .unwrap();
    let payload_committed = parse_tool_json(&resp_committed);
    assert_eq!(
        payload_committed["status"], "collapsed",
        "{payload_committed}"
    );
    assert_eq!(payload_committed["reconciled"], true, "{payload_committed}");
    assert_eq!(
        submit_forwards.load(Ordering::SeqCst),
        1,
        "must NOT resend after server committed"
    );
    assert!(
        (1..=2).contains(&reconcile_forwards.load(Ordering::SeqCst)),
        "bounded reconcileOnly calls (at most 1 certRef fallback)"
    );
    assert_eq!(timings_committed.reconciliations, 1);
    {
        let ws = shared.lock().unwrap();
        assert_eq!(ws.log.entries.len(), 1, "zero duplicate mutation in log");
        assert_eq!(ws.repo.frontier_id(), "F1");
    }

    let dropped_restart = AtomicBool::new(false);
    let mut saw_authoritative_log = false;
    let (resp_durable, _) = signer_a
        .forward_with_timings(
            json!({
                "jsonrpc": "2.0",
                "id": 101,
                "method": "tools/call",
                "params": {
                    "name": "ket_land",
                    "arguments": {
                        "symbol": "billing::base_rate",
                        "code": "def base_rate() -> int:\n    return 302",
                        "intent": "lost response across daemon restart"
                    }
                }
            }),
            |msg| {
                let args = &msg["params"]["arguments"];
                let is_prepare = args["prepareOnly"] == true;
                let is_reconcile = args["reconcileOnly"] == true;
                if is_reconcile {
                    let mut restarted =
                        KetWorkspaceServer::new(&ws_root, None, McpProfile::Agent).unwrap();
                    restarted.add_trusted_ca(&ca);
                    let result = restarted.call_tool("ket_land", args)?;
                    if result["reconciledFrom"] == "authoritative_log" {
                        saw_authoritative_log = true;
                    }
                    return Ok(json!({
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": { "content": [{ "type": "text", "text": result.to_string() }] }
                    }));
                }
                let result = shared.lock().unwrap().call_tool("ket_land", args)?;
                if !is_prepare && !dropped_restart.swap(true, Ordering::SeqCst) {
                    return Err("simulated daemon restart before response".into());
                }
                Ok(json!({
                    "jsonrpc": "2.0",
                    "id": msg["id"],
                    "result": { "content": [{ "type": "text", "text": result.to_string() }] }
                }))
            },
        )
        .unwrap();
    let payload_durable = parse_tool_json(&resp_durable);
    assert_eq!(payload_durable["status"], "collapsed", "{payload_durable}");
    assert_eq!(payload_durable["reconciled"], true, "{payload_durable}");
    assert!(
        saw_authoritative_log,
        "restarted daemon must reconcile from authoritative_log"
    );
    {
        let ws = shared.lock().unwrap();
        assert_eq!(
            ws.log.entries.len(),
            2,
            "durable reconciliation must produce zero duplicate mutations"
        );
        assert_eq!(ws.repo.frontier_id(), "F2");
    }

    let dropped_before_server = AtomicBool::new(false);
    let server_submits_lost_req = AtomicUsize::new(0);
    let (resp_retry, _) = signer_a
        .forward_with_timings(
            json!({
                "jsonrpc": "2.0",
                "id": 102,
                "method": "tools/call",
                "params": {
                    "name": "ket_land",
                    "arguments": {
                        "symbol": "billing::base_rate",
                        "code": "def base_rate() -> int:\n    return 303",
                        "intent": "request lost before reaching server"
                    }
                }
            }),
            |msg| {
                let args = &msg["params"]["arguments"];
                let is_prepare = args["prepareOnly"] == true;
                let is_reconcile = args["reconcileOnly"] == true;
                if !is_prepare
                    && !is_reconcile
                    && !dropped_before_server.swap(true, Ordering::SeqCst)
                {
                    return Err("simulated request dropped before server".into());
                }
                if !is_prepare && !is_reconcile {
                    server_submits_lost_req.fetch_add(1, Ordering::SeqCst);
                }
                let result = shared.lock().unwrap().call_tool("ket_land", args)?;
                Ok(json!({
                    "jsonrpc": "2.0",
                    "id": msg["id"],
                    "result": { "content": [{ "type": "text", "text": result.to_string() }] }
                }))
            },
        )
        .unwrap();
    assert_eq!(parse_tool_json(&resp_retry)["status"], "collapsed");
    assert_eq!(server_submits_lost_req.load(Ordering::SeqCst), 1);
    {
        let ws = shared.lock().unwrap();
        assert_eq!(
            ws.log.entries.len(),
            3,
            "safe retry after unreceived submit commits exactly once"
        );
        assert_eq!(ws.repo.frontier_id(), "F3");
    }

    let submit_down_calls = AtomicUsize::new(0);
    let fail_closed_err = signer_a
        .forward_with_timings(
            json!({
                "jsonrpc": "2.0",
                "id": 103,
                "method": "tools/call",
                "params": {
                    "name": "ket_land",
                    "arguments": {
                        "symbol": "billing::base_rate",
                        "code": "def base_rate() -> int:\n    return 304",
                        "intent": "transport down during reconcile"
                    }
                }
            }),
            |msg| {
                let args = &msg["params"]["arguments"];
                if args["prepareOnly"] == true {
                    let result = shared.lock().unwrap().call_tool("ket_land", args)?;
                    return Ok(json!({
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": { "content": [{ "type": "text", "text": result.to_string() }] }
                    }));
                }
                if args["reconcileOnly"] == true {
                    return Err("reconcile transport still down".into());
                }
                submit_down_calls.fetch_add(1, Ordering::SeqCst);
                Err("submit transport failed".into())
            },
        )
        .expect_err("failed reconciliation must fail closed instead of blindly resending");
    assert_eq!(
        submit_down_calls.load(Ordering::SeqCst),
        1,
        "never resend without reconciliation"
    );
    assert!(
        fail_closed_err.contains("reconciliation"),
        "{fail_closed_err}"
    );

    let dropped_queue = AtomicBool::new(false);
    let (resp_queued, _) = signer_a
        .forward_with_timings(
            json!({
                "jsonrpc": "2.0",
                "id": 104,
                "method": "tools/call",
                "params": {
                    "name": "ket_land",
                    "arguments": {
                        "symbol": "billing::base_rate",
                        "code": "def base_rate() -> int:\n    return 305",
                        "solve": false,
                        "intent": "lost response after queue"
                    }
                }
            }),
            |msg| {
                let args = &msg["params"]["arguments"];
                let is_prepare = args["prepareOnly"] == true;
                let is_reconcile = args["reconcileOnly"] == true;
                let result = shared.lock().unwrap().call_tool("ket_land", args)?;
                if !is_prepare && !is_reconcile && !dropped_queue.swap(true, Ordering::SeqCst) {
                    return Err("lost response after queue".into());
                }
                Ok(json!({
                    "jsonrpc": "2.0",
                    "id": msg["id"],
                    "result": { "content": [{ "type": "text", "text": result.to_string() }] }
                }))
            },
        )
        .unwrap();
    let queued_json = parse_tool_json(&resp_queued);
    assert_eq!(queued_json["status"], "queued", "{queued_json}");
    assert_eq!(queued_json["reconciled"], true, "{queued_json}");
    assert_eq!(shared.lock().unwrap().repo.pending_patches.len(), 1);

    let key_b = ActorKeyPair::generate("agent-other").unwrap();
    let cert_b = issue_cert_for(
        &ca,
        &key_b,
        "cert-rec-b",
        vec!["billing".into()],
        vec![],
        u64::MAX,
        &track,
    );
    let committed_patch_id = payload_committed["patchId"].as_str().unwrap();
    let cross_actor_reconcile = shared
        .lock()
        .unwrap()
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "agent-other",
                "cert": cert_b,
                "reconcileOnly": true,
                "expectedPatchId": committed_patch_id,
                "expectedPatchDigest": "0".repeat(128),
                "clientSignature": "invalid",
            }),
        )
        .unwrap();
    assert_eq!(
        cross_actor_reconcile["found"], false,
        "cross-actor reconciliation must never leak another actor's submission: {cross_actor_reconcile}"
    );

    let conflict = shared
        .lock()
        .unwrap()
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "agent-reconcile",
                "cert": cert_a,
                "reconcileOnly": true,
                "operationId": "op-commit-001",
                "expectedPatchDigest": "f".repeat(128),
            }),
        )
        .unwrap();
    assert_eq!(conflict["ok"], false, "{conflict}");
    assert_eq!(conflict["reason"], "operation_id_conflict", "{conflict}");
}

#[test]
fn overlapping_signed_lands_keep_their_prepared_identity() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("ws");
    fs::create_dir_all(&root).unwrap();
    let mut source = String::new();
    for i in 0..4 {
        use std::fmt::Write;
        writeln!(source, "def f{i}() -> int:\n    return {i}\n").unwrap();
    }
    for module in ["first", "second"] {
        fs::write(root.join(format!("{module}.py")), &source).unwrap();
    }
    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Agent).unwrap();
    let ca = ActorKeyPair::generate("test-ca").unwrap();
    ws.add_trusted_ca(&ca);
    let track = ws.default_landing_track();
    let mut pending = Vec::new();
    // Hold every signed submit until all eight preparations see the same frontier.
    for i in 0..8 {
        let actor = format!("writer-{i}");
        let module = if i < 4 { "first" } else { "second" };
        let function = format!("f{}", i % 4);
        let key = ActorKeyPair::generate(&actor).unwrap();
        let cert = issue_cert_for(
            &ca,
            &key,
            &actor,
            vec![module.into()],
            vec![],
            u64::MAX,
            &track,
        );
        let signer = AgentSigner::new(key, cert).unwrap();
        let mut captured = None;
        let request = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "ket_land", "arguments": {
                "symbol": format!("{module}::{function}"),
                "code": format!("def {function}() -> int:\n    return 301"),
                "operationId": "same-id-different-actors"
            }}
        });
        signer.forward(request, |msg| {
            let args = &msg["params"]["arguments"];
            let result = if args["prepareOnly"] == true {
                ws.call_tool("ket_land", args)?
            } else {
                captured = Some(args.clone());
                json!({"ok":true})
            };
            Ok(json!({"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":result.to_string()}]}}))
        }).unwrap();
        pending.push(captured.unwrap());
    }
    assert_ne!(pending[0]["expectedPatchId"], pending[1]["expectedPatchId"]);
    let mut stale = pending[0].clone();
    stale["expectedPatchDigest"] = json!("0".repeat(128));
    let rejected = ws.call_tool("ket_land", &stale).unwrap();
    assert_eq!(rejected["status"], "stale_preparation");
    assert_eq!(rejected["retryPreparation"], true);
    let mut invalid = pending[0].clone();
    invalid["clientSignature"] = json!("invalid");
    let rejected = ws.call_tool("ket_land", &invalid).unwrap();
    assert_eq!(rejected["status"], "security_rejected");
    assert_eq!(rejected["retryPreparation"], false);
    assert_eq!(ws.audit_entry_count(), 0);
    for args in &pending {
        let response = ws.call_tool("ket_land", args).unwrap();
        assert_eq!(response["status"], "collapsed", "{response}");
        assert_eq!(response["patchId"], args["expectedPatchId"]);
    }
    let frontier = ws.repo.frontier_id();
    ws.persist_all().unwrap();
    drop(ws);
    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Agent).unwrap();
    assert_eq!(ws.audit_entry_count(), pending.len());
    for args in &pending {
        let replay = ws.call_tool("ket_land", args).unwrap();
        assert_eq!(replay["reconciled"], true, "{replay}");
        assert_eq!(replay["patchId"], args["expectedPatchId"]);
        assert!(ws.has_committed_patch(replay["patchId"].as_str().unwrap()));
    }
    assert_eq!(ws.repo.frontier_id(), frontier);
    assert_eq!(ws.audit_entry_count(), pending.len());
}
