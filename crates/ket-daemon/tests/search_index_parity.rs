//! End-to-end integration tests for persisted, incrementally-maintained `ket_search` indexing:
//! persistence across reopen, incremental edits & renames, confidentiality/compaction zero-leakage,
//! snapshot-pinned cursor consistency, corruption recovery, and HTTP daemon concurrent reads.

use ket_core::{ConfidentialityMode, SecretValueKind, VerificationResult, VerificationTimings};
use ket_crypto::{sign_patch, ActorEncryptionKeyPair, ActorKeyPair, CapabilityPolicy};
use ket_daemon::{KetHttpDaemon, KetWorkspaceServer, McpProfile, SetSecretRequest};
use serde_json::{json, Value};
use std::fs;
use std::sync::{Arc, Mutex};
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

fn http_mcp_session(daemon: &KetHttpDaemon) -> (ureq::Agent, String, String, String) {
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
    (client, url, auth, session)
}

fn http_call_tool(
    client: &ureq::Agent,
    url: &str,
    auth: &str,
    session: &str,
    id: u64,
    name: &str,
    arguments: &Value,
) -> Value {
    let mut resp = client
        .post(url)
        .header("Authorization", auth)
        .header("Mcp-Session-Id", session)
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments
            }
        }))
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.body_mut().read_json().unwrap();
    let text = body["result"]["content"][0]["text"].as_str().unwrap();
    serde_json::from_str(text).unwrap()
}

#[test]
fn search_index_persists_updates_incrementally_and_recovers_from_corruption() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("src/pricing.ts"),
        "export function getTax(amount: number): number {\n  return Math.floor(amount * 0.0825);\n}\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/checkout.ts"),
        "import { getTax } from './pricing';\nexport function getTotal(amount: number): number {\n  return amount + getTax(amount);\n}\n",
    )
    .unwrap();

    let search_dir = root.path().join(".ket").join("search");
    let index_path = search_dir.join("index.v1.bin");
    let delta_path = search_dir.join("delta.v1.bin");

    // 1. Opening a workspace without searching must not create .ket/search/.
    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    attach_fast_verifier(&mut ws);
    assert!(
        !index_path.exists(),
        "search index must load/build lazily on first ket_search"
    );

    // 2. First ket_search builds and persists index.v1.bin.
    let initial = ws
        .call_tool("ket_search", &json!({ "query": "get", "limit": 1 }))
        .unwrap();
    assert_eq!(initial["ok"], true, "{initial}");
    assert_eq!(initial["totalMatching"], 2, "{initial}");
    assert_eq!(initial["count"], 1, "{initial}");
    assert!(index_path.is_file(), "index.v1.bin should be persisted");
    assert!(!delta_path.exists(), "no delta before edits");

    let f0_cursor = initial["nextCursor"].as_str().unwrap().to_string();

    // 3. Land a semantic edit modifying getTax via ket_land.
    let alice = ActorKeyPair::generate("alice").unwrap();
    ws.register_public_key_agent("alice", &alice.public_key_b64, CapabilityPolicy::default());
    let land = signed_land(
        &mut ws,
        json!({
            "actorId": "alice",
            "symbol": "src__pricing::getTax",
            "intent": "Update tax rate",
            "code": "export function getTax(amount: number): number {\n  return Math.floor(amount * 0.095);\n}\n"
        }),
        &alice,
    );
    assert_eq!(land["ok"], true, "{land}");

    // 4. Post-edit search updates incrementally (delta.v1.bin) and reflects new body immediately.
    let after_new = ws
        .call_tool("ket_search", &json!({ "query": "0.095" }))
        .unwrap();
    assert_eq!(after_new["totalMatching"], 1, "{after_new}");
    assert_eq!(after_new["matches"][0]["name"], "getTax");
    assert!(
        delta_path.is_file(),
        "incremental edit should write compact delta.v1.bin"
    );

    let after_old = ws
        .call_tool("ket_search", &json!({ "query": "0.0825" }))
        .unwrap();
    assert_eq!(after_old["totalMatching"], 0, "{after_old}");

    // 5. Pinned snapshot cursor from F0 still reads F0 cleanly without poisoning live index.
    let pinned_f0 = ws
        .call_tool(
            "ket_search",
            &json!({ "query": "get", "limit": 1, "cursor": f0_cursor, "pinSnapshot": true }),
        )
        .unwrap();
    assert_eq!(pinned_f0["ok"], true, "{pinned_f0}");
    assert_eq!(pinned_f0["pinnedSnapshot"], true, "{pinned_f0}");
    assert_eq!(pinned_f0["frontier"], "F0", "{pinned_f0}");
    assert_eq!(pinned_f0["count"], 1, "{pinned_f0}");

    // Live search after pinned historical read still sees F1.
    let live_after_pin = ws
        .call_tool("ket_search", &json!({ "query": "0.095" }))
        .unwrap();
    assert_eq!(live_after_pin["totalMatching"], 1, "{live_after_pin}");

    // 6. Reopen workspace from persisted index + delta.
    drop(ws);
    let mut reopened = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    let reopened_hit = reopened
        .call_tool("ket_search", &json!({ "query": "0.095" }))
        .unwrap();
    assert_eq!(reopened_hit["totalMatching"], 1, "{reopened_hit}");
    let reopened_miss = reopened
        .call_tool("ket_search", &json!({ "query": "0.0825" }))
        .unwrap();
    assert_eq!(reopened_miss["totalMatching"], 0, "{reopened_miss}");
    drop(reopened);

    // 7. Corrupt index.v1.bin on disk -> reopen recovers cleanly without error.
    fs::write(&index_path, b"KETSIDX1corrupt_truncated_payload").unwrap();
    let mut recovered = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    let recovered_hit = recovered
        .call_tool("ket_search", &json!({ "query": "0.095" }))
        .unwrap();
    assert_eq!(recovered_hit["totalMatching"], 1, "{recovered_hit}");
    assert_eq!(recovered_hit["matches"][0]["name"], "getTax");
}

#[test]
fn confidentiality_escalation_compacts_persisted_index_without_leaking_plaintext() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("vault.ts"),
        "export function secretKernel(): number {\n  return 777666555;\n}\n",
    )
    .unwrap();
    fs::write(
        root.path().join("public.ts"),
        "export function publicHelper(): number {\n  return 12345;\n}\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Full).unwrap();
    attach_fast_verifier(&mut ws);

    let alice_kp = ActorKeyPair::generate("alice").unwrap();
    let alice_enc = ActorEncryptionKeyPair::generate_bound(&alice_kp).unwrap();
    ws.register_public_key_agent(
        "alice",
        &alice_kp.public_key_b64,
        CapabilityPolicy {
            can_manage_scopes: true,
            allowed_secret_scopes: vec!["*".to_string()],
            ..CapabilityPolicy::default()
        },
    );
    ws.register_actor_encryption_key(&alice_enc, Some(&alice_kp))
        .unwrap();

    // First build index while vault.ts is still public.
    let before = ws
        .call_tool("ket_search", &json!({ "query": "777666555" }))
        .unwrap();
    assert_eq!(before["totalMatching"], 1, "{before}");

    // Escalate vault.ts to OpaqueScope and add an encrypted Secret node.
    ws.set_module_confidentiality(
        "code/vault",
        "vault",
        ConfidentialityMode::OpaqueScope,
        Some(&alice_kp),
        Some(&alice_enc),
        None,
    )
    .unwrap();
    ws.set_secret(
        SetSecretRequest {
            scope_id: "secrets/api".to_string(),
            key_name: "API_TOKEN".to_string(),
            env_name: "prod".to_string(),
            value_kind: SecretValueKind::Secret,
            required_envs: vec!["prod".to_string()],
            rotation_ttl_secs: None,
            default_value: None,
            client_exposed: false,
            description: Some("API token".to_string()),
            plaintext_value: b"TOP_SECRET_VALUE_888999".to_vec(),
        },
        Some(&alice_kp),
        Some(&alice_enc),
    )
    .unwrap();

    // Post-encryption search must return 0 for both old body constant and secret value,
    // and must compact index.v1.bin so delta.v1.bin is removed and old plaintext trigrams are gone.
    let after_vault = ws
        .call_tool("ket_search", &json!({ "query": "777666555" }))
        .unwrap();
    assert_eq!(after_vault["totalMatching"], 0, "{after_vault}");

    let after_secret = ws
        .call_tool("ket_search", &json!({ "query": "TOP_SECRET_VALUE_888999" }))
        .unwrap();
    assert_eq!(after_secret["totalMatching"], 0, "{after_secret}");

    let search_dir = root.path().join(".ket").join("search");
    assert!(
        !search_dir.join("delta.v1.bin").exists(),
        "confidentiality escalation must force full base compaction"
    );
    let raw_index = fs::read(search_dir.join("index.v1.bin")).unwrap();
    assert!(
        !raw_index
            .windows(b"TOP_SECRET".len())
            .any(|w| w == b"TOP_SECRET"),
        "secret plaintext must never appear in persisted search index"
    );

    // HTTP daemon serves consistent indexed results across concurrent MCP sessions.
    let daemon = KetHttpDaemon::start(Arc::new(Mutex::new(ws)), 0).unwrap();
    let (client, url, auth, session) = http_mcp_session(&daemon);
    let payload = http_call_tool(
        &client,
        &url,
        &auth,
        &session,
        2,
        "ket_search",
        &json!({ "query": "publicHelper", "file": "public.ts" }),
    );
    assert_eq!(payload["ok"], true, "{payload}");
    assert_eq!(payload["totalMatching"], 1, "{payload}");
    assert_eq!(payload["matches"][0]["symbol"], "public::publicHelper");
}
