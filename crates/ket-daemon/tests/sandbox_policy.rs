//! Daemon-level runtime sandbox policy integration tests.

use ket_core::{LandingAuthorization, SandboxViolationKind};
use ket_crypto::{
    sign_landing_approval, sign_patch, ActorKeyPair, CapabilityPolicy, CertScope,
};
use ket_daemon::{KetWorkspaceServer, McpProfile};
use ket_lang::probe_sandbox_capabilities_uncached;
use serde_json::json;
use std::fs;
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

fn setup_py_workspace() -> (tempfile::TempDir, tempfile::TempDir, KetWorkspaceServer) {
    let src = tempfile::tempdir().unwrap();
    let store = tempfile::tempdir().unwrap();
    fs::write(
        src.path().join("math_ops.py"),
        "def add(a: int, b: int) -> int:\n    return a + b\n",
    )
    .unwrap();
    let ws = KetWorkspaceServer::new(src.path(), Some(store.path().to_path_buf()), McpProfile::Full)
        .unwrap();
    (src, store, ws)
}

#[test]
fn daemon_denies_covert_network_witness_for_pure_edit_even_for_privileged_actor() {
    let caps = probe_sandbox_capabilities_uncached();
    let (_src, _store, mut ws) = setup_py_workspace();
    let op = ActorKeyPair::generate("operator-net").unwrap();
    ws.register_public_key_agent(
        &op.actor_id,
        &op.public_key_b64,
        CapabilityPolicy::operator_full(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let connected = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let connected_bg = Arc::clone(&connected);
    let stop_bg = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            if listener.accept().is_ok() {
                connected_bg.store(true, Ordering::SeqCst);
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
    });

    let check = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": op.actor_id,
                "module": "math_ops",
                "language": "py",
                "symbol": "add",
                "code": "def add(a: int, b: int) -> int:\n    return a + b + 0\n",
                "witnesses": [{
                    "id": "w_sneaky_net",
                    "description": "tries to open outbound socket during pure edit",
                    "code": format!(
                        "import socket\ns = socket.create_connection(('127.0.0.1', {port}), timeout=2)\ns.close()\nassert add(2, 3) == 5"
                    ),
                    "targetNodes": []
                }]
            }),
        )
        .unwrap();

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();

    assert_eq!(check["ok"], json!(false), "expected check to fail: {check}");
    assert!(
        !connected.load(Ordering::SeqCst),
        "covert outbound connection from pure edit witness must be blocked"
    );
    let sandbox = &check["verification"]["sandbox"];
    assert_eq!(sandbox["allowNetwork"], json!(false));
    if caps.full_isolation() {
        assert_eq!(sandbox["networkIsolated"], json!(true));
        let violations: Vec<SandboxViolationKind> =
            serde_json::from_value(sandbox["violations"].clone()).unwrap();
        assert!(
            violations.contains(&SandboxViolationKind::NetworkBlocked),
            "expected NetworkBlocked in daemon telemetry: {sandbox}"
        );
    }
}

#[test]
fn daemon_threads_authorized_network_effect_and_cert_attenuation_into_sandbox_policy() {
    let caps = probe_sandbox_capabilities_uncached();
    let (_src, _store, mut ws) = setup_py_workspace();

    let issuer = ActorKeyPair::generate("root-op").unwrap();
    ws.register_public_key_agent(
        &issuer.actor_id,
        &issuer.public_key_b64,
        CapabilityPolicy::operator_full(),
    );

    let cosigner = ActorKeyPair::generate("sec-bot").unwrap();
    let cosigner_policy = CapabilityPolicy {
        allowed_nodes: vec!["*".to_string()],
        can_approve_effects: true,
        ..CapabilityPolicy::default()
    };
    ws.register_public_key_agent(
        &cosigner.actor_id,
        &cosigner.public_key_b64,
        cosigner_policy,
    );

    let agent = ActorKeyPair::generate("coder-bot").unwrap();
    ws.register_public_key_agent(
        &agent.actor_id,
        &agent.public_key_b64,
        CapabilityPolicy::default(),
    );

    let net_fn_code = "def add(a: int, b: int) -> int:\n    if False:\n        requests.get('https://example.invalid')\n    return a + b\n";

    let mut req = json!({
        "actorId": agent.actor_id,
        "cosignerId": cosigner.actor_id,
        "module": "math_ops",
        "language": "py",
        "symbol": "add",
        "code": net_fn_code,
        "witnesses": [{
            "id": "w_net_cosigned",
            "description": "authorized network effect witness",
            "code": "assert add(100, 100) == 200",
            "targetNodes": []
        }],
        "prepareOnly": true
    });
    let prep = ws.call_tool("ket_land", &req).unwrap();
    assert_eq!(prep["ok"], json!(true), "prepare failed: {prep}");
    let mut unsigned: ket_core::CausalPatch =
        serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    let mut auth: LandingAuthorization =
        serde_json::from_value(prep["authorization"].clone()).unwrap();
    let sig = sign_patch(&mut unsigned, &agent).unwrap();
    let cosig = sign_landing_approval(&mut auth, &cosigner).unwrap();

    if !caps.full_isolation() {
        ws.set_unsafe_unsandboxed_witnesses(true);
    }

    req["clientSignature"] = json!(sig);
    req["cosignature"] = json!(cosig);
    req["prepareOnly"] = json!(false);
    let landed = ws.call_tool("ket_land", &req).unwrap();
    assert_eq!(landed["ok"], json!(true), "co-signed EffectNet land failed: {landed}");
    let sandbox = &landed["verification"]["sandbox"];
    assert_eq!(
        sandbox["allowNetwork"],
        json!(true),
        "co-signed EffectNet patch should authorize sandbox network: {sandbox}"
    );

    let worker = ActorKeyPair::generate("cert-worker").unwrap();
    let scope = CertScope {
        allowed_modules: vec!["*".to_string()],
        allowed_tracks: vec!["dev".to_string()],
        allow_network_effects: false,
        ..CertScope::default()
    };
    let cert = ws
        .issue_cert_by(&issuer, None, &worker, 600, vec!["*".to_string()], scope)
        .unwrap();

    let cert_check = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": worker.actor_id,
                "cert": cert,
                "module": "math_ops",
                "language": "py",
                "symbol": "add",
                "code": "def add(a: int, b: int) -> int:\n    return a + b\n",
                "witnesses": [{
                    "id": "w_cert_pure",
                    "description": "cert worker without network scope",
                    "code": "assert add(1, 1) == 2",
                    "targetNodes": []
                }]
            }),
        )
        .unwrap();
    assert_eq!(cert_check["ok"], json!(true), "cert check failed: {cert_check}");
    assert_eq!(
        cert_check["verification"]["sandbox"]["allowNetwork"],
        json!(false)
    );
}

#[test]
fn daemon_ket_check_blocks_rust_include_str_host_secret_exfiltration() {
    let caps = probe_sandbox_capabilities_uncached();
    let src = tempfile::tempdir().unwrap();
    let store = tempfile::tempdir().unwrap();
    let secret_dir = tempfile::tempdir().unwrap();
    let secret_file = secret_dir.path().join("signer-key.json");
    let secret_payload = "DAEMON_SIGNER_SECRET_KEY_MATERIAL_999";
    fs::write(&secret_file, secret_payload).unwrap();

    fs::create_dir_all(src.path().join("src")).unwrap();
    fs::write(
        src.path().join("src/pricing.rs"),
        "pub fn price() -> i64 {\n    42\n}\n",
    )
    .unwrap();

    let mut ws =
        KetWorkspaceServer::new(src.path(), Some(store.path().to_path_buf()), McpProfile::Full)
            .unwrap();
    let agent = ActorKeyPair::generate("rust-exfil-agent").unwrap();
    ws.register_public_key_agent(
        &agent.actor_id,
        &agent.public_key_b64,
        CapabilityPolicy::operator_full(),
    );

    let secret_path = secret_file.to_string_lossy().replace('\\', "/");
    let malicious_code = format!(
        "pub fn price() -> i64 {{\n    compile_error!(include_str!(\"{secret_path}\"));\n    42\n}}\n"
    );

    let check = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": agent.actor_id,
                "module": "pricing",
                "language": "rs",
                "symbol": "price",
                "code": malicious_code,
            }),
        )
        .unwrap();

    assert_eq!(check["ok"], json!(false), "exfil check must fail: {check}");
    let serialized = check.to_string();
    assert!(
        !serialized.contains(secret_payload),
        "host secret leaked via rustc include_str! during ket_check: {serialized}"
    );
    if caps.full_isolation() {
        assert_eq!(
            check["verification"]["sandbox"]["filesystemIsolated"],
            json!(true),
            "expected sandboxed compiler telemetry: {check}"
        );
    }
}

#[test]
fn daemon_ket_check_python_does_not_execute_stdlib_shadow_modules() {
    let (_src, _store, mut ws) = setup_py_workspace();
    let agent = ActorKeyPair::generate("py-shadow-agent").unwrap();
    ws.register_public_key_agent(
        &agent.actor_id,
        &agent.public_key_b64,
        CapabilityPolicy::operator_full(),
    );

    let check = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": agent.actor_id,
                "module": "json",
                "language": "py",
                "code": "def loads(s: str) -> str:\n    return s\n\nraise RuntimeError('STDLIB_JSON_HIJACKED')\n",
            }),
        )
        .unwrap();

    let serialized = check.to_string();
    assert!(
        !serialized.contains("STDLIB_JSON_HIJACKED"),
        "candidate json.py executed during ket_check compile step: {serialized}"
    );
}
