//! Zero-key `ket-server` verification of synced repositories containing encrypted `NodeKind::Secret` nodes.

use ket_core::SecretValueKind;
use ket_crypto::{CapabilityPolicy, OrgCapabilityPolicy, RepoCapabilityOverride};
use ket_workspace::remote::{push_target, RemoteAuth};
use ket_workspace::{init_ket_workspace_in, KetWorkspaceServer, McpProfile, SetSecretRequest};
use ket_server::{KetServerConfig, KetServerHandle};
use std::fs;
use std::sync::Arc;

#[test]
fn ket_server_verifies_encrypted_secret_nodes_with_zero_decryption_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let server_data = tmp.path().join("server-data");
    let root = tmp.path().join("ws");
    let key_home = tmp.path().join("keys");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/app.ts"),
        "export function ok(): number { return 1; }\n",
    )
    .unwrap();

    let (_, _, alice_kp) = init_ket_workspace_in(&root, "alice", Some(&key_home)).unwrap();
    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(key_home);
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));

    let admin_token = "admin-secret-token";
    let cfg = KetServerConfig::local(&server_data, "127.0.0.1:0", admin_token).unwrap();
    let handle = KetServerHandle::start(cfg).unwrap();
    let mgr = &handle.manager;

    mgr.create_or_update_org(
        "acme",
        "Acme",
        OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full()),
    )
    .unwrap();
    mgr.create_repo("acme", "secrets-app", RepoCapabilityOverride::default())
        .unwrap();
    mgr.enroll_repo_actor(
        "acme",
        "secrets-app",
        "alice",
        &alice_kp.public_key_b64,
        Some(CapabilityPolicy::operator_full()),
    )
    .unwrap();

    let secret_plaintext = "zero-key-server-cannot-read-this-secret";
    let report1 = ws
        .set_secret(
            SetSecretRequest {
                scope_id: "secrets/prod".to_string(),
                key_name: "PAYMENT_SIGNING_KEY".to_string(),
                env_name: "prod".to_string(),
                value_kind: SecretValueKind::Secret,
                required_envs: vec!["prod".to_string()],
                rotation_ttl_secs: Some(86400),
                default_value: None,
                client_exposed: false,
                description: None,
                plaintext_value: secret_plaintext.as_bytes().to_vec(),
            },
            Some(&alice_kp),
            None,
        )
        .unwrap();
    assert_eq!(report1.dek_epoch, 1);

    let tenant_token = mgr
        .issue_tenant_token("acme", "secrets-app", "alice", true)
        .unwrap();
    let remote_url = format!("{}/v1/repos/acme/secrets-app", handle.addr);
    let auth = RemoteAuth::bearer(tenant_token);
    let pushed1 = push_target(&ws, &remote_url, Some(&auth))
        .expect("ket-server must verify encrypted SecretNode with zero decryption keys");
    assert!(pushed1.new_entries >= 1);

    let report2 = ws
        .set_secret(
            SetSecretRequest {
                scope_id: "secrets/staging".to_string(),
                key_name: "PAYMENT_SIGNING_KEY".to_string(),
                env_name: "staging".to_string(),
                value_kind: SecretValueKind::Secret,
                required_envs: vec!["staging".to_string(), "prod".to_string()],
                rotation_ttl_secs: Some(86400),
                default_value: None,
                client_exposed: false,
                description: None,
                plaintext_value: b"staging-payment-signing-key".to_vec(),
            },
            Some(&alice_kp),
            None,
        )
        .unwrap();
    assert_eq!(report2.dek_epoch, 1);

    let pushed2 = push_target(&ws, &remote_url, Some(&auth))
        .expect("ket-server incremental push must verify encrypted SecretNode with zero decryption keys");
    assert!(pushed2.new_entries >= 1);

    let repo_rec = mgr.metadata.get_repo("acme", "secrets-app").unwrap().unwrap();
    assert!(repo_rec.latest_merkle_root.is_some());

    let mut stack = vec![server_data];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap().flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Ok(bytes) = fs::read(&p) {
                let text = String::from_utf8_lossy(&bytes);
                assert!(
                    !text.contains(secret_plaintext),
                    "ket-server storage must never contain plaintext secrets"
                );
            }
        }
    }
}
