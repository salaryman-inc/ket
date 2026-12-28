//! Integration tests for Issue #166: `NodeKind::Secret` commutation, live TS/Svelte/Rust/Python
//! `.env` contract linking, client-bundle & promotion gates, safe agent lens redaction,
//! honest revocation with `NeedsRotation`, and Loop-1 secret-scanner blocking.

use ket_core::{
    apply_patch_set, hash_contract, CausalPatch, EdgeKind, GraphOp, NodeKind, SecretMetadata,
    SecretValueKind, SemanticGraph, VerificationResult, VerificationTimings, Witness,
};
use ket_crypto::{
    encrypt_secret_value, sign_patch, ActorEncryptionKeyPair, ActorKeyPair, KeyRegistry,
    KeyringManifest, SecretEncryptParams,
};
use ket_daemon::workspace::ActorRole;
use ket_daemon::{
    init_ket_workspace_in, open_agent_lens, open_human_lens, KetWorkspaceServer, McpProfile,
    SetSecretRequest,
};
use ket_lang::{
    create_default_language_registry, verify_ts_syntax_and_witnesses, ENV_CONTRACT_WITNESS_ID,
    SECRET_SCANNER_WITNESS_ID,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;

fn make_patch(id: &str, author: &str, mutates: Vec<GraphOp>) -> CausalPatch {
    CausalPatch {
        metadata: std::collections::BTreeMap::new(),
        id: id.to_string(),
        author: author.to_string(),
        intent: id.to_string(),
        goal_id: None,
        base_frontier: "F0".to_string(),
        parents: vec![],
        assumes: vec![],
        mutates,
        witnesses: vec![],
        principal: None,
        signature: None,
        read_deps: vec![],
        removed_witnesses: vec![],
        co_signed: false,
        authorization: None,
    }
}

fn attach_fast_ts_verifier(ws: &mut KetWorkspaceServer) {
    ws.set_custom_verifier(Some(Arc::new(
        |graph: &SemanticGraph, witnesses: &[Witness]| {
            verify_ts_syntax_and_witnesses(graph, witnesses).unwrap_or_else(|e| VerificationResult {
                ok: false,
                type_errors: vec![e],
                witness_results: vec![],
                timings: VerificationTimings::default(),
                sandbox: None,
            })
        },
    )));
}

fn sign_prepared_tool(
    ws: &mut KetWorkspaceServer,
    tool: &str,
    mut args: Value,
    key: &ActorKeyPair,
) -> Value {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    args["prepareOnly"] = json!(true);
    let prep = ws.call_tool(tool, &args).unwrap();
    assert_eq!(prep["ok"], true, "prepareOnly failed for {tool}: {prep}");
    args["prepareOnly"] = json!(false);
    if !prep["unsignedPatch"].is_null() {
        let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
        let sig = sign_patch(&mut patch, key).unwrap();
        args["clientSignature"] = json!(sig);
    } else if let Some(b64) = prep["canonicalPayloadB64"].as_str() {
        let payload = B64.decode(b64).unwrap();
        let sig = key.sign_bytes(&payload).unwrap();
        args["nonce"] = prep["nonce"].clone();
        args["timestamp"] = prep["timestamp"].clone();
        args["signature"] = json!(sig);
    }
    ws.call_tool(tool, &args).unwrap()
}

fn setup_workspace(root: &Path, key_home: &Path) -> (KetWorkspaceServer, ActorKeyPair) {
    let (_, _, kp) = init_ket_workspace_in(root, "alice", Some(key_home)).unwrap();
    let mut ws = KetWorkspaceServer::new(root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(key_home.to_path_buf());
    attach_fast_ts_verifier(&mut ws);
    (ws, kp)
}

#[test]
fn secret_nodes_commute_across_disjoint_keys_and_envs_and_superpose_on_same_key_env() {
    let mut reg = KeyRegistry::default();
    let alice = reg.generate_for("alice").unwrap();
    let bob = reg.generate_for("bob").unwrap();
    let alice_enc = ActorEncryptionKeyPair::generate_bound(&alice).unwrap();
    let bob_enc = ActorEncryptionKeyPair::generate_bound(&bob).unwrap();

    let mut manifest = KeyringManifest::new("ket-ws-v1:commute", 1_700_000_000);
    manifest
        .register_encryption_key(&alice_enc.public_only(), &alice.public_only())
        .unwrap();
    manifest
        .register_encryption_key(&bob_enc.public_only(), &bob.public_only())
        .unwrap();
    let (_ep, dek) = manifest
        .create_or_rotate_scope(
            "secrets/prod",
            &["alice".to_string(), "bob".to_string()],
            vec![],
            "alice",
            1_700_000_000,
            &reg,
        )
        .unwrap();

    let make_meta = |key: &str| SecretMetadata {
        key_name: key.to_string(),
        value_kind: SecretValueKind::Secret,
        scope_id: "secrets/prod".to_string(),
        required_envs: vec!["staging".to_string(), "prod".to_string()],
        rotation_ttl_secs: Some(86400),
        default_value: None,
        client_exposed: false,
        description: None,
        encrypted_values: BTreeMap::new(),
    };

    let mut meta_a = make_meta("STRIPE_SECRET_KEY");
    let env_a = encrypt_secret_value(
        &dek,
        &SecretEncryptParams {
            workspace_id: "ket-ws-v1:commute".to_string(),
            node_id: "secret_STRIPE_SECRET_KEY".to_string(),
            patch_id: "p_add_a".to_string(),
            scope_id: "secrets/prod".to_string(),
            dek_epoch: 1,
            contract_hash: hash_contract(&meta_a.public_contract()),
            author: "alice".to_string(),
            updated_at_unix: 10,
        },
        b"val-a",
        &alice,
    )
    .unwrap();
    meta_a.encrypted_values.insert("prod".to_string(), env_a);

    let mut meta_b = make_meta("DATABASE_URL");
    let env_b = encrypt_secret_value(
        &dek,
        &SecretEncryptParams {
            workspace_id: "ket-ws-v1:commute".to_string(),
            node_id: "secret_DATABASE_URL".to_string(),
            patch_id: "p_add_b".to_string(),
            scope_id: "secrets/prod".to_string(),
            dek_epoch: 1,
            contract_hash: hash_contract(&meta_b.public_contract()),
            author: "bob".to_string(),
            updated_at_unix: 11,
        },
        b"postgres://prod",
        &bob,
    )
    .unwrap();
    meta_b.encrypted_values.insert("prod".to_string(), env_b);

    let base = SemanticGraph::new(vec![]);
    let p_a = make_patch(
        "p_add_a",
        "alice",
        vec![GraphOp::AddNode {
            node: meta_a.to_semantic_node(None).unwrap(),
        }],
    );
    let p_b = make_patch(
        "p_add_b",
        "bob",
        vec![GraphOp::AddNode {
            node: meta_b.to_semantic_node(None).unwrap(),
        }],
    );
    let ab = apply_patch_set(&base, &[p_a.clone(), p_b.clone()]);
    let ba = apply_patch_set(&base, &[p_b, p_a]);
    assert!(ab.superpositions.is_empty());
    assert!(ab.structural_conflicts.is_empty());
    assert_eq!(ab.graph.merkle_root_hex(), ba.graph.merkle_root_hex());
    assert!(ab.graph.get_node("secret_STRIPE_SECRET_KEY").is_some());
    assert!(ab.graph.get_node("secret_DATABASE_URL").is_some());

    let mut meta_a_staging = meta_a.clone();
    let env_a_staging = encrypt_secret_value(
        &dek,
        &SecretEncryptParams {
            workspace_id: "ket-ws-v1:commute".to_string(),
            node_id: "secret_STRIPE_SECRET_KEY".to_string(),
            patch_id: "p_a_staging".to_string(),
            scope_id: "secrets/prod".to_string(),
            dek_epoch: 1,
            contract_hash: hash_contract(&meta_a_staging.public_contract()),
            author: "alice".to_string(),
            updated_at_unix: 20,
        },
        b"val-a-staging",
        &alice,
    )
    .unwrap();
    meta_a_staging
        .encrypted_values
        .insert("staging".to_string(), env_a_staging);

    let mut meta_a_prod_rot = meta_a.clone();
    let env_a_prod_rot = encrypt_secret_value(
        &dek,
        &SecretEncryptParams {
            workspace_id: "ket-ws-v1:commute".to_string(),
            node_id: "secret_STRIPE_SECRET_KEY".to_string(),
            patch_id: "p_a_prod_rot".to_string(),
            scope_id: "secrets/prod".to_string(),
            dek_epoch: 1,
            contract_hash: hash_contract(&meta_a_prod_rot.public_contract()),
            author: "bob".to_string(),
            updated_at_unix: 21,
        },
        b"val-a-prod-v2",
        &bob,
    )
    .unwrap();
    meta_a_prod_rot
        .encrypted_values
        .insert("prod".to_string(), env_a_prod_rot);

    let p_disjoint_env_1 = make_patch(
        "p_a_staging",
        "alice",
        vec![GraphOp::MutateBody {
            node_id: "secret_STRIPE_SECRET_KEY".to_string(),
            new_body: meta_a_staging.canonical_body().unwrap(),
            new_edges: vec![],
            new_symbol_spans: Some(vec![]),
            new_blob_ref: None,
        }],
    );
    let p_disjoint_env_2 = make_patch(
        "p_a_prod_rot",
        "bob",
        vec![GraphOp::MutateBody {
            node_id: "secret_STRIPE_SECRET_KEY".to_string(),
            new_body: meta_a_prod_rot.canonical_body().unwrap(),
            new_edges: vec![],
            new_symbol_spans: Some(vec![]),
            new_blob_ref: None,
        }],
    );
    let disjoint_12 = apply_patch_set(
        &ab.graph,
        &[p_disjoint_env_1.clone(), p_disjoint_env_2.clone()],
    );
    let disjoint_21 = apply_patch_set(&ab.graph, &[p_disjoint_env_2, p_disjoint_env_1]);
    assert!(disjoint_12.superpositions.is_empty());
    assert_eq!(
        disjoint_12.graph.merkle_root_hex(),
        disjoint_21.graph.merkle_root_hex()
    );
    let merged_meta = disjoint_12
        .graph
        .get_node("secret_STRIPE_SECRET_KEY")
        .unwrap()
        .secret_metadata
        .as_ref()
        .unwrap();
    assert!(merged_meta.encrypted_values.contains_key("staging"));
    assert!(merged_meta.encrypted_values.contains_key("prod"));

    let mut collide_1 = meta_a.clone();
    collide_1.encrypted_values.insert(
        "prod".to_string(),
        encrypt_secret_value(
            &dek,
            &SecretEncryptParams {
                workspace_id: "ket-ws-v1:commute".to_string(),
                node_id: "secret_STRIPE_SECRET_KEY".to_string(),
                patch_id: "p_col_1".to_string(),
                scope_id: "secrets/prod".to_string(),
                dek_epoch: 1,
                contract_hash: hash_contract(&collide_1.public_contract()),
                author: "alice".to_string(),
                updated_at_unix: 30,
            },
            b"prod-winner-a",
            &alice,
        )
        .unwrap(),
    );
    let mut collide_2 = meta_a;
    collide_2.encrypted_values.insert(
        "prod".to_string(),
        encrypt_secret_value(
            &dek,
            &SecretEncryptParams {
                workspace_id: "ket-ws-v1:commute".to_string(),
                node_id: "secret_STRIPE_SECRET_KEY".to_string(),
                patch_id: "p_col_2".to_string(),
                scope_id: "secrets/prod".to_string(),
                dek_epoch: 1,
                contract_hash: hash_contract(&collide_2.public_contract()),
                author: "bob".to_string(),
                updated_at_unix: 31,
            },
            b"prod-winner-b",
            &bob,
        )
        .unwrap(),
    );
    let collision = apply_patch_set(
        &ab.graph,
        &[
            make_patch(
                "p_col_1",
                "alice",
                vec![GraphOp::MutateBody {
                    node_id: "secret_STRIPE_SECRET_KEY".to_string(),
                    new_body: collide_1.canonical_body().unwrap(),
                    new_edges: vec![],
                    new_symbol_spans: Some(vec![]),
                    new_blob_ref: None,
                }],
            ),
            make_patch(
                "p_col_2",
                "bob",
                vec![GraphOp::MutateBody {
                    node_id: "secret_STRIPE_SECRET_KEY".to_string(),
                    new_body: collide_2.canonical_body().unwrap(),
                    new_edges: vec![],
                    new_symbol_spans: Some(vec![]),
                    new_blob_ref: None,
                }],
            ),
        ],
    );
    assert_eq!(collision.superpositions.len(), 1);
    assert_eq!(collision.superpositions[0].node_id, "secret_STRIPE_SECRET_KEY");
    assert_eq!(collision.superpositions[0].variants.len(), 2);
}

#[test]
fn ket_check_and_promotion_enforce_env_contracts_client_bundle_and_secret_scanner() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let key_home = tmp.path().join("keys");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/server.ts"),
        "export function health(): string { return \"ok\"; }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/client.tsx"),
        "\"use client\";\nexport function Widget(): string { return \"hi\"; }\n",
    )
    .unwrap();

    let (mut ws, alice_kp) = setup_workspace(&root, &key_home);

    ws.set_secret(
        SetSecretRequest {
            scope_id: "secrets/dev".to_string(),
            key_name: "STRIPE_SECRET_KEY".to_string(),
            env_name: "dev".to_string(),
            value_kind: SecretValueKind::Secret,
            required_envs: vec!["dev".to_string(), "staging".to_string(), "prod".to_string()],
            rotation_ttl_secs: Some(86400),
            default_value: None,
            client_exposed: false,
            description: None,
            plaintext_value: b"dev-stripe-secret-value".to_vec(),
        },
        Some(&alice_kp),
        None,
    )
    .unwrap();

    ws.set_secret(
        SetSecretRequest {
            scope_id: "secrets/dev".to_string(),
            key_name: "NEXT_PUBLIC_API_URL".to_string(),
            env_name: "dev".to_string(),
            value_kind: SecretValueKind::Url,
            required_envs: vec!["dev".to_string(), "staging".to_string(), "prod".to_string()],
            rotation_ttl_secs: None,
            default_value: Some("https://api.example.com".to_string()),
            client_exposed: true,
            description: None,
            plaintext_value: b"https://dev.api.example.com".to_vec(),
        },
        Some(&alice_kp),
        None,
    )
    .unwrap();

    let undeclared = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "alice",
                "module": "src__server",
                "code": "export function bad(): string { return String(process.env.UNDECLARED_API_KEY); }"
            }),
        )
        .unwrap();
    assert_eq!(undeclared["ok"], false, "expected undeclared key to fail: {undeclared}");
    assert!(undeclared["verification"]["witnessResults"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w["witnessId"] == ENV_CONTRACT_WITNESS_ID && w["passed"] == false));

    let client_node_id = ws
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.name == "Widget")
        .unwrap()
        .id
        .clone();
    let client_secret_read = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "alice",
                "nodeId": client_node_id,
                "code": "export function Widget(): string { return String(process.env.STRIPE_SECRET_KEY); }"
            }),
        )
        .unwrap();
    assert_eq!(
        client_secret_read["ok"], false,
        "expected client-bundle secret read to fail: {client_secret_read}"
    );
    assert!(client_secret_read["verification"]["witnessResults"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| {
            w["witnessId"] == ENV_CONTRACT_WITNESS_ID
                && w["error"]
                    .as_str()
                    .is_some_and(|e| e.contains("Client-bundle"))
        }));

    let client_public_read = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "alice",
                "nodeId": client_node_id,
                "code": "export function Widget(): string { return String(process.env.NEXT_PUBLIC_API_URL); }"
            }),
        )
        .unwrap();
    assert_eq!(
        client_public_read["ok"], true,
        "expected client_exposed public var to pass: {client_public_read}"
    );

    let aws_code = format!("export const leaked = \"{}{}\";", "AKIA", "IOSFODNN7EXAMPLE");
    let aws_leak = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "alice",
                "module": "src__server",
                "code": aws_code
            }),
        )
        .unwrap();
    assert_eq!(aws_leak["ok"], false);
    assert!(aws_leak["verification"]["witnessResults"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w["witnessId"] == SECRET_SCANNER_WITNESS_ID && w["passed"] == false));

    let pem_code = format!(
        "export const key = \"{} RSA {}\\nMIIE\";",
        "-----BEGIN", "PRIVATE KEY-----"
    );
    let pem_leak = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "alice",
                "module": "src__server",
                "code": pem_code
            }),
        )
        .unwrap();
    assert_eq!(pem_leak["ok"], false);
    assert!(pem_leak["verification"]["witnessResults"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w["witnessId"] == SECRET_SCANNER_WITNESS_ID && w["passed"] == false));

    let blocked_integrate = sign_prepared_tool(
        &mut ws,
        "ket_integrate",
        json!({
            "fromTrack": "dev",
            "toTrack": "staging",
            "integratedBy": "alice",
        }),
        &alice_kp,
    );
    assert_eq!(
        blocked_integrate["ok"], false,
        "expected integration to staging without staging ciphertext to fail: {blocked_integrate}"
    );
    assert!(blocked_integrate["reason"]
        .as_str()
        .unwrap_or("")
        .contains("staging"));

    ws.set_secret(
        SetSecretRequest {
            scope_id: "secrets/staging".to_string(),
            key_name: "STRIPE_SECRET_KEY".to_string(),
            env_name: "staging".to_string(),
            value_kind: SecretValueKind::Secret,
            required_envs: vec!["dev".to_string(), "staging".to_string(), "prod".to_string()],
            rotation_ttl_secs: Some(86400),
            default_value: None,
            client_exposed: false,
            description: None,
            plaintext_value: b"staging-stripe-secret-value".to_vec(),
        },
        Some(&alice_kp),
        None,
    )
    .unwrap();

    let allowed_integrate = sign_prepared_tool(
        &mut ws,
        "ket_integrate",
        json!({
            "fromTrack": "dev",
            "toTrack": "staging",
            "integratedBy": "alice",
        }),
        &alice_kp,
    );
    assert_eq!(
        allowed_integrate["ok"], true,
        "expected integration to staging to succeed once staging secret is encrypted: {allowed_integrate}"
    );
}

#[test]
fn polyglot_rust_python_svelte_env_contract_linking_and_agent_lens_redaction() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("poly");
    let key_home = tmp.path().join("keys");
    fs::create_dir_all(root.join("src-tauri/src")).unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("py")).unwrap();

    fs::write(
        root.join(".env.example"),
        "# type=secret scope=secrets/prod required=staging,prod\nDATABASE_URL=<REDACTED:secrets/prod>\n# type=url client=true\nPUBLIC_APP_URL=https://app.example.com\n",
    )
    .unwrap();
    fs::write(
        root.join("src-tauri/src/db.rs"),
        "pub fn connect() -> String { std::env::var(\"DATABASE_URL\").unwrap_or_default() }\n",
    )
    .unwrap();
    fs::write(
        root.join("py/worker.py"),
        "import os\ndef read_db() -> str:\n    return os.environ[\"DATABASE_URL\"]\n",
    )
    .unwrap();
    fs::write(
        root.join("src/Panel.svelte"),
        "<script lang=\"ts\">\nexport function url(): string {\n  return import.meta.env.PUBLIC_APP_URL;\n}\n</script>\n<div>{url()}</div>\n",
    )
    .unwrap();

    let reg = create_default_language_registry();
    let ingested = reg.ingest_polyglot_repo(&root).unwrap();
    let rs_node = ingested
        .graph
        .nodes
        .values()
        .find(|n| n.language == "rs" && n.name == "connect")
        .unwrap();
    let py_node = ingested
        .graph
        .nodes
        .values()
        .find(|n| n.language == "py" && n.name == "read_db")
        .unwrap();
    let sv_node = ingested
        .graph
        .nodes
        .values()
        .find(|n| n.language == "svelte" && n.name == "url")
        .unwrap();
    assert!(rs_node
        .edges
        .iter()
        .any(|e| e.to == "env_var_DATABASE_URL" && e.kind == EdgeKind::UsesResource));
    assert!(py_node
        .edges
        .iter()
        .any(|e| e.to == "env_var_DATABASE_URL" && e.kind == EdgeKind::UsesResource));
    assert!(sv_node
        .edges
        .iter()
        .any(|e| e.to == "env_var_PUBLIC_APP_URL" && e.kind == EdgeKind::UsesResource));
    assert!(!rs_node.assumptions.is_empty());
    assert!(!py_node.assumptions.is_empty());

    let (mut ws, alice_kp) = setup_workspace(&root, &key_home);
    let bob_kp = ActorKeyPair::generate("bob").unwrap();
    let bob_enc = ActorEncryptionKeyPair::generate_bound(&bob_kp).unwrap();
    ws.enroll_actor(&bob_kp.public_only(), ActorRole::Agent)
        .unwrap();

    let plaintext_secret = "ultra-classified-prod-db-password-999";
    ws.set_secret(
        SetSecretRequest {
            scope_id: "secrets/prod".to_string(),
            key_name: "DATABASE_URL".to_string(),
            env_name: "prod".to_string(),
            value_kind: SecretValueKind::Secret,
            required_envs: vec!["prod".to_string()],
            rotation_ttl_secs: Some(3600),
            default_value: None,
            client_exposed: false,
            description: None,
            plaintext_value: plaintext_secret.as_bytes().to_vec(),
        },
        Some(&alice_kp),
        None,
    )
    .unwrap();

    ws.set_secret(
        SetSecretRequest {
            scope_id: "secrets/dev".to_string(),
            key_name: "PUBLIC_APP_URL".to_string(),
            env_name: "dev".to_string(),
            value_kind: SecretValueKind::Url,
            required_envs: vec!["dev".to_string()],
            rotation_ttl_secs: None,
            default_value: Some("https://app.example.com".to_string()),
            client_exposed: true,
            description: None,
            plaintext_value: b"https://dev.app.example.com".to_vec(),
        },
        Some(&alice_kp),
        None,
    )
    .unwrap();

    let agent_dir = tmp.path().join("agent-lens");
    open_agent_lens(&ws.registry, &ws.repo.graph, &agent_dir, &ws.repo.frontier_id()).unwrap();
    let agent_env = fs::read_to_string(agent_dir.join(".env")).unwrap();
    let agent_env_example = fs::read_to_string(agent_dir.join(".env.example")).unwrap();
    assert!(agent_env.contains("DATABASE_URL=<REDACTED:secrets/prod>"));
    assert!(agent_env.contains("PUBLIC_APP_URL=https://app.example.com"));
    assert!(!agent_env.contains(plaintext_secret));
    assert!(!agent_env_example.contains(plaintext_secret));

    let human_dir = tmp.path().join("human-lens");
    open_human_lens(&ws.registry, &ws.repo.graph, &human_dir, &ws.repo.frontier_id()).unwrap();
    assert!(!human_dir.join(".env").exists());

    let read_res = ws
        .call_tool("ket_read", &json!({ "nodeId": "secret_DATABASE_URL" }))
        .unwrap();
    assert_eq!(read_res["ok"], true);
    assert_eq!(read_res["redacted"], true);
    assert!(read_res["code"]
        .as_str()
        .unwrap()
        .contains("DATABASE_URL=<REDACTED:secrets/prod>"));
    assert!(!read_res.to_string().contains(plaintext_secret));

    let unauth_decrypt = ws.decrypt_track_secrets_in_memory("prod", &bob_enc);
    assert!(
        unauth_decrypt.is_err(),
        "unauthorized agent must not decrypt restricted scope"
    );

    ws.grant_secret_scope(
        "secrets/prod",
        "bob",
        Some(bob_enc.public_only()),
        Some(&alice_kp),
        None,
    )
    .unwrap();
    let bob_decrypted = ws.decrypt_track_secrets_in_memory("prod", &bob_enc).unwrap();
    assert_eq!(
        bob_decrypted.get("DATABASE_URL").map(String::as_str),
        Some(plaintext_secret)
    );

    let revoke_report = ws
        .revoke_secret_scope("secrets/prod", "bob", Some(&alice_kp))
        .unwrap();
    assert_eq!(revoke_report.previous_epoch, 1);
    assert_eq!(revoke_report.new_epoch, 2);
    assert_eq!(revoke_report.needs_rotation.len(), 1);
    assert_eq!(revoke_report.needs_rotation[0].status, "NeedsRotation");
    assert_eq!(revoke_report.needs_rotation[0].key_name, "DATABASE_URL");

    assert!(ws.decrypt_track_secrets_in_memory("prod", &bob_enc).is_err());

    let status = ws.call_tool("ket_status", &json!({})).unwrap();
    assert_eq!(
        status["secretAudit"]["needsRotation"][0]["status"],
        "NeedsRotation"
    );
    assert_eq!(
        status["secretAudit"]["needsRotation"][0]["keyName"],
        "DATABASE_URL"
    );

    let secret_node = ws.repo.graph.get_node("secret_DATABASE_URL").unwrap();
    assert_eq!(secret_node.kind, NodeKind::Secret);
}

mod enterprise {
    use super::*;
    use ket_crypto::envelope::custody::{
        DekProvider, DekRecipientKind, ExternalRecipient, KeyAction,
    };
    use ket_crypto::{schema, verify_slsa_provenance_bundle, ScopeDek};
    use ket_daemon::workspace::maintenance::fsck;
    use std::cell::RefCell;

    #[derive(Default)]
    struct FixtureProvider(RefCell<Vec<(Vec<u8>, ScopeDek)>>);
    impl DekProvider for FixtureProvider {
        fn wrap(
            &self,
            _: &ExternalRecipient,
            aad: &[u8],
            key: &ScopeDek,
        ) -> Result<Vec<u8>, String> {
            let mut entries = self.0.borrow_mut();
            entries.push((aad.to_vec(), key.clone()));
            Ok(vec![entries.len() as u8])
        }
        fn unwrap(
            &self,
            _: &ExternalRecipient,
            aad: &[u8],
            input: &[u8],
        ) -> Result<ScopeDek, String> {
            let entries = self.0.borrow();
            let (expected, key) = &entries[usize::from(input[0]) - 1];
            if expected != aad {
                return Err("Context mismatch".into());
            }
            Ok(key.clone())
        }
    }

    #[test]
    fn threshold_rotation_external_access_and_offline_provenance() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("repo");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/server.ts"), "export const test = 1;\n").unwrap();
        let (mut ws, alice) = setup_workspace(&root, &tmp.path().join("keys"));
        let scope = "secrets/prod";
        ws.set_secret(
            SetSecretRequest {
                scope_id: scope.into(),
                key_name: "TEST_VALUE".into(),
                env_name: "prod".into(),
                value_kind: SecretValueKind::Secret,
                required_envs: vec![],
                rotation_ttl_secs: None,
                default_value: None,
                client_exposed: false,
                description: None,
                plaintext_value: b"synthetic-test-value".to_vec(),
            },
            Some(&alice),
            None,
        )
        .unwrap();
        ws.set_secret(
            SetSecretRequest {
                scope_id: "secrets/dev".into(),
                key_name: "DEV_VALUE".into(),
                env_name: "dev".into(),
                value_kind: SecretValueKind::Secret,
                required_envs: vec![],
                rotation_ttl_secs: None,
                default_value: None,
                client_exposed: false,
                description: None,
                plaintext_value: b"other-fixture".to_vec(),
            },
            Some(&alice),
            None,
        )
        .unwrap();
        let original = ws.local_encryption_key().unwrap();
        let replacement = ActorEncryptionKeyPair::generate_bound(&alice).unwrap();
        let members = vec!["bob".into(), "carol".into(), "dave".into()];
        let mut officers = Vec::new();
        for id in &members {
            let signer = ActorKeyPair::generate(id).unwrap();
            let key = ActorEncryptionKeyPair::generate_bound(&signer).unwrap();
            ws.enroll_actor(&signer.public_only(), ActorRole::Agent)
                .unwrap();
            ws.register_actor_encryption_key(&key.public_only(), Some(&alice))
                .unwrap();
            officers.push((signer, key));
        }
        let provider = FixtureProvider::default();
        let id = "fixture-key";
        let recipient = ExternalRecipient {
            kind: DekRecipientKind::Pkcs11,
            key_id: id.into(),
        };
        ws.grant_external_recipient(scope, recipient, &provider, &alice, &original)
            .unwrap();
        let before = ws
            .unwrap_external_recipient(scope, id, &provider, &alice)
            .unwrap();
        assert!(ws
            .unwrap_external_recipient(scope, id, &provider, &officers[0].0)
            .is_err());
        assert_eq!(
            ws.decrypt_track_with_provider("prod", id, &provider, &alice)
                .unwrap()["TEST_VALUE"],
            "synthetic-test-value"
        );
        assert!(ws
            .recover_secret_scope(scope, &alice, &replacement, &[], None)
            .is_err());
        assert!(ws
            .configure_scope_recovery(scope, 1, &members, &alice, &original)
            .is_err());
        assert!(ws
            .configure_scope_recovery(
                scope,
                2,
                &[members[0].clone(), members[0].clone()],
                &alice,
                &original
            )
            .is_err());
        ws.configure_scope_recovery(scope, 2, &members, &alice, &original)
            .unwrap();
        let approvals: Vec<_> = officers
            .iter()
            .map(|(s, k)| {
                ws.approve_scope_recovery(scope, s, k, &replacement.public_only())
                    .unwrap()
            })
            .collect();
        let saved = fs::read(ws.keyring_path()).unwrap();
        ws.update_policy("alice", |p, _| p.can_rotate_deks = false)
            .unwrap();
        assert!(ws
            .recover_secret_scope(scope, &alice, &replacement, &approvals, Some(&provider))
            .is_err());
        ws.update_policy("alice", |p, _| p.can_rotate_deks = true)
            .unwrap();
        let mut forged = approvals.clone();
        forged[0].signature.push('x');
        for invalid in [
            &approvals[..1],
            &[approvals[0].clone(), approvals[0].clone()],
            &forged[..],
        ] {
            assert!(ws
                .recover_secret_scope(scope, &alice, &replacement, invalid, Some(&provider))
                .is_err());
        }
        assert!(ws
            .recover_secret_scope(scope, &alice, &original, &approvals, Some(&provider))
            .is_err());
        assert!(ws
            .recover_secret_scope(scope, &alice, &replacement, &approvals, None)
            .is_err());
        assert_eq!(fs::read(ws.keyring_path()).unwrap(), saved);
        fsck(&root, false, None).unwrap();
        let mut bad = ws.load_verified_keyring().unwrap().unwrap();
        let copied = bad.active_epoch(scope).unwrap().external.clone();
        bad.scopes
            .get_mut("secrets/dev")
            .unwrap()
            .epochs
            .get_mut(&1)
            .unwrap()
            .external = copied;
        assert!(bad.unwrap_external("secrets/dev", id, &provider).is_err());
        bad.sign(&alice).unwrap();
        assert!(bad.verify(&ws.keys).is_err());
        bad.workspace_id.push('x');
        assert!(bad.unwrap_external(scope, id, &provider).is_err());
        let mut bad = ws.load_verified_keyring().unwrap().unwrap();
        bad.scopes
            .get_mut(scope)
            .unwrap()
            .epochs
            .get_mut(&1)
            .unwrap()
            .recovery
            .as_mut()
            .unwrap()
            .threshold = 4;
        bad.sign(&alice).unwrap();
        fs::write(ws.keyring_path(), schema::encode(&bad).unwrap()).unwrap();
        assert!(fsck(&root, false, None).is_err());
        fs::write(ws.keyring_path(), saved).unwrap();
        ws.revoke_actor("bob").unwrap();
        assert!(ws
            .recover_secret_scope(
                scope,
                &alice,
                &replacement,
                &approvals[..2],
                Some(&provider)
            )
            .is_err());
        assert_eq!(
            ws.recover_secret_scope(
                scope,
                &alice,
                &replacement,
                &approvals[1..],
                Some(&provider)
            )
            .unwrap(),
            2
        );
        assert!(ws
            .recover_secret_scope(scope, &alice, &replacement, &approvals, Some(&provider))
            .is_err());
        let recovered = ws.load_verified_keyring().unwrap().unwrap();
        let current = recovered.active_epoch(scope).unwrap();
        assert!(!current
            .recovery
            .as_ref()
            .unwrap()
            .shares
            .contains_key("bob"));
        let mut stale = recovered.clone();
        stale
            .scopes
            .get_mut(scope)
            .unwrap()
            .epochs
            .get_mut(&2)
            .unwrap()
            .epoch = 1;
        assert!(stale.unwrap_external(scope, id, &provider).is_err());
        assert!(recovered.unwrap_dek("secrets/dev", 1, &original).is_ok());
        assert!(recovered
            .unwrap_dek("secrets/dev", 1, &replacement)
            .is_err());
        assert_eq!(
            recovered.unwrap_dek(scope, 1, &replacement).unwrap(),
            before
        );
        let fresh = recovered.unwrap_dek(scope, 2, &replacement).unwrap();
        assert_ne!(fresh, before);
        assert_eq!(
            recovered.unwrap_external(scope, id, &provider).unwrap(),
            fresh
        );
        assert!(recovered.unwrap_dek(scope, 2, &original).is_err());
        assert_eq!(
            ws.decrypt_track_secrets_in_memory("prod", &replacement)
                .unwrap()["TEST_VALUE"],
            "synthetic-test-value"
        );
        assert_eq!(
            ws.revoke_external_recipient(scope, id, None, &alice)
                .unwrap(),
            3
        );
        assert!(ws
            .unwrap_external_recipient(scope, id, &provider, &alice)
            .is_err());
        let eve = ActorKeyPair::generate("eve").unwrap();
        let eve_key = ActorEncryptionKeyPair::generate_bound(&eve).unwrap();
        ws.enroll_actor(&eve.public_only(), ActorRole::Agent)
            .unwrap();
        ws.grant_secret_scope(
            scope,
            "eve",
            Some(eve_key.public_only()),
            Some(&alice),
            Some(&replacement),
        )
        .unwrap();
        ws.revoke_secret_scope(scope, "eve", Some(&alice)).unwrap();
        let audit = ws.audit_secrets().unwrap();
        assert!(audit.ok);
        for action in [
            KeyAction::Create,
            KeyAction::ExternalGrant,
            KeyAction::ExternalUnwrap,
            KeyAction::ConfigureRecovery,
            KeyAction::Recover,
            KeyAction::Rotate,
            KeyAction::ExternalRevoke,
            KeyAction::Grant,
            KeyAction::Revoke,
        ] {
            assert!(audit.lifecycle.iter().any(|e| e.action == action));
        }
        let mut bundle = ws
            .export_provenance_bundle(
                "https://example.invalid/build",
                "https://example.invalid/repo",
                vec![],
            )
            .unwrap();
        assert_eq!(bundle.ket_audit.key_lifecycle, audit.lifecycle);
        let report = verify_slsa_provenance_bundle(&bundle, Some(&ws.keys), &[]);
        assert!(report.ok, "{report:?}");
        bundle.ket_audit.key_lifecycle[0].subjects.clear();
        assert!(!verify_slsa_provenance_bundle(&bundle, Some(&ws.keys), &[]).ok);
        fsck(&root, false, None).unwrap();
    }
}
