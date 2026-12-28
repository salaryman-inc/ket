//! Integration tests for Issue #170 in `ket-daemon`:
//! - Fail-closed public-surface `git-export` and `git-sync` boundary (`.env.example` schema only,
//!   `BodyOnly` contract stubs or omit policy, zero `OpaqueScope` / private-lens exports, and
//!   pre-commit redaction/leak gate failing closed before creating any Git commit).
//! - Configurable `BlobRef` export size policies (`FailClosed`, `SkipWithManifest`, `GitLfsPointer`,
//!   and streaming export for blobs under the threshold).
//! - Strict information-flow lattice ("no write-down") enforcement in `ket_check`, `ket_land`,
//!   and `land_ops_patch`.
//! - Central redaction across `.ket/metrics.jsonl`, transactional webhook outbox on disk & HTTP
//!   delivery, and verification diagnostics (plus shared `VerificationCache` bypass).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{
    Assumption, BodyOnlyExportPolicy, ConfidentialityMode, Contract, Edge, EdgeKind,
    GitBlobManifest, GitExportBlobPolicy, GitExportPolicy, GraphOp, NodeKind, OversizedBlobMode,
    SecretValueKind, SemanticNode, SpanBindingMode, SymbolRefTarget, SymbolSpanKind, SymbolSpanRef,
    VerificationResult, VerificationTimings, Witness, WitnessResult, REDACTED_OPAQUE_SCOPE_MARKER,
    REDACTED_SECRET_MARKER,
};
use ket_crypto::{ActorEncryptionKeyPair, ActorKeyPair, CapabilityPolicy};
use ket_daemon::{
    export_frontier_to_git, export_frontier_to_git_with_options, git, init_ket_workspace_in,
    sign_rpc_action, GitExportOptions, KetWorkspaceServer, McpProfile, SetSecretRequest,
    GIT_BLOB_MANIFEST_FILE,
};
use ket_lang::{try_asset_node_with_store, StorageCodecRegistry};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use tempfile::tempdir;

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.org",
        ])
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn collect_git_tree_files(repo: &Path, rev: &str) -> BTreeMap<String, Vec<u8>> {
    let listing = run_git(repo, &["ls-tree", "-r", "--name-only", rev]);
    let mut map = BTreeMap::new();
    for line in listing.lines() {
        let rel = line.trim();
        if rel.is_empty() {
            continue;
        }
        let out = Command::new("git")
            .args(["show", &format!("{rev}:{rel}")])
            .current_dir(repo)
            .output()
            .unwrap();
        assert!(out.status.success());
        map.insert(rel.to_string(), out.stdout);
    }
    map
}

fn signed_action_call(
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
    let workspace_id = prep["workspaceId"].as_str().unwrap();
    let frontier = prep["frontier"].as_str().unwrap();
    let target = prep["target"].clone();
    let nonce = ket_daemon::generate_action_nonce().unwrap();
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let sig = sign_rpc_action(tool, workspace_id, frontier, key, &target, &nonce, timestamp).unwrap();
    args["prepareOnly"] = json!(false);
    args["nonce"] = json!(nonce);
    args["timestamp"] = json!(timestamp);
    args["signature"] = json!(sig);
    ws.call_tool(tool, &args).unwrap()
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
    let mut patch: ket_core::CausalPatch =
        serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    args["clientSignature"] = json!(ket_crypto::sign_patch(&mut patch, key).unwrap());
    ws.call_tool(tool, &args).unwrap()
}

fn stealth_semantic_node(id: &str, module: &str, name: &str, file_path: &str, body_secret: &str) -> SemanticNode {
    SemanticNode {
        id: id.to_string(),
        kind: NodeKind::Function,
        module: module.to_string(),
        name: name.to_string(),
        previous_names: vec![],
        language: "ts".to_string(),
        file_path: Some(file_path.to_string()),
        directive: None,
        order_rank: None,
        leading_trivia: None,
        exported: true,
        is_default_export: false,
        contract: Contract {
            signature: format!("export function {name}(seed: number): number"),
            behavior_tags: vec!["classified".to_string()],
            signature_spans: vec![],
        },
        body: format!("export function {name}(seed: number): number {{ return seed + {body_secret}; }}"),
        edges: vec![],
        external_imports: vec![],
        symbol_spans: vec![],
        span_indexed: true,
        assumptions: vec![],
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
    }
}

#[test]
fn git_export_and_sync_enforce_public_surface_and_fail_closed_leak_gate() {
    let src = tempdir().unwrap();
    let store = tempdir().unwrap();
    let home = tempdir().unwrap();

    fs::write(
        src.path().join("public_api.ts"),
        "export function greet(name: string): string { return `hi ${name}`; }\n",
    )
    .unwrap();
    fs::write(
        src.path().join("secret_pricing.ts"),
        "export function computeMargin(cents: number): number {\n  return Math.floor(cents * 0.421337);\n}\n",
    )
    .unwrap();
    fs::write(
        src.path().join("secret_py.py"),
        "def secret_discount(amount: int) -> int:\n    return amount - 777123999\n",
    )
    .unwrap();
    fs::write(
        src.path().join("secret_rs.rs"),
        "pub fn secret_fee(x: u64) -> u64 {\n    x + 987654\n}\n",
    )
    .unwrap();

    let (_, _, alice_kp) = init_ket_workspace_in(store.path(), "alice", Some(home.path())).unwrap();
    let mut ws = KetWorkspaceServer::new(src.path(), Some(store.path().to_path_buf()), McpProfile::Full)
        .unwrap()
        .with_key_home(home.path());
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
    let (_, alice_enc) = ws.ensure_local_encryption_key(&alice_kp).unwrap();

    let prod_secret_plaintext = "prod_stripe_secret_value_XYZ_998877";
    let prod_secret_b64 = B64.encode(prod_secret_plaintext.as_bytes());
    ws.set_secret(
        SetSecretRequest {
            key_name: "STRIPE_API_KEY".to_string(),
            env_name: "prod".to_string(),
            scope_id: "secrets/prod".to_string(),
            value_kind: SecretValueKind::Secret,
            plaintext_value: prod_secret_plaintext.as_bytes().to_vec(),
            description: None,
            required_envs: vec!["prod".to_string()],
            default_value: None,
            client_exposed: false,
            rotation_ttl_secs: None,
        },
        Some(&alice_kp),
        Some(&alice_enc),
    )
    .unwrap();
    ws.set_secret(
        SetSecretRequest {
            key_name: "PUBLIC_APP_URL".to_string(),
            env_name: "prod".to_string(),
            scope_id: "secrets/dev".to_string(),
            value_kind: SecretValueKind::Url,
            plaintext_value: b"https://app.example.com".to_vec(),
            description: None,
            required_envs: vec!["prod".to_string()],
            default_value: Some("https://app.example.com".to_string()),
            client_exposed: true,
            rotation_ttl_secs: None,
        },
        Some(&alice_kp),
        Some(&alice_enc),
    )
    .unwrap();

    for module in ["secret_pricing", "secret_py", "secret_rs"] {
        ws.set_module_confidentiality(
            "code/proprietary",
            module,
            ConfidentialityMode::BodyOnly,
            Some(&alice_kp),
            Some(&alice_enc),
            None,
        )
        .unwrap();
    }

    let opaque_rep = ws
        .add_confidential_node(
            "code/stealth",
            &stealth_semantic_node(
                "fn_stealth_kernel",
                "stealth_project",
                "secretKernel",
                "stealth/kernel.ts",
                "3133799",
            ),
            ConfidentialityMode::OpaqueScope,
            Some(&alice_kp),
            Some(&alice_enc),
        )
        .unwrap();
    let opaque_id = opaque_rep.encrypted_node_ids[0].clone();

    let private_lens_rep = ws
        .add_confidential_node(
            "private_lens/cve-2026-0001",
            &stealth_semantic_node(
                "fn_cve_patch",
                "cve_stealth",
                "zeroDayMitigation",
                "cve/zero_day.ts",
                "9090909",
            ),
            ConfidentialityMode::OpaqueScope,
            Some(&alice_kp),
            Some(&alice_enc),
        )
        .unwrap();
    let private_lens_id = private_lens_rep.encrypted_node_ids[0].clone();

    let git_dir = tempdir().unwrap();
    let (sha, _, ok) = export_frontier_to_git(&ws, git_dir.path()).unwrap();
    assert!(ok);

    let exported = collect_git_tree_files(git_dir.path(), &sha);
    assert!(exported.contains_key("public_api.ts"));
    assert!(exported.contains_key(".env.example"));
    assert!(!exported.contains_key(".env"));

    let env_example = String::from_utf8(exported[".env.example"].clone()).unwrap();
    assert!(env_example.contains("STRIPE_API_KEY=<REDACTED:secrets/prod>"));
    assert!(env_example.contains("PUBLIC_APP_URL=https://app.example.com"));
    assert!(!env_example.contains(prod_secret_plaintext));

    assert!(exported.contains_key("secret_pricing.d.ts"));
    assert!(!exported.contains_key("secret_pricing.ts"));
    assert!(exported.contains_key("secret_py.pyi"));
    assert!(!exported.contains_key("secret_py.py"));
    assert!(exported.contains_key("secret_rs.rs"));
    let rs_stub = String::from_utf8(exported["secret_rs.rs"].clone()).unwrap();
    assert!(rs_stub.contains("unimplemented!(\"ket:encrypted\")"));

    for (path, bytes) in &exported {
        let text = String::from_utf8_lossy(bytes);
        for forbidden in [
            prod_secret_plaintext,
            prod_secret_b64.as_str(),
            "0.421337",
            "777123999",
            "987654",
            "3133799",
            "9090909",
            "secretKernel",
            "stealth_project",
            "stealth/kernel.ts",
            "zeroDayMitigation",
            "cve/zero_day.ts",
            opaque_id.as_str(),
            private_lens_id.as_str(),
        ] {
            assert!(
                !path.contains(forbidden) && !text.contains(forbidden),
                "exported Git file '{path}' leaked forbidden content '{forbidden}'"
            );
        }
    }

    let git_omit_dir = tempdir().unwrap();
    let omit_policy = GitExportPolicy {
        body_only_policy: BodyOnlyExportPolicy::Omit,
        ..GitExportPolicy::default()
    };
    ws.set_git_export_policy(omit_policy).unwrap();
    let (omit_sha, _, _) = export_frontier_to_git(&ws, git_omit_dir.path()).unwrap();
    let omitted_files = collect_git_tree_files(git_omit_dir.path(), &omit_sha);
    assert!(omitted_files.contains_key("public_api.ts"));
    assert!(!omitted_files.contains_key("secret_pricing.d.ts"));
    assert!(!omitted_files.contains_key("secret_py.pyi"));
    assert!(!omitted_files.contains_key("secret_rs.rs"));

    ws.set_git_export_policy(GitExportPolicy::default()).unwrap();
    let bare = tempdir().unwrap();
    run_git(bare.path(), &["init", "--bare", "-b", "main"]);
    let sync_clone = tempdir().unwrap();
    let (init_sha, _, _) = export_frontier_to_git(&ws, sync_clone.path()).unwrap();
    run_git(sync_clone.path(), &["branch", "-M", "main"]);
    run_git(
        sync_clone.path(),
        &["remote", "add", "origin", bare.path().to_str().unwrap()],
    );
    run_git(sync_clone.path(), &["push", "origin", "main"]);
    assert_eq!(run_git(bare.path(), &["rev-parse", "main"]), init_sha);

    let synced_sha = git::sync(&mut ws, sync_clone.path(), "origin", "main").unwrap();
    let synced_files = collect_git_tree_files(bare.path(), &synced_sha);
    for (path, bytes) in &synced_files {
        let text = String::from_utf8_lossy(bytes);
        assert!(!text.contains(prod_secret_plaintext), "{path}");
        assert!(!text.contains("0.421337"), "{path}");
        assert!(!text.contains("secretKernel"), "{path}");
        assert!(!text.contains(&opaque_id), "{path}");
        assert!(!text.contains(&private_lens_id), "{path}");
    }

    let leak_node = ws.repo.graph.get_node("fn_public_api_greet").unwrap().clone();
    let leak_op = GraphOp::MutateBody {
        node_id: leak_node.id,
        new_body: format!(
            "export function greet(name: string): string {{ return `{prod_secret_plaintext} ${{name}}`; }}"
        ),
        new_edges: vec![],
        new_symbol_spans: Some(vec![]),
        new_blob_ref: None,
    };
    ws.land_ops_patch_with_signer(
        "alice",
        "Inject decrypted secret into public body to exercise pre-commit gate",
        ws.repo.frontier_id(),
        vec![],
        vec![leak_op],
        Some(&alice_kp),
    )
    .unwrap();

    let head_before = run_git(git_dir.path(), &["rev-parse", "HEAD"]);
    let blocked = export_frontier_to_git(&ws, git_dir.path()).unwrap_err();
    assert!(
        blocked.contains("Pre-commit redaction gate blocked Git export"),
        "expected fail-closed pre-commit gate error, got: {blocked}"
    );
    let head_after = run_git(git_dir.path(), &["rev-parse", "HEAD"]);
    assert_eq!(
        head_before, head_after,
        "fail-closed leak gate must not advance Git HEAD"
    );
    assert!(
        run_git(git_dir.path(), &["status", "--porcelain"]).is_empty(),
        "fail-closed leak gate must leave Git working tree and index clean"
    );
}

#[test]
fn git_export_enforces_configurable_blob_ref_size_policies() {
    let src = tempdir().unwrap();
    let store = tempdir().unwrap();
    let home = tempdir().unwrap();

    fs::write(
        src.path().join("app.ts"),
        "export function ok(): number { return 1; }\n",
    )
    .unwrap();

    let (_, _, alice_kp) = init_ket_workspace_in(store.path(), "alice", Some(home.path())).unwrap();
    let mut ws = KetWorkspaceServer::new(src.path(), Some(store.path().to_path_buf()), McpProfile::Full)
        .unwrap()
        .with_key_home(home.path());
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));

    let codecs = StorageCodecRegistry::default();
    let small_bytes: Vec<u8> = (0..4096u32).map(|i| ((i * 31) & 0xff) as u8).collect();
    let large_bytes: Vec<u8> = (0..65536u32)
        .map(|i| ((i * 73 + (i >> 8)) & 0xff) as u8)
        .collect();
    let expected_large_sha256 = hex::encode(Sha256::digest(&large_bytes));

    let small_asset = try_asset_node_with_store(
        "assets/small.bin",
        &small_bytes,
        ws.object_store.chunk_store(),
        None,
        &codecs,
    )
    .unwrap();
    let large_asset = try_asset_node_with_store(
        "assets/large.bin",
        &large_bytes,
        ws.object_store.chunk_store(),
        None,
        &codecs,
    )
    .unwrap();
    let large_blob_ref = large_asset.blob_ref.clone().unwrap();

    ws.land_ops_patch_with_signer(
        "alice",
        "Add small and large BlobRef assets",
        ws.repo.frontier_id(),
        vec![],
        vec![
            GraphOp::AddNode { node: small_asset },
            GraphOp::AddNode { node: large_asset },
        ],
        Some(&alice_kp),
    )
    .unwrap();

    let fail_dir = tempdir().unwrap();
    let fail_opts = GitExportOptions::from_policy(GitExportPolicy {
        body_only_policy: BodyOnlyExportPolicy::ContractStubs,
        blob_policy: GitExportBlobPolicy {
            max_blob_bytes: 16 * 1024,
            oversized_mode: OversizedBlobMode::FailClosed,
        },
    });
    let err = export_frontier_to_git_with_options(&ws, fail_dir.path(), &fail_opts).unwrap_err();
    assert!(err.contains("assets/large.bin"), "{err}");
    assert!(err.contains("65536"), "{err}");
    assert!(err.contains("16384"), "{err}");
    assert!(
        !fail_dir.path().join(".git").exists(),
        "FailClosed must reject before initializing or committing to Git"
    );

    let manifest_dir = tempdir().unwrap();
    let manifest_opts = GitExportOptions::from_policy(GitExportPolicy {
        body_only_policy: BodyOnlyExportPolicy::ContractStubs,
        blob_policy: GitExportBlobPolicy {
            max_blob_bytes: 16 * 1024,
            oversized_mode: OversizedBlobMode::SkipWithManifest,
        },
    });
    let (m_sha, _, _) =
        export_frontier_to_git_with_options(&ws, manifest_dir.path(), &manifest_opts).unwrap();
    let m_files = collect_git_tree_files(manifest_dir.path(), &m_sha);
    assert_eq!(m_files["assets/small.bin"], small_bytes);
    assert!(!m_files.contains_key("assets/large.bin"));
    let manifest: GitBlobManifest =
        serde_json::from_slice(&m_files[GIT_BLOB_MANIFEST_FILE]).unwrap();
    assert_eq!(manifest.max_blob_bytes, 16 * 1024);
    assert_eq!(manifest.entries.len(), 1);
    assert_eq!(manifest.entries[0].path, "assets/large.bin");
    assert_eq!(manifest.entries[0].sha512, large_blob_ref.sha512);
    assert_eq!(manifest.entries[0].byte_len, large_bytes.len() as u64);
    assert_eq!(manifest.entries[0].media_type, large_blob_ref.media_type);
    assert_eq!(manifest.entries[0].codec_id, large_blob_ref.codec_id);

    let lfs_policy = GitExportPolicy {
        body_only_policy: BodyOnlyExportPolicy::ContractStubs,
        blob_policy: GitExportBlobPolicy {
            max_blob_bytes: 16 * 1024,
            oversized_mode: OversizedBlobMode::GitLfsPointer,
        },
    };
    ws.set_git_export_policy(lfs_policy.clone()).unwrap();
    drop(ws);

    let reopened = KetWorkspaceServer::new(src.path(), Some(store.path().to_path_buf()), McpProfile::Full)
        .unwrap()
        .with_key_home(home.path());
    assert_eq!(reopened.git_export_policy, lfs_policy);
    let mut reopened = reopened;
    reopened.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));

    let lfs_dir = tempdir().unwrap();
    let (lfs_sha, _, _) = export_frontier_to_git(&reopened, lfs_dir.path()).unwrap();
    let lfs_files = collect_git_tree_files(lfs_dir.path(), &lfs_sha);
    assert_eq!(lfs_files["assets/small.bin"], small_bytes);
    let pointer = String::from_utf8(lfs_files["assets/large.bin"].clone()).unwrap();
    assert_eq!(
        pointer,
        format!(
            "version https://git-lfs.github.com/spec/v1\noid sha256:{expected_large_sha256}\nsize {}\n",
            large_bytes.len()
        )
    );
}

#[test]
fn ket_check_ket_land_and_land_ops_reject_no_write_down_violations() {
    let src = tempdir().unwrap();
    let store = tempdir().unwrap();
    let home = tempdir().unwrap();

    fs::write(
        src.path().join("public_api.ts"),
        "export function greet(x: number): number { return x + 1; }\n",
    )
    .unwrap();
    fs::write(
        src.path().join("secret_pricing.ts"),
        "export function computeMargin(x: number): number { return x * 42; }\n",
    )
    .unwrap();

    let (_, _, alice_kp) = init_ket_workspace_in(store.path(), "alice", Some(home.path())).unwrap();
    let alice_enc = ActorEncryptionKeyPair::generate_bound(&alice_kp).unwrap();
    let mut ws = KetWorkspaceServer::new(src.path(), Some(store.path().to_path_buf()), McpProfile::Full)
        .unwrap()
        .with_key_home(home.path());
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));

    ws.set_module_confidentiality(
        "code/proprietary",
        "secret_pricing",
        ConfidentialityMode::BodyOnly,
        Some(&alice_kp),
        Some(&alice_enc),
        None,
    )
    .unwrap();

    let opaque_id = ws
        .add_confidential_node(
            "code/stealth",
            &stealth_semantic_node(
                "fn_stealth_core",
                "stealth_mod",
                "secretKernel",
                "stealth/core.ts",
                "555",
            ),
            ConfidentialityMode::OpaqueScope,
            Some(&alice_kp),
            Some(&alice_enc),
        )
        .unwrap()
        .encrypted_node_ids[0]
        .clone();

    let check_rejected = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "alice",
                "symbol": "public_api::greet",
                "intent": format!("Call {opaque_id} from public api"),
                "code": "export function greet(x: number): number { return x + 2; }"
            }),
        )
        .unwrap();
    assert_eq!(check_rejected["ok"], false, "{check_rejected}");
    assert_eq!(check_rejected["reason"], "information_flow_violation");

    let land_rejected = signed_call(
        &mut ws,
        "ket_land",
        json!({
            "actorId": "alice",
            "symbol": "public_api::greet",
            "intent": format!("Leak reference to {opaque_id}"),
            "code": "export function greet(x: number): number { return x + 3; }"
        }),
        &alice_kp,
    );
    assert_eq!(land_rejected["ok"], false, "{land_rejected}");
    assert_eq!(land_rejected["reason"], "information_flow_violation");

    let edge_err = ws
        .land_ops_patch_with_signer(
            "alice",
            "Public node calling opaque node",
            ws.repo.frontier_id(),
            vec![],
            vec![GraphOp::MutateBody {
                node_id: "fn_public_api_greet".to_string(),
                new_body: "export function greet(x: number): number { return x + 4; }".to_string(),
                new_edges: vec![Edge {
                    to: opaque_id.clone(),
                    kind: EdgeKind::Calls,
                }],
                new_symbol_spans: Some(vec![]),
                new_blob_ref: None,
            }],
            Some(&alice_kp),
        )
        .unwrap_err();
    assert!(edge_err.contains("Information-flow violation"), "{edge_err}");

    let span_err = ws
        .land_ops_patch_with_signer(
            "alice",
            "Public node span ref to opaque node",
            ws.repo.frontier_id(),
            vec![],
            vec![GraphOp::MutateBody {
                node_id: "fn_public_api_greet".to_string(),
                new_body: "export function greet(x: number): number { return x + 5; }".to_string(),
                new_edges: vec![],
                new_symbol_spans: Some(vec![SymbolSpanRef {
                    start: 16,
                    end: 21,
                    target: SymbolRefTarget::Node {
                        node_id: opaque_id.clone(),
                    },
                    kind: SymbolSpanKind::Reference,
                    binding_mode: SpanBindingMode::Direct,
                }]),
                new_blob_ref: None,
            }],
            Some(&alice_kp),
        )
        .unwrap_err();
    assert!(span_err.contains("Information-flow violation"), "{span_err}");

    let assume_err = ws
        .land_ops_patch_with_signer(
            "alice",
            "Public patch assuming opaque contract",
            ws.repo.frontier_id(),
            vec![Assumption::Contract {
                node_id: opaque_id.clone(),
                expected_contract_hash: "h".to_string(),
                expected_summary: "s".to_string(),
            }],
            vec![GraphOp::MutateBody {
                node_id: "fn_public_api_greet".to_string(),
                new_body: "export function greet(x: number): number { return x + 6; }".to_string(),
                new_edges: vec![],
                new_symbol_spans: Some(vec![]),
                new_blob_ref: None,
            }],
            Some(&alice_kp),
        )
        .unwrap_err();
    assert!(
        assume_err.contains("Information-flow violation"),
        "{assume_err}"
    );

    let ok_body_only = ws
        .land_ops_patch_with_signer(
            "alice",
            "Public node referencing BodyOnly contract stub",
            ws.repo.frontier_id(),
            vec![],
            vec![GraphOp::MutateBody {
                node_id: "fn_public_api_greet".to_string(),
                new_body: "export function greet(x: number): number { return computeMargin(x); }"
                    .to_string(),
                new_edges: vec![Edge {
                    to: "fn_secret_pricing_computeMargin".to_string(),
                    kind: EdgeKind::Calls,
                }],
                new_symbol_spans: Some(vec![]),
                new_blob_ref: None,
            }],
            Some(&alice_kp),
        )
        .unwrap();
    assert!(ok_body_only.is_some());

    let opaque_node = ws.repo.graph.get_node(&opaque_id).unwrap().clone();
    let ok_opaque_dep = ws
        .land_ops_patch_with_signer(
            "alice",
            "Opaque node depending on public node",
            ws.repo.frontier_id(),
            vec![],
            vec![GraphOp::MutateBody {
                node_id: opaque_id,
                new_body: opaque_node.body,
                new_edges: vec![Edge {
                    to: "fn_public_api_greet".to_string(),
                    kind: EdgeKind::Calls,
                }],
                new_symbol_spans: Some(vec![]),
                new_blob_ref: None,
            }],
            Some(&alice_kp),
        )
        .unwrap();
    assert!(ok_opaque_dep.is_some());
}

#[test]
fn metrics_jsonl_webhook_outbox_and_diagnostics_redact_secrets_and_opaque_scopes() {
    let src = tempdir().unwrap();
    let store = tempdir().unwrap();
    let home = tempdir().unwrap();

    fs::write(
        src.path().join("app.ts"),
        "export function run(): number { return 1; }\n",
    )
    .unwrap();

    let (_, _, alice_kp) = init_ket_workspace_in(store.path(), "alice", Some(home.path())).unwrap();
    let alice_enc = ActorEncryptionKeyPair::generate_bound(&alice_kp).unwrap();
    let mut ws = KetWorkspaceServer::new(src.path(), Some(store.path().to_path_buf()), McpProfile::Full)
        .unwrap()
        .with_key_home(home.path());
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
    ws.set_webhook_auto_dispatch(false);

    let secret_plain = "s3cr3t/webhook+diag=778899!";
    let secret_b64 = B64.encode(secret_plain.as_bytes());
    let secret_url = "s3cr3t%2Fwebhook%2Bdiag%3D778899%21";
    ws.set_secret(
        SetSecretRequest {
            key_name: "PROD_SIGNING_SECRET".to_string(),
            env_name: "prod".to_string(),
            scope_id: "secrets/prod".to_string(),
            value_kind: SecretValueKind::Secret,
            plaintext_value: secret_plain.as_bytes().to_vec(),
            description: None,
            required_envs: vec!["prod".to_string()],
            default_value: None,
            client_exposed: false,
            rotation_ttl_secs: None,
        },
        Some(&alice_kp),
        Some(&alice_enc),
    )
    .unwrap();

    let opaque_id = ws
        .add_confidential_node(
            "code/stealth",
            &stealth_semantic_node(
                "fn_stealth_diag",
                "stealth_vault",
                "secretVaultFn",
                "stealth/vault.ts",
                "424242",
            ),
            ConfidentialityMode::OpaqueScope,
            Some(&alice_kp),
            Some(&alice_enc),
        )
        .unwrap()
        .encrypted_node_ids[0]
        .clone();

    ws.metrics.record(
        "verify",
        Some(12.5),
        format!(
            "secret={secret_plain} url={secret_url} b64={secret_b64} opaque={opaque_id} sym=secretVaultFn path=stealth/vault.ts"
        ),
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let received_bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let received_clone = Arc::clone(&received_bodies);
    let server_thread = thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = vec![0u8; 16384];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                if let Some((_, body)) = req.split_once("\r\n\r\n") {
                    received_clone.lock().unwrap().push(body.to_string());
                }
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        }
    });

    ws.add_deploy_webhook(format!("http://{addr}/hook"));
    let sensitive_slug = format!("pv-{secret_plain}-secretVaultFn-{opaque_id}");
    let create_pv = signed_action_call(
        &mut ws,
        "ket_preview_create",
        json!({
            "actorId": "alice",
            "slug": sensitive_slug,
            "baseEnv": "dev",
            "patchIds": []
        }),
        &alice_kp,
    );
    assert_eq!(create_pv["ok"], true, "{create_pv}");
    let deploy_pv = signed_action_call(
        &mut ws,
        "ket_preview_set_deployment",
        json!({
            "actorId": "alice",
            "slug": sensitive_slug,
            "status": "ready",
            "previewUrl": format!("https://preview.example.com/stealth/vault.ts?token={secret_url}&sym=secretVaultFn"),
            "detail": "ready"
        }),
        &alice_kp,
    );
    assert_eq!(deploy_pv["ok"], true, "{deploy_pv}");
    ws.land_ops_patch_with_signer(
        "alice",
        "Trigger preview rebase webhook",
        ws.repo.frontier_id(),
        vec![],
        vec![GraphOp::MutateBody {
            node_id: "fn_app_run".to_string(),
            new_body: "export function run(): number { return 2; }".to_string(),
            new_edges: vec![],
            new_symbol_spans: Some(vec![]),
            new_blob_ref: None,
        }],
        Some(&alice_kp),
    )
    .unwrap();
    ws.persist_all().unwrap();

    let metrics_disk = fs::read_to_string(store.path().join(".ket/metrics.jsonl")).unwrap();
    let outbox_disk = fs::read_to_string(store.path().join(".ket/webhook_outbox.json")).unwrap();
    for (label, text) in [("metrics.jsonl", &metrics_disk), ("webhook_outbox.json", &outbox_disk)] {
        for forbidden in [
            secret_plain,
            secret_b64.as_str(),
            secret_url,
            opaque_id.as_str(),
            "stealth_vault",
            "secretVaultFn",
            "stealth/vault.ts",
        ] {
            assert!(
                !text.contains(forbidden),
                "{label} leaked forbidden value '{forbidden}': {text}"
            );
        }
        assert!(text.contains(REDACTED_SECRET_MARKER), "{label}: {text}");
        assert!(
            text.contains(REDACTED_OPAQUE_SCOPE_MARKER),
            "{label}: {text}"
        );
    }

    let flush = ws.flush_webhook_outbox_force().unwrap();
    assert!(flush.delivered >= 1, "{flush:?}");
    let _ = server_thread.join();
    let http_bodies = received_bodies.lock().unwrap();
    assert!(!http_bodies.is_empty());
    let delivered_combined = http_bodies.join("\n");
    for forbidden in [
        secret_plain,
        secret_b64.as_str(),
        secret_url,
        opaque_id.as_str(),
        "stealth_vault",
        "secretVaultFn",
        "stealth/vault.ts",
    ] {
        assert!(
            !delivered_combined.contains(forbidden),
            "delivered HTTP webhook payload leaked '{forbidden}': {delivered_combined}"
        );
    }

    let leaked_plain = secret_plain.to_string();
    let leaked_b64 = secret_b64.clone();
    let leaked_url = secret_url.to_string();
    let leaked_oid = opaque_id.clone();
    ws.set_custom_verifier(Some(Arc::new(move |_graph, _witnesses| VerificationResult {
        ok: false,
        type_errors: vec![format!(
            "error in stealth/vault.ts ({leaked_oid}): secretVaultFn leaked {leaked_plain} / {leaked_url}"
        )],
        witness_results: vec![WitnessResult {
            witness_id: "w_diag".to_string(),
            description: format!("witness for stealth_vault {leaked_plain}"),
            passed: false,
            error: Some(format!("b64={leaked_b64} opaque={leaked_oid} fn=secretVaultFn")),
            sandbox: None,
            counterexample: None,
        }],
        timings: VerificationTimings::default(),
        sandbox: None,
    })));

    let bypass_before = ws.verification_cache.stats().bypassed_non_deterministic;
    let diag_res = ws
        .verify_for_actor(
            &ws.repo.graph,
            &[Witness {
                id: "w_diag".to_string(),
                description: "test".to_string(),
                code: "true".to_string(),
                target_nodes: vec!["fn_app_run".to_string()],
            }],
            "alice",
            None,
            Some("prod"),
            Some(&alice_enc),
            true,
        )
        .unwrap();
    assert!(ws.verification_cache.stats().bypassed_non_deterministic > bypass_before);
    let diag_json = serde_json::to_string(&diag_res).unwrap();
    for forbidden in [
        secret_plain,
        secret_b64.as_str(),
        secret_url,
        opaque_id.as_str(),
        "stealth_vault",
        "secretVaultFn",
        "stealth/vault.ts",
    ] {
        assert!(
            !diag_json.contains(forbidden),
            "verification diagnostic leaked '{forbidden}': {diag_json}"
        );
    }
    assert!(diag_json.contains(REDACTED_SECRET_MARKER));
    assert!(diag_json.contains(REDACTED_OPAQUE_SCOPE_MARKER));

    let bob_kp = ActorKeyPair::generate("bob").unwrap();
    ws.register_public_key_agent(
        "bob",
        &bob_kp.public_key_b64,
        CapabilityPolicy {
            allowed_read_modules: vec!["*".to_string()],
            allowed_secret_scopes: vec![],
            ..CapabilityPolicy::default()
        },
    );
    let pub_diag = ws.verify_graph(&ws.repo.graph, &[]);
    let pub_diag_json = serde_json::to_string(&pub_diag).unwrap();
    assert!(!pub_diag_json.contains(secret_plain));
    assert!(!pub_diag_json.contains("stealth/vault.ts"));
    assert!(!pub_diag_json.contains("secretVaultFn"));
}
