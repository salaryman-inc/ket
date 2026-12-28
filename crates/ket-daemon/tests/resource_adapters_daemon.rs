//! End-to-end `ket-daemon` integration tests for Issue #161 verifying that
//! deterministic `i18n` locale key-parity, JSON schema contracts, and Markdown/MDX
//! documentation link integrity fail closed inside `ket_check`.

use ket_core::{
    NodeKind, SemanticGraph, VerificationResult, VerificationTimings, Witness,
};
use ket_crypto::{ActorKeyPair, CapabilityPolicy};
use ket_daemon::{KetWorkspaceServer, McpProfile};
use serde_json::json;
use std::fs;
use std::path::Path;
use std::sync::Arc;

fn write_file(root: &Path, rel: &str, bytes: impl AsRef<[u8]>) {
    let dest = root.join(rel);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(dest, bytes).unwrap();
}

fn attach_fast_ok_verifier(ws: &mut KetWorkspaceServer) {
    ws.set_custom_verifier(Some(Arc::new(|_: &SemanticGraph, _: &[Witness]| {
        VerificationResult {
            ok: true,
            type_errors: Vec::new(),
            witness_results: Vec::new(),
            timings: VerificationTimings::default(),
            sandbox: None,
        }
    })));
}

#[test]
fn ket_check_fails_closed_on_i18n_locale_parity_and_json_schema_breaks() {
    let tmp = tempfile::tempdir().unwrap();
    let store_dir = tempfile::tempdir().unwrap();
    let root = tmp.path();

    write_file(
        root,
        "src/app.ts",
        "export function greet(label: string): string {\n  return label;\n}\n",
    );
    write_file(
        root,
        "i18n/en.json",
        "{\n  \"auth\": {\n    \"login\": \"Sign in\",\n    \"logout\": \"Sign out\"\n  }\n}\n",
    );
    write_file(
        root,
        "i18n/ja.json",
        "{\n  \"auth\": {\n    \"login\": \"ログイン\",\n    \"logout\": \"ログアウト\"\n  }\n}\n",
    );
    write_file(
        root,
        "config.schema.json",
        "{\n  \"type\": \"object\",\n  \"required\": [\"service\", \"port\"],\n  \"properties\": {\n    \"service\": { \"type\": \"string\" },\n    \"port\": { \"type\": \"integer\" }\n  }\n}\n",
    );
    write_file(
        root,
        "config.json",
        "{\n  \"$schema\": \"./config.schema.json\",\n  \"service\": \"checkout\",\n  \"port\": 3000\n}\n",
    );

    let mut ws = KetWorkspaceServer::new(
        root,
        Some(store_dir.path().to_path_buf()),
        McpProfile::Full,
    )
    .unwrap();
    attach_fast_ok_verifier(&mut ws);
    for actor in ["agent-i18n", "agent-cfg"] {
        let key = ActorKeyPair::generate(actor).unwrap();
        ws.register_public_key_agent(actor, &key.public_key_b64, CapabilityPolicy::default());
    }

    let en_id = ws
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.kind == NodeKind::Asset && n.file_path.as_deref() == Some("i18n/en.json"))
        .unwrap()
        .id
        .clone();
    let cfg_id = ws
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.kind == NodeKind::Asset && n.file_path.as_deref() == Some("config.json"))
        .unwrap()
        .id
        .clone();

    let clean_check = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "agent-i18n",
                "nodeId": en_id,
                "code": "{\n  \"auth\": {\n    \"login\": \"Log in\",\n    \"logout\": \"Log out\"\n  }\n}\n"
            }),
        )
        .unwrap();
    assert_eq!(
        clean_check["ok"],
        json!(true),
        "Value-only locale edit preserving key parity should pass ket_check: {clean_check}"
    );

    let broken_parity = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "agent-i18n",
                "nodeId": en_id,
                "code": "{\n  \"auth\": {\n    \"login\": \"Sign in\",\n    \"logout\": \"Sign out\"\n  },\n  \"checkout\": {\n    \"coupon\": \"Apply coupon\"\n  }\n}\n"
            }),
        )
        .unwrap();
    assert_eq!(
        broken_parity["ok"],
        json!(false),
        "Missing sibling locale key must fail closed in ket_check: {broken_parity}"
    );
    let has_causal_conflict = broken_parity["causalConflicts"]
        .as_array()
        .is_some_and(|arr| !arr.is_empty());
    let has_parity_witness = broken_parity["verification"]["witnessResults"]
        .as_array()
        .is_some_and(|arr| {
            arr.iter()
                .any(|w| w["witnessId"] == ket_lang::LOCALE_PARITY_WITNESS_ID && w["passed"] == false)
        });
    assert!(
        has_causal_conflict || has_parity_witness,
        "Expected CausalConflict or failing locale parity witness: {broken_parity}"
    );

    let broken_schema = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "agent-cfg",
                "nodeId": cfg_id,
                "code": "{\n  \"$schema\": \"./config.schema.json\",\n  \"service\": \"checkout\"\n}\n"
            }),
        )
        .unwrap();
    assert_eq!(
        broken_schema["ok"],
        json!(false),
        "Missing required JSON schema key must fail closed in ket_check: {broken_schema}"
    );
    assert!(
        broken_schema["verification"]["witnessResults"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|w| {
                w["witnessId"] == ket_lang::SCHEMA_CONTRACT_WITNESS_ID
                    && w["passed"] == false
                    && w["error"]
                        .as_str()
                        .is_some_and(|msg| msg.contains("port"))
            })),
        "Expected failing JSON schema witness naming missing 'port': {broken_schema}"
    );
}

#[test]
fn ket_check_fails_closed_on_broken_markdown_file_and_image_references() {
    let tmp = tempfile::tempdir().unwrap();
    let store_dir = tempfile::tempdir().unwrap();
    let root = tmp.path();

    write_file(
        root,
        "src/app.ts",
        "export function main(): number {\n  return 42;\n}\n",
    );
    write_file(
        root,
        "docs/guide.md",
        "# Guide\n\nSee [Setup](./setup.md) and ![Arch](./diagram.png).\n",
    );
    write_file(root, "docs/setup.md", "# Setup\n\nReady.\n");
    write_file(
        root,
        "docs/diagram.png",
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00",
    );

    let mut ws = KetWorkspaceServer::new(
        root,
        Some(store_dir.path().to_path_buf()),
        McpProfile::Full,
    )
    .unwrap();
    attach_fast_ok_verifier(&mut ws);
    for actor in ["agent-i18n", "agent-cfg"] {
        let key = ActorKeyPair::generate(actor).unwrap();
        ws.register_public_key_agent(actor, &key.public_key_b64, CapabilityPolicy::default());
    }

    let guide_id = ws
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.kind == NodeKind::Asset && n.file_path.as_deref() == Some("docs/guide.md"))
        .unwrap()
        .id
        .clone();
    let docs_key = ActorKeyPair::generate("agent-docs").unwrap();
    ws.register_public_key_agent(
        "agent-docs",
        &docs_key.public_key_b64,
        CapabilityPolicy::default(),
    );

    let ok_check = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "agent-docs",
                "nodeId": guide_id,
                "code": "# Guide\n\nUpdated text linking [Setup](./setup.md) and ![Arch](./diagram.png).\n"
            }),
        )
        .unwrap();
    assert_eq!(
        ok_check["ok"],
        json!(true),
        "Valid markdown links should pass ket_check: {ok_check}"
    );

    let broken_link = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "agent-docs",
                "nodeId": guide_id,
                "code": "# Guide\n\nSee [Missing](./missing.md) and ![Deleted](./deleted.png).\n"
            }),
        )
        .unwrap();
    assert_eq!(
        broken_link["ok"],
        json!(false),
        "Broken markdown links must fail closed in ket_check: {broken_link}"
    );
    assert!(
        broken_link["verification"]["witnessResults"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|w| {
                w["witnessId"] == ket_lang::DOC_LINKS_WITNESS_ID
                    && w["passed"] == false
                    && w["error"]
                        .as_str()
                        .is_some_and(|msg| msg.contains("missing.md") && msg.contains("deleted.png"))
            })),
        "Expected failing doc links witness naming missing.md and deleted.png: {broken_link}"
    );
}
