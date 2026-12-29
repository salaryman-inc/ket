//! Regression tests for Issue #314: exact persisted graph reopen without live source
//! files and confidentiality preservation (`BodyOnly` / `OpaqueScope`) with `SourceLayout`.

use ket_core::ConfidentialityMode;
use ket_crypto::{ActorEncryptionKeyPair, ActorKeyPair, CapabilityPolicy};
use ket_daemon::{init_ket_workspace_in, open_lens_for_actor, KetWorkspaceServer, McpProfile};
use std::fs;
use std::sync::Arc;
use tempfile::tempdir;

#[test]
fn persisted_graph_reopen_exports_exact_ts_and_rust_bytes_after_source_deleted() {
    let src = tempdir().unwrap();
    let store = tempdir().unwrap();
    let home = tempdir().unwrap();

    fs::create_dir_all(src.path().join("web")).unwrap();
    fs::create_dir_all(src.path().join("core/src")).unwrap();

    let ts_util = "/* Copyright */\n\nexport function doubleVal(x: number): number {\n  return x * 2;\n}\n";
    let ts_main = "/* Header */\n\nimport {\n  doubleVal as dbl,\n} from './util';\n\nexport function run(x: number): number {\r\n  return dbl(x);\r\n}\r\n/* EOF */";
    let rs_lib = "// Leading comment\n#![allow(dead_code)]\n//! Doc 1\n//!\n//! Doc 2\n\nmod calc;\n\npub use calc::total;\n";
    let rs_calc = "use crate::{\n    rate::RATE,\n};\n\npub fn total(x: i64) -> i64 {\n    x * RATE\n}\n";
    let rs_rate = "pub const RATE: i64 = 7;";

    let files = [
        ("web/util.ts", ts_util.as_bytes()),
        ("web/main.ts", ts_main.as_bytes()),
        ("core/src/lib.rs", rs_lib.as_bytes()),
        ("core/src/calc.rs", rs_calc.as_bytes()),
        ("core/src/rate.rs", rs_rate.as_bytes()),
    ];
    for (rel, bytes) in files {
        fs::write(src.path().join(rel), bytes).unwrap();
    }

    init_ket_workspace_in(store.path(), "alice", Some(home.path())).unwrap();
    let ws = KetWorkspaceServer::new(src.path(), Some(store.path().to_path_buf()), McpProfile::Full)
        .unwrap()
        .with_key_home(home.path());
    let merkle_before = ws.repo.graph.merkle_root_hex();
    drop(ws);

    drop(src);
    let empty_src = tempdir().unwrap();

    let reopened = KetWorkspaceServer::new(
        empty_src.path(),
        Some(store.path().to_path_buf()),
        McpProfile::Full,
    )
    .unwrap()
    .with_key_home(home.path());
    assert_eq!(reopened.repo.graph.merkle_root_hex(), merkle_before);

    let out = tempdir().unwrap();
    reopened
        .registry
        .export_polyglot_graph(&reopened.repo.graph, out.path())
        .unwrap();

    for (rel, expected_bytes) in files {
        let actual = fs::read(out.path().join(rel)).unwrap();
        assert_eq!(
            actual,
            expected_bytes,
            "persisted reopen mismatch for {rel}:\nexpected:\n{}\nactual:\n{}",
            String::from_utf8_lossy(expected_bytes),
            String::from_utf8_lossy(&actual)
        );
    }
}

#[test]
fn body_only_and_opaque_confidentiality_clear_plaintext_layout_and_restore_on_decrypt() {
    let src = tempdir().unwrap();
    let store = tempdir().unwrap();
    let home = tempdir().unwrap();

    let ts_secret_src = "/* CONFIDENTIAL_TS_HEADER_TOKEN */\n\nexport function secretPrice(x: number): number {\n  return x * 99991;\n}\n";
    let ts_caller_src = "/* Caller header */\n\nimport { secretPrice } from './secret_ts.ts';\n\nexport function quote(x: number): number {\n  return secretPrice(x) + 1;\n}\n";
    let rs_secret_src = "// CONFIDENTIAL_RS_HEADER_TOKEN\n\npub fn secret_margin(x: i64) -> i64 {\n    x * 77773\n}\n";
    let ts_opaque_src = "/* OPAQUE_ONLY_MARKER */\n\nexport function hiddenVault(): string {\n  return 'VAULT_PLAIN_SECRET';\n}\n";

    fs::create_dir_all(src.path().join("src")).unwrap();
    fs::write(src.path().join("secret_ts.ts"), ts_secret_src).unwrap();
    fs::write(src.path().join("caller_ts.ts"), ts_caller_src).unwrap();
    fs::write(src.path().join("opaque_ts.ts"), ts_opaque_src).unwrap();
    fs::write(src.path().join("src/secret_rs.rs"), rs_secret_src).unwrap();

    let (_, _, alice_kp) = init_ket_workspace_in(store.path(), "alice", Some(home.path())).unwrap();
    let alice_enc = ActorEncryptionKeyPair::generate_bound(&alice_kp).unwrap();
    let mut ws =
        KetWorkspaceServer::new(src.path(), Some(store.path().to_path_buf()), McpProfile::Full)
            .unwrap()
            .with_key_home(home.path());
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));

    let guest_kp = ActorKeyPair::generate("guest").unwrap();
    ws.register_public_key_agent(
        "guest",
        &guest_kp.public_key_b64,
        CapabilityPolicy {
            allowed_read_modules: vec!["*".to_string()],
            allowed_secret_scopes: vec![],
            ..CapabilityPolicy::default()
        },
    );

    ws.set_module_confidentiality(
        "code/ts-body",
        "secret_ts",
        ConfidentialityMode::BodyOnly,
        Some(&alice_kp),
        Some(&alice_enc),
        None,
    )
    .unwrap();
    ws.set_module_confidentiality(
        "code/rs-body",
        "secret_rs",
        ConfidentialityMode::BodyOnly,
        Some(&alice_kp),
        Some(&alice_enc),
        None,
    )
    .unwrap();
    ws.set_module_confidentiality(
        "code/ts-opaque",
        "opaque_ts",
        ConfidentialityMode::OpaqueScope,
        Some(&alice_kp),
        Some(&alice_enc),
        None,
    )
    .unwrap();

    let serialized = serde_json::to_string(&ws.repo.graph).unwrap();
    for forbidden in [
        "CONFIDENTIAL_TS_HEADER_TOKEN",
        "99991",
        "CONFIDENTIAL_RS_HEADER_TOKEN",
        "77773",
        "OPAQUE_ONLY_MARKER",
        "VAULT_PLAIN_SECRET",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "confidential plaintext '{forbidden}' leaked into persisted graph JSON"
        );
    }

    for node in ws.repo.graph.get_nodes_by_module("secret_ts") {
        assert!(node.is_body_only());
        assert!(node.source_layout.is_none());
        assert!(node.leading_trivia.is_none());
    }
    for node in ws.repo.graph.get_nodes_by_module("secret_rs") {
        assert!(node.is_body_only());
        assert!(node.source_layout.is_none());
        assert!(node.leading_trivia.is_none());
    }

    let guest_lens = tempdir().unwrap();
    let guest_policy = ws.effective_actor_policy("guest").unwrap();
    open_lens_for_actor(&ws, guest_lens.path(), &guest_policy, None).unwrap();

    let ts_stub = fs::read_to_string(guest_lens.path().join("secret_ts.d.ts")).unwrap();
    assert!(ts_stub.contains("export declare function secretPrice"));
    assert!(!ts_stub.contains("99991") && !ts_stub.contains("CONFIDENTIAL_TS_HEADER_TOKEN"));
    assert!(!guest_lens.path().join("secret_ts.ts").exists());

    let caller_exported = fs::read_to_string(guest_lens.path().join("caller_ts.ts")).unwrap();
    assert!(
        caller_exported.contains("import { secretPrice } from \"./secret_ts\";"),
        "expected caller of BodyOnly TS module to emit stub specifier:\n{caller_exported}"
    );

    let rs_stub = fs::read_to_string(guest_lens.path().join("src/secret_rs.rs")).unwrap();
    assert!(rs_stub.contains("unimplemented!(\"ket:encrypted\")"));
    assert!(!rs_stub.contains("77773") && !rs_stub.contains("CONFIDENTIAL_RS_HEADER_TOKEN"));

    assert!(!guest_lens.path().join("opaque_ts.ts").exists());
    assert!(!guest_lens.path().join("opaque_ts.d.ts").exists());

    let auth_lens = tempdir().unwrap();
    let alice_policy = ws.effective_actor_policy("alice").unwrap();
    open_lens_for_actor(&ws, auth_lens.path(), &alice_policy, Some(&alice_enc)).unwrap();

    assert_eq!(
        fs::read_to_string(auth_lens.path().join("secret_ts.ts")).unwrap(),
        ts_secret_src
    );
    assert_eq!(
        fs::read_to_string(auth_lens.path().join("caller_ts.ts")).unwrap(),
        ts_caller_src
    );
    assert_eq!(
        fs::read_to_string(auth_lens.path().join("opaque_ts.ts")).unwrap(),
        ts_opaque_src
    );
    assert_eq!(
        fs::read_to_string(auth_lens.path().join("src/secret_rs.rs")).unwrap(),
        rs_secret_src
    );
}

#[test]
fn persisted_checkout_without_original_files_projects_incremental_rs_and_ts_edits() {
    let src = tempdir().unwrap();
    let store = tempdir().unwrap();
    let home = tempdir().unwrap();

    fs::create_dir_all(src.path().join("web")).unwrap();
    fs::create_dir_all(src.path().join("core/src")).unwrap();

    let ts_util = "/* Util */\r\n\r\nexport function helper(x: number): number {\r\n  return x * 2;\r\n}\r\n";
    let ts_main = "/* Main header */\r\n\"use client\";\r\n\r\nimport {\r\n  helper as dbl,\r\n} from './util';\r\n\r\n/** First fn */\r\nexport function first(x: number): number {\r\n  return dbl(x);\r\n}\r\n\r\n/** Second fn */\r\nexport function second(x: number): number {\r\n  return x + 1;\r\n}\r\n/* EOF */";
    let rs_rate = "// Rate module\n\npub const RATE: i64 = 7;\n";
    let rs_calc = "// Calc header\n#![allow(dead_code)]\n\nuse crate::rate::RATE;\n\n/// First rust fn\n#[inline]\npub fn first(x: i64) -> i64 {\n    x * RATE\n}\n\n/// Second rust fn\npub fn second(x: i64) -> i64 {\n    x + RATE\n}\n/* rs EOF */\n";

    fs::write(src.path().join("web/util.ts"), ts_util).unwrap();
    fs::write(src.path().join("web/main.ts"), ts_main).unwrap();
    fs::write(src.path().join("core/src/rate.rs"), rs_rate).unwrap();
    fs::write(src.path().join("core/src/calc.rs"), rs_calc).unwrap();

    init_ket_workspace_in(store.path(), "alice", Some(home.path())).unwrap();
    let ws = KetWorkspaceServer::new(src.path(), Some(store.path().to_path_buf()), McpProfile::Full)
        .unwrap()
        .with_key_home(home.path());
    drop(ws);
    drop(src);

    let empty_src = tempdir().unwrap();
    let reopened = KetWorkspaceServer::new(
        empty_src.path(),
        Some(store.path().to_path_buf()),
        McpProfile::Full,
    )
    .unwrap()
    .with_key_home(home.path());

    let ts_first_id = reopened
        .repo
        .graph
        .find_by_module_and_name("web__main", "first")
        .unwrap()
        .id
        .clone();
    let rs_first_id = reopened
        .repo
        .graph
        .find_by_module_and_name("core__src__calc", "first")
        .unwrap()
        .id
        .clone();
    let rs_rate_id = reopened
        .repo
        .graph
        .find_by_module_and_name("core__src__rate", "RATE")
        .unwrap()
        .id
        .clone();

    let mut mutated = reopened.repo.graph.clone();
    mutated
        .apply_op(&ket_core::GraphOp::RemoveNode {
            node_id: ts_first_id,
        })
        .unwrap();
    mutated
        .apply_op(&ket_core::GraphOp::RemoveNode {
            node_id: rs_first_id,
        })
        .unwrap();
    mutated
        .apply_op(&ket_core::GraphOp::RenameSymbol {
            node_id: rs_rate_id,
            new_name: "TAX_RATE".to_string(),
        })
        .unwrap();

    let out = tempdir().unwrap();
    reopened
        .registry
        .export_polyglot_graph(&mutated, out.path())
        .unwrap();

    assert_eq!(
        fs::read_to_string(out.path().join("web/main.ts")).unwrap(),
        "/* Main header */\r\n\"use client\";\r\n\r\n/** Second fn */\r\nexport function second(x: number): number {\r\n  return x + 1;\r\n}\r\n/* EOF */"
    );
    assert_eq!(
        fs::read_to_string(out.path().join("core/src/calc.rs")).unwrap(),
        "// Calc header\n#![allow(dead_code)]\n\nuse crate::rate::TAX_RATE;\n\n/// Second rust fn\npub fn second(x: i64) -> i64 {\n    x + TAX_RATE\n}\n/* rs EOF */\n"
    );
    assert_eq!(
        fs::read_to_string(out.path().join("core/src/rate.rs")).unwrap(),
        "// Rate module\n\npub const TAX_RATE: i64 = 7;\n"
    );
    assert_eq!(
        fs::read_to_string(out.path().join("web/util.ts")).unwrap(),
        ts_util
    );
}
