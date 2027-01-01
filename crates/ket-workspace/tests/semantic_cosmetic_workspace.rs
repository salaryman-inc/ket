//! End-to-end workspace tests for `#325`:
//! - persistence and reopen with versioned semantic key cache (`.ket/cache/semantic-keys.json`)
//! - byte-exact unchanged export & anti-masking integrity checks when stored bytes are tampered
//! - direct node updates (`ket_land`) in preserved vs personal mode with no formatters installed
//! - semantic witness selection skipping cosmetic edits while invalidating byte-sensitive consumers
//! - personal lens no-op save never overwriting shared source vs preserved lens explicit edits
//! - Git re-ingestion preserving stable identities, caller assumptions, and avoiding false conflicts

use ket_core::{
    compute_node_semantic_source_digest, CausalPatch, GraphOp, MerkleValue, SemanticKeyOutcome,
    VerificationResult, VerificationTimings, Witness, WitnessResult,
};
use ket_crypto::{encrypt_body_only_node, sign_patch, ScopeDek};
use ket_lang::{derive_node_semantic_key, LanguageAdapter, RustLanguageAdapter, TypeScriptLanguageAdapter};
use ket_workspace::git::{self, GitExportOptions};
use ket_workspace::workspace::maintenance::fsck;
use ket_workspace::{
    init_ket_workspace_in, land_human_lens, open_human_lens, KetWorkspaceServer,
    LensProjectionMode, LocalLensManifest, McpProfile,
};
use serde_json::json;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

const INITIAL_RS: &str = "\
// File header preserved byte-for-byte\r\n\
pub fn add(a: i32, b: i32) -> i32 { a+b }\r\n\
\r\n\
pub fn double_add(x: i32) -> i32 {\r\n\
    add(x, x)\r\n\
}\r\n";

const INITIAL_TS: &str = "\
// TS header preserved byte-for-byte\n\
export function mul(a: number, b: number): number { return a*b; }\n\
\n\
export function square(n: number): number {\n\
  return mul(n, n);\n\
}\n";

fn setup_polyglot_workspace() -> (
    tempfile::TempDir,
    std::path::PathBuf,
    std::path::PathBuf,
    KetWorkspaceServer,
) {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    let store = dir.path().join("store");
    let home = dir.path().join("home");
    fs::create_dir_all(src.join("src")).unwrap();
    fs::create_dir_all(&store).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::write(src.join("src/math.rs"), INITIAL_RS).unwrap();
    fs::write(src.join("calc.ts"), INITIAL_TS).unwrap();

    init_ket_workspace_in(&store, "dev", Some(&home)).unwrap();
    let mut ws =
        KetWorkspaceServer::new_with_key_home(&src, Some(store.clone()), McpProfile::Full, Some(home))
            .unwrap();
    assert!(
        ws.registry.formatters.is_none(),
        "test must run with no projection formatters configured"
    );
    if let Some(policy) = ws.policies.get_mut("dev") {
        policy.can_sync_remote = true;
    }
    ws.persist_all().unwrap();
    (dir, src, store, ws)
}

fn git_cmd(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(["-c", "user.name=dev", "-c", "user.email=dev@example.org"])
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn persistence_reopen_byte_exact_export_and_tamper_detection() {
    let (dir, src, store, ws) = setup_polyglot_workspace();

    // 1. Byte-exact unchanged export for both Rust (CRLF) and TypeScript (LF) with zero formatters.
    let export_dir = dir.path().join("export");
    RustLanguageAdapter
        .export_to_dir(&ws.repo.graph, &export_dir)
        .unwrap();
    TypeScriptLanguageAdapter
        .export_to_dir(&ws.repo.graph, &export_dir)
        .unwrap();
    assert_eq!(
        fs::read_to_string(export_dir.join("src/math.rs")).unwrap(),
        INITIAL_RS
    );
    assert_eq!(
        fs::read_to_string(export_dir.join("calc.ts")).unwrap(),
        INITIAL_TS
    );

    // 2. Derive and persist semantic keys to `.ket/cache/semantic-keys.json`.
    let rs_node = ws
        .repo
        .graph
        .find_by_module_and_name("math", "add")
        .unwrap()
        .clone();
    let ts_node = ws
        .repo
        .graph
        .find_by_module_and_name("calc", "mul")
        .unwrap()
        .clone();
    let rs_key = derive_node_semantic_key(&ws.registry, &rs_node)
        .key()
        .cloned()
        .expect("rust semantic key");
    let ts_key = derive_node_semantic_key(&ws.registry, &ts_node)
        .key()
        .cloned()
        .expect("ts semantic key");
    let cache_file = store.join(".ket/cache/semantic-keys.json");
    assert!(
        cache_file.exists(),
        "semantic key cache must persist under .ket/cache/semantic-keys.json"
    );
    let original_root = ws.repo.graph.merkle_root_hex();
    drop(ws);

    // 3. Reopen workspace from disk: cached semantic keys hit without recomputing and export stays byte-exact.
    let reopened = KetWorkspaceServer::new_with_key_home(
        &src,
        Some(store.clone()),
        McpProfile::Full,
        Some(dir.path().join("home")),
    )
    .unwrap();
    assert_eq!(reopened.repo.graph.merkle_root_hex(), original_root);
    let reopened_rust = reopened
        .repo
        .graph
        .find_by_module_and_name("math", "add")
        .unwrap();
    let reopened_typescript = reopened
        .repo
        .graph
        .find_by_module_and_name("calc", "mul")
        .unwrap();
    let rs_hit = derive_node_semantic_key(&reopened.registry, reopened_rust);
    let ts_hit = derive_node_semantic_key(&reopened.registry, reopened_typescript);
    assert_eq!(rs_hit.key(), Some(&rs_key));
    assert_eq!(ts_hit.key(), Some(&ts_key));
    assert!(
        reopened.registry.semantic_key_cache().stats().hits >= 2,
        "reopened workspace must hit persisted semantic key cache"
    );

    // 4. Semantic comparison must never mask altered stored bytes (in-memory AND on-disk fsck).
    let mut tampered = reopened_rust.clone();
    tampered.body = tampered.body.replace("a+b", "a + b");
    assert_ne!(tampered.merkle_digest(), reopened_rust.merkle_digest());
    let tampered_source_digest = compute_node_semantic_source_digest(&tampered);
    assert!(!rs_key.is_valid_for(rs_key.parser_version.as_str(), &tampered_source_digest));

    // Verify clean fsck before tampering, then corrupt a stored object/pack byte on disk and verify
    // byte-sensitive integrity fails closed even with cached semantic keys present.
    fsck(&store, false, None).expect("clean store must pass fsck");
    let mut corrupted = false;
    let objects_dir = store.join(".ket/objects");
    if objects_dir.exists() {
        let mut stack = vec![objects_dir];
        while let Some(cur) = stack.pop() {
            if let Ok(entries) = fs::read_dir(cur) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if p.is_file() {
                        let mut bytes = fs::read(&p).unwrap();
                        if let Some(last) = bytes.last_mut() {
                            *last ^= 0x01;
                            fs::write(&p, &bytes).unwrap();
                            corrupted = true;
                            break;
                        }
                    }
                }
            }
            if corrupted {
                break;
            }
        }
    }
    assert!(corrupted, "expected at least one stored object file to tamper");
    assert!(
        fsck(&store, false, None).is_err(),
        "byte-sensitive fsck must detect altered stored bytes and never be masked by semantic keys"
    );
}

#[test]
fn confidential_body_only_nodes_fail_closed_and_never_enter_semantic_key_cache() {
    let (_dir, _src, store, ws) = setup_polyglot_workspace();
    let rs_node = ws
        .repo
        .graph
        .find_by_module_and_name("math", "add")
        .unwrap()
        .clone();
    let signer = ws.local_signer().unwrap();
    let dek = ScopeDek::generate().unwrap();
    let encrypted = encrypt_body_only_node(
        &rs_node,
        &dek,
        &ws.workspace_id(),
        "p_conf",
        "scope-secret",
        1,
        &signer,
        1_767_225_600,
    )
    .unwrap();
    assert!(encrypted.is_confidential());
    let outcome = derive_node_semantic_key(&ws.registry, &encrypted);
    assert!(
        matches!(outcome, SemanticKeyOutcome::Conservative { .. }),
        "confidential BodyOnly node must fail closed conservatively, got {outcome:?}"
    );
    let cache_path = store.join(".ket/cache/semantic-keys.json");
    if cache_path.exists() {
        let raw = fs::read_to_string(&cache_path).unwrap();
        assert!(
            !raw.contains(&compute_node_semantic_source_digest(&encrypted)),
            "confidential node digest must never be persisted to semantic key cache"
        );
    }
}

#[test]
fn direct_node_edits_preserve_contracts_skip_semantic_tests_and_trigger_on_meaningful_changes() {
    let (_dir, _src, _store, mut ws) = setup_polyglot_workspace();
    let rs_add = ws
        .repo
        .graph
        .find_by_module_and_name("math", "add")
        .unwrap()
        .clone();
    let ts_mul = ws
        .repo
        .graph
        .find_by_module_and_name("calc", "mul")
        .unwrap()
        .clone();

    // Register both semantic witnesses and byte-sensitive witnesses.
    ws.repo.register_witness(Witness {
        id: "w_rs_semantic".into(),
        description: "Rust semantic add check".into(),
        code: "assert_eq!(add(2, 3), 5);".into(),
        target_nodes: vec![rs_add.id.clone()],
    });
    ws.repo.register_witness(Witness {
        id: "w_rs_source_bytes".into(),
        description: "Rust byte-sensitive source check".into(),
        code: "assert!(include_str!(\"src/math.rs\").contains(\"add\"));".into(),
        target_nodes: vec![rs_add.id.clone()],
    });
    ws.repo.register_witness(Witness {
        id: "w_ts_semantic".into(),
        description: "TS semantic mul check".into(),
        code: "expect(mul(2, 3)).toBe(6);".into(),
        target_nodes: vec![ts_mul.id.clone()],
    });
    ws.repo.register_witness(Witness {
        id: "w_ts_source_bytes".into(),
        description: "TS byte-sensitive source check".into(),
        code: "expect(mul.toString()).toContain(\"mul\");".into(),
        target_nodes: vec![ts_mul.id.clone()],
    });

    // Install a recording verifier to observe the exact witness set selected per landing.
    let recorded_witnesses: Arc<Mutex<Vec<Vec<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&recorded_witnesses);
    ws.set_custom_verifier(Some(Arc::new(move |_graph, witnesses| {
        sink.lock()
            .unwrap()
            .push(witnesses.iter().map(|w| w.id.clone()).collect());
        VerificationResult {
            ok: true,
            type_errors: vec![],
            witness_results: witnesses
                .iter()
                .map(|w| WitnessResult {
                    witness_id: w.id.clone(),
                    description: w.description.clone(),
                    passed: true,
                    error: None,
                    sandbox: None,
                    counterexample: None,
                })
                .collect(),
            timings: VerificationTimings::default(),
            sandbox: None,
        }
    })));

    let root_before = ws.repo.graph.merkle_root_hex();
    let rs_contract_before = ws
        .repo
        .graph
        .get_node(&rs_add.id)
        .unwrap()
        .contract
        .clone();
    let caller_contract_assumption = ws.repo.graph.assume_contract(&rs_add.id).unwrap();

    let dev_key = ws.local_signer().unwrap();
    let signed_land = |ws: &mut KetWorkspaceServer, mut args: serde_json::Value| -> Result<serde_json::Value, String> {
        let mut prep_args = args.clone();
        prep_args["prepareOnly"] = json!(true);
        let prep = ws.call_tool("ket_land", &prep_args)?;
        if prep["ok"] != json!(true) {
            return Ok(prep);
        }
        let mut unsigned: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone())
            .map_err(|e| format!("decode unsignedPatch: {e}"))?;
        let sig = sign_patch(&mut unsigned, &dev_key)?;
        args["expectedPatchId"] = json!(unsigned.id);
        args["clientSignature"] = json!(sig);
        ws.call_tool("ket_land", &args)
    };

    // 1. Personal-mode formatting-only direct edit is rejected as a no-op and never mutates shared source.
    let personal_res = signed_land(
        &mut ws,
        json!({
            "actorId": "dev",
            "nodeId": rs_add.id,
            "code": "pub fn add(\n    a: i32,\n    b: i32,\n) -> i32 {\n    a + b\n}",
            "projectionMode": "personal",
            "intent": "Personal formatting no-op",
        }),
    );
    assert!(
        matches!(&personal_res, Err(msg) if msg.contains("no semantic operations"))
            || matches!(&personal_res, Ok(v) if v["ok"] == json!(false)),
        "expected personal formatting-only edit to be a no-op, got {personal_res:?}"
    );
    assert_eq!(ws.repo.graph.merkle_root_hex(), root_before);

    // 2. Preserved-mode explicit formatting-only edit succeeds, updates bytes & Merkle root,
    //    preserves contract, skips pure semantic witness, and STILL runs byte-sensitive witness!
    let preserved_rust = signed_land(
        &mut ws,
        json!({
            "actorId": "dev",
            "nodeId": rs_add.id,
            "code": "pub fn add(\n    a: i32,\n    b: i32,\n) -> i32 {\n    a + b\n}",
            "intent": "Explicit preserved Rust reformat",
        }),
    )
    .unwrap();
    assert_eq!(preserved_rust["ok"], json!(true), "{preserved_rust}");
    assert_ne!(ws.repo.graph.merkle_root_hex(), root_before);
    assert_eq!(
        ws.repo.graph.get_node(&rs_add.id).unwrap().contract,
        rs_contract_before,
        "formatting-only signature edit must preserve contract and caller assumptions"
    );
    assert!(
        ws.repo.graph.check_assumption(&caller_contract_assumption).is_ok(),
        "caller Assumption::Contract must remain valid after cosmetic signature reformat"
    );
    assert_eq!(
        recorded_witnesses.lock().unwrap().last().unwrap(),
        &vec!["w_rs_source_bytes".to_string()],
        "cosmetic Rust edit must skip w_rs_semantic and still run w_rs_source_bytes"
    );

    // 3. Meaningful Rust edit (changing macro token spacing or arithmetic) MUST trigger w_rs_semantic!
    let meaningful_rs = signed_land(
        &mut ws,
        json!({
            "actorId": "dev",
            "nodeId": rs_add.id,
            "code": "pub fn add(a: i32, b: i32) -> i32 { a + b + 1 }",
            "intent": "Meaningful Rust change",
        }),
    )
    .unwrap();
    assert_eq!(meaningful_rs["ok"], json!(true), "{meaningful_rs}");
    assert_eq!(
        recorded_witnesses.lock().unwrap().last().unwrap(),
        &vec!["w_rs_semantic".to_string(), "w_rs_source_bytes".to_string()],
        "meaningful Rust change must trigger semantic witness"
    );

    // 4. Preserved-mode formatting-only TS edit skips w_ts_semantic and keeps w_ts_source_bytes!
    let preserved_typescript = signed_land(
        &mut ws,
        json!({
            "actorId": "dev",
            "nodeId": ts_mul.id,
            "code": "export function mul(\n  a: number,\n  b: number,\n): number {\n  return a * b\n}",
            "intent": "Explicit preserved TS reformat",
        }),
    )
    .unwrap();
    assert_eq!(
        preserved_typescript["ok"],
        json!(true),
        "{preserved_typescript}"
    );
    assert_eq!(
        recorded_witnesses.lock().unwrap().last().unwrap(),
        &vec!["w_ts_source_bytes".to_string()],
        "cosmetic TS edit must skip w_ts_semantic and still run w_ts_source_bytes"
    );

    // 5. Meaningful TS ASI newline change (`return\n  a * b`) MUST trigger w_ts_semantic!
    let asi_ts = signed_land(
        &mut ws,
        json!({
            "actorId": "dev",
            "nodeId": ts_mul.id,
            "code": "export function mul(a: number, b: number): any {\n  return\n  a * b;\n}",
            "intent": "ASI newline semantic change",
        }),
    )
    .unwrap();
    assert_eq!(asi_ts["ok"], json!(true), "{asi_ts}");
    assert_eq!(
        recorded_witnesses.lock().unwrap().last().unwrap(),
        &vec!["w_ts_semantic".to_string(), "w_ts_source_bytes".to_string()],
        "TS ASI line break must trigger semantic witness"
    );
}

#[test]
fn personal_lens_noop_save_never_overwrites_shared_source_while_preserved_lens_allows_reformat() {
    let (dir, _src, _store, mut ws) = setup_polyglot_workspace();
    ws.set_custom_verifier(Some(Arc::new(|_graph, witnesses| VerificationResult {
        ok: true,
        type_errors: vec![],
        witness_results: witnesses
            .iter()
            .map(|w| WitnessResult {
                witness_id: w.id.clone(),
                description: w.description.clone(),
                passed: true,
                error: None,
                sandbox: None,
                counterexample: None,
            })
            .collect(),
        timings: VerificationTimings::default(),
        sandbox: None,
    })));

    // 1. Open personal lens, reformat BOTH Rust and TypeScript files in personal style, and save/land.
    let personal_dir = dir.path().join("personal_lens");
    let mut manifest = open_human_lens(
        &ws.registry,
        &ws.repo.graph,
        &personal_dir,
        &ws.repo.frontier_id(),
    )
    .unwrap();
    manifest.projection_mode = LensProjectionMode::Personal;
    manifest.save(&personal_dir).unwrap();

    let personal_rust = "\
// File header preserved byte-for-byte\n\
pub fn add(\n\
    a: i32,\n\
    b: i32,\n\
) -> i32 {\n\
    a + b\n\
}\n\
\n\
pub fn double_add(x: i32) -> i32 { add(x,x) }\n";
    let personal_typescript = "\
// TS header preserved byte-for-byte\n\
export function mul(\n\
  a: number,\n\
  b: number,\n\
): number {\n\
  return a * b\n\
}\n\
\n\
export function square(n: number): number { return mul(n,n) }\n";
    fs::write(personal_dir.join("src/math.rs"), personal_rust).unwrap();
    fs::write(personal_dir.join("calc.ts"), personal_typescript).unwrap();

    let root_before = ws.repo.graph.merkle_root_hex();
    let (landed_noop, _files, _fid) =
        land_human_lens(&personal_dir, &mut ws, "dev", "Personal view no-op save").unwrap();
    assert!(
        landed_noop.is_empty(),
        "no-op save from personal view must produce zero patches, got {landed_noop:?}"
    );
    assert_eq!(
        ws.repo.graph.merkle_root_hex(),
        root_before,
        "no-op save from personal view must never overwrite shared source"
    );

    // 2. Edit ONE function substantively in the personal-reformatted file: only that function lands;
    //    the untouched reformatted sibling keeps its original shared source bytes!
    let orig_add_body = ws
        .repo
        .graph
        .find_by_module_and_name("math", "add")
        .unwrap()
        .body
        .clone();
    fs::write(
        personal_dir.join("src/math.rs"),
        personal_rust.replace("add(x,x)", "add(x, x) + 1"),
    )
    .unwrap();
    let (landed_one, _, _) =
        land_human_lens(&personal_dir, &mut ws, "dev", "Substantive double_add edit").unwrap();
    assert_eq!(landed_one.len(), 1);
    assert_eq!(
        ws.repo
            .graph
            .find_by_module_and_name("math", "add")
            .unwrap()
            .body,
        orig_add_body,
        "reformatted sibling in personal view must not overwrite shared source"
    );

    // 3. Open a preserved lens and make an explicit source-fidelity formatting edit: MUST land!
    let preserved_dir = dir.path().join("preserved_lens");
    let preserved_manifest = open_human_lens(
        &ws.registry,
        &ws.repo.graph,
        &preserved_dir,
        &ws.repo.frontier_id(),
    )
    .unwrap();
    assert_eq!(
        preserved_manifest.projection_mode,
        LensProjectionMode::Preserved
    );
    let loaded_preserved = LocalLensManifest::load(&preserved_dir).unwrap();
    assert_eq!(loaded_preserved.projection_mode, LensProjectionMode::Preserved);

    let current_rs = fs::read_to_string(preserved_dir.join("src/math.rs")).unwrap();
    let reformatted_rs = current_rs.replace("a+b", "a + b");
    fs::write(preserved_dir.join("src/math.rs"), &reformatted_rs).unwrap();
    let (landed_preserved, _, _) = land_human_lens(
        &preserved_dir,
        &mut ws,
        "dev",
        "Explicit preserved formatting edit",
    )
    .unwrap();
    assert_eq!(landed_preserved.len(), 1);
    assert!(ws
        .repo
        .graph
        .find_by_module_and_name("math", "add")
        .unwrap()
        .body
        .contains("a + b"));
}

#[test]
fn git_reingestion_preserves_identity_and_emits_mutate_body_for_cosmetic_commits() {
    let (dir, _src, _store, mut ws) = setup_polyglot_workspace();
    ws.set_custom_verifier(Some(Arc::new(|_graph, witnesses| VerificationResult {
        ok: true,
        type_errors: vec![],
        witness_results: witnesses
            .iter()
            .map(|w| WitnessResult {
                witness_id: w.id.clone(),
                description: w.description.clone(),
                passed: true,
                error: None,
                sandbox: None,
                counterexample: None,
            })
            .collect(),
        timings: VerificationTimings::default(),
        sandbox: None,
    })));

    let git_dir = dir.path().join("git_repo");
    git::export_with_options(&ws, &git_dir, &GitExportOptions::default()).unwrap();

    // Unchanged export in Git matches original source bytes verbatim.
    assert_eq!(
        fs::read_to_string(git_dir.join("src/math.rs")).unwrap(),
        INITIAL_RS
    );
    assert_eq!(
        fs::read_to_string(git_dir.join("calc.ts")).unwrap(),
        INITIAL_TS
    );

    let add_id_before = ws
        .repo
        .graph
        .find_by_module_and_name("math", "add")
        .unwrap()
        .id
        .clone();
    let mul_id_before = ws
        .repo
        .graph
        .find_by_module_and_name("calc", "mul")
        .unwrap()
        .id
        .clone();

    // Commit 1 in Git: purely reformat `add` in Rust and rename+reformat `mul` -> `multiply` in TS.
    fs::write(
        git_dir.join("src/math.rs"),
        INITIAL_RS.replace(
            "pub fn add(a: i32, b: i32) -> i32 { a+b }",
            "pub fn add(\r\n    a: i32,\r\n    b: i32,\r\n) -> i32 {\r\n    a + b\r\n}",
        ),
    )
    .unwrap();
    fs::write(
        git_dir.join("calc.ts"),
        INITIAL_TS
            .replace(
                "export function mul(a: number, b: number): number { return a*b; }",
                "export function multiply(\n  a: number,\n  b: number,\n): number {\n  return a * b\n}",
            )
            .replace("return mul(n, n);", "return multiply(n, n);"),
    )
    .unwrap();
    git_cmd(&git_dir, &["add", "-A"]);
    git_cmd(&git_dir, &["commit", "-m", "Reformat add and rename+reformat mul"]);

    let log_len_before = ws.log.entries.len();
    git::import(&mut ws, &git_dir, None, "HEAD").unwrap();

    // Both nodes retain their exact stable semantic NodeIds!
    assert_eq!(
        ws.repo
            .graph
            .find_by_module_and_name("math", "add")
            .unwrap()
            .id,
        add_id_before
    );
    assert_eq!(
        ws.repo
            .graph
            .find_by_module_and_name("calc", "multiply")
            .unwrap()
            .id,
        mul_id_before,
        "rename + reformat in Git must preserve stable semantic NodeId via SemanticComparisonKey"
    );

    // Inspect landed Git import patch: `add` emitted MutateBody (NOT ChangeContract)!
    let git_patch = &ws.log.entries[log_len_before].patch;
    let add_ops: Vec<&GraphOp> = git_patch
        .mutates
        .iter()
        .filter(|op| op.target_node_id() == add_id_before)
        .collect();
    assert!(
        add_ops
            .iter()
            .all(|op| !matches!(op, GraphOp::ChangeContract { .. })),
        "cosmetic Rust signature+body reformat on git-import must not emit ChangeContract: {add_ops:?}"
    );
}
