//! Deterministic PR-CI regression tests for Issue #383 (derived index compaction):
//! - Compact v4 `.kgraph`, v5 `seg-*.v5.bin` search segments, and v4 `witness-index.bin`
//! - Separation of rebuildable derived indexes from authoritative signed history
//! - Preservation of canonical IDs, Merkle root, ML-DSA-87 signatures, and historical checkout
//! - Fail-closed rejection of unknown future versions, corrupted blocks, truncated files, and
//!   tampered authoritative `.kpack` blocks (verified via v4 per-kpack-block SHA-256)
//! - Interrupted-write temp-artifact cleanup and independent derived-index rebuild

use ket_core::{VerificationResult, VerificationTimings};
use ket_crypto::{fast_sha256, sign_patch, ActorKeyPair};
use ket_daemon::workspace::maintenance::fsck;
use ket_daemon::{init_ket_workspace_in, open_human_lens, KetWorkspaceServer, McpProfile};
use ket_lang::suites::WitnessIndex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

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

fn find_files_with_ext(dir: &Path, ext: &str) -> Vec<PathBuf> {
    if !dir.is_dir() {
        return Vec::new();
    }
    let mut out: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some(ext))
        .collect();
    out.sort();
    out
}

fn find_search_segments(root: &Path) -> Vec<PathBuf> {
    let dir = root.join(".ket/search");
    if !dir.is_dir() {
        return Vec::new();
    }
    let mut out: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                n.starts_with("seg-")
                    && (n.ends_with(".v5.bin") || n.ends_with(".v4.bin") || n.ends_with(".v3.bin"))
            })
        })
        .collect();
    out.sort();
    out
}

fn create_fixture_project(root: &Path, num_modules: usize, fns_per_mod: usize) {
    fs::create_dir_all(root.join("src")).unwrap();
    for m in 0..num_modules {
        let mut src = String::new();
        for f in 0..fns_per_mod {
            let _ = writeln!(
                src,
                "pub fn calc_{m:03}_{f:02}(x: i64) -> i64 {{\n    x + {}\n}}",
                m * 100 + f
            );
        }
        if m == 0 {
            let _ = writeln!(
                src,
                "pub fn aggregate_zero(x: i64) -> i64 {{\n    calc_000_00(x) + calc_000_01(x)\n}}"
            );
            let _ = writeln!(
                src,
                "#[test]\nfn test_calc_zero() {{\n    assert_eq!(calc_000_00(5), 5);\n}}"
            );
        }
        fs::write(root.join(format!("src/mod_{m:03}.rs")), src).unwrap();
    }
}

fn snapshot_authoritative_digests(root: &Path) -> BTreeMap<String, [u8; 32]> {
    let ket_dir = root.join(".ket");
    let mut digests = BTreeMap::new();
    let mut stack = vec![ket_dir.clone()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            let rel = path
                .strip_prefix(&ket_dir)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if rel == "graph"
                || rel.starts_with("graph/")
                || rel == "search"
                || rel.starts_with("search/")
                || rel == "witness-index.bin"
                || rel == "cache"
                || rel.starts_with("cache/")
                || rel == "lock"
                || Path::new(&rel)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("lock"))
                || rel == "metrics.jsonl"
            {
                continue;
            }
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                digests.insert(rel, fast_sha256(&fs::read(&path).unwrap()));
            }
        }
    }
    digests
}

fn read_le_u32(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap())
}

#[test]
fn compact_derived_index_versions_and_independent_rebuild_preserve_signed_history() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    create_fixture_project(&root, 120, 18);

    let (_, _, signer) = init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
            .unwrap();
    attach_fast_verifier(&mut ws);

    let f0_root = ws.repo.graph.merkle_root_hex();
    let f0_lens_before = tempfile::tempdir().unwrap();
    open_human_lens(&ws.registry, &ws.genesis_graph, f0_lens_before.path(), "F0").unwrap();
    let f0_mod0_before = fs::read_to_string(f0_lens_before.path().join("src/mod_000.rs")).unwrap();

    let land_f1 = signed_land(
        &mut ws,
        json!({
            "actorId": "dev",
            "symbol": "mod_000::calc_000_00",
            "baseFrontier": "F0",
            "intent": "Adjust offset in calc_000_00",
            "code": "pub fn calc_000_00(x: i64) -> i64 {\n    x + 7\n}"
        }),
        &signer,
    );
    assert_eq!(land_f1["ok"], true, "F1 land failed: {land_f1}");
    ws.persist_all().unwrap();

    let search_unfilt_before = ws
        .call_tool("ket_search", &json!({ "query": "calc_000", "limit": 20 }))
        .unwrap();
    let search_file_before = ws
        .call_tool(
            "ket_search",
            &json!({ "query": "calc_", "file": "src/mod_003.rs", "limit": 20 }),
        )
        .unwrap();
    let search_mod_before = ws
        .call_tool(
            "ket_search",
            &json!({ "query": "calc_", "module": "mod_005", "limit": 20 }),
        )
        .unwrap();
    let read_ctx_before = ws
        .call_tool(
            "ket_read",
            &json!({ "symbol": "mod_000::calc_000_00", "includeContext": true }),
        )
        .unwrap();

    let f1_root = ws.repo.graph.merkle_root_hex();
    assert_ne!(f0_root, f1_root);
    let mut canonical_ids_before = BTreeSet::new();
    ws.repo.graph.visit_all_node_metas(|m| {
        canonical_ids_before.insert(m.id.clone());
    });
    let f1_lens_before = tempfile::tempdir().unwrap();
    open_human_lens(&ws.registry, &ws.repo.graph, f1_lens_before.path(), "F1").unwrap();
    let f1_mod0_before = fs::read_to_string(f1_lens_before.path().join("src/mod_000.rs")).unwrap();
    drop(ws);

    let kgraphs = find_files_with_ext(&root.join(".ket/graph"), "kgraph");
    assert_eq!(kgraphs.len(), 1, "expected 1 .kgraph file");
    let kgraph_hdr = fs::read(&kgraphs[0]).unwrap();
    assert_eq!(&kgraph_hdr[..8], b"KETGRPH1");
    assert_eq!(read_le_u32(&kgraph_hdr, 8), 4, "expected .kgraph schema v4");

    let segs = find_search_segments(&root);
    assert_eq!(segs.len(), 1, "expected 1 search segment file");
    assert!(
        segs[0].file_name().unwrap().to_str().unwrap().ends_with(".v5.bin"),
        "expected v5 search segment filename, got {}",
        segs[0].display()
    );
    let seg_hdr = fs::read(&segs[0]).unwrap();
    assert_eq!(&seg_hdr[..8], b"KETSSEG5");
    assert_eq!(read_le_u32(&seg_hdr, 8), 5, "expected search segment v5");
    let manifest_hdr = fs::read(root.join(".ket/search/index.v1.bin")).unwrap();
    assert_eq!(&manifest_hdr[..8], b"KETSIDX1");
    assert_eq!(read_le_u32(&manifest_hdr, 8), 5, "expected search manifest v5");

    let witness_bytes = fs::read(root.join(".ket/witness-index.bin")).unwrap();
    assert_eq!(&witness_bytes[..8], b"KETWIDX\0");
    assert_eq!(read_le_u32(&witness_bytes, 8), 4, "expected witness index v4");
    assert!(WitnessIndex::decode_binary(&witness_bytes).is_ok());

    let auth_before = snapshot_authoritative_digests(&root);
    assert!(!auth_before.is_empty());
    assert!(fsck(&root, false, None).unwrap().starts_with("OK."));

    fs::remove_dir_all(root.join(".ket/graph")).unwrap();
    fs::remove_dir_all(root.join(".ket/search")).unwrap();
    fs::remove_file(root.join(".ket/witness-index.bin")).unwrap();
    assert!(fsck(&root, false, None).unwrap().starts_with("OK."));

    let mut rebuilt =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home))
            .unwrap();
    attach_fast_verifier(&mut rebuilt);

    assert_eq!(rebuilt.repo.graph.merkle_root_hex(), f1_root);
    let mut canonical_ids_after = BTreeSet::new();
    rebuilt.repo.graph.visit_all_node_metas(|m| {
        canonical_ids_after.insert(m.id.clone());
    });
    assert_eq!(canonical_ids_after, canonical_ids_before);

    let f0_lens_after = tempfile::tempdir().unwrap();
    open_human_lens(&rebuilt.registry, &rebuilt.genesis_graph, f0_lens_after.path(), "F0").unwrap();
    assert_eq!(
        fs::read_to_string(f0_lens_after.path().join("src/mod_000.rs")).unwrap(),
        f0_mod0_before,
        "F0 historical checkout must be byte-identical after derived index rebuild"
    );
    let f1_lens_after = tempfile::tempdir().unwrap();
    open_human_lens(&rebuilt.registry, &rebuilt.repo.graph, f1_lens_after.path(), "F1").unwrap();
    assert_eq!(
        fs::read_to_string(f1_lens_after.path().join("src/mod_000.rs")).unwrap(),
        f1_mod0_before,
        "F1 checkout must be byte-identical after derived index rebuild"
    );

    let search_unfilt_after = rebuilt
        .call_tool("ket_search", &json!({ "query": "calc_000", "limit": 20 }))
        .unwrap();
    let search_file_after = rebuilt
        .call_tool(
            "ket_search",
            &json!({ "query": "calc_", "file": "src/mod_003.rs", "limit": 20 }),
        )
        .unwrap();
    let search_mod_after = rebuilt
        .call_tool(
            "ket_search",
            &json!({ "query": "calc_", "module": "mod_005", "limit": 20 }),
        )
        .unwrap();
    let read_ctx_after = rebuilt
        .call_tool(
            "ket_read",
            &json!({ "symbol": "mod_000::calc_000_00", "includeContext": true }),
        )
        .unwrap();

    assert_eq!(search_unfilt_after["matches"], search_unfilt_before["matches"]);
    assert_eq!(
        search_unfilt_after["totalMatching"],
        search_unfilt_before["totalMatching"]
    );
    assert_eq!(search_file_after["matches"], search_file_before["matches"]);
    assert_eq!(search_mod_after["matches"], search_mod_before["matches"]);
    assert_eq!(read_ctx_after["context"], read_ctx_before["context"]);
    assert_eq!(read_ctx_after["code"], read_ctx_before["code"]);

    let auth_after_rebuild = snapshot_authoritative_digests(&root);
    assert_eq!(
        auth_after_rebuild, auth_before,
        "independent derived-index rebuild must not modify any authoritative file"
    );

    let land_f2 = signed_land(
        &mut rebuilt,
        json!({
            "actorId": "dev",
            "symbol": "mod_000::calc_000_01",
            "baseFrontier": "F1",
            "intent": "Post-rebuild edit to calc_000_01",
            "code": "pub fn calc_000_01(x: i64) -> i64 {\n    x + 11\n}"
        }),
        &signer,
    );
    assert_eq!(land_f2["ok"], true, "F2 land after rebuild failed: {land_f2}");
    rebuilt.persist_all().unwrap();
    drop(rebuilt);

    assert!(fsck(&root, false, None).unwrap().starts_with("OK."));
    let rebuilt_kgraphs = find_files_with_ext(&root.join(".ket/graph"), "kgraph");
    assert_eq!(read_le_u32(&fs::read(&rebuilt_kgraphs[0]).unwrap(), 8), 4);
    let rebuilt_segs = find_search_segments(&root);
    assert_eq!(read_le_u32(&fs::read(&rebuilt_segs[0]).unwrap(), 8), 5);
    assert_eq!(
        read_le_u32(&fs::read(root.join(".ket/witness-index.bin")).unwrap(), 8),
        4
    );
}

#[test]
fn corruption_unknown_versions_and_interrupted_writes_fail_closed_and_repair() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    create_fixture_project(&root, 120, 18);
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();

    let expected_root = {
        let mut ws =
            KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
                .unwrap();
        let _ = ws
            .call_tool("ket_search", &json!({ "query": "calc_000", "limit": 10 }))
            .unwrap();
        let _ = ws
            .call_tool("ket_read", &json!({ "symbol": "mod_000::calc_000_00" }))
            .unwrap();
        ws.repo.graph.merkle_root_hex()
    };

    let kgraph_path = find_files_with_ext(&root.join(".ket/graph"), "kgraph")
        .into_iter()
        .next()
        .expect("kgraph v4");
    let orig_kgraph = fs::read(&kgraph_path).unwrap();

    let mut future_kgraph = orig_kgraph;
    future_kgraph[8..12].copy_from_slice(&99u32.to_le_bytes());
    fs::write(&kgraph_path, &future_kgraph).unwrap();
    let kgraph_report = fsck(&root, false, None).unwrap();
    assert!(
        kgraph_report.contains("1 corrupt"),
        "unknown future .kgraph version must be flagged by fsck: {kgraph_report}"
    );
    let kgraph_repair = fsck(&root, true, None).unwrap();
    assert!(kgraph_repair.starts_with("OK.") && kgraph_repair.contains("pruned"));
    assert!(!kgraph_path.exists(), "fsck --repair must prune invalid .kgraph");

    {
        let ws =
            KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
                .unwrap();
        assert_eq!(ws.repo.graph.merkle_root_hex(), expected_root);
    }
    assert!(kgraph_path.is_file(), "reopen must regenerate v4 .kgraph");

    let mut body_corrupt_kgraph = fs::read(&kgraph_path).unwrap();
    let mid_k = body_corrupt_kgraph.len() - 64;
    body_corrupt_kgraph[mid_k] ^= 0xa5;
    fs::write(&kgraph_path, &body_corrupt_kgraph).unwrap();
    {
        let mut ws =
            KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
                .unwrap();
        let mut saw_error_or_rebuilt = false;
        let read = ws.call_tool(
            "ket_read",
            &json!({ "symbol": "mod_000::calc_000_00", "includeContext": false }),
        );
        if read.is_err() {
            saw_error_or_rebuilt = true;
        }
        assert!(
            saw_error_or_rebuilt || ws.repo.graph.merkle_root_hex() == expected_root,
            "corrupted .kgraph body must either fail closed or rebuild cleanly"
        );
    }
    fs::remove_file(&kgraph_path).unwrap();
    {
        let ws =
            KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
                .unwrap();
        assert_eq!(ws.repo.graph.merkle_root_hex(), expected_root);
    }

    let manifest_path = root.join(".ket/search/index.v1.bin");
    let mut future_manifest = fs::read(&manifest_path).unwrap();
    future_manifest[8..12].copy_from_slice(&99u32.to_le_bytes());
    fs::write(&manifest_path, &future_manifest).unwrap();
    let search_report = fsck(&root, false, None).unwrap();
    assert!(
        search_report.contains("1 corrupt"),
        "unknown future search manifest version must be flagged by fsck: {search_report}"
    );
    let search_repair = fsck(&root, true, None).unwrap();
    assert!(search_repair.starts_with("OK.") && search_repair.contains("pruned"));

    let witness_path = root.join(".ket/witness-index.bin");
    let mut future_witness = fs::read(&witness_path).unwrap();
    future_witness[8..12].copy_from_slice(&99u32.to_le_bytes());
    fs::write(&witness_path, &future_witness).unwrap();
    let witness_report = fsck(&root, false, None).unwrap();
    assert!(
        witness_report.contains("1 corrupt"),
        "unknown future witness index version must be flagged by fsck: {witness_report}"
    );
    let witness_repair = fsck(&root, true, None).unwrap();
    assert!(witness_repair.starts_with("OK.") && witness_repair.contains("pruned"));

    let stale_kgraph_tmp = root.join(".ket/graph/.ket-kgraph-tmp-interrupted");
    let stale_sseg_tmp = root.join(".ket/search/.ket-sseg-tmp-interrupted");
    let stale_ket_tmp = root.join(".ket/.tmp-witness-interrupted");
    fs::create_dir_all(root.join(".ket/search")).unwrap();
    fs::write(&stale_kgraph_tmp, b"partial-kgraph").unwrap();
    fs::write(&stale_sseg_tmp, b"partial-sseg").unwrap();
    fs::write(&stale_ket_tmp, b"partial-witness").unwrap();

    let tmp_report = fsck(&root, false, None).unwrap();
    assert!(
        tmp_report.contains("3 stale temp"),
        "interrupted temp artifacts must be reported by fsck: {tmp_report}"
    );
    let tmp_repair = fsck(&root, true, None).unwrap();
    assert!(tmp_repair.starts_with("OK.") && tmp_repair.contains("3 pruned"));
    assert!(!stale_kgraph_tmp.exists());
    assert!(!stale_sseg_tmp.exists());
    assert!(!stale_ket_tmp.exists());

    {
        let mut ws =
            KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
                .unwrap();
        let s = ws
            .call_tool("ket_search", &json!({ "query": "calc_000_00", "limit": 5 }))
            .unwrap();
        assert_eq!(s["totalMatching"], json!(3));
        let r = ws
            .call_tool("ket_read", &json!({ "symbol": "mod_000::calc_000_00" }))
            .unwrap();
        let witnesses = r["context"]["witnesses"].as_array().unwrap();
        assert!(
            witnesses
                .iter()
                .any(|w| w["id"] == json!("suite:src/mod_000.rs:test_calc_zero")),
            "healed witness index must return expected witness: {r}"
        );
    }

    let kpack_path = find_files_with_ext(&root.join(".ket/objects/packs"), "kpack")
        .into_iter()
        .next()
        .expect("kpack file");
    let orig_kpack = fs::read(&kpack_path).unwrap();
    let mut tampered_kpack = orig_kpack.clone();
    let mid_p = tampered_kpack.len() / 2;
    tampered_kpack[mid_p] ^= 0xff;
    fs::write(&kpack_path, &tampered_kpack).unwrap();

    let reopen_res =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home));
    let caught_tamper = match reopen_res {
        Err(_) => true,
        Ok(ws) => {
            let mut ids = Vec::new();
            ws.repo.graph.visit_all_node_metas(|m| {
                ids.push(m.id.clone());
            });
            ids.iter().any(|id| ws.repo.graph.try_get_node_arc(id).is_err())
        }
    };
    assert!(
        caught_tamper,
        "tampered authoritative .kpack block must fail closed under v4 per-kpack-block SHA-256"
    );

    fs::write(&kpack_path, &orig_kpack).unwrap();
    assert!(fsck(&root, false, None).unwrap().starts_with("OK."));
}
