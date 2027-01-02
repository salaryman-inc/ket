//! Deterministic PR CI regression tests for partitioned file and module search indexes (#380).
//!
//! Covers bounded block/byte reads as unrelated files/modules grow, individual oversized
//! posting list overflow and bypass isolation, Unicode paths and front-coding, misses,
//! tight-budget LRU eviction and reloads, ACL/authorization parity, pagination and
//! deterministic ordering, per-block corruption recovery, and incremental edits.

use ket_core::{VerificationResult, VerificationTimings, WorkspaceCacheBudgets};
use ket_crypto::{sign_patch, ActorKeyPair, CapabilityPolicy};
use ket_daemon::{init_ket_workspace_in, KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::collections::BTreeSet;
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

/// Build a multi-block workspace with `num_files` files (each in its own module so both file
/// and module directories span multiple 32 KiB / 512-entry blocks) plus Unicode files and
/// a large `__assets__`-like multi-symbol module.
fn create_partitioned_fixture(root: &Path, num_files: usize) {
    fs::create_dir_all(root.join("src")).unwrap();
    for i in 0..num_files {
        let dir = root.join(format!("src/pkg_{:02}/sub_{:02}", i / 64, (i / 8) % 8));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join(format!("file_{i:04}.rs"));
        let mut src = String::new();
        let _ = writeln!(
            src,
            "pub fn get_item_{i:04}(x: i64) -> i64 {{\n    x + {i}\n}}"
        );
        let _ = writeln!(
            src,
            "pub fn helper_{i:04}(x: i64) -> i64 {{\n    get_item_{i:04}(x) + 1\n}}"
        );
        fs::write(file, src).unwrap();
    }

    let uni_dir = root.join("src/日本語/café");
    fs::create_dir_all(&uni_dir).unwrap();
    fs::write(
        uni_dir.join("モジュール_語.rs"),
        "pub fn get_unicode_alpha() -> i64 { 42 }\n",
    )
    .unwrap();
    fs::write(
        uni_dir.join("モジュール_話.rs"),
        "pub fn get_unicode_beta() -> i64 { 43 }\n",
    )
    .unwrap();
    let emoji_dir = root.join("src/🚀_launch");
    fs::create_dir_all(&emoji_dir).unwrap();
    fs::write(
        emoji_dir.join("résumé.rs"),
        "pub fn get_emoji_launch() -> i64 { 44 }\n",
    )
    .unwrap();

    let mut large_mod = String::new();
    for j in 0..400usize {
        let _ = writeln!(
            large_mod,
            "pub fn get_large_mod_fn_{j:04}(v: i64) -> i64 {{ v + {j} }}"
        );
    }
    fs::write(root.join("src/zzz_large_module.rs"), large_mod).unwrap();
}

fn find_v4_segments(root: &Path) -> Vec<PathBuf> {
    fs::read_dir(root.join(".ket/search"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                n.starts_with("seg-") && (n.ends_with(".v5.bin") || n.ends_with(".v4.bin"))
            })
        })
        .collect()
}

#[test]
fn partitioned_file_and_module_lookups_do_bounded_work_and_preserve_semantics() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    create_partitioned_fixture(&root, 1200);

    let (_, _, signer) = init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();
    {
        let mut init_ws =
            KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
                .unwrap();
        let _ = init_ws
            .call_tool("ket_search", &json!({ "query": "get", "limit": 5 }))
            .unwrap();
    }

    let segs = find_v4_segments(&root);
    assert_eq!(segs.len(), 1, "expected a persisted v4 partitioned search segment");

    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
            .unwrap();
    attach_fast_verifier(&mut ws);

    let t0 = ws.search_read_telemetry();
    let unfilt = ws
        .call_tool("ket_search", &json!({ "query": "get", "limit": 5 }))
        .unwrap();
    assert_eq!(unfilt["ok"], true);
    assert_eq!(unfilt["count"], 5);
    let d_unfilt = ws.search_read_telemetry().delta_since(&t0);
    assert_eq!(
        d_unfilt.file_blocks_read, 0,
        "unfiltered search must read 0 file blocks: {d_unfilt:?}"
    );
    assert_eq!(
        d_unfilt.module_blocks_read, 0,
        "unfiltered search must read 0 module blocks: {d_unfilt:?}"
    );

    let target_file = "src/pkg_09/sub_04/file_0612.rs";
    let t1 = ws.search_read_telemetry();
    let cold_file = ws
        .call_tool(
            "ket_search",
            &json!({ "query": "get", "limit": 5, "file": target_file }),
        )
        .unwrap();
    assert_eq!(cold_file["ok"], true);
    assert_eq!(cold_file["totalMatching"], 2, "{cold_file}");
    let d_cold_file = ws.search_read_telemetry().delta_since(&t1);
    assert_eq!(
        d_cold_file.file_blocks_read, 1,
        "cold exact file lookup must read exactly 1 file block: {d_cold_file:?}"
    );
    assert!(d_cold_file.file_disk_bytes_read > 0);
    assert!(d_cold_file.file_decoded_bytes_read > 0);
    assert_eq!(d_cold_file.module_blocks_read, 0);

    let t2 = ws.search_read_telemetry();
    let warm_file = ws
        .call_tool(
            "ket_search",
            &json!({ "query": "get", "limit": 5, "file": target_file }),
        )
        .unwrap();
    assert_eq!(warm_file["matches"], cold_file["matches"]);
    let d_warm_file = ws.search_read_telemetry().delta_since(&t2);
    assert_eq!(d_warm_file.file_blocks_read, 0, "warm hit must read 0 blocks");
    assert!(d_warm_file.file_block_hits >= 1);

    let norm_file = ws
        .call_tool(
            "ket_search",
            &json!({ "query": "get", "limit": 5, "file": "./src\\pkg_09\\sub_04\\file_0612.rs" }),
        )
        .unwrap();
    assert_eq!(norm_file["matches"], cold_file["matches"]);
    assert_eq!(norm_file["totalMatching"], cold_file["totalMatching"]);

    let target_mod = "pkg_09__sub_04__file_0612";
    let t3 = ws.search_read_telemetry();
    let cold_mod = ws
        .call_tool(
            "ket_search",
            &json!({ "query": "get", "limit": 5, "module": target_mod }),
        )
        .unwrap();
    assert_eq!(cold_mod["totalMatching"], 2, "{cold_mod}");
    let d_cold_mod = ws.search_read_telemetry().delta_since(&t3);
    assert_eq!(
        d_cold_mod.module_blocks_read, 1,
        "cold exact module lookup must read exactly 1 module block: {d_cold_mod:?}"
    );
    assert_eq!(d_cold_mod.file_blocks_read, 0);

    let t4 = ws.search_read_telemetry();
    let out_of_range_miss = ws
        .call_tool(
            "ket_search",
            &json!({ "query": "get", "limit": 5, "file": "zzzzzz/does_not_exist.rs" }),
        )
        .unwrap();
    assert_eq!(out_of_range_miss["totalMatching"], 0);
    let d_oor = ws.search_read_telemetry().delta_since(&t4);
    assert_eq!(
        d_oor.file_blocks_read, 0,
        "out-of-range file miss must be pruned by directory with 0 block reads: {d_oor:?}"
    );

    let t5 = ws.search_read_telemetry();
    let intra_miss = ws
        .call_tool(
            "ket_search",
            &json!({ "query": "get", "limit": 5, "file": "src/pkg_00/sub_00/file_0000_missing.rs" }),
        )
        .unwrap();
    assert_eq!(intra_miss["totalMatching"], 0);
    let d_intra = ws.search_read_telemetry().delta_since(&t5);
    assert!(
        d_intra.file_blocks_read <= 1,
        "intra-block miss must read at most 1 block: {d_intra:?}"
    );

    let uni_exact = ws
        .call_tool(
            "ket_search",
            &json!({ "query": "get_unicode", "file": "src/日本語/café/モジュール_話.rs" }),
        )
        .unwrap();
    assert_eq!(uni_exact["totalMatching"], 1, "{uni_exact}");
    assert_eq!(uni_exact["matches"][0]["name"], "get_unicode_beta");

    let uni_prefix = ws
        .call_tool(
            "ket_search",
            &json!({ "query": "get_unicode", "file": "src/日本語/café/" }),
        )
        .unwrap();
    assert_eq!(uni_prefix["totalMatching"], 2, "{uni_prefix}");

    let emoji_res = ws
        .call_tool(
            "ket_search",
            &json!({ "query": "get_emoji", "file": "src/🚀_launch/résumé.rs" }),
        )
        .unwrap();
    assert_eq!(emoji_res["totalMatching"], 1, "{emoji_res}");
    assert_eq!(emoji_res["matches"][0]["name"], "get_emoji_launch");

    let page1 = ws
        .call_tool(
            "ket_search",
            &json!({ "query": "get_large_mod", "module": "zzz_large_module", "limit": 10 }),
        )
        .unwrap();
    assert_eq!(page1["totalMatching"], 400, "{page1}");
    assert_eq!(page1["count"], 10);
    let cursor = page1["nextCursor"].as_str().unwrap().to_string();
    let page2 = ws
        .call_tool(
            "ket_search",
            &json!({
                "query": "get_large_mod",
                "module": "zzz_large_module",
                "limit": 10,
                "cursor": cursor
            }),
        )
        .unwrap();
    assert_eq!(page2["count"], 10);
    let names1: Vec<&str> = page1["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    let names2: Vec<&str> = page2["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    assert_eq!(names1[0], "get_large_mod_fn_0000");
    assert_eq!(names1[9], "get_large_mod_fn_0009");
    assert_eq!(names2[0], "get_large_mod_fn_0010");
    assert_eq!(names2[9], "get_large_mod_fn_0019");

    let restricted = ActorKeyPair::generate("restricted_reader").unwrap();
    ws.register_public_key_agent(
        "restricted_reader",
        &restricted.public_key_b64,
        CapabilityPolicy {
            allowed_read_modules: vec!["pkg_09/sub_04/file_0612".to_string()],
            ..CapabilityPolicy::default()
        },
    );
    let allowed_res = ws
        .call_tool(
            "ket_search",
            &json!({
                "actorId": "restricted_reader",
                "query": "get",
                "file": target_file,
                "limit": 5
            }),
        )
        .unwrap();
    assert_eq!(allowed_res["totalMatching"], 2, "{allowed_res}");
    assert_eq!(allowed_res["filtered"], true);

    let denied_res = ws
        .call_tool(
            "ket_search",
            &json!({
                "actorId": "restricted_reader",
                "query": "get",
                "file": "src/pkg_00/sub_00/file_0000.rs",
                "limit": 5
            }),
        )
        .unwrap();
    assert_eq!(denied_res["totalMatching"], 0, "{denied_res}");
    assert_eq!(denied_res["filtered"], true);

    let tight = WorkspaceCacheBudgets {
        search_bucket_bytes: 40 * 1024,
        ..WorkspaceCacheBudgets::default()
    };
    ws.set_cache_budgets(tight);
    let spread_files = [
        "src/pkg_00/sub_00/file_0000.rs",
        "src/pkg_06/sub_00/file_0384.rs",
        "src/pkg_12/sub_00/file_0768.rs",
        "src/pkg_18/sub_00/file_1152.rs",
    ];
    for _round in 0..2 {
        for f in spread_files {
            let r = ws
                .call_tool("ket_search", &json!({ "query": "get", "file": f, "limit": 5 }))
                .unwrap();
            assert_eq!(r["totalMatching"], 2, "file={f}: {r}");
        }
    }
    let metrics = ws.call_tool("ket_metrics", &json!({})).unwrap();
    let buckets_cache = metrics["memoryAttribution"]["caches"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "search_buckets")
        .unwrap();
    assert!(
        buckets_cache["evictions"].as_u64().unwrap() > 0,
        "tight search_bucket_bytes must evict blocks: {buckets_cache}"
    );
    assert!(
        buckets_cache["reloads"].as_u64().unwrap() > 0,
        "revisiting evicted blocks must increment reloads: {buckets_cache}"
    );
    assert!(
        buckets_cache["residentBytes"].as_u64().unwrap()
            <= buckets_cache["budgetBytes"].as_u64().unwrap(),
        "resident bytes must remain within budget: {buckets_cache}"
    );
    assert!(
        metrics["searchIndexTelemetry"]["bucketReloads"]
            .as_u64()
            .unwrap()
            > 0
    );

    let zero_bucket = WorkspaceCacheBudgets {
        search_bucket_bytes: 0,
        ..WorkspaceCacheBudgets::default()
    };
    ws.set_cache_budgets(zero_bucket);
    let pass_through = ws
        .call_tool(
            "ket_search",
            &json!({ "query": "get", "file": target_file, "limit": 5 }),
        )
        .unwrap();
    assert_eq!(pass_through["totalMatching"], 2);
    let pt_metrics = ws.call_tool("ket_metrics", &json!({})).unwrap();
    let pt_cache = pt_metrics["memoryAttribution"]["caches"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "search_buckets")
        .unwrap();
    assert_eq!(pt_cache["residentBytes"].as_u64().unwrap(), 0);
    assert!(pt_cache["oversizedBypasses"].as_u64().unwrap() > 0);
    assert!(
        pt_metrics["searchIndexTelemetry"]["bucketOversizedBypasses"]
            .as_u64()
            .unwrap()
            > 0
    );
    let metrics_str = serde_json::to_string(&pt_metrics).unwrap();
    assert!(!metrics_str.contains("file_0612"));
    assert!(!metrics_str.contains("get_item_0612"));

    ws.set_cache_budgets(WorkspaceCacheBudgets::default());
    let land = signed_land(
        &mut ws,
        json!({
            "actorId": "dev",
            "symbol": "pkg_09__sub_04__file_0612::get_item_0612",
            "intent": "Edit symbol in partitioned file",
            "code": "pub fn get_item_0612(x: i64) -> i64 {\n    let marker = 380380;\n    x + marker\n}\n"
        }),
        &signer,
    );
    assert_eq!(land["ok"], true, "{land}");

    let post_edit = ws
        .call_tool(
            "ket_search",
            &json!({ "query": "380380", "file": target_file, "limit": 5 }),
        )
        .unwrap();
    assert_eq!(post_edit["totalMatching"], 1, "{post_edit}");
    assert_eq!(post_edit["matches"][0]["name"], "get_item_0612");

    drop(ws);
    let seg_path = &find_v4_segments(&root)[0];
    let mut seg_bytes = fs::read(seg_path).unwrap();
    let mid = seg_bytes.len() / 2;
    seg_bytes[mid] ^= 0x55;
    fs::write(seg_path, &seg_bytes).unwrap();

    let mut healed_ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home)).unwrap();
    let healed = healed_ws
        .call_tool(
            "ket_search",
            &json!({ "query": "380380", "file": target_file, "limit": 5 }),
        )
        .unwrap();
    assert_eq!(
        healed["totalMatching"], 1,
        "corrupted v4 segment must self-heal via derived rebuild: {healed}"
    );
    assert_eq!(healed["matches"][0]["name"], "get_item_0612");

    let all_syms: BTreeSet<&str> = healed["matches"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["symbol"].as_str())
        .collect();
    assert!(all_syms.contains("pkg_09__sub_04__file_0612::get_item_0612"));
}
