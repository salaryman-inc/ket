//! Deterministic PR CI regression and fault-injection tests for Issue #382
//! (Stream fresh ingestion with bounded queues, staged bodies, backpressure, and atomic publication).

use ket_core::IngestBudgetConfig;
use ket_workspace::workspace::{
    genesis_already_published, run_genesis_worker, KetWorkspaceServer, McpProfile,
    GENESIS_IN_PROCESS_ENV,
};
use ket_lang::{create_default_language_registry, StorageCodecRegistry};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::AtomicBool;

fn write_file(root: &Path, rel: &str, content: &[u8]) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn create_rich_polyglot_fixture(root: &Path) {
    write_file(
        root,
        "Cargo.toml",
        b"[package]\nname = \"poly_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        root,
        "src/lib.rs",
        br#"
pub fn calc_price(base: i64, tax: i64) -> i64 {
    base + tax
}

#[tauri::command]
pub fn get_invoice(id: String) -> String {
    format!("invoice:{id}")
}

#[test]
fn test_calc_price() {
    assert_eq!(calc_price(10, 2), 12);
}
"#,
    );
    write_file(
        root,
        "web/client.ts",
        br#"
import { invoke } from "@tauri-apps/api/core";

export async function fetchInvoice(id: string): Promise<string> {
    const apiBase = process.env.API_BASE_URL ?? "localhost";
    const resp = await fetch(`${apiBase}/api/v1/invoices`);
    const cmd = await invoke("get_invoice", { id });
    return `${resp.status}:${cmd}`;
}
"#,
    );
    write_file(
        root,
        "web/client.test.ts",
        br#"
import { fetchInvoice } from "./client";

export function verifyClient() {
    return typeof fetchInvoice === "function";
}
"#,
    );
    write_file(
        root,
        "py/billing.py",
        b"import os\n\ndef compute_discount(amount):\n    rate = os.environ.get(\"DISCOUNT_RATE\", \"10\")\n    return amount - int(rate)\n",
    );
    write_file(
        root,
        "py/test_billing.py",
        b"from billing import compute_discount\n\ndef test_compute_discount():\n    assert compute_discount(100) == 90\n",
    );
    write_file(
        root,
        "openapi.yaml",
        br"openapi: 3.0.0
info:
  title: Demo API
  version: 1.0.0
paths:
  /api/v1/invoices:
    get:
      operationId: listInvoices
      responses:
        '200':
          description: ok
",
    );
    write_file(
        root,
        "prisma/schema.prisma",
        br"model Invoice {
  id    String @id
  total Int
}
",
    );
    write_file(
        root,
        "graphql/schema.graphql",
        br"type Invoice {
  id: ID!
  total: Int!
}

type Query {
  invoice(id: ID!): Invoice
}
",
    );
    write_file(
        root,
        ".env.example",
        b"API_BASE_URL=api.example.com\nDISCOUNT_RATE=10\n",
    );
    write_file(
        root,
        "docs/notes.md",
        b"# Billing Architecture\n\nUses `calc_price`, `fetchInvoice`, and `compute_discount`.\n",
    );
}

fn create_skewed_fixture(root: &Path) {
    for i in 0..48usize {
        write_file(
            root,
            &format!("src/tiny_{i:03}.rs"),
            format!(
                "pub fn tiny_fn_{i:03}(x: i64) -> i64 {{\n    x + {i}\n}}\n"
            )
            .as_bytes(),
        );
    }

    let mut oversized_src = String::with_capacity(420_000);
    for i in 0..600usize {
        let _ = write!(
            oversized_src,
            "pub fn mega_helper_{i:04}(v: i64) -> i64 {{\n    let tag = \"mega_marker_{i:04}_payload_padding_for_skewed_size_testing\";\n    v + (tag.len() as i64) + {i}\n}}\n"
        );
    }
    write_file(root, "src/oversized_module.rs", oversized_src.as_bytes());

    let mut extreme_src = String::with_capacity(140_000);
    extreme_src.push_str("export const EXTREME_DATA = [\n");
    for i in 0..2400usize {
        let _ = writeln!(
            extreme_src,
            "  \"extreme_row_{i:05}_deterministic_lossless_payload\","
        );
    }
    extreme_src.push_str("];\n");
    write_file(root, "web/extreme_generated.ts", extreme_src.as_bytes());

    let mut binary_blob = vec![0u8; 320 * 1024];
    for (idx, byte) in binary_blob.iter_mut().enumerate() {
        *byte = ((idx.wrapping_mul(31) ^ (idx >> 3)) & 0xff) as u8;
    }
    binary_blob[0] = 0;
    binary_blob[1] = 0xff;
    write_file(root, "assets/skewed_model.bin", &binary_blob);
}

fn collect_relative_files(root: &Path) -> BTreeSet<String> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeSet<String>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            if name == ".ket" || name == ".ket-lens" {
                continue;
            }
            if path.is_dir() {
                walk(base, &path, out);
            } else if path.is_file() {
                let rel = path
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel);
            }
        }
    }
    let mut out = BTreeSet::new();
    walk(root, root, &mut out);
    out
}

fn assert_no_leftover_staging_or_temp_artifacts(store_root: &Path) {
    let ket_dir = store_root.join(".ket");
    for dir in [
        ket_dir.clone(),
        ket_dir.join("checkpoints"),
        ket_dir.join("graph"),
        ket_dir.join("objects").join("packs"),
        ket_dir.join("search"),
    ] {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            assert!(
                !name.starts_with(".staging-")
                    && !name.starts_with(".tmp")
                    && !name.starts_with(".ket-pack-tmp-")
                    && !name.starts_with(".ket-kgraph-tmp-")
                    && !name.starts_with(".ket-sseg-tmp-")
                    && !name.starts_with("search-tg-part-")
                    && !name.starts_with("search-v4-sections")
                    && !name.starts_with("search-v5-sections")
                    && name != "nodes-spool.bin",
                "leftover temporary/staging artifact found at {}",
                entry.path().display()
            );
        }
    }
}

fn assert_no_partial_published_state(store_root: &Path) {
    let ket_dir = store_root.join(".ket");
    assert!(
        !genesis_already_published(store_root),
        "aborted fresh genesis must never publish genesis.json + genesis.pack"
    );
    assert!(
        !ket_dir.join("checkpoints/genesis.json").exists(),
        "aborted fresh genesis must leave no genesis.json"
    );
    assert!(
        !ket_dir.join("checkpoints/genesis.pack").exists(),
        "aborted fresh genesis must leave no orphan genesis.pack"
    );
    assert!(
        !ket_dir.join("witness-index.bin").exists(),
        "aborted fresh genesis must leave no orphan witness-index.bin"
    );
    assert_no_leftover_staging_or_temp_artifacts(store_root);
}

struct StdioMcpClient {
    child: Child,
    stdin: Option<std::process::ChildStdin>,
    stdout: BufReader<std::process::ChildStdout>,
}

impl StdioMcpClient {
    fn spawn(root: &Path, extra_env: &[(&str, &str)]) -> Self {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ket"));
        cmd.args(["serve", &root.to_string_lossy(), "--profile", "full"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().unwrap();
        let stdin = child.stdin.take();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            stdin,
            stdout,
        }
    }

    fn call_tool(&mut self, id: u64, name: &str, arguments: &Value) -> Value {
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        });
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).unwrap();
        assert!(n > 0, "EOF waiting for response to {name}");
        let resp: Value = serde_json::from_str(&line).unwrap();
        assert!(resp.get("error").is_none(), "RPC error for {name}: {resp}");
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        serde_json::from_str(text).unwrap()
    }

    fn close_and_wait(mut self) {
        self.stdin = None;
        let status = self.child.wait().unwrap();
        assert!(status.success(), "ket serve exited with {status}");
    }
}

impl Drop for StdioMcpClient {
    fn drop(&mut self) {
        self.stdin = None;
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn streaming_spool_cross_file_links_match_legacy_in_memory_graph_exactly() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    let staging_dir = tmp.path().join("staging");
    fs::create_dir_all(&repo_dir).unwrap();
    fs::create_dir_all(&staging_dir).unwrap();
    create_rich_polyglot_fixture(&repo_dir);

    let reg = create_default_language_registry();
    let codecs = StorageCodecRegistry::default();
    let legacy = reg
        .ingest_polyglot_repo_with_store(&repo_dir, None, &codecs)
        .unwrap();

    let budget = IngestBudgetConfig {
        spool_node_threshold: 1,
        max_workers: 2,
        ..IngestBudgetConfig::for_profile(ket_core::IngestHostProfile::Budget8Gib)
    };
    let staged = reg
        .ingest_polyglot_to_spool(&repo_dir, &staging_dir, None, &codecs, &budget, None)
        .unwrap();
    assert!(staged.fallback_graph.is_none());
    assert!(staged.links.polyglot_resources_linked > 0);

    let streaming_graph = staged.into_materialized_graph(&repo_dir, None).unwrap();
    assert_eq!(
        streaming_graph.nodes.len(),
        legacy.graph.nodes.len(),
        "streaming spool node count must match legacy in-memory graph"
    );
    if streaming_graph.merkle_root_hex() != legacy.graph.merkle_root_hex() {
        let mut diffs = Vec::new();
        for (id, legacy_node) in &legacy.graph.nodes {
            match streaming_graph.nodes.get(id) {
                None => diffs.push(format!("missing in streaming: {id}")),
                Some(stream_node) if stream_node != legacy_node => {
                    diffs.push(format!(
                        "diff node {id}:\n  stream edges={:?} assumptions={:?}\n  legacy edges={:?} assumptions={:?}",
                        stream_node.edges,
                        stream_node.assumptions,
                        legacy_node.edges,
                        legacy_node.assumptions,
                    ));
                }
                _ => {}
            }
        }
        panic!(
            "streaming spool Merkle root mismatch:\n{}",
            diffs.join("\n")
        );
    }

    let summary = reg
        .ingest_polyglot_streaming_summary(&repo_dir, &budget, None)
        .unwrap();
    assert_eq!(summary.files_ingested, legacy.files_ingested);
    assert_eq!(summary.assets_ingested, legacy.assets_ingested);
    assert_eq!(summary.nodes_extracted, legacy.nodes_extracted);
    assert_eq!(
        summary.polyglot_resources_linked,
        legacy.polyglot_resources_linked
    );
}

#[test]
fn streaming_genesis_is_deterministic_across_worker_counts_and_preserves_standalone_shared_parity() {
    let mut roots_and_modes = Vec::new();
    for (label, extra_env) in [
        (
            "isolated_w1",
            vec![
                ("KET_INGEST_SPOOL_THRESHOLD", "1"),
                ("KET_INGEST_MAX_WORKERS", "1"),
                ("KET_INGEST_BUDGET_PROFILE", "8gib"),
            ],
        ),
        (
            "isolated_w2",
            vec![
                ("KET_INGEST_SPOOL_THRESHOLD", "1"),
                ("KET_INGEST_MAX_WORKERS", "2"),
                ("KET_INGEST_BUDGET_PROFILE", "16gib"),
            ],
        ),
        (
            "isolated_w4",
            vec![
                ("KET_INGEST_SPOOL_THRESHOLD", "1"),
                ("KET_INGEST_MAX_WORKERS", "4"),
                ("KET_INGEST_BUDGET_PROFILE", "32gib"),
            ],
        ),
        (
            "standalone_in_process_w2",
            vec![
                ("KET_INGEST_SPOOL_THRESHOLD", "1"),
                ("KET_INGEST_MAX_WORKERS", "2"),
                (GENESIS_IN_PROCESS_ENV, "1"),
            ],
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let repo_dir = tmp.path().join("repo");
        fs::create_dir_all(&repo_dir).unwrap();
        create_rich_polyglot_fixture(&repo_dir);
        roots_and_modes.push((label, extra_env, repo_dir, tmp));
    }

    let mut merkle_roots = Vec::new();
    let mut search_snapshots = Vec::new();
    let mut witness_counts = Vec::new();

    for (label, extra_env, repo_dir, tmp_dir) in &roots_and_modes {
        let mut client = StdioMcpClient::spawn(repo_dir, extra_env);
        let search = client.call_tool(1, "ket_search", &json!({"query": "calc_price", "limit": 10}));
        let read = client.call_tool(
            2,
            "ket_read",
            &json!({"symbol": "lib::calc_price", "includeContext": true}),
        );
        assert!(
            read["code"].as_str().unwrap().contains("base + tax"),
            "{label}: read failed: {read}"
        );
        let read_py = client.call_tool(
            3,
            "ket_read",
            &json!({"symbol": "py__billing::compute_discount", "includeContext": true}),
        );
        assert!(
            read_py["code"].as_str().unwrap().contains("DISCOUNT_RATE"),
            "{label}: py read failed: {read_py}"
        );
        client.close_and_wait();

        assert!(genesis_already_published(repo_dir), "{label}: genesis not published");
        assert!(
            repo_dir.join(".ket/search/index.v1.bin").is_file(),
            "{label}: missing search manifest"
        );
        assert!(
            repo_dir.join(".ket/witness-index.bin").is_file(),
            "{label}: missing witness index"
        );
        assert_no_leftover_staging_or_temp_artifacts(repo_dir);

        let init = Command::new(env!("CARGO_BIN_EXE_ket"))
            .current_dir(repo_dir)
            .args(["init"])
            .output()
            .unwrap();
        assert!(
            init.status.success(),
            "{label}: ket init failed: {}",
            String::from_utf8_lossy(&init.stderr)
        );
        ket_workspace::workspace::maintenance::fsck(repo_dir, false, None)
            .unwrap_or_else(|e| panic!("{label}: ket fsck failed: {e}"));

        let ws = KetWorkspaceServer::new(repo_dir, None, McpProfile::Full).unwrap();
        assert!(
            ws.repo.graph.is_file_backed(),
            "{label}: streaming spool genesis must hydrate as file-backed graph"
        );
        merkle_roots.push((*label, ws.repo.graph.merkle_root_hex()));
        search_snapshots.push((*label, search["matches"].clone()));
        let rust_wits = read["context"]["witnesses"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let py_wits = read_py["context"]["witnesses"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert!(
            rust_wits
                .iter()
                .any(|w| w["id"] == "suite:src/lib.rs:test_calc_price"),
            "{label}: missing Rust witness in context read: {read}"
        );
        assert!(
            py_wits
                .iter()
                .any(|w| w["id"] == "suite:py/test_billing.py"),
            "{label}: missing Python witness in context read: {read_py}"
        );
        witness_counts.push((*label, rust_wits.len() + py_wits.len()));
        drop(ws);

        let export_dir = tmp_dir.path().join("exported");
        let export = Command::new(env!("CARGO_BIN_EXE_ket"))
            .args([
                "export",
                &repo_dir.to_string_lossy(),
                &export_dir.to_string_lossy(),
            ])
            .output()
            .unwrap();
        assert!(
            export.status.success(),
            "{label}: ket export failed: {}",
            String::from_utf8_lossy(&export.stderr)
        );
        let orig_files = collect_relative_files(repo_dir);
        let exp_files = collect_relative_files(&export_dir);
        assert_eq!(orig_files, exp_files, "{label}: exported file set mismatch");
        for rel in orig_files {
            assert_eq!(
                fs::read(repo_dir.join(&rel)).unwrap(),
                fs::read(export_dir.join(&rel)).unwrap(),
                "{label}: byte-for-byte export fidelity mismatch for {rel}"
            );
        }
    }

    for (label, root) in &merkle_roots[1..] {
        assert_eq!(
            root, &merkle_roots[0].1,
            "Merkle root mismatch between {} and {}",
            merkle_roots[0].0, label
        );
    }
    for (label, matches) in &search_snapshots[1..] {
        assert_eq!(
            matches, &search_snapshots[0].1,
            "Search results mismatch between {} and {}",
            search_snapshots[0].0, label
        );
    }
    for (label, count) in &witness_counts[1..] {
        assert_eq!(
            count, &witness_counts[0].1,
            "Witness count mismatch between {} and {}",
            witness_counts[0].0, label
        );
    }
    assert!(witness_counts[0].1 >= 2, "expected Rust + Py/TS witnesses discovered");
}

#[test]
fn skewed_sizes_oversized_source_and_extreme_file_offload_preserve_lossless_fidelity() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("skewed_repo");
    fs::create_dir_all(&repo_dir).unwrap();
    create_skewed_fixture(&repo_dir);

    let env_vars = [
        ("KET_INGEST_SPOOL_THRESHOLD", "1"),
        ("KET_INGEST_MAX_INFLIGHT_BYTES", "131072"),
        ("KET_INGEST_OVERSIZED_FILE_BYTES", "65536"),
        ("KET_INGEST_MAX_PARSE_FILE_BYTES", "100000"),
        ("KET_INGEST_SEARCH_BUFFER_BYTES", "65536"),
        ("KET_INGEST_MAX_WORKERS", "2"),
    ];

    let mut client = StdioMcpClient::spawn(&repo_dir, &env_vars);
    let tiny_hit = client.call_tool(1, "ket_search", &json!({"query": "tiny_fn_042", "limit": 5}));
    assert_eq!(tiny_hit["totalMatching"], 1, "expected tiny file hit: {tiny_hit}");

    let extreme_hit = client.call_tool(
        2,
        "ket_search",
        &json!({"query": "extreme_generated.ts", "limit": 5}),
    );
    assert!(
        extreme_hit["totalMatching"].as_u64().unwrap_or(0) >= 1,
        "extreme file offloaded to BlobRef asset should remain indexed by asset metadata: {extreme_hit}"
    );
    client.close_and_wait();

    assert!(genesis_already_published(&repo_dir));
    assert_no_leftover_staging_or_temp_artifacts(&repo_dir);

    let ws = KetWorkspaceServer::new(&repo_dir, None, McpProfile::Full).unwrap();
    let reg = create_default_language_registry();
    let export_dir = tmp.path().join("exported_skewed");
    reg.export_polyglot_graph(&ws.repo.graph, &export_dir).unwrap();
    for rel in collect_relative_files(&repo_dir) {
        assert_eq!(
            fs::read(repo_dir.join(&rel)).unwrap(),
            fs::read(export_dir.join(&rel)).unwrap(),
            "skewed/oversized/extreme file must round-trip losslessly: {rel}"
        );
    }

    let ingest_out = Command::new(env!("CARGO_BIN_EXE_ket"))
        .args(["ingest", &repo_dir.to_string_lossy()])
        .envs(env_vars)
        .output()
        .unwrap();
    assert!(
        ingest_out.status.success(),
        "ket ingest failed on skewed corpus: {}",
        String::from_utf8_lossy(&ingest_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&ingest_out.stdout);
    assert!(stdout.contains("filesIngested:"), "{stdout}");
    assert!(stdout.contains("assetsIngested:"), "{stdout}");
}

#[test]
fn fault_disk_full_or_unwritable_companion_cleans_up_and_recovers_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("disk_fault_repo");
    fs::create_dir_all(&repo_dir).unwrap();
    create_rich_polyglot_fixture(&repo_dir);

    let blocking_dir = repo_dir.join(".ket/search/index.v1.bin");
    fs::create_dir_all(&blocking_dir).unwrap();
    let unrelated = repo_dir.join(".ket/search/keep.bin");
    fs::write(&unrelated, b"unrelated").unwrap();

    let failed = Command::new(env!("CARGO_BIN_EXE_ket"))
        .args([
            "genesis-worker",
            "--",
            &repo_dir.to_string_lossy(),
            &repo_dir.to_string_lossy(),
        ])
        .env("KET_INGEST_SPOOL_THRESHOLD", "1")
        .env("KET_INGEST_SEARCH_BUFFER_BYTES", "65536")
        .output()
        .unwrap();
    assert!(
        !failed.status.success(),
        "genesis worker must fail when companion index persistence hits an I/O error"
    );
    assert_no_partial_published_state(&repo_dir);

    assert_eq!(fs::read(&unrelated).unwrap(), b"unrelated");
    fs::remove_dir_all(&blocking_dir).unwrap();

    let recovered = Command::new(env!("CARGO_BIN_EXE_ket"))
        .args([
            "genesis-worker",
            "--",
            &repo_dir.to_string_lossy(),
            &repo_dir.to_string_lossy(),
        ])
        .env("KET_INGEST_SPOOL_THRESHOLD", "1")
        .output()
        .unwrap();
    assert!(
        recovered.status.success(),
        "recovery after fault removal failed: {}",
        String::from_utf8_lossy(&recovered.stderr)
    );
    assert!(genesis_already_published(&repo_dir));
    assert_no_leftover_staging_or_temp_artifacts(&repo_dir);

    let init = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(&repo_dir)
        .args(["init"])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "ket init after recovery failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    ket_workspace::workspace::maintenance::fsck(&repo_dir, false, None)
        .unwrap_or_else(|e| panic!("fsck after recovery failed: {e}"));
}

#[test]
fn fault_cancellation_and_worker_failure_leave_no_partial_state_or_temp_files() {
    let tmp = tempfile::tempdir().unwrap();
    let cancel_repo = tmp.path().join("cancel_repo");
    fs::create_dir_all(&cancel_repo).unwrap();
    create_rich_polyglot_fixture(&cancel_repo);

    let mut child = Command::new(env!("CARGO_BIN_EXE_ket"))
        .args([
            "genesis-worker",
            "--",
            &cancel_repo.to_string_lossy(),
            &cancel_repo.to_string_lossy(),
        ])
        .env("KET_GENESIS_PARENT_LIFELINE", "1")
        .env("KET_INGEST_SPOOL_THRESHOLD", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdin.take());
    let output = child.wait_with_output().unwrap();
    assert!(
        !output.status.success(),
        "closed parent lifeline must cancel genesis worker cleanly"
    );
    assert_no_partial_published_state(&cancel_repo);

    let reg = create_default_language_registry();
    let codecs = StorageCodecRegistry::default();
    let staging = tmp.path().join("cancel_staging");
    fs::create_dir_all(&staging).unwrap();
    let cancelled = AtomicBool::new(true);
    let budget = IngestBudgetConfig::for_profile(ket_core::IngestHostProfile::Budget8Gib);
    let err = reg
        .ingest_polyglot_to_spool(
            &cancel_repo,
            &staging,
            None,
            &codecs,
            &budget,
            Some(&cancelled),
        )
        .unwrap_err();
    assert!(
        err.to_ascii_lowercase().contains("cancel"),
        "expected cancellation error, got: {err}"
    );
    assert!(
        !staging.join("nodes-spool.bin").exists(),
        "cancelled spool must clean up nodes-spool.bin on drop"
    );

    let broken_repo = tmp.path().join("broken_plugin_repo");
    fs::create_dir_all(&broken_repo).unwrap();
    create_rich_polyglot_fixture(&broken_repo);
    write_file(
        &broken_repo,
        "ket.plugins",
        b"{ invalid json for plugin contract",
    );
    let worker_err = run_genesis_worker(&broken_repo, &broken_repo).unwrap_err();
    assert!(!worker_err.is_empty());
    assert_no_partial_published_state(&broken_repo);
}

#[test]
fn stale_streaming_staging_artifacts_are_swept_and_shared_host_matches_standalone_parity() {
    let tmp = tempfile::tempdir().unwrap();
    let standalone_dir = tmp.path().join("standalone");
    let shared_dir = tmp.path().join("shared");
    fs::create_dir_all(&standalone_dir).unwrap();
    fs::create_dir_all(&shared_dir).unwrap();
    create_rich_polyglot_fixture(&standalone_dir);
    create_rich_polyglot_fixture(&shared_dir);

    let stale_staging = shared_dir.join(".ket/.staging-genesis-999999-0");
    fs::create_dir_all(&stale_staging).unwrap();
    fs::write(stale_staging.join("nodes-spool.bin"), b"corrupt-spool").unwrap();
    fs::write(stale_staging.join("search-tg-part-00.bin"), b"corrupt-part").unwrap();
    fs::create_dir_all(shared_dir.join(".ket/checkpoints")).unwrap();
    fs::write(shared_dir.join(".ket/checkpoints/genesis.pack"), b"orphan-pack").unwrap();

    let mut standalone_client = StdioMcpClient::spawn(
        &standalone_dir,
        &[
            ("KET_INGEST_SPOOL_THRESHOLD", "1"),
            (GENESIS_IN_PROCESS_ENV, "1"),
        ],
    );
    let standalone_search = standalone_client.call_tool(
        1,
        "ket_search",
        &json!({"query": "fetchInvoice", "limit": 10}),
    );
    standalone_client.close_and_wait();

    let mut shared_client = StdioMcpClient::spawn(
        &shared_dir,
        &[
            ("KET_INGEST_SPOOL_THRESHOLD", "1"),
            ("KET_INGEST_BUDGET_PROFILE", "16gib"),
        ],
    );
    let shared_search = shared_client.call_tool(
        1,
        "ket_search",
        &json!({"query": "fetchInvoice", "limit": 10}),
    );
    shared_client.close_and_wait();

    assert!(!stale_staging.exists(), "stale .staging-genesis-* must be swept");
    assert_no_leftover_staging_or_temp_artifacts(&shared_dir);
    assert_eq!(standalone_search["matches"], shared_search["matches"]);

    let hosted_ws = KetWorkspaceServer::open_hosted_for_review(&shared_dir, None, McpProfile::Full)
        .unwrap();
    let shared_root = hosted_ws.repo.graph.merkle_root_hex();
    let shared_nodes = hosted_ws.repo.graph.nodes.len();
    drop(hosted_ws);

    let standalone_ws = KetWorkspaceServer::new(&standalone_dir, None, McpProfile::Full).unwrap();
    assert_eq!(
        standalone_ws.repo.graph.merkle_root_hex(),
        shared_root,
        "standalone and hosted shared workspace open must yield identical graph Merkle root"
    );
    assert_eq!(
        standalone_ws.repo.graph.nodes.len(),
        shared_nodes,
        "standalone and hosted shared workspace open must yield identical node counts"
    );
}

#[test]
fn low_budget_multi_chunk_inline_emit_never_deadlocks_and_aborts_cleanly_on_error() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("tight_budget_repo");
    fs::create_dir_all(&repo_dir).unwrap();
    for i in 0..24usize {
        let mut src = String::with_capacity(20_000);
        for f in 0..40usize {
            let _ = writeln!(
                src,
                "pub fn tight_rs_{i:02}_{f:02}(x: i64) -> i64 {{ let s = \"padding_ast_expansion_payload_{i:02}_{f:02}\"; x + (s.len() as i64) + {f} }}"
            );
        }
        write_file(&repo_dir, &format!("src/mod_{i:02}.rs"), src.as_bytes());
    }
    for i in 0..16usize {
        let mut src = String::with_capacity(16_000);
        for f in 0..32usize {
            let _ = writeln!(
                src,
                "export function tightTs_{i:02}_{f:02}(x: number): number {{ const s = 'padding_ts_expansion_{i:02}_{f:02}'; return x + s.length + {f}; }}"
            );
        }
        write_file(&repo_dir, &format!("web/mod_{i:02}.ts"), src.as_bytes());
    }

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let repo_clone = repo_dir.clone();
    let worker = std::thread::spawn(move || {
        let reg = create_default_language_registry();
        let budget = IngestBudgetConfig {
            max_inflight_bytes: 64 * 1024,
            max_chunk_source_bytes: 48 * 1024,
            max_chunk_files: 6,
            worker_source_cache_bytes: 0,
            max_workers: 2,
            max_concurrent_languages: 2,
            spool_node_threshold: 1,
            ..IngestBudgetConfig::for_profile(ket_core::IngestHostProfile::Budget8Gib)
        };
        let res = reg.ingest_polyglot_streaming_summary(&repo_clone, &budget, None);
        let _ = reg.retire_idle_workers();
        let _ = done_tx.send(res);
    });

    let summary = done_rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("low-budget multi-chunk inline emit must never deadlock (timed out after 30s)")
        .expect("low-budget streaming ingestion must succeed");
    worker.join().unwrap();
    assert_eq!(summary.files_ingested, 40);
    assert!(summary.nodes_extracted >= 800);
    assert_eq!(summary.gate_metrics.current_in_flight_bytes, 0);
    assert!(
        summary.gate_metrics.oversized_exclusive_acquisitions >= 1
            || summary.gate_metrics.backpressure_waits >= 1,
        "expected tight budget to exercise backpressure or oversized exclusive lane: {:?}",
        summary.gate_metrics
    );

    let (err_tx, err_rx) = std::sync::mpsc::channel();
    let repo_err = repo_dir;
    let err_worker = std::thread::spawn(move || {
        let reg = create_default_language_registry();
        let codecs = StorageCodecRegistry::default();
        let budget = IngestBudgetConfig {
            max_inflight_bytes: 64 * 1024,
            max_chunk_source_bytes: 24 * 1024,
            max_chunk_files: 3,
            worker_source_cache_bytes: 0,
            max_workers: 2,
            max_concurrent_languages: 2,
            ..IngestBudgetConfig::for_profile(ket_core::IngestHostProfile::Budget8Gib)
        };
        let mut seen = 0usize;
        let res = reg.ingest_polyglot_streaming(&repo_err, None, &codecs, &budget, None, |_| {
            seen += 1;
            if seen >= 5 {
                return Err("injected consumer abort".into());
            }
            Ok(())
        });
        let _ = reg.retire_idle_workers();
        let _ = err_tx.send(res);
    });

    let early_err = err_rx
        .recv_timeout(std::time::Duration::from_secs(20))
        .expect("early consumer error under tight budget must wake upstream loader without stalling")
        .unwrap_err();
    err_worker.join().unwrap();
    assert!(
        early_err.contains("injected consumer abort") || early_err.contains("aborted"),
        "unexpected early abort error: {early_err}"
    );
}

fn read_le_u32(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap())
}

fn assert_compact_v4_v5_v4_on_disk(root: &Path) -> (Vec<u8>, Vec<u8>) {
    let kgraphs: Vec<_> = fs::read_dir(root.join(".ket/graph"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("kgraph"))
        .collect();
    assert_eq!(kgraphs.len(), 1, "expected exactly 1 .kgraph in {}", root.display());
    let kgraph_bytes = fs::read(&kgraphs[0]).unwrap();
    assert_eq!(&kgraph_bytes[..8], b"KETGRPH1");
    assert_eq!(
        read_le_u32(&kgraph_bytes, 8),
        4,
        "expected .kgraph schema v4 in {}",
        root.display()
    );

    let search_dir = root.join(".ket/search");
    let segs: Vec<_> = fs::read_dir(&search_dir)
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
    assert_eq!(segs.len(), 1, "expected exactly 1 search segment in {}", root.display());
    assert!(
        segs[0].file_name().unwrap().to_str().unwrap().ends_with(".v5.bin"),
        "expected compact .v5.bin search segment, got {}",
        segs[0].display()
    );
    let seg_bytes = fs::read(&segs[0]).unwrap();
    assert_eq!(&seg_bytes[..8], b"KETSSEG5");
    assert_eq!(read_le_u32(&seg_bytes, 8), 5, "expected search segment v5");
    let manifest_bytes = fs::read(search_dir.join("index.v1.bin")).unwrap();
    assert_eq!(&manifest_bytes[..8], b"KETSIDX1");
    assert_eq!(read_le_u32(&manifest_bytes, 8), 5, "expected search manifest v5");

    let witness_bytes = fs::read(root.join(".ket/witness-index.bin")).unwrap();
    assert_eq!(&witness_bytes[..8], b"KETWIDX\0");
    assert_eq!(read_le_u32(&witness_bytes, 8), 4, "expected witness index v4");
    assert!(
        ket_lang::suites::WitnessIndex::decode_binary(&witness_bytes).is_ok(),
        "witness index v4 must decode cleanly"
    );

    let fsck_out = ket_workspace::workspace::maintenance::fsck(root, false, None).unwrap();
    assert!(fsck_out.starts_with("OK."), "fsck failed on {}: {fsck_out}", root.display());
    assert_no_leftover_staging_or_temp_artifacts(root);
    (kgraph_bytes, witness_bytes)
}

#[test]
fn forced_streaming_and_default_compact_formats_match_v4_v5_v4_and_integrity() {
    let tmp = tempfile::tempdir().unwrap();
    let forced_dir = tmp.path().join("forced_streaming");
    let forced_dir_2 = tmp.path().join("forced_streaming_32gib");
    let default_dir = tmp.path().join("default_compact");
    let forced_home = tmp.path().join("home_forced");
    let forced_home_2 = tmp.path().join("home_forced_2");
    let default_home = tmp.path().join("home_default");
    fs::create_dir_all(&forced_dir).unwrap();
    fs::create_dir_all(&forced_dir_2).unwrap();
    fs::create_dir_all(&default_dir).unwrap();
    for dir in [&forced_dir, &forced_dir_2, &default_dir] {
        create_rich_polyglot_fixture(dir);
        create_skewed_fixture(dir);
    }
    for m in 0..70usize {
        let mut src = String::with_capacity(1024);
        for f in 0..24usize {
            let _ = writeln!(
                src,
                "pub fn compact_mod_{m:02}_fn_{f:02}(x: i64) -> i64 {{ x + {} }}",
                m * 100 + f
            );
        }
        let rel = format!("src/compact_mod_{m:02}.rs");
        for dir in [&forced_dir, &forced_dir_2, &default_dir] {
            write_file(dir, &rel, src.as_bytes());
        }
    }
    ket_workspace::init_ket_workspace_in(&forced_dir, "dev", Some(&forced_home)).unwrap();
    ket_workspace::init_ket_workspace_in(&forced_dir_2, "dev", Some(&forced_home_2)).unwrap();
    ket_workspace::init_ket_workspace_in(&default_dir, "dev", Some(&default_home)).unwrap();

    let forced_home_str = forced_home.to_string_lossy().into_owned();
    let forced_home_2_str = forced_home_2.to_string_lossy().into_owned();
    let default_home_str = default_home.to_string_lossy().into_owned();
    let mut forced_client = StdioMcpClient::spawn(
        &forced_dir,
        &[
            ("KET_INGEST_SPOOL_THRESHOLD", "1"),
            ("KET_INGEST_BUDGET_PROFILE", "8gib"),
            ("KET_HOME", &forced_home_str),
        ],
    );
    let forced_search_invoice = forced_client.call_tool(
        1,
        "ket_search",
        &json!({"query": "fetchInvoice", "limit": 20}),
    );
    let forced_search_mega = forced_client.call_tool(
        2,
        "ket_search",
        &json!({"query": "mega_helper_01", "file": "src/oversized_module.rs", "limit": 20}),
    );
    let forced_read_ctx = forced_client.call_tool(
        3,
        "ket_read",
        &json!({"symbol": "lib::calc_price", "includeContext": true}),
    );
    forced_client.close_and_wait();

    let mut forced_client_2 = StdioMcpClient::spawn(
        &forced_dir_2,
        &[
            ("KET_INGEST_SPOOL_THRESHOLD", "1"),
            ("KET_INGEST_BUDGET_PROFILE", "32gib"),
            ("KET_HOME", &forced_home_2_str),
        ],
    );
    let _ = forced_client_2.call_tool(
        1,
        "ket_search",
        &json!({"query": "fetchInvoice", "limit": 20}),
    );
    forced_client_2.close_and_wait();

    let mut default_client = StdioMcpClient::spawn(
        &default_dir,
        &[
            ("KET_INGEST_SPOOL_THRESHOLD", "999999"),
            ("KET_HOME", &default_home_str),
        ],
    );
    let default_search_invoice = default_client.call_tool(
        1,
        "ket_search",
        &json!({"query": "fetchInvoice", "limit": 20}),
    );
    let default_search_mega = default_client.call_tool(
        2,
        "ket_search",
        &json!({"query": "mega_helper_01", "file": "src/oversized_module.rs", "limit": 20}),
    );
    let default_read_ctx = default_client.call_tool(
        3,
        "ket_read",
        &json!({"symbol": "lib::calc_price", "includeContext": true}),
    );
    default_client.close_and_wait();

    let (forced_kgraph, _) = assert_compact_v4_v5_v4_on_disk(&forced_dir);
    let (forced_kgraph_2, _) = assert_compact_v4_v5_v4_on_disk(&forced_dir_2);
    let _ = assert_compact_v4_v5_v4_on_disk(&default_dir);

    assert_eq!(forced_search_invoice["matches"], default_search_invoice["matches"]);
    assert_eq!(forced_search_mega["matches"], default_search_mega["matches"]);
    assert_eq!(forced_read_ctx["code"], default_read_ctx["code"]);
    assert_eq!(forced_read_ctx["witnesses"], default_read_ctx["witnesses"]);

    let forced_ws = KetWorkspaceServer::new_with_key_home(
        &forced_dir,
        None,
        McpProfile::Full,
        Some(forced_home),
    )
    .unwrap();
    let default_ws = KetWorkspaceServer::new_with_key_home(
        &default_dir,
        None,
        McpProfile::Full,
        Some(default_home),
    )
    .unwrap();
    assert_eq!(
        forced_ws.repo.graph.merkle_root_hex(),
        default_ws.repo.graph.merkle_root_hex(),
        "forced streaming and default compact paths must produce identical Merkle root"
    );
    assert_eq!(
        forced_ws.repo.graph.nodes.len(),
        default_ws.repo.graph.nodes.len(),
        "forced streaming and default compact paths must produce identical node counts"
    );
    let mut forced_ids = BTreeSet::new();
    forced_ws.repo.graph.visit_all_node_metas(|m| {
        forced_ids.insert(m.id.clone());
    });
    let mut default_ids = BTreeSet::new();
    default_ws.repo.graph.visit_all_node_metas(|m| {
        default_ids.insert(m.id.clone());
    });
    assert_eq!(forced_ids, default_ids);

    let forced_packs: Vec<_> = fs::read_dir(forced_dir.join(".ket/objects/packs"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("kpack"))
        .collect();
    let forced_packs_2: Vec<_> = fs::read_dir(forced_dir_2.join(".ket/objects/packs"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("kpack"))
        .collect();
    assert_eq!(forced_packs.len(), 1);
    assert_eq!(forced_packs_2.len(), 1);
    assert_eq!(
        forced_packs[0].file_name(),
        forced_packs_2[0].file_name(),
        "streaming genesis across budget/worker profiles must produce deterministic identical pack ID"
    );
    assert_eq!(
        forced_kgraph, forced_kgraph_2,
        "streaming genesis across budget/worker profiles must emit byte-identical deterministic .kgraph v4"
    );
    drop(forced_ws);
    drop(default_ws);

    let mut pack_bytes = fs::read(&forced_packs[0]).unwrap();
    let tamper_idx = pack_bytes.len() / 2;
    pack_bytes[tamper_idx] ^= 0x5a;
    fs::write(&forced_packs[0], &pack_bytes).unwrap();
    assert!(
        ket_workspace::workspace::maintenance::fsck(&forced_dir, false, None).is_err(),
        "tampering with streaming-emitted .kpack block must fail closed under v4 integrity checks"
    );
}

#[test]
fn chunk_offloaded_structured_json_schema_contract_matches_default_parity() {
    let tmp = tempfile::tempdir().unwrap();
    let streaming_dir = tmp.path().join("streaming");
    let default_dir = tmp.path().join("default");
    fs::create_dir_all(&streaming_dir).unwrap();
    fs::create_dir_all(&default_dir).unwrap();

    let schema_json = br#"{
  "type": "object",
  "required": ["name", "items"],
  "properties": {
    "name": { "type": "string" },
    "items": { "type": "array" }
  }
}
"#;
    let mut huge_doc = String::with_capacity(1_300_000);
    huge_doc.push_str("{\n  \"$schema\": \"./settings.schema.json\",\n  \"name\": \"kibana_large_config\",\n  \"items\": [\n");
    for i in 0..22_000usize {
        if i > 0 {
            huge_doc.push_str(",\n");
        }
        let _ = write!(
            huge_doc,
            "    \"entry_{i:05}_padding_payload_exceeding_one_mib_chunk_offload_threshold\""
        );
    }
    huge_doc.push_str("\n  ]\n}\n");
    assert!(
        huge_doc.len() > 1024 * 1024,
        "fixture must exceed 1 MiB chunk offload threshold"
    );

    let openapi_root_param = br"openapi: 3.0.0
info:
  title: Root Param Spec
  version: 1.0.0
paths:
  /{id}:
    get:
      operationId: getById
      responses:
        '200':
          description: ok
";
    let rs_src = b"pub fn getById(id: &str) -> String { format!(\"/{id}\") }\n";
    let ts_multi = b"export function z_last_fn(): number { return 1; }\nexport function a_first_fn(): number { return 2; }\nexport function m_mid_fn(): number { return 3; }\n";
    let md_link = b"# Multi Symbol Link\n\nSee [multi](../web/multi.ts) for details.\n";

    for dir in [&streaming_dir, &default_dir] {
        write_file(dir, "config/settings.schema.json", schema_json);
        write_file(dir, "config/settings.json", huge_doc.as_bytes());
        write_file(dir, "api/openapi.yaml", openapi_root_param);
        write_file(dir, "src/lib.rs", rs_src);
        write_file(dir, "web/multi.ts", ts_multi);
        write_file(dir, "docs/README.md", md_link);
    }

    let mut streaming_client = StdioMcpClient::spawn(
        &streaming_dir,
        &[("KET_INGEST_SPOOL_THRESHOLD", "1")],
    );
    let streaming_status = streaming_client.call_tool(1, "ket_status", &json!({}));
    streaming_client.close_and_wait();

    let mut default_client = StdioMcpClient::spawn(
        &default_dir,
        &[("KET_INGEST_SPOOL_THRESHOLD", "999999")],
    );
    let default_status = default_client.call_tool(1, "ket_status", &json!({}));
    default_client.close_and_wait();

    assert_eq!(
        streaming_status["nodeCount"], default_status["nodeCount"],
        "chunk-offloaded structured JSON ($schema) must produce identical node count in streaming vs default"
    );

    let streaming_ws = KetWorkspaceServer::new(&streaming_dir, None, McpProfile::Full).unwrap();
    let default_ws = KetWorkspaceServer::new(&default_dir, None, McpProfile::Full).unwrap();
    assert_eq!(
        streaming_ws.repo.graph.merkle_root_hex(),
        default_ws.repo.graph.merkle_root_hex(),
        "chunk-offloaded structured JSON ($schema) and root-param OpenAPI must produce identical Merkle root"
    );
    assert_eq!(
        streaming_ws.repo.graph.nodes.len(),
        default_ws.repo.graph.nodes.len()
    );
}

#[derive(Debug)]
struct AmplifyingAssetResourceAdapter;

impl ket_lang::ResourceAdapter for AmplifyingAssetResourceAdapter {
    fn id(&self) -> &'static str {
        "amplifying_test_asset"
    }

    fn media_types(&self) -> Vec<&str> {
        vec!["text/x-ket-amplifying-test"]
    }

    fn extensions(&self) -> Vec<&str> {
        vec![".amp"]
    }

    fn ingest(
        &self,
        input: &ket_lang::ResourceIngestInput<'_>,
    ) -> Result<ket_lang::ResourceIngestOutput, String> {
        let mut nodes = Vec::with_capacity(12);
        let seed = std::str::from_utf8(input.bytes).unwrap_or("seed");
        for part in 0..12usize {
            let body = format!(
                "{seed}|part={part:02}|{}\n",
                "expanded_structured_payload_".repeat(420)
            );
            let mut node = ket_lang::try_asset_node(
                &format!("{}#part_{part:02}", input.relative_path),
                body.as_bytes(),
            )?;
            node.file_path = Some(ket_core::SharedStr::new(input.relative_path));
            node.order_rank = Some(part as i64);
            nodes.push(node);
        }
        Ok(ket_lang::ResourceIngestOutput {
            adapter_id: self.id().to_string(),
            nodes,
            ..Default::default()
        })
    }

    fn bind_edit(
        &self,
        _graph: &ket_core::SemanticGraph,
        _file_path: &str,
        _new_bytes: &[u8],
        _chunk_store: Option<&ket_lang::ChunkStore>,
        _codecs: &StorageCodecRegistry,
    ) -> Result<ket_lang::ResourceBindResult, String> {
        Err("unused in streaming backpressure test".into())
    }

    fn project(
        &self,
        _graph: &ket_core::SemanticGraph,
        _file_path: &str,
        _chunk_store: Option<&ket_lang::ChunkStore>,
        _codecs: &StorageCodecRegistry,
    ) -> Result<Option<ket_lang::ProjectedResource>, String> {
        Ok(None)
    }

    fn extract_contracts(
        &self,
        _graph: &ket_core::SemanticGraph,
    ) -> Result<ket_lang::PolyglotResourceLinkResult, String> {
        Ok(ket_lang::PolyglotResourceLinkResult::default())
    }

    fn diff_summary(
        &self,
        _before: &ket_core::SemanticGraph,
        _after: &ket_core::SemanticGraph,
        file_path: &str,
    ) -> Result<ket_lang::ResourceDiffSummary, String> {
        Ok(ket_lang::ResourceDiffSummary {
            file_path: file_path.to_string(),
            adapter_id: self.id().to_string(),
            summary: String::new(),
            added: Vec::new(),
            modified: Vec::new(),
            removed: Vec::new(),
        })
    }
}

#[test]
fn unrepresented_assets_low_budget_small_near_threshold_amplified_parity_and_cancel() {
    let (done_tx, done_rx) = std::sync::mpsc::channel::<Result<(), String>>();
    let handle = std::thread::spawn(move || {
        let res = std::panic::catch_unwind(|| {
            let tmp = tempfile::tempdir().unwrap();
            let amp_dir = tmp.path().join("amp_fixture");
            let near_dir = tmp.path().join("near_threshold_fixture");
            fs::create_dir_all(&amp_dir).unwrap();
            fs::create_dir_all(&near_dir).unwrap();

            for i in 0..80usize {
                let small_body = format!(
                    "small_asset_{i:03} {}\n",
                    "token_alpha_beta_gamma ".repeat(60 + (i % 40))
                );
                assert!(small_body.len() < 64 * 1024);
                write_file(
                    &amp_dir,
                    &format!("small/s_{i:03}.txt"),
                    small_body.as_bytes(),
                );
            }
            for i in 0..14usize {
                let seed = format!("amp_seed_{i:02}_small_input");
                assert!(seed.len() < 64);
                write_file(&amp_dir, &format!("structured/doc_{i:02}.amp"), seed.as_bytes());
            }
            let oversized_text = "oversized_inline_asset_line_0123456789\n".repeat(2_000);
            assert!(oversized_text.len() > 64 * 1024);
            write_file(&amp_dir, "oversized/big_note.txt", oversized_text.as_bytes());

            let mut res_reg = ket_lang::create_default_resource_registry();
            res_reg.register_lazy(
                "amplifying_test_asset",
                &["text/x-ket-amplifying-test"],
                &[".amp"],
                || std::sync::Arc::new(AmplifyingAssetResourceAdapter),
            );
            let mut reg = create_default_language_registry();
            reg.set_resource_registry(std::sync::Arc::new(res_reg));
            let codecs = StorageCodecRegistry::default();
            let amp_store = ket_lang::ChunkStore::open(tmp.path().join("amp_chunks")).unwrap();

            let mut low_budget_4w = IngestBudgetConfig::for_profile(
                ket_core::IngestHostProfile::Budget8Gib,
            );
            low_budget_4w.max_inflight_bytes = 128 * 1024;
            low_budget_4w.oversized_source_file_bytes = 48 * 1024;
            low_budget_4w.max_workers = 4;

            let mut low_budget_1w = low_budget_4w;
            low_budget_1w.max_workers = 1;

            let mut nodes_4w = Vec::new();
            let mut order_4w = Vec::new();
            let mut emitted_4w = 0usize;
            let summary_4w = reg
                .ingest_polyglot_streaming(
                    &amp_dir,
                    Some(&amp_store),
                    &codecs,
                    &low_budget_4w,
                    None,
                    |node| {
                        emitted_4w += 1;
                        if emitted_4w.is_multiple_of(15) {
                            std::thread::sleep(std::time::Duration::from_millis(1));
                        }
                        order_4w.push((
                            node.file_path.as_deref().unwrap_or("").to_owned(),
                            node.id.clone(),
                        ));
                        nodes_4w.push(node);
                        Ok(())
                    },
                )
                .unwrap();

            let mut nodes_1w = Vec::new();
            let mut order_1w = Vec::new();
            let summary_1w = reg
                .ingest_polyglot_streaming(
                    &amp_dir,
                    Some(&amp_store),
                    &codecs,
                    &low_budget_1w,
                    None,
                    |node| {
                        order_1w.push((
                            node.file_path.as_deref().unwrap_or("").to_owned(),
                            node.id.clone(),
                        ));
                        nodes_1w.push(node);
                        Ok(())
                    },
                )
                .unwrap();

            let legacy = reg
                .ingest_polyglot_repo_with_store(&amp_dir, Some(&amp_store), &codecs)
                .unwrap();

            let total_amp_files = 80 + 14 + 1;
            assert_eq!(
                order_4w, order_1w,
                "parallel bounded asset streaming must preserve exact deterministic emission order"
            );
            let g_4w = ket_core::SemanticGraph::new(nodes_4w);
            let g_1w = ket_core::SemanticGraph::new(nodes_1w);
            assert_eq!(
                g_4w.merkle_root_hex(),
                g_1w.merkle_root_hex(),
                "4-worker and 1-worker bounded streaming must match Merkle root"
            );
            assert_eq!(
                g_4w.merkle_root_hex(),
                legacy.graph.merkle_root_hex(),
                "bounded asset streaming must match legacy in-memory Merkle root parity"
            );
            assert_eq!(summary_4w.gate_metrics.current_in_flight_bytes, 0);
            assert_eq!(summary_1w.gate_metrics.current_in_flight_bytes, 0);
            assert!(
                summary_4w.gate_metrics.total_acquisitions >= (total_amp_files * 2) as u64,
                "every small (<64 KiB), amplified, and oversized file must be accounted on both input and output lanes: {:?}",
                summary_4w.gate_metrics
            );
            assert!(
                summary_4w.gate_metrics.backpressure_waits >= 1,
                "tight 128 KiB budget with 80 small + 14 amplified assets must engage backpressure: {:?}",
                summary_4w.gate_metrics
            );
            assert!(
                summary_4w.gate_metrics.oversized_exclusive_acquisitions >= 1,
                "oversized input and amplified outputs must record explicit oversized admission: {:?}",
                summary_4w.gate_metrics
            );
            assert!(
                summary_4w.gate_metrics.peak_in_flight_bytes < 600 * 1024,
                "amplified structured outputs (~2.4 MiB total) must stay bounded far below full-window retention: {:?}",
                summary_4w.gate_metrics
            );

            let cancel = AtomicBool::new(false);
            let mut seen_before_cancel = 0usize;
            let cancel_res = reg.ingest_polyglot_streaming(
                &amp_dir,
                Some(&amp_store),
                &codecs,
                &low_budget_4w,
                Some(&cancel),
                |_node| {
                    seen_before_cancel += 1;
                    if seen_before_cancel == 4 {
                        cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Ok(())
                },
            );
            assert!(
                cancel_res
                    .as_ref()
                    .is_err_and(|e| e.to_ascii_lowercase().contains("cancel")),
                "cancellation under active backpressure must abort cleanly without stalling: {cancel_res:?}"
            );

            let consumer_err = reg.ingest_polyglot_streaming(
                &amp_dir,
                Some(&amp_store),
                &codecs,
                &low_budget_4w,
                None,
                |_node| Err("injected downstream consumer error".into()),
            );
            assert!(
                consumer_err
                    .as_ref()
                    .is_err_and(|e| e.contains("injected downstream consumer error")),
                "consumer error under active workers must wake and join all workers cleanly: {consumer_err:?}"
            );

            for i in 0..48usize {
                let small_body = format!("tiny_near_fixture_{i:02} {}\n", "abc123 ".repeat(30));
                write_file(
                    &near_dir,
                    &format!("small/t_{i:02}.txt"),
                    small_body.as_bytes(),
                );
            }
            let near_threshold_payload = "near_one_mib_inline_text_asset_payload_0123456789abcdef\n"
                .repeat(15_000);
            assert!(near_threshold_payload.len() > 800 * 1024);
            assert!(near_threshold_payload.len() < ket_lang::BINARY_INLINE_THRESHOLD);
            for i in 0..16usize {
                write_file(
                    &near_dir,
                    &format!("near/n_{i:02}.txt"),
                    near_threshold_payload.as_bytes(),
                );
            }
            let huge_binary = vec![0xABu8; 2 * 1024 * 1024 + 4096];
            write_file(&near_dir, "oversized/blob.bin", &huge_binary);

            let plain_reg = create_default_language_registry();
            let near_store = ket_lang::ChunkStore::open(tmp.path().join("near_chunks")).unwrap();
            let mut near_budget = IngestBudgetConfig::for_profile(
                ket_core::IngestHostProfile::Budget8Gib,
            );
            near_budget.max_inflight_bytes = 2 * 1024 * 1024;
            near_budget.oversized_source_file_bytes = 1536 * 1024;
            near_budget.max_workers = 4;

            let mut near_nodes = Vec::new();
            let mut near_order = Vec::new();
            let near_summary = plain_reg
                .ingest_polyglot_streaming(
                    &near_dir,
                    Some(&near_store),
                    &codecs,
                    &near_budget,
                    None,
                    |node| {
                        near_order.push((
                            node.file_path.as_deref().unwrap_or("").to_owned(),
                            node.id.clone(),
                        ));
                        near_nodes.push(node);
                        Ok(())
                    },
                )
                .unwrap();

            let mut near_budget_1w = near_budget;
            near_budget_1w.max_workers = 1;
            let mut near_order_1w = Vec::new();
            let _ = plain_reg
                .ingest_polyglot_streaming(
                    &near_dir,
                    Some(&near_store),
                    &codecs,
                    &near_budget_1w,
                    None,
                    |node| {
                        near_order_1w.push((
                            node.file_path.as_deref().unwrap_or("").to_owned(),
                            node.id.clone(),
                        ));
                        Ok(())
                    },
                )
                .unwrap();

            let near_legacy = plain_reg
                .ingest_polyglot_repo_with_store(&near_dir, Some(&near_store), &codecs)
                .unwrap();
            let near_graph = ket_core::SemanticGraph::new(near_nodes);

            assert_eq!(near_order, near_order_1w);
            assert_eq!(
                near_graph.merkle_root_hex(),
                near_legacy.graph.merkle_root_hex(),
                "near-threshold inline assets + oversized binary must match legacy Merkle parity"
            );
            assert_eq!(near_summary.gate_metrics.current_in_flight_bytes, 0);
            let total_near_files = 48 + 16 + 1;
            assert!(
                near_summary.gate_metrics.total_acquisitions >= (total_near_files * 2) as u64,
                "all near-threshold and small assets must be accounted on both lanes: {:?}",
                near_summary.gate_metrics
            );
            assert!(
                near_summary.gate_metrics.backpressure_waits >= 1,
                "16 near-1-MiB assets under 2 MiB budget must trigger backpressure: {:?}",
                near_summary.gate_metrics
            );
            assert!(
                near_summary.gate_metrics.oversized_exclusive_acquisitions >= 1,
                "oversized binary asset must trigger exclusive oversized admission: {:?}",
                near_summary.gate_metrics
            );
            assert!(
                near_summary.gate_metrics.peak_in_flight_bytes < 5 * 1024 * 1024,
                "peak in-flight bytes must stay strictly bounded far below the ~13.4 MiB near-threshold payload sum: {:?}",
                near_summary.gate_metrics
            );
        });
        let _ = done_tx.send(res.map_err(|_| "test thread panicked".to_string()));
    });

    match done_rx.recv_timeout(std::time::Duration::from_secs(30)) {
        Ok(Ok(())) => handle.join().unwrap(),
        Ok(Err(e)) => panic!("bounded asset streaming regression failed: {e}"),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            panic!("bounded asset streaming regression deadlocked or stalled past 30s timeout");
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            panic!("bounded asset streaming regression worker thread exited unexpectedly");
        }
    }
}
