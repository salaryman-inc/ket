use super::vcs::{bytes, History, Repo};
use super::{body, micros, node, patch, Report, Result, Suite};
use ket_agent::AgentSigner;
use ket_core::{
    apply_patch_set, BindingContext, CausalPatch, Contract, Edge, EdgeKind, GraphOp, KetRepo,
    NodeKind, SemanticGraph, SemanticNode, VerificationResult, VerificationTimings, Witness,
    WitnessIndex, WitnessResult,
};
use ket_crypto::{sign_cert, ActorKeyPair, CertScope, ShortLivedCert};
use ket_workspace::{ContentObjectStore, KetWorkspaceServer, McpProfile};
use ket_lang::{
    create_default_language_registry, VerificationCache, VerificationCacheConfig,
    WarmVerificationPool,
};
use serde_json::json;
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::process::Command;
use std::time::Instant;

const WIDTH: usize = 50;

pub(super) fn tiers(ceiling: usize, ladder: &[usize]) -> Vec<usize> {
    ladder
        .iter()
        .copied()
        .filter(|n| *n < ceiling)
        .chain([ceiling])
        .collect()
}

pub(super) fn run(report: &mut Report<'_>) -> Result<()> {
    for size in tiers(
        report.options.max_nodes.get(),
        &[1_000, 10_000, 50_000, 100_000, 1_000_000],
    ) {
        nodes(report, size)?;
    }
    for count in tiers(report.options.max_patches.get(), &[10_000, 100_000]) {
        history(report, count)?;
    }
    Ok(())
}

fn percentiles(mut samples: Vec<f64>) -> [f64; 2] {
    samples.sort_by(f64::total_cmp);
    [50, 99].map(|p| samples[(samples.len() * p).div_ceil(100) - 1])
}

fn solve(graph: &SemanticGraph, patches: &[CausalPatch]) -> Result<(f64, SemanticGraph)> {
    let mut repo = KetRepo::new(graph.clone(), vec![]);
    repo.pending_patches = patches.to_vec();
    let start = Instant::now();
    let result = repo.solve(None);
    let us = micros(start);
    if result.advanced_patch_ids.len() != patches.len() {
        return Err("scale solver held independent patches".into());
    }
    Ok((us, repo.graph))
}

fn nodes(report: &mut Report<'_>, size: usize) -> Result<()> {
    let start = Instant::now();
    let graph = SemanticGraph::new((0..size).map(|i| {
        let mut n = node(i, &format!("m{}", i / WIDTH));
        if !i.is_multiple_of(WIDTH) {
            n.edges.push(Edge {
                to: ket_core::SharedStr::from(format!("f{}", i - 1)),
                kind: EdgeKind::Calls,
            });
            n.body = format!("pub fn @{{self}}() -> usize {{ @{{f{}}}() + 1 }}", i - 1);
        }
        n
    }));
    let build_us = micros(start);
    let modules = size.div_ceil(WIDTH);
    let agents = modules.min(5);
    let edits = (0..agents)
        .map(|i| {
            let index = (modules * i / agents) * WIDTH;
            patch(
                i,
                GraphOp::MutateBody {
                    node_id: format!("f{index}"),
                    new_body: body(index + 1),
                    new_edges: vec![],
                    new_symbol_spans: None,
                    new_blob_ref: None,
                },
            )
        })
        .collect::<Vec<_>>();
    let expected = edits
        .iter()
        .map(|p| p.mutates[0].target_node_id().to_owned())
        .collect::<BTreeSet<_>>();
    let mut clones = vec![];
    let mut apply_times = vec![];
    let mut single = vec![];
    let mut multi = vec![];
    let mut diffs = vec![];
    let mut visits = 0;
    let mut next = SemanticGraph::default();
    for _ in 0..report.options.samples.get() {
        let start = Instant::now();
        let snap = std::hint::black_box(graph.clone());
        clones.push(micros(start));
        if snap != graph {
            return Err("snapshot differs from base".into());
        }
        let start = Instant::now();
        let applied = apply_patch_set(&graph, &edits);
        apply_times.push(micros(start));
        let (one_us, one) = solve(&graph, &edits[..1])?;
        single.push(one_us);
        let (many_us, solved) = solve(&graph, &edits)?;
        multi.push(many_us);
        visits = 0;
        let start = Instant::now();
        let changed = graph
            .nodes
            .diff_keys_with_visitor(&solved.nodes, || visits += 1);
        diffs.push(micros(start));
        if changed != expected
            || solved.merkle_root_hex() != applied.graph.merkle_root_hex()
            || one.diff_node_ids(&graph).len() != 1
        {
            return Err("apply, solve or Merkle diff disagreed with fixture".into());
        }
        next = solved;
    }
    let [clone_p50, clone_p99] = percentiles(clones);
    let [apply_p50, apply_p99] = percentiles(apply_times);
    let [single_p50, single_p99] = percentiles(single);
    let [multi_p50, multi_p99] = percentiles(multi);
    let [diff_p50, diff_p99] = percentiles(diffs);
    report.row(
        Suite::B,
        "Nodes",
        size,
        "ket",
        json!({
            "build_us": build_us,
            "process_rss_bytes": rss(),
            "clone_p50_us": clone_p50,
            "clone_p99_us": clone_p99,
            "agents": agents,
            "apply_p50_us": apply_p50,
            "apply_p99_us": apply_p99,
            "single_solve_p50_us": single_p50,
            "single_solve_p99_us": single_p99,
            "multi_solve_p50_us": multi_p50,
            "multi_solve_p99_us": multi_p99
        }),
    );
    let registry = create_default_language_registry();
    let dir = tempfile::tempdir()?;
    let start = Instant::now();
    let files = registry.export_dirty_modules(&graph, &next, dir.path())?;
    let projection_us = micros(start);
    let expected_files = (0..agents)
        .map(|i| dir.path().join(format!("src/m{}.rs", modules * i / agents)))
        .collect::<BTreeSet<_>>();
    if files
        .iter()
        .map(std::path::PathBuf::from)
        .collect::<BTreeSet<_>>()
        != expected_files
        || !expected_files.iter().all(|p| p.is_file())
    {
        return Err("incremental projection wrote unexpected files".into());
    }
    report.row(
        Suite::B,
        "Merkle diff and projection",
        size,
        "ket",
        json!({
            "changed": expected.len(),
            "visited": visits,
            "diff_p50_us": diff_p50,
            "diff_p99_us": diff_p99,
            "projected_files": files.len(),
            "projection_us": projection_us
        }),
    );
    let witnesses = (0..modules)
        .map(|m| Witness {
            id: format!("w{m}"),
            description: "check edited root".into(),
            code: body(m * WIDTH + 1),
            target_nodes: vec![format!("f{}", ((m + 1) * WIDTH).min(size) - 1)],
        })
        .collect::<Vec<_>>();
    let witness_index = WitnessIndex::from_witnesses(witnesses.clone());
    let scanned = next.select_affected_witnesses(&expected, &witnesses);
    let mut selections = vec![];
    let mut examined_candidates = 0;
    let expected_ids = (0..agents)
        .map(|i| format!("w{}", modules * i / agents))
        .collect::<BTreeSet<_>>();
    for _ in 0..report.options.samples.get() {
        let start = Instant::now();
        let selected = next.select_affected_witnesses_indexed(&expected, &witness_index);
        selections.push(micros(start));
        examined_candidates = selected.examined_candidates;
        if selected.witnesses != scanned
            || selected
                .witnesses
                .iter()
                .map(|w| w.id.clone())
                .collect::<BTreeSet<_>>()
                != expected_ids
        {
            return Err("witness selection missed reverse dependencies".into());
        }
    }
    let executed = RefCell::new(Vec::new());
    let verifier = |candidate: &SemanticGraph, batch: &[Witness]| {
        let start = Instant::now();
        let results = batch
            .iter()
            .map(|w| {
                executed.borrow_mut().push(w.id.clone());
                let index = w.id[1..].parse::<usize>().unwrap() * WIDTH;
                let passed = candidate
                    .get_node(&format!("f{index}"))
                    .is_some_and(|n| n.body == w.code);
                WitnessResult {
                    witness_id: w.id.clone(),
                    description: w.description.clone(),
                    passed,
                    error: None,
                    sandbox: None,
                    counterexample: None,
                }
            })
            .collect::<Vec<_>>();
        let ms = start.elapsed().as_secs_f64() * 1000.0;
        VerificationResult {
            ok: results.iter().all(|r| r.passed),
            type_errors: vec![],
            witness_results: results,
            timings: VerificationTimings {
                projection_ms: 0.0,
                typecheck_ms: 0.0,
                witnesses_ms: ms,
                total_ms: ms,
                ..VerificationTimings::default()
            },
            sandbox: None,
        }
    };
    let mut repo = KetRepo::new(graph.clone(), witnesses);
    repo.pending_patches = edits;
    let solved = repo.solve(Some(&verifier));
    let ids = executed.into_inner();
    if solved.advanced_patch_ids.len() != agents
        || ids.len() != agents
        || ids.iter().cloned().collect::<BTreeSet<_>>() != expected_ids
    {
        return Err("merge did not execute exactly the expected witnesses".into());
    }
    let [p50, p99] = percentiles(selections);
    report.row(
        Suite::B,
        "Dirty cone",
        size,
        "ket",
        json!({
            "available": modules,
            "examined_candidates": examined_candidates,
            "executed": ids.len(),
            "selection_p50_us": p50,
            "selection_p99_us": p99
        }),
    );
    signer_preparation(report, size, &graph)?;
    checkpoint_storage(report, size, &graph)?;
    if size <= 10_000 {
        incremental_verification(report, size, &graph)?;
    }
    Ok(())
}

fn checkpoint_storage(report: &mut Report<'_>, size: usize, graph: &SemanticGraph) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = ContentObjectStore::open(dir.path())?;

    let _ = store.write_checkpoint("F0", 0, 0, graph)?;
    let full_cp = store
        .load_raw_checkpoint("F0")?
        .ok_or("missing F0 checkpoint")?;

    let full_edit_graph = apply_patch_set(
        graph,
        &[patch(
            0,
            GraphOp::MutateBody {
                node_id: "f0".into(),
                new_body: body(size + 99),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            },
        )],
    )
    .graph;
    let start = Instant::now();
    let full_stats = store.write_checkpoint("Ffull", 1, 1, &full_edit_graph)?;
    let full_write_us = micros(start);
    let full_edit_cp = store
        .load_raw_checkpoint("Ffull")?
        .ok_or("missing Ffull checkpoint")?;

    let start = Instant::now();
    let hydrated_full = ContentObjectStore::open(dir.path())?.hydrate_graph(&full_edit_cp)?;
    let full_hydrate_us = micros(start);
    if hydrated_full.merkle_root_hex() != full_edit_graph.merkle_root_hex() {
        return Err("full checkpoint hydration mismatch".into());
    }

    let delta_samples = report.options.samples.get().clamp(1, 16);
    let mut cur_graph = graph.clone();
    let mut cur_label = "F0".to_string();
    let mut cur_cp = full_cp;
    let mut delta_writes = Vec::with_capacity(delta_samples);
    let mut delta_bytes = 0usize;

    for i in 1..=delta_samples {
        let edit = patch(
            i,
            GraphOp::MutateBody {
                node_id: "f0".into(),
                new_body: body(i + 1),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            },
        );
        let next_graph = apply_patch_set(&cur_graph, &[edit]).graph;
        let fid = format!("F{i}");
        let start = Instant::now();
        let (stats, next_cp) = store.write_incremental_checkpoint(
            &fid,
            i,
            i,
            &cur_graph,
            &cur_label,
            &cur_cp,
            &next_graph,
        )?;
        delta_writes.push(micros(start));
        if !stats.is_delta || stats.delta_chain_len != i {
            return Err("expected incremental delta checkpoint".into());
        }
        delta_bytes = stats.bytes_written;
        cur_graph = next_graph;
        cur_label = fid;
        cur_cp = next_cp;
    }

    let start = Instant::now();
    let fresh_store = ContentObjectStore::open(dir.path())?;
    let raw_latest = fresh_store
        .load_raw_checkpoint("latest")?
        .ok_or("missing latest delta checkpoint")?;
    let hydrated_delta = fresh_store.hydrate_graph(&raw_latest)?;
    let delta_hydrate_us = micros(start);
    if hydrated_delta.merkle_root_hex() != cur_graph.merkle_root_hex() {
        return Err("delta checkpoint hydration mismatch".into());
    }

    let [delta_p50, delta_p99] = percentiles(delta_writes);
    let bytes_reduction_ratio = full_stats.bytes_written as f64 / delta_bytes.max(1) as f64;
    report.row(
        Suite::B,
        "Checkpoint storage",
        size,
        "ket",
        json!({
            "full_write_us": full_write_us,
            "full_bytes": full_stats.bytes_written,
            "full_hydrate_us": full_hydrate_us,
            "delta_write_p50_us": delta_p50,
            "delta_write_p99_us": delta_p99,
            "delta_bytes": delta_bytes,
            "bytes_reduction_ratio": bytes_reduction_ratio,
            "delta_hydrate_us": delta_hydrate_us
        }),
    );
    Ok(())
}

pub(super) fn py_bench_graph(size: usize) -> SemanticGraph {
    SemanticGraph::new((0..size).map(|i| {
        let module = format!("m{}", i / WIDTH);
        let mut edges = Vec::new();
        let body = if i.is_multiple_of(WIDTH) {
            format!("def @{{self}}() -> int:\n    return {i}")
        } else {
            edges.push(Edge {
                to: ket_core::SharedStr::from(format!("py_f{}", i - 1)),
                kind: EdgeKind::Calls,
            });
            format!(
                "def @{{self}}() -> int:\n    return @{{py_f{}}}() + 1",
                i - 1
            )
        };
        SemanticNode {
            id: format!("py_f{i}"),
            module: ket_core::SharedStr::new(&module),
            kind: NodeKind::Function,
            name: format!("f{i}"),
            language: "py".into(),
            file_path: Some(ket_core::SharedStr::from(format!("{module}.py"))),
            directive: None,
            order_rank: Some(i as i64),
            leading_trivia: None,
            previous_names: vec![],
            exported: true,
            is_default_export: false,
            contract: Contract {
                signature: format!("def f{i}() -> int:"),
                behavior_tags: vec![],
                signature_spans: vec![],
            },
            body,
            edges,
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: vec![],
            span_indexed: false,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        }
    }))
}

fn ts_bench_graph(size: usize) -> SemanticGraph {
    SemanticGraph::new((0..size).map(|i| {
        let module = format!("m{}", i / WIDTH);
        let mut edges = Vec::new();
        let body = if i.is_multiple_of(WIDTH) {
            format!("export function @{{self}}(): number {{ return {i}; }}")
        } else {
            edges.push(Edge {
                to: ket_core::SharedStr::from(format!("ts_f{}", i - 1)),
                kind: EdgeKind::Calls,
            });
            format!(
                "export function @{{self}}(): number {{ return @{{ts_f{}}}() + 1; }}",
                i - 1
            )
        };
        SemanticNode {
            id: format!("ts_f{i}"),
            module: ket_core::SharedStr::new(&module),
            kind: NodeKind::Function,
            name: format!("f{i}"),
            language: "ts".into(),
            file_path: Some(ket_core::SharedStr::from(format!("{module}.ts"))),
            directive: None,
            order_rank: Some(i as i64),
            leading_trivia: None,
            previous_names: vec![],
            exported: true,
            is_default_export: false,
            contract: Contract {
                signature: format!("export function f{i}(): number"),
                behavior_tags: vec![],
                signature_spans: vec![],
            },
            body,
            edges,
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: vec![],
            span_indexed: false,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        }
    }))
}

fn measure_verification_lang(
    report: &mut Report<'_>,
    size: usize,
    system: &'static str,
    scope: &str,
    base_graph: &SemanticGraph,
    node_id: &str,
    make_body: impl Fn(usize) -> String,
) -> Result<()> {
    let registry = create_default_language_registry();
    let cold_start = Instant::now();
    let cold_res = registry.verify_polyglot_graph(base_graph, &[])?;
    let cold_ms = cold_start.elapsed().as_secs_f64() * 1000.0;
    if !cold_res.ok {
        return Err(format!(
            "cold verification failed for {system}: {:?}",
            cold_res.type_errors
        )
        .into());
    }

    let pool = WarmVerificationPool::new();
    let warmup = registry.verify_polyglot_graph_warm(&pool, scope, base_graph, &[])?;
    if !warmup.ok {
        return Err(format!(
            "warm-up verification failed for {system}: {:?}",
            warmup.type_errors
        )
        .into());
    }

    let samples = report.options.samples.get().clamp(1, 10);
    let mut cur = base_graph.clone();
    let mut warm_times = Vec::with_capacity(samples);
    for i in 1..=samples {
        let edit = patch(
            i,
            GraphOp::MutateBody {
                node_id: node_id.to_owned(),
                new_body: make_body(i + 1),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            },
        );
        cur = apply_patch_set(&cur, &[edit]).graph;
        let start = Instant::now();
        let res = registry.verify_polyglot_graph_warm(&pool, scope, &cur, &[])?;
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        if !res.ok {
            return Err(format!(
                "warm verification failed for {system}: {:?}",
                res.type_errors
            )
            .into());
        }
        warm_times.push(elapsed_ms);
    }

    let [warm_p50_ms, warm_p99_ms] = percentiles(warm_times);
    let cache_dir = tempfile::tempdir()?;
    let cache = VerificationCache::open(cache_dir.path(), VerificationCacheConfig::default());
    let seed = registry.verify_polyglot_graph_cached(
        &pool,
        scope,
        Some(base_graph),
        true,
        &cur,
        &[],
        &cache,
    )?;
    if !seed.ok {
        return Err(format!(
            "cache-seed verification failed for {system}: {:?}",
            seed.type_errors
        )
        .into());
    }

    let mut cache_hit_times = Vec::with_capacity(samples);
    for _ in 0..samples {
        let start = Instant::now();
        let res = registry.verify_polyglot_graph_cached(
            &pool,
            scope,
            Some(base_graph),
            true,
            &cur,
            &[],
            &cache,
        )?;
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        if !res.ok || res.timings.cache_hits == 0 || res.timings.cache_misses != 0 {
            return Err(format!("expected verification cache hit for {system}: {res:?}").into());
        }
        cache_hit_times.push(elapsed_ms);
    }

    let [cache_hit_p50_ms, cache_hit_p99_ms] = percentiles(cache_hit_times);
    let speedup = cold_ms / warm_p50_ms.max(0.001);
    let cache_hit_speedup = cold_ms / cache_hit_p50_ms.max(0.001);
    report.row(
        Suite::B,
        "Incremental verification",
        size,
        system,
        json!({
            "cold_ms": cold_ms,
            "warm_p50_ms": warm_p50_ms,
            "warm_p99_ms": warm_p99_ms,
            "cache_hit_p50_ms": cache_hit_p50_ms,
            "cache_hit_p99_ms": cache_hit_p99_ms,
            "speedup": speedup,
            "cache_hit_speedup": cache_hit_speedup
        }),
    );
    Ok(())
}

fn incremental_verification(
    report: &mut Report<'_>,
    size: usize,
    rs_graph: &SemanticGraph,
) -> Result<()> {
    let py_graph = py_bench_graph(size);
    measure_verification_lang(
        report,
        size,
        "ket-py",
        "bench-py",
        &py_graph,
        "py_f0",
        |v| format!("def @{{self}}() -> int:\n    return {v}"),
    )?;

    measure_verification_lang(report, size, "ket-rs", "bench-rs", rs_graph, "f0", body)?;

    let probe = ts_bench_graph(1);
    let registry = create_default_language_registry();
    if registry
        .verify_polyglot_graph(&probe, &[])
        .is_ok_and(|res| res.ok)
    {
        let ts_graph = ts_bench_graph(size);
        measure_verification_lang(
            report,
            size,
            "ket-ts",
            "bench-ts",
            &ts_graph,
            "ts_f0",
            |v| format!("export function @{{self}}(): number {{ return {v}; }}"),
        )?;
    }

    Ok(())
}

struct ByteCounter(usize);

impl Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn signer_preparation(report: &mut Report<'_>, size: usize, graph: &SemanticGraph) -> Result<()> {
    let mut full_counter = ByteCounter(0);
    serde_json::to_writer(&mut full_counter, graph)?;
    let full_graph_bytes = full_counter.0;

    let dir = tempfile::tempdir()?;
    let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Agent)?;
    let ca = ActorKeyPair::generate("bench-ca")?;
    let key = ActorKeyPair::generate("bench-agent")?;
    let cert = sign_cert(
        &ca,
        ShortLivedCert {
            cert_id: "bench-cert".into(),
            actor_id: "bench-agent".into(),
            issuer_id: ca.actor_id.clone(),
            not_before: 0,
            not_after: u64::MAX,
            subject_public_key_b64: key.public_key_b64.clone(),
            allowed_nodes: vec!["*".into()],
            scope: Some(CertScope {
                allowed_modules: vec!["m0".into()],
                allowed_tracks: vec![ws.default_landing_track()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )?;
    ws.add_trusted_ca(&ca);
    ws.genesis_graph = graph.clone();
    ws.repo = KetRepo::new(graph.clone(), vec![]);

    let target = if size > 1 { "f1" } else { "f0" };
    let code = if size > 1 {
        "pub fn f1() -> usize { f0() + 2 }"
    } else {
        "pub fn f0() -> usize { 1 }"
    };
    let request = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "ket_land",
            "arguments": {
                "symbol": target,
                "code": code,
                "solve": false
            }
        }
    });

    let mut run_prepare = |signer: &AgentSigner| -> Result<(usize, f64, BindingContext)> {
        let mut transfer_bytes = 0usize;
        let mut observed_ctx: Option<BindingContext> = None;
        let start = Instant::now();
        let response = signer.forward(request.clone(), |req| {
            let args = &req["params"]["arguments"];
            if args["prepareOnly"] == true {
                let prepared = ws.call_tool("ket_land", args)?;
                if prepared["ok"] != true {
                    return Err(format!("unexpected prepare failure: {prepared}"));
                }
                let text = prepared.to_string();
                transfer_bytes = text.len();
                observed_ctx = Some(
                    serde_json::from_value(prepared["bindingContext"].clone())
                        .map_err(|e| e.to_string())?,
                );
                Ok(json!({
                    "result": {
                        "isError": false,
                        "content": [{"type": "text", "text": text}]
                    }
                }))
            } else {
                Ok(json!({
                    "result": {
                        "isError": false,
                        "content": [{"type": "text", "text": "{\"ok\":true,\"status\":\"queued\"}"}]
                    }
                }))
            }
        })?;
        let elapsed_us = micros(start);
        if response["result"]["isError"] == true {
            return Err(format!("signer preparation failed: {response}").into());
        }
        let ctx = observed_ctx.ok_or("missing bindingContext in preparation response")?;
        Ok((transfer_bytes, elapsed_us, ctx))
    };

    let mut cold_times = Vec::with_capacity(report.options.samples.get());
    let mut cold_bytes = 0usize;
    for _ in 0..report.options.samples.get() {
        let signer = AgentSigner::new(key.clone(), cert.clone())?;
        let (bytes_sent, elapsed_us, ctx) = run_prepare(&signer)?;
        if ctx.targets.len() != 1 || (size > 1 && ctx.stubs.len() != 1) {
            return Err("cold signer preparation did not produce minimal context".into());
        }
        cold_bytes = bytes_sent;
        cold_times.push(elapsed_us);
    }

    let warm_signer = AgentSigner::new(key, cert)?;
    let _ = run_prepare(&warm_signer)?;
    let mut cached_times = Vec::with_capacity(report.options.samples.get());
    let mut cached_bytes = 0usize;
    for _ in 0..report.options.samples.get() {
        let (bytes_sent, elapsed_us, ctx) = run_prepare(&warm_signer)?;
        if !ctx.targets.is_empty()
            || !ctx.stubs.is_empty()
            || ctx.omitted_target_ids.len() != 1
            || (size > 1 && ctx.omitted_stub_ids.len() != 1)
        {
            return Err("cached signer preparation did not hit frontier cache".into());
        }
        cached_bytes = bytes_sent;
        cached_times.push(elapsed_us);
    }

    let [cold_p50, cold_p99] = percentiles(cold_times);
    let [cached_p50, cached_p99] = percentiles(cached_times);
    let reduction_ratio = full_graph_bytes as f64 / cold_bytes.max(1) as f64;
    report.row(
        Suite::B,
        "Signer preparation",
        size,
        "ket",
        json!({
            "full_graph_bytes": full_graph_bytes,
            "cold_bytes": cold_bytes,
            "cached_bytes": cached_bytes,
            "reduction_ratio": reduction_ratio,
            "cold_p50_us": cold_p50,
            "cold_p99_us": cold_p99,
            "cached_p50_us": cached_p50,
            "cached_p99_us": cached_p99
        }),
    );
    Ok(())
}

pub(super) fn rss() -> Option<u64> {
    if cfg!(target_os = "linux") {
        return fs::read_to_string("/proc/self/status")
            .ok()?
            .lines()
            .find(|l| l.starts_with("VmRSS:"))?
            .split_whitespace()
            .nth(1)?
            .parse::<u64>()
            .ok()?
            .checked_mul(1024);
    }
    let pid = std::process::id().to_string();
    let (output, unit) = if cfg!(windows) {
        (
            Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-Command",
                    &format!("(Get-Process -Id {pid}).WorkingSet64"),
                ])
                .output()
                .ok()?,
            1,
        )
    } else {
        (
            Command::new("ps")
                .args(["-o", "rss=", "-p", &pid])
                .output()
                .ok()?,
            1024,
        )
    };
    String::from_utf8(output.stdout)
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()?
        .checked_mul(unit)
}

fn history(report: &mut Report<'_>, count: usize) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full)?;
    let mut git = History::default();
    for i in 0..count {
        let op = if i == 0 {
            GraphOp::AddNode { node: node(0, "m") }
        } else {
            GraphOp::MutateBody {
                node_id: "f0".into(),
                new_body: body(i),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }
        };
        let mut p = patch(i, op);
        p.base_frontier = ws.repo.frontier_id();
        if i > 0 {
            p.parents.push(format!("p{}", i - 1));
        }
        ws.repo.replay_committed_patch(p.clone())?;
        ws.repo.frontier_snapshots.clear();
        ws.log.stage(p)?;
        git.commit(
            "history",
            i + 1,
            (i > 0).then_some(i),
            &[(
                "src/m.rs",
                &format!("{}\n", body(i).replace("@{self}", "f0")),
            )],
        );
    }
    ws.persist_all()?;
    let root = ws.repo.graph.merkle_root_hex();
    drop(ws);
    let start = Instant::now();
    let loaded = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full)?;
    let recovery_us = micros(start);
    if loaded.checkpoint_replayed_from != count
        || loaded.repo.graph.merkle_root_hex() != root
        || loaded.repo.frontier_index != count
    {
        return Err("checkpoint recovery mismatch or unexpected replay".into());
    }
    let store = dir.path().join(".ket");
    let objects = bytes(&store.join("objects"))?;
    let checkpoints = bytes(&store.join("checkpoints"))?;
    report.row(
        Suite::B,
        "History",
        count,
        "ket",
        json!({
            "recovery_us": recovery_us,
            "checkpoint_entries": loaded.checkpoint_replayed_from,
            "objects_bytes": objects,
            "checkpoints_bytes": checkpoints,
            "store_bytes": bytes(&store)?
        }),
    );
    let repo = Repo::new(&git, "history", false)?;
    repo.git(&["repack", "-ad"])?;
    let git_dir = repo.path().join(".git");
    let packs = bytes(&git_dir.join("objects/pack"))?;
    if packs == 0
        || repo
            .git(&["rev-list", "--count", "HEAD"])?
            .trim()
            .parse::<usize>()?
            != count
    {
        return Err("incomplete Git pack history".into());
    }
    report.row(
        Suite::B,
        "History",
        count,
        "Git",
        json!({
            "pack_bytes": packs,
            "store_bytes": bytes(&git_dir)?
        }),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_ceiling_and_nearest_rank() {
        assert_eq!(tiers(8, &[10, 100]), [8]);
        assert_eq!(tiers(100, &[10, 100]), [10, 100]);
        assert_eq!(tiers(101, &[10, 100]), [10, 100, 101]);
        assert_eq!(
            percentiles((1..=100).rev().map(f64::from).collect()),
            [50.0, 99.0]
        );
    }
}
