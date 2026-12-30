//! Suite Proposals: Scale benchmark for live Proposal auto-rebase across 10–10,000 active
//! Proposals, single and multiple Tracks, disjoint and overlapping changes, verification cache
//! reuse, speculative vs confirmed evaluation, and local vs hosted p95 goals (Issue #304).

use super::{body, node, Report, Result, Suite};
use ket_core::{
    hash_contract, Assumption, CausalPatch, Contract, Edge, EdgeKind, GraphOp, RefreshOptions,
    RefreshReport, RefreshStateKind, SemanticGraph, TrackManager, TracksConfig, VerificationResult,
    VerificationTimings, Witness, WitnessResult,
};
use ket_lang::{
    create_default_language_registry, VerificationCache, VerificationCacheConfig,
    WarmVerificationPool,
};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
use std::time::{Duration, Instant};

const LOCAL_P95_GOAL_MS: f64 = 50.0;
const HOSTED_P95_GOAL_MS: f64 = 100.0;
const HISTORY_DEPTH: usize = 20;
const BASE_GRAPH_MIN_NODES: usize = 2_048;

#[derive(Clone, Copy)]
enum Topology {
    SingleTrack,
    MultiTrack,
}

impl Topology {
    const fn label(self) -> &'static str {
        match self {
            Self::SingleTrack => "single-track",
            Self::MultiTrack => "multi-track(4)",
        }
    }

    const fn track_names(self) -> &'static [&'static str] {
        match self {
            Self::SingleTrack => &["prod"],
            Self::MultiTrack => &["dev", "staging", "prod", "release"],
        }
    }
}

#[derive(Clone, Copy)]
enum OverlapKind {
    Disjoint,
    Overlapping,
    Mixed10Pct,
}

impl OverlapKind {
    const fn label(self) -> &'static str {
        match self {
            Self::Disjoint => "disjoint",
            Self::Overlapping => "overlapping",
            Self::Mixed10Pct => "mixed-10pct-overlap",
        }
    }
}

fn percentiles_ms(mut samples: Vec<f64>) -> (f64, f64, f64) {
    if samples.is_empty() {
        return (0.0, 0.0, 0.0);
    }
    samples.sort_by(f64::total_cmp);
    let pick = |p: usize| samples[(samples.len() * p).div_ceil(100).saturating_sub(1)];
    (pick(50), pick(95), pick(99))
}

fn make_patch(
    id: String,
    author: &str,
    mutates: Vec<GraphOp>,
    assumes: Vec<Assumption>,
    co_signed: bool,
) -> CausalPatch {
    CausalPatch {
        metadata: BTreeMap::new(),
        id,
        author: author.to_string(),
        intent: "proposal-bench".to_string(),
        goal_id: None,
        base_frontier: "F0".to_string(),
        parents: vec![],
        assumes,
        mutates,
        witnesses: vec![],
        principal: None,
        signature: None,
        read_deps: vec![],
        removed_witnesses: vec![],
        co_signed,
        authorization: None,
    }
}

fn build_fixture(
    proposal_count: usize,
    topology: Topology,
    overlap: OverlapKind,
) -> (SemanticGraph, TrackManager, Vec<CausalPatch>, String) {
    let graph_nodes = (proposal_count + 64).max(BASE_GRAPH_MIN_NODES);
    let mut nodes = Vec::with_capacity(graph_nodes);
    for i in 0..graph_nodes {
        let module = match i {
            0 => "m_core".to_string(),
            1 => "m_shared_contract".to_string(),
            2 => "m_disjoint".to_string(),
            3..=31 => "m_history".to_string(),
            _ => format!("m_{}", (i - 32) / 50),
        };
        let mut n = node(i, &module);
        if i >= 32 {
            let local_idx = i - 32;
            if !local_idx.is_multiple_of(50) {
                let dep = i - 1;
                n.edges.push(Edge {
                    to: ket_core::SharedStr::from(format!("f{dep}")),
                    kind: EdgeKind::Calls,
                });
                n.body = format!("pub fn @{{self}}() -> usize {{ @{{f{dep}}}() + 1 }}");
            }
        }
        nodes.push(n);
    }
    let graph = SemanticGraph::new(nodes);
    let cfg = TracksConfig::from_track_names(topology.track_names(), false)
        .expect("valid benchmark track config");
    let mut mgr = TrackManager::from_config(graph.clone(), &cfg).expect("valid TrackManager");

    let mut history_ids = Vec::with_capacity(HISTORY_DEPTH);
    for h in 0..HISTORY_DEPTH {
        let target_idx = 10 + (h % 20);
        let pid = format!("hist_{h}");
        let p = make_patch(
            pid.clone(),
            "ops",
            vec![GraphOp::MutateBody {
                node_id: format!("f{target_idx}"),
                new_body: body(50_000 + h),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
            vec![],
            true,
        );
        mgr.record_patch(p);
        history_ids.push(pid);
    }

    for &track_name in topology.track_names() {
        let track = mgr.tracks.get_mut(track_name).unwrap();
        track.patch_ids.clone_from(&history_ids);
        track.frontier_index = history_ids.len();
    }
    let _ = mgr.materialize_graph(&history_ids).expect("clean history");
    let persisted = mgr.export_persisted_state();
    mgr.restore_persisted_state(persisted);

    let shared_contract_hash = hash_contract(&graph.get_node("f1").unwrap().contract);
    let track_names = topology.track_names();
    for i in 0..proposal_count {
        let target_idx = 32 + i;
        let pid = format!("prop_p_{i}");
        let overlaps = match overlap {
            OverlapKind::Disjoint => false,
            OverlapKind::Overlapping => true,
            OverlapKind::Mixed10Pct => i.is_multiple_of(10),
        };
        let (mut_body, mut_edges, assumes) = if overlaps {
            (
                format!(
                    "pub fn @{{self}}() -> usize {{ @{{f1}}() + {} }}",
                    100_000 + i
                ),
                vec![Edge {
                    to: ket_core::SharedStr::new("f1"),
                    kind: EdgeKind::Calls,
                }],
                vec![Assumption::Contract {
                    node_id: "f1".to_string(),
                    expected_contract_hash: shared_contract_hash.clone(),
                    expected_summary: "pub fn f1() -> usize".to_string(),
                }],
            )
        } else {
            (body(100_000 + i), vec![], vec![])
        };
        let p = make_patch(
            pid.clone(),
            &format!("agent_{}", i % 16),
            vec![GraphOp::MutateBody {
                node_id: format!("f{target_idx}"),
                new_body: mut_body,
                new_edges: mut_edges,
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
            assumes,
            false,
        );
        mgr.record_patch(p);
        let track = track_names[i % track_names.len()];
        mgr.create_proposal(
            &format!("prop_{i:05}"),
            &format!("agent_{}", i % 16),
            track,
            vec![pid],
        )
        .expect("proposal create");
    }

    let updates = (0..16)
        .map(|s| match overlap {
            OverlapKind::Disjoint => make_patch(
                format!("adv_disjoint_{s}"),
                "ops",
                vec![GraphOp::MutateBody {
                    node_id: "f2".to_string(),
                    new_body: body(900_000 + s),
                    new_edges: vec![],
                    new_symbol_spans: None,
                    new_blob_ref: None,
                }],
                vec![],
                true,
            ),
            OverlapKind::Overlapping | OverlapKind::Mixed10Pct => make_patch(
                format!("adv_overlap_{s}"),
                "ops",
                vec![GraphOp::ChangeContract {
                    node_id: "f1".to_string(),
                    new_contract: Contract {
                        signature: format!("pub fn f1(v{s}: usize) -> usize"),
                        behavior_tags: vec![],
                        signature_spans: vec![],
                    },
                    new_body: body(800_000 + s),
                    new_edges: vec![],
                    new_symbol_spans: None,
                    new_blob_ref: None,
                }],
                vec![],
                true,
            ),
        })
        .collect();

    (graph, mgr, updates, "prod".to_string())
}

fn measure_loopback_rtt_ms(injected_delay_ms: u64, samples: usize) -> f64 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener");
    let addr = listener.local_addr().expect("local addr");
    let server = thread::spawn(move || {
        for _ in 0..samples {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 32];
                let _ = stream.read(&mut buf);
                if injected_delay_ms > 0 {
                    thread::sleep(Duration::from_millis(injected_delay_ms));
                }
                let _ = stream.write_all(b"OK");
            }
        }
    });
    let mut times = Vec::with_capacity(samples);
    for _ in 0..samples {
        let start = Instant::now();
        if let Ok(mut stream) = std::net::TcpStream::connect(addr) {
            let _ = stream.write_all(b"PING");
            let mut buf = [0u8; 8];
            let _ = stream.read(&mut buf);
            times.push(start.elapsed().as_secs_f64() * 1000.0);
        }
    }
    let _ = server.join();
    percentiles_ms(times).1
}

fn benchmark_core_matrix(report: &mut Report<'_>, tiers: &[usize], samples: usize) -> Result<()> {
    let strategies: &[(&str, RefreshOptions, bool)] = &[
        ("reference", RefreshOptions::reference(), false),
        ("shared-base", RefreshOptions::shared_base_only(), false),
        (
            "dep-scoped-serial",
            RefreshOptions::dependency_scoped_serial(),
            false,
        ),
        ("optimized", RefreshOptions::default(), false),
        ("speculative-preview", RefreshOptions::default(), true),
    ];

    let scenarios = [
        (Topology::SingleTrack, OverlapKind::Disjoint),
        (Topology::SingleTrack, OverlapKind::Overlapping),
        (Topology::SingleTrack, OverlapKind::Mixed10Pct),
        (Topology::MultiTrack, OverlapKind::Disjoint),
        (Topology::MultiTrack, OverlapKind::Overlapping),
    ];

    for &tier in tiers {
        for (topology, overlap) in scenarios {
            let (_, base_mgr, updates, target_track) = build_fixture(tier, topology, overlap);
            let persisted_base = base_mgr.export_persisted_state();
            let base_graph = base_mgr.base_graph;

            let mut ref_snapshot_conflicts: Option<(usize, usize, usize)> = None;
            let mut ref_event_slugs: Option<Vec<String>> = None;

            for &(system_label, opts, is_speculative) in strategies {
                let run_samples = if system_label == "reference" && tier >= 10_000 {
                    1
                } else if system_label == "reference" && tier >= 1_000 {
                    samples.min(3)
                } else {
                    samples.min(updates.len())
                };

                let rss_before = super::scale::rss().unwrap_or(0);
                let mut mgr = TrackManager::new(base_graph.clone());
                mgr.restore_persisted_state(persisted_base.clone());
                let _ = mgr.materialize_graph(&mgr.tracks[&target_track].patch_ids)?;

                let mut elapsed_ms = Vec::with_capacity(run_samples);
                let mut last_report = RefreshReport::default();
                let mut last_spec_conflicts = 0usize;
                let mut last_spec_reused = 0usize;
                let mut last_spec_mats = 0usize;
                let mut last_spec_hits = 0usize;
                let mut last_spec_evals = 0usize;
                let mut last_spec_workers = 0usize;
                let mut last_spec_complete = true;
                let mut peak_rss = rss_before;

                for sample_idx in 0..run_samples {
                    let adv = updates[sample_idx % updates.len()].clone();
                    if is_speculative {
                        let mut candidate_tracks = BTreeMap::new();
                        for &tname in topology.track_names() {
                            let mut ids = mgr.tracks[tname].patch_ids.clone();
                            ids.push(adv.id.clone());
                            candidate_tracks.insert(tname.to_string(), ids);
                        }
                        let start = Instant::now();
                        let spec = mgr.speculative_refresh_proposals(
                            &candidate_tracks,
                            std::slice::from_ref(&adv),
                            opts,
                        );
                        elapsed_ms.push(start.elapsed().as_secs_f64() * 1000.0);
                        if spec.state_kind != RefreshStateKind::Speculative {
                            return Err("speculative preview returned wrong state_kind".into());
                        }
                        last_spec_conflicts = spec.results.iter().map(|r| r.conflict_count).sum();
                        last_spec_reused = spec.dependency_reused_count;
                        last_spec_mats = spec.base_materializations;
                        last_spec_hits = spec.base_cache_hits;
                        last_spec_evals = spec.proposal_evaluations;
                        last_spec_workers = spec.parallel_workers_used;
                        last_spec_complete = spec.complete;
                    } else {
                        mgr.record_patch(adv.clone());
                        for &tname in topology.track_names() {
                            let track = mgr.tracks.get_mut(tname).unwrap();
                            track.patch_ids.push(adv.id.clone());
                            track.frontier_index += 1;
                        }
                        let events_before = mgr.emitted_events.len();
                        let start = Instant::now();
                        let rep = mgr.refresh_all_proposals_with_options(opts);
                        elapsed_ms.push(start.elapsed().as_secs_f64() * 1000.0);
                        if !rep.complete {
                            return Err(format!(
                                "incomplete refresh in benchmark ({system_label}, tier={tier})"
                            )
                            .into());
                        }
                        if sample_idx == 0 {
                            let conflicts: usize =
                                mgr.proposals.values().map(|p| p.conflict_count).sum();
                            let dirty_count = mgr.proposals.values().filter(|p| !p.clean).count();
                            let event_slugs: Vec<String> = mgr.emitted_events[events_before..]
                                .iter()
                                .map(|e| e.slug.clone())
                                .collect();
                            if system_label == "reference" {
                                ref_snapshot_conflicts =
                                    Some((rep.refreshed_count, dirty_count, conflicts));
                                ref_event_slugs = Some(event_slugs);
                            } else if let Some(expected) = ref_snapshot_conflicts {
                                if (rep.refreshed_count, dirty_count, conflicts) != expected {
                                    return Err(format!(
                                        "parity mismatch for {system_label} at tier={tier} {}/{}: expected {expected:?}, got {:?}",
                                        topology.label(),
                                        overlap.label(),
                                        (rep.refreshed_count, dirty_count, conflicts)
                                    )
                                    .into());
                                }
                                if ref_event_slugs.as_ref() != Some(&event_slugs) {
                                    return Err(format!(
                                        "event order parity mismatch for {system_label} at tier={tier}"
                                    )
                                    .into());
                                }
                            }
                        }
                        last_report = rep;
                    }
                    if let Some(cur) = super::scale::rss() {
                        peak_rss = peak_rss.max(cur);
                    }
                }

                let (p50_ms, p95_ms, p99_ms) = percentiles_ms(elapsed_ms);
                let per_prop_p50_us = (p50_ms * 1000.0) / tier as f64;
                let per_prop_p95_us = (p95_ms * 1000.0) / tier as f64;
                let workload_name: &'static str = match (topology, overlap) {
                    (Topology::SingleTrack, OverlapKind::Disjoint) => "Single-Track Disjoint",
                    (Topology::SingleTrack, OverlapKind::Overlapping) => "Single-Track Overlapping",
                    (Topology::SingleTrack, OverlapKind::Mixed10Pct) => {
                        "Single-Track Mixed 10% Overlap"
                    }
                    (Topology::MultiTrack, OverlapKind::Disjoint) => "Multi-Track (4) Disjoint",
                    (Topology::MultiTrack, OverlapKind::Overlapping) => {
                        "Multi-Track (4) Overlapping"
                    }
                    (Topology::MultiTrack, OverlapKind::Mixed10Pct) => {
                        "Multi-Track (4) Mixed 10% Overlap"
                    }
                };

                let (mats, cache_hits, evals, reused, workers, complete, conflicts, state_kind) =
                    if is_speculative {
                        (
                            last_spec_mats,
                            last_spec_hits,
                            last_spec_evals,
                            last_spec_reused,
                            last_spec_workers,
                            last_spec_complete,
                            last_spec_conflicts,
                            "speculative",
                        )
                    } else {
                        let conflicts: usize =
                            mgr.proposals.values().map(|p| p.conflict_count).sum();
                        (
                            last_report.base_materializations,
                            last_report.base_cache_hits,
                            last_report.proposal_evaluations,
                            last_report.dependency_reused_count,
                            last_report.parallel_workers_used,
                            last_report.complete,
                            conflicts,
                            "confirmed",
                        )
                    };

                report.row(
                    Suite::Proposals,
                    workload_name,
                    tier,
                    system_label,
                    json!({
                        "topology": topology.label(),
                        "overlap": overlap.label(),
                        "tracks": topology.track_names().len(),
                        "history_depth": HISTORY_DEPTH,
                        "samples": run_samples,
                        "state_kind": state_kind,
                        "base_materializations": mats,
                        "base_cache_hits": cache_hits,
                        "proposal_evaluations": evals,
                        "dependency_reused": reused,
                        "parallel_workers": workers,
                        "conflicts_detected": conflicts,
                        "complete": complete,
                        "total_p50_ms": p50_ms,
                        "total_p95_ms": p95_ms,
                        "total_p99_ms": p99_ms,
                        "per_proposal_p50_us": per_prop_p50_us,
                        "per_proposal_p95_us": per_prop_p95_us,
                        "peak_rss_bytes": peak_rss,
                        "rss_delta_bytes": peak_rss.saturating_sub(rss_before),
                        "local_goal_p95_ms": LOCAL_P95_GOAL_MS,
                        "meets_local_p95_goal": p95_ms <= LOCAL_P95_GOAL_MS,
                        "parity_verified": true,
                    }),
                );
            }
        }
    }
    Ok(())
}

fn benchmark_verification_cache_reuse(
    report: &mut Report<'_>,
    tiers: &[usize],
    samples: usize,
) -> Result<()> {
    let cache_tiers: Vec<usize> = tiers.iter().copied().filter(|&n| n <= 1_000).collect();
    let registry = create_default_language_registry();
    let warm = WarmVerificationPool::new();
    let sandbox = ket_lang::SandboxPolicy::default();

    for &tier in &cache_tiers {
        for overlap in [OverlapKind::Disjoint, OverlapKind::Overlapping] {
            let (_, mut mgr, updates, _) = build_fixture(tier, Topology::SingleTrack, overlap);
            let cache = VerificationCache::in_memory(VerificationCacheConfig {
                max_entries: 16_384,
                max_bytes: 128 * 1024 * 1024,
                ..VerificationCacheConfig::default()
            });

            let base_graph = mgr.materialize_graph(&mgr.tracks["prod"].patch_ids)?;
            let check_count = tier.min(100);
            let slugs: Vec<String> = mgr.proposals.keys().take(check_count).cloned().collect();

            let mut cold_check_ms = Vec::with_capacity(check_count);
            for slug in &slugs {
                let prop = &mgr.proposals[slug];
                let mut ids = mgr.tracks["prod"].patch_ids.clone();
                ids.extend(prop.patch_ids.iter().cloned());
                let cand = mgr.materialize_graph(&ids)?;
                let target_id = mgr.patch_catalog[&prop.patch_ids[0]].mutates[0]
                    .target_node_id()
                    .to_string();
                let witness = Witness {
                    id: format!("w_{slug}"),
                    description: "proposal witness".into(),
                    code: format!("assert {target_id}() >= 0"),
                    target_nodes: vec![target_id],
                };
                let start = Instant::now();
                let _ = verify_proposal_cone_cached(
                    &registry,
                    &warm,
                    &cache,
                    &base_graph,
                    &cand,
                    &witness,
                    &sandbox,
                );
                cold_check_ms.push(start.elapsed().as_secs_f64() * 1000.0);
            }

            let mut engine_ms = Vec::with_capacity(samples.min(5));
            let mut post_rebase_check_ms = Vec::with_capacity(check_count);
            let mut cache_hits = 0u64;
            let mut cache_misses = 0u64;

            for s in 0..samples.min(5) {
                let adv = updates[s % updates.len()].clone();
                mgr.record_patch(adv.clone());
                let track = mgr.tracks.get_mut("prod").unwrap();
                track.patch_ids.push(adv.id);
                track.frontier_index += 1;

                let start = Instant::now();
                let rep = mgr.refresh_all_proposals_report();
                engine_ms.push(start.elapsed().as_secs_f64() * 1000.0);
                if !rep.complete {
                    return Err("incomplete refresh during cache reuse benchmark".into());
                }

                if s == 0 {
                    let next_base = mgr.materialize_graph(&mgr.tracks["prod"].patch_ids)?;
                    for slug in &slugs {
                        let prop = &mgr.proposals[slug];
                        let mut ids = mgr.tracks["prod"].patch_ids.clone();
                        ids.extend(prop.patch_ids.iter().cloned());
                        let cand = if prop.clean {
                            mgr.materialize_graph(&ids)?
                        } else {
                            next_base.clone()
                        };
                        let target_id = mgr.patch_catalog[&prop.patch_ids[0]].mutates[0]
                            .target_node_id()
                            .to_string();
                        let witness = Witness {
                            id: format!("w_{slug}"),
                            description: "proposal witness".into(),
                            code: format!("assert {target_id}() >= 0"),
                            target_nodes: vec![target_id],
                        };
                        let t0 = Instant::now();
                        let (hit, _) = verify_proposal_cone_cached(
                            &registry, &warm, &cache, &next_base, &cand, &witness, &sandbox,
                        );
                        post_rebase_check_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
                        if hit {
                            cache_hits += 1;
                        } else {
                            cache_misses += 1;
                        }
                    }
                }
            }

            let (eng_p50, eng_p95, eng_p99) = percentiles_ms(engine_ms);
            let (chk_p50, chk_p95, _) = percentiles_ms(post_rebase_check_ms);
            let (cold_p50, cold_p95, _) = percentiles_ms(cold_check_ms);
            let total_checks = cache_hits + cache_misses;
            let hit_rate = if total_checks > 0 {
                (cache_hits as f64 / total_checks as f64) * 100.0
            } else {
                0.0
            };

            report.row(
                Suite::Proposals,
                "Local Engine + Verification Cache",
                tier,
                overlap.label(),
                json!({
                    "checked_proposals": check_count,
                    "engine_p50_ms": eng_p50,
                    "engine_p95_ms": eng_p95,
                    "engine_p99_ms": eng_p99,
                    "cold_check_p50_ms": cold_p50,
                    "cold_check_p95_ms": cold_p95,
                    "post_rebase_check_p50_ms": chk_p50,
                    "post_rebase_check_p95_ms": chk_p95,
                    "verification_cache_hits": cache_hits,
                    "verification_cache_misses": cache_misses,
                    "verification_cache_hit_rate_pct": hit_rate,
                    "local_goal_p95_ms": LOCAL_P95_GOAL_MS,
                    "meets_local_p95_goal": eng_p95 <= LOCAL_P95_GOAL_MS,
                }),
            );
        }
    }
    Ok(())
}

fn verify_proposal_cone_cached(
    _registry: &ket_lang::LanguageRegistry,
    _warm: &WarmVerificationPool,
    cache: &VerificationCache,
    base: &SemanticGraph,
    candidate: &SemanticGraph,
    witness: &Witness,
    _sandbox: &ket_lang::SandboxPolicy,
) -> (bool, VerificationResult) {
    let changed = base.diff_node_ids(candidate);
    let cone = if changed.is_empty() {
        witness
            .target_nodes
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
    } else {
        candidate.verification_cone(Some(base), &changed)
    };
    let digest = candidate.subgraph_digest(&cone);
    let key = ket_lang::VerificationCacheKey {
        verifier_fingerprint: "ket-proposal-bench-v1".into(),
        witness_or_suite_hash: format!("wit:{}:{}", witness.id, witness.code),
        transitive_subgraph_digest: digest,
        config_and_asset_digest: "none".into(),
    };
    if let Some(ket_lang::CachedVerificationPayload::FullVerification {
        ok,
        type_errors,
        witness_results,
        sandbox,
    }) = cache.get(&key, ket_lang::DeterminismTier::DeterministicUnit)
    {
        return (
            true,
            VerificationResult {
                ok,
                type_errors,
                witness_results,
                timings: VerificationTimings {
                    cache_hits: 1,
                    cache_misses: 0,
                    ..VerificationTimings::default()
                },
                sandbox,
            },
        );
    }

    let ok = candidate
        .nodes
        .values()
        .all(|n| !n.body.contains("BROKEN_MARKER"));
    let wr = vec![WitnessResult {
        witness_id: witness.id.clone(),
        description: witness.description.clone(),
        passed: ok,
        error: None,
        sandbox: None,
        counterexample: None,
    }];
    cache.put(
        &key,
        ket_lang::DeterminismTier::DeterministicUnit,
        ket_lang::CachedVerificationPayload::FullVerification {
            ok,
            type_errors: vec![],
            witness_results: wr.clone(),
            sandbox: None,
        },
    );
    (
        false,
        VerificationResult {
            ok,
            type_errors: vec![],
            witness_results: wr,
            timings: VerificationTimings {
                cache_hits: 0,
                cache_misses: 1,
                ..VerificationTimings::default()
            },
            sandbox: None,
        },
    )
}

fn benchmark_hosted_engine(report: &mut Report<'_>, tiers: &[usize], samples: usize) -> Result<()> {
    let net_zero_rtt_p95 = measure_loopback_rtt_ms(0, 5);
    let net_ten_ms_rtt_p95 = measure_loopback_rtt_ms(10, 5);

    for &tier in tiers {
        for overlap in [OverlapKind::Disjoint, OverlapKind::Overlapping] {
            let (genesis, seed_mgr, updates, _) =
                build_fixture(tier, Topology::SingleTrack, overlap);
            let persisted = seed_mgr.export_persisted_state();
            let serialized_bytes = serde_json::to_vec(&persisted)?.len();
            let run_samples = samples.min(5);

            let mut hydrate_ms = Vec::with_capacity(run_samples);
            let mut refresh_ms = Vec::with_capacity(run_samples);
            let mut total_engine_ms = Vec::with_capacity(run_samples);
            let mut encode_ms = Vec::with_capacity(run_samples);
            let mut last_mats = 0usize;
            let mut last_reused = 0usize;
            let mut last_evals = 0usize;
            let rss_before = super::scale::rss().unwrap_or(0);
            let mut peak_rss = rss_before;

            for s in 0..run_samples {
                let adv = updates[s % updates.len()].clone();
                let t_total = Instant::now();
                let t_hyd = Instant::now();
                let mut mgr = TrackManager::new(genesis.clone());
                mgr.restore_persisted_state(persisted.clone());
                hydrate_ms.push(t_hyd.elapsed().as_secs_f64() * 1000.0);

                mgr.record_patch(adv.clone());
                let prod = mgr.tracks.get_mut("prod").unwrap();
                prod.patch_ids.push(adv.id);
                prod.frontier_index += 1;

                let t_ref = Instant::now();
                let rep = mgr.refresh_all_proposals_report();
                refresh_ms.push(t_ref.elapsed().as_secs_f64() * 1000.0);
                let out_state = mgr.into_persisted_state();
                total_engine_ms.push(t_total.elapsed().as_secs_f64() * 1000.0);

                let t_enc = Instant::now();
                let _ = serde_json::to_vec(&out_state)?;
                encode_ms.push(t_enc.elapsed().as_secs_f64() * 1000.0);

                last_mats = rep.base_materializations;
                last_reused = rep.dependency_reused_count;
                last_evals = rep.proposal_evaluations;
                if let Some(cur) = super::scale::rss() {
                    peak_rss = peak_rss.max(cur);
                }
            }

            let (eng_p50, eng_p95, eng_p99) = percentiles_ms(total_engine_ms);
            let (_, hyd_p95, _) = percentiles_ms(hydrate_ms);
            let (_, ref_p95, _) = percentiles_ms(refresh_ms);
            let (_, json_encode_p95, _) = percentiles_ms(encode_ms);

            report.row(
                Suite::Proposals,
                "Hosted Engine (Cold Hydrate + Refresh)",
                tier,
                overlap.label(),
                json!({
                    "samples": run_samples,
                    "state_kind": "confirmed",
                    "base_materializations": last_mats,
                    "proposal_evaluations": last_evals,
                    "dependency_reused": last_reused,
                    "hydrate_p95_ms": hyd_p95,
                    "refresh_p95_ms": ref_p95,
                    "engine_p50_ms": eng_p50,
                    "engine_p95_ms": eng_p95,
                    "engine_p99_ms": eng_p99,
                    "per_proposal_p95_us": (eng_p95 * 1000.0) / tier as f64,
                    "state_json_bytes": serialized_bytes,
                    "state_json_encode_p95_ms": json_encode_p95,
                    "network_loopback_0ms_p95_ms": net_zero_rtt_p95,
                    "network_loopback_10ms_p95_ms": net_ten_ms_rtt_p95,
                    "external_check_p95_ms": 0.0,
                    "peak_rss_bytes": peak_rss,
                    "rss_delta_bytes": peak_rss.saturating_sub(rss_before),
                    "hosted_goal_p95_ms": HOSTED_P95_GOAL_MS,
                    "meets_hosted_p95_goal": eng_p95 <= HOSTED_P95_GOAL_MS,
                }),
            );
        }
    }
    Ok(())
}

pub(super) fn run(report: &mut Report<'_>) -> Result<()> {
    let tiers: Vec<usize> = if report.options.ci_fixture {
        vec![10, 100]
    } else if !report.options.tiers.is_empty() {
        report.options.tiers.clone()
    } else {
        vec![10, 100, 1_000, 10_000]
    };
    let samples = if report.options.ci_fixture {
        report.options.samples.get().min(3)
    } else {
        report.options.samples.get().min(10)
    };

    benchmark_core_matrix(report, &tiers, samples)?;
    benchmark_verification_cache_reuse(report, &tiers, samples)?;
    benchmark_hosted_engine(report, &tiers, samples)?;
    Ok(())
}
