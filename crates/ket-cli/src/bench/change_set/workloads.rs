//! Patch-count sweep (`1, 5, 10, 20, 100`), separate agent workflow benchmarks (pure MCP
//! batched, pure MCP fine-grained, filesystem lens, mixed-agent handoff, review correction),
//! Base64 wire/JSONL vs raw `KETL1`/`KETL2` compacted accounting, privacy-preserving
//! distributions, and opt-in dogfooding distribution extraction for `#388`.

use super::spec::{
    build_log_entry_v2, cold_verify_change_set_archive, cold_verify_per_patch_archive,
    encode_change_set_jsonl, encode_change_set_sealed_archive, encode_compact_binary_proof,
    encode_per_patch_jsonl, encode_per_patch_sealed_archive, generate_inclusion_proof,
    replay_patches_sequentially, repository_binding_from_genesis, sign_change_set,
    sign_per_patch_log, to_jcs_bytes, verify_selective_revert_and_excision, EncodingAssumptions,
    RevertAndExcisionReport, B64_SIG_INFLATION_BYTES, RAW_ML_DSA_87_SIG_BYTES,
};
use ket_core::{CausalPatch, Contract, GraphOp, NodeKind, SemanticGraph, SemanticNode};
use ket_crypto::change_set::MemberPatchPayload;
use ket_crypto::{sign_patch, ActorKeyPair, CapabilityPolicy, KeyRegistry, PatchLogStore};
use ket_workspace::gc::{run_local_gc, GcOptions};
use ket_workspace::log_pack::read_combined_log_entries_readonly;
use ket_workspace::workspace::maintenance::fsck;
use ket_workspace::{
    init_ket_workspace_in, land_human_lens_detailed, open_human_lens, KetWorkspaceServer,
    McpProfile,
};
use ket_lang::{LanguageAdapter, RustLanguageAdapter};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::Command;

/// Privacy-preserving numeric distribution bucket (no identifiers, paths, or source content).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct HistogramBucket {
    pub(super) upper_bound: f64,
    pub(super) count: usize,
}

/// Privacy-preserving numeric distribution summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct DistributionSummary {
    pub(super) count: usize,
    pub(super) min: f64,
    pub(super) p50: f64,
    pub(super) p95: f64,
    pub(super) max: f64,
    pub(super) mean: f64,
    pub(super) histogram: Vec<HistogramBucket>,
}

impl DistributionSummary {
    /// Summarize numeric samples into quantiles and coarse histogram buckets without identifiers.
    pub(super) fn from_samples(samples: &[f64]) -> Self {
        if samples.is_empty() {
            return Self {
                count: 0,
                min: 0.0,
                p50: 0.0,
                p95: 0.0,
                max: 0.0,
                mean: 0.0,
                histogram: Vec::new(),
            };
        }
        let mut sorted = samples.to_vec();
        sorted.sort_by(f64::total_cmp);
        let n = sorted.len();
        let sum: f64 = sorted.iter().sum();
        let min = sorted[0];
        let max = sorted[n - 1];
        let p50 = sorted[nearest_rank_idx(n, 50)];
        let p95 = sorted[nearest_rank_idx(n, 95)];
        let mean = sum / (n as f64);

        let mut edges = vec![
            1.0,
            2.0,
            5.0,
            10.0,
            20.0,
            50.0,
            100.0,
            512.0,
            1_024.0,
            6_144.0,
            65_536.0,
            1_048_576.0,
        ];
        if max > *edges.last().unwrap_or(&0.0) {
            edges.push(max.ceil());
        }
        let mut counts: BTreeMap<usize, usize> = BTreeMap::new();
        for &val in &sorted {
            let bucket_idx = edges
                .iter()
                .position(|&upper| val <= upper)
                .unwrap_or(edges.len() - 1);
            *counts.entry(bucket_idx).or_insert(0) += 1;
        }
        let histogram = counts
            .into_iter()
            .map(|(idx, count)| HistogramBucket {
                upper_bound: edges[idx],
                count,
            })
            .collect();

        Self {
            count: n,
            min,
            p50,
            p95,
            max,
            mean,
            histogram,
        }
    }
}

const fn nearest_rank_idx(len: usize, pct: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let idx = (len * pct).div_ceil(100).saturating_sub(1);
    if idx >= len {
        len - 1
    } else {
        idx
    }
}

/// Sample resident set size (RSS) of the current process in bytes, when supported by the OS.
pub(super) fn sample_self_rss_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    let kb = rest
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse::<u64>().ok())?;
                    return Some(kb.saturating_mul(1024));
                }
            }
        }
    }
    let pid = std::process::id().to_string();
    let output = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let kb = String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse::<u64>()
        .ok()?;
    Some(kb.saturating_mul(1024))
}

/// Budget status classification matching `#377` conventions (separating Base64 wire/JSONL
/// vs compacted raw-signature `KETL2` storage).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct BudgetEvaluation {
    pub(super) v1_current_per_patch_bytes: f64,
    pub(super) v1_current_status: &'static str,
    pub(super) pre_compact_base64_envelope_bytes: f64,
    pub(super) pre_compact_base64_envelope_status: &'static str,
    pub(super) successor_envelope_bytes: f64,
    pub(super) successor_envelope_status: &'static str,
    pub(super) successor_small_patch_bytes_excluding_envelope: f64,
    pub(super) successor_small_patch_status: &'static str,
}

fn score_target_ceiling(value: f64, target: u64, ceiling: u64) -> &'static str {
    if value <= target as f64 {
        "within budget"
    } else if value <= ceiling as f64 {
        "target missed"
    } else {
        "ceiling exceeded"
    }
}

/// Complete measured accounting record for one patch-count case (`k ∈ {1, 5, 10, 20, 100}`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct PatchCountCaseReport {
    pub(super) measurement_kind: &'static str,
    pub(super) data_provenance: &'static str,
    pub(super) patches_per_landing: usize,
    pub(super) landings: usize,
    pub(super) total_patches: usize,
    pub(super) operations_per_patch: usize,
    pub(super) identical_output_ok: bool,
    pub(super) full_historical_verification_ok: bool,
    pub(super) revert_and_excision: RevertAndExcisionReport,
    pub(super) pre_compact_base64_per_patch_bytes: u64,
    pub(super) pre_compact_base64_change_set_bytes: u64,
    pub(super) pre_compact_base64_envelope_bytes_per_change_set: f64,
    pub(super) pre_compact_jcs_header_bytes_per_change_set: f64,
    pub(super) pre_compact_jcs_member_bytes_per_patch: f64,
    pub(super) base64_signature_inflation_per_patch_bytes: u64,
    pub(super) base64_signature_inflation_change_set_bytes: u64,
    pub(super) base64_vs_raw_envelope_savings_bytes: f64,
    pub(super) base64_vs_raw_total_savings_bytes: u64,
    pub(super) post_compact_per_patch_bytes: u64,
    pub(super) post_compact_change_set_bytes: u64,
    pub(super) per_patch_raw_sig_bytes: u64,
    pub(super) per_patch_compressed_payload_bytes: u64,
    pub(super) per_patch_index_and_framing_bytes: u64,
    pub(super) cs_raw_envelope_sig_bytes: u64,
    pub(super) cs_compressed_envelope_metadata_bytes: u64,
    pub(super) cs_compressed_member_payload_bytes: u64,
    pub(super) cs_envelope_index_bytes: u64,
    pub(super) cs_patch_to_envelope_index_bytes: u64,
    pub(super) cs_framing_and_footer_bytes: u64,
    pub(super) cs_envelope_total_bytes: u64,
    pub(super) cs_member_total_bytes_excluding_envelope: u64,
    pub(super) cs_envelope_bytes_per_change_set: f64,
    pub(super) cs_member_bytes_per_patch_excluding_envelope: f64,
    pub(super) per_patch_bytes_per_logical_change: f64,
    pub(super) change_set_bytes_per_logical_change: f64,
    pub(super) post_compact_savings_bytes_per_logical_change: f64,
    pub(super) post_compact_savings_percent: f64,
    pub(super) merkle_tree_depth: usize,
    pub(super) single_member_compact_proof_bytes: u64,
    pub(super) all_members_compact_proof_bundle_bytes: u64,
    pub(super) single_member_json_proof_bytes: u64,
    pub(super) all_members_json_proof_bundle_bytes: u64,
    pub(super) network_full_sync_per_patch_raw_bytes: u64,
    pub(super) network_full_sync_change_set_raw_bytes: u64,
    pub(super) network_full_sync_per_patch_zstd_bytes: u64,
    pub(super) network_full_sync_change_set_zstd_bytes: u64,
    pub(super) network_incremental_landing_per_patch_zstd_bytes: u64,
    pub(super) network_incremental_landing_change_set_zstd_bytes: u64,
    pub(super) network_subset_after_revert_per_patch_zstd_bytes: u64,
    pub(super) network_subset_after_revert_change_set_with_proofs_zstd_bytes: u64,
    pub(super) per_patch_sign_total_us: f64,
    pub(super) change_set_sign_total_us: f64,
    pub(super) per_patch_sign_per_landing_us: f64,
    pub(super) change_set_sign_per_landing_us: f64,
    pub(super) per_patch_compact_us: f64,
    pub(super) change_set_compact_us: f64,
    pub(super) per_patch_cold_verify_us: f64,
    pub(super) change_set_cold_verify_us: f64,
    pub(super) live_memory_process_rss_bytes: Option<u64>,
    pub(super) live_memory_per_patch_retained_serialized_bytes: u64,
    pub(super) live_memory_change_set_retained_serialized_bytes: u64,
    pub(super) budget_evaluation: BudgetEvaluation,
}

/// Complete measured workflow comparison record (privacy-preserving distributions only).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct WorkflowReport {
    pub(super) workflow_slug: &'static str,
    pub(super) workflow_title: &'static str,
    pub(super) measurement_kind: &'static str,
    pub(super) data_provenance: &'static str,
    pub(super) path_category: &'static str,
    pub(super) landings: usize,
    pub(super) total_patches: usize,
    pub(super) total_change_sets: usize,
    pub(super) total_cs_signatures: usize,
    pub(super) verification_failures: usize,
    pub(super) identical_output_ok: bool,
    pub(super) full_historical_verification_ok: bool,
    pub(super) fsck_ok: bool,
    pub(super) cross_author_batching_prevented: bool,
    pub(super) operations_per_patch: DistributionSummary,
    pub(super) patches_per_landing: DistributionSummary,
    pub(super) per_patch_bytes_per_landing: DistributionSummary,
    pub(super) change_set_bytes_per_landing: DistributionSummary,
    pub(super) per_patch_sign_us_per_landing: DistributionSummary,
    pub(super) change_set_sign_us_per_landing: DistributionSummary,
    pub(super) per_patch_verify_us_total: f64,
    pub(super) change_set_verify_us_total: f64,
    pub(super) pre_compact_base64_per_patch_bytes: u64,
    pub(super) pre_compact_base64_change_set_bytes: u64,
    pub(super) pre_compact_base64_envelope_bytes_per_change_set: f64,
    pub(super) base64_vs_raw_envelope_savings_bytes: f64,
    pub(super) post_compact_per_patch_bytes: u64,
    pub(super) post_compact_change_set_bytes: u64,
    pub(super) cs_envelope_bytes_per_change_set: f64,
    pub(super) cs_member_bytes_per_patch_excluding_envelope: f64,
    pub(super) total_bytes_per_logical_change_per_patch: f64,
    pub(super) total_bytes_per_logical_change_cs: f64,
    pub(super) savings_percent: f64,
    pub(super) ket_store_compacted_bytes: u64,
    pub(super) budget_evaluation: BudgetEvaluation,
}

/// Privacy-preserving summary extracted from an explicit user-supplied opt-in dogfooding store.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct OptInDogfoodingReport {
    pub(super) measurement_kind: &'static str,
    pub(super) data_provenance: &'static str,
    pub(super) privacy_guarantee: &'static str,
    pub(super) total_patches: usize,
    pub(super) inferred_landings: usize,
    pub(super) singleton_landing_share: f64,
    pub(super) multi_patch_landing_share: f64,
    pub(super) operations_per_patch: DistributionSummary,
    pub(super) patches_per_landing: DistributionSummary,
    pub(super) per_patch_serialized_bytes: DistributionSummary,
    pub(super) modeled_post_compact_per_patch_bytes: u64,
    pub(super) modeled_post_compact_change_set_bytes: u64,
    pub(super) modeled_savings_percent: f64,
}

fn make_rust_node(module_idx: usize, value: usize) -> SemanticNode {
    let module = format!("mod_{module_idx:03}");
    let name = format!("compute_{module_idx:03}");
    let id = format!("{module}::{name}");
    SemanticNode {
        id,
        module: module.into(),
        kind: NodeKind::Function,
        name: name.clone(),
        language: "rs".into(),
        file_path: Some(format!("src/mod_{module_idx:03}.rs").into()),
        directive: None,
        order_rank: Some(module_idx as i64),
        leading_trivia: None,
        previous_names: vec![],
        exported: true,
        is_default_export: false,
        contract: Contract {
            signature: format!("pub fn {name}(x: i64) -> i64"),
            behavior_tags: vec![],
            signature_spans: vec![],
        },
        body: format!("pub fn @{{self}}(x: i64) -> i64 {{ x.saturating_add({value}) }}"),
        edges: vec![],
        external_imports: ket_core::SharedExternalImports::default(),
        symbol_spans: vec![],
        span_indexed: false,
        assumptions: vec![],
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
    }
}

fn build_base_graph(module_count: usize) -> SemanticGraph {
    SemanticGraph::new((0..module_count).map(|i| make_rust_node(i, i)))
}

fn make_mutation_patch(
    patch_id: String,
    author: &str,
    base_frontier: String,
    module_idx: usize,
    revision_val: usize,
    read_deps: Vec<String>,
) -> CausalPatch {
    let node_id = format!("mod_{module_idx:03}::compute_{module_idx:03}");
    CausalPatch {
        metadata: BTreeMap::new(),
        id: patch_id,
        author: author.to_owned(),
        intent: format!("Update module {module_idx:03} revision {revision_val}"),
        goal_id: None,
        base_frontier,
        parents: vec![],
        assumes: vec![],
        mutates: vec![GraphOp::MutateBody {
            node_id,
            new_body: format!(
                "pub fn @{{self}}(x: i64) -> i64 {{ x.saturating_add({revision_val}) }}"
            ),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        witnesses: vec![],
        principal: None,
        signature: None,
        read_deps,
        removed_witnesses: vec![],
        co_signed: false,
        authorization: None,
    }
}

fn project_rust_files(graph: &SemanticGraph) -> Result<BTreeMap<String, String>, String> {
    let modules = RustLanguageAdapter.project(graph)?;
    let mut map = BTreeMap::new();
    for m in modules {
        map.insert(m.file_name, m.code);
    }
    Ok(map)
}

/// Run the isolated patch-count sweep (`1, 5, 10, 20, 100`) comparing identical retained
/// histories under current per-patch `ML-DSA-87` signing vs `#387` (`ket-change-set-v1`)
/// with explicit Base64 wire/JSONL vs raw-signature `KETL1`/`KETL2` accounting.
pub(super) fn run_patch_count_sweep(
    patch_counts: &[usize],
    landings_per_case: usize,
    assumptions: &EncodingAssumptions,
) -> Result<Vec<PatchCountCaseReport>, String> {
    let max_modules = patch_counts.iter().copied().max().unwrap_or(100).max(100);
    let genesis = build_base_graph(max_modules);
    let repository = repository_binding_from_genesis(&genesis)?;
    let actor_a = ActorKeyPair::generate("bench-agent-a")?;
    let actor_bad = ActorKeyPair::generate("bench-agent-compromised")?;
    let actor_tainted = ActorKeyPair::generate("bench-agent-downstream")?;
    let mut registry = KeyRegistry::default();
    registry.register_public_key(&actor_a.actor_id, &actor_a.public_key_b64);

    let multi_actor_genesis = build_base_graph(12);
    let multi_clean = vec![
        make_mutation_patch("p_clean_0".into(), &actor_a.actor_id, "F0".into(), 0, 101, vec![]),
        make_mutation_patch("p_clean_1".into(), &actor_a.actor_id, "F0".into(), 1, 102, vec![]),
        make_mutation_patch("p_clean_2".into(), &actor_a.actor_id, "F0".into(), 2, 103, vec![]),
    ];
    let multi_bad = vec![
        make_mutation_patch("p_bad_0".into(), &actor_bad.actor_id, "F1".into(), 4, 666, vec![]),
        make_mutation_patch("p_bad_1".into(), &actor_bad.actor_id, "F1".into(), 5, 667, vec![]),
    ];
    let multi_tainted = vec![
        make_mutation_patch(
            "p_taint_0".into(),
            &actor_tainted.actor_id,
            "F2".into(),
            6,
            701,
            vec!["mod_004::compute_004".into()],
        ),
        make_mutation_patch(
            "p_untainted_0".into(),
            &actor_tainted.actor_id,
            "F2".into(),
            7,
            702,
            vec![],
        ),
    ];

    let mut reports = Vec::with_capacity(patch_counts.len());
    for &k in patch_counts {
        if k == 0 {
            return Err("Patch count must be positive".into());
        }
        let mut pp_entries = Vec::with_capacity(k * landings_per_case);
        let mut cs_entries = Vec::with_capacity(landings_per_case);
        let mut pp_prev = PatchLogStore::genesis_hash();
        let mut pp_next_idx = 0usize;
        let mut cs_prev = PatchLogStore::genesis_hash();
        let mut pp_sign_total_us = 0.0;
        let mut cs_sign_total_us = 0.0;
        let mut total_b64_env_bytes = 0u64;
        let mut total_jcs_header_bytes = 0u64;
        let mut total_jcs_member_bytes = 0u64;

        for landing_idx in 0..landings_per_case {
            let base_frontier = format!("F{}", landing_idx * k);
            let mut raw_patches = Vec::with_capacity(k);
            for m in 0..k {
                let rev = (landing_idx + 1) * 1_000 + m;
                raw_patches.push(make_mutation_patch(
                    format!("p_k{k}_l{landing_idx}_m{m}"),
                    &actor_a.actor_id,
                    base_frontier.clone(),
                    m,
                    rev,
                    vec![],
                ));
            }

            let (pp_batch, pp_us) =
                sign_per_patch_log(&actor_a, &raw_patches, &mut pp_prev, &mut pp_next_idx)?;
            pp_sign_total_us += pp_us;
            pp_entries.extend(pp_batch);

            let (signed, cs_us) = sign_change_set(
                &actor_a,
                &repository,
                &base_frontier,
                vec![],
                &format!("Logical landing {landing_idx} ({k} patches)"),
                "main",
                "immediate",
                &raw_patches,
                None,
            )?;
            cs_sign_total_us += cs_us;
            total_b64_env_bytes += to_jcs_bytes(&signed.envelope)?.len() as u64;
            total_jcs_header_bytes += to_jcs_bytes(&signed.envelope.header)?.len() as u64;
            for m in &signed.members {
                total_jcs_member_bytes += to_jcs_bytes(m)?.len() as u64;
            }
            let cs_entry = build_log_entry_v2(landing_idx, &cs_prev, signed)?;
            cs_prev.clone_from(&cs_entry.entry_hash);
            cs_entries.push(cs_entry);
        }

        let pp_jsonl = encode_per_patch_jsonl(&pp_entries)?;
        let cs_jsonl = encode_change_set_jsonl(&cs_entries)?;
        let (pp_archive, pp_acc, pp_compact_us) = encode_per_patch_sealed_archive(&pp_entries)?;
        let (cs_archive, cs_acc, cs_compact_us) = encode_change_set_sealed_archive(&cs_entries)?;

        let (pp_graph, _, pp_verify_us) =
            cold_verify_per_patch_archive(&pp_archive, &registry, &genesis)?;
        let (cs_graph, cs_decoded, cs_verify_us) =
            cold_verify_change_set_archive(&cs_archive, &repository, &registry, &genesis)?;

        let identical_output_ok = pp_graph.merkle_root_hex() == cs_graph.merkle_root_hex()
            && project_rust_files(&pp_graph)? == project_rust_files(&cs_graph)?;

        let mut historical_ok = identical_output_ok && cs_decoded.len() == landings_per_case;
        if landings_per_case > 1 {
            let mid_landings = landings_per_case / 2;
            let pp_mid_patches: Vec<CausalPatch> = pp_entries
                .iter()
                .take(mid_landings * k)
                .map(|e| e.patch.clone())
                .collect();
            let cs_mid_patches: Vec<CausalPatch> = cs_decoded
                .iter()
                .take(mid_landings)
                .flat_map(|e| e.members.iter().map(MemberPatchPayload::to_causal_patch))
                .collect();
            let pp_mid = replay_patches_sequentially(&genesis, &pp_mid_patches)?;
            let cs_mid = replay_patches_sequentially(&genesis, &cs_mid_patches)?;
            historical_ok &= pp_mid.merkle_root_hex() == cs_mid.merkle_root_hex();
        }

        let revert_and_excision = verify_selective_revert_and_excision(
            &genesis,
            &repository,
            &registry,
            &pp_archive,
            &cs_archive,
            &cs_entries,
            &actor_a,
            &actor_bad,
            &actor_tainted,
            &multi_actor_genesis,
            &multi_clean,
            &multi_bad,
            &multi_tainted,
        )?;

        let first_cs = &cs_entries[0];
        let member_count = first_cs.envelope.header.member_count;
        let single_proof = generate_inclusion_proof(first_cs, 0)?;
        let single_compact_proof_bytes =
            encode_compact_binary_proof(&single_proof, member_count)?.len() as u64;
        let single_json_proof_bytes = to_jcs_bytes(&single_proof)?.len() as u64;
        let mut all_compact_proofs_bytes = 0u64;
        let mut all_json_proofs_bytes = 0u64;
        for m in 0..k {
            let p = generate_inclusion_proof(first_cs, m)?;
            all_compact_proofs_bytes += encode_compact_binary_proof(&p, member_count)?.len() as u64;
            all_json_proofs_bytes += to_jcs_bytes(&p)?.len() as u64;
        }
        let merkle_depth = if k <= 1 {
            0
        } else {
            usize::BITS as usize - (k - 1).leading_zeros() as usize
        };

        let pp_full_zstd = ket_lang::zstd_compress_block(&pp_jsonl, 3)?.len() as u64;
        let cs_full_zstd = ket_lang::zstd_compress_block(&cs_jsonl, 3)?.len() as u64;
        let pp_one_landing_jsonl = encode_per_patch_jsonl(&pp_entries[..k])?;
        let cs_one_landing_jsonl = encode_change_set_jsonl(&cs_entries[..1])?;
        let pp_inc_zstd = ket_lang::zstd_compress_block(&pp_one_landing_jsonl, 3)?.len() as u64;
        let cs_inc_zstd = ket_lang::zstd_compress_block(&cs_one_landing_jsonl, 3)?.len() as u64;

        let pp_subset_entries = if k > 1 {
            &pp_entries[1..k]
        } else {
            &pp_entries[..0]
        };
        let pp_subset_wire = encode_per_patch_jsonl(pp_subset_entries)?;
        let pp_subset_zstd = if pp_subset_wire.is_empty() {
            0
        } else {
            ket_lang::zstd_compress_block(&pp_subset_wire, 3)?.len() as u64
        };
        let cs_subset_zstd = if k > 1 {
            let mut surviving_members = Vec::with_capacity(k - 1);
            let mut surviving_proofs = Vec::with_capacity(k - 1);
            for m in 1..k {
                surviving_members.push(&first_cs.members[m]);
                surviving_proofs.push(generate_inclusion_proof(first_cs, m)?);
            }
            let wire = to_jcs_bytes(&json!({
                "envelope": &first_cs.envelope,
                "members": surviving_members,
                "proofs": surviving_proofs,
            }))?;
            ket_lang::zstd_compress_block(&wire, 3)?.len() as u64
        } else {
            0
        };

        let landings_f = landings_per_case as f64;
        let total_patches = k * landings_per_case;
        let total_patches_f = total_patches as f64;
        let b64_env_per_cs = total_b64_env_bytes as f64 / landings_f;
        let jcs_header_per_cs = total_jcs_header_bytes as f64 / landings_f;
        let jcs_member_per_patch = total_jcs_member_bytes as f64 / total_patches_f;
        let env_per_cs = cs_acc.envelope_total_bytes as f64 / landings_f;
        let member_per_patch =
            cs_acc.member_total_bytes_excluding_envelope as f64 / total_patches_f;
        let pp_per_change = pp_acc.total_bytes as f64 / landings_f;
        let cs_per_change = cs_acc.total_bytes as f64 / landings_f;
        let savings_per_change = pp_per_change - cs_per_change;
        let savings_pct = if pp_per_change > 0.0 {
            (savings_per_change / pp_per_change) * 100.0
        } else {
            0.0
        };
        let v1_per_patch = pp_acc.total_bytes as f64 / total_patches_f;

        let budget_evaluation = BudgetEvaluation {
            v1_current_per_patch_bytes: v1_per_patch,
            v1_current_status: score_target_ceiling(
                v1_per_patch,
                assumptions.v1_current_signed_target_bytes,
                assumptions.v1_current_signed_ceiling_bytes,
            ),
            pre_compact_base64_envelope_bytes: b64_env_per_cs,
            pre_compact_base64_envelope_status: score_target_ceiling(
                b64_env_per_cs,
                assumptions.successor_envelope_target_bytes,
                assumptions.successor_envelope_ceiling_bytes,
            ),
            successor_envelope_bytes: env_per_cs,
            successor_envelope_status: score_target_ceiling(
                env_per_cs,
                assumptions.successor_envelope_target_bytes,
                assumptions.successor_envelope_ceiling_bytes,
            ),
            successor_small_patch_bytes_excluding_envelope: member_per_patch,
            successor_small_patch_status: score_target_ceiling(
                member_per_patch,
                assumptions.successor_small_patch_target_bytes,
                assumptions.successor_small_patch_ceiling_bytes,
            ),
        };

        let rss_bytes = sample_self_rss_bytes();
        reports.push(PatchCountCaseReport {
            measurement_kind: "measured",
            data_provenance: "representative_fixture",
            patches_per_landing: k,
            landings: landings_per_case,
            total_patches,
            operations_per_patch: 1,
            identical_output_ok,
            full_historical_verification_ok: historical_ok,
            revert_and_excision,
            pre_compact_base64_per_patch_bytes: pp_jsonl.len() as u64,
            pre_compact_base64_change_set_bytes: cs_jsonl.len() as u64,
            pre_compact_base64_envelope_bytes_per_change_set: b64_env_per_cs,
            pre_compact_jcs_header_bytes_per_change_set: jcs_header_per_cs,
            pre_compact_jcs_member_bytes_per_patch: jcs_member_per_patch,
            base64_signature_inflation_per_patch_bytes: (total_patches as u64)
                * B64_SIG_INFLATION_BYTES,
            base64_signature_inflation_change_set_bytes: (cs_acc.total_signatures_count as u64)
                * B64_SIG_INFLATION_BYTES,
            base64_vs_raw_envelope_savings_bytes: b64_env_per_cs - env_per_cs,
            base64_vs_raw_total_savings_bytes: (cs_jsonl.len() as u64)
                .saturating_sub(cs_acc.total_bytes),
            post_compact_per_patch_bytes: pp_acc.total_bytes,
            post_compact_change_set_bytes: cs_acc.total_bytes,
            per_patch_raw_sig_bytes: pp_acc.raw_signature_bytes,
            per_patch_compressed_payload_bytes: pp_acc.compressed_payload_bytes,
            per_patch_index_and_framing_bytes: pp_acc.index_and_framing_bytes,
            cs_raw_envelope_sig_bytes: cs_acc.raw_envelope_signature_bytes,
            cs_compressed_envelope_metadata_bytes: cs_acc.compressed_envelope_metadata_bytes,
            cs_compressed_member_payload_bytes: cs_acc.compressed_member_payload_bytes,
            cs_envelope_index_bytes: cs_acc.envelope_index_bytes,
            cs_patch_to_envelope_index_bytes: cs_acc.patch_to_envelope_index_bytes,
            cs_framing_and_footer_bytes: cs_acc.framing_and_footer_bytes,
            cs_envelope_total_bytes: cs_acc.envelope_total_bytes,
            cs_member_total_bytes_excluding_envelope: cs_acc.member_total_bytes_excluding_envelope,
            cs_envelope_bytes_per_change_set: env_per_cs,
            cs_member_bytes_per_patch_excluding_envelope: member_per_patch,
            per_patch_bytes_per_logical_change: pp_per_change,
            change_set_bytes_per_logical_change: cs_per_change,
            post_compact_savings_bytes_per_logical_change: savings_per_change,
            post_compact_savings_percent: savings_pct,
            merkle_tree_depth: merkle_depth,
            single_member_compact_proof_bytes: single_compact_proof_bytes,
            all_members_compact_proof_bundle_bytes: all_compact_proofs_bytes,
            single_member_json_proof_bytes: single_json_proof_bytes,
            all_members_json_proof_bundle_bytes: all_json_proofs_bytes,
            network_full_sync_per_patch_raw_bytes: pp_jsonl.len() as u64,
            network_full_sync_change_set_raw_bytes: cs_jsonl.len() as u64,
            network_full_sync_per_patch_zstd_bytes: pp_full_zstd,
            network_full_sync_change_set_zstd_bytes: cs_full_zstd,
            network_incremental_landing_per_patch_zstd_bytes: pp_inc_zstd,
            network_incremental_landing_change_set_zstd_bytes: cs_inc_zstd,
            network_subset_after_revert_per_patch_zstd_bytes: pp_subset_zstd,
            network_subset_after_revert_change_set_with_proofs_zstd_bytes: cs_subset_zstd,
            per_patch_sign_total_us: pp_sign_total_us,
            change_set_sign_total_us: cs_sign_total_us,
            per_patch_sign_per_landing_us: pp_sign_total_us / landings_f,
            change_set_sign_per_landing_us: cs_sign_total_us / landings_f,
            per_patch_compact_us: pp_compact_us,
            change_set_compact_us: cs_compact_us,
            per_patch_cold_verify_us: pp_verify_us,
            change_set_cold_verify_us: cs_verify_us,
            live_memory_process_rss_bytes: rss_bytes,
            live_memory_per_patch_retained_serialized_bytes: pp_jsonl.len() as u64,
            live_memory_change_set_retained_serialized_bytes: cs_jsonl.len() as u64,
            budget_evaluation,
        });
    }

    Ok(reports)
}

fn seed_rust_repo(dir: &Path, module_count: usize) -> Result<(), String> {
    for i in 0..module_count {
        let mut src = String::new();
        let _ = writeln!(src, "pub fn m{i}_a(v: i32) -> i32 {{ v + {i} }}");
        let _ = writeln!(src, "pub fn m{i}_b(v: i32) -> i32 {{ v + {} }}", i + 10);
        fs::write(dir.join(format!("mod{i}.rs")), src)
            .map_err(|e| format!("Write mod{i}.rs: {e}"))?;
    }
    Ok(())
}

fn signed_mcp_edit(
    ws: &mut KetWorkspaceServer,
    mut args: serde_json::Value,
    signer: &ActorKeyPair,
) -> Result<serde_json::Value, String> {
    args["prepareOnly"] = json!(true);
    let prep = ws.call_tool("ket_edit", &args)?;
    if prep["ok"] != true {
        return Err(format!("ket_edit prepareOnly failed: {prep}"));
    }
    let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone())
        .map_err(|e| format!("Decode unsignedPatch: {e}"))?;
    let sig = sign_patch(&mut patch, signer)?;
    args["prepareOnly"] = json!(false);
    args["clientSignature"] = json!(sig);
    ws.call_tool("ket_edit", &args)
}

fn measure_dir_bytes(dir: &Path) -> u64 {
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    let mut sum = 0u64;
    for entry in rd.flatten() {
        let path = entry.path();
        if let Ok(meta) = entry.metadata() {
            if meta.is_dir() {
                sum = sum.saturating_add(measure_dir_bytes(&path));
            } else if meta.is_file() {
                sum = sum.saturating_add(meta.len());
            }
        }
    }
    sum
}

struct CapturedLandingGroup {
    actor_id: String,
    intent: String,
    patches: Vec<CausalPatch>,
    approver_id: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn evaluate_workflow_groups(
    slug: &'static str,
    title: &'static str,
    path_category: &'static str,
    genesis: &SemanticGraph,
    keypairs: &BTreeMap<String, ActorKeyPair>,
    groups: &[CapturedLandingGroup],
    verification_failures: usize,
    ket_store_compacted_bytes: u64,
    fsck_ok: bool,
    assumptions: &EncodingAssumptions,
) -> Result<WorkflowReport, String> {
    let repository = repository_binding_from_genesis(genesis)?;
    let mut registry = KeyRegistry::default();
    for kp in keypairs.values() {
        registry.register_public_key(&kp.actor_id, &kp.public_key_b64);
    }

    let mut pp_entries = Vec::new();
    let mut cs_entries = Vec::new();
    let mut pp_prev = PatchLogStore::genesis_hash();
    let mut pp_next_idx = 0usize;
    let mut cs_prev = PatchLogStore::genesis_hash();

    let mut ops_per_patch_samples = Vec::new();
    let mut patches_per_landing_samples = Vec::new();
    let mut pp_bytes_per_landing_samples = Vec::new();
    let mut cs_bytes_per_landing_samples = Vec::new();
    let mut pp_sign_us_samples = Vec::new();
    let mut cs_sign_us_samples = Vec::new();
    let mut total_b64_env_bytes = 0u64;
    let mut cross_author_prevented = true;

    for (g_idx, group) in groups.iter().enumerate() {
        if group.patches.is_empty() {
            continue;
        }
        let signer = keypairs
            .get(&group.actor_id)
            .ok_or_else(|| format!("Missing keypair for workflow actor '{}'", group.actor_id))?;
        let approver = match group.approver_id.as_deref() {
            Some(id) => Some(
                keypairs
                    .get(id)
                    .ok_or_else(|| format!("Missing approver keypair '{id}'"))?,
            ),
            None => None,
        };
        if group.patches.iter().any(|p| p.author != group.actor_id) {
            cross_author_prevented = false;
        }
        patches_per_landing_samples.push(group.patches.len() as f64);
        for p in &group.patches {
            ops_per_patch_samples.push(p.mutates.len() as f64);
        }

        let (pp_batch, pp_us) =
            sign_per_patch_log(signer, &group.patches, &mut pp_prev, &mut pp_next_idx)?;
        pp_sign_us_samples.push(pp_us);
        let (_, pp_single_acc, _) = encode_per_patch_sealed_archive(&pp_batch)?;
        pp_bytes_per_landing_samples.push(pp_single_acc.total_bytes as f64);
        pp_entries.extend(pp_batch);

        let base_frontier = group.patches[0].base_frontier.clone();
        let (signed_cs, cs_us) = sign_change_set(
            signer,
            &repository,
            &base_frontier,
            vec![],
            &group.intent,
            "main",
            "immediate",
            &group.patches,
            approver,
        )?;
        cs_sign_us_samples.push(cs_us);
        total_b64_env_bytes += to_jcs_bytes(&signed_cs.envelope)?.len() as u64;
        let cs_entry = build_log_entry_v2(g_idx, &cs_prev, signed_cs)?;
        let (_, cs_single_acc, _) =
            encode_change_set_sealed_archive(std::slice::from_ref(&cs_entry))?;
        cs_bytes_per_landing_samples.push(cs_single_acc.total_bytes as f64);
        cs_prev.clone_from(&cs_entry.entry_hash);
        cs_entries.push(cs_entry);
    }

    let pp_jsonl = encode_per_patch_jsonl(&pp_entries)?;
    let cs_jsonl = encode_change_set_jsonl(&cs_entries)?;
    let (pp_archive, pp_acc, _) = encode_per_patch_sealed_archive(&pp_entries)?;
    let (cs_archive, cs_acc, _) = encode_change_set_sealed_archive(&cs_entries)?;
    let (pp_graph, _, pp_verify_us) =
        cold_verify_per_patch_archive(&pp_archive, &registry, genesis)?;
    let (cs_graph, _, cs_verify_us) =
        cold_verify_change_set_archive(&cs_archive, &repository, &registry, genesis)?;
    let identical_output_ok = pp_graph.merkle_root_hex() == cs_graph.merkle_root_hex()
        && project_rust_files(&pp_graph)? == project_rust_files(&cs_graph)?;

    let landings = cs_entries.len().max(1);
    let total_patches = pp_entries.len().max(1);
    let b64_env_per_cs = total_b64_env_bytes as f64 / (landings as f64);
    let env_per_cs = cs_acc.envelope_total_bytes as f64 / (landings as f64);
    let member_per_patch =
        cs_acc.member_total_bytes_excluding_envelope as f64 / (total_patches as f64);
    let per_change_pp = pp_acc.total_bytes as f64 / (landings as f64);
    let per_change_cs = cs_acc.total_bytes as f64 / (landings as f64);
    let savings_pct = if per_change_pp > 0.0 {
        ((per_change_pp - per_change_cs) / per_change_pp) * 100.0
    } else {
        0.0
    };
    let v1_per_patch = pp_acc.total_bytes as f64 / (total_patches as f64);

    Ok(WorkflowReport {
        workflow_slug: slug,
        workflow_title: title,
        measurement_kind: "measured",
        data_provenance: "representative_fixture",
        path_category,
        landings: cs_entries.len(),
        total_patches: pp_entries.len(),
        total_change_sets: cs_entries.len(),
        total_cs_signatures: cs_acc.total_signatures_count,
        verification_failures,
        identical_output_ok,
        full_historical_verification_ok: identical_output_ok,
        fsck_ok,
        cross_author_batching_prevented: cross_author_prevented,
        operations_per_patch: DistributionSummary::from_samples(&ops_per_patch_samples),
        patches_per_landing: DistributionSummary::from_samples(&patches_per_landing_samples),
        per_patch_bytes_per_landing: DistributionSummary::from_samples(
            &pp_bytes_per_landing_samples,
        ),
        change_set_bytes_per_landing: DistributionSummary::from_samples(
            &cs_bytes_per_landing_samples,
        ),
        per_patch_sign_us_per_landing: DistributionSummary::from_samples(&pp_sign_us_samples),
        change_set_sign_us_per_landing: DistributionSummary::from_samples(&cs_sign_us_samples),
        per_patch_verify_us_total: pp_verify_us,
        change_set_verify_us_total: cs_verify_us,
        pre_compact_base64_per_patch_bytes: pp_jsonl.len() as u64,
        pre_compact_base64_change_set_bytes: cs_jsonl.len() as u64,
        pre_compact_base64_envelope_bytes_per_change_set: b64_env_per_cs,
        base64_vs_raw_envelope_savings_bytes: b64_env_per_cs - env_per_cs,
        post_compact_per_patch_bytes: pp_acc.total_bytes,
        post_compact_change_set_bytes: cs_acc.total_bytes,
        cs_envelope_bytes_per_change_set: env_per_cs,
        cs_member_bytes_per_patch_excluding_envelope: member_per_patch,
        total_bytes_per_logical_change_per_patch: per_change_pp,
        total_bytes_per_logical_change_cs: per_change_cs,
        savings_percent: savings_pct,
        ket_store_compacted_bytes,
        budget_evaluation: BudgetEvaluation {
            v1_current_per_patch_bytes: v1_per_patch,
            v1_current_status: score_target_ceiling(
                v1_per_patch,
                assumptions.v1_current_signed_target_bytes,
                assumptions.v1_current_signed_ceiling_bytes,
            ),
            pre_compact_base64_envelope_bytes: b64_env_per_cs,
            pre_compact_base64_envelope_status: score_target_ceiling(
                b64_env_per_cs,
                assumptions.successor_envelope_target_bytes,
                assumptions.successor_envelope_ceiling_bytes,
            ),
            successor_envelope_bytes: env_per_cs,
            successor_envelope_status: score_target_ceiling(
                env_per_cs,
                assumptions.successor_envelope_target_bytes,
                assumptions.successor_envelope_ceiling_bytes,
            ),
            successor_small_patch_bytes_excluding_envelope: member_per_patch,
            successor_small_patch_status: score_target_ceiling(
                member_per_patch,
                assumptions.successor_small_patch_target_bytes,
                assumptions.successor_small_patch_ceiling_bytes,
            ),
        },
    })
}

/// Run all five real-workspace agent workflows separately (`pure-mcp-batched`,
/// `pure-mcp-fine-grained`, `filesystem-lens`, `mixed-agent-handoff`, `review-correction`).
pub(super) fn run_agent_workflows(
    rounds: usize,
    assumptions: &EncodingAssumptions,
) -> Result<Vec<WorkflowReport>, String> {
    Ok(vec![
        run_pure_mcp_batched(rounds, assumptions)?,
        run_pure_mcp_fine_grained(rounds, assumptions)?,
        run_filesystem_lens(rounds, assumptions)?,
        run_mixed_agent_handoff(rounds, assumptions)?,
        run_review_correction(rounds, assumptions)?,
    ])
}

fn run_pure_mcp_batched(
    rounds: usize,
    assumptions: &EncodingAssumptions,
) -> Result<WorkflowReport, String> {
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let root = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    seed_rust_repo(&root, 5)?;
    init_ket_workspace_in(&root, "mcp-agent", Some(&home))?;
    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home))?;
    let genesis = ws.genesis_graph.clone();
    let kp = ActorKeyPair::generate("mcp-agent")?;
    ws.register_public_key_agent("mcp-agent", &kp.public_key_b64, CapabilityPolicy::default());
    ws.persist_all()?;

    let mut groups = Vec::new();
    let mut failures = 0usize;
    for r in 0..rounds {
        let before = ws.log.entries.len();
        let changes: Vec<serde_json::Value> = (0..5)
            .map(|m| {
                json!({
                    "symbol": format!("mod{m}::m{m}_a"),
                    "code": format!("pub fn m{m}_a(v: i32) -> i32 {{ v + {} }}", (r + 1) * 100 + m),
                })
            })
            .collect();
        let res = signed_mcp_edit(
            &mut ws,
            json!({
                "actorId": "mcp-agent",
                "intent": format!("MCP atomic batch round {r}"),
                "changes": changes,
            }),
            &kp,
        )?;
        if res["ok"] != true {
            failures += 1;
            continue;
        }
        let landed: Vec<CausalPatch> = ws.log.entries[before..]
            .iter()
            .map(|e| e.patch.clone())
            .collect();
        groups.push(CapturedLandingGroup {
            actor_id: "mcp-agent".into(),
            intent: format!("MCP atomic batch round {r}"),
            patches: landed,
            approver_id: None,
        });
    }
    drop(ws);
    let _ = run_local_gc(
        &root,
        &GcOptions {
            compact: true,
            grace_secs: 0,
            ..GcOptions::default()
        },
    )?;
    let fsck_ok = fsck(&root, false, None).is_ok();
    let store_bytes = measure_dir_bytes(&root.join(".ket"));
    let mut keypairs = BTreeMap::new();
    keypairs.insert("mcp-agent".into(), kp);
    evaluate_workflow_groups(
        "pure-mcp-batched",
        "Pure MCP atomic changes batch (1 patch per landing)",
        "mcp_changes_batch",
        &genesis,
        &keypairs,
        &groups,
        failures,
        store_bytes,
        fsck_ok,
        assumptions,
    )
}

fn run_pure_mcp_fine_grained(
    rounds: usize,
    assumptions: &EncodingAssumptions,
) -> Result<WorkflowReport, String> {
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let root = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    seed_rust_repo(&root, 5)?;
    init_ket_workspace_in(&root, "mcp-fine", Some(&home))?;
    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home))?;
    let genesis = ws.genesis_graph.clone();
    let kp = ActorKeyPair::generate("mcp-fine")?;
    ws.register_public_key_agent("mcp-fine", &kp.public_key_b64, CapabilityPolicy::default());
    ws.persist_all()?;

    let mut groups = Vec::new();
    let mut failures = 0usize;
    for r in 0..rounds {
        let before = ws.log.entries.len();
        for m in 0..5 {
            let res = signed_mcp_edit(
                &mut ws,
                json!({
                    "actorId": "mcp-fine",
                    "symbol": format!("mod{m}::m{m}_a"),
                    "code": format!("pub fn m{m}_a(v: i32) -> i32 {{ v + {} }}", (r + 1) * 200 + m),
                    "intent": format!("MCP fine-grained edit r{r} m{m}"),
                }),
                &kp,
            )?;
            if res["ok"] != true {
                failures += 1;
            }
        }
        let landed: Vec<CausalPatch> = ws.log.entries[before..]
            .iter()
            .map(|e| e.patch.clone())
            .collect();
        groups.push(CapturedLandingGroup {
            actor_id: "mcp-fine".into(),
            intent: format!("MCP fine-grained logical change round {r}"),
            patches: landed,
            approver_id: None,
        });
    }
    drop(ws);
    let _ = run_local_gc(
        &root,
        &GcOptions {
            compact: true,
            grace_secs: 0,
            ..GcOptions::default()
        },
    )?;
    let fsck_ok = fsck(&root, false, None).is_ok();
    let store_bytes = measure_dir_bytes(&root.join(".ket"));
    let mut keypairs = BTreeMap::new();
    keypairs.insert("mcp-fine".into(), kp);
    evaluate_workflow_groups(
        "pure-mcp-fine-grained",
        "Pure MCP fine-grained edits (5 patches per logical change)",
        "mcp_fine_grained",
        &genesis,
        &keypairs,
        &groups,
        failures,
        store_bytes,
        fsck_ok,
        assumptions,
    )
}

fn run_filesystem_lens(
    rounds: usize,
    assumptions: &EncodingAssumptions,
) -> Result<WorkflowReport, String> {
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let root = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    seed_rust_repo(&root, 5)?;
    init_ket_workspace_in(&root, "lens-dev", Some(&home))?;
    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home))?;
    open_human_lens(&ws.registry, &ws.repo.graph, &root, "F0")?;
    let genesis = ws.genesis_graph.clone();
    let kp = ActorKeyPair::generate("lens-dev")?;

    let mut groups = Vec::new();
    let mut failures = 0usize;
    let module_counts = [1usize, 3, 5];
    for r in 0..rounds {
        let mod_count = module_counts[r % module_counts.len()];
        for m in 0..mod_count {
            let content = format!(
                "pub fn m{m}_a(v: i32) -> i32 {{ v + {} }}\npub fn m{m}_b(v: i32) -> i32 {{ v + {} }}\n",
                (r + 1) * 300 + m,
                m + 10
            );
            fs::write(root.join(format!("mod{m}.rs")), content).map_err(|e| e.to_string())?;
        }
        let before = ws.log.entries.len();
        let detail = land_human_lens_detailed(
            &root,
            &mut ws,
            "lens-dev",
            &format!("Lens landing round {r} ({mod_count} modules)"),
        )?;
        if !detail.ok {
            failures += 1;
            continue;
        }
        let landed: Vec<CausalPatch> = ws.log.entries[before..]
            .iter()
            .map(|e| e.patch.clone())
            .collect();
        groups.push(CapturedLandingGroup {
            actor_id: "lens-dev".into(),
            intent: format!("Lens landing round {r} ({mod_count} modules)"),
            patches: landed,
            approver_id: None,
        });
    }
    drop(ws);
    let _ = run_local_gc(
        &root,
        &GcOptions {
            compact: true,
            grace_secs: 0,
            ..GcOptions::default()
        },
    )?;
    let fsck_ok = fsck(&root, false, None).is_ok();
    let store_bytes = measure_dir_bytes(&root.join(".ket"));
    let mut keypairs = BTreeMap::new();
    keypairs.insert("lens-dev".into(), kp);
    evaluate_workflow_groups(
        "filesystem-lens",
        "Filesystem lens landings (1 patch per modified module)",
        "filesystem_lens",
        &genesis,
        &keypairs,
        &groups,
        failures,
        store_bytes,
        fsck_ok,
        assumptions,
    )
}

fn run_mixed_agent_handoff(
    rounds: usize,
    assumptions: &EncodingAssumptions,
) -> Result<WorkflowReport, String> {
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let root = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    seed_rust_repo(&root, 5)?;
    init_ket_workspace_in(&root, "lens-human", Some(&home))?;
    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home))?;
    open_human_lens(&ws.registry, &ws.repo.graph, &root, "F0")?;
    let genesis = ws.genesis_graph.clone();
    let mcp_kp = ActorKeyPair::generate("mcp-partner")?;
    let lens_kp = ActorKeyPair::generate("lens-human")?;
    ws.register_public_key_agent(
        "mcp-partner",
        &mcp_kp.public_key_b64,
        CapabilityPolicy::default(),
    );
    ws.persist_all()?;

    let mut groups = Vec::new();
    for r in 0..rounds {
        let before_mcp = ws.log.entries.len();
        let res = signed_mcp_edit(
            &mut ws,
            json!({
                "actorId": "mcp-partner",
                "intent": format!("Handoff step A (MCP) round {r}"),
                "changes": [
                    {
                        "symbol": "mod0::m0_a",
                        "code": format!("pub fn m0_a(v: i32) -> i32 {{ v + {} }}", (r + 1) * 400),
                    },
                    {
                        "symbol": "mod1::m1_a",
                        "code": format!("pub fn m1_a(v: i32) -> i32 {{ v + {} }}", (r + 1) * 400 + 1),
                    }
                ]
            }),
            &mcp_kp,
        )?;
        if res["ok"] == true {
            let landed: Vec<CausalPatch> = ws.log.entries[before_mcp..]
                .iter()
                .map(|e| e.patch.clone())
                .collect();
            groups.push(CapturedLandingGroup {
                actor_id: "mcp-partner".into(),
                intent: format!("Handoff step A (MCP) round {r}"),
                patches: landed,
                approver_id: None,
            });
        } else {
            return Err(format!("handoff round {r} {res}"));
        }

        ket_workspace::sync_human_lens(
            &ws.registry,
            &ws.repo.graph,
            &root,
            &ws.repo.frontier_id(),
        )?;
        let synced_mod0 = fs::read_to_string(root.join("mod0.rs")).map_err(|e| e.to_string())?;
        let expected_mod0 = format!("v + {}", (r + 1) * 400);
        if !synced_mod0.contains(&expected_mod0) {
            return Err(format!(
                "handoff round {r} resident sync_human_lens did not project MCP edit into mod0.rs"
            ));
        }
        for m in 2..5 {
            let content = format!(
                "pub fn m{m}_a(v: i32) -> i32 {{ v + {} }}\npub fn m{m}_b(v: i32) -> i32 {{ v + {} }}\n",
                (r + 1) * 500 + m,
                m + 10
            );
            fs::write(root.join(format!("mod{m}.rs")), content).map_err(|e| e.to_string())?;
        }
        let before_lens = ws.log.entries.len();
        let detail = land_human_lens_detailed(
            &root,
            &mut ws,
            "lens-human",
            &format!("Handoff step B (lens) round {r}"),
        )?;
        if detail.ok {
            let landed: Vec<CausalPatch> = ws.log.entries[before_lens..]
                .iter()
                .map(|e| e.patch.clone())
                .collect();
            groups.push(CapturedLandingGroup {
                actor_id: "lens-human".into(),
                intent: format!("Handoff step B (lens) round {r}"),
                patches: landed,
                approver_id: None,
            });
        } else {
            return Err(format!("handoff round {r} failed: {:?}", detail.status));
        }
    }
    drop(ws);
    let _ = run_local_gc(
        &root,
        &GcOptions {
            compact: true,
            grace_secs: 0,
            ..GcOptions::default()
        },
    )?;
    let fsck_ok = fsck(&root, false, None).is_ok();
    let store_bytes = measure_dir_bytes(&root.join(".ket"));
    let mut keypairs = BTreeMap::new();
    keypairs.insert("mcp-partner".into(), mcp_kp);
    keypairs.insert("lens-human".into(), lens_kp);
    evaluate_workflow_groups(
        "mixed-agent-handoff",
        "Mixed-agent handoff (resident MCP agent + filesystem lens, single-author envelopes)",
        "mixed_handoff",
        &genesis,
        &keypairs,
        &groups,
        0,
        store_bytes,
        fsck_ok,
        assumptions,
    )
}

fn run_review_correction(
    rounds: usize,
    assumptions: &EncodingAssumptions,
) -> Result<WorkflowReport, String> {
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let root = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    seed_rust_repo(&root, 5)?;
    init_ket_workspace_in(&root, "author-dev", Some(&home))?;
    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home))?;
    open_human_lens(&ws.registry, &ws.repo.graph, &root, "F0")?;
    let genesis = ws.genesis_graph.clone();
    let author_kp = ActorKeyPair::generate("author-dev")?;
    let reviewer_kp = ActorKeyPair::generate("reviewer-dev")?;
    ws.register_public_key_agent(
        "reviewer-dev",
        &reviewer_kp.public_key_b64,
        CapabilityPolicy::default(),
    );
    ws.persist_all()?;

    let mut groups = Vec::new();
    let mut failures = 0usize;
    for r in 0..rounds {
        for m in 0..4 {
            let content = format!(
                "pub fn m{m}_a(v: i32) -> i32 {{ v + {} }}\npub fn m{m}_b(v: i32) -> i32 {{ v + {} }}\n",
                (r + 1) * 600 + m,
                m + 10
            );
            fs::write(root.join(format!("mod{m}.rs")), content).map_err(|e| e.to_string())?;
        }
        let before_init = ws.log.entries.len();
        let detail = land_human_lens_detailed(
            &root,
            &mut ws,
            "author-dev",
            &format!("Reviewable multi-module landing round {r}"),
        )?;
        if detail.ok {
            let landed: Vec<CausalPatch> = ws.log.entries[before_init..]
                .iter()
                .map(|e| e.patch.clone())
                .collect();
            groups.push(CapturedLandingGroup {
                actor_id: "author-dev".into(),
                intent: format!("Reviewable multi-module landing round {r}"),
                patches: landed,
                approver_id: Some("reviewer-dev".into()),
            });
        } else {
            failures += 1;
        }

        let before_fix = ws.log.entries.len();
        let fix_content = format!(
            "pub fn m1_a(v: i32) -> i32 {{ v + {} }}\npub fn m1_b(v: i32) -> i32 {{ v + 11 }}\n",
            (r + 1) * 600 + 99
        );
        fs::write(root.join("mod1.rs"), fix_content).map_err(|e| e.to_string())?;
        let fix_detail = land_human_lens_detailed(
            &root,
            &mut ws,
            "author-dev",
            &format!("Review correction follow-up round {r}"),
        )?;
        if fix_detail.ok {
            let landed: Vec<CausalPatch> = ws.log.entries[before_fix..]
                .iter()
                .map(|e| e.patch.clone())
                .collect();
            groups.push(CapturedLandingGroup {
                actor_id: "author-dev".into(),
                intent: format!("Review correction follow-up round {r}"),
                patches: landed,
                approver_id: Some("reviewer-dev".into()),
            });
        } else {
            failures += 1;
        }
    }
    drop(ws);
    let _ = run_local_gc(
        &root,
        &GcOptions {
            compact: true,
            grace_secs: 0,
            ..GcOptions::default()
        },
    )?;
    let fsck_ok = fsck(&root, false, None).is_ok();
    let store_bytes = measure_dir_bytes(&root.join(".ket"));
    let mut keypairs = BTreeMap::new();
    keypairs.insert("author-dev".into(), author_kp);
    keypairs.insert("reviewer-dev".into(), reviewer_kp);
    evaluate_workflow_groups(
        "review-correction",
        "Review corrections (4-module landing + singleton fixup + independent ML-DSA-87 cosignature)",
        "review_correction",
        &genesis,
        &keypairs,
        &groups,
        failures,
        store_bytes,
        fsck_ok,
        assumptions,
    )
}

/// Extract strictly privacy-preserving numeric distributions from an explicit opt-in `.ket`
/// store without reading or emitting any source code, file paths, actor IDs, or intent text.
pub(super) fn analyze_opt_in_dogfood_store(
    ket_dir: &Path,
) -> Result<OptInDogfoodingReport, String> {
    let entries = read_combined_log_entries_readonly(ket_dir)?;
    if entries.is_empty() {
        return Err("Opt-in dogfooding store contains no committed log entries".into());
    }
    let mut ops_samples = Vec::with_capacity(entries.len());
    let mut patch_bytes_samples = Vec::with_capacity(entries.len());
    let mut landing_sizes = Vec::new();

    let mut current_group_key: Option<(String, String, String)> = None;
    let mut current_group_count = 0usize;

    for entry in &entries {
        ops_samples.push(entry.patch.mutates.len() as f64);
        let serialized_len = serde_json::to_vec(&entry.patch)
            .map_err(|e| format!("Measure dogfood patch size: {e}"))?
            .len();
        patch_bytes_samples.push(serialized_len as f64);

        let op_key = entry
            .patch
            .metadata
            .get(ket_core::OPERATION_ID_METADATA_KEY)
            .cloned()
            .unwrap_or_else(|| entry.patch.base_frontier.clone());
        let group_key = (
            entry.patch.author.clone(),
            entry.patch.intent.clone(),
            op_key,
        );
        if current_group_key.as_ref() == Some(&group_key) {
            current_group_count += 1;
        } else {
            if current_group_count > 0 {
                landing_sizes.push(current_group_count as f64);
            }
            current_group_key = Some(group_key);
            current_group_count = 1;
        }
    }
    if current_group_count > 0 {
        landing_sizes.push(current_group_count as f64);
    }

    let total_patches = entries.len();
    let inferred_landings = landing_sizes.len().max(1);
    let singleton_count = landing_sizes.iter().filter(|&&v| v <= 1.0).count();
    let singleton_share = singleton_count as f64 / (inferred_landings as f64);
    let multi_share = 1.0 - singleton_share;

    let modeled_pp_bytes = (total_patches as u64) * (RAW_ML_DSA_87_SIG_BYTES + 150);
    let modeled_cs_bytes =
        (inferred_landings as u64) * (RAW_ML_DSA_87_SIG_BYTES + 650) + (total_patches as u64) * 200;
    let modeled_savings_pct = if modeled_pp_bytes > 0 {
        ((modeled_pp_bytes as f64 - modeled_cs_bytes as f64) / modeled_pp_bytes as f64) * 100.0
    } else {
        0.0
    };

    Ok(OptInDogfoodingReport {
        measurement_kind: "measured_distributions_with_modeled_projection",
        data_provenance: "opt_in_dogfooding",
        privacy_guarantee: "Numeric aggregates and coarse histograms only; zero source code, file paths, actor identifiers, or intent strings emitted.",
        total_patches,
        inferred_landings,
        singleton_landing_share: singleton_share,
        multi_patch_landing_share: multi_share,
        operations_per_patch: DistributionSummary::from_samples(&ops_samples),
        patches_per_landing: DistributionSummary::from_samples(&landing_sizes),
        per_patch_serialized_bytes: DistributionSummary::from_samples(&patch_bytes_samples),
        modeled_post_compact_per_patch_bytes: modeled_pp_bytes,
        modeled_post_compact_change_set_bytes: modeled_cs_bytes,
        modeled_savings_percent: modeled_savings_pct,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_agent_handoff_runs_multi_round_sync_and_landing_on_resident_server() {
        let assumptions = EncodingAssumptions::spec_v1_aligned();
        let report = run_mixed_agent_handoff(3, &assumptions)
            .expect("resident mixed-agent-handoff must succeed across multiple rounds without workspace reopen");
        assert_eq!(report.workflow_slug, "mixed-agent-handoff");
        assert_eq!(report.path_category, "mixed_handoff");
        assert_eq!(report.landings, 6);
        assert_eq!(report.total_patches, 12);
        assert_eq!(report.total_change_sets, 6);
        assert_eq!(report.total_cs_signatures, 6);
        assert_eq!(report.verification_failures, 0);
        assert!(report.identical_output_ok);
        assert!(report.full_historical_verification_ok);
        assert!(report.fsck_ok);
        assert!(report.cross_author_batching_prevented);
        assert!((report.patches_per_landing.min - 1.0).abs() < f64::EPSILON);
        assert!((report.patches_per_landing.max - 3.0).abs() < f64::EPSILON);
        assert!((report.patches_per_landing.mean - 2.0).abs() < f64::EPSILON);
        assert!((report.operations_per_patch.min - 1.0).abs() < f64::EPSILON);
        assert!((report.operations_per_patch.max - 2.0).abs() < f64::EPSILON);
        assert!((report.operations_per_patch.mean - 1.25).abs() < f64::EPSILON);
    }
}
