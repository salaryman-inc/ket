//! Isolated change-set signing savings benchmark suite (`ket bench --suite change-set-signing`,
//! issue #388).
//!
//! Compares identical retained histories under current per-patch ML-DSA-87 signing against
//! provisional `#387` single-author signed change sets across singleton (`1`), `5`, `10`, `20`,
//! and `100` patch landings, five distinct agent workflows, and three execution modes
//! (`standalone`, `foreground_mcp`, `service`) with `#402` evidence reuse isolated separately.

mod modes;
mod spec;
mod workloads;

use super::{Report, Result, Suite};
use modes::{run_execution_mode_comparison, ExecutionModeReport};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use spec::EncodingAssumptions;
use workloads::{
    analyze_opt_in_dogfood_store, run_agent_workflows, run_patch_count_sweep,
    OptInDogfoodingReport, PatchCountCaseReport, WorkflowReport,
};

/// Measured singleton overhead and break-even summary derived directly from the patch-count sweep.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct SingletonAndBreakEvenSummary {
    pub(super) measurement_kind: &'static str,
    pub(super) singleton_per_patch_post_compact_bytes: u64,
    pub(super) singleton_change_set_post_compact_bytes: u64,
    pub(super) singleton_overhead_bytes: i64,
    pub(super) singleton_overhead_percent: f64,
    pub(super) singleton_signing_overhead_us: f64,
    pub(super) singleton_cold_verify_overhead_us: f64,
    pub(super) measured_break_even_patches_per_landing: Option<usize>,
    pub(super) modeled_break_even_formula: &'static str,
    pub(super) modeled_break_even_patches_exact: f64,
    pub(super) modeled_break_even_multi_patch_share_at_k2: f64,
    pub(super) modeled_break_even_multi_patch_share_at_k5: f64,
}

/// Explicitly labeled modeled sensitivity row for reconciling parallel `#387` encoding decisions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct ModeledEncodingSensitivityRow {
    pub(super) measurement_kind: &'static str,
    pub(super) scenario: &'static str,
    pub(super) extra_envelope_bytes: i64,
    pub(super) extra_member_bytes_per_patch: i64,
    pub(super) modeled_singleton_overhead_bytes: i64,
    pub(super) modeled_envelope_bytes_at_k10: i64,
    pub(super) modeled_member_bytes_at_k10: i64,
    pub(super) modeled_savings_percent_at_k5: f64,
    pub(super) modeled_savings_percent_at_k10: f64,
    pub(super) modeled_break_even_k: f64,
}

/// Top-level structured report embedded into `bench.json` under `change_set_details`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChangeSetBenchReport {
    schema_version: u8,
    issue: &'static str,
    encoding_assumptions: EncodingAssumptions,
    patch_count_sweep: Vec<PatchCountCaseReport>,
    singleton_and_break_even: SingletonAndBreakEvenSummary,
    modeled_encoding_sensitivity: Vec<ModeledEncodingSensitivityRow>,
    workflows: Vec<WorkflowReport>,
    execution_modes: Vec<ExecutionModeReport>,
    cross_mode_source_parity_ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    opt_in_dogfooding: Option<OptInDogfoodingReport>,
    all_correctness_gates_passed: bool,
    correctness_failures: Vec<String>,
}

fn compute_singleton_and_break_even(
    sweep: &[PatchCountCaseReport],
) -> SingletonAndBreakEvenSummary {
    let singleton = sweep.iter().find(|c| c.patches_per_landing == 1);
    let (
        pp_s,
        cs_s,
        overhead_bytes,
        overhead_pct,
        sign_overhead_us,
        verify_overhead_us,
    ) = if let Some(s) = singleton {
        let pp = s.post_compact_per_patch_bytes / s.landings.max(1) as u64;
        let cs = s.post_compact_change_set_bytes / s.landings.max(1) as u64;
        let diff = cs as i64 - pp as i64;
        let pct = if pp > 0 {
            (diff as f64 / pp as f64) * 100.0
        } else {
            0.0
        };
        (
            pp,
            cs,
            diff,
            pct,
            s.change_set_sign_per_landing_us - s.per_patch_sign_per_landing_us,
            (s.change_set_cold_verify_us - s.per_patch_cold_verify_us) / s.landings.max(1) as f64,
        )
    } else {
        (0, 0, 0, 0.0, 0.0, 0.0)
    };

    let measured_break_even = sweep
        .iter()
        .filter(|c| c.post_compact_change_set_bytes < c.post_compact_per_patch_bytes)
        .map(|c| c.patches_per_landing)
        .min();

    let (e_bytes, m_bytes, p_bytes) = if let Some(k10) = sweep
        .iter()
        .find(|c| c.patches_per_landing == 10)
        .or_else(|| sweep.last())
    {
        (
            k10.cs_envelope_bytes_per_change_set,
            k10.cs_member_bytes_per_patch_excluding_envelope,
            k10.per_patch_bytes_per_logical_change / k10.patches_per_landing as f64,
        )
    } else {
        (5_100.0, 200.0, 4_800.0)
    };

    let denom = (p_bytes - m_bytes).max(1.0);
    let break_even_exact = e_bytes / denom;

    let singleton_penalty = (overhead_bytes.max(0)) as f64;
    let savings_k2 = 2.0f64.mul_add(p_bytes, -2.0f64.mul_add(m_bytes, e_bytes)).max(1.0);
    let savings_k5 = 5.0f64.mul_add(p_bytes, -5.0f64.mul_add(m_bytes, e_bytes)).max(1.0);
    let share_k2 = singleton_penalty / (singleton_penalty + savings_k2);
    let share_k5 = singleton_penalty / (singleton_penalty + savings_k5);

    SingletonAndBreakEvenSummary {
        measurement_kind: "measured_with_modeled_break_even_curve",
        singleton_per_patch_post_compact_bytes: pp_s,
        singleton_change_set_post_compact_bytes: cs_s,
        singleton_overhead_bytes: overhead_bytes,
        singleton_overhead_percent: overhead_pct,
        singleton_signing_overhead_us: sign_overhead_us,
        singleton_cold_verify_overhead_us: verify_overhead_us,
        measured_break_even_patches_per_landing: measured_break_even,
        modeled_break_even_formula: "k* = E_envelope / (B_per_patch - B_member_excluding_envelope)",
        modeled_break_even_patches_exact: break_even_exact,
        modeled_break_even_multi_patch_share_at_k2: share_k2,
        modeled_break_even_multi_patch_share_at_k5: share_k5,
    }
}

fn build_modeled_encoding_sensitivity(
    sweep: &[PatchCountCaseReport],
) -> Vec<ModeledEncodingSensitivityRow> {
    let base_k10 = sweep
        .iter()
        .find(|c| c.patches_per_landing == 10)
        .or_else(|| sweep.last());
    let base_k1 = sweep.iter().find(|c| c.patches_per_landing == 1);
    let (base_env, base_mem, base_pp_per_patch, base_singleton_overhead) = match (base_k10, base_k1) {
        (Some(k10), Some(k1)) => {
            let pp1 = (k1.post_compact_per_patch_bytes / k1.landings.max(1) as u64) as i64;
            let cs1 = (k1.post_compact_change_set_bytes / k1.landings.max(1) as u64) as i64;
            (
                k10.cs_envelope_bytes_per_change_set.round() as i64,
                k10.cs_member_bytes_per_patch_excluding_envelope.round() as i64,
                k10.per_patch_bytes_per_logical_change / k10.patches_per_landing as f64,
                cs1 - pp1,
            )
        }
        _ => (5_050, 220, 4_850.0, 420),
    };

    let scenarios: [(&'static str, i64, i64); 5] = [
        ("#387 spec-v1 KETL2 raw-sig baseline (JCS+zstd, RFC 9162 SHA-512 Merkle)", 0, 0),
        ("Uncompacted Base64 JSONL signature retention (+1,545 B/sig)", 1_545, 0),
        ("Binary CBOR header+member codec (-128 B envelope, -48 B/member)", -128, -48),
        ("Flat SHA-512 member digest list in header (+64 B/member)", 0, 64),
        ("Independent ML-DSA-87 co-signature in KETL2 (+4,627 B raw + ~180 B payload)", 4_807, 0),
    ];

    scenarios
        .into_iter()
        .map(|(name, d_env, d_mem)| {
            let env_10 = (base_env + d_env).max(1);
            let mem_10 = (base_mem + d_mem).max(1);
            let singleton_oh = base_singleton_overhead + d_env + d_mem;
            let pp5 = 5.0 * base_pp_per_patch;
            let cs5 = 5.0f64.mul_add(mem_10 as f64, env_10 as f64);
            let pp10 = 10.0 * base_pp_per_patch;
            let cs10 = 10.0f64.mul_add(mem_10 as f64, env_10 as f64);
            let denom = (base_pp_per_patch - mem_10 as f64).max(1.0);
            ModeledEncodingSensitivityRow {
                measurement_kind: "modeled",
                scenario: name,
                extra_envelope_bytes: d_env,
                extra_member_bytes_per_patch: d_mem,
                modeled_singleton_overhead_bytes: singleton_oh,
                modeled_envelope_bytes_at_k10: env_10,
                modeled_member_bytes_at_k10: mem_10,
                modeled_savings_percent_at_k5: ((pp5 - cs5) / pp5) * 100.0,
                modeled_savings_percent_at_k10: ((pp10 - cs10) / pp10) * 100.0,
                modeled_break_even_k: env_10 as f64 / denom,
            }
        })
        .collect()
}

pub(super) fn run(report: &mut Report<'_>) -> Result<()> {
    let assumptions = EncodingAssumptions::spec_v1_aligned();
    let patch_counts = if report.options.patch_counts.is_empty() {
        vec![1, 5, 10, 20, 100]
    } else {
        report.options.patch_counts.clone()
    };
    let landings_per_case = report
        .options
        .landings
        .unwrap_or(if report.options.ci_fixture { 1 } else { 5 });
    let workflow_rounds = report
        .options
        .workflow_rounds
        .unwrap_or(if report.options.ci_fixture { 1 } else { 3 });

    let sweep = run_patch_count_sweep(&patch_counts, landings_per_case, &assumptions)?;
    let singleton_and_break_even = compute_singleton_and_break_even(&sweep);
    let modeled_encoding_sensitivity = build_modeled_encoding_sensitivity(&sweep);
    let workflows = run_agent_workflows(workflow_rounds, &assumptions)?;

    let (execution_modes, cross_mode_source_parity_ok) = if report.options.skip_modes {
        (Vec::new(), true)
    } else {
        run_execution_mode_comparison()?
    };

    let opt_in_dogfooding = match report.options.dogfood_store.as_deref() {
        Some(path) => Some(analyze_opt_in_dogfood_store(path)?),
        None => None,
    };

    let mut correctness_failures = Vec::new();
    for case in &sweep {
        if !case.identical_output_ok {
            correctness_failures.push(format!(
                "k={}: identical_output_ok is false",
                case.patches_per_landing
            ));
        }
        if !case.full_historical_verification_ok {
            correctness_failures.push(format!(
                "k={}: full_historical_verification_ok is false",
                case.patches_per_landing
            ));
        }
        if !case.revert_and_excision.selective_revert_ok {
            correctness_failures.push(format!(
                "k={}: selective_revert_ok is false",
                case.patches_per_landing
            ));
        }
        if !case.revert_and_excision.actor_excision_ok {
            correctness_failures.push(format!(
                "k={}: actor_excision_ok is false",
                case.patches_per_landing
            ));
        }
        if !case.revert_and_excision.tamper_fail_closed_ok {
            correctness_failures.push(format!(
                "k={}: tamper_fail_closed_ok is false",
                case.patches_per_landing
            ));
        }
        if !case.revert_and_excision.spec_v1_vectors_aligned_ok {
            correctness_failures.push(format!(
                "k={}: spec_v1_vectors_aligned_ok is false",
                case.patches_per_landing
            ));
        }
    }
    for wf in &workflows {
        if wf.verification_failures > 0 {
            correctness_failures.push(format!(
                "workflow {}: {} verification failure(s)",
                wf.workflow_slug, wf.verification_failures
            ));
        }
        if !wf.identical_output_ok || !wf.full_historical_verification_ok || !wf.fsck_ok {
            correctness_failures.push(format!(
                "workflow {}: correctness/fsck gate failed",
                wf.workflow_slug
            ));
        }
        if !wf.cross_author_batching_prevented {
            correctness_failures.push(format!(
                "workflow {}: cross-author batching violation",
                wf.workflow_slug
            ));
        }
    }
    for mode in &execution_modes {
        if !mode.daemon_artifacts_absent_ok || !mode.fsck_ok || !mode.projected_source_parity_ok {
            correctness_failures.push(format!(
                "mode {}: parity/fsck/daemon isolation check failed",
                mode.mode
            ));
        }
    }
    if !cross_mode_source_parity_ok {
        correctness_failures.push("cross-mode projected source parity failed".into());
    }

    let all_correctness_gates_passed = correctness_failures.is_empty();

    for case in &sweep {
        report.row(
            Suite::ChangeSetSigning,
            "Change-set signing sweep (per-patch vs change-set)",
            case.patches_per_landing,
            "ket-change-set",
            serde_json::to_value(case)?,
        );
    }
    for wf in &workflows {
        report.row(
            Suite::ChangeSetSigning,
            "Agent workflow comparison",
            wf.total_patches,
            wf.workflow_slug,
            serde_json::to_value(wf)?,
        );
    }
    for mode in &execution_modes {
        report.row(
            Suite::ChangeSetSigning,
            "Execution mode & #402 reuse isolation",
            mode.modules_modified,
            mode.mode,
            serde_json::to_value(mode)?,
        );
    }

    let details = ChangeSetBenchReport {
        schema_version: 1,
        issue: "salaryman-inc/ket#388",
        encoding_assumptions: assumptions,
        patch_count_sweep: sweep,
        singleton_and_break_even,
        modeled_encoding_sensitivity,
        workflows,
        execution_modes,
        cross_mode_source_parity_ok,
        opt_in_dogfooding,
        all_correctness_gates_passed,
        correctness_failures: correctness_failures.clone(),
    };
    report.change_set_details = Some(serde_json::to_value(&details)?);

    if report.options.check_regressions && !all_correctness_gates_passed {
        return Err(format!(
            "Change-set signing benchmark correctness checks failed: {}",
            correctness_failures.join("; ")
        )
        .into());
    }

    if let Some(details_val) = report.change_set_details.as_ref() {
        let _ = details_val.get("schema_version").and_then(Value::as_u64);
    }
    Ok(())
}
