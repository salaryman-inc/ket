//! Suite Projection: Reproducible nightly/manual benchmark guarding targeted Rust and
//! TypeScript projection performance across multiple graph sizes, bind, patch, targeted
//! versus full projection, removal, restoration, and representative cross-file changes
//! (Issue #334).

use super::scale::rss;
use super::{micros, Report, Result, Suite};
use ket_core::{apply_patch_set, Assumption, CausalPatch, GraphOp, ProjectedModule, SemanticGraph};
use ket_lang::{
    LanguageAdapter, LanguageBindRequest, RustLanguageAdapter, TypeScriptLanguageAdapter,
};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

const PROBE_SYMBOL: &str = "ket_bench_probe_334";
const CROSS_DEP_PROBE_SYMBOL: &str = "ket_bench_cross_dep_334";
const BASELINE_RATIO_FLOOR_PCT: f64 = 0.5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lang {
    Rust,
    TypeScript,
}

impl Lang {
    const fn system_name(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::TypeScript => "ts",
        }
    }

    const fn adapter(self) -> &'static dyn LanguageAdapter {
        match self {
            Self::Rust => &RustLanguageAdapter,
            Self::TypeScript => &TypeScriptLanguageAdapter,
        }
    }

    const fn probe_code(self) -> &'static str {
        match self {
            Self::Rust => "pub fn ket_bench_probe_334() -> i32 { 42 }",
            Self::TypeScript => "export function ket_bench_probe_334(): number { return 42; }",
        }
    }

    const fn cross_dep_probe_code(self) -> &'static str {
        match self {
            Self::Rust => "pub fn ket_bench_cross_dep_334(x: i64) -> i64 {\n    extra_bonus(x) + 1\n}",
            Self::TypeScript => {
                "export function ket_bench_cross_dep_334(x: number): number {\n  return extra_bonus(x) + 1;\n}"
            }
        }
    }

    const fn file_ext(self) -> &'static str {
        match self {
            Self::Rust => "rs",
            Self::TypeScript => "ts",
        }
    }
}

#[derive(Debug, Default)]
struct TimingStats {
    p50: f64,
    p95: f64,
    p99: f64,
    max: f64,
}

fn insert_timing_stats(map: &mut Map<String, Value>, prefix: &str, stats: &TimingStats) {
    map.insert(format!("{prefix}_p50_us"), json!(stats.p50));
    map.insert(format!("{prefix}_p95_us"), json!(stats.p95));
    map.insert(format!("{prefix}_p99_us"), json!(stats.p99));
    map.insert(format!("{prefix}_max_us"), json!(stats.max));
}

fn summarize_us(mut values: Vec<f64>) -> TimingStats {
    if values.is_empty() {
        return TimingStats::default();
    }
    values.sort_by(f64::total_cmp);
    let len = values.len();
    let p50 = if len.is_multiple_of(2) {
        f64::midpoint(values[len / 2 - 1], values[len / 2])
    } else {
        values[len / 2]
    };
    let nearest = |p: usize| values[(len * p).div_ceil(100).saturating_sub(1).min(len - 1)];
    TimingStats {
        p50,
        p95: nearest(95),
        p99: nearest(99),
        max: values[len - 1],
    }
}

fn safe_ratio(num: f64, den: f64) -> f64 {
    if den > 0.0 {
        num / den
    } else {
        0.0
    }
}

fn safe_pct(part: f64, whole: f64) -> f64 {
    if whole > 0.0 {
        (part / whole) * 100.0
    } else {
        0.0
    }
}

fn make_patch(
    id: &str,
    author: &str,
    assumes: Vec<Assumption>,
    mutates: Vec<GraphOp>,
) -> CausalPatch {
    CausalPatch {
        metadata: BTreeMap::new(),
        id: id.to_string(),
        author: author.to_string(),
        intent: id.to_string(),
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
        co_signed: false,
        authorization: None,
    }
}

fn to_code_map(projected: &[ProjectedModule]) -> BTreeMap<String, String> {
    projected
        .iter()
        .map(|m| (m.module_name.clone(), m.code.clone()))
        .collect()
}

fn count_untouched_diffs(
    orig: &BTreeMap<String, String>,
    current: &[ProjectedModule],
    affected: &BTreeSet<String>,
) -> u64 {
    let mut diffs = 0u64;
    let cur_map = to_code_map(current);
    for (module, orig_code) in orig {
        if affected.contains(module) {
            continue;
        }
        if cur_map.get(module) != Some(orig_code) {
            diffs += 1;
        }
    }
    for module in cur_map.keys() {
        if !affected.contains(module) && !orig.contains_key(module) {
            diffs += 1;
        }
    }
    diffs
}

fn check_targeted_full_parity(
    targeted: &[ProjectedModule],
    full: &[ProjectedModule],
    affected: &BTreeSet<String>,
) -> bool {
    let targeted_map = to_code_map(targeted);
    let full_map = to_code_map(full);
    if targeted_map.len() != affected.len() {
        return false;
    }
    for module in affected {
        let Some(t_code) = targeted_map.get(module) else {
            return false;
        };
        let Some(f_code) = full_map.get(module) else {
            return false;
        };
        if t_code != f_code {
            return false;
        }
    }
    true
}

fn is_exact_addition(orig_code: &str, new_code: &str, probe_code: &str) -> bool {
    new_code.split_once(probe_code).is_some_and(|(before, after)| {
        let trimmed_before = before.trim_end_matches(['\n', '\r']);
        let trimmed_orig = orig_code.trim_end_matches(['\n', '\r']);
        if trimmed_before == trimmed_orig && after.trim().is_empty() && before.starts_with(orig_code)
        {
            return true;
        }
        let after_trimmed = after.trim_start_matches(['\n', '\r']);
        if after_trimmed.is_empty() {
            return false;
        }
        let stitched = format!("{trimmed_before}\n{after_trimmed}");
        let orig_norm = orig_code.replace("\r\n", "\n");
        let stitched_norm = stitched.replace("\r\n", "\n");
        stitched_norm == orig_norm
            || (before.ends_with('\n') && format!("{before}{after_trimmed}") == orig_code)
    })
}

fn payload_fn_count(payload_idx: usize, payload_total: usize, ci_fixture: bool) -> usize {
    if ci_fixture {
        return match payload_idx % 3 {
            0 => 3,
            1 => 8,
            _ => 18,
        };
    }
    if payload_total <= 1 {
        return 24;
    }
    let ratio = payload_idx as f64 / (payload_total - 1) as f64;
    let target_bytes = if ratio < 0.25 {
        (ratio / 0.25).mul_add(1_900.0, 1_500.0)
    } else if ratio < 0.50 {
        ((ratio - 0.25) / 0.25).mul_add(3_600.0, 3_400.0)
    } else if ratio < 0.75 {
        ((ratio - 0.50) / 0.25).mul_add(7_000.0, 7_000.0)
    } else {
        ((ratio - 0.75) / 0.25).mul_add(24_000.0, 14_000.0)
    };
    ((target_bytes / 185.0).round() as usize).clamp(6, 210)
}

fn generate_rust_payload(mod_idx: usize, fn_count: usize, use_crlf: bool) -> String {
    let eol = if use_crlf { "\r\n" } else { "\n" };
    let mut s = String::with_capacity(fn_count * 192 + 256);
    let _ = write!(
        s,
        "// Synthetic Rust module m_{mod_idx:04} header{eol}//! Preserved module doc for m_{mod_idx:04}{eol}{eol}"
    );
    let _ = write!(
        s,
        "pub const SEED_{mod_idx:04}: i64 = {};{eol}{eol}",
        (mod_idx as i64) * 17 + 3
    );
    let _ = write!(
        s,
        "#[derive(Debug, Clone, Copy)]{eol}pub struct State_{mod_idx:04} {{{eol}    pub value: i64, // inline field comment{eol}}}{eol}{eol}"
    );
    for f in 0..fn_count {
        let _ = write!(
            s,
            "/// Computes step {f} in module m_{mod_idx:04}.{eol}pub fn compute_{mod_idx:04}_{f:03}(input: i64) -> i64 {{{eol}    let base = input + SEED_{mod_idx:04} + {};{eol}    /* inline block comment {f} */{eol}    (base * 3) - {}{eol}}}{eol}{eol}",
            f + 1,
            (f % 7) + 1
        );
    }
    s.push_str("/* trailing EOF comment */");
    s.push_str(eol);
    s
}

fn generate_ts_payload(mod_idx: usize, fn_count: usize, use_crlf: bool) -> String {
    let eol = if use_crlf { "\r\n" } else { "\n" };
    let mut s = String::with_capacity(fn_count * 192 + 256);
    let _ = write!(
        s,
        "/* Synthetic TypeScript module m_{mod_idx:04} header */{eol}{eol}"
    );
    let _ = write!(
        s,
        "export const SEED_{mod_idx:04} = {};{eol}{eol}",
        (mod_idx as i64) * 17 + 3
    );
    let _ = write!(
        s,
        "export interface State_{mod_idx:04} {{{eol}  value: number; // inline field comment{eol}}}{eol}{eol}"
    );
    for f in 0..fn_count {
        let _ = write!(
            s,
            "/** Computes step {f} in module m_{mod_idx:04}. */{eol}export function compute_{mod_idx:04}_{f:03}(input: number): number {{{eol}  const base = input + SEED_{mod_idx:04} + {};{eol}  /* inline block comment {f} */{eol}  return (base * 3) - {};{eol}}}{eol}{eol}",
            f + 1,
            (f % 7) + 1
        );
    }
    s.push_str("/* trailing EOF comment */");
    s.push_str(eol);
    s
}

fn write_synthetic_corpus(
    lang: Lang,
    module_count: usize,
    ci_fixture: bool,
) -> Result<(tempfile::TempDir, PathBuf)> {
    let dir = tempfile::tempdir()?;
    let module_count = module_count.max(6);
    let ingest_root = match lang {
        Lang::Rust => {
            let src = dir.path().join("src");
            fs::create_dir_all(&src)?;
            src
        }
        Lang::TypeScript => dir.path().to_path_buf(),
    };

    match lang {
        Lang::Rust => {
            fs::write(
                ingest_root.join("m_0000.rs"),
                "// Provider module header\r\n\r\npub const PROVIDER_BASE: i64 = 11;\r\n\r\n/// Shared calculation helper\r\npub fn shared_calc(x: i64) -> i64 {\r\n    x + PROVIDER_BASE\r\n}\r\n\r\n/// Shared scale helper\r\npub fn shared_scale(x: i64) -> i64 {\r\n    x * 4\r\n}\r\n\r\n/// Movable cross-file helper\r\npub fn movable_helper(x: i64) -> i64 {\r\n    x + 7\r\n}\r\n",
            )?;
            fs::write(
                ingest_root.join("m_0001.rs"),
                "// Consumer A header\n#![allow(dead_code)]\n//! Consumer A module docs\n\nuse crate::m_0000::{\n    shared_calc as aliased_calc,\n    shared_scale,\n    movable_helper,\n};\n\n/// First consumer entry\npub fn run_calc(x: i64) -> i64 {\n    aliased_calc(x) + shared_scale(x)\n}\n\n/// Second consumer entry\npub fn run_movable(x: i64) -> i64 {\n    movable_helper(x)\n}\n",
            )?;
            fs::write(
                ingest_root.join("m_0002.rs"),
                "// Extra provider header\n\npub fn extra_bonus(x: i64) -> i64 {\n    x + 25\n}\n",
            )?;
            fs::write(
                ingest_root.join("m_0003.rs"),
                "// Consumer B header\n\nuse crate::m_0000::shared_calc;\n\npub fn run_qualified(x: i64) -> i64 {\n    shared_calc(x) + crate::m_0000::shared_scale(x)\n}\n",
            )?;
        }
        Lang::TypeScript => {
            fs::write(
                ingest_root.join("m_0000.ts"),
                "/* Provider module header */\r\n\r\nexport const PROVIDER_BASE = 11;\r\n\r\n/** Shared calculation helper */\r\nexport function shared_calc(x: number): number {\r\n  return x + PROVIDER_BASE;\r\n}\r\n\r\n/** Shared scale helper */\r\nexport function shared_scale(x: number): number {\r\n  return x * 4;\r\n}\r\n\r\n/** Movable cross-file helper */\r\nexport function movable_helper(x: number): number {\r\n  return x + 7;\r\n}\r\n",
            )?;
            fs::write(
                ingest_root.join("m_0001.ts"),
                "/* Consumer A header */\n\"use client\";\n\nimport {\n  shared_calc as aliased_calc,\n  shared_scale,\n  movable_helper,\n} from './m_0000.ts';\n\n/** First consumer entry */\nexport function run_calc(x: number): number {\n  return aliased_calc(x) + shared_scale(x);\n}\n\n/** Second consumer entry */\nexport function run_movable(x: number): number {\n  return movable_helper(x);\n}\n",
            )?;
            fs::write(
                ingest_root.join("m_0002.ts"),
                "/* Extra provider header */\n\nexport function extra_bonus(x: number): number {\n  return x + 25;\n}\n",
            )?;
            fs::write(
                ingest_root.join("m_0003.ts"),
                "/* Consumer B header */\n\nimport {\n  shared_calc,\n  shared_scale,\n} from './m_0000.ts';\n\nexport function run_qualified(x: number): number {\n  return shared_calc(x) + shared_scale(x);\n}\n",
            )?;
        }
    }

    let payload_total = module_count - 4;
    for payload_idx in 0..payload_total {
        let mod_idx = payload_idx + 4;
        let fn_count = payload_fn_count(payload_idx, payload_total, ci_fixture);
        let use_crlf = payload_idx.is_multiple_of(10);
        let content = match lang {
            Lang::Rust => generate_rust_payload(mod_idx, fn_count, use_crlf),
            Lang::TypeScript => generate_ts_payload(mod_idx, fn_count, use_crlf),
        };
        let filename = format!("m_{mod_idx:04}.{}", lang.file_ext());
        fs::write(ingest_root.join(filename), content)?;
    }

    Ok((dir, ingest_root))
}

fn select_bucket_indices(len: usize) -> Vec<usize> {
    if len == 0 {
        return vec![];
    }
    if len < 4 {
        return (0..len).collect();
    }
    let mut idxs = vec![1, len / 2, len - 2];
    idxs.sort_unstable();
    idxs.dedup();
    idxs
}

#[derive(Default)]
struct AdditionMeasurements {
    bind_us: Vec<f64>,
    patch_us: Vec<f64>,
    targeted_us: Vec<f64>,
    full_us: Vec<f64>,
    remove_patch_us: Vec<f64>,
    remove_targeted_us: Vec<f64>,
    remove_full_us: Vec<f64>,
    byte_parity_failures: u64,
    exact_addition_failures: u64,
    untouched_module_diffs: u64,
    restoration_failures: u64,
}

impl AdditionMeasurements {
    fn extend_from(&mut self, other: &Self) {
        self.bind_us.extend_from_slice(&other.bind_us);
        self.patch_us.extend_from_slice(&other.patch_us);
        self.targeted_us.extend_from_slice(&other.targeted_us);
        self.full_us.extend_from_slice(&other.full_us);
        self.remove_patch_us
            .extend_from_slice(&other.remove_patch_us);
        self.remove_targeted_us
            .extend_from_slice(&other.remove_targeted_us);
        self.remove_full_us.extend_from_slice(&other.remove_full_us);
        self.byte_parity_failures += other.byte_parity_failures;
        self.exact_addition_failures += other.exact_addition_failures;
        self.untouched_module_diffs += other.untouched_module_diffs;
        self.restoration_failures += other.restoration_failures;
    }

    fn to_metrics_json(
        &self,
        corpus_kind: &str,
        corpus_label: &str,
        graph_nodes: usize,
        modules: usize,
        peak_rss: u64,
    ) -> Value {
        let bind = summarize_us(self.bind_us.clone());
        let patch = summarize_us(self.patch_us.clone());
        let targeted = summarize_us(self.targeted_us.clone());
        let full = summarize_us(self.full_us.clone());
        let rm_patch = summarize_us(self.remove_patch_us.clone());
        let rm_targeted = summarize_us(self.remove_targeted_us.clone());
        let rm_full = summarize_us(self.remove_full_us.clone());
        let all_checks_passed = self.byte_parity_failures == 0
            && self.exact_addition_failures == 0
            && self.untouched_module_diffs == 0
            && self.restoration_failures == 0;

        let mut map = Map::new();
        map.insert("corpus_kind".into(), json!(corpus_kind));
        map.insert("corpus_label".into(), json!(corpus_label));
        map.insert("graph_nodes".into(), json!(graph_nodes));
        map.insert("modules".into(), json!(modules));
        map.insert("affected_modules".into(), json!(1));
        map.insert("trials".into(), json!(self.targeted_us.len()));
        insert_timing_stats(&mut map, "bind", &bind);
        insert_timing_stats(&mut map, "patch", &patch);
        insert_timing_stats(&mut map, "targeted", &targeted);
        insert_timing_stats(&mut map, "full", &full);
        insert_timing_stats(&mut map, "remove_patch", &rm_patch);
        insert_timing_stats(&mut map, "remove_targeted", &rm_targeted);
        insert_timing_stats(&mut map, "remove_full", &rm_full);
        map.insert(
            "targeted_vs_full_speedup".into(),
            json!(safe_ratio(full.p50, targeted.p50)),
        );
        map.insert(
            "targeted_pct_of_full".into(),
            json!(safe_pct(targeted.p50, full.p50)),
        );
        map.insert(
            "targeted_p99_pct_of_full".into(),
            json!(safe_pct(targeted.p99, full.p50)),
        );
        map.insert(
            "remove_vs_full_speedup".into(),
            json!(safe_ratio(rm_full.p50, rm_targeted.p50)),
        );
        map.insert(
            "remove_pct_of_full".into(),
            json!(safe_pct(rm_targeted.p50, rm_full.p50)),
        );
        map.insert(
            "bind_pct_of_full".into(),
            json!(safe_pct(bind.p50, full.p50)),
        );
        map.insert(
            "patch_pct_of_full".into(),
            json!(safe_pct(patch.p50, full.p50)),
        );
        map.insert(
            "byte_parity_failures".into(),
            json!(self.byte_parity_failures),
        );
        map.insert(
            "exact_addition_failures".into(),
            json!(self.exact_addition_failures),
        );
        map.insert(
            "untouched_module_diffs".into(),
            json!(self.untouched_module_diffs),
        );
        map.insert(
            "restoration_failures".into(),
            json!(self.restoration_failures),
        );
        map.insert("all_checks_passed".into(), json!(all_checks_passed));
        map.insert("peak_rss_bytes".into(), json!(peak_rss));
        Value::Object(map)
    }
}

fn measure_single_module_add_remove(
    lang: Lang,
    graph: &SemanticGraph,
    orig_sorted: &[ProjectedModule],
    orig_map: &BTreeMap<String, String>,
    samples: usize,
    exclude_modules: &BTreeSet<String>,
) -> Result<AdditionMeasurements> {
    let adapter = lang.adapter();
    let probe_code = lang.probe_code();
    let candidates: Vec<&ProjectedModule> = orig_sorted
        .iter()
        .filter(|m| !exclude_modules.contains(&m.module_name))
        .collect();
    let pool = if candidates.len() >= 4 {
        candidates
    } else {
        orig_sorted.iter().collect()
    };
    let bucket_indices = select_bucket_indices(pool.len());

    let mut m = AdditionMeasurements::default();
    for _ in 0..samples {
        for &idx in &bucket_indices {
            let target_mod = pool[idx];
            let module = target_mod.module_name.clone();
            let wanted = BTreeSet::from([module.clone()]);

            let t0 = Instant::now();
            let bound = adapter.bind_edit(
                graph,
                &LanguageBindRequest {
                    module: module.clone(),
                    target_node_id: None,
                    code: probe_code.to_string(),
                    behavior_tags: vec![],
                },
            )?;
            m.bind_us.push(micros(t0));

            let t1 = Instant::now();
            let added = apply_patch_set(
                graph,
                &[make_patch("probe_add", "bench", bound.assumes, bound.ops)],
            )
            .graph;
            m.patch_us.push(micros(t1));

            let t2 = Instant::now();
            let targeted = adapter.project_modules(&added, &wanted)?;
            m.targeted_us.push(micros(t2));

            let t3 = Instant::now();
            let full = adapter.project(&added)?;
            m.full_us.push(micros(t3));

            if !check_targeted_full_parity(&targeted, &full, &wanted) {
                m.byte_parity_failures += 1;
            }
            if targeted
                .first()
                .is_none_or(|p| !is_exact_addition(&target_mod.code, &p.code, probe_code))
            {
                m.exact_addition_failures += 1;
            }
            m.untouched_module_diffs += count_untouched_diffs(orig_map, &full, &wanted);

            let node_id = added
                .find_by_module_and_name(&module, PROBE_SYMBOL)
                .ok_or_else(|| format!("missing probe node in module {module}"))?
                .id
                .clone();

            let t4 = Instant::now();
            let removed = apply_patch_set(
                &added,
                &[make_patch(
                    "probe_remove",
                    "bench",
                    vec![],
                    vec![GraphOp::RemoveNode { node_id }],
                )],
            )
            .graph;
            m.remove_patch_us.push(micros(t4));

            let t5 = Instant::now();
            let rm_targeted = adapter.project_modules(&removed, &wanted)?;
            m.remove_targeted_us.push(micros(t5));

            let t6 = Instant::now();
            let rm_full = adapter.project(&removed)?;
            m.remove_full_us.push(micros(t6));

            if !check_targeted_full_parity(&rm_targeted, &rm_full, &wanted) {
                m.byte_parity_failures += 1;
            }
            if rm_targeted
                .first()
                .is_none_or(|p| p.code != target_mod.code)
            {
                m.restoration_failures += 1;
            }
            m.untouched_module_diffs += count_untouched_diffs(orig_map, &rm_full, &wanted);
        }
    }
    Ok(m)
}

fn measure_cross_file_rename(
    lang: Lang,
    graph: &SemanticGraph,
    orig_map: &BTreeMap<String, String>,
    samples: usize,
    provider_module: &str,
    symbol_name: &str,
    affected: &BTreeSet<String>,
) -> Result<Value> {
    let adapter = lang.adapter();
    let target_node_id = graph
        .find_by_module_and_name(provider_module, symbol_name)
        .ok_or_else(|| format!("missing {provider_module}::{symbol_name}"))?
        .id
        .clone();
    let renamed_name = format!("{symbol_name}_renamed_334");

    let mut patch_us = Vec::with_capacity(samples);
    let mut targeted_us = Vec::with_capacity(samples);
    let mut full_us = Vec::with_capacity(samples);
    let mut restore_patch_us = Vec::with_capacity(samples);
    let mut restore_targeted_us = Vec::with_capacity(samples);
    let mut byte_parity_failures = 0u64;
    let mut untouched_module_diffs = 0u64;
    let mut restoration_failures = 0u64;

    for _ in 0..samples {
        let t0 = Instant::now();
        let renamed = apply_patch_set(
            graph,
            &[make_patch(
                "cross_rename",
                "bench",
                vec![],
                vec![GraphOp::RenameSymbol {
                    node_id: target_node_id.clone(),
                    new_name: renamed_name.clone(),
                }],
            )],
        )
        .graph;
        patch_us.push(micros(t0));

        let t1 = Instant::now();
        let targeted = adapter.project_modules(&renamed, affected)?;
        targeted_us.push(micros(t1));

        let t2 = Instant::now();
        let full = adapter.project(&renamed)?;
        full_us.push(micros(t2));

        if !check_targeted_full_parity(&targeted, &full, affected) {
            byte_parity_failures += 1;
        }
        let targeted_map = to_code_map(&targeted);
        for module in affected {
            if !targeted_map
                .get(module)
                .is_some_and(|code| code.contains(&renamed_name))
            {
                byte_parity_failures += 1;
            }
        }
        untouched_module_diffs += count_untouched_diffs(orig_map, &full, affected);

        let t3 = Instant::now();
        let restored = apply_patch_set(
            &renamed,
            &[make_patch(
                "cross_rename_restore",
                "bench",
                vec![],
                vec![GraphOp::RenameSymbol {
                    node_id: target_node_id.clone(),
                    new_name: symbol_name.to_string(),
                }],
            )],
        )
        .graph;
        restore_patch_us.push(micros(t3));

        let t4 = Instant::now();
        let restored_targeted = adapter.project_modules(&restored, affected)?;
        restore_targeted_us.push(micros(t4));

        let restored_map = to_code_map(&restored_targeted);
        for module in affected {
            if restored_map.get(module) != orig_map.get(module) {
                restoration_failures += 1;
            }
        }
    }

    let patch = summarize_us(patch_us);
    let targeted = summarize_us(targeted_us);
    let full = summarize_us(full_us);
    let restore_patch = summarize_us(restore_patch_us);
    let restore_targeted = summarize_us(restore_targeted_us);
    let all_checks_passed =
        byte_parity_failures == 0 && untouched_module_diffs == 0 && restoration_failures == 0;

    let mut map = Map::new();
    map.insert("corpus_kind".into(), json!("synthetic"));
    map.insert(
        "corpus_label".into(),
        json!(format!("synthetic-{}", orig_map.len())),
    );
    map.insert("graph_nodes".into(), json!(graph.nodes.len()));
    map.insert("modules".into(), json!(orig_map.len()));
    map.insert("affected_modules".into(), json!(affected.len()));
    map.insert("trials".into(), json!(samples));
    insert_timing_stats(&mut map, "patch", &patch);
    insert_timing_stats(&mut map, "targeted", &targeted);
    insert_timing_stats(&mut map, "full", &full);
    insert_timing_stats(&mut map, "restore_patch", &restore_patch);
    insert_timing_stats(&mut map, "restore_targeted", &restore_targeted);
    map.insert(
        "targeted_vs_full_speedup".into(),
        json!(safe_ratio(full.p50, targeted.p50)),
    );
    map.insert(
        "targeted_pct_of_full".into(),
        json!(safe_pct(targeted.p50, full.p50)),
    );
    map.insert(
        "targeted_p99_pct_of_full".into(),
        json!(safe_pct(targeted.p99, full.p50)),
    );
    map.insert(
        "patch_pct_of_full".into(),
        json!(safe_pct(patch.p50, full.p50)),
    );
    map.insert("byte_parity_failures".into(), json!(byte_parity_failures));
    map.insert(
        "untouched_module_diffs".into(),
        json!(untouched_module_diffs),
    );
    map.insert("restoration_failures".into(), json!(restoration_failures));
    map.insert("all_checks_passed".into(), json!(all_checks_passed));
    map.insert("peak_rss_bytes".into(), json!(rss().unwrap_or(0)));
    Ok(Value::Object(map))
}

fn measure_cross_file_dependency_edit(
    lang: Lang,
    graph: &SemanticGraph,
    orig_map: &BTreeMap<String, String>,
    samples: usize,
) -> Result<Value> {
    let adapter = lang.adapter();
    let consumer = "m_0001".to_string();
    let wanted = BTreeSet::from([consumer.clone()]);
    let expected_import_fragment = match lang {
        Lang::Rust => "use crate::m_0002::extra_bonus;",
        Lang::TypeScript => "extra_bonus",
    };

    let mut bind_us = Vec::with_capacity(samples);
    let mut patch_us = Vec::with_capacity(samples);
    let mut targeted_us = Vec::with_capacity(samples);
    let mut full_us = Vec::with_capacity(samples);
    let mut remove_patch_us = Vec::with_capacity(samples);
    let mut remove_targeted_us = Vec::with_capacity(samples);
    let mut byte_parity_failures = 0u64;
    let mut untouched_module_diffs = 0u64;
    let mut restoration_failures = 0u64;

    for _ in 0..samples {
        let t0 = Instant::now();
        let bound = adapter.bind_edit(
            graph,
            &LanguageBindRequest {
                module: consumer.clone(),
                target_node_id: None,
                code: lang.cross_dep_probe_code().to_string(),
                behavior_tags: vec![],
            },
        )?;
        bind_us.push(micros(t0));

        let t1 = Instant::now();
        let added = apply_patch_set(
            graph,
            &[make_patch("cross_dep_add", "bench", bound.assumes, bound.ops)],
        )
        .graph;
        patch_us.push(micros(t1));

        let t2 = Instant::now();
        let targeted = adapter.project_modules(&added, &wanted)?;
        targeted_us.push(micros(t2));

        let t3 = Instant::now();
        let full = adapter.project(&added)?;
        full_us.push(micros(t3));

        if !check_targeted_full_parity(&targeted, &full, &wanted) {
            byte_parity_failures += 1;
        }
        if targeted.first().is_none_or(|p| {
            !p.code.contains(expected_import_fragment)
                || !p.code.contains(CROSS_DEP_PROBE_SYMBOL)
                || !p.code.contains("m_0002")
        }) {
            byte_parity_failures += 1;
        }
        untouched_module_diffs += count_untouched_diffs(orig_map, &full, &wanted);

        let node_id = added
            .find_by_module_and_name(&consumer, CROSS_DEP_PROBE_SYMBOL)
            .ok_or("missing cross-dep probe node")?
            .id
            .clone();

        let t4 = Instant::now();
        let removed = apply_patch_set(
            &added,
            &[make_patch(
                "cross_dep_remove",
                "bench",
                vec![],
                vec![GraphOp::RemoveNode { node_id }],
            )],
        )
        .graph;
        remove_patch_us.push(micros(t4));

        let t5 = Instant::now();
        let restored = adapter.project_modules(&removed, &wanted)?;
        remove_targeted_us.push(micros(t5));

        if restored.first().map(|p| &p.code) != orig_map.get(&consumer) {
            restoration_failures += 1;
        }
    }

    let bind = summarize_us(bind_us);
    let patch = summarize_us(patch_us);
    let targeted = summarize_us(targeted_us);
    let full = summarize_us(full_us);
    let rm_patch = summarize_us(remove_patch_us);
    let rm_targeted = summarize_us(remove_targeted_us);
    let all_checks_passed =
        byte_parity_failures == 0 && untouched_module_diffs == 0 && restoration_failures == 0;

    let mut map = Map::new();
    map.insert("corpus_kind".into(), json!("synthetic"));
    map.insert(
        "corpus_label".into(),
        json!(format!("synthetic-{}", orig_map.len())),
    );
    map.insert("graph_nodes".into(), json!(graph.nodes.len()));
    map.insert("modules".into(), json!(orig_map.len()));
    map.insert("affected_modules".into(), json!(1));
    map.insert("trials".into(), json!(samples));
    insert_timing_stats(&mut map, "bind", &bind);
    insert_timing_stats(&mut map, "patch", &patch);
    insert_timing_stats(&mut map, "targeted", &targeted);
    insert_timing_stats(&mut map, "full", &full);
    insert_timing_stats(&mut map, "remove_patch", &rm_patch);
    insert_timing_stats(&mut map, "remove_targeted", &rm_targeted);
    map.insert(
        "targeted_vs_full_speedup".into(),
        json!(safe_ratio(full.p50, targeted.p50)),
    );
    map.insert(
        "targeted_pct_of_full".into(),
        json!(safe_pct(targeted.p50, full.p50)),
    );
    map.insert(
        "targeted_p99_pct_of_full".into(),
        json!(safe_pct(targeted.p99, full.p50)),
    );
    map.insert(
        "bind_pct_of_full".into(),
        json!(safe_pct(bind.p50, full.p50)),
    );
    map.insert(
        "patch_pct_of_full".into(),
        json!(safe_pct(patch.p50, full.p50)),
    );
    map.insert("byte_parity_failures".into(), json!(byte_parity_failures));
    map.insert(
        "untouched_module_diffs".into(),
        json!(untouched_module_diffs),
    );
    map.insert("restoration_failures".into(), json!(restoration_failures));
    map.insert("all_checks_passed".into(), json!(all_checks_passed));
    map.insert("peak_rss_bytes".into(), json!(rss().unwrap_or(0)));
    Ok(Value::Object(map))
}

fn measure_cross_file_move(
    lang: Lang,
    graph: &SemanticGraph,
    orig_map: &BTreeMap<String, String>,
    samples: usize,
) -> Result<Value> {
    let adapter = lang.adapter();
    let movable_id = graph
        .find_by_module_and_name("m_0000", "movable_helper")
        .ok_or("missing m_0000::movable_helper")?
        .id
        .clone();
    let affected = BTreeSet::from([
        "m_0000".to_string(),
        "m_0001".to_string(),
        "m_0002".to_string(),
    ]);
    let dst_file = format!("m_0002.{}", lang.file_ext());
    let src_file = format!("m_0000.{}", lang.file_ext());

    let mut patch_us = Vec::with_capacity(samples);
    let mut targeted_us = Vec::with_capacity(samples);
    let mut full_us = Vec::with_capacity(samples);
    let mut restore_patch_us = Vec::with_capacity(samples);
    let mut restore_targeted_us = Vec::with_capacity(samples);
    let mut byte_parity_failures = 0u64;
    let mut untouched_module_diffs = 0u64;
    let mut restoration_failures = 0u64;

    for _ in 0..samples {
        let t0 = Instant::now();
        let moved = apply_patch_set(
            graph,
            &[make_patch(
                "cross_move",
                "bench",
                vec![],
                vec![GraphOp::MoveNode {
                    node_id: movable_id.clone(),
                    target_module: "m_0002".to_string(),
                    target_file_path: Some(dst_file.clone()),
                }],
            )],
        )
        .graph;
        patch_us.push(micros(t0));

        let t1 = Instant::now();
        let targeted = adapter.project_modules(&moved, &affected)?;
        targeted_us.push(micros(t1));

        let t2 = Instant::now();
        let full = adapter.project(&moved)?;
        full_us.push(micros(t2));

        if !check_targeted_full_parity(&targeted, &full, &affected) {
            byte_parity_failures += 1;
        }
        let targeted_map = to_code_map(&targeted);
        let moved_out = targeted_map
            .get("m_0000")
            .is_some_and(|code| !code.contains("movable_helper"));
        let moved_in = targeted_map
            .get("m_0002")
            .is_some_and(|code| code.contains("movable_helper"));
        let consumer_updated = targeted_map
            .get("m_0001")
            .is_some_and(|code| code.contains("m_0002") && code.contains("movable_helper"));
        if !(moved_out && moved_in && consumer_updated) {
            byte_parity_failures += 1;
        }
        untouched_module_diffs += count_untouched_diffs(orig_map, &full, &affected);

        let t3 = Instant::now();
        let restored = apply_patch_set(
            &moved,
            &[make_patch(
                "cross_move_restore",
                "bench",
                vec![],
                vec![GraphOp::MoveNode {
                    node_id: movable_id.clone(),
                    target_module: "m_0000".to_string(),
                    target_file_path: Some(src_file.clone()),
                }],
            )],
        )
        .graph;
        restore_patch_us.push(micros(t3));

        let t4 = Instant::now();
        let restored_targeted = adapter.project_modules(&restored, &affected)?;
        restore_targeted_us.push(micros(t4));

        let restored_map = to_code_map(&restored_targeted);
        for module in &affected {
            if restored_map.get(module) != orig_map.get(module) {
                restoration_failures += 1;
            }
        }
    }

    let patch = summarize_us(patch_us);
    let targeted = summarize_us(targeted_us);
    let full = summarize_us(full_us);
    let restore_patch = summarize_us(restore_patch_us);
    let restore_targeted = summarize_us(restore_targeted_us);
    let all_checks_passed =
        byte_parity_failures == 0 && untouched_module_diffs == 0 && restoration_failures == 0;

    let mut map = Map::new();
    map.insert("corpus_kind".into(), json!("synthetic"));
    map.insert(
        "corpus_label".into(),
        json!(format!("synthetic-{}", orig_map.len())),
    );
    map.insert("graph_nodes".into(), json!(graph.nodes.len()));
    map.insert("modules".into(), json!(orig_map.len()));
    map.insert("affected_modules".into(), json!(affected.len()));
    map.insert("trials".into(), json!(samples));
    insert_timing_stats(&mut map, "patch", &patch);
    insert_timing_stats(&mut map, "targeted", &targeted);
    insert_timing_stats(&mut map, "full", &full);
    insert_timing_stats(&mut map, "restore_patch", &restore_patch);
    insert_timing_stats(&mut map, "restore_targeted", &restore_targeted);
    map.insert(
        "targeted_vs_full_speedup".into(),
        json!(safe_ratio(full.p50, targeted.p50)),
    );
    map.insert(
        "targeted_pct_of_full".into(),
        json!(safe_pct(targeted.p50, full.p50)),
    );
    map.insert(
        "targeted_p99_pct_of_full".into(),
        json!(safe_pct(targeted.p99, full.p50)),
    );
    map.insert(
        "patch_pct_of_full".into(),
        json!(safe_pct(patch.p50, full.p50)),
    );
    map.insert("byte_parity_failures".into(), json!(byte_parity_failures));
    map.insert(
        "untouched_module_diffs".into(),
        json!(untouched_module_diffs),
    );
    map.insert("restoration_failures".into(), json!(restoration_failures));
    map.insert("all_checks_passed".into(), json!(all_checks_passed));
    map.insert("peak_rss_bytes".into(), json!(rss().unwrap_or(0)));
    Ok(Value::Object(map))
}

fn parse_corpus_spec(spec: &str) -> Result<(Lang, PathBuf)> {
    let (lang_str, path_str) = spec
        .split_once('=')
        .ok_or_else(|| format!("Invalid --corpus entry `{spec}` (expected rs=<dir> or ts=<dir>)"))?;
    let lang = match lang_str.trim().to_ascii_lowercase().as_str() {
        "rs" | "rust" => Lang::Rust,
        "ts" | "typescript" => Lang::TypeScript,
        other => return Err(format!("Unsupported --corpus language `{other}` (expected rs or ts)").into()),
    };
    let path = fs::canonicalize(path_str.trim())
        .map_err(|e| format!("Cannot resolve corpus directory `{path_str}`: {e}"))?;
    if !path.is_dir() {
        return Err(format!("Corpus path `{path_str}` is not a directory").into());
    }
    Ok((lang, path))
}

fn corpus_label_from_path(path: &Path) -> String {
    path.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("sample")
        .to_string()
}

fn run_external_corpora(report: &mut Report<'_>, specs: &[String], samples: usize) -> Result<()> {
    let mut agg_by_lang: BTreeMap<&'static str, (AdditionMeasurements, Vec<String>, usize, usize)> =
        BTreeMap::new();
    for spec in specs {
        let (lang, path) = parse_corpus_spec(spec)?;
        let label = corpus_label_from_path(&path);
        let adapter = lang.adapter();
        let graph = adapter.ingest(&path)?.graph;
        let mut orig = adapter.project(&graph)?;
        let _ = graph.incoming_referrers("__ket_bench_warmup__");
        let orig_map = to_code_map(&orig);
        orig.sort_by_key(|m| m.code.len());

        let m = measure_single_module_add_remove(
            lang,
            &graph,
            &orig,
            &orig_map,
            samples,
            &BTreeSet::new(),
        )?;
        let peak_rss = rss().unwrap_or(0);
        let metrics = m.to_metrics_json(
            "external-sample",
            &label,
            graph.nodes.len(),
            orig_map.len(),
            peak_rss,
        );
        report.row(
            Suite::Projection,
            "Corpus single-module addition & removal",
            orig_map.len(),
            lang.system_name(),
            metrics,
        );

        let entry = agg_by_lang.entry(lang.system_name()).or_insert_with(|| {
            (
                AdditionMeasurements::default(),
                Vec::new(),
                0usize,
                0usize,
            )
        });
        entry.0.extend_from(&m);
        entry.1.push(label);
        entry.2 += graph.nodes.len();
        entry.3 += orig_map.len();
    }

    for (sys, (agg, labels, total_nodes, total_modules)) in agg_by_lang {
        if labels.len() > 1 {
            let avg_modules = total_modules / labels.len();
            let avg_nodes = total_nodes / labels.len();
            let metrics = agg.to_metrics_json(
                "external-sample-aggregate",
                &labels.join("+"),
                avg_nodes,
                avg_modules,
                rss().unwrap_or(0),
            );
            report.row(
                Suite::Projection,
                "Corpus aggregate addition & removal",
                avg_modules,
                sys,
                metrics,
            );
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn push_check(
    checks: &mut Vec<Value>,
    failures: &mut Vec<String>,
    name: impl Into<String>,
    kind: &'static str,
    passed: bool,
    observed: impl Into<String>,
    threshold: impl Into<String>,
    detail: impl Into<String>,
) {
    let name = name.into();
    let observed = observed.into();
    let threshold = threshold.into();
    let detail = detail.into();
    if !passed {
        failures.push(format!("{name}: observed {observed}, threshold {threshold} ({detail})"));
    }
    checks.push(json!({
        "name": name,
        "kind": kind,
        "passed": passed,
        "observed": observed,
        "threshold": threshold,
        "detail": detail,
    }));
}

fn evaluate_regressions(
    report: &Report<'_>,
    baseline: Option<&Value>,
    max_regression_factor: f64,
) -> Value {
    let mut checks = Vec::new();
    let mut failures = Vec::new();

    for row in report
        .rows
        .iter()
        .filter(|r| r.suite == Suite::Projection)
    {
        let m = &row.metrics;
        let label = m["corpus_label"].as_str().unwrap_or("unknown");
        let id = format!("{} [{} {} n={}]", row.workload, row.system, label, row.size);

        let all_ok = m["all_checks_passed"].as_bool().unwrap_or(false);
        let bp = m["byte_parity_failures"].as_u64().unwrap_or(1);
        let untouched = m["untouched_module_diffs"].as_u64().unwrap_or(1);
        let restore = m["restoration_failures"].as_u64().unwrap_or(1);
        let exact = m["exact_addition_failures"].as_u64().unwrap_or(0);
        push_check(
            &mut checks,
            &mut failures,
            format!("correctness: {id}"),
            "correctness",
            all_ok && bp == 0 && untouched == 0 && restore == 0 && exact == 0,
            format!("parity_err={bp}, untouched_diff={untouched}, restore_err={restore}, exact_err={exact}"),
            "all zero",
            "byte parity, untouched modules, and restoration invariants",
        );

        let affected = m["affected_modules"].as_u64().unwrap_or(1).max(1) as f64;
        if row.size >= 40 {
            let targeted_pct = m["targeted_pct_of_full"].as_f64().unwrap_or(100.0);
            let max_pct = ((12.0 * affected / row.size as f64) * 100.0).clamp(2.5, 45.0);
            push_check(
                &mut checks,
                &mut failures,
                format!("relative speedup: {id}"),
                "relative-speedup",
                targeted_pct <= max_pct,
                format!("{targeted_pct:.3}% of full"),
                format!("<= {max_pct:.3}% of full"),
                format!(
                    "speedup={:.1}x for {} affected / {} modules",
                    m["targeted_vs_full_speedup"].as_f64().unwrap_or(0.0),
                    affected as u64,
                    row.size
                ),
            );

            let p99_pct = m["targeted_p99_pct_of_full"].as_f64().unwrap_or(100.0);
            let max_p99_pct = (max_pct * 4.0).min(60.0);
            push_check(
                &mut checks,
                &mut failures,
                format!("tail bound: {id}"),
                "tail-bound",
                p99_pct <= max_p99_pct,
                format!("p99 {p99_pct:.3}% of full p50"),
                format!("<= {max_p99_pct:.3}% of full p50"),
                "targeted tail remains bounded well below full projection",
            );

            if let Some(rm_pct) = m["remove_pct_of_full"].as_f64() {
                push_check(
                    &mut checks,
                    &mut failures,
                    format!("removal speedup: {id}"),
                    "relative-speedup",
                    rm_pct <= max_pct,
                    format!("{rm_pct:.3}% of full"),
                    format!("<= {max_pct:.3}% of full"),
                    format!(
                        "remove speedup={:.1}x",
                        m["remove_vs_full_speedup"].as_f64().unwrap_or(0.0)
                    ),
                );
            }
        }
    }

    let mut grouped: BTreeMap<(&str, &str), Vec<(usize, &Value)>> = BTreeMap::new();
    for row in report
        .rows
        .iter()
        .filter(|r| r.suite == Suite::Projection && r.metrics["corpus_kind"] == "synthetic")
    {
        grouped
            .entry((row.workload, row.system))
            .or_default()
            .push((row.size, &row.metrics));
    }
    for ((workload, system), mut entries) in grouped {
        entries.sort_by_key(|(size, _)| *size);
        if entries.len() < 2 {
            continue;
        }
        let (min_size, min_m) = entries[0];
        let (max_size, max_m) = entries[entries.len() - 1];
        if max_size < min_size.saturating_mul(4) {
            continue;
        }
        let min_frac = min_m["targeted_pct_of_full"].as_f64().unwrap_or(0.0);
        let max_frac = max_m["targeted_pct_of_full"].as_f64().unwrap_or(100.0);
        if min_frac > 0.0 {
            let slope = max_frac / min_frac;
            let threshold = 0.45;
            push_check(
                &mut checks,
                &mut failures,
                format!("scaling slope: {workload} [{system} {min_size}->{max_size}]"),
                "cross-tier-scaling",
                slope <= threshold,
                format!("{slope:.3} ({min_frac:.3}% -> {max_frac:.3}%)"),
                format!("<= {threshold:.3}"),
                "targeted/full fraction must shrink sublinearly as module count grows",
            );
        }
        if let (Some(min_bind), Some(max_bind)) = (
            min_m["bind_pct_of_full"].as_f64(),
            max_m["bind_pct_of_full"].as_f64(),
        ) {
            if min_bind > 0.0 {
                let slope = max_bind / min_bind;
                let threshold = 0.55;
                push_check(
                    &mut checks,
                    &mut failures,
                    format!("bind scaling: {workload} [{system} {min_size}->{max_size}]"),
                    "cross-tier-scaling",
                    slope <= threshold,
                    format!("{slope:.3} ({min_bind:.3}% -> {max_bind:.3}%)"),
                    format!("<= {threshold:.3}"),
                    "bind/full fraction must shrink sublinearly as module count grows",
                );
            }
        }
        if let (Some(min_patch), Some(max_patch)) = (
            min_m["patch_pct_of_full"].as_f64(),
            max_m["patch_pct_of_full"].as_f64(),
        ) {
            if min_patch > 0.0 {
                let slope = max_patch / min_patch;
                let threshold = 0.55;
                push_check(
                    &mut checks,
                    &mut failures,
                    format!("patch scaling: {workload} [{system} {min_size}->{max_size}]"),
                    "cross-tier-scaling",
                    slope <= threshold,
                    format!("{slope:.3} ({min_patch:.3}% -> {max_patch:.3}%)"),
                    format!("<= {threshold:.3}"),
                    "patch/full fraction must shrink sublinearly as module count grows",
                );
            }
        }
    }

    if let Some(base_val) = baseline {
        if let Some(base_rows) = base_val["rows"].as_array() {
            for row in report
                .rows
                .iter()
                .filter(|r| r.suite == Suite::Projection)
            {
                let cur_label = row.metrics["corpus_label"].as_str().unwrap_or("");
                let Some(base_row) = base_rows.iter().find(|br| {
                    br["workload"].as_str() == Some(row.workload)
                        && br["system"].as_str() == Some(row.system)
                        && br["size"].as_u64() == Some(row.size as u64)
                        && br["metrics"]["corpus_label"].as_str().unwrap_or("") == cur_label
                }) else {
                    continue;
                };
                for metric_key in [
                    "targeted_pct_of_full",
                    "remove_pct_of_full",
                    "bind_pct_of_full",
                    "patch_pct_of_full",
                ] {
                    let (Some(cur), Some(prev)) = (
                        row.metrics[metric_key].as_f64(),
                        base_row["metrics"][metric_key].as_f64(),
                    ) else {
                        continue;
                    };
                    let denom = prev.max(0.05);
                    let factor = cur / denom;
                    let regressed = cur > BASELINE_RATIO_FLOOR_PCT && factor > max_regression_factor;
                    push_check(
                        &mut checks,
                        &mut failures,
                        format!(
                            "baseline {metric_key}: {} [{} {} n={}]",
                            row.workload, row.system, cur_label, row.size
                        ),
                        "baseline-relative",
                        !regressed,
                        format!("{cur:.3}% vs base {prev:.3}% ({factor:.2}x)"),
                        format!("<= {max_regression_factor:.2}x (or <= {BASELINE_RATIO_FLOOR_PCT:.2}%)"),
                        "normalized ratio against baseline report",
                    );
                }
            }
        }
    }

    json!({
        "passed": failures.is_empty(),
        "max_regression_factor": max_regression_factor,
        "baseline_loaded": baseline.is_some(),
        "checks": checks,
        "failures": failures,
    })
}

pub(super) fn run(report: &mut Report<'_>) -> Result<()> {
    let ci_fixture = report.options.ci_fixture;
    let corpus_specs = report.options.corpus.clone();
    let baseline_path = report.options.baseline.clone();
    let max_regression_factor = report.options.max_regression_factor;

    let tiers: Vec<usize> = if ci_fixture {
        vec![8, 16]
    } else if !report.options.tiers.is_empty() {
        report.options.tiers.clone()
    } else if !corpus_specs.is_empty() {
        vec![]
    } else {
        vec![40, 120, 400]
    };

    let samples = if ci_fixture {
        report.options.samples.get().min(2)
    } else {
        report.options.samples.get().min(10)
    };

    let reserved_cross_modules = BTreeSet::from([
        "m_0000".to_string(),
        "m_0001".to_string(),
        "m_0002".to_string(),
        "m_0003".to_string(),
    ]);
    let rename_affected = BTreeSet::from([
        "m_0000".to_string(),
        "m_0001".to_string(),
        "m_0003".to_string(),
    ]);

    for &tier in &tiers {
        for lang in [Lang::Rust, Lang::TypeScript] {
            let (_tmp_dir, ingest_root) = write_synthetic_corpus(lang, tier, ci_fixture)?;
            let adapter = lang.adapter();
            let graph = adapter.ingest(&ingest_root)?.graph;
            let mut orig_sorted = adapter.project(&graph)?;
            let _ = graph.incoming_referrers("__ket_bench_warmup__");
            let orig_map = to_code_map(&orig_sorted);
            orig_sorted.sort_by_key(|m| m.code.len());

            let add_rm = measure_single_module_add_remove(
                lang,
                &graph,
                &orig_sorted,
                &orig_map,
                samples,
                &reserved_cross_modules,
            )?;
            report.row(
                Suite::Projection,
                "Single-module addition & removal",
                orig_map.len(),
                lang.system_name(),
                add_rm.to_metrics_json(
                    "synthetic",
                    &format!("synthetic-{}", orig_map.len()),
                    graph.nodes.len(),
                    orig_map.len(),
                    rss().unwrap_or(0),
                ),
            );

            let rename_metrics = measure_cross_file_rename(
                lang,
                &graph,
                &orig_map,
                samples,
                "m_0000",
                "shared_scale",
                &rename_affected,
            )?;
            report.row(
                Suite::Projection,
                "Cross-file symbol rename",
                orig_map.len(),
                lang.system_name(),
                rename_metrics,
            );

            let dep_metrics = measure_cross_file_dependency_edit(lang, &graph, &orig_map, samples)?;
            report.row(
                Suite::Projection,
                "Cross-file dependency edit",
                orig_map.len(),
                lang.system_name(),
                dep_metrics,
            );

            let move_metrics = measure_cross_file_move(lang, &graph, &orig_map, samples)?;
            report.row(
                Suite::Projection,
                "Cross-file symbol move",
                orig_map.len(),
                lang.system_name(),
                move_metrics,
            );
        }
    }

    if !corpus_specs.is_empty() {
        let corpus_samples = if ci_fixture {
            1
        } else {
            report.options.samples.get().min(10)
        };
        run_external_corpora(report, &corpus_specs, corpus_samples)?;
    }

    let baseline_val = match baseline_path {
        Some(path) => {
            let text = fs::read_to_string(&path)
                .map_err(|e| format!("Failed to read baseline {}: {e}", path.display()))?;
            let val: Value = serde_json::from_str(&text)
                .map_err(|e| format!("Invalid baseline JSON {}: {e}", path.display()))?;
            Some(val)
        }
        None => None,
    };

    report.projection_checks = Some(evaluate_regressions(
        report,
        baseline_val.as_ref(),
        max_regression_factor,
    ));
    Ok(())
}
