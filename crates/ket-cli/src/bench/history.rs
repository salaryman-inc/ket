//! Repeatable history storage benchmark suite (`ket bench --suite history`, issue #346).
//!
//! Compares Ket repository storage growth (pre- and post-maintenance) against repacked Git
//! (`gc.auto=0` + `git repack -ad` at endpoints) across 20, 100, and 1,000 edits, single-file
//! and multi-file workloads, Rust and TypeScript, and a self-contained real-history evolution
//! workload while retaining full compiler verification, recording accepted edits and
//! verification failures separately, separating external keys/lens/working files from logical
//! repository bytes, and verifying source parity, historical checkout, and offline `ket fsck`.

use super::{Report, Result, Suite};
use ket_workspace::gc::{run_local_gc, GcOptions};
use ket_workspace::workspace::maintenance::fsck;
use ket_workspace::{
    init_ket_workspace_in, land_human_lens_detailed, open_human_lens, KetWorkspaceServer,
    McpProfile,
};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

const RAW_ML_DSA_87_SIG_BYTES: u64 = 4_627;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkloadKind {
    RsSingle,
    RsMulti,
    TsSingle,
    TsMulti,
    RealHistory,
}

impl WorkloadKind {
    const fn slug(self) -> &'static str {
        match self {
            Self::RsSingle => "rs-single",
            Self::RsMulti => "rs-multi",
            Self::TsSingle => "ts-single",
            Self::TsMulti => "ts-multi",
            Self::RealHistory => "real-history",
        }
    }

    const fn title(self) -> &'static str {
        match self {
            Self::RsSingle => "History growth (Rust single-file)",
            Self::RsMulti => "History growth (Rust multi-file)",
            Self::TsSingle => "History growth (TypeScript single-file)",
            Self::TsMulti => "History growth (TypeScript multi-file)",
            Self::RealHistory => "History growth (Representative real history)",
        }
    }

    fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "rs-single" | "rust-single" => Ok(Self::RsSingle),
            "rs-multi" | "rust-multi" => Ok(Self::RsMulti),
            "ts-single" | "typescript-single" => Ok(Self::TsSingle),
            "ts-multi" | "typescript-multi" => Ok(Self::TsMulti),
            "real-history" | "real" => Ok(Self::RealHistory),
            other => Err(format!(
                "Unknown history workload '{other}'; expected rs-single, rs-multi, ts-single, ts-multi, or real-history"
            )
            .into()),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct KetStoreBreakdown {
    total_bytes: u64,
    signed_records_bytes: u64,
    log_jsonl_bytes: u64,
    log_klog_bytes: u64,
    state_bytes: u64,
    objects_bytes: u64,
    objects_loose_files: usize,
    objects_pack_files: usize,
    checkpoints_bytes: u64,
    checkpoint_files: usize,
    prefix_cache_bytes: u64,
    indexes_bytes: u64,
    cache_bytes: u64,
    metrics_bytes: u64,
    other_metadata_bytes: u64,
    total_files: usize,
}

#[derive(Debug, Clone, Default)]
struct GitStoreBreakdown {
    total_bytes: u64,
    pack_bytes: u64,
    loose_objects_bytes: u64,
    reflogs_bytes: u64,
    index_and_refs_bytes: u64,
    other_bytes: u64,
    total_files: usize,
}

fn walk_files(dir: &Path, out: &mut Vec<(PathBuf, u64)>) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = entry.metadata()?;
        if meta.is_dir() {
            walk_files(&path, out)?;
        } else if meta.is_file() {
            out.push((path, meta.len()));
        }
    }
    Ok(())
}

fn measure_ket_store(ket_dir: &Path) -> Result<KetStoreBreakdown> {
    let mut files = Vec::new();
    walk_files(ket_dir, &mut files)?;
    let mut b = KetStoreBreakdown::default();
    for (path, len) in files {
        let rel = path.strip_prefix(ket_dir).unwrap_or(&path);
        let first = rel
            .components()
            .next()
            .and_then(|c| c.as_os_str().to_str())
            .unwrap_or("");
        if first.starts_with("daemon.") {
            continue;
        }
        b.total_bytes = b.total_bytes.saturating_add(len);
        b.total_files += 1;
        match first {
            "log.jsonl" => {
                b.log_jsonl_bytes = b.log_jsonl_bytes.saturating_add(len);
                b.signed_records_bytes = b.signed_records_bytes.saturating_add(len);
            }
            "log.klog" => {
                b.log_klog_bytes = b.log_klog_bytes.saturating_add(len);
                b.signed_records_bytes = b.signed_records_bytes.saturating_add(len);
            }
            "state.json" => {
                b.state_bytes = b.state_bytes.saturating_add(len);
            }
            "objects" => {
                b.objects_bytes = b.objects_bytes.saturating_add(len);
                let second = rel
                    .components()
                    .nth(1)
                    .and_then(|c| c.as_os_str().to_str())
                    .unwrap_or("");
                if second == "packs" {
                    b.objects_pack_files += 1;
                } else if second != "schema.json" && second != "chunks" {
                    b.objects_loose_files += 1;
                }
            }
            "checkpoints" => {
                b.checkpoints_bytes = b.checkpoints_bytes.saturating_add(len);
                b.checkpoint_files += 1;
                if rel.file_name().and_then(|n| n.to_str()) == Some("latest.prefix") {
                    b.prefix_cache_bytes = b.prefix_cache_bytes.saturating_add(len);
                }
            }
            "search" | "witness-index.bin" => {
                b.indexes_bytes = b.indexes_bytes.saturating_add(len);
            }
            "cache" => {
                b.cache_bytes = b.cache_bytes.saturating_add(len);
            }
            "metrics.jsonl" => {
                b.metrics_bytes = b.metrics_bytes.saturating_add(len);
            }
            _ => {
                b.other_metadata_bytes = b.other_metadata_bytes.saturating_add(len);
            }
        }
    }
    Ok(b)
}

fn measure_git_store(git_dir: &Path) -> Result<GitStoreBreakdown> {
    let mut files = Vec::new();
    walk_files(git_dir, &mut files)?;
    let mut b = GitStoreBreakdown::default();
    for (path, len) in files {
        let rel = path.strip_prefix(git_dir).unwrap_or(&path);
        let first = rel
            .components()
            .next()
            .and_then(|c| c.as_os_str().to_str())
            .unwrap_or("");
        b.total_bytes = b.total_bytes.saturating_add(len);
        b.total_files += 1;
        match first {
            "objects" => {
                let second = rel
                    .components()
                    .nth(1)
                    .and_then(|c| c.as_os_str().to_str())
                    .unwrap_or("");
                if second == "pack" {
                    b.pack_bytes = b.pack_bytes.saturating_add(len);
                } else {
                    b.loose_objects_bytes = b.loose_objects_bytes.saturating_add(len);
                }
            }
            "logs" => {
                b.reflogs_bytes = b.reflogs_bytes.saturating_add(len);
            }
            "index" | "refs" | "HEAD" | "packed-refs" => {
                b.index_and_refs_bytes = b.index_and_refs_bytes.saturating_add(len);
            }
            _ => {
                b.other_bytes = b.other_bytes.saturating_add(len);
            }
        }
    }
    Ok(b)
}

fn run_git(cwd: &Path, args: &[&str]) -> Result<String> {
    let output = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Bench")
        .env("GIT_AUTHOR_EMAIL", "bench@example.invalid")
        .env("GIT_COMMITTER_NAME", "Bench")
        .env("GIT_COMMITTER_EMAIL", "bench@example.invalid")
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn write_files(root: &Path, files: &BTreeMap<String, Vec<u8>>) -> Result<()> {
    for (rel, bytes) in files {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, bytes)?;
    }
    Ok(())
}

fn snapshot_working_files(root: &Path, tracked_paths: &[String]) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut out = BTreeMap::new();
    for rel in tracked_paths {
        let path = root.join(rel);
        if path.is_file() {
            out.insert(rel.clone(), fs::read(path)?);
        }
    }
    Ok(out)
}

struct EditStep {
    message: String,
    updates: BTreeMap<String, Vec<u8>>,
}

struct WorkloadFixture {
    initial_files: BTreeMap<String, Vec<u8>>,
    steps: Vec<EditStep>,
    source_label: String,
}

fn build_synthetic_fixture(
    lang: &str,
    multi_file: bool,
    file_count: usize,
    edits: usize,
) -> WorkloadFixture {
    let ext = if lang == "rs" { "rs" } else { "ts" };
    let mut initial_files = BTreeMap::new();
    let mut base_contents: Vec<(String, String)> = Vec::with_capacity(file_count);
    for j in 0..file_count {
        let mut src = String::new();
        for k in 0..10usize {
            if lang == "rs" {
                let _ = writeln!(src, "pub fn f{j}_{k}() -> i32 {{ {} }}", j + k);
            } else {
                let _ = writeln!(
                    src,
                    "export function f{j}_{k}(): number {{ return {}; }}",
                    j + k
                );
            }
        }
        let rel = format!("file{j:03}.{ext}");
        initial_files.insert(rel.clone(), src.as_bytes().to_vec());
        base_contents.push((rel, src));
    }
    if lang == "ts" {
        let tsconfig = concat!(
            "{\n",
            "  \"compilerOptions\": {\n",
            "    \"target\": \"ES2022\",\n",
            "    \"module\": \"ESNext\",\n",
            "    \"noEmit\": true,\n",
            "    \"skipLibCheck\": true,\n",
            "    \"strict\": false\n",
            "  }\n",
            "}\n"
        );
        initial_files.insert("tsconfig.json".to_string(), tsconfig.as_bytes().to_vec());
    }

    let mid = file_count / 2;
    let mut steps = Vec::with_capacity(edits);
    for i in 1..=edits {
        let mut updates = BTreeMap::new();
        if multi_file {
            let span = file_count.clamp(1, 5);
            for t in 0..span {
                let idx = (i * 5 + t) % file_count;
                let (ref rel, ref base) = base_contents[idx];
                let mut next = base.clone();
                next.push('\n');
                if lang == "rs" {
                    let _ = writeln!(next, "pub fn ket_bench_change_{idx}() -> i32 {{ {i} }}");
                } else {
                    let _ = writeln!(
                        next,
                        "export function ketBenchChange{idx}(): number {{ return {i}; }}"
                    );
                }
                updates.insert(rel.clone(), next.into_bytes());
            }
        } else {
            let (ref rel, ref base) = base_contents[mid];
            let mut next = base.clone();
            next.push('\n');
            if lang == "rs" {
                let _ = writeln!(next, "pub fn ket_bench_change() -> i32 {{ {i} }}");
            } else {
                let _ = writeln!(
                    next,
                    "export function ketBenchChange(): number {{ return {i}; }}"
                );
            }
            updates.insert(rel.clone(), next.into_bytes());
        }
        steps.push(EditStep {
            message: format!("edit {i}"),
            updates,
        });
    }

    WorkloadFixture {
        initial_files,
        steps,
        source_label: format!(
            "synthetic-{lang}-{}-{file_count}files",
            if multi_file { "multi5" } else { "single" }
        ),
    }
}

fn try_extract_git_history_fixture(
    repo_dir: &Path,
    file_path: &str,
    max_edits: usize,
) -> Option<WorkloadFixture> {
    let commits_out = Command::new("git")
        .args(["log", "--reverse", "--format=%H", "--", file_path])
        .current_dir(repo_dir)
        .output()
        .ok()?;
    if !commits_out.status.success() {
        return None;
    }
    let commits: Vec<String> = String::from_utf8_lossy(&commits_out.stdout)
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if commits.len() < 2 {
        return None;
    }
    let mut versions: Vec<(String, Vec<u8>)> = Vec::new();
    for sha in commits {
        let spec = format!("{sha}:{file_path}");
        let show = Command::new("git")
            .args(["show", &spec])
            .current_dir(repo_dir)
            .output()
            .ok()?;
        if !show.status.success() || show.stdout.is_empty() {
            continue;
        }
        if versions.last().is_some_and(|(_, prev)| *prev == show.stdout) {
            continue;
        }
        versions.push((sha, show.stdout));
    }
    if versions.len() < 2 {
        return None;
    }
    let base_name = Path::new(file_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("module.rs")
        .to_string();
    let mut initial_files = BTreeMap::new();
    initial_files.insert(base_name.clone(), versions[0].1.clone());
    let mut steps = Vec::new();
    for (idx, (sha, bytes)) in versions.into_iter().skip(1).take(max_edits).enumerate() {
        let mut updates = BTreeMap::new();
        updates.insert(base_name.clone(), bytes);
        steps.push(EditStep {
            message: format!("real commit {} ({})", idx + 1, &sha[..sha.len().min(10)]),
            updates,
        });
    }
    Some(WorkloadFixture {
        initial_files,
        steps,
        source_label: format!("git:{file_path}"),
    })
}

fn build_real_history_evolution_fixture(edits: usize) -> WorkloadFixture {
    let mut initial_files = BTreeMap::new();
    let models_base = concat!(
        "#[derive(Debug, Clone, PartialEq, Eq)]\n",
        "pub struct LineItem {\n",
        "    pub sku: u32,\n",
        "    pub unit_cents: i64,\n",
        "    pub quantity: i64,\n",
        "}\n\n",
        "pub fn item_subtotal(item: &LineItem) -> i64 {\n",
        "    item.unit_cents.saturating_mul(item.quantity)\n",
        "}\n"
    );
    let pricing_base = concat!(
        "pub fn tax_rate_bps(region_code: u32) -> i64 {\n",
        "    match region_code {\n",
        "        1 => 825,\n",
        "        2 => 1000,\n",
        "        _ => 500,\n",
        "    }\n",
        "}\n\n",
        "pub fn apply_bps(amount: i64, bps: i64) -> i64 {\n",
        "    amount.saturating_mul(bps) / 10_000\n",
        "}\n"
    );
    let ledger_base = concat!(
        "pub fn ledger_balance(entries: &[i64]) -> i64 {\n",
        "    entries.iter().copied().fold(0i64, i64::saturating_add)\n",
        "}\n\n",
        "pub fn ledger_checksum(entries: &[i64]) -> u64 {\n",
        "    let mut acc = 0xcbf2_9ce4_8422_2325u64;\n",
        "    for &v in entries {\n",
        "        acc ^= v as u64;\n",
        "        acc = acc.wrapping_mul(0x0100_0000_01b3);\n",
        "    }\n",
        "    acc\n",
        "}\n"
    );
    let validator_base = concat!(
        "pub fn is_valid_segment(seg: &str) -> bool {\n",
        "    !seg.is_empty()\n",
        "        && seg != \".\"\n",
        "        && seg != \"..\"\n",
        "        && seg.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))\n",
        "}\n\n",
        "pub fn normalize_rel_path(path: &str) -> Option<String> {\n",
        "    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();\n",
        "    if parts.is_empty() || !parts.iter().all(|s| is_valid_segment(s)) {\n",
        "        return None;\n",
        "    }\n",
        "    Some(parts.join(\"/\"))\n",
        "}\n"
    );
    let metrics_base = concat!(
        "pub fn nearest_rank_index(len: usize, pct: usize) -> usize {\n",
        "    if len == 0 {\n",
        "        return 0;\n",
        "    }\n",
        "    (len.saturating_mul(pct)).div_ceil(100).saturating_sub(1).min(len - 1)\n",
        "}\n"
    );
    initial_files.insert("models.rs".into(), models_base.as_bytes().to_vec());
    initial_files.insert("pricing.rs".into(), pricing_base.as_bytes().to_vec());
    initial_files.insert("ledger.rs".into(), ledger_base.as_bytes().to_vec());
    initial_files.insert("validator.rs".into(), validator_base.as_bytes().to_vec());
    initial_files.insert("metrics.rs".into(), metrics_base.as_bytes().to_vec());

    let mut steps = Vec::with_capacity(edits);
    for i in 1..=edits {
        let mut file_updates = BTreeMap::new();
        match i % 5 {
            1 => {
                let source = format!(
                    "{pricing_base}\npub fn promo_discount_bps(tier: u32) -> i64 {{\n    match tier {{\n        1 => {},\n        2 => {},\n        _ => 0,\n    }}\n}}\n",
                    100 + (i % 50) as i64,
                    250 + (i % 75) as i64,
                );
                file_updates.insert("pricing.rs".into(), source.into_bytes());
            }
            2 => {
                let source = format!(
                    "{ledger_base}\npub fn ledger_epoch_tag() -> u64 {{\n    {}\n}}\n",
                    1_000 + i as u64
                );
                file_updates.insert("ledger.rs".into(), source.into_bytes());
            }
            3 => {
                let validator_src = format!(
                    "{validator_base}\npub fn max_path_depth() -> usize {{\n    {}\n}}\n",
                    16 + (i % 32)
                );
                let metrics_src = format!(
                    "{metrics_base}\npub fn histogram_bucket(us: u64) -> usize {{\n    let scale = {}u64;\n    (us / scale.max(1)) as usize\n}}\n",
                    10 + (i % 20) as u64
                );
                file_updates.insert("validator.rs".into(), validator_src.into_bytes());
                file_updates.insert("metrics.rs".into(), metrics_src.into_bytes());
            }
            4 => {
                let source = format!(
                    "{models_base}\npub fn default_batch_limit() -> usize {{\n    {}\n}}\n",
                    64 + (i % 64)
                );
                file_updates.insert("models.rs".into(), source.into_bytes());
            }
            _ => {
                let pricing_src = format!(
                    "{pricing_base}\npub fn shipping_flat_cents(zone: u32) -> i64 {{\n    if zone == 0 {{ 0 }} else {{ {} }}\n}}\n",
                    495 + (i % 100) as i64
                );
                let ledger_src = format!(
                    "{ledger_base}\npub fn ledger_window_cap() -> usize {{\n    {}\n}}\n",
                    256 + (i % 128)
                );
                file_updates.insert("pricing.rs".into(), pricing_src.into_bytes());
                file_updates.insert("ledger.rs".into(), ledger_src.into_bytes());
            }
        }
        steps.push(EditStep {
            message: format!("real-evolution commit {i}"),
            updates: file_updates,
        });
    }

    WorkloadFixture {
        initial_files,
        steps,
        source_label: format!("self-contained-real-evolution-5files-{edits}commits"),
    }
}

fn percentile_ms(samples: &[f64], pct: usize) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let idx = (sorted.len() * pct).div_ceil(100).saturating_sub(1);
    sorted[idx.min(sorted.len() - 1)]
}

#[derive(Serialize)]
struct KetHistoryMetrics {
    workload_slug: &'static str,
    fixture_source: String,
    edits_requested: usize,
    accepted_edits: usize,
    verification_failures: usize,
    first_verification_failure: Option<String>,
    source_parity_ok: bool,
    historical_checkout_ok: bool,
    fsck_ok: bool,
    init_bytes: u64,
    pre_total_bytes: u64,
    pre_delta_bytes: u64,
    pre_bytes_per_edit: f64,
    post_total_bytes: u64,
    post_delta_bytes: u64,
    post_bytes_per_edit: f64,
    ratio_total_vs_packed_git: f64,
    ml_dsa_87_sig_floor_bytes: u64,
    post_non_sig_delta_bytes: u64,
    post_non_sig_bytes_per_edit: f64,
    ratio_non_sig_vs_packed_git: f64,
    pre_signed_records_bytes: u64,
    post_signed_records_bytes: u64,
    post_log_klog_bytes: u64,
    post_log_jsonl_bytes: u64,
    pre_state_bytes: u64,
    post_state_bytes: u64,
    pre_objects_bytes: u64,
    post_objects_bytes: u64,
    post_objects_loose_files: usize,
    post_objects_pack_files: usize,
    pre_checkpoints_bytes: u64,
    post_checkpoints_bytes: u64,
    post_checkpoint_files: usize,
    post_prefix_cache_bytes: u64,
    post_indexes_bytes: u64,
    pre_cache_bytes: u64,
    post_cache_bytes: u64,
    post_metrics_bytes: u64,
    post_other_metadata_bytes: u64,
    retained_log_entries: usize,
    signed_patches_per_edit: f64,
    sealed_log_entries: usize,
    packed_loose_objects: usize,
    swept_objects: usize,
    pruned_cache_entries: usize,
    land_p50_ms: f64,
    land_p95_ms: f64,
    compact_ms: f64,
    reopen_ms: f64,
    fsck_ms: f64,
    signing_model: &'static str,
    retention_model: &'static str,
}

#[derive(Serialize)]
struct GitHistoryMetrics {
    workload_slug: &'static str,
    fixture_source: String,
    edits_requested: usize,
    accepted_edits: usize,
    verification_failures: usize,
    source_parity_ok: bool,
    init_bytes: u64,
    pre_total_bytes: u64,
    pre_delta_bytes: u64,
    pre_bytes_per_edit: f64,
    post_total_bytes: u64,
    post_delta_bytes: u64,
    post_bytes_per_edit: f64,
    post_pack_bytes: u64,
    post_loose_objects_bytes: u64,
    post_reflogs_bytes: u64,
    post_index_and_refs_bytes: u64,
    post_other_bytes: u64,
    post_total_files: usize,
    repack_ms: f64,
    signing_model: &'static str,
    retention_model: &'static str,
}

fn run_workload(
    report: &mut Report<'_>,
    kind: WorkloadKind,
    file_count: usize,
    edits: usize,
    real_history_repo: Option<&Path>,
) -> Result<()> {
    let fixture = match kind {
        WorkloadKind::RsSingle => build_synthetic_fixture("rs", false, file_count, edits),
        WorkloadKind::RsMulti => build_synthetic_fixture("rs", true, file_count, edits),
        WorkloadKind::TsSingle => build_synthetic_fixture("ts", false, file_count, edits),
        WorkloadKind::TsMulti => build_synthetic_fixture("ts", true, file_count, edits),
        WorkloadKind::RealHistory => {
            if let Some(repo) = real_history_repo {
                try_extract_git_history_fixture(repo, "crates/ket-core/src/path_safety.rs", edits)
                    .unwrap_or_else(|| build_real_history_evolution_fixture(edits))
            } else {
                build_real_history_evolution_fixture(edits)
            }
        }
    };

    let tmp = tempfile::tempdir()?;
    let ket_root = tmp.path().join("ket-repo");
    let ket_home = tmp.path().join("ket-home");
    let git_root = tmp.path().join("git-repo");
    fs::create_dir_all(&ket_root)?;
    fs::create_dir_all(&git_root)?;

    write_files(&ket_root, &fixture.initial_files)?;
    write_files(&git_root, &fixture.initial_files)?;

    let tracked_paths: Vec<String> = fixture.initial_files.keys().cloned().collect();

    init_ket_workspace_in(&ket_root, "bench-dev", Some(&ket_home))?;
    let mut ws = KetWorkspaceServer::new_with_key_home(
        &ket_root,
        None,
        McpProfile::Full,
        Some(ket_home.clone()),
    )?;
    open_human_lens(&ws.registry, &ws.repo.graph, &ket_root, "F0")?;
    let ket_init = measure_ket_store(&ket_root.join(".ket"))?;

    run_git(&git_root, &["init", "-q"])?;
    run_git(&git_root, &["config", "gc.auto", "0"])?;
    run_git(&git_root, &["add", "-f", "."])?;
    run_git(&git_root, &["commit", "-qm", "init"])?;
    run_git(&git_root, &["repack", "-adq"])?;
    let git_init = measure_git_store(&git_root.join(".git"))?;

    let mut accepted_edits = 0usize;
    let mut verification_failures = 0usize;
    let mut first_failure: Option<String> = None;
    let mut land_latencies_ms = Vec::with_capacity(fixture.steps.len());

    for step in &fixture.steps {
        write_files(&ket_root, &step.updates)?;
        let start = Instant::now();
        let land_res = land_human_lens_detailed(&ket_root, &mut ws, "bench-dev", &step.message);
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        match land_res {
            Ok(detail) if detail.ok => {
                accepted_edits += 1;
                land_latencies_ms.push(elapsed_ms);
                write_files(&git_root, &step.updates)?;
                run_git(&git_root, &["add", "-f", "."])?;
                run_git(&git_root, &["commit", "-qm", &step.message])?;
            }
            Ok(detail) => {
                verification_failures += 1;
                if first_failure.is_none() {
                    first_failure = Some(detail.format_human());
                }
            }
            Err(err) => {
                verification_failures += 1;
                if first_failure.is_none() {
                    first_failure = Some(err);
                }
            }
        }
    }

    let final_ket_files = snapshot_working_files(&ket_root, &tracked_paths)?;
    let final_git_files = snapshot_working_files(&git_root, &tracked_paths)?;
    let source_parity_ok = final_ket_files == final_git_files;
    let retained_log_entries = ws.log.entries.len();
    drop(ws);

    let ket_pre = measure_ket_store(&ket_root.join(".ket"))?;
    let git_pre = measure_git_store(&git_root.join(".git"))?;

    let compact_start = Instant::now();
    let gc_report = run_local_gc(
        &ket_root,
        &GcOptions {
            dry_run: false,
            grace_secs: 0,
            compact: true,
            ..GcOptions::default()
        },
    )?;
    let ket_compact_ms = compact_start.elapsed().as_secs_f64() * 1000.0;
    let ket_post = measure_ket_store(&ket_root.join(".ket"))?;

    let repack_start = Instant::now();
    run_git(&git_root, &["repack", "-adq"])?;
    let git_repack_ms = repack_start.elapsed().as_secs_f64() * 1000.0;
    let git_post = measure_git_store(&git_root.join(".git"))?;

    let fsck_start = Instant::now();
    let fsck_ok = fsck(&ket_root, false, None).is_ok();
    let ket_fsck_ms = fsck_start.elapsed().as_secs_f64() * 1000.0;

    let reopen_start = Instant::now();
    let reopened = KetWorkspaceServer::new_with_key_home(
        &ket_root,
        None,
        McpProfile::Full,
        Some(ket_home),
    )?;
    let ket_reopen_ms = reopen_start.elapsed().as_secs_f64() * 1000.0;

    let mut historical_checkout_ok = reopened.log.entries.len() == retained_log_entries
        && retained_log_entries >= accepted_edits;
    if historical_checkout_ok && accepted_edits > 0 {
        let check_dir = tempfile::tempdir()?;
        open_human_lens(&reopened.registry, &reopened.genesis_graph, check_dir.path(), "F0")?;
        let f0_files = snapshot_working_files(check_dir.path(), &tracked_paths)?;
        historical_checkout_ok &= f0_files == fixture.initial_files;

        let latest_dir = tempfile::tempdir()?;
        open_human_lens(
            &reopened.registry,
            &reopened.repo.graph,
            latest_dir.path(),
            &reopened.repo.frontier_id(),
        )?;
        let latest_files = snapshot_working_files(latest_dir.path(), &tracked_paths)?;
        historical_checkout_ok &= latest_files == final_git_files;
    }
    drop(reopened);

    let denom = accepted_edits.max(1) as f64;
    let ket_pre_delta = ket_pre.total_bytes.saturating_sub(ket_init.total_bytes);
    let ket_post_delta = ket_post.total_bytes.saturating_sub(ket_init.total_bytes);
    let git_pre_delta = git_pre.total_bytes.saturating_sub(git_init.total_bytes);
    let git_post_delta = git_post.total_bytes.saturating_sub(git_init.total_bytes);
    let sig_floor_bytes = (retained_log_entries as u64).saturating_mul(RAW_ML_DSA_87_SIG_BYTES);
    let ket_post_non_sig_delta = ket_post_delta.saturating_sub(sig_floor_bytes);

    let ratio_total = if git_post_delta > 0 {
        ket_post_delta as f64 / git_post_delta as f64
    } else {
        0.0
    };
    let ratio_non_sig = if git_post_delta > 0 {
        ket_post_non_sig_delta as f64 / git_post_delta as f64
    } else {
        0.0
    };

    let ket_metrics = serde_json::to_value(KetHistoryMetrics {
        workload_slug: kind.slug(),
        fixture_source: fixture.source_label.clone(),
        edits_requested: fixture.steps.len(),
        accepted_edits,
        verification_failures,
        first_verification_failure: first_failure,
        source_parity_ok,
        historical_checkout_ok,
        fsck_ok,
        init_bytes: ket_init.total_bytes,
        pre_total_bytes: ket_pre.total_bytes,
        pre_delta_bytes: ket_pre_delta,
        pre_bytes_per_edit: ket_pre_delta as f64 / denom,
        post_total_bytes: ket_post.total_bytes,
        post_delta_bytes: ket_post_delta,
        post_bytes_per_edit: ket_post_delta as f64 / denom,
        ratio_total_vs_packed_git: ratio_total,
        ml_dsa_87_sig_floor_bytes: sig_floor_bytes,
        post_non_sig_delta_bytes: ket_post_non_sig_delta,
        post_non_sig_bytes_per_edit: ket_post_non_sig_delta as f64 / denom,
        ratio_non_sig_vs_packed_git: ratio_non_sig,
        pre_signed_records_bytes: ket_pre.signed_records_bytes,
        post_signed_records_bytes: ket_post.signed_records_bytes,
        post_log_klog_bytes: ket_post.log_klog_bytes,
        post_log_jsonl_bytes: ket_post.log_jsonl_bytes,
        pre_state_bytes: ket_pre.state_bytes,
        post_state_bytes: ket_post.state_bytes,
        pre_objects_bytes: ket_pre.objects_bytes,
        post_objects_bytes: ket_post.objects_bytes,
        post_objects_loose_files: ket_post.objects_loose_files,
        post_objects_pack_files: ket_post.objects_pack_files,
        pre_checkpoints_bytes: ket_pre.checkpoints_bytes,
        post_checkpoints_bytes: ket_post.checkpoints_bytes,
        post_checkpoint_files: ket_post.checkpoint_files,
        post_prefix_cache_bytes: ket_post.prefix_cache_bytes,
        post_indexes_bytes: ket_post.indexes_bytes,
        pre_cache_bytes: ket_pre.cache_bytes,
        post_cache_bytes: ket_post.cache_bytes,
        post_metrics_bytes: ket_post.metrics_bytes,
        post_other_metadata_bytes: ket_post.other_metadata_bytes,
        retained_log_entries,
        signed_patches_per_edit: retained_log_entries as f64 / denom,
        sealed_log_entries: gc_report.sealed_log_entries,
        packed_loose_objects: gc_report.packed_loose_objects,
        swept_objects: gc_report.swept_objects,
        pruned_cache_entries: gc_report.pruned_cache_entries,
        land_p50_ms: percentile_ms(&land_latencies_ms, 50),
        land_p95_ms: percentile_ms(&land_latencies_ms, 95),
        compact_ms: ket_compact_ms,
        reopen_ms: ket_reopen_ms,
        fsck_ms: ket_fsck_ms,
        signing_model: "ML-DSA-87 (4,627 B raw per patch) + SHA-512 log chain + SHA-384 objects",
        retention_model: "Full verifiable history from genesis + sealed signed log; unpinned intermediate checkpoints compacted",
    })?;

    let git_metrics = serde_json::to_value(GitHistoryMetrics {
        workload_slug: kind.slug(),
        fixture_source: fixture.source_label,
        edits_requested: fixture.steps.len(),
        accepted_edits,
        verification_failures: 0,
        source_parity_ok,
        init_bytes: git_init.total_bytes,
        pre_total_bytes: git_pre.total_bytes,
        pre_delta_bytes: git_pre_delta,
        pre_bytes_per_edit: git_pre_delta as f64 / denom,
        post_total_bytes: git_post.total_bytes,
        post_delta_bytes: git_post_delta,
        post_bytes_per_edit: git_post_delta as f64 / denom,
        post_pack_bytes: git_post.pack_bytes,
        post_loose_objects_bytes: git_post.loose_objects_bytes,
        post_reflogs_bytes: git_post.reflogs_bytes,
        post_index_and_refs_bytes: git_post.index_and_refs_bytes,
        post_other_bytes: git_post.other_bytes,
        post_total_files: git_post.total_files,
        repack_ms: git_repack_ms,
        signing_model: "Unsigned commits (0 B signature overhead)",
        retention_model: "Packed delta objects + reflogs; gc.auto=0, repack -ad at endpoints",
    })?;

    report.row(Suite::History, kind.title(), fixture.steps.len(), "ket", ket_metrics);
    report.row(Suite::History, kind.title(), fixture.steps.len(), "Git", git_metrics);
    Ok(())
}

pub(super) fn run(report: &mut Report<'_>) -> Result<()> {
    let edit_counts: Vec<usize> = if !report.options.edits.is_empty() {
        report.options.edits.clone()
    } else if report.options.ci_fixture {
        vec![5]
    } else {
        vec![20, 100, 1_000]
    };
    let file_count = report
        .options
        .files
        .unwrap_or(if report.options.ci_fixture { 20 } else { 400 });
    let workloads: Vec<WorkloadKind> = if !report.options.workloads.is_empty() {
        report
            .options
            .workloads
            .iter()
            .map(|raw| WorkloadKind::parse(raw))
            .collect::<Result<Vec<_>>>()?
    } else if report.options.ci_fixture {
        vec![
            WorkloadKind::RsSingle,
            WorkloadKind::RsMulti,
            WorkloadKind::RealHistory,
        ]
    } else {
        vec![
            WorkloadKind::RsSingle,
            WorkloadKind::RsMulti,
            WorkloadKind::TsSingle,
            WorkloadKind::TsMulti,
            WorkloadKind::RealHistory,
        ]
    };
    let real_repo = report.options.real_history_repo.clone();

    for kind in workloads {
        for &edits in &edit_counts {
            if edits == 0 {
                return Err("--edits values must be positive".into());
            }
            run_workload(report, kind, file_count, edits, real_repo.as_deref())?;
        }
    }

    let mut summary_failures = Vec::new();
    for row in &report.rows {
        if row.suite == Suite::History && row.system == "ket" {
            let vf = row.metrics["verification_failures"].as_u64().unwrap_or(0);
            if vf > 0 {
                summary_failures.push(format!(
                    "{} (edits={}): {} verification failure(s)",
                    row.workload, row.size, vf
                ));
            }
            if row.metrics["source_parity_ok"] != Value::Bool(true) {
                summary_failures.push(format!(
                    "{} (edits={}): source parity mismatch",
                    row.workload, row.size
                ));
            }
            if row.metrics["fsck_ok"] != Value::Bool(true) {
                summary_failures.push(format!(
                    "{} (edits={}): ket fsck failed",
                    row.workload, row.size
                ));
            }
        }
    }
    if report.options.check_regressions && !summary_failures.is_empty() {
        return Err(format!(
            "History benchmark checks failed: {}",
            summary_failures.join("; ")
        )
        .into());
    }
    Ok(())
}
