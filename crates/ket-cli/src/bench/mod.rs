mod agents;
mod change_set;
mod history;
mod mcp;
mod mcp_relay;
mod projection;
mod proposals;
mod proxy_concurrency;
mod scale;
mod vcs;

use clap::{Args, ValueEnum};
use ket_core::{CausalPatch, Contract, GraphOp, NodeKind, SemanticNode};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::fs;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Debug, Clone, Copy, Serialize, ValueEnum, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Suite {
    All,
    A,
    B,
    ChangeSetSigning,
    History,
    Mcp,
    Projection,
    Proposals,
    ProxyConcurrency,
}

#[derive(Debug, Clone, Copy, Serialize, ValueEnum, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum CacheState {
    Both,
    Cold,
    Warm,
}

#[derive(Debug, Clone, Copy, Serialize, ValueEnum, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum SeedMode {
    Auto,
    Disk,
    Memory,
}

#[derive(Debug, Args, Serialize)]
pub(super) struct Options {
    #[arg(long, value_enum, default_value = "all")]
    suite: Suite,
    /// Node ladder ceiling, including an exact final tier
    #[arg(long, default_value = "100000")]
    max_nodes: NonZeroUsize,
    /// Checkpoint history ceiling, independent of the node ladder
    #[arg(long, default_value = "10000")]
    max_patches: NonZeroUsize,
    /// Timed samples per node tier
    #[arg(long, default_value = "100")]
    samples: NonZeroUsize,
    /// Include jj with Mergiraf for Suite A (requires both on PATH)
    #[arg(long)]
    jj: bool,
    /// Run the small deterministic CI fixture for Suite MCP
    #[arg(long)]
    ci_fixture: bool,
    /// Optional explicit node tiers for Suite MCP (overrides `--max-nodes` ladder)
    #[arg(long, value_delimiter = ',')]
    tiers: Vec<usize>,
    /// Controlled loopback RTT delays in milliseconds for Suite MCP
    #[arg(long, value_delimiter = ',', default_values_t = vec![0, 10, 50])]
    latency_ms: Vec<u64>,
    /// Concurrent authenticated agent counts for Suite MCP
    #[arg(long, value_delimiter = ',', default_values_t = vec![4])]
    concurrency: Vec<usize>,
    /// Per-operation timeout budget in milliseconds for Suite MCP
    #[arg(long, default_value_t = 15_000)]
    timeout_ms: u64,
    /// Cache state to exercise for Suite MCP (`cold`, `warm`, or `both`)
    #[arg(long, value_enum, default_value = "both")]
    cache_state: CacheState,
    /// Workspace seeding mode for Suite MCP (`auto` uses disk up to 10k and in-memory daemon above 10k)
    #[arg(long, value_enum, default_value = "auto")]
    seed_mode: SeedMode,
    /// Optional read-only sample corpora for Suite Projection (e.g. rs=/path/to/rs0,ts=/path/to/ts0)
    #[arg(long, value_delimiter = ',')]
    #[serde(skip)]
    corpus: Vec<String>,
    /// Optional baseline bench.json for relative regression checks in Suite Projection
    #[arg(long)]
    #[serde(skip)]
    baseline: Option<PathBuf>,
    /// Enforce stable relative regression checks and fail on material degradation
    #[arg(long)]
    check_regressions: bool,
    /// Maximum allowed relative ratio degradation factor against --baseline
    #[arg(long, default_value_t = 2.0)]
    max_regression_factor: f64,
    /// Optional explicit edit counts for Suite History (e.g. 20,100,1000)
    #[arg(long, value_delimiter = ',')]
    edits: Vec<usize>,
    /// Optional workload filters for Suite History (rs-single,rs-multi,ts-single,ts-multi,real-history)
    #[arg(long, value_delimiter = ',')]
    workloads: Vec<String>,
    /// Optional synthetic file count for Suite History (default 400; 20 with --ci-fixture)
    #[arg(long)]
    files: Option<usize>,
    /// Optional local Git repository path for real-history replay in Suite History
    #[arg(long)]
    #[serde(skip)]
    real_history_repo: Option<PathBuf>,
    /// Explicit patch-per-landing cases for Suite `ChangeSetSigning` (default 1,5,10,20,100)
    #[arg(long, value_delimiter = ',')]
    patch_counts: Vec<usize>,
    /// Landings per patch-count case in Suite `ChangeSetSigning` (default 5; 1 with --ci-fixture)
    #[arg(long)]
    landings: Option<usize>,
    /// Rounds per agent workflow in Suite `ChangeSetSigning` (default 3; 1 with --ci-fixture)
    #[arg(long)]
    workflow_rounds: Option<usize>,
    /// Skip multi-process execution mode probes (standalone/foreground-mcp/service) in Suite `ChangeSetSigning`
    #[arg(long)]
    skip_modes: bool,
    /// Optional read-only opt-in `.ket` directory for privacy-preserving dogfooding distributions
    #[arg(long)]
    #[serde(skip)]
    dogfood_store: Option<PathBuf>,
    /// Write both bench.json and bench.md to this directory
    #[arg(long)]
    #[serde(skip)]
    out: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
struct Report<'a> {
    schema_version: u8,
    options: &'a Options,
    environment: BTreeMap<&'static str, String>,
    rows: Vec<Row>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mcp_details: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    projection_checks: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    change_set_details: Option<Value>,
}

#[derive(Debug, Serialize)]
struct Row {
    suite: Suite,
    workload: &'static str,
    size: usize,
    system: &'static str,
    metrics: Value,
}

impl Report<'_> {
    fn row(
        &mut self,
        suite: Suite,
        workload: &'static str,
        size: usize,
        system: &'static str,
        metrics: Value,
    ) {
        self.rows.push(Row {
            suite,
            workload,
            size,
            system,
            metrics,
        });
    }

    fn markdown(&self) -> Result<String> {
        let mut md = String::from("# ket benchmark\n\n");
        for (name, value) in &self.environment {
            writeln!(md, "- {name} = {value}")?;
        }
        writeln!(md, "- Samples per node tier = {}", self.options.samples)?;
        for suite in [
            Suite::A,
            Suite::B,
            Suite::ChangeSetSigning,
            Suite::History,
            Suite::Mcp,
            Suite::Projection,
            Suite::Proposals,
            Suite::ProxyConcurrency,
        ] {
            let mut rows: Vec<_> = self.rows.iter().filter(|r| r.suite == suite).collect();
            if rows.is_empty() {
                continue;
            }
            rows.sort_by_key(|r| r.workload);
            let suite_heading = match suite {
                Suite::A => "Suite A",
                Suite::B => "Suite B",
                Suite::ChangeSetSigning => "Suite Change-Set Signing",
                Suite::History => "Suite History",
                Suite::Mcp => "Suite MCP",
                Suite::Projection => "Suite Projection",
                Suite::Proposals => "Suite Proposals",
                Suite::ProxyConcurrency => "Suite Proxy Concurrency",
                Suite::All => "Suite All",
            };
            writeln!(md, "\n## {suite_heading}\n")?;
            for group in rows.chunk_by(|a, b| a.workload == b.workload) {
                let columns = group
                    .iter()
                    .flat_map(|r| r.metrics.as_object().unwrap().keys())
                    .collect::<std::collections::BTreeSet<_>>();
                write!(md, "### {}\n\n| Size | System |", group[0].workload)?;
                for column in &columns {
                    write!(md, " {column} |")?;
                }
                writeln!(md, "\n| ---: | --- |{}", " ---: |".repeat(columns.len()))?;
                for row in group {
                    write!(md, "| {} | {} |", row.size, row.system)?;
                    for key in &columns {
                        let v = &row.metrics[*key];
                        match v {
                            Value::String(s) => write!(md, " {s} |")?,
                            Value::Bool(b) => write!(md, " {b} |")?,
                            _ => match v.as_f64() {
                                Some(x) if v.is_f64() => write!(md, " {x:.3} |")?,
                                Some(_) => write!(md, " {v} |")?,
                                None => md.push_str(" — |"),
                            },
                        }
                    }
                    md.push('\n');
                }
                md.push('\n');
            }
        }
        if let Some(checks) = &self.projection_checks {
            let passed = checks["passed"].as_bool().unwrap_or(false);
            writeln!(
                md,
                "### Projection Regression Checks\n\n- passed = {passed}\n"
            )?;
            if let Some(items) = checks["checks"].as_array() {
                writeln!(
                    md,
                    "| Check | Kind | Status | Observed | Threshold | Detail |"
                )?;
                writeln!(md, "| --- | --- | --- | --- | --- | --- |")?;
                for item in items {
                    let name = item["name"].as_str().unwrap_or("—");
                    let kind = item["kind"].as_str().unwrap_or("—");
                    let status = if item["passed"].as_bool().unwrap_or(false) {
                        "PASS"
                    } else {
                        "FAIL"
                    };
                    let observed = item["observed"].as_str().unwrap_or("—");
                    let threshold = item["threshold"].as_str().unwrap_or("—");
                    let detail = item["detail"].as_str().unwrap_or("—");
                    writeln!(
                        md,
                        "| {name} | {kind} | {status} | {observed} | {threshold} | {detail} |"
                    )?;
                }
                md.push('\n');
            }
        }
        Ok(md)
    }
}

impl Options {
    pub(super) fn run(&self) -> std::result::Result<(), String> {
        self.measure().map_err(|e| e.to_string())
    }

    fn measure(&self) -> Result<()> {
        let mut environment = BTreeMap::from([
            ("ket", env!("CARGO_PKG_VERSION").to_owned()),
            (
                "platform",
                format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
            ),
            ("debug assertions", cfg!(debug_assertions).to_string()),
            ("git", version("git")?),
        ]);
        if matches!(self.suite, Suite::All | Suite::A) {
            environment.insert("rustc", version("rustc")?);
            if self.jj {
                environment.insert("jj", version("jj")?);
                environment.insert("mergiraf", version("mergiraf")?);
            } else {
                environment.insert("jj + Mergiraf", "skipped (enable with --jj)".into());
            }
        }
        if matches!(
            self.suite,
            Suite::ChangeSetSigning
                | Suite::History
                | Suite::Mcp
                | Suite::Projection
                | Suite::Proposals
                | Suite::ProxyConcurrency
        ) {
            environment.insert(
                "build profile",
                if cfg!(debug_assertions) {
                    "debug".into()
                } else {
                    "release".into()
                },
            );
            if let Ok(rustc_ver) = version("rustc") {
                environment.insert("rustc", rustc_ver);
            }
            if let Ok(commit) = git_head_sha() {
                environment.insert("git commit", commit);
            }
            environment.insert(
                "cpus",
                std::thread::available_parallelism()
                    .map_or_else(|_| "unknown".into(), |n| n.get().to_string()),
            );
        }
        if self.suite == Suite::ChangeSetSigning && !cfg!(debug_assertions) {
            environment.insert("pinned rust worker sha512", ket_lang::official::bundled_digest("rs")?);
        }
        if self.suite == Suite::Projection {
            environment.insert("workers pinned", (!cfg!(debug_assertions)).to_string());
            if let Ok(digest) = ket_lang::official::bundled_digest("rs") {
                environment.insert("pinned rust worker sha512", digest);
            }
            if let Ok(digest) = ket_lang::official::bundled_digest("ts") {
                environment.insert("pinned ts worker sha512", digest);
            }
        }
        let mut report = Report {
            schema_version: 1,
            options: self,
            environment,
            rows: vec![],
            mcp_details: None,
            projection_checks: None,
            change_set_details: None,
        };
        if matches!(self.suite, Suite::All | Suite::A) {
            agents::run(&mut report)?;
        }
        if matches!(self.suite, Suite::All | Suite::B) {
            scale::run(&mut report)?;
        }
        if self.suite == Suite::ChangeSetSigning {
            change_set::run(&mut report)?;
        }
        if self.suite == Suite::History {
            history::run(&mut report)?;
        }
        if self.suite == Suite::Mcp {
            mcp::run(&mut report)?;
        }
        if self.suite == Suite::Projection {
            projection::run(&mut report)?;
        }
        if self.suite == Suite::Proposals {
            proposals::run(&mut report)?;
        }
        if self.suite == Suite::ProxyConcurrency {
            proxy_concurrency::run(&mut report)?;
        }
        let json = serde_json::to_string_pretty(&report)?;
        let markdown = report.markdown()?;
        if let Some(dir) = &self.out {
            fs::create_dir_all(dir)?;
            fs::write(dir.join("bench.json"), &json)?;
            fs::write(dir.join("bench.md"), &markdown)?;
        }
        if crate::cli_contract::is_json() {
            println!("{json}");
        } else if !crate::cli_contract::is_quiet() {
            println!("{markdown}");
        }
        if self.check_regressions {
            if let Some(checks) = &report.projection_checks {
                if !checks["passed"].as_bool().unwrap_or(false) {
                    let failures: Vec<&str> = checks["failures"]
                        .as_array()
                        .map_or_default(|arr| arr.iter().filter_map(Value::as_str).collect());
                    return Err(format!(
                        "Projection regression checks failed ({} failure(s)): {}",
                        failures.len(),
                        failures.join("; ")
                    )
                    .into());
                }
            }
        }
        Ok(())
    }
}

fn version(program: &str) -> Result<String> {
    let output = Command::new(program)
        .arg("--version")
        .output()
        .map_err(|e| format!("cannot run {program} --version: {e}"))?;
    if !output.status.success() {
        return Err(format!("{program} --version failed").into());
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

fn git_head_sha() -> Result<String> {
    let output = Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .output()?;
    if !output.status.success() {
        return Err("git rev-parse failed".into());
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

fn micros(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1e6
}

fn node(i: usize, module: &str) -> SemanticNode {
    SemanticNode {
        id: format!("f{i}"),
        module: module.into(),
        kind: NodeKind::Function,
        name: format!("f{i}"),
        language: "rs".into(),
        file_path: None,
        directive: None,
        order_rank: Some(i as i64),
        leading_trivia: None,
        previous_names: vec![],
        exported: true,
        is_default_export: false,
        contract: Contract {
            signature: format!("pub fn f{i}() -> usize"),
            behavior_tags: vec![],
            signature_spans: vec![],
        },
        body: body(i),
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

fn body(value: usize) -> String {
    format!("pub fn @{{self}}() -> usize {{ {value} }}")
}

fn patch(i: usize, op: GraphOp) -> CausalPatch {
    CausalPatch {
        metadata: std::collections::BTreeMap::new(),
        id: format!("p{i}"),
        author: format!("agent{i}"),
        intent: "bench".into(),
        goal_id: None,
        base_frontier: "F0".into(),
        parents: vec![],
        assumes: vec![],
        mutates: vec![op],
        witnesses: vec![],
        principal: None,
        signature: None,
        read_deps: vec![],
        removed_witnesses: vec![],
        co_signed: false,
        authorization: None,
    }
}
