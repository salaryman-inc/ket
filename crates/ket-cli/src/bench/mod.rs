mod agents;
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
#[serde(rename_all = "lowercase")]
enum Suite {
    All,
    A,
    B,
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
    /// Write both bench.json and bench.md to this directory
    #[arg(long)]
    #[serde(skip)]
    out: Option<PathBuf>,
    /// Print JSON instead of Markdown to stdout
    #[arg(long)]
    #[serde(skip)]
    json: bool,
}

#[derive(Debug, Serialize)]
struct Report<'a> {
    schema_version: u8,
    options: &'a Options,
    environment: BTreeMap<&'static str, String>,
    rows: Vec<Row>,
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
        for suite in [Suite::A, Suite::B] {
            let mut rows: Vec<_> = self.rows.iter().filter(|r| r.suite == suite).collect();
            if rows.is_empty() {
                continue;
            }
            rows.sort_by_key(|r| r.workload);
            writeln!(md, "\n## Suite {suite:?}\n")?;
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
                        match v.as_f64() {
                            Some(x) if v.is_f64() => write!(md, " {x:.3} |")?,
                            Some(_) => write!(md, " {v} |")?,
                            None => md.push_str(" — |"),
                        }
                    }
                    md.push('\n');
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
        if self.suite != Suite::B {
            environment.insert("rustc", version("rustc")?);
            if self.jj {
                environment.insert("jj", version("jj")?);
                environment.insert("mergiraf", version("mergiraf")?);
            } else {
                environment.insert("jj + Mergiraf", "skipped (enable with --jj)".into());
            }
        }
        let mut report = Report {
            schema_version: 1,
            options: self,
            environment,
            rows: vec![],
        };
        if self.suite != Suite::B {
            agents::run(&mut report)?;
        }
        if self.suite != Suite::A {
            scale::run(&mut report)?;
        }
        let json = serde_json::to_string_pretty(&report)?;
        let markdown = report.markdown()?;
        if let Some(dir) = &self.out {
            fs::create_dir_all(dir)?;
            fs::write(dir.join("bench.json"), &json)?;
            fs::write(dir.join("bench.md"), &markdown)?;
        }
        println!("{}", if self.json { json } else { markdown });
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
        external_imports: vec![],
        symbol_spans: vec![],
        span_indexed: false,
        assumptions: vec![],
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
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
