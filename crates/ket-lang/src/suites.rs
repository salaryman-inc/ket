//! File witnesses are derived from each graph, never stored as executable inline
//! code in a signed patch. This keeps selection correct across replay and deletion.
use crate::{asset_bytes, run_sandboxed_witness, verification::Workspace, LanguageRegistry};
use ket_core::{
    resolve_template, NodeKind, SemanticGraph, VerificationResult, Witness, WitnessResult,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Ord, PartialOrd, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Runner {
    Vitest,
    Jest,
    Pytest,
    Cargo,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct TestPolicy {
    pub runners: BTreeMap<Runner, Vec<String>>,
    pub red_to_green: bool,
    pub probes: Vec<Vec<String>>,
    pub timeout_seconds: Option<u64>,
}

impl TestPolicy {
    pub fn require_trust(&self) -> Result<(), String> {
        if (!self.runners.is_empty() || !self.probes.is_empty())
            && std::env::var_os("KET_TRUST_PROJECT_RUNNERS").as_deref() != Some("1".as_ref())
        {
            return Err("Project runners disabled. Review .ket/config.json and the project before setting KET_TRUST_PROJECT_RUNNERS=1".into());
        }
        for cmd in self.runners.values().chain(&self.probes) {
            if cmd.first().is_none_or(String::is_empty) {
                return Err("Expected non-empty test command argv".into());
            }
        }
        Ok(())
    }

    fn timeout(&self) -> Duration {
        Duration::from_secs(self.timeout_seconds.unwrap_or(60).clamp(1, 3600))
    }
}

fn python_file(path: &str) -> bool {
    Path::new(path)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("py"))
}

pub fn standalone_test(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or(path);
    (python_file(file) && (file.starts_with("test_") || file.ends_with("_test.py")))
        || [
            ".test.ts",
            ".test.tsx",
            ".spec.ts",
            ".spec.tsx",
            ".spec.js",
            ".test.js",
        ]
        .iter()
        .any(|s| file.ends_with(s))
}

#[derive(Debug)]
struct Suite {
    witness: Witness,
    node: String,
    selector: String,
    language: &'static str,
}

fn relative_file(path: &str, specifier: &str) -> Option<String> {
    if !specifier.starts_with('.') {
        return None;
    }
    let mut parts: Vec<_> = path.split('/').collect();
    parts.pop();
    for part in specifier.split('/') {
        match part {
            "" | "." => (),
            ".." => {
                parts.pop()?;
            }
            _ => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

/// Resolve imports against the candidate graph even when files do not yet
/// exist on disk. Fall back to all matching symbols for ambiguous references.
fn targets_for(graph: &SemanticGraph, language: &str, path: &str, code: &str) -> BTreeSet<String> {
    let mut targets = BTreeSet::new();
    let mut bound = BTreeSet::new();
    if language == "ts" {
        for import in crate::ts::parse_ts_with_oxc(path, code).imports {
            let Some(file) = relative_file(path, &import.specifier) else {
                continue;
            };
            let stem = file.strip_suffix(".js").unwrap_or(&file);
            let module = crate::ts::file_to_ts_module(Path::new(""), Path::new(stem));
            let mut symbols = graph.get_nodes_by_module(&module);
            if symbols.is_empty() {
                symbols = graph.get_nodes_by_module(&format!("{module}__index"));
            }
            for symbol in symbols {
                if symbol.language == "ts"
                    && match import.imported_name.as_str() {
                        "default" => symbol.is_default_export,
                        "*" => symbol.exported,
                        name => name == symbol.name,
                    }
                {
                    bound.insert(import.imported_name.clone());
                    bound.insert(import.local_name.clone());
                    targets.insert(symbol.id.clone());
                }
            }
        }
        for literal in code.split(['\'', '"']).skip(1).step_by(2) {
            let Some(file) = relative_file(path, literal) else {
                continue;
            };
            for target in [
                file.clone(),
                format!("{file}.js"),
                format!("{file}/index.js"),
            ] {
                if let Some(asset) = graph.find_by_module_and_name("__assets__", &target) {
                    targets.insert(asset.id.clone());
                }
            }
        }
    } else if language == "py" {
        for (alias, (module, name)) in crate::python::parse_py_imports(code).0 {
            if let Some(symbol) = graph.find_by_module_and_name(&module.replace('.', "__"), &name) {
                bound.insert(name);
                bound.insert(alias);
                targets.insert(symbol.id.clone());
            }
        }
    }
    for ident in code
        .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '$')
        .filter(|word| !word.is_empty() && !bound.contains(*word))
    {
        for symbol in graph.find_by_name(ident) {
            if symbol.language == language {
                targets.insert(symbol.id.clone());
            }
        }
    }
    targets
}

fn discover(graph: &SemanticGraph) -> Result<Vec<Suite>, String> {
    let mut suites = vec![];
    for node in graph.nodes.values() {
        let Some(path) = node.file_path.as_deref() else {
            continue;
        };
        let (language, cases) = if standalone_test(path) && node.kind == NodeKind::Asset {
            let Ok(source) = String::from_utf8(asset_bytes(node)?) else {
                continue;
            };
            (
                if python_file(path) { "py" } else { "ts" },
                vec![(format!("./{path}"), source)],
            )
        } else if node.language == "rs"
            && (node.body.contains("#[test]")
                || node
                    .leading_trivia
                    .as_deref()
                    .is_some_and(|s| s.contains("#[test]")))
        {
            let text = format!(
                "{}\n{}",
                node.leading_trivia.as_deref().unwrap_or_default(),
                resolve_template(&node.body, graph, Some(node))?
            );
            ("rs", crate::rust_lang::test_cases(&text))
        } else {
            continue;
        };
        for (selector, code) in cases {
            let mut targets = targets_for(graph, language, path, &code);
            if language != "rs" || node.kind != NodeKind::Statement || targets.is_empty() {
                targets.insert(node.id.clone());
            }
            if language == "rs" && node.kind == NodeKind::Function {
                targets.extend(node.edges.iter().map(|e| e.to.clone()));
            }
            let id = if language == "rs" {
                format!("suite:{path}:{selector}")
            } else {
                format!("suite:{path}")
            };
            suites.push(Suite {
                witness: Witness {
                    id,
                    description: selector.clone(),
                    code,
                    target_nodes: targets.into_iter().collect(),
                },
                selector,
                node: node.id.clone(),
                language,
            });
        }
    }
    Ok(suites)
}

pub fn discover_witnesses(graph: &SemanticGraph) -> Result<Vec<Witness>, String> {
    Ok(discover(graph)?.into_iter().map(|s| s.witness).collect())
}

fn projected(registry: &LanguageRegistry, graph: &SemanticGraph) -> Result<Workspace, String> {
    let workspace = Workspace::new(graph, &["package.json", "Cargo.toml", "pyproject.toml"])?;
    let files = registry.export_polyglot_graph(graph, &workspace.sources)?;
    let files = files.into_iter().map(Into::into).collect::<Vec<_>>();
    workspace.link_dependencies(&files)?;
    Ok(workspace)
}

fn execute(
    root: &Path,
    command: &[String],
    selector: Option<&str>,
    timeout: Duration,
) -> Result<crate::WitnessExecOutput, String> {
    let (program, args) = command.split_first().ok_or("Missing test command")?;
    let args: Vec<_> = args.iter().map(String::as_str).chain(selector).collect();
    let out = run_sandboxed_witness(program, &args, root, timeout)
        .map_err(|e| format!("Cannot run {program}: {e}"))?;
    if out.timed_out || out.exit_code.is_none() {
        return Err(format!("{program}: {}", out.status_desc));
    }
    Ok(out)
}

impl Runner {
    const fn language(self) -> &'static str {
        match self {
            Self::Vitest | Self::Jest => "ts",
            Self::Pytest => "py",
            Self::Cargo => "rs",
        }
    }

    fn run(
        self,
        workspace: &Workspace,
        cmd: &[String],
        suite: &Suite,
        timeout: Duration,
    ) -> Result<WitnessResult, String> {
        let output = execute(&workspace.root, cmd, Some(&suite.selector), timeout)?;
        if self == Self::Cargo {
            let ran = output.stdout.lines().any(|line| {
                line.starts_with("test ")
                    && line.contains(&suite.selector)
                    && (line.ends_with(" ... ok") || line.ends_with(" ... FAILED"))
            });
            if !ran {
                return Err(format!(
                    "Cargo did not run {}: {}",
                    suite.selector, output.stderr
                ));
            }
        }
        if !output.success && output.exit_code != Some(if self == Self::Cargo { 101 } else { 1 }) {
            return Err(format!(
                "{self:?}: {} {}",
                output.status_desc, output.stderr
            ));
        }
        Ok(WitnessResult {
            witness_id: suite.witness.id.clone(),
            description: format!("{self:?} {}", suite.selector),
            passed: output.success,
            error: (!output.success)
                .then(|| format!("{}: {}{}", output.status_desc, output.stdout, output.stderr)),
        })
    }
}

impl TestPolicy {
    /// Compare against both cones so deleting a dependency still runs its callers.
    pub fn verify_suites(
        &self,
        registry: &LanguageRegistry,
        base: &SemanticGraph,
        red_base: &SemanticGraph,
        candidate: &SemanticGraph,
        result: &mut VerificationResult,
    ) -> Result<(), String> {
        self.require_trust()?;
        if self.runners.is_empty() || !result.ok {
            return Ok(());
        }
        let start = Instant::now();
        let changed = base.diff_node_ids(candidate);
        let previous = discover_witnesses(base)?;
        let old_selected = base.select_affected_witnesses(&changed, &previous);
        let suites = discover(candidate)?;
        let witnesses = suites.iter().map(|s| s.witness.clone()).collect::<Vec<_>>();
        let selected: BTreeSet<_> = candidate
            .select_affected_witnesses(&changed, &witnesses)
            .into_iter()
            .chain(old_selected)
            .map(|w| &w.id)
            .collect();
        let mut green = None;
        for suite in suites
            .iter()
            .filter(|s| selected.contains(&s.witness.id) || changed.contains(&s.node))
        {
            for (runner, cmd) in self
                .runners
                .iter()
                .filter(|(r, _)| r.language() == suite.language)
            {
                if self.red_to_green
                    && !previous
                        .iter()
                        .any(|w| w.id == suite.witness.id && w.code == suite.witness.code)
                {
                    let mut red = red_base.clone();
                    red.upsert_node(
                        candidate
                            .get_node(&suite.node)
                            .ok_or("Missing test node")?
                            .clone(),
                    );
                    let workspace = projected(registry, &red)?;
                    let mut check = runner.run(&workspace, cmd, suite, self.timeout())?;
                    if check.passed {
                        check.passed = false;
                        check.error = Some(
                            "Red-to-green rejected: already passes on the base frontier".into(),
                        );
                        result.ok = false;
                        result.witness_results.push(check);
                        continue;
                    }
                }
                if green.is_none() {
                    green = Some(projected(registry, candidate)?);
                }
                let check = runner.run(green.as_ref().unwrap(), cmd, suite, self.timeout())?;
                result.ok &= check.passed;
                result.witness_results.push(check);
            }
        }
        let ms = start.elapsed().as_secs_f64() * 1000.0;
        result.timings.witnesses_ms += ms;
        result.timings.total_ms += ms;
        Ok(())
    }

    /// Only a completed process reporting failure is evidence for rollback.
    pub fn probe(
        &self,
        registry: &LanguageRegistry,
        graph: &SemanticGraph,
    ) -> Result<Option<String>, String> {
        self.require_trust()?;
        let workspace = projected(registry, graph)?;
        for (index, command) in self.probes.iter().enumerate() {
            let output = execute(&workspace.root, command, None, self.timeout())?;
            if !output.success {
                return Ok(Some(format!(
                    "Loop-2 probe {} failed: {}",
                    index + 1,
                    output.status_desc
                )));
            }
        }
        Ok(None)
    }
}
