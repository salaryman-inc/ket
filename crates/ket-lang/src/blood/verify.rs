//! Strict query-v2 verification and a per-session incremental compiler store.
use super::{
    bind, BTreeMap, BloodLanguageAdapter, LanguageAdapter, Path, SandboxPolicy, SemanticGraph,
    SemanticNode, VerificationResult, Witness,
};
use crate::{ProbeRunnerKind, WitnessExecOutput};
use ket_core::{CounterexampleStep, CounterexampleTrace, VerificationTimings, WitnessResult};
use serde_json::Value;
use std::time::Instant;

#[derive(Debug, Default)]
pub(crate) struct Overlay {
    root: Option<tempfile::TempDir>,
    last: Option<SemanticGraph>,
    paths: BTreeMap<String, Vec<String>>,
    written: std::collections::BTreeSet<String>,
    synthetic: bool,
}

impl Overlay {
    fn sync(&mut self, g: &SemanticGraph) -> Result<&Path, String> {
        if self.root.is_none() {
            self.root = Some(tempfile::tempdir().map_err(|e| e.to_string())?);
        }
        let sandbox = self.root.as_ref().unwrap().path();
        let project = sandbox.join("project");
        let root = project.as_path();
        let dirty = if let Some(old) = &self.last {
            crate::warm::blood_delta(old, g)
        } else {
            g.get_modules().into_iter().collect()
        };
        let files = BloodLanguageAdapter.project_modules(g, &dirty)?;
        for m in &dirty {
            if let Some(old_paths) = self.paths.remove(m) {
                for path in old_paths {
                    self.written.remove(&path);
                    std::fs::remove_file(crate::output_path(root, &path)?)
                        .map_err(|e| e.to_string())?;
                }
            }
        }
        for file in files {
            let path = file.file_path.unwrap_or(file.file_name);
            if Path::new(&path)
                .extension()
                .is_none_or(|ext| ext != "blood")
                || !self.written.insert(path.clone())
            {
                return Err(format!("Invalid or duplicate Blood path {path}"));
            }
            crate::write_output_file(root, &path, file.code)?;
            self.paths.entry(file.module_name).or_default().push(path);
        }
        let synthetic =
            !self.written.contains("package.blood") && !self.written.contains("workspace.blood");
        if synthetic && !self.synthetic {
            crate::write_output_file(root, "package.blood", "Package { name: \"ket\" }\n")?;
        }
        if !synthetic && self.synthetic && !self.written.contains("package.blood") {
            std::fs::remove_file(root.join("package.blood")).map_err(|e| e.to_string())?;
        }
        self.synthetic = synthetic;
        self.last = Some(g.clone());
        Ok(sandbox)
    }

    pub(crate) fn verify(
        &mut self,
        g: &SemanticGraph,
        witnesses: &[Witness],
        policy: &SandboxPolicy,
    ) -> VerificationResult {
        let start = Instant::now();
        let mut result = VerificationResult {
            ok: false,
            type_errors: vec![],
            witness_results: vec![],
            sandbox: None,
            timings: VerificationTimings::default(),
        };
        let run = self.run(g, witnesses, policy, &mut result);
        if let Err(err) = run {
            *self = Self::default();
            result
                .type_errors
                .push(format!("Blood verification unavailable: {err}"));
        }
        result.ok =
            result.type_errors.is_empty() && result.witness_results.iter().all(|w| w.passed);
        result.timings.total_ms = start.elapsed().as_secs_f64() * 1000.;
        result
    }

    fn run(
        &mut self,
        g: &SemanticGraph,
        witnesses: &[Witness],
        policy: &SandboxPolicy,
        result: &mut VerificationResult,
    ) -> Result<(), String> {
        let start = Instant::now();
        let root = self.sync(g)?;
        result.timings.projection_ms = start.elapsed().as_secs_f64() * 1000.;
        let run = |args: &[&str]| invoke(root, args, policy);
        let start = Instant::now();
        let check = run(&["check", "--json", "--offline"])?;
        result.timings.typecheck_ms = start.elapsed().as_secs_f64() * 1000.;
        result.sandbox = Some(check.telemetry.clone());
        let report = report(&check)?;
        let diagnostics = report["diagnostics"]
            .as_array()
            .ok_or("Missing blood check diagnostics")?;
        if report["stage"] != "check"
            || report["ok"] != true
            || !check.success
            || !diagnostics.is_empty()
        {
            result
                .type_errors
                .push(format!("blood check: {}", report["diagnostics"]));
            return Ok(());
        }
        let start = Instant::now();
        for w in witnesses.iter().filter(|w| w.id.starts_with("blood:")) {
            let node = g.get_node(&w.id).ok_or("Missing Blood witness")?;
            let name = case_name(g, node)?;
            let path = node.file_path.as_deref().ok_or("Missing Blood case path")?;
            if bind::render(g, node)? != w.code {
                return Err(format!("Stale Blood case {name}"));
            }
            let mut args = vec!["test", "--json", "--offline", "-k", &name, "--exact"];
            if node.name.starts_with("prop ") {
                args.extend(["--seeds", "0:100"]);
            }
            let output = run(&args)?;
            let (passed, mut counterexample) = verdict(&output, &name, path)?;
            if let Some(t) = &mut counterexample {
                t.target_nodes.clone_from(&w.target_nodes);
                t.probe_id = Some(w.id.clone());
            }
            result.witness_results.push(WitnessResult {
                witness_id: w.id.clone(),
                description: w.description.clone(),
                passed,
                error: counterexample.as_ref().and_then(|t| t.raw_excerpt.clone()),
                sandbox: Some(output.telemetry),
                counterexample,
            });
        }
        result.timings.witnesses_ms = start.elapsed().as_secs_f64() * 1000.;
        Ok(())
    }
}

pub(crate) fn case_name(g: &SemanticGraph, n: &SemanticNode) -> Result<String, String> {
    let label = n
        .name
        .strip_prefix("test ")
        .or_else(|| n.name.strip_prefix("prop "))
        .ok_or("Not a Blood test")?;
    let label: String = serde_json::from_str(label).map_err(|_| "Unsupported Blood test label")?;
    let ns = bind::scope(g, n)?;
    Ok(if ns.is_empty() {
        label
    } else {
        format!("{ns}.{label}")
    })
}

fn report(output: &WitnessExecOutput) -> Result<Value, String> {
    if output.timed_out
        || output.stdout_truncated
        || output.stderr_truncated
        || output.exit_code.is_none()
    {
        return Err(format!("Incomplete Blood report: {}", output.status_desc));
    }
    let json: Value = serde_json::from_str(&output.stdout).map_err(|e| {
        format!(
            "Unsupported Blood JSON ({e}): {} {}",
            output.stderr, output.stdout
        )
    })?;
    if json["route"] != "query-v2" {
        return Err(format!(
            "Unsupported Blood report (expected 0.0.26 query-v2): {json}"
        ));
    }
    Ok(json)
}

pub(crate) fn verdict(
    output: &WitnessExecOutput,
    name: &str,
    path: &str,
) -> Result<(bool, Option<CounterexampleTrace>), String> {
    let json = report(output)?;
    validate(&json, output.exit_code, name, path)
}

fn validate(
    json: &Value,
    status: Option<i32>,
    name: &str,
    path: &str,
) -> Result<(bool, Option<CounterexampleTrace>), String> {
    let row = &json["choices"][0];
    let obs = &row["observation"];
    let passed = status == Some(0);
    if json["ok"] != passed
        || json["exit_code"] != i32::from(!passed)
        || status != Some(i32::from(!passed))
        || json["listing"] != false
        || json["picked"] != 1
        || json["executed"] != 1
        || json["passed"] != u8::from(passed)
        || json["failed"] != u8::from(!passed)
        || ["listed", "skipped", "refused", "cached", "omitted"]
            .iter()
            .any(|key| json[*key] != 0)
        || json["choices"].as_array().map(Vec::len) != Some(1)
        || row["name"] != name
        || row["path"] != path
        || row["cached"] != false
        || row["refusal"] != ""
        || json["refusals"].as_array().is_none_or(|v| !v.is_empty())
        || row["reason"] != "Direct"
        || row["depth"] != 0
        || (passed && obs["ran"] != row["cases"])
        || (!passed && obs["detail"].as_str().is_none_or(str::is_empty))
        || obs["budget_reached"] != false
        || obs["ran"].as_u64().unwrap_or_default() == 0
        || obs["stop"] != if passed { "Complete" } else { "Failed" }
    {
        return Err(format!(
            "Expected one executed Blood verdict for {path} {name}: {json}"
        ));
    }
    Ok((passed, (!passed).then(|| trace(json))))
}

pub(crate) fn trace(json: &Value) -> CounterexampleTrace {
    let row = &json["choices"][0];
    let obs = &row["observation"];
    let text = |v: &Value| v.as_str().filter(|s| !s.is_empty()).map(str::to_owned);
    let raw = ["detail", "stdout", "stderr"]
        .iter()
        .filter_map(|k| text(&obs[*k]))
        .collect::<Vec<_>>()
        .join("\n");
    let mut steps = vec![];
    for line in raw.lines() {
        let Some((num, transition)) = line.trim().split_once(". ") else {
            continue;
        };
        let Ok(step) = num.parse() else { continue };
        let Some((before, state)) = transition.rsplit_once(" --> ") else {
            continue;
        };
        steps.push(CounterexampleStep {
            step,
            state: state.into(),
            action: before.split_once(" -- ").map(|(_, a)| a.into()),
        });
    }
    let reduced = text(&obs["reduced"]);
    CounterexampleTrace {
        runner_kind: if steps.is_empty() {
            "blood-test"
        } else {
            "blood-model"
        }
        .into(),
        probe_id: None,
        property_name: text(&row["name"]),
        seed: obs["seed"].as_u64().map(|v| v.to_string()),
        shrunk: reduced.is_some(),
        minimal_input: reduced.or_else(|| text(&obs["original"])),
        steps,
        invariant_violated: raw
            .lines()
            .find(|s| s.starts_with("FAIL ") || s.contains("got violated"))
            .map(str::to_owned),
        spec_file: text(&row["path"]),
        target_nodes: vec![],
        replay_code: text(&obs["rerun"]),
        raw_excerpt: Some(raw),
    }
}

pub(crate) fn probe(p: &crate::BehavioralProbeConfig) -> Result<Vec<String>, String> {
    if !p.command.is_empty()
        || p.spec_files.len() != 1
        || Path::new(&p.spec_files[0])
            .extension()
            .is_none_or(|ext| ext != "blood")
        || p.id.is_empty()
        || p.max_steps.is_some()
        || p.max_examples == Some(0)
        || (p.kind == ProbeRunnerKind::BloodModel && p.max_examples.is_some())
    {
        return Err("Blood probes require an exact namespace.test id and one .blood specFiles path; custom commands and maxSteps are unsupported".into());
    }
    let mut argv = vec![
        "blood".into(),
        "test".into(),
        "--json".into(),
        "--offline".into(),
        "-k".into(),
        p.id.clone(),
        "--exact".into(),
    ];
    if p.kind == ProbeRunnerKind::BloodProperty {
        if let Some(seed) = p.seed {
            argv.extend([
                "--seeds".into(),
                format!("{seed}:{}", p.max_examples.unwrap_or(1)),
            ]);
        } else if let Some(count) = p.max_examples {
            argv.extend(["--seeds".into(), count.to_string()]);
        }
    }
    Ok(argv)
}

/// Blood rejects stores inside the checkout. Only the enclosing sandbox is writable.
/// The shell sees a constant script and receives every test name as a positional argument.
fn invoke(root: &Path, args: &[&str], policy: &SandboxPolicy) -> Result<WitnessExecOutput, String> {
    let policy = policy
        .clone()
        .with_extra_env("HOME", root.to_string_lossy())
        .with_extra_env("BLOOD_TOOLCHAIN", "local")
        .with_extra_env("BLOOD_JOBS", "2")
        .with_extra_env("BLOOD_NO_VERDICT_CACHE", "1");
    let mut shell = vec!["-c", r#"cd project && exec blood "$@""#, "blood"];
    shell.extend_from_slice(args);
    crate::run_sandboxed_witness_with_policy("sh", &shell, root, &policy)
        .map_err(|e| format!("Cannot run blood: {e}"))
}

pub(crate) fn run_probe(
    graph: &SemanticGraph,
    argv: &[String],
    policy: &SandboxPolicy,
) -> Result<WitnessExecOutput, String> {
    let mut overlay = Overlay::default();
    let root = overlay.sync(graph)?;
    invoke(
        root,
        &argv[1..].iter().map(String::as_str).collect::<Vec<_>>(),
        policy,
    )
}

#[cfg(test)]
mod tests {
    use super::{validate, Overlay};
    use crate::{BloodLanguageAdapter, LanguageAdapter};
    use serde_json::json;
    use std::fs;

    #[test]
    fn exact_case_evidence_rejects_ambiguous_or_incomplete_reports() {
        let report = json!({"ok":false,"exit_code":1,"listing":false,"picked":1,"executed":1,"passed":0,"failed":1,
            "listed":0,"skipped":0,"refused":0,"cached":0,"omitted":0,"refusals":[],
            "choices":[{"name":"demo.limit","path":"a.blood","depth":0,"reason":"Direct","cached":false,
            "refusal":"","cases":1,"observation":{"ran":1,"stop":"Failed","budget_reached":false,"detail":"assertion_failed"}}]});
        let check =
            |value: &serde_json::Value, status| validate(value, status, "demo.limit", "a.blood");
        assert!(!check(&report, Some(1)).unwrap().0);
        for status in [None, Some(0), Some(2)] {
            assert!(check(&report, status).is_err());
        }
        for path in [
            "/executed",
            "/failed",
            "/choices/0/name",
            "/choices/0/path",
            "/choices/0/observation/stop",
            "/choices/0/observation/ran",
            "/refused",
            "/skipped",
            "/cached",
        ] {
            let mut bad = report.clone();
            *bad.pointer_mut(path).unwrap() = json!(null);
            assert!(check(&bad, Some(1)).is_err(), "{path}");
        }
        let mut duplicate = report.clone();
        duplicate["choices"]
            .as_array_mut()
            .unwrap()
            .push(report["choices"][0].clone());
        assert!(check(&duplicate, Some(1)).is_err());
    }

    #[test]
    fn merkle_delta_leaves_untouched_files_alone() {
        let dir = tempfile::tempdir().unwrap();
        for file in ["a.blood", "b.blood"] {
            fs::write(dir.path().join(file), "namespace demo\n").unwrap();
        }
        let mut overlay = Overlay::default();
        let graph = || BloodLanguageAdapter.ingest(dir.path()).unwrap().graph;
        let project = overlay.sync(&graph()).unwrap().join("project");
        let b = project.join("b.blood");
        let original = fs::File::open(&b).unwrap();
        original.set_modified(std::time::UNIX_EPOCH).unwrap();
        fs::write(dir.path().join("a.blood"), "namespace changed\n").unwrap();
        overlay.sync(&graph()).unwrap();
        assert_eq!(
            fs::metadata(&b).unwrap().modified().unwrap(),
            std::time::UNIX_EPOCH
        );
        assert_eq!(
            fs::read_to_string(project.join("a.blood")).unwrap(),
            "namespace changed\n"
        );
        fs::remove_file(dir.path().join("b.blood")).unwrap();
        overlay.sync(&graph()).unwrap();
        assert!(!b.exists());
    }
}
