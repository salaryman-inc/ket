use crate::registry::{
    LanguageAdapter, LanguageBindRequest, LanguageBindResult, LanguageIngestOutput,
};
use crate::sandbox::{
    aggregate_sandbox_telemetry, merge_sandbox_telemetry, run_sandboxed_witness_with_policy,
    SandboxPolicy, DEFAULT_COMPILER_MEMORY_BYTES, DEFAULT_COMPILER_TIMEOUT,
};
use ket_core::{
    resolve_template, ModuleName, ProjectedModule, SandboxTelemetry, SemanticGraph,
    VerificationResult, VerificationTimings, Witness, WitnessResult,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;
use std::time::Instant;
pub(crate) fn resolve_py_import_module(current_rel_path: &str, specifier: &str) -> String {
    let dots = specifier.bytes().take_while(|&b| b == b'.').count();
    let suffix = &specifier[dots..];
    if dots == 0 {
        return specifier.replace('.', "__");
    }
    let clean_rel = current_rel_path.trim_start_matches("./");
    let parts: Vec<&str> = clean_rel.split('/').collect();
    let pkg_parts: Vec<&str> = if parts.len() > 1 {
        parts[..parts.len() - 1].to_vec()
    } else {
        Vec::new()
    };
    let pops = dots.saturating_sub(1);
    let keep = pkg_parts.len().saturating_sub(pops);
    let mut resolved: Vec<&str> = pkg_parts[..keep].to_vec();
    if !suffix.is_empty() {
        for seg in suffix.split('.') {
            if !seg.is_empty() {
                resolved.push(seg);
            }
        }
    }
    resolved.join("__")
}
#[derive(Debug, Default)]
pub struct PythonLanguageAdapter;

pub(crate) type ParsedPyImports = BTreeMap<String, (String, String)>;

pub(super) fn imports(source: &str) -> Result<ParsedPyImports, String> {
    if !source.contains("import") {
        return Ok(BTreeMap::new());
    }
    crate::official::analyze("py", "imports", "", source)
}

const PY_IMPORTS_BATCH_MAX_FILES: usize = 128;
const PY_IMPORTS_BATCH_MAX_BYTES: usize = 1024 * 1024;

pub(crate) fn imports_batch(sources: &[&str]) -> Result<Vec<ParsedPyImports>, String> {
    if sources.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = vec![BTreeMap::new(); sources.len()];
    let mut pending: Vec<(usize, &str)> = Vec::new();
    for (idx, &source) in sources.iter().enumerate() {
        if source.contains("import") {
            pending.push((idx, source));
        }
    }
    if pending.is_empty() {
        return Ok(out);
    }
    if pending.len() == 1 {
        let (idx, source) = pending[0];
        out[idx] = crate::official::analyze("py", "imports", "", source)?;
        return Ok(out);
    }
    let mut pos = 0usize;
    let mut batch_supported = true;
    while pos < pending.len() {
        let start = pos;
        let mut bytes = 0usize;
        while pos < pending.len() && pos - start < PY_IMPORTS_BATCH_MAX_FILES {
            let len = pending[pos].1.len();
            if pos > start && bytes.saturating_add(len) > PY_IMPORTS_BATCH_MAX_BYTES {
                break;
            }
            bytes = bytes.saturating_add(len);
            pos += 1;
        }
        let chunk = &pending[start..pos];
        if batch_supported && chunk.len() > 1 {
            let payload: Vec<&str> = chunk.iter().map(|&(_, s)| s).collect();
            match crate::official::request::<Vec<BTreeMap<String, (String, String)>>>(
                "py",
                "plugin/analyze",
                &serde_json::json!({ "kind": "imports_batch", "files": payload }),
            ) {
                Ok(parsed) if parsed.len() == chunk.len() => {
                    for ((idx, _), imps) in chunk.iter().zip(parsed) {
                        out[*idx] = imps;
                    }
                    continue;
                }
                Ok(_) => {
                    batch_supported = false;
                }
                Err(err)
                    if err.contains("Unknown analysis")
                        || err.contains("Oversized plugin response") =>
                {
                    if err.contains("Unknown analysis") {
                        batch_supported = false;
                    }
                }
                Err(err) => return Err(err),
            }
        }
        for &(idx, source) in chunk {
            out[idx] = crate::official::analyze("py", "imports", "", source)?;
        }
    }
    Ok(out)
}

impl LanguageAdapter for PythonLanguageAdapter {
    crate::official::proxy!("py");
    fn export_to_dir(&self, graph: &SemanticGraph, out_dir: &Path) -> Result<Vec<String>, String> {
        fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
        let mut written = Vec::new();
        for m in self.project(graph)? {
            let dest = crate::files::write_output_file(
                out_dir,
                m.file_path.as_deref().unwrap_or(&m.file_name),
                &m.code,
            )?;
            written.push(dest.to_string_lossy().to_string());
        }
        Ok(written)
    }

    fn verify(
        &self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
    ) -> Result<VerificationResult, String> {
        self.verify_with_sandbox(graph, witnesses, &SandboxPolicy::default())
    }

    fn verify_with_sandbox(
        &self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        policy: &SandboxPolicy,
    ) -> Result<VerificationResult, String> {
        let t0 = Instant::now();
        let projected = self.project(graph)?;
        let workspace = crate::verification::Workspace::new(graph, &["pyproject.toml", ".venv"])?;
        let written = workspace.write(&projected)?;
        let proj_ms = t0.elapsed().as_secs_f64() * 1000.0;
        if written.is_empty() {
            return Ok(VerificationResult {
                ok: true,
                type_errors: vec![],
                witness_results: vec![],
                timings: VerificationTimings {
                    projection_ms: proj_ms,
                    typecheck_ms: 0.0,
                    witnesses_ms: 0.0,
                    total_ms: proj_ms,
                    ..VerificationTimings::default()
                },
                sandbox: None,
            });
        }

        let t_type = Instant::now();
        let mut type_errors = Vec::new();
        let mut compiler_telemetry: Option<SandboxTelemetry> = None;
        let compiler_policy =
            policy.for_compiler(DEFAULT_COMPILER_TIMEOUT, DEFAULT_COMPILER_MEMORY_BYTES);
        for file in &written {
            let interpreter = python_interpreter(&workspace, file);
            let project = workspace
                .ancestors(file)
                .find(|dir| dir.join("pyproject.toml").is_file());
            let check_dir = project.unwrap_or(&workspace.root);
            let file_str = file.to_string_lossy().into_owned();
            let dir_str = check_dir.to_string_lossy().into_owned();
            let run = if project.is_some() || Path::new(&interpreter).is_absolute() {
                run_sandboxed_witness_with_policy(
                    &interpreter,
                    &["-I", "-B", "-c", CHECK_PROJECT_IMPORTS, &file_str, &dir_str],
                    &workspace.root,
                    &compiler_policy,
                )
            } else {
                run_sandboxed_witness_with_policy(
                    &interpreter,
                    &["-I", "-B", "-c", CHECK_SYNTAX_ONLY, &file_str],
                    &workspace.root,
                    &compiler_policy,
                )
            };
            match run {
                Ok(out) => {
                    compiler_telemetry =
                        merge_sandbox_telemetry(compiler_telemetry, Some(out.telemetry));
                    if !out.success {
                        let msg = format!("{}\n{}", out.stdout, out.stderr).trim().to_string();
                        type_errors.push(if out.timed_out || msg.is_empty() {
                            out.status_desc
                        } else {
                            msg
                        });
                    }
                }
                Err(e) => {
                    type_errors.push(format!("Python interpreter unavailable (fail-closed): {e}"));
                    break;
                }
            }
        }
        let type_ms = t_type.elapsed().as_secs_f64() * 1000.0;

        let t_wit = Instant::now();
        let mut witness_results = Vec::new();
        let py_witnesses: Vec<&Witness> = witnesses
            .iter()
            .filter(|w| {
                w.target_nodes.is_empty()
                    || w.target_nodes
                        .iter()
                        .any(|id| graph.get_node(id).is_some_and(|n| n.language == "py"))
            })
            .collect();

        if type_errors.is_empty() && !py_witnesses.is_empty() {
            let mut import_lines = Vec::new();
            for m in &projected {
                if let Some(py_mod) = ket_module_to_py_import(&m.module_name) {
                    import_lines.push(format!("from {py_mod} import *"));
                }
            }
            let imports_header = format!(
                "import sys, os\nsys.path.insert(0, os.path.join(os.getcwd(), 'src'))\n{}",
                import_lines.join("\n")
            );
            for (idx, w) in py_witnesses.iter().enumerate() {
                let code = resolve_template(&w.code, graph, None)?;
                let harness = workspace.sources.join(format!("_ket_witness_{idx}.py"));
                fs::write(&harness, format!("{imports_header}\n{code}\n"))
                    .map_err(|e| e.to_string())?;
                let harness_str = harness.to_string_lossy().to_string();
                let target = w
                    .target_nodes
                    .iter()
                    .filter_map(|id| graph.get_node(id))
                    .find(|n| n.language == "py")
                    .and_then(|n| n.file_path.as_ref())
                    .map_or_else(|| written[0].clone(), |rel| workspace.sources.join(rel));
                let interpreter = python_interpreter(&workspace, &target);
                let run = run_sandboxed_witness_with_policy(
                    &interpreter,
                    &[&harness_str],
                    &workspace.root,
                    policy,
                );
                match run {
                    Ok(out) => {
                        let passed = out.success;
                        let err = if passed {
                            None
                        } else {
                            let combined =
                                format!("{}\n{}", out.stdout, out.stderr).trim().to_string();
                            Some(if out.timed_out || combined.is_empty() {
                                out.status_desc
                            } else {
                                combined
                            })
                        };
                        witness_results.push(WitnessResult {
                            witness_id: w.id.clone(),
                            description: w.description.clone(),
                            passed,
                            error: err,
                            sandbox: Some(out.telemetry),
                            counterexample: None,
                        });
                    }
                    Err(e) => {
                        witness_results.push(WitnessResult {
                            witness_id: w.id.clone(),
                            description: w.description.clone(),
                            passed: false,
                            error: Some(format!(
                                "Python interpreter unavailable (fail-closed): {e}"
                            )),
                            sandbox: None,
                            counterexample: None,
                        });
                    }
                }
            }
        }
        let wit_ms = t_wit.elapsed().as_secs_f64() * 1000.0;
        let sandbox = merge_sandbox_telemetry(
            compiler_telemetry,
            aggregate_sandbox_telemetry(&witness_results),
        );
        Ok(VerificationResult {
            ok: type_errors.is_empty() && witness_results.iter().all(|r| r.passed),
            type_errors,
            witness_results,
            timings: VerificationTimings {
                projection_ms: proj_ms,
                typecheck_ms: type_ms,
                witnesses_ms: wit_ms,
                total_ms: t0.elapsed().as_secs_f64() * 1000.0,
                ..VerificationTimings::default()
            },
            sandbox,
        })
    }
}

pub(crate) const CHECK_SYNTAX_ONLY: &str = r"
import sys
path = sys.argv[1]
with open(path, 'rb') as source:
    compile(source.read(), path, 'exec', dont_inherit=True)
";

pub(crate) const CHECK_PROJECT_IMPORTS: &str = r"
import ast, importlib.util, os, sys
path = sys.argv[1]
project_dir = sys.argv[2] if len(sys.argv) > 2 else os.path.dirname(path)
base_path = list(sys.path)
with open(path, 'rb') as source:
    raw = source.read()
compile(raw, path, 'exec', dont_inherit=True)
tree = ast.parse(raw, filename=path)
try:
    sys.path[:] = [os.path.dirname(path), os.path.join(project_dir, 'src')] + base_path
    for stmt in tree.body:
        if isinstance(stmt, ast.Import):
            names = [alias.name for alias in stmt.names]
        elif isinstance(stmt, ast.ImportFrom) and not stmt.level:
            names = [stmt.module]
        else:
            continue
        for name in names:
            package = name.partition('.')[0]
            if importlib.util.find_spec(package) is None:
                raise ModuleNotFoundError(package)
finally:
    sys.path[:] = base_path
";

fn default_system_python() -> &'static str {
    static CACHED: OnceLock<&'static str> = OnceLock::new();
    CACHED.get_or_init(|| {
        if cfg!(windows)
            || crate::sandbox::output_guarded_command(Command::new("python").arg("--version"))
                .is_ok()
        {
            "python"
        } else {
            "python3"
        }
    })
}

pub(crate) fn python_interpreter_in(root: &Path, original: Option<&Path>, file: &Path) -> String {
    if let Ok(custom) = std::env::var("KET_PYTHON_CMD") {
        if !custom.trim().is_empty() {
            return custom.trim().to_owned();
        }
    }
    if let Some(orig) = original {
        for dir in crate::verification::ancestors_in(root, file) {
            let Ok(relative) = dir.strip_prefix(root) else {
                continue;
            };
            let venv = orig.join(relative).join(".venv");
            if venv.is_dir() {
                for executable in ["Scripts/python.exe", "bin/python", "bin/python3"] {
                    let path = venv.join(executable);
                    if path.is_file() {
                        return path.to_string_lossy().into_owned();
                    }
                }
                return venv.join("bin/python").to_string_lossy().into_owned();
            }
        }
    }
    default_system_python().into()
}

fn python_interpreter(workspace: &crate::verification::Workspace, file: &Path) -> String {
    python_interpreter_in(&workspace.root, workspace.original.as_deref(), file)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_python_witnesses(
    graph: &SemanticGraph,
    root: &Path,
    sources: &Path,
    original: Option<&Path>,
    module_names: &[ModuleName],
    default_file: &Path,
    witnesses: &[Witness],
    policy: &SandboxPolicy,
) -> Result<Vec<WitnessResult>, String> {
    let py_witnesses: Vec<&Witness> = witnesses
        .iter()
        .filter(|w| {
            w.target_nodes.is_empty()
                || w.target_nodes
                    .iter()
                    .any(|id| graph.get_node(id).is_some_and(|n| n.language == "py"))
        })
        .collect();
    if py_witnesses.is_empty() {
        return Ok(vec![]);
    }
    let mut import_lines = Vec::new();
    for module_name in module_names {
        if let Some(py_mod) = ket_module_to_py_import(module_name) {
            import_lines.push(format!("from {py_mod} import *"));
        }
    }
    let imports_header = format!(
        "import sys, os\nsys.path.insert(0, os.path.join(os.getcwd(), 'src'))\n{}",
        import_lines.join("\n")
    );
    let mut witness_results = Vec::with_capacity(py_witnesses.len());
    for (idx, w) in py_witnesses.iter().enumerate() {
        let code = resolve_template(&w.code, graph, None)?;
        let harness = sources.join(format!("_ket_witness_{idx}.py"));
        fs::write(&harness, format!("{imports_header}\n{code}\n")).map_err(|e| e.to_string())?;
        let harness_str = harness.to_string_lossy().to_string();
        let target = w
            .target_nodes
            .iter()
            .filter_map(|id| graph.get_node(id))
            .find(|n| n.language == "py")
            .and_then(|n| n.file_path.as_ref())
            .map_or_else(|| default_file.to_path_buf(), |rel| sources.join(rel));
        let interpreter = python_interpreter_in(root, original, &target);
        let run =
            run_sandboxed_witness_with_policy(&interpreter, &["-B", &harness_str], root, policy);
        let _ = fs::remove_file(&harness);
        match run {
            Ok(out) => {
                let passed = out.success;
                let err = if passed {
                    None
                } else {
                    let combined = format!("{}\n{}", out.stdout, out.stderr).trim().to_string();
                    Some(if out.timed_out || combined.is_empty() {
                        out.status_desc
                    } else {
                        combined
                    })
                };
                witness_results.push(WitnessResult {
                    witness_id: w.id.clone(),
                    description: w.description.clone(),
                    passed,
                    error: err,
                    sandbox: Some(out.telemetry),
                    counterexample: None,
                });
            }
            Err(e) => {
                witness_results.push(WitnessResult {
                    witness_id: w.id.clone(),
                    description: w.description.clone(),
                    passed: false,
                    error: Some(format!("Python interpreter unavailable (fail-closed): {e}")),
                    sandbox: None,
                    counterexample: None,
                });
            }
        }
    }
    Ok(witness_results)
}
fn ket_module_to_py_import(module: &str) -> Option<String> {
    let trimmed = module
        .strip_suffix("____init__")
        .or_else(|| (module == "__init__").then_some(""))
        .unwrap_or(module);
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.replace("__", "."))
}
