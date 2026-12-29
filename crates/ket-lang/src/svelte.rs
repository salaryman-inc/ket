use crate::registry::{
    LanguageAdapter, LanguageBindRequest, LanguageBindResult, LanguageIngestOutput,
};
use crate::ts::{check_typescript, run_ts_witnesses, ts_workspace, TypeScriptLanguageAdapter};

use ket_core::{
    ModuleName, ProjectedModule, SemanticGraph, VerificationResult, VerificationTimings, Witness,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::Instant;
pub(crate) fn script(source: &str) -> Result<String, String> {
    crate::official::analyze("svelte", "script", "", source)
}
#[derive(Debug, Default)]
pub struct SvelteLanguageAdapter;

impl LanguageAdapter for SvelteLanguageAdapter {
    crate::official::proxy!("svelte");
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
        self.verify_with_sandbox(graph, witnesses, &crate::SandboxPolicy::default())
    }

    fn verify_with_sandbox(
        &self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
        policy: &crate::SandboxPolicy,
    ) -> Result<VerificationResult, String> {
        let t0 = Instant::now();
        let projected = self.project(graph)?;
        if projected.is_empty() {
            return Ok(VerificationResult {
                ok: true,
                type_errors: vec![],
                witness_results: vec![],
                timings: VerificationTimings {
                    projection_ms: 0.0,
                    typecheck_ms: 0.0,
                    witnesses_ms: 0.0,
                    total_ms: 0.0,
                    ..VerificationTimings::default()
                },
                sandbox: None,
            });
        }
        let mut scripts = Vec::new();
        for mut module in projected {
            let script = script(&module.code)?;
            if !script.is_empty() {
                let path = module.file_path.as_deref().unwrap_or(&module.file_name);
                module.file_path = Some(format!("{path}.ts"));
                module.code = script;
                scripts.push(module);
            }
        }
        let mut modules = TypeScriptLanguageAdapter.project(graph)?;
        modules.extend(scripts.iter().cloned());
        let workspace = ts_workspace(graph, &modules)?;
        let proj_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let t_type = Instant::now();
        let (type_errors, compiler_telemetry) = if scripts.is_empty() {
            (vec![], None)
        } else {
            check_typescript(graph, &workspace, &scripts, true, policy)?
        };
        let type_ms = t_type.elapsed().as_secs_f64() * 1000.0;
        let t_wit = Instant::now();
        let wit_policy = workspace.policy_with_deps(policy);
        let witness_results = if type_errors.is_empty() {
            run_ts_witnesses(
                graph,
                &workspace.sources,
                &scripts,
                witnesses,
                "svelte",
                &wit_policy,
            )?
        } else {
            vec![]
        };
        let wit_ms = t_wit.elapsed().as_secs_f64() * 1000.0;
        let total_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let sandbox = crate::merge_sandbox_telemetry(
            compiler_telemetry,
            crate::aggregate_sandbox_telemetry(&witness_results),
        );
        Ok(VerificationResult {
            ok: type_errors.is_empty() && witness_results.iter().all(|r| r.passed),
            type_errors,
            witness_results,
            timings: VerificationTimings {
                projection_ms: proj_ms,
                typecheck_ms: type_ms,
                witnesses_ms: wit_ms,
                total_ms,
                ..VerificationTimings::default()
            },
            sandbox,
        })
    }
}
