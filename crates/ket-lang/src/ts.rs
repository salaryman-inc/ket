use crate::registry::{
    LanguageAdapter, LanguageBindRequest, LanguageBindResult, LanguageIngestOutput,
};
use crate::sandbox::{
    aggregate_sandbox_telemetry, merge_sandbox_telemetry, run_sandboxed_witness_with_policy,
    SandboxPolicy, DEFAULT_COMPILER_MEMORY_BYTES, DEFAULT_COMPILER_TIMEOUT,
};

use ket_core::{
    resolve_template, ModuleName, NodeKind, ProjectedAsset, ProjectedModule, SandboxTelemetry,
    SemanticGraph, VerificationResult, VerificationTimings, Witness, WitnessResult,
};

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Debug, Clone, serde::Deserialize)]
pub(crate) struct ParsedTsImport {
    pub specifier: String,
    pub local_name: String,
    pub imported_name: String,
}
fn rel_posix(root: &Path, abs: &Path) -> String {
    abs.strip_prefix(root)
        .unwrap_or(abs)
        .to_string_lossy()
        .replace('\\', "/")
}

pub(super) fn file_to_ts_module(root: &Path, abs: &Path) -> ModuleName {
    let rel = rel_posix(root, abs);
    let no_ext = rel
        .strip_suffix(".tsx")
        .or_else(|| rel.strip_suffix(".ts"))
        .unwrap_or(&rel);
    no_ext
        .replace('/', "__")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}
pub fn project_asset_nodes(graph: &SemanticGraph) -> Vec<ProjectedAsset> {
    graph
        .nodes
        .values()
        .filter(|n| n.kind == NodeKind::Asset && crate::binary_asset_digest(n).is_none())
        .map(|n| ProjectedAsset {
            node_id: n.id.clone(),
            file_path: n
                .file_path
                .as_deref()
                .map_or_else(|| n.name.clone(), str::to_owned),
            content: if n.is_span_indexed() {
                n.body.clone()
            } else {
                n.body.replace("@@{", "@{")
            },
        })
        .collect()
}

#[derive(Debug, Default)]
pub struct TypeScriptLanguageAdapter;

pub(crate) fn imports(path: &str, source: &str) -> Result<Vec<ParsedTsImport>, String> {
    if !source.contains("import") {
        return Ok(Vec::new());
    }
    crate::official::analyze("ts", "imports", path, source)
}

const IMPORTS_BATCH_MAX_FILES: usize = 1024;
const IMPORTS_BATCH_MAX_BYTES: usize = 8 * 1024 * 1024;

pub(crate) fn relative_imports_batch(
    files: &[(&str, &str)],
) -> Result<Vec<Vec<ParsedTsImport>>, String> {
    if files.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = vec![Vec::new(); files.len()];
    let mut pending: Vec<(usize, &str, &str)> = Vec::new();
    for (idx, &(path, source)) in files.iter().enumerate() {
        if !source.contains("import") {
            continue;
        }
        if !(source.contains("'.") || source.contains("\".")) {
            continue;
        }
        pending.push((idx, path, source));
    }
    if pending.is_empty() {
        return Ok(out);
    }
    if pending.len() == 1 {
        let (idx, path, source) = pending[0];
        out[idx] = crate::official::analyze("ts", "imports", path, source)?;
        return Ok(out);
    }
    let mut pos = 0usize;
    let mut fast_batch_supported = true;
    let mut batch_supported = true;
    while pos < pending.len() {
        let start = pos;
        let mut bytes = 0usize;
        while pos < pending.len() && pos - start < IMPORTS_BATCH_MAX_FILES {
            let len = pending[pos].1.len() + pending[pos].2.len();
            if pos > start && bytes.saturating_add(len) > IMPORTS_BATCH_MAX_BYTES {
                break;
            }
            bytes = bytes.saturating_add(len);
            pos += 1;
        }
        let chunk = &pending[start..pos];
        if fast_batch_supported && chunk.len() > 1 {
            #[derive(serde::Serialize)]
            struct FastImportsBatchRequest<'a> {
                files: Vec<(&'a str, &'a str)>,
            }
            let payload: Vec<(&str, &str)> = chunk.iter().map(|&(_, p, s)| (p, s)).collect();
            match crate::official::request_typed::<_, Vec<Vec<ParsedTsImport>>>(
                "ts",
                "plugin/analyze_ts_imports",
                &FastImportsBatchRequest { files: payload },
            ) {
                Ok(parsed) if parsed.len() == chunk.len() => {
                    for ((idx, _, _), imps) in chunk.iter().zip(parsed) {
                        out[*idx] = imps;
                    }
                    continue;
                }
                Ok(_) => {
                    fast_batch_supported = false;
                }
                Err(err)
                    if err.contains("Unknown method")
                        || err.contains("Oversized plugin response") =>
                {
                    if err.contains("Unknown method") {
                        fast_batch_supported = false;
                    }
                }
                Err(err) => return Err(err),
            }
        }
        if batch_supported && chunk.len() > 1 {
            #[derive(serde::Serialize)]
            struct ImportsBatchRequest<'a> {
                kind: &'static str,
                files: Vec<(&'a str, &'a str)>,
            }
            let payload: Vec<(&str, &str)> = chunk.iter().map(|&(_, p, s)| (p, s)).collect();
            match crate::official::request_typed::<_, Vec<Vec<ParsedTsImport>>>(
                "ts",
                "plugin/analyze",
                &ImportsBatchRequest {
                    kind: "imports_batch",
                    files: payload,
                },
            ) {
                Ok(parsed) if parsed.len() == chunk.len() => {
                    for ((idx, _, _), imps) in chunk.iter().zip(parsed) {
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
        for &(idx, path, source) in chunk {
            out[idx] = crate::official::analyze("ts", "imports", path, source)?;
        }
    }
    Ok(out)
}

impl LanguageAdapter for TypeScriptLanguageAdapter {
    crate::official::proxy!("ts");
    fn export_to_dir(&self, graph: &SemanticGraph, out_dir: &Path) -> Result<Vec<String>, String> {
        fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
        let mut planned: BTreeMap<PathBuf, (String, Vec<u8>)> = BTreeMap::new();
        for m in self.project(graph)? {
            let rel = m.file_path.as_deref().unwrap_or(&m.file_name).to_string();
            let dest = crate::files::output_path(out_dir, &rel)?;
            if let Some((other_mod, _)) = planned.get(&dest) {
                return Err(format!(
                    "Export path collision at {rel}: both module {other_mod} and module {} map to the same file",
                    m.module_name
                ));
            }
            planned.insert(dest, (m.module_name, m.code.into_bytes()));
        }
        let mut blob_assets: Vec<(&ket_core::SemanticNode, std::path::PathBuf)> = Vec::new();
        for asset in graph.nodes.values().filter(|n| n.kind == NodeKind::Asset) {
            let rel = asset.file_path.as_deref().unwrap_or(&asset.name);
            let dest = crate::files::output_path(out_dir, rel)?;
            if let Some((other_mod, _)) = planned.get(&dest) {
                return Err(format!(
                    "Export path collision at {rel}: conflicts with module {other_mod}"
                ));
            }
            if asset.blob_ref.is_some() {
                blob_assets.push((asset, dest));
            } else {
                planned.insert(dest, ("__assets__".to_string(), crate::asset_bytes(asset)?));
            }
        }
        let mut written = Vec::with_capacity(planned.len() + blob_assets.len());
        for (dest, (_, code)) in planned {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            crate::files::verify_canonical_parent_within_root(out_dir, &dest)?;
            fs::write(&dest, code).map_err(|e| e.to_string())?;
            written.push(dest.to_string_lossy().to_string());
        }
        for (asset, _) in blob_assets {
            if let Some(path) = crate::assets::write_asset_for_graph(out_dir, graph, asset, false)?
            {
                written.push(path);
            }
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
        let workspace = ts_workspace(graph, &projected)?;
        let proj_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let t_type = Instant::now();
        let mut type_errors = check_projected_ts_syntax(&projected);
        let compiler_telemetry = if projected.is_empty() {
            None
        } else {
            let (errs, tel) = check_typescript(graph, &workspace, &projected, false, policy)?;
            type_errors.extend(errs);
            tel
        };
        let type_ms = t_type.elapsed().as_secs_f64() * 1000.0;

        let t_wit = Instant::now();
        let wit_policy = workspace.policy_with_deps(policy);
        let witness_results = if type_errors.is_empty() {
            run_ts_witnesses(
                graph,
                &workspace.sources,
                &projected,
                witnesses,
                "ts",
                &wit_policy,
            )?
        } else {
            vec![]
        };
        let wit_ms = t_wit.elapsed().as_secs_f64() * 1000.0;
        let total_ms = t0.elapsed().as_secs_f64() * 1000.0;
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
                total_ms,
                ..VerificationTimings::default()
            },
            sandbox,
        })
    }
}

pub(crate) fn ts_workspace(
    graph: &SemanticGraph,
    projected: &[ProjectedModule],
) -> Result<crate::verification::Workspace, String> {
    let mut workspace = crate::verification::Workspace::new(
        graph,
        &["tsconfig.json", "package.json", "node_modules"],
    )?;
    let files = workspace.write(projected)?;
    workspace.link_dependencies(&files)?;
    Ok(workspace)
}

pub(crate) fn resolve_tsc_cmd_js_entrypoint(cmd_path: &str) -> Option<PathBuf> {
    let p = Path::new(cmd_path);
    let is_batch = p
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"));
    if !is_batch {
        return None;
    }
    let parent = p.parent()?;
    [
        parent.join("../typescript/bin/tsc"),
        parent.join("node_modules/typescript/bin/tsc"),
        parent.join("../node_modules/typescript/bin/tsc"),
    ]
    .into_iter()
    .find(|candidate| candidate.is_file())
}

pub(crate) fn extra_read_paths_for_tsc_cmd(cmd_path: &str) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let p = Path::new(cmd_path);
    if let Some(parent) = p.parent() {
        if parent.is_dir() {
            paths.push(
                parent
                    .canonicalize()
                    .unwrap_or_else(|_| parent.to_path_buf()),
            );
        }
        for candidate in [
            parent.join("../typescript"),
            parent.join("node_modules/typescript"),
            parent.join("../node_modules/typescript"),
            parent.join("../lib"),
        ] {
            if candidate.is_dir() {
                paths.push(candidate.canonicalize().unwrap_or(candidate));
            }
        }
    }
    paths
}

pub(crate) fn ensure_ts_configs(
    graph: &SemanticGraph,
    root: &Path,
    files: &[PathBuf],
    svelte: bool,
) -> Result<BTreeSet<PathBuf>, String> {
    let mut configs = crate::verification::configs_in(root, files, "tsconfig.json");
    if configs.is_empty() {
        let standalone = !root.join("package.json").exists() && !root.join("node_modules").exists();
        if standalone {
            let mut shims = String::new();
            if svelte {
                shims.push_str("declare module \"@tauri-apps/api/core\" {\n  export function invoke<T = unknown>(cmd: string, args?: Record<string, unknown>): Promise<T>;\n}\n");
            }
            let builtins: BTreeSet<_> = graph
                .nodes
                .values()
                .flat_map(|n| &n.external_imports)
                .filter(|imp| imp.specifier.starts_with("node:"))
                .map(|imp| &imp.specifier)
                .collect();
            for spec in builtins {
                let _ = writeln!(shims, "declare module \"{spec}\";");
            }
            let shim_path = root.join("__ket_shims__.d.ts");
            if !shims.is_empty() {
                if fs::read_to_string(&shim_path).ok().as_deref() != Some(shims.as_str()) {
                    fs::write(&shim_path, shims).map_err(|e| e.to_string())?;
                }
            } else if shim_path.exists() {
                let _ = fs::remove_file(&shim_path);
            }
        }
        let config = root.join("tsconfig.json");
        let default_cfg = r#"{"compilerOptions":{"target":"ES2023","module":"NodeNext","moduleResolution":"NodeNext","strict":true,"allowJs":true,"noEmit":true,"allowImportingTsExtensions":true,"skipLibCheck":true,"jsx":"preserve"}}"#;
        if fs::read_to_string(&config).ok().as_deref() != Some(default_cfg) {
            fs::write(&config, default_cfg).map_err(|e| e.to_string())?;
        }
        configs.insert(config);
    }
    Ok(configs)
}

pub(crate) fn check_typescript(
    graph: &SemanticGraph,
    workspace: &crate::verification::Workspace,
    projected: &[ProjectedModule],
    svelte: bool,
    policy: &SandboxPolicy,
) -> Result<(Vec<String>, Option<SandboxTelemetry>), String> {
    let files: Vec<_> = projected
        .iter()
        .map(|m| {
            workspace
                .sources
                .join(m.file_path.as_deref().unwrap_or(&m.file_name))
        })
        .collect();
    let configs = ensure_ts_configs(graph, &workspace.root, &files, svelte)?;

    let mut errors = Vec::new();
    let mut telemetry: Option<SandboxTelemetry> = None;
    for config in configs {
        let dir = config.parent().ok_or("No project directory")?;
        let config_str = config.to_string_lossy().into_owned();
        let local = workspace
            .ancestors(&config)
            .map(|base| base.join("node_modules/typescript/bin/tsc"))
            .find(|file| file.is_file());
        let custom = std::env::var("KET_TSC_CMD")
            .ok()
            .filter(|v| !v.trim().is_empty());

        let mut compiler_policy = workspace
            .policy_with_deps(policy)
            .for_compiler(DEFAULT_COMPILER_TIMEOUT, DEFAULT_COMPILER_MEMORY_BYTES);
        if dir != workspace.root {
            compiler_policy = compiler_policy.with_extra_read_path(&workspace.root);
        }

        let result = if let Some(ref path) = custom {
            let trimmed = path.trim();
            compiler_policy =
                compiler_policy.with_extra_read_paths(extra_read_paths_for_tsc_cmd(trimmed));
            if let Some(js_entry) = resolve_tsc_cmd_js_entrypoint(trimmed) {
                let js_str = js_entry.to_string_lossy().into_owned();
                run_sandboxed_witness_with_policy(
                    "node",
                    &[
                        &js_str,
                        "--noEmit",
                        "--allowImportingTsExtensions",
                        "-p",
                        &config_str,
                    ],
                    dir,
                    &compiler_policy,
                )
            } else {
                run_sandboxed_witness_with_policy(
                    trimmed,
                    &[
                        "--noEmit",
                        "--allowImportingTsExtensions",
                        "-p",
                        &config_str,
                    ],
                    dir,
                    &compiler_policy,
                )
            }
        } else if let Some(ref tsc) = local {
            let tsc_str = tsc.to_string_lossy().into_owned();
            run_sandboxed_witness_with_policy(
                "node",
                &[
                    &tsc_str,
                    "--noEmit",
                    "--allowImportingTsExtensions",
                    "-p",
                    &config_str,
                ],
                dir,
                &compiler_policy,
            )
        } else if let Some(global_tsc) = crate::warm::global_tsc_js() {
            if let Some(pkg_root) = global_tsc.parent().and_then(Path::parent) {
                if pkg_root.is_dir() {
                    compiler_policy = compiler_policy.with_extra_read_path(pkg_root);
                }
            }
            let tsc_str = global_tsc.to_string_lossy().into_owned();
            run_sandboxed_witness_with_policy(
                "node",
                &[
                    &tsc_str,
                    "--noEmit",
                    "--allowImportingTsExtensions",
                    "-p",
                    &config_str,
                ],
                dir,
                &compiler_policy,
            )
        } else {
            let tsc_bin = if cfg!(windows) { "tsc.cmd" } else { "tsc" };
            run_sandboxed_witness_with_policy(
                tsc_bin,
                &[
                    "--noEmit",
                    "--allowImportingTsExtensions",
                    "-p",
                    &config_str,
                ],
                dir,
                &compiler_policy,
            )
            .or_else(|e| {
                if std::env::var("KET_TSC_CMD").is_ok() || e.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(e);
                }
                let npx_bin = if cfg!(windows) { "npx.cmd" } else { "npx" };
                run_sandboxed_witness_with_policy(
                    npx_bin,
                    &[
                        "--no-install",
                        "tsc",
                        "--noEmit",
                        "--allowImportingTsExtensions",
                        "-p",
                        &config_str,
                    ],
                    dir,
                    &compiler_policy,
                )
            })
        };
        match result {
            Ok(out) => {
                telemetry = merge_sandbox_telemetry(telemetry, Some(out.telemetry));
                if !out.success {
                    let combined = format!("{}{}", out.stdout, out.stderr);
                    let detail = if out.timed_out || combined.trim().is_empty() {
                        out.status_desc
                    } else {
                        format!(
                            "TypeScript compiler exited with {}:\n{}",
                            out.status_desc, combined
                        )
                    };
                    errors.push(detail);
                }
            }
            Err(e) => errors.push(format!(
                "TypeScript compiler unavailable (fail-closed): {e}"
            )),
        }
    }
    Ok((errors, telemetry))
}

pub(crate) fn check_projected_ts_syntax(projected: &[ProjectedModule]) -> Vec<String> {
    crate::official::request(
        "ts",
        "plugin/analyze",
        &serde_json::json!({"kind":"syntax","files":projected}),
    )
    .unwrap_or_else(|e| vec![e])
}

/// Worker-backed TypeScript syntax verification plus Node.js witness execution.
pub fn verify_ts_syntax_and_witnesses(
    graph: &SemanticGraph,
    witnesses: &[Witness],
) -> Result<VerificationResult, String> {
    verify_ts_syntax_and_witnesses_with_sandbox(graph, witnesses, &SandboxPolicy::default())
}

/// Fast in-process TypeScript syntax verification plus Node.js witness execution under `policy`.
pub fn verify_ts_syntax_and_witnesses_with_sandbox(
    graph: &SemanticGraph,
    witnesses: &[Witness],
    policy: &SandboxPolicy,
) -> Result<VerificationResult, String> {
    let t0 = Instant::now();
    let adapter = TypeScriptLanguageAdapter;
    let projected = adapter.project(graph)?;
    let workspace = ts_workspace(graph, &projected)?;
    let proj_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let t_type = Instant::now();
    let type_errors = check_projected_ts_syntax(&projected);
    let type_ms = t_type.elapsed().as_secs_f64() * 1000.0;
    let t_wit = Instant::now();
    let wit_policy = workspace.policy_with_deps(policy);
    let witness_results = if type_errors.is_empty() {
        run_ts_witnesses(
            graph,
            &workspace.sources,
            &projected,
            witnesses,
            "ts",
            &wit_policy,
        )?
    } else {
        vec![]
    };
    let wit_ms = t_wit.elapsed().as_secs_f64() * 1000.0;
    let sandbox = aggregate_sandbox_telemetry(&witness_results);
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

pub(crate) fn run_ts_witnesses(
    graph: &SemanticGraph,
    tmp_dir: &Path,
    projected: &[ProjectedModule],
    witnesses: &[Witness],
    lang: &str,
    policy: &SandboxPolicy,
) -> Result<Vec<WitnessResult>, String> {
    let module_files: Vec<(ModuleName, String)> = projected
        .iter()
        .map(|m| {
            (
                m.module_name.clone(),
                m.file_path.as_deref().unwrap_or(&m.file_name).to_string(),
            )
        })
        .collect();
    run_ts_witnesses_for_files(graph, tmp_dir, &module_files, witnesses, lang, policy)
}

pub(crate) fn run_ts_witnesses_for_files(
    graph: &SemanticGraph,
    tmp_dir: &Path,
    module_files: &[(ModuleName, String)],
    witnesses: &[Witness],
    lang: &str,
    policy: &SandboxPolicy,
) -> Result<Vec<WitnessResult>, String> {
    let matching: Vec<&Witness> = witnesses
        .iter()
        .filter(|w| {
            w.target_nodes.is_empty()
                || w.target_nodes
                    .iter()
                    .any(|id| graph.get_node(id).is_some_and(|n| n.language == lang))
        })
        .collect();
    if matching.is_empty() {
        return Ok(vec![]);
    }

    let mut import_lines = Vec::new();
    let mut imported_names = BTreeSet::new();
    for (module_name, rel) in module_files {
        let rel_path = format!("./{rel}");
        let mut names = Vec::new();
        for node in graph.get_nodes_by_module(module_name) {
            let path_matches = node.file_path.as_deref().is_none_or(|fp| {
                fp == rel.as_str()
                    || (lang == "svelte" && format!("{fp}.ts") == *rel)
                    || (node.is_body_only()
                        && crate::contract_stub_file_path(lang, fp) == *rel)
            });
            if node.language == lang
                && path_matches
                && node.exported
                && !node.is_default_export
                && matches!(
                    node.kind,
                    NodeKind::Function | NodeKind::Const | NodeKind::Class
                )
                && imported_names.insert(node.name.clone())
            {
                names.push(node.name.clone());
            }
        }
        if !names.is_empty() {
            import_lines.push(format!(
                "import {{ {} }} from \"{}\";",
                names.join(", "),
                rel_path
            ));
        }
    }

    let imports_header = import_lines.join("\n");
    let mut results = Vec::with_capacity(matching.len());
    for (idx, w) in matching.iter().enumerate() {
        let code = resolve_template(&w.code, graph, None)?;
        let harness = tmp_dir.join(format!("__ket_witness_{idx}.mts"));
        fs::write(&harness, format!("{imports_header}\n{code}\n")).map_err(|e| e.to_string())?;
        let harness_str = harness.to_string_lossy().to_string();
        let run = run_sandboxed_witness_with_policy("node", &[&harness_str], tmp_dir, policy);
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
                results.push(WitnessResult {
                    witness_id: w.id.clone(),
                    description: w.description.clone(),
                    passed,
                    error: err,
                    sandbox: Some(out.telemetry),
                    counterexample: None,
                });
            }
            Err(e) => {
                results.push(WitnessResult {
                    witness_id: w.id.clone(),
                    description: w.description.clone(),
                    passed: false,
                    error: Some(format!("Node.js runtime unavailable (fail-closed): {e}")),
                    sandbox: None,
                    counterexample: None,
                });
            }
        }
    }
    Ok(results)
}
