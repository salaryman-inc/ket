use crate::registry::{
    LanguageAdapter, LanguageBindRequest, LanguageBindResult, LanguageIngestOutput,
};

use crate::sandbox::{
    aggregate_sandbox_telemetry, merge_sandbox_telemetry, run_sandboxed_witness_with_policy,
    SandboxPolicy, WitnessExecOutput, DEFAULT_CARGO_TIMEOUT, DEFAULT_COMPILER_MEMORY_BYTES,
    DEFAULT_COMPILER_TIMEOUT,
};
use ket_core::{
    resolve_template, ModuleName, ProjectedModule, SandboxTelemetry, SemanticGraph,
    VerificationResult, VerificationTimings, Witness, WitnessResult,
};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
pub fn extract_rust_signature(item_text: &str) -> String {
    let bytes = item_text.as_bytes();
    let mut depth_paren = 0usize;
    let mut depth_angle = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == b'@' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            if let Some(rel) = item_text[i + 2..].find('}') {
                i = i + 2 + rel + 1;
                continue;
            }
        }
        if ch == b'(' {
            depth_paren += 1;
        } else if ch == b')' {
            depth_paren = depth_paren.saturating_sub(1);
        } else if ch == b'<' {
            depth_angle += 1;
        } else if ch == b'>' && (i == 0 || bytes[i - 1] != b'-') {
            depth_angle = depth_angle.saturating_sub(1);
        } else if (ch == b'{' || ch == b';') && depth_paren == 0 && depth_angle == 0 {
            return item_text[..i]
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
        }
        i += 1;
    }
    item_text
        .lines()
        .next()
        .unwrap_or(item_text)
        .trim()
        .to_string()
}

#[derive(Debug, Default)]
pub struct RustLanguageAdapter;

pub(super) fn test_cases(source: &str) -> Result<Vec<(String, String)>, String> {
    crate::official::analyze("rs", "cases", "", source)
}

impl LanguageAdapter for RustLanguageAdapter {
    crate::official::proxy!("rs");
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

        let workspace = crate::verification::Workspace::new(graph, &["Cargo.toml", "Cargo.lock"])?;
        let files = workspace.write(&projected)?;
        let manifests = workspace.configs(&files, "Cargo.toml");
        if !manifests.is_empty() {
            return verify_cargo(graph, witnesses, &workspace, &files, &manifests, t0, policy);
        }

        let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
        let src_dir = tmp.path().join("src");
        fs::create_dir_all(&src_dir).map_err(|e| e.to_string())?;

        let mut mod_decls = Vec::new();
        for m in &projected {
            if m.module_name == "lib" || m.module_name == "main" {
                continue;
            }
            let standalone: String = m
                .code
                .lines()
                .filter(|line| !line.trim().starts_with("#[tauri::command"))
                .collect::<Vec<_>>()
                .join("\n");
            fs::write(src_dir.join(format!("{}.rs", m.module_name)), standalone)
                .map_err(|e| e.to_string())?;
            mod_decls.push(format!("pub mod {};", m.module_name));
        }

        let lib_path = src_dir.join("lib.rs");
        let lib_header = format!(
            "#![allow(dead_code, unused_imports)]\n{}\n",
            mod_decls.join("\n")
        );
        fs::write(&lib_path, &lib_header).map_err(|e| e.to_string())?;

        let proj_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let t_type = Instant::now();
        let rmeta_path = tmp.path().join("libket_verify.rmeta");
        let rmeta_str = rmeta_path.to_string_lossy().into_owned();
        let lib_str = lib_path.to_string_lossy().into_owned();
        let compiler_policy =
            policy.for_compiler(DEFAULT_COMPILER_TIMEOUT, DEFAULT_COMPILER_MEMORY_BYTES);
        let output = run_sandboxed_witness_with_policy(
            "rustc",
            &[
                "--crate-type",
                "lib",
                "--edition",
                "2021",
                "--emit=metadata",
                "-o",
                &rmeta_str,
                &lib_str,
            ],
            tmp.path(),
            &compiler_policy,
        )
        .map_err(|e| format!("Failed to invoke rustc: {e}"))?;

        let mut compiler_telemetry = Some(output.telemetry.clone());
        let mut type_errors = Vec::new();
        if !output.success {
            let err = output.stderr.trim();
            type_errors.push(if err.is_empty() {
                output.status_desc
            } else {
                err.to_string()
            });
        }
        let type_ms = t_type.elapsed().as_secs_f64() * 1000.0;

        let t_wit = Instant::now();
        let mut witness_results = Vec::new();
        let rs_witnesses: Vec<&Witness> = witnesses
            .iter()
            .filter(|w| {
                w.target_nodes.is_empty()
                    || w.target_nodes
                        .iter()
                        .any(|id| graph.get_node(id).is_some_and(|n| n.language == "rs"))
            })
            .collect();

        if type_errors.is_empty() && !rs_witnesses.is_empty() {
            let mod_uses: String = projected
                .iter()
                .filter(|m| m.module_name != "lib" && m.module_name != "main")
                .map(|m| format!("  use crate::{}::*;", m.module_name))
                .collect::<Vec<_>>()
                .join("\n");
            let mut test_fns = Vec::new();
            for (idx, w) in rs_witnesses.iter().enumerate() {
                let code = resolve_template(&w.code, graph, None)?;
                let safe: String =
                    w.id.chars()
                        .map(|c| {
                            if c.is_ascii_alphanumeric() || c == '_' {
                                c
                            } else {
                                '_'
                            }
                        })
                        .collect();
                test_fns.push(format!(
                    "  #[test]\n  fn ket_witness_{idx}_{safe}() {{\n{code}\n  }}"
                ));
            }
            fs::write(
                &lib_path,
                format!(
                    "{lib_header}\n#[cfg(test)]\nmod __ket_witnesses__ {{\n{mod_uses}\n{}\n}}\n",
                    test_fns.join("\n\n")
                ),
            )
            .map_err(|e| e.to_string())?;

            let test_bin = tmp.path().join(if cfg!(windows) {
                "ket_test.exe"
            } else {
                "ket_test"
            });
            let test_bin_str = test_bin.to_string_lossy().into_owned();
            let compile_out = run_sandboxed_witness_with_policy(
                "rustc",
                &["--test", "--edition", "2021", "-o", &test_bin_str, &lib_str],
                tmp.path(),
                &compiler_policy,
            )
            .map_err(|e| e.to_string())?;
            compiler_telemetry =
                merge_sandbox_telemetry(compiler_telemetry, Some(compile_out.telemetry.clone()));

            if compile_out.success {
                let run_out = run_sandboxed_witness_with_policy(
                    &test_bin_str,
                    &["--nocapture"],
                    tmp.path(),
                    policy,
                )
                .map_err(|e| e.to_string())?;
                let combined = format!("{}\n{}", run_out.stdout, run_out.stderr);
                let all_ok = run_out.success && combined.contains("test result: ok");
                let err_msg = if run_out.timed_out {
                    run_out.status_desc
                } else {
                    combined
                };
                for w in rs_witnesses {
                    witness_results.push(WitnessResult {
                        witness_id: w.id.clone(),
                        description: w.description.clone(),
                        passed: all_ok,
                        error: if all_ok { None } else { Some(err_msg.clone()) },
                        sandbox: Some(run_out.telemetry.clone()),
                        counterexample: None,
                    });
                }
            } else {
                let err = compile_out.stderr.trim();
                let detail = if err.is_empty() {
                    compile_out.status_desc
                } else {
                    err.to_string()
                };
                for w in rs_witnesses {
                    witness_results.push(WitnessResult {
                        witness_id: w.id.clone(),
                        description: w.description.clone(),
                        passed: false,
                        error: Some(format!("Rust witness compile failed: {detail}")),
                        sandbox: Some(compile_out.telemetry.clone()),
                        counterexample: None,
                    });
                }
            }
        }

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

fn strip_toml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn cargo_toml_has_workspace_section(manifest: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(manifest) else {
        return false;
    };
    for line in raw.lines() {
        let trimmed = strip_toml_comment(line).trim();
        if trimmed == "[workspace]" || trimmed.starts_with("[workspace.") {
            return true;
        }
    }
    false
}

/// Inspect a `Cargo.toml` manifest for untrusted compile-time code execution vectors
/// (`[package] build = ...` other than `false`, or `[lib] proc-macro = true`).
fn inspect_cargo_manifest_risks(manifest: &Path) -> Result<(bool, Option<String>), String> {
    let raw = fs::read_to_string(manifest)
        .map_err(|e| format!("Failed to read {}: {e}", manifest.display()))?;
    let mut section = String::new();
    let mut build_explicitly_disabled = false;
    for line in raw.lines() {
        let trimmed = strip_toml_comment(line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed
                .trim_matches(|c| c == '[' || c == ']')
                .trim()
                .to_ascii_lowercase();
            continue;
        }
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        if section == "package" && key == "build" {
            if val == "false" {
                build_explicitly_disabled = true;
            } else {
                return Ok((
                    false,
                    Some(format!(
                        "Untrusted Cargo build script configured in {} (`build = {val}`); review and set KET_TRUST_PROJECT_RUNNERS=1 to allow",
                        manifest.display()
                    )),
                ));
            }
        }
        if section == "lib" && matches!(key, "proc-macro" | "proc_macro") && val == "true" {
            return Ok((
                false,
                Some(format!(
                    "Untrusted proc-macro crate configured in {} (`{key} = true`); review and set KET_TRUST_PROJECT_RUNNERS=1 to allow",
                    manifest.display()
                )),
            ));
        }
    }
    Ok((build_explicitly_disabled, None))
}

/// Refuse untrusted Cargo build scripts, proc-macro crates, `.cargo/**` config overrides,
/// and `rust-toolchain*` files unless `KET_TRUST_PROJECT_RUNNERS=1` is explicitly enabled.
pub(crate) fn validate_cargo_workspace_safety(
    overlay_root: &Path,
    roots: &BTreeSet<PathBuf>,
) -> Result<(), String> {
    if std::env::var_os("KET_TRUST_PROJECT_RUNNERS").as_deref() == Some(OsStr::new("1")) {
        return Ok(());
    }
    let mut scan_dirs = BTreeSet::new();
    scan_dirs.insert(overlay_root.to_path_buf());
    for root in roots {
        scan_dirs.insert(root.clone());
    }
    let mut stack: Vec<PathBuf> = scan_dirs.into_iter().collect();
    let mut visited = BTreeSet::new();
    while let Some(dir) = stack.pop() {
        if !visited.insert(dir.clone()) {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let name = path.file_name().and_then(OsStr::to_str).unwrap_or_default();
            if name.eq_ignore_ascii_case("target") || name.eq_ignore_ascii_case(".git") {
                continue;
            }
            if name.eq_ignore_ascii_case(".cargo") {
                return Err(format!(
                    "Untrusted Cargo configuration directory '{}' detected; review and set KET_TRUST_PROJECT_RUNNERS=1 to allow",
                    path.display()
                ));
            }
            if name.eq_ignore_ascii_case("rust-toolchain")
                || name.eq_ignore_ascii_case("rust-toolchain.toml")
            {
                return Err(format!(
                    "Untrusted Rust toolchain override '{}' detected; review and set KET_TRUST_PROJECT_RUNNERS=1 to allow",
                    path.display()
                ));
            }
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if name.eq_ignore_ascii_case("Cargo.toml") {
                let (build_disabled, risk) = inspect_cargo_manifest_risks(&path)?;
                if let Some(reason) = risk {
                    return Err(reason);
                }
                if !build_disabled && dir.join("build.rs").exists() {
                    return Err(format!(
                        "Untrusted Cargo build script '{}' detected; review and set KET_TRUST_PROJECT_RUNNERS=1 to allow",
                        dir.join("build.rs").display()
                    ));
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn run_sandboxed_cargo(
    action: &str,
    root: &Path,
    extra_args: &[&str],
    policy: &SandboxPolicy,
) -> std::io::Result<WitnessExecOutput> {
    let target_dir = root.join("target");
    let target_dir_str = target_dir.to_string_lossy().into_owned();
    let mut args = vec![
        action,
        "--workspace",
        "--offline",
        "-j",
        "3",
        "--target-dir",
        &target_dir_str,
    ];
    if root.join("Cargo.lock").is_file() {
        args.push("--locked");
    }
    args.extend_from_slice(extra_args);
    let compiler_policy = policy.for_compiler(DEFAULT_CARGO_TIMEOUT, DEFAULT_COMPILER_MEMORY_BYTES);
    run_sandboxed_witness_with_policy("cargo", &args, root, &compiler_policy)
}

/// Resolve Cargo workspace roots purely from manifest files inside `overlay_root`
/// without invoking `cargo locate-project` (which would read untrusted `.cargo/config.toml`
/// or `rust-toolchain.toml` overrides).
pub(crate) fn locate_cargo_roots(
    overlay_root: &Path,
    manifests: &BTreeSet<PathBuf>,
) -> Result<BTreeSet<PathBuf>, String> {
    let mut roots = BTreeSet::new();
    for manifest in manifests {
        let dir = manifest.parent().ok_or("Missing Cargo manifest parent")?;
        let mut chosen = dir.to_path_buf();
        for ancestor in crate::verification::ancestors_in(overlay_root, manifest) {
            let candidate = ancestor.join("Cargo.toml");
            if candidate.is_file() && cargo_toml_has_workspace_section(&candidate) {
                chosen = ancestor.to_path_buf();
            }
        }
        roots.insert(chosen);
    }
    Ok(roots)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_cargo_witnesses(
    graph: &SemanticGraph,
    witnesses: &[Witness],
    root_dir: &Path,
    sources_dir: &Path,
    files: &[PathBuf],
    roots: &BTreeSet<PathBuf>,
    type_errors: &mut Vec<String>,
    policy: &SandboxPolicy,
) -> Result<(Vec<WitnessResult>, Option<SandboxTelemetry>), String> {
    let mut witness_results = vec![];
    let mut compile_telemetry: Option<SandboxTelemetry> = None;
    let mut tests = vec![];
    let mut originals: BTreeMap<PathBuf, String> = BTreeMap::new();
    let run_result: Result<(), String> = (|| {
        for (idx, witness) in witnesses.iter().enumerate() {
            let target = witness
                .target_nodes
                .iter()
                .filter_map(|id| graph.get_node(id))
                .find(|n| n.language == "rs");
            if target.is_none() && !witness.target_nodes.is_empty() {
                continue;
            }
            let file = target
                .and_then(|n| n.file_path.as_ref())
                .map_or_else(|| files[0].clone(), |rel| sources_dir.join(rel));
            let name = format!("__ket_project_witness_{idx}");
            let code = resolve_template(&witness.code, graph, None)?;
            let mut src = fs::read_to_string(&file).map_err(|e| e.to_string())?;
            originals.entry(file.clone()).or_insert_with(|| src.clone());
            let _ = writeln!(src, "\n#[cfg(test)]\n#[test]\nfn {name}() {{\n{code}\n}}");
            fs::write(&file, src).map_err(|e| e.to_string())?;
            tests.push((name, witness));
        }
        if !tests.is_empty() {
            if let Err(reason) = validate_cargo_workspace_safety(root_dir, roots) {
                type_errors.push(reason);
                return Ok(());
            }
            let mut executables = vec![];
            for root in roots {
                let out = run_sandboxed_cargo(
                    "test",
                    root,
                    &["--no-run", "--message-format=json-render-diagnostics"],
                    policy,
                )
                .map_err(|e| e.to_string())?;
                compile_telemetry =
                    merge_sandbox_telemetry(compile_telemetry.take(), Some(out.telemetry.clone()));
                if !out.success {
                    let detail = if out.stderr.trim().is_empty() {
                        out.status_desc
                    } else {
                        out.stderr
                    };
                    type_errors.push(format!("Cargo witness compilation failed: {detail}"));
                    break;
                }
                for line in out.stdout.lines() {
                    if let Ok(event) = serde_json::from_str::<serde_json::Value>(line) {
                        if event["profile"]["test"] == true {
                            if let Some(exe) = event["executable"].as_str() {
                                executables.push(exe.to_owned());
                            }
                        }
                    }
                }
            }
            if !type_errors.is_empty() {
                return Ok(());
            }
            for (name, w) in tests {
                let mut failure = Some(format!("Cargo did not run {name}"));
                let mut last_telemetry = None;
                for exe in &executables {
                    let scratch = tempfile::tempdir().map_err(|e| e.to_string())?;
                    let mut run_policy = policy.clone();
                    if let Some(exe_dir) = Path::new(exe).parent() {
                        run_policy = run_policy.with_extra_read_path(exe_dir);
                    }
                    let run = run_sandboxed_witness_with_policy(
                        exe,
                        &[&name, "--nocapture"],
                        scratch.path(),
                        &run_policy,
                    )
                    .map_err(|e| e.to_string())?;
                    last_telemetry = Some(run.telemetry);
                    if !run.success {
                        failure =
                            Some(format!("{}: {}{}", run.status_desc, run.stdout, run.stderr));
                        break;
                    }
                    if run.stdout.contains(&name) && run.stdout.contains("test result: ok") {
                        failure = None;
                        break;
                    }
                }
                witness_results.push(WitnessResult {
                    witness_id: w.id.clone(),
                    description: w.description.clone(),
                    passed: failure.is_none(),
                    error: failure,
                    sandbox: last_telemetry,
                    counterexample: None,
                });
            }
        }
        Ok(())
    })();
    for (file, orig) in originals {
        let _ = fs::write(&file, orig);
    }
    run_result?;
    Ok((witness_results, compile_telemetry))
}

fn verify_cargo(
    graph: &SemanticGraph,
    witnesses: &[Witness],
    workspace: &crate::verification::Workspace,
    files: &[PathBuf],
    manifests: &BTreeSet<PathBuf>,
    start: Instant,
    policy: &SandboxPolicy,
) -> Result<VerificationResult, String> {
    let roots = locate_cargo_roots(&workspace.root, manifests)?;
    let projection_ms = start.elapsed().as_secs_f64() * 1000.0;
    let t_type = Instant::now();
    let mut type_errors = vec![];
    let mut compiler_telemetry: Option<SandboxTelemetry> = None;
    if let Err(reason) = validate_cargo_workspace_safety(&workspace.root, &roots) {
        type_errors.push(reason);
    } else {
        for root in &roots {
            let out = run_sandboxed_cargo("check", root, &[], policy)
                .map_err(|e| format!("Failed to invoke cargo check: {e}"))?;
            compiler_telemetry =
                merge_sandbox_telemetry(compiler_telemetry, Some(out.telemetry.clone()));
            if !out.success {
                let detail = if out.stderr.trim().is_empty() && out.stdout.trim().is_empty() {
                    out.status_desc
                } else {
                    format!("{}{}", out.stderr, out.stdout)
                };
                type_errors.push(format!("cargo check failed: {detail}"));
            }
        }
    }
    let typecheck_ms = t_type.elapsed().as_secs_f64() * 1000.0;
    let t_wit = Instant::now();
    let (witness_results, wit_compile_telemetry) = if type_errors.is_empty() {
        run_cargo_witnesses(
            graph,
            witnesses,
            &workspace.root,
            &workspace.sources,
            files,
            &roots,
            &mut type_errors,
            policy,
        )?
    } else {
        (vec![], None)
    };
    let sandbox = merge_sandbox_telemetry(
        merge_sandbox_telemetry(compiler_telemetry, wit_compile_telemetry),
        aggregate_sandbox_telemetry(&witness_results),
    );
    Ok(VerificationResult {
        ok: type_errors.is_empty() && witness_results.iter().all(|w| w.passed),
        type_errors,
        witness_results,
        timings: VerificationTimings {
            projection_ms,
            typecheck_ms,
            witnesses_ms: t_wit.elapsed().as_secs_f64() * 1000.0,
            total_ms: start.elapsed().as_secs_f64() * 1000.0,
            ..VerificationTimings::default()
        },
        sandbox,
    })
}
