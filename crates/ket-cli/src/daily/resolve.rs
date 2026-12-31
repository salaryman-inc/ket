use super::{resolve_lens_credentials, DiscoveredLens};
use crate::cli_contract::{self, CliError};
use ket_core::{
    render_node_body, render_span_indexed, render_variant_body, CausalPatch, FinalityState,
    GraphOp, NodeKind, SuperpositionNode, SuperpositionVariant,
};
use ket_crypto::sign_patch;
use ket_daemon::server::DaemonClient;
use ket_daemon::{refresh_lens_after_resolve, KetWorkspaceServer, LocalLensManifest};
use ket_lang::LanguageBindRequest;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Superposition diff output format for `ket diff`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum DiffFormat {
    Stacked,
    SideBySide,
    Json,
}

pub(super) fn resolve_diff_format(explicit: Option<DiffFormat>) -> DiffFormat {
    explicit.unwrap_or_else(|| {
        if cli_contract::stdout_decorations_enabled() {
            DiffFormat::SideBySide
        } else {
            DiffFormat::Stacked
        }
    })
}

#[derive(clap::Args)]
pub(crate) struct Args {
    #[command(flatten)]
    correlation: crate::CorrelationArgs,
    /// Node ID, symbol, `module::symbol` or competing patch ID
    target: String,
    /// File containing one unified definition
    #[arg(long, conflicts_with_all = ["editor", "take", "from_lens", "from_file"])]
    file: Option<PathBuf>,
    /// Extract the unified definition directly from the edited source file in a lens directory (defaults to current directory)
    #[arg(
        long,
        num_args = 0..=1,
        default_missing_value = ".",
        conflicts_with_all = ["editor", "take", "file", "from_file"]
    )]
    pub(super) from_lens: Option<PathBuf>,
    /// Extract the unified definition for this symbol from a multi-symbol source file
    #[arg(long, conflicts_with_all = ["editor", "take", "file", "from_lens"])]
    from_file: Option<PathBuf>,
    /// Workspace source directory (needed when resolving from a detached lens directory)
    #[arg(long)]
    pub(super) src: Option<PathBuf>,
    /// Optional explicit store directory
    #[arg(long)]
    pub(super) store: Option<PathBuf>,
    /// Edit a copy of the first variant with VISUAL or EDITOR
    #[arg(long, conflicts_with_all = ["take", "from_lens", "from_file", "file"])]
    editor: bool,
    /// Select a variant by its displayed number (starting at 1)
    #[arg(long)]
    take: Option<usize>,
    /// Merge independent asset lines, requiring a choice for each conflicting hunk
    #[arg(long, conflicts_with_all = ["editor","take","file","from_lens","from_file"])]
    merge: bool,
    /// In base order, choose 1, 2 or @FILE for each conflicting hunk (repeatable)
    #[arg(long, requires = "merge")]
    hunk: Vec<String>,
    /// Prompt interactively on a TTY to select a variant (automation should use --take, --from-lens, --from-file, --file, or --merge)
    #[arg(long, conflicts_with_all = ["editor", "take", "file", "from_lens", "from_file", "merge"])]
    interactive: bool,
    #[arg(short, long, default_value = "Resolve superposition")]
    message: String,
}

pub(super) fn matches(s: &SuperpositionNode, target: &str) -> bool {
    s.node_id == target
        || s.base.name == target
        || format!("{}::{}", s.base.module, s.base.name) == target
        || s.variants.iter().any(|v| v.patch_id == target)
}

fn bodies(ws: &KetWorkspaceServer, s: &SuperpositionNode) -> Result<Vec<String>, String> {
    if s.base.kind == NodeKind::Asset {
        return s
            .variants
            .iter()
            .map(|v| {
                let mut node = s.base.clone();
                node.body.clone_from(&v.body);
                node.blob_ref = v.blob_ref.clone().map(Box::new);
                ws.text_asset(&node)
            })
            .collect();
    }
    s.variants
        .iter()
        .map(|v| render_variant_body(v, &ws.repo.graph, &s.base))
        .collect()
}

fn base_code(ws: &KetWorkspaceServer, s: &SuperpositionNode) -> String {
    render_node_body(&s.base, &ws.repo.graph).unwrap_or_else(|_| s.base.body.clone())
}

fn witness_status_for_variant(ws: &KetWorkspaceServer, v: &SuperpositionVariant) -> &'static str {
    if let Some(rec) = ws.finality.records.get(&v.patch_id) {
        return match rec.state {
            FinalityState::Settled => "passed (settled)",
            FinalityState::Tentative => "passed (tentative)",
            FinalityState::RolledBack => "failed (rolled back)",
            FinalityState::Excised => "excised",
        };
    }
    if v.patch_id.starts_with("frontier:")
        || ws.repo.landed_patches.iter().any(|p| p.id == v.patch_id)
    {
        return "passed (landed)";
    }
    if ws.repo.pending_patches.iter().any(|p| p.id == v.patch_id) {
        return "pending";
    }
    "unknown"
}

fn affected_witness_summaries(ws: &KetWorkspaceServer, s: &SuperpositionNode) -> Vec<(String, String)> {
    let mut changed = BTreeSet::new();
    changed.insert(s.node_id.clone());
    ws.repo
        .select_affected_witnesses(&ws.repo.graph, &changed)
        .witnesses
        .into_iter()
        .map(|w| (w.id.clone(), w.description.clone()))
        .collect()
}

fn fenced_block(lang: &str, code: &str) -> String {
    let mut max_run = 0usize;
    let mut run = 0usize;
    for ch in code.chars() {
        if ch == '`' {
            run += 1;
            max_run = max_run.max(run);
        } else {
            run = 0;
        }
    }
    let fence = "`".repeat(max_run.max(2) + 1);
    let body = if code.ends_with('\n') {
        code.to_owned()
    } else {
        format!("{code}\n")
    };
    format!("{fence}{lang}\n{body}{fence}")
}

pub(super) fn superposition_json(
    ws: &KetWorkspaceServer,
    s: &SuperpositionNode,
) -> Result<Value, String> {
    if s.base.kind == NodeKind::Asset {
        let mut out = json!({
            "nodeId":s.node_id,"filePath":s.base.file_path,"name":s.base.name,
            "language":s.base.language,"resolution":s.resolution,
            "variants":s.variants.iter().enumerate().map(|(i,v)|json!({
                "index":i+1,"patchId":v.patch_id,"goalId":v.goal_id,"sessionId":v.session_id,"metadata":v.metadata,"author":v.author,"intent":v.intent
            })).collect::<Vec<_>>()
        });
        match ws.text_merge(s) {
            Ok(plan) => {
                out["textMerge"] = json!(plan);
                out["baseCode"] = json!(ws.text_asset(&s.base)?);
                for (index, code) in bodies(ws, s)?.into_iter().enumerate() {
                    out["variants"][index]["code"] = json!(code);
                }
            }
            Err(reason) => out["textUnavailable"] = json!(reason),
        }
        return Ok(out);
    }
    let code = bodies(ws, s)?;
    let affected: Vec<Value> = affected_witness_summaries(ws, s)
        .into_iter()
        .map(|(id, description)| json!({ "id": id, "description": description }))
        .collect();
    let variants: Vec<Value> = s
        .variants
        .iter()
        .zip(code)
        .enumerate()
        .map(|(i, (v, rendered))| {
            let v_witnesses: Vec<Value> = v
                .witnesses
                .iter()
                .map(|w| json!({ "id": w.id, "description": w.description }))
                .collect();
            json!({
                "index": i + 1,
                "patchId": v.patch_id,
                "goalId": v.goal_id,
                "sessionId": v.session_id,
                "metadata": v.metadata,
                "author": v.author,
                "intent": v.intent,
                "baseFrontier": v.base_frontier,
                "signature": v.contract.signature,
                "code": rendered,
                "witnessStatus": witness_status_for_variant(ws, v),
                "witnesses": v_witnesses,
            })
        })
        .collect();
    let symbol = if s.base.module.is_empty() {
        s.base.name.clone()
    } else {
        format!("{}::{}", s.base.module, s.base.name)
    };
    Ok(json!({
        "nodeId": s.node_id,
        "module": s.base.module,
        "name": s.base.name,
        "symbol": symbol,
        "language": s.base.language,
        "filePath": s.base.file_path,
        "baseSignature": s.base.contract.signature,
        "baseCode": base_code(ws, s),
        "affectedWitnesses": affected,
        "variants": variants,
    }))
}

pub(super) fn display_with_format(
    ws: &KetWorkspaceServer,
    s: &SuperpositionNode,
    detail: bool,
    format: DiffFormat,
) -> Result<(), String> {
    if !detail {
        println!(
            "Superposition {}  {}::{}",
            s.node_id, s.base.module, s.base.name
        );
        for (i, v) in s.variants.iter().enumerate() {
            println!("  [{}] {} by {}: {}", i + 1, v.patch_id, v.author, v.intent);
        }
        return Ok(());
    }
    if s.base.kind == NodeKind::Asset && format != DiffFormat::Json {
        display_with_format(ws, s, false, format)?;
        match ws.text_merge(s) {
            Ok(plan) => {
                let base = ws.text_asset(&s.base)?;
                for (i, code) in bodies(ws, s)?.iter().enumerate() {
                    let diff = similar::TextDiff::configure()
                        .timeout(std::time::Duration::from_millis(300))
                        .diff_lines(&base, code);
                    print!("{}", diff.unified_diff().header("base", &format!("variant-{}", i+1)));
                }
                for (i, h) in plan.conflicts.iter().enumerate() {
                    println!(
                        "Hunk {} at base line {}\nBase\n{}\n[1]\n{}\n[2]\n{}",
                        i + 1,
                        h.base_start,
                        h.base,
                        h.first,
                        h.second
                    );
                }
                println!(
                    "ket resolve {} --merge{}",
                    s.node_id,
                    " --hunk <1|2|@FILE>".repeat(plan.conflicts.len())
                );
            }
            Err(reason) => println!("Text merge unavailable: {reason}"),
        }
        return Ok(());
    }
    match format {
        DiffFormat::Json => {
            let val = superposition_json(ws, s)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?
            );
        }
        DiffFormat::SideBySide => {
            println!(
                "Superposition {}  {}::{}",
                s.node_id, s.base.module, s.base.name
            );
            for (i, v) in s.variants.iter().enumerate() {
                println!("  [{}] {} by {}: {}", i + 1, v.patch_id, v.author, v.intent);
            }
            let code = bodies(ws, s)?;
            let columns: Vec<_> = code
                .iter()
                .enumerate()
                .map(|(i, text)| {
                    let mut lines = vec![format!("[{}]", i + 1)];
                    lines.extend(text.lines().map(String::from));
                    lines
                })
                .collect();
            let widths: Vec<_> = columns
                .iter()
                .map(|col| col.iter().map(|line| line.chars().count()).max().unwrap_or(0))
                .collect();
            for row in 0..columns.iter().map(Vec::len).max().unwrap_or(0) {
                println!(
                    "{}",
                    columns
                        .iter()
                        .zip(&widths)
                        .map(|(col, width)| {
                            let line = col.get(row).map_or("", String::as_str);
                            format!("{line:<width$}")
                        })
                        .collect::<Vec<_>>()
                        .join(" | ")
                );
            }
        }
        DiffFormat::Stacked => {
            let lang = &s.base.language;
            let symbol = if s.base.module.is_empty() {
                s.base.name.clone()
            } else {
                format!("{}::{}", s.base.module, s.base.name)
            };
            println!("## Superposition: `{symbol}` (`{}`)", s.node_id);
            let file_display = s.base.file_path.as_deref().unwrap_or("<unknown>");
            println!("File: `{file_display}` | Language: `{lang}`");
            let affected = affected_witness_summaries(ws, s);
            if !affected.is_empty() {
                let ids: Vec<&str> = affected.iter().map(|(id, _)| id.as_str()).collect();
                println!("Affected witnesses: {}", ids.join(", "));
            }
            println!();
            println!("### Base");
            println!("{}", fenced_block(lang, &base_code(ws, s)));
            let code = bodies(ws, s)?;
            for (i, (v, text)) in s.variants.iter().zip(code).enumerate() {
                println!();
                println!("### Variant {} (`{}`)", i + 1, v.patch_id);
                println!("- Author: `{}`", v.author);
                println!("- Intent: {}", v.intent);
                if let Some(ref bf) = v.base_frontier {
                    println!("- Base Frontier: `{bf}`");
                }
                let status = witness_status_for_variant(ws, v);
                if v.witnesses.is_empty() {
                    println!("- Witness Status: `{status}`");
                } else {
                    let w_ids: Vec<&str> = v.witnesses.iter().map(|w| w.id.as_str()).collect();
                    println!("- Witness Status: `{status}` (witnesses: {})", w_ids.join(", "));
                }
                println!("{}", fenced_block(lang, &text));
            }
            let target = if s.base.name.is_empty() {
                s.node_id.as_str()
            } else {
                s.base.name.as_str()
            };
            println!();
            println!("Next: edit `{file_display}` with the unified definition, then run:");
            println!("  ket resolve {target} --from-lens");
        }
    }
    Ok(())
}

fn edit(s: &SuperpositionNode, code: &str) -> Result<String, String> {
    let editor = std::env::var_os("VISUAL")
        .or_else(|| std::env::var_os("EDITOR"))
        .ok_or("Set VISUAL or EDITOR to an executable, or use --file / --from-lens")?;
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let path = tmp.path().join(format!("resolution.{}", s.base.language));
    fs::write(&path, code).map_err(|e| e.to_string())?;
    if !Command::new(editor)
        .arg(&path)
        .status()
        .map_err(|e| e.to_string())?
        .success()
    {
        return Err("Editor failed. Resolution cancelled".into());
    }
    fs::read_to_string(path).map_err(|e| e.to_string())
}

fn extract_svelte_script(code: &str) -> Option<&str> {
    let tag = code.find("<script")?;
    let start = tag + code[tag..].find('>')? + 1;
    let end = start + code[start..].find("</script>")?;
    Some(&code[start..end])
}

fn extract_symbol_from_source(
    ws: &KetWorkspaceServer,
    sup: &SuperpositionNode,
    source_path: &Path,
) -> Result<String, String> {
    let raw = fs::read_to_string(source_path)
        .map_err(|e| format!("Failed to read {}: {e}", source_path.display()))?;
    if sup.base.kind == NodeKind::Asset
        || sup.base.language == "asset"
        || sup
            .base
            .language
            .starts_with(ket_lang::RESOURCE_LANGUAGE_PREFIX)
    {
        return Ok(raw);
    }
    let code_to_bind = if sup.base.language == "svelte" {
        extract_svelte_script(&raw)
            .ok_or_else(|| format!("Missing <script> block in {}", source_path.display()))?
    } else {
        raw.as_str()
    };
    let adapter = ws.registry.get_adapter(&sup.base.language)?;
    let bound = adapter.bind_edit(
        &ws.repo.graph,
        &LanguageBindRequest {
            module: sup.base.module.to_string(),
            code: code_to_bind.to_owned(),
            target_node_id: None,
            behavior_tags: vec![],
        },
    )?;

    let mut matched_rendered = Vec::new();
    for op in &bound.ops {
        match op {
            GraphOp::MutateBody {
                node_id,
                new_body,
                new_symbol_spans,
                ..
            }
            | GraphOp::ChangeContract {
                node_id,
                new_body,
                new_symbol_spans,
                ..
            } if *node_id == sup.node_id => {
                let rendered = if let Some(spans) = new_symbol_spans.as_deref() {
                    render_span_indexed(new_body, spans, &ws.repo.graph, Some(&sup.base.name))?
                } else {
                    let mut tmp = sup.base.clone();
                    tmp.body.clone_from(new_body);
                    tmp.span_indexed = false;
                    tmp.symbol_spans.clear();
                    render_node_body(&tmp, &ws.repo.graph)?
                };
                matched_rendered.push(rendered);
            }
            GraphOp::AddNode { node }
                if node.name == sup.base.name && node.module == sup.base.module =>
            {
                matched_rendered.push(render_node_body(node, &ws.repo.graph)?);
            }
            _ => {}
        }
    }

    if matched_rendered.is_empty() {
        return Err(format!(
            "Symbol '{}::{}' ({}) was not found in {}",
            sup.base.module,
            sup.base.name,
            sup.node_id,
            source_path.display()
        ));
    }
    if matched_rendered.len() > 1 {
        return Err(format!(
            "Ambiguous: found {} definitions matching '{}::{}' ({}) in {}",
            matched_rendered.len(),
            sup.base.module,
            sup.base.name,
            sup.node_id,
            source_path.display()
        ));
    }
    Ok(matched_rendered.into_iter().next().unwrap())
}

fn locate_lens_root(ws: &KetWorkspaceServer, requested: &Path) -> Result<PathBuf, String> {
    if requested == Path::new(".") {
        let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
        if let Some(found) = cwd
            .ancestors()
            .find(|p| p.join(".ket-lens/manifest.json").is_file())
        {
            return Ok(found.to_path_buf());
        }
        return Ok(ws.source_dir.clone());
    }
    if !requested.is_dir() {
        return Err(format!(
            "Lens directory '{}' does not exist or is not a directory",
            requested.display()
        ));
    }
    Ok(requested.to_path_buf())
}

fn resolve_lens_source_file(
    lens_root: &Path,
    sup: &SuperpositionNode,
) -> Result<(PathBuf, String), String> {
    let rel = if let Some(ref fp) = sup.base.file_path {
        fp.to_string()
    } else {
        let manifest = LocalLensManifest::load(lens_root)?;
        manifest
            .preserved_node_bases
            .get(&sup.node_id)
            .and_then(|pb| pb.file_path.clone())
            .or_else(|| {
                manifest.base_file_nodes.iter().find_map(|(rel, nodes)| {
                    nodes.contains_key(&sup.node_id).then(|| rel.clone())
                })
            })
            .ok_or_else(|| {
                format!(
                    "Cannot determine source file path for '{}' ({}) in lens {}",
                    sup.base.name,
                    sup.node_id,
                    lens_root.display()
                )
            })?
    };
    ket_core::validate_relative_path(&rel)
        .map_err(|e| format!("Unsafe lens path {rel}: {e}"))?;
    let abs = ket_lang::resolve_output_file(lens_root, &rel)?;
    if !abs.is_file() {
        return Err(format!(
            "Lens source file '{}' for '{}' ({}) does not exist",
            abs.display(),
            sup.base.name,
            sup.node_id
        ));
    }
    Ok((abs, rel))
}

fn choose(
    ws: &KetWorkspaceServer,
    s: &SuperpositionNode,
    args: &Args,
) -> Result<(String, Option<(PathBuf, String)>), String> {
    if let Some(ref lens_arg) = args.from_lens {
        let lens_root = locate_lens_root(ws, lens_arg)?;
        let (source_path, rel) = resolve_lens_source_file(&lens_root, s)?;
        let code = extract_symbol_from_source(ws, s, &source_path)?;
        return Ok((code, Some((lens_root, rel))));
    }
    if let Some(ref source_file) = args.from_file {
        let code = extract_symbol_from_source(ws, s, source_file)?;
        return Ok((code, None));
    }
    if let Some(file) = &args.file {
        return Ok((fs::read_to_string(file).map_err(|e| e.to_string())?, None));
    }
    let code = bodies(ws, s)?;
    let choice = if args.editor {
        "e".into()
    } else if let Some(n) = args.take {
        n.to_string()
    } else if args.interactive {
        cli_contract::require_interactive_tty(
            "superposition resolution",
            &format!(
                "Pass an explicit non-interactive option: `ket resolve {} --take <N>`, `--from-lens`, `--from-file <PATH>`, `--file <PATH>`, or `--merge --hunk <1|2|@FILE>`.",
                args.target
            ),
        )?;
        eprint!("Choose a variant number, [e]dit, or Enter to cancel: ");
        io::stderr().flush().map_err(|e| e.to_string())?;
        let mut answer = String::new();
        io::stdin()
            .read_line(&mut answer)
            .map_err(|e| e.to_string())?;
        answer.trim().to_owned()
    } else {
        return Err(CliError::interactive_required(format!(
            "ket resolve '{}' requires an explicit resolution choice in non-interactive mode",
            args.target
        ))
        .with_next_step(format!(
            "Inspect variants with `ket diff {}`, then run `ket resolve {} --take <N>` or `--from-lens` (or pass `--interactive` in a TTY).",
            args.target, args.target
        ))
        .into_tagged_string());
    };
    if choice == "e" {
        return Ok((edit(s, code.first().ok_or("No variants")?)?, None));
    }
    choice
        .parse::<usize>()
        .ok()
        .and_then(|n| n.checked_sub(1))
        .and_then(|i| code.get(i))
        .cloned()
        .map(|c| (c, None))
        .ok_or_else(|| "Resolution cancelled or invalid variant".into())
}

fn format_resolution_rejection(result: &Value) -> String {
    let mut details = Vec::new();
    if let Some(ver) = result.get("verification") {
        if let Some(errs) = ver["typeErrors"].as_array() {
            for e in errs {
                if let Some(s) = e.as_str() {
                    details.push(s.to_owned());
                }
            }
        }
        if let Some(wrs) = ver["witnessResults"].as_array() {
            for w in wrs {
                if w["passed"].as_bool() == Some(false) {
                    let wid = w["witnessId"].as_str().unwrap_or("witness");
                    let err = w["error"].as_str().unwrap_or("failed");
                    details.push(format!("witness {wid}: {err}"));
                }
            }
        }
    }
    if details.is_empty() {
        format!("Resolution rejected: {result}")
    } else {
        format!("Resolution failed verification:\n  {}", details.join("\n  "))
    }
}

pub(super) fn run(
    ws: &mut KetWorkspaceServer,
    args: &Args,
    lens_hint: Option<&DiscoveredLens>,
) -> Result<(), String> {
    let mut candidates = ws
        .repo
        .active_superpositions
        .iter()
        .filter(|s| matches(s, &args.target));
    let sup = candidates
        .next()
        .ok_or_else(|| format!("No active superposition for {}", args.target))?;
    if candidates.next().is_some() {
        return Err("Ambiguous superposition. Specify a node ID".into());
    }
    let as_json = cli_contract::is_json();
    let sup_cloned = sup.clone();
    if !as_json && !cli_contract::is_quiet() && args.from_lens.is_none() && args.from_file.is_none() {
        display_with_format(ws, &sup_cloned, true, resolve_diff_format(None))?;
    }
    let mut choices = Vec::new();
    let (code, lens_context) = if args.merge {
        use ket_lang::text_merge::Choice;
        let plan = ws.text_merge(&sup_cloned)?;
        if args.hunk.len() != plan.conflicts.len() {
            return Err(format!("Expected {} --hunk choices", plan.conflicts.len()));
        }
        let mut remaining = ket_lang::text_merge::MAX_BYTES;
        for choice in &args.hunk {
            choices.push(match choice.as_str() {
                "1" => Choice::Take(1),
                "2" => Choice::Take(2),
                value => {
                    let path = value.strip_prefix('@').ok_or("Use --hunk 1, 2 or @FILE")?;
                    let bytes = super::tree::read_bounded(Path::new(path))?;
                    remaining = remaining.checked_sub(bytes.len()).ok_or("Manual hunks exceed byte budget")?;
                    Choice::Manual(ket_lang::text_merge::validate(&bytes)?.to_owned())
                }
            });
        }
        let context = lens_hint.and_then(|lens| {
            let rel = sup_cloned.base.file_path.as_ref()?;
            let file = ket_lang::resolve_output_file(&lens.lens_root, rel).ok()?;
            let local = super::tree::read_bounded(&file).ok()?;
            sup_cloned
                .variants
                .iter()
                .any(|v| {
                    v.blob_ref.as_ref().map_or_else(
                        || v.body.as_bytes() == local,
                        |blob| blob.sha512 == ket_lang::sha512_hex(&local),
                    )
                })
                .then(|| (lens.lens_root.clone(), rel.to_string()))
        });
        (plan.resolve(&choices)?, context)
    } else {
        choose(ws, &sup_cloned, args)?
    };
    let latest =
        KetWorkspaceServer::new(&ws.source_dir, Some(ws.store_root.clone()), ws.profile)?;
    if latest.log.tip_hash() != ws.log.tip_hash()
        || !latest.repo.active_superpositions.contains(&sup_cloned)
    {
        return Err("The conflict changed. Review the new variants before resolving".into());
    }
    let (key, cert, _) = resolve_lens_credentials(
        &latest,
        lens_hint.map(|l| l.lens_root.as_path()),
        lens_hint.map(|l| &l.manifest),
        None,
        None,
    )?;
    let expected: Vec<_> = sup_cloned.variants.iter().map(|v| v.patch_id.clone()).collect();
    let node_id = sup_cloned.node_id;
    *ws = latest;
    let daemon = DaemonClient::discover(&ws.store_root)?;
    let mut correlation = args.correlation.parse()?;
    if let Some(lens) = lens_hint {
        correlation = lens.manifest.patch_correlation(correlation)?;
    }
    let mut request = serde_json::to_value(&correlation).map_err(|e| e.to_string())?;
    request["nodeId"] = json!(node_id);
    request["actorId"] = json!(key.actor_id);
    request["code"] = json!(code);
    request["rationale"] = json!(args.message);
    request["prepareOnly"] = json!(true);
    if args.merge {
        request.as_object_mut().unwrap().remove("code");
        request["textMerge"] = json!({
            "strategy":ket_lang::text_merge::STRATEGY, "parents":expected, "choices":choices,
        });
    }
    if let Some(ref c) = cert {
        request["cert"] = serde_json::to_value(c).map_err(|e| e.to_string())?;
    }
    let prepared = if let Some(ref client) = daemon {
        client.call_tool("ket_resolve", &request)?
    } else {
        ws.call_tool("ket_resolve", &request)?
    };
    let mut patch: CausalPatch = serde_json::from_value(prepared["unsignedPatch"].clone())
        .map_err(|_| format!("Cannot prepare resolution: {prepared}"))?;
    if patch.correlation() != correlation
        || patch.author != key.actor_id
        || patch.base_frontier != ws.repo.frontier_id()
        || patch.parents != expected
        || !matches!(patch.mutates.as_slice(),
        [GraphOp::ResolveSuperposition { node_id: target, supersedes, .. }] if *target == node_id && *supersedes == expected)
    {
        return Err("Prepared patch does not match the reviewed superposition".into());
    }
    if args.merge
        && !matches!(patch.mutates.as_slice(),
        [GraphOp::ResolveSuperposition { unified_body, unified_blob_ref, .. }]
        if unified_blob_ref.as_ref().map_or(unified_body == &code, |b| unified_body.is_empty() && b.sha512 == ket_lang::sha512_hex(code.as_bytes())))
    {
        return Err("Prepared content differs from reviewed text merge".into());
    }
    request["clientSignature"] = sign_patch(&mut patch, &key)?.into();
    request["prepareOnly"] = false.into();
    let result = if let Some(ref client) = daemon {
        client.call_tool("ket_resolve", &request)?
    } else {
        ws.call_tool("ket_resolve", &request)?
    };
    if result["ok"] != true {
        return Err(format_resolution_rejection(&result));
    }

    let new_frontier = result["frontier"]
        .as_str()
        .map_or_else(|| ws.repo.frontier_id(), str::to_owned);
    let mut lens_refreshed = false;
    if let Some((lens_root, rel)) = lens_context {
        if lens_root.join(".ket-lens/manifest.json").is_file() {
            if daemon.is_some() {
                *ws = KetWorkspaceServer::new(
                    &ws.source_dir,
                    Some(ws.store_root.clone()),
                    ws.profile,
                )?;
            }
            refresh_lens_after_resolve(
                &ws.registry,
                &ws.repo.graph,
                &lens_root,
                &ws.repo.frontier_id(),
                &node_id,
            )?;
            if lens_root == ws.source_dir {
                super::after_land(&lens_root, &[rel])?;
            }
            lens_refreshed = true;
        }
    }

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "resolutionPatchId": patch.id,
                "goalId": patch.goal_id,
                "sessionId": patch.session_id(),
                "metadata": patch.metadata,
                "resolvedNodeId": node_id,
                "frontier": new_frontier,
                "remainingSuperpositions": result["remainingSuperpositions"],
                "lensRefreshed": lens_refreshed,
            }))
            .map_err(|e| e.to_string())?
        );
    } else if !cli_contract::is_quiet() {
        if lens_refreshed {
            println!(
                "Resolved with {} -> {} (lens manifest refreshed).",
                patch.id, new_frontier
            );
        } else {
            println!(
                "Resolved with {} -> {}. Run 'ket sync' to update files.",
                patch.id, new_frontier
            );
        }
    }
    Ok(())
}
