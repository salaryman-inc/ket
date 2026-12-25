use super::signer;
use ket_core::{resolve_template, CausalPatch, GraphOp, SuperpositionNode};
use ket_crypto::sign_patch;
use ket_daemon::KetWorkspaceServer;
use serde_json::json;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::Command;

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Node ID, symbol, `module::symbol` or competing patch ID
    target: String,
    /// File containing one unified definition
    #[arg(long, conflicts_with_all = ["editor", "take"])]
    file: Option<PathBuf>,
    /// Edit a copy of the first variant with VISUAL or EDITOR
    #[arg(long, conflicts_with = "take")]
    editor: bool,
    /// Select a variant by its displayed number (starting at 1)
    #[arg(long)]
    take: Option<usize>,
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
    s.variants
        .iter()
        .map(|v| resolve_template(&v.body, &ws.repo.graph, Some(&s.base)))
        .collect()
}

pub(super) fn display(
    ws: &KetWorkspaceServer,
    s: &SuperpositionNode,
    detail: bool,
) -> Result<(), String> {
    println!(
        "Superposition {}  {}::{}",
        s.node_id, s.base.module, s.base.name
    );
    for (i, v) in s.variants.iter().enumerate() {
        println!("  [{}] {} by {}: {}", i + 1, v.patch_id, v.author, v.intent);
    }
    if detail {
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
            .map(|col| col.iter().map(|s| s.chars().count()).max().unwrap_or(0))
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
    Ok(())
}

fn edit(s: &SuperpositionNode, code: &str) -> Result<String, String> {
    let editor = std::env::var_os("VISUAL")
        .or_else(|| std::env::var_os("EDITOR"))
        .ok_or("Set VISUAL or EDITOR to an executable, or use --file")?;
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

fn choose(ws: &KetWorkspaceServer, s: &SuperpositionNode, args: &Args) -> Result<String, String> {
    if let Some(file) = &args.file {
        return fs::read_to_string(file).map_err(|e| e.to_string());
    }
    let code = bodies(ws, s)?;
    let choice = if args.editor {
        "e".into()
    } else if let Some(n) = args.take {
        n.to_string()
    } else {
        print!("Choose a variant number, [e]dit, or Enter to cancel: ");
        io::stdout().flush().map_err(|e| e.to_string())?;
        let mut answer = String::new();
        io::stdin()
            .read_line(&mut answer)
            .map_err(|e| e.to_string())?;
        answer.trim().to_owned()
    };
    if choice == "e" {
        return edit(s, code.first().ok_or("No variants")?);
    }
    choice
        .parse::<usize>()
        .ok()
        .and_then(|n| n.checked_sub(1))
        .and_then(|i| code.get(i))
        .cloned()
        .ok_or_else(|| "Resolution cancelled or invalid variant".into())
}

pub(super) fn run(ws: &mut KetWorkspaceServer, args: &Args) -> Result<(), String> {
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
    display(ws, sup, true)?;
    let code = choose(ws, sup, args)?;
    // Editing can take minutes. Re-read the workspace so concurrent updates
    // are neither silently superseded nor overwritten by a stale snapshot.
    let latest = KetWorkspaceServer::new(&ws.source_dir, None, ws.profile)?;
    if latest.log.tip_hash() != ws.log.tip_hash()
        || !latest.repo.active_superpositions.contains(sup)
    {
        return Err("The conflict changed. Review the new variants before resolving".into());
    }
    let key = signer(&latest)?;
    let expected: Vec<_> = sup.variants.iter().map(|v| v.patch_id.clone()).collect();
    let node_id = sup.node_id.clone();
    *ws = latest;
    let mut request = json!({
        "nodeId": node_id, "actorId": key.actor_id, "code": code,
        "rationale": args.message, "prepareOnly": true,
    });
    let prepared = ws.call_tool("ket_resolve", &request)?;
    let mut patch: CausalPatch = serde_json::from_value(prepared["unsignedPatch"].clone())
        .map_err(|_| format!("Cannot prepare resolution: {prepared}"))?;
    if patch.author != key.actor_id
        || patch.base_frontier != ws.repo.frontier_id()
        || patch.parents != expected
        || !matches!(patch.mutates.as_slice(),
        [GraphOp::ResolveSuperposition { node_id: target, supersedes, .. }] if *target == node_id && *supersedes == expected)
    {
        return Err("Prepared patch does not match the reviewed superposition".into());
    }
    request["clientSignature"] = sign_patch(&mut patch, &key)?.into();
    request["prepareOnly"] = false.into();
    let result = ws.call_tool("ket_resolve", &request)?;
    if result["ok"] != true {
        return Err(format!("Resolution rejected: {result}"));
    }
    ws.persist_all()?;
    println!(
        "Resolved with {} -> {}. Run 'ket sync' to update files.",
        patch.id,
        ws.repo.frontier_id()
    );
    Ok(())
}
