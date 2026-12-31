use super::{resolve::DiffFormat, tree};
use ket_core::diff::{DiffQuery, Surface};
use ket_daemon::KetWorkspaceServer;
use std::path::Path;

#[derive(clap::Args)]
pub(crate) struct Args {
    /// File, symbol, or FROM..TO range
    target: Option<String>,
    /// Display format for local superpositions
    #[arg(long, value_enum)]
    format: Option<DiffFormat>,
    /// Compare recorded operations and identities before interpretation.
    #[arg(long)]
    recorded: bool,
    /// Summarize range changes without hunks
    #[arg(long)]
    stat: bool,
}

impl Args {
    pub(super) fn is_range(&self) -> bool {
        self.target.as_deref().is_some_and(|s| s.contains(".."))
    }
}

fn label(s: &Surface) -> String {
    if s.kind == ket_core::NodeKind::Asset {
        return s.file.clone().unwrap_or_else(|| s.name.clone());
    }
    format!(
        "{}::{} ({})",
        s.module,
        s.name,
        s.file.as_deref().unwrap_or("-")
    )
}

pub(super) fn run(ws: &KetWorkspaceServer, lens: &Path, args: &Args) -> Result<(), String> {
    let as_json = crate::cli_contract::is_json();
    if as_json && args.stat {
        return Err(
            crate::cli_contract::CliError::invalid_invocation(
                "--json cannot be combined with --stat",
            )
            .with_next_step("Use either `ket diff FROM..TO --json` or `ket diff FROM..TO --stat`.")
            .into_tagged_string(),
        );
    }
    let Some((from, to)) = args
        .target
        .as_deref()
        .and_then(|s| s.split_once(".."))
        .filter(|(_, b)| !b.starts_with(['/', '\\']))
    else {
        if args.stat || args.recorded {
            return Err("--stat and --recorded require FROM..TO".into());
        }
        return tree::inspect(ws, lens, true, args.target.as_deref(), as_json, args.format);
    };
    if from.is_empty() || to.is_empty() || to.contains("..") || args.format.is_some() {
        return Err("Expected FROM..TO [--json | --stat]".into());
    }
    let query = DiffQuery {
        recorded: args.recorded,
        from: from.into(),
        to: to.into(),
        ..DiffQuery::default()
    };
    let range = ws.range_diff(&query)?;
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&range).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    println!(
        "{}..{}  {} changes, {} patches",
        range.from,
        range.to,
        range.diff.changes.len(),
        range.diff.patch_ids.len()
    );
    for file in &range.interpretation {
        if let Some(reason) = file["reason"].as_str() {
            println!("{} ({reason})", file["path"]);
        }
        if !args.stat && file["view"] == "derived" {
            if let Some(hunks) = file["hunks"].as_array().filter(|v| !v.is_empty()) {
                let path = file["path"].as_str().unwrap_or_default();
                println!("--- a/{path}\n+++ b/{path}");
                for h in hunks {
                    print!("{}", h.as_str().unwrap_or_default());
                }
            }
        }
    }
    for c in &range.diff.changes {
        let old = c.old.as_ref().map(label);
        let new = c.new.as_ref().map(label);
        let path = match (&old, &new) {
            (Some(a), Some(b)) if a != b => format!("{a} -> {b}"),
            _ => old.or(new).unwrap_or_default(),
        };
        let delta = c
            .byte_delta
            .map_or_else(String::new, |v| format!(" {v:+} bytes"));
        println!("{} {path}{delta} [{}]", c.changes.join(", "), c.node_id);
        if let Some(reason) = c.omitted {
            println!("  content omitted ({reason})");
        }
        if args.stat {
            continue;
        }
        if let Some(contract) = &c.old_contract {
            println!("- {}", contract.signature);
        }
        if let Some(contract) = &c.new_contract {
            println!("+ {}", contract.signature);
        }
        for (sign, edges) in [("-", &c.removed_edges), ("+", &c.added_edges)] {
            for edge in edges {
                println!("{sign} {:?} -> {}", edge.kind, edge.to);
            }
        }
        for id in &c.broken_callers {
            println!("  broken caller {id}");
        }
        for id in &c.updated_callers {
            println!("  updated caller {id}");
        }
        if !c.hunks.is_empty() {
            println!(
                "--- a/{}\n+++ b/{}",
                label(c.old.as_ref().unwrap()),
                label(c.new.as_ref().unwrap())
            );
            for h in &c.hunks {
                print!("{h}");
            }
        }
    }
    if range.diff.restricted_content_omitted {
        println!("Restricted content omitted");
    }
    Ok(())
}
