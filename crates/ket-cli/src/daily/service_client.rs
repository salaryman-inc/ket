//! Thin-client per-user service routing for all `ket` daily commands:
//! status, diff, inventory, log, show, checkout, revert, resolve, goal, track, integrate,
//! proposal (including review and bundles), security, and excise.
//!
//! Opens zero embedded `KetWorkspaceServer` instances; keeps private signing keys strictly
//! inside the CLI process and routes all workspace operations over authenticated `#410` IPC.

use super::{goals, resolve, track, tree, CheckoutArgs, Command, DiscoveredLens, ExciseArgs, SecurityArgs};
use crate::cli_contract::{self, CliError};
use crate::service::{
    call_signed_tool_via_service, caller_cert, caller_key_and_cert_json, select_backend_for_store,
    submit_land_with_recovery, submit_tool_with_reconciliation, SelectedStoreBackend,
};
use ket_core::{CausalPatch, GraphOp, SecretScopeConfig, VerificationTier};
use ket_crypto::sign_patch;
use ket_daemon::service_ipc::CanonicalStoreIdentity;
use ket_daemon::user_service::{
    CallerSigner, GoalsQueryRequest, InventoryRequest, LensInspectRequest,
    LensRefreshAfterResolveRequest, LensSwitchGoalRequest, ProposalBundleRequest,
    RangeDiffRequest, RevertPrepareRequest, SuperpositionInspectRequest, UserServiceClient,
    WorkspaceCheckoutRequest, WorkspaceLogRequest, WorkspacePlanStateRequest,
};
use ket_daemon::{
    generate_operation_id, LensDriftReport, LensPatchOutcome, LocalLensManifest,
    RemoteFreshnessReport, SystemClock, OPERATION_ID_METADATA_KEY,
};
use serde_json::{json, Value};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;

fn range_surface_label_json(s: &Value) -> String {
    if s["kind"].as_str() == Some("asset") || s["kind"].as_str() == Some("Asset") {
        return s["file"]
            .as_str()
            .or_else(|| s["name"].as_str())
            .unwrap_or("")
            .to_owned();
    }
    format!(
        "{}::{} ({})",
        s["module"].as_str().unwrap_or(""),
        s["name"].as_str().unwrap_or(""),
        s["file"].as_str().unwrap_or("-")
    )
}

fn secret_scope_to_json(raw: &str) -> Result<Value, String> {
    match SecretScopeConfig::parse_cli(raw)? {
        SecretScopeConfig::Default => Ok(Value::String("default".into())),
        SecretScopeConfig::Disabled => Ok(Value::Null),
        SecretScopeConfig::Custom(scope) => Ok(Value::String(scope)),
    }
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

fn print_superposition_detail(sup: &Value, detail: bool, format: resolve::DiffFormat) -> Result<(), String> {
    let node_id = sup["nodeId"].as_str().unwrap_or("");
    let module = sup["module"].as_str().unwrap_or("");
    let name = sup["name"].as_str().unwrap_or("");
    let variants = sup["variants"].as_array().map_or(&[][..], Vec::as_slice);
    if !detail {
        println!("Superposition {node_id}  {module}::{name}");
        for (i, v) in variants.iter().enumerate() {
            println!(
                "  [{}] {} by {}: {}",
                i + 1,
                v["patchId"].as_str().unwrap_or(""),
                v["author"].as_str().unwrap_or(""),
                v["intent"].as_str().unwrap_or("")
            );
        }
        return Ok(());
    }
    match format {
        resolve::DiffFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(sup).map_err(|e| e.to_string())?
            );
        }
        resolve::DiffFormat::SideBySide => {
            println!("Superposition {node_id}  {module}::{name}");
            for (i, v) in variants.iter().enumerate() {
                println!(
                    "  [{}] {} by {}: {}",
                    i + 1,
                    v["patchId"].as_str().unwrap_or(""),
                    v["author"].as_str().unwrap_or(""),
                    v["intent"].as_str().unwrap_or("")
                );
            }
            let columns: Vec<Vec<String>> = variants
                .iter()
                .enumerate()
                .map(|(i, v)| {
                    let mut lines = vec![format!("[{}]", i + 1)];
                    if let Some(code) = v["code"].as_str() {
                        lines.extend(code.lines().map(String::from));
                    }
                    lines
                })
                .collect();
            let widths: Vec<usize> = columns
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
        resolve::DiffFormat::Stacked => {
            let lang = sup["language"].as_str().unwrap_or("");
            let symbol = sup["symbol"].as_str().unwrap_or(name);
            let file_display = sup["filePath"].as_str().unwrap_or("<unknown>");
            println!("## Superposition: `{symbol}` (`{node_id}`)");
            println!("File: `{file_display}` | Language: `{lang}`");
            if let Some(affected) = sup["affectedWitnesses"].as_array() {
                if !affected.is_empty() {
                    let ids: Vec<&str> = affected
                        .iter()
                        .filter_map(|w| w["id"].as_str())
                        .collect();
                    println!("Affected witnesses: {}", ids.join(", "));
                }
            }
            println!();
            println!("### Base");
            println!("{}", fenced_block(lang, sup["baseCode"].as_str().unwrap_or("")));
            for (i, v) in variants.iter().enumerate() {
                println!();
                println!(
                    "### Variant {} (`{}`)",
                    i + 1,
                    v["patchId"].as_str().unwrap_or("")
                );
                println!("- Author: `{}`", v["author"].as_str().unwrap_or(""));
                println!("- Intent: {}", v["intent"].as_str().unwrap_or(""));
                if let Some(bf) = v["baseFrontier"].as_str() {
                    println!("- Base Frontier: `{bf}`");
                }
                let status = v["witnessStatus"].as_str().unwrap_or("unknown");
                println!("- Witness Status: `{status}`");
                println!("{}", fenced_block(lang, v["code"].as_str().unwrap_or("")));
            }
            let target = if name.is_empty() { node_id } else { name };
            println!();
            println!("Next: edit `{file_display}` with the unified definition, then run:");
            println!("  ket resolve {target} --from-lens");
        }
    }
    Ok(())
}

fn render_status(mut payload: Value) -> Result<(), String> {
    let as_json = cli_contract::is_json();
    let quiet = cli_contract::is_quiet();
    if as_json {
        if let Some(obj) = payload.as_object_mut() {
            obj.remove("semanticOpLines");
            obj.remove("remoteBehindOrDiverged");
            obj.remove("blockedLandings");
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    if quiet {
        return Ok(());
    }
    let local_frontier = payload["frontier"].as_str().unwrap_or("F0");
    let working_base = payload["workingBase"].as_str().unwrap_or("F0");
    if payload["excisionWarning"].as_bool() == Some(true) {
        println!("Working base predates excision. Run 'ket sync' to refresh it.");
    }
    println!("Frontier {local_frontier}  working base {working_base}");
    let drift: Option<LensDriftReport> = serde_json::from_value(payload["drift"].clone()).ok();
    if let Some(ref d) = drift {
        println!("{}", d.format_human());
    }
    if let Ok(rf) = serde_json::from_value::<RemoteFreshnessReport>(payload["remoteFreshness"].clone()) {
        for line in rf.format_human_lines() {
            println!("{line}");
        }
    }
    let files = payload["files"].as_array().map_or(&[][..], Vec::as_slice);
    for item in files {
        println!(
            "{} {}",
            item["status"].as_str().unwrap_or("M"),
            item["path"].as_str().unwrap_or("")
        );
    }
    if let Some(leases) = payload["advisoryLeases"].as_array() {
        for lease in leases {
            println!(
                "Advisory lease {} by {} until {} UTC (Unix)",
                lease["path"].as_str().unwrap_or(""),
                lease["holder"].as_str().unwrap_or(""),
                lease["expiresAt"].as_u64().unwrap_or(0)
            );
        }
    }
    if let Some(lines) = payload["semanticOpLines"].as_array() {
        for line in lines {
            if let Some(s) = line.as_str() {
                println!("{s}");
            }
        }
    }
    if files.is_empty() {
        println!("Working tree clean");
    }
    if let Some(pending) = payload["pendingPatches"].as_array() {
        for p in pending {
            println!(
                "Pending {} by {}: {}",
                p["id"].as_str().unwrap_or(""),
                p["author"].as_str().unwrap_or(""),
                p["intent"].as_str().unwrap_or("")
            );
        }
    }
    if let Some(conflicts) = payload["causalConflicts"].as_array() {
        for c in conflicts {
            let caused_by: Vec<&str> = c["causedByPatchIds"]
                .as_array()
                .map_or_default(|a| a.iter().filter_map(Value::as_str).collect());
            println!(
                "Causal conflict {} caused by [{}]: {}",
                c["patchId"].as_str().unwrap_or(""),
                caused_by.join(", "),
                c["reason"].as_str().unwrap_or("")
            );
        }
    }
    let sups = payload["superpositions"].as_array().map_or(&[][..], Vec::as_slice);
    for s in sups {
        print_superposition_detail(s, false, resolve::resolve_diff_format(None))?;
    }
    if !sups.is_empty() {
        println!(
            "Next: run `ket diff` to inspect variants, then `ket resolve <target> --from-lens` or `--take <N>`."
        );
    } else if !files.is_empty() && drift.as_ref().is_some_and(|d| d.drifted) {
        println!(
            "Next: run `ket diff` to inspect changes, `ket check` to preview reconciliation against {local_frontier}, `ket sync` to update clean files while preserving local edits, or `ket land -m \"<summary>\"` to land."
        );
    } else if !files.is_empty() {
        println!(
            "Next: run `ket diff` to inspect changes, `ket check` to verify, or `ket land -m \"<summary>\"` to land."
        );
    } else if drift.as_ref().is_some_and(|d| d.incoming_changes_available) {
        println!("Next: run `ket sync` to update working files to {local_frontier}.");
    } else if payload["remoteBehindOrDiverged"].as_bool() == Some(true) {
        println!("Next: run `ket sync` to reconcile known remote changes.");
    }
    Ok(())
}

fn render_local_diff(mut payload: Value, format: Option<resolve::DiffFormat>, has_target: bool) -> Result<(), String> {
    let effective_format = resolve::resolve_diff_format(format);
    let emit_json = cli_contract::is_json() || effective_format == resolve::DiffFormat::Json;
    let quiet = cli_contract::is_quiet();
    if emit_json {
        if let Some(obj) = payload.as_object_mut() {
            obj.remove("excisionWarning");
            obj.remove("semanticOpLines");
            obj.remove("semanticDiffWarnings");
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    if !quiet {
        if payload["excisionWarning"].as_bool() == Some(true) {
            println!("Working base predates excision. Run 'ket sync' to refresh it.");
        }
        println!(
            "Frontier {}  working base {}",
            payload["frontier"].as_str().unwrap_or("F0"),
            payload["workingBase"].as_str().unwrap_or("F0")
        );
    }
    if let Some(warnings) = payload["semanticDiffWarnings"].as_array() {
        for w in warnings {
            if let Some(s) = w.as_str() {
                println!("{s}");
            }
        }
    }
    let files = payload["files"].as_array().map_or(&[][..], Vec::as_slice);
    for item in files {
        println!(
            "{} {}",
            item["status"].as_str().unwrap_or("M"),
            item["path"].as_str().unwrap_or("")
        );
        if let Some(summary) = item["resourceSummary"].as_str() {
            println!("{summary}");
        }
        if let Some(diff) = item["unifiedDiff"].as_str() {
            print!("{diff}");
        } else if let Some(reason) = item["textUnavailable"].as_str() {
            println!("Binary files differ or text unavailable: {reason}");
        }
    }
    if !quiet {
        if let Some(lines) = payload["semanticOpLines"].as_array() {
            for line in lines {
                if let Some(s) = line.as_str() {
                    println!("{s}");
                }
            }
        }
    }
    if files.is_empty() && !has_target && !quiet {
        println!("Working tree clean");
    }
    if let Some(sups) = payload["superpositions"].as_array() {
        for s in sups {
            print_superposition_detail(s, true, effective_format)?;
        }
    }
    Ok(())
}

fn render_range_diff(payload: &Value, stat: bool) -> Result<(), String> {
    if cli_contract::is_json() {
        println!(
            "{}",
            serde_json::to_string_pretty(payload).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    let from = payload["from"].as_str().unwrap_or("");
    let to = payload["to"].as_str().unwrap_or("");
    let changes = payload["changes"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let patch_ids = payload["patchIds"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    println!(
        "{from}..{to}  {} changes, {} patches",
        changes.len(),
        patch_ids.len()
    );
    if let Some(interp) = payload["interpretation"].as_array() {
        for file in interp {
            if let Some(reason) = file["reason"].as_str() {
                println!("{} ({reason})", file["path"]);
            }
            if !stat && file["view"] == "derived" {
                if let Some(hunks) = file["hunks"].as_array().filter(|v| !v.is_empty()) {
                    let path = file["path"].as_str().unwrap_or_default();
                    println!("--- a/{path}\n+++ b/{path}");
                    for h in hunks {
                        print!("{}", h.as_str().unwrap_or_default());
                    }
                }
            }
        }
    }
    for c in changes {
        let old = c.get("old").filter(|v| v.is_object()).map(range_surface_label_json);
        let new = c.get("new").filter(|v| v.is_object()).map(range_surface_label_json);
        let path = match (&old, &new) {
            (Some(a), Some(b)) if a != b => format!("{a} -> {b}"),
            _ => old.clone().or_else(|| new.clone()).unwrap_or_default(),
        };
        let delta = c["byteDelta"]
            .as_i64()
            .map_or_else(String::new, |v| format!(" {v:+} bytes"));
        let kinds: Vec<&str> = c["changes"]
            .as_array()
            .map_or_default(|a| a.iter().filter_map(Value::as_str).collect());
        println!(
            "{} {path}{delta} [{}]",
            kinds.join(", "),
            c["nodeId"].as_str().unwrap_or("")
        );
        if let Some(reason) = c["omitted"].as_str() {
            println!("  content omitted ({reason})");
        }
        if stat {
            continue;
        }
        if let Some(sig) = c["oldContract"]["signature"].as_str() {
            println!("- {sig}");
        }
        if let Some(sig) = c["newContract"]["signature"].as_str() {
            println!("+ {sig}");
        }
        for (sign, key) in [("-", "removedEdges"), ("+", "addedEdges")] {
            if let Some(edges) = c[key].as_array() {
                for edge in edges {
                    println!(
                        "{sign} {} -> {}",
                        edge["kind"].as_str().unwrap_or(""),
                        edge["to"].as_str().unwrap_or("")
                    );
                }
            }
        }
        if let Some(broken) = c["brokenCallers"].as_array() {
            for id in broken {
                if let Some(s) = id.as_str() {
                    println!("  broken caller {s}");
                }
            }
        }
        if let Some(updated) = c["updatedCallers"].as_array() {
            for id in updated {
                if let Some(s) = id.as_str() {
                    println!("  updated caller {s}");
                }
            }
        }
        if let Some(hunks) = c["hunks"].as_array().filter(|h| !h.is_empty()) {
            println!(
                "--- a/{}\n+++ b/{}",
                old.as_deref().unwrap_or(""),
                new.as_deref().unwrap_or("")
            );
            for h in hunks {
                print!("{}", h.as_str().unwrap_or_default());
            }
        }
    }
    if payload["restrictedContentOmitted"].as_bool() == Some(true) {
        println!("Restricted content omitted");
    }
    Ok(())
}

fn render_log(payload: &Value, revision: Option<&str>) -> Result<(), String> {
    let as_json = cli_contract::is_json();
    let jsonl = cli_contract::is_jsonl();
    let quiet = cli_contract::is_quiet();
    let entries = payload["entries"].as_array().map_or(&[][..], Vec::as_slice);
    let genesis_nodes = payload["genesisNodes"].as_u64().unwrap_or(0);
    let entry_count = payload["entryCount"].as_u64().unwrap_or(entries.len() as u64);

    if jsonl {
        for e in entries {
            let mut record = e.clone();
            if let Some(obj) = record.as_object_mut() {
                obj.remove("witnessesCount");
                obj.insert("type".into(), json!("entry"));
            }
            cli_contract::emit_jsonl_value(&record)?;
        }
        cli_contract::emit_jsonl_value(&json!({
            "type": "summary",
            "auditVerified": true,
            "entryCount": entry_count,
            "genesisNodes": genesis_nodes,
        }))?;
        return Ok(());
    }
    if as_json {
        let cleaned: Vec<Value> = entries
            .iter()
            .map(|e| {
                let mut item = e.clone();
                if let Some(obj) = item.as_object_mut() {
                    obj.remove("witnessesCount");
                }
                item
            })
            .collect();
        println!(
            "{}",
            json!({
                "entries": cleaned,
                "auditVerified": true,
                "genesisNodes": genesis_nodes,
            })
        );
        return Ok(());
    }
    for e in entries {
        let label = e["frontier"].as_str().unwrap_or("");
        let patch_id = e["patchId"].as_str().unwrap_or("");
        let author = e["author"].as_str().unwrap_or("");
        let intent = e["intent"].as_str().unwrap_or("");
        if quiet {
            println!("{label}\t{patch_id}\t{author}\t{intent}");
            continue;
        }
        let sig = if e["signatureVerified"].as_bool() == Some(true) {
            "verified"
        } else {
            "INVALID"
        };
        let parents: Vec<&str> = e["parents"]
            .as_array()
            .map_or_default(|a| a.iter().filter_map(Value::as_str).collect());
        println!("{label}  {patch_id}  {author}  signature={sig}  {intent}");
        println!(
            "  base={} parents=[{}] witnesses={}",
            e["baseFrontier"].as_str().unwrap_or(""),
            parents.join(", "),
            e["witnessesCount"].as_u64().unwrap_or(0)
        );
        if revision.is_some() {
            println!(
                "  audit #{} SHA-512 {}",
                e["index"].as_u64().unwrap_or(0),
                e["entryHash"].as_str().unwrap_or("")
            );
            if let Some(ops) = e["operations"].as_array() {
                for op in ops {
                    println!(
                        "  {} {}",
                        op["kind"].as_str().unwrap_or(""),
                        op["nodeId"].as_str().unwrap_or("")
                    );
                }
            }
        }
    }
    if revision.is_none_or(|s| s == "F0") && !quiet {
        println!("F0  genesis  {genesis_nodes} nodes");
    }
    if !quiet {
        println!(
            "Audit verified: {entry_count} entries, SHA-512 chain and ML-DSA-87 signatures"
        );
    }
    Ok(())
}

fn render_checkout(payload: &Value, out: Option<&Path>) -> Result<(), String> {
    let as_json = cli_contract::is_json();
    let quiet = cli_contract::is_quiet();
    let frontier = payload["frontier"].as_str().unwrap_or("");
    let merkle_root = payload["merkleRoot"].as_str().unwrap_or("");
    if as_json {
        cli_contract::emit_json_value(payload)?;
        return Ok(());
    }
    if quiet {
        return Ok(());
    }
    if let Some(dir) = out {
        let nodes_count = payload["nodes"].as_u64().unwrap_or(0);
        println!("{frontier}  {nodes_count} nodes  root {merkle_root}");
        let exported = payload["exportedFiles"].as_array().map_or(0, Vec::len);
        println!("Exported {exported} files to {}", dir.display());
    } else {
        let nodes = payload["nodes"].as_array().map_or(&[][..], Vec::as_slice);
        println!("{frontier}  {} nodes  root {merkle_root}", nodes.len());
        for node in nodes {
            println!(
                "  {}::{}  {}",
                node["module"].as_str().unwrap_or(""),
                node["name"].as_str().unwrap_or(""),
                node["nodeId"].as_str().unwrap_or("")
            );
        }
    }
    Ok(())
}

fn render_tracks_list(res: &Value) {
    let default_landing = res["defaultLanding"].as_str().unwrap_or("main");
    let default_proposal_base = res["defaultProposalBase"].as_str().unwrap_or(default_landing);
    println!("defaults: landing={default_landing}  proposalBase={default_proposal_base}");
    if let Some(tracks) = res["tracks"].as_array() {
        for t in tracks {
            let name = t["name"].as_str().unwrap_or("");
            let label = t["frontierLabel"].as_str().unwrap_or(name);
            let mut flags = Vec::new();
            if name == default_landing {
                flags.push("defaultLanding".to_owned());
            }
            if name == default_proposal_base {
                flags.push("defaultProposalBase".to_owned());
            }
            if t["requireApproval"].as_bool() == Some(true) {
                flags.push("approval required".to_owned());
            }
            if let Some(tier) = t["minVerificationTier"].as_str() {
                if tier != "none" && !tier.is_empty() {
                    flags.push(format!("minTier={tier}"));
                }
            }
            if t["protected"].as_bool() == Some(true) {
                flags.push("protected".to_owned());
            }
            let integrate_from: Vec<&str> = t["integrateFrom"]
                .as_array()
                .map_or_default(|a| a.iter().filter_map(Value::as_str).collect());
            if !integrate_from.is_empty() {
                flags.push(format!("integrateFrom=[{}]", integrate_from.join(",")));
            }
            match t["resolvedSecretScope"].as_str() {
                Some(scope) => flags.push(format!("secretScope={scope}")),
                None => flags.push("secretScope=none".to_owned()),
            }
            let meta = if flags.is_empty() {
                String::new()
            } else {
                format!(" ({})", flags.join(", "))
            };
            let patches: Vec<&str> = t["patchIds"]
                .as_array()
                .map_or_default(|a| a.iter().filter_map(Value::as_str).collect());
            println!("{label}{meta}  {}", patches.join(" "));
        }
    }
    render_proposals_list(res);
}

fn render_proposals_list(res: &Value) {
    if let Some(proposals) = res["proposals"].as_array() {
        for p in proposals {
            let authors: Vec<&str> = p["authors"]
                .as_array()
                .map_or_default(|a| a.iter().filter_map(Value::as_str).collect());
            let author_str = if authors.is_empty() {
                p["author"].as_str().unwrap_or("").to_owned()
            } else {
                authors.join(", ")
            };
            let approved: Vec<&str> = p["approvedBy"]
                .as_array()
                .map_or_default(|a| a.iter().filter_map(Value::as_str).collect());
            let patches: Vec<&str> = p["patchIds"]
                .as_array()
                .map_or_default(|a| a.iter().filter_map(Value::as_str).collect());
            println!(
                "proposal:{} by {} on {}  clean={}  conflicts={}  approved=[{}]  patches=[{}]",
                p["slug"].as_str().unwrap_or(""),
                author_str,
                p["baseFrontier"].as_str().unwrap_or(""),
                p["clean"].as_bool().unwrap_or(false),
                p["conflictCount"].as_u64().unwrap_or(0),
                approved.join(", "),
                patches.join(", ")
            );
        }
    }
}

fn render_track_show(res: &Value) -> Result<(), String> {
    if cli_contract::is_json() {
        println!(
            "{}",
            serde_json::to_string_pretty(res).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    let track = &res["track"];
    println!("{}", track["frontierLabel"].as_str().unwrap_or(""));
    println!(
        "  defaultLanding:      {}",
        track["isDefaultLanding"].as_bool().unwrap_or(false)
    );
    println!(
        "  defaultProposalBase: {}",
        track["isDefaultProposalBase"].as_bool().unwrap_or(false)
    );
    println!(
        "  requireApproval:     {}",
        track["requireApproval"].as_bool().unwrap_or(false)
    );
    println!(
        "  minVerificationTier: {}",
        track["minVerificationTier"].as_str().unwrap_or("none")
    );
    println!(
        "  protected:           {}",
        track["protected"].as_bool().unwrap_or(false)
    );
    let integrate_from: Vec<&str> = track["integrateFrom"]
        .as_array()
        .map_or_default(|a| a.iter().filter_map(Value::as_str).collect());
    println!(
        "  integrateFrom:       {}",
        if integrate_from.is_empty() {
            "(any)".to_owned()
        } else {
            integrate_from.join(", ")
        }
    );
    let downstream: Vec<&str> = track["downstreamTracks"]
        .as_array()
        .map_or_default(|a| a.iter().filter_map(Value::as_str).collect());
    println!(
        "  downstreamTracks:    {}",
        if downstream.is_empty() {
            "(none)".to_owned()
        } else {
            downstream.join(", ")
        }
    );
    println!(
        "  secretScope:         {}",
        track["resolvedSecretScope"]
            .as_str()
            .unwrap_or("disabled (null)")
    );
    let patches: Vec<&str> = track["patchIds"]
        .as_array()
        .map_or_default(|a| a.iter().filter_map(Value::as_str).collect());
    println!("  patches ({}):         {}", patches.len(), patches.join(" "));
    Ok(())
}

fn select_service_for_explicit_creds(
    store_root: &Path,
    lens_dir: Option<&Path>,
    manifest: Option<&LocalLensManifest>,
    key_file: Option<&Path>,
    cert_file: Option<&Path>,
) -> Result<(Box<UserServiceClient>, CanonicalStoreIdentity, CallerSigner), String> {
    match select_backend_for_store(store_root, lens_dir, manifest, key_file, cert_file)? {
        SelectedStoreBackend::PerUserService {
            client,
            store,
            signer,
        } => Ok((client, store, signer)),
        SelectedStoreBackend::Embedded => Err(
            "Invariant violation: embedded backend returned while per-user service is enabled"
                .into(),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_excise_service(
    store_root: &Path,
    lens_dir: &Path,
    manifest: Option<&LocalLensManifest>,
    actor: Option<&str>,
    goal: Option<&str>,
    whole: bool,
    key_file: Option<&Path>,
    cert_file: Option<&Path>,
    dry_run: bool,
    plan: Option<&str>,
    interactive: bool,
) -> Result<(), String> {
    let clock = SystemClock::new();
    let (client, store, signer) =
        select_service_for_explicit_creds(store_root, Some(lens_dir), manifest, key_file, cert_file)?;
    let actor_target = actor.unwrap_or("@goal");
    let plan_state_resp = client
        .workspace_plan_state(
            &store,
            &signer,
            &WorkspacePlanStateRequest {
                track: None,
                actor: goal.is_none().then(|| actor_target.to_owned()),
            },
            &clock,
        )
        .map_err(cli_contract::map_workspace_err)?;
    if goal.is_none() && plan_state_resp["hasActorPatches"].as_bool() != Some(true) {
        return Err(format!("No patches by {actor_target}"));
    }
    let mut preview = call_signed_tool_via_service(
        &client,
        &store,
        &signer,
        "ket_excise_actor",
        json!({
            "actorId": actor_target,
            "requesterId": signer.actor_id(),
            "dryRun": true,
            "goalId": goal,
            "wholeGoals": whole,
        }),
    )?;
    if preview["ok"] != true {
        if let Some(ws_err) = ket_daemon::WorkspaceError::from_tool_payload(&preview) {
            return Err(cli_contract::map_workspace_err(ws_err));
        }
        return Err(preview["reason"]
            .as_str()
            .unwrap_or("Actor excision rejected")
            .into());
    }
    let log_tip = plan_state_resp["logTip"].as_str().unwrap_or("");
    let frontier = plan_state_resp["frontier"].as_str().unwrap_or("F0");
    let canonical_plan_state = json!({
        "logTip": log_tip,
        "frontier": frontier,
        "actor": actor_target,
        "goal": goal,
        "wholeGoals": whole,
        "preview": preview,
    });
    let plan_id = cli_contract::compute_plan_digest("excise", &canonical_plan_state);
    let preview_cmd = build_excise_cmd(actor, goal, whole, key_file, cert_file, "--dry-run");
    let apply_cmd = build_excise_cmd(
        actor,
        goal,
        whole,
        key_file,
        cert_file,
        &format!("--plan {plan_id}"),
    );

    if dry_run {
        if let Some(obj) = preview.as_object_mut() {
            obj.insert("dryRun".into(), json!(true));
            obj.insert("planId".into(), json!(plan_id));
            obj.insert("frontier".into(), json!(frontier));
            obj.insert("logTip".into(), json!(log_tip));
            obj.insert("nextSteps".into(), json!([apply_cmd]));
        }
        if cli_contract::is_json() || goal.is_some() {
            cli_contract::emit_json_value(&preview)?;
        } else if !cli_contract::is_quiet() {
            let malicious = preview["malicious"].as_array().map_or(0, Vec::len);
            let tainted = preview["tainted"].as_array().map_or(0, Vec::len);
            let surviving = preview["surviving"].as_array().map_or(0, Vec::len);
            println!(
                "Excise preview (dry-run) for {actor_target} @ {frontier}: malicious={malicious}, tainted={tainted}, surviving={surviving}"
            );
            println!("  planId: {plan_id}");
            println!("Next: run `{apply_cmd}` to execute this reviewed excision.");
        }
        return Ok(());
    }

    if let Some(supplied) = plan {
        cli_contract::verify_plan_digest("excise", supplied, &plan_id, &preview_cmd)?;
    } else if interactive {
        cli_contract::require_interactive_tty("excise", &apply_cmd)?;
        let malicious = preview["malicious"].as_array().map_or(0, Vec::len);
        let tainted = preview["tainted"].as_array().map_or(0, Vec::len);
        let surviving = preview["surviving"].as_array().map_or(0, Vec::len);
        eprintln!(
            "Excise impact for {actor_target} @ {frontier}: malicious={malicious}, tainted={tainted}, surviving={surviving}"
        );
        cli_contract::confirm_destructive_plan_tty("excise", &plan_id, &apply_cmd)?;
        let fresh = client
            .workspace_plan_state(&store, &signer, &WorkspacePlanStateRequest::default(), &clock)
            .map_err(cli_contract::map_workspace_err)?;
        if fresh["logTip"].as_str() != Some(log_tip) || fresh["frontier"].as_str() != Some(frontier)
        {
            return Err(CliError::stale_plan(
                "Workspace state changed while waiting for excision confirmation",
            )
            .with_next_step(format!(
                "Re-run `{preview_cmd}` to review updated impact and obtain a fresh --plan digest."
            ))
            .into_tagged_string());
        }
    } else {
        let malicious = preview["malicious"].as_array().map_or(0, Vec::len);
        let tainted = preview["tainted"].as_array().map_or(0, Vec::len);
        return Err(CliError::confirmation_required(format!(
            "Refusing destructive excision of {actor_target} (malicious={malicious}, tainted={tainted}) without explicit plan authorization"
        ))
        .with_next_step(format!("Preview impact: `{preview_cmd}`"))
        .with_next_step(format!("Authorize reviewed plan: `{apply_cmd}`"))
        .with_details(json!({
            "planId": plan_id,
            "frontier": frontier,
            "maliciousCount": malicious,
            "taintedCount": tainted,
            "preview": preview,
        }))
        .into_tagged_string());
    }

    let mut result = call_signed_tool_via_service(
        &client,
        &store,
        &signer,
        "ket_excise_actor",
        json!({
            "actorId": actor_target,
            "requesterId": signer.actor_id(),
            "dryRun": false,
            "goalId": goal,
            "wholeGoals": whole,
        }),
    )?;
    if result["ok"] != true {
        if let Some(ws_err) = ket_daemon::WorkspaceError::from_tool_payload(&result) {
            return Err(cli_contract::map_workspace_err(ws_err));
        }
        return Err(result["reason"]
            .as_str()
            .unwrap_or("Actor excision rejected")
            .into());
    }
    let after_frontier = result["frontier"].as_str().unwrap_or(frontier).to_owned();
    if let Some(obj) = result.as_object_mut() {
        obj.insert("planId".into(), json!(plan_id));
        obj.insert("nextSteps".into(), json!(["ket sync"]));
    }
    if cli_contract::is_json() || goal.is_some() {
        cli_contract::emit_json_value(&result)?;
        return Ok(());
    }
    if !cli_contract::is_quiet() {
        println!(
            "Excised {actor_target} -> {after_frontier} ({} total excised patches). Run 'ket sync' to update files.",
            result["excisedCount"]
        );
    }
    Ok(())
}

fn build_excise_cmd(
    actor: Option<&str>,
    goal: Option<&str>,
    whole: bool,
    key_file: Option<&Path>,
    cert_file: Option<&Path>,
    mode_flag: &str,
) -> String {
    let mut parts = if let Some(slug) = goal {
        if actor.is_none() && key_file.is_none() && cert_file.is_none() && !whole {
            vec!["ket".to_owned(), "goal".to_owned(), "abort".to_owned(), slug.to_owned()]
        } else {
            vec!["ket".to_owned(), "excise".to_owned(), "--goal".to_owned(), slug.to_owned()]
        }
    } else {
        vec![
            "ket".to_owned(),
            "excise".to_owned(),
            actor.unwrap_or("@goal").to_owned(),
        ]
    };
    if whole {
        parts.push("--whole-goals".to_owned());
    }
    if let Some(kf) = key_file {
        parts.push("--key-file".to_owned());
        parts.push(kf.display().to_string());
    }
    if let Some(cf) = cert_file {
        parts.push("--cert-file".to_owned());
        parts.push(cf.display().to_string());
    }
    parts.push(mode_flag.to_owned());
    parts.join(" ")
}

fn run_proposal_service(
    store_root: &Path,
    lens_dir: &Path,
    manifest: Option<&LocalLensManifest>,
    default_client: &UserServiceClient,
    default_store: &CanonicalStoreIdentity,
    default_signer: &CallerSigner,
    action: track::Proposal,
) -> Result<Option<Value>, String> {
    let clock = SystemClock::new();
    match action {
        track::Proposal::List => {
            let res = default_client
                .call_tool(
                    default_store,
                    default_signer,
                    None,
                    "ket_tracks",
                    json!({ "section": "proposals", "includeDetails": true }),
                    &clock,
                )
                .map_err(cli_contract::map_workspace_err)?;
            let proposals = res["proposals"].as_array().cloned().unwrap_or_default();
            if cli_contract::is_json() {
                cli_contract::emit_json_value(&json!({
                    "ok": true,
                    "proposals": proposals,
                }))?;
            } else if proposals.is_empty() {
                if !cli_contract::is_quiet() {
                    println!("No active proposals.");
                }
            } else {
                render_proposals_list(&res);
            }
            Ok(None)
        }
        track::Proposal::Submit(args) => {
            let resp = default_client
                .proposal_bundle(
                    default_store,
                    default_signer,
                    None,
                    &ProposalBundleRequest::SignedData {
                        slug: args.slug,
                        remote: args.to,
                    },
                    &clock,
                )
                .map_err(cli_contract::map_workspace_err)?;
            let url = resp["url"].as_str().unwrap_or("");
            let bundle = resp["bundle"].as_str().unwrap_or("");
            let auth = args.auth.resolve_for(url)?.ok_or("Authentication required")?;
            ket_daemon::remote::submit_proposal(url, &auth, &args.target, bundle).map(Some)
        }
        track::Proposal::Export(args) => default_client
            .proposal_bundle(
                default_store,
                default_signer,
                None,
                &ProposalBundleRequest::Export {
                    slug: args.slug,
                    out: args.out,
                },
                &clock,
            )
            .map(Some)
            .map_err(cli_contract::map_workspace_err),
        track::Proposal::Import(args) => default_client
            .proposal_bundle(
                default_store,
                default_signer,
                None,
                &ProposalBundleRequest::Import {
                    file: args.file,
                    target: args.target,
                },
                &clock,
            )
            .map(Some)
            .map_err(cli_contract::map_workspace_err),
        track::Proposal::ReviewBundle(args) => default_client
            .proposal_bundle(
                default_store,
                default_signer,
                None,
                &ProposalBundleRequest::ReviewBundle {
                    bundle: args.staged.bundle,
                    target: args.staged.target,
                    patches: args.patches,
                },
                &clock,
            )
            .map(Some)
            .map_err(cli_contract::map_workspace_err),
        track::Proposal::RejectBundle(args) => default_client
            .proposal_bundle(
                default_store,
                default_signer,
                None,
                &ProposalBundleRequest::RejectBundle {
                    bundle: args.bundle,
                    target: args.target,
                },
                &clock,
            )
            .map(Some)
            .map_err(cli_contract::map_workspace_err),
        track::Proposal::Admit(args) => default_client
            .proposal_bundle(
                default_store,
                default_signer,
                None,
                &ProposalBundleRequest::Admit {
                    bundle: args.selection.staged.bundle,
                    target: args.selection.staged.target,
                    patches: args.selection.patches,
                    expected_revision: args.expected_revision,
                },
                &clock,
            )
            .map(Some)
            .map_err(cli_contract::map_workspace_err),
        track::Proposal::Inspect(args) => call_signed_tool_via_service(
            default_client,
            default_store,
            default_signer,
            "ket_proposal_inspect",
            json!({
                "slug": args.slug,
                "actorId": default_signer.actor_id(),
                "after": args.after,
                "diffRevision": args.diff_revision,
            }),
        )
        .map(Some),
        track::Proposal::Create {
            slug,
            base,
            goal,
            complete,
            patches,
        } => {
            let base_track = if let Some(b) = base {
                b
            } else {
                let ps = default_client
                    .workspace_plan_state(
                        default_store,
                        default_signer,
                        &WorkspacePlanStateRequest::default(),
                        &clock,
                    )
                    .map_err(cli_contract::map_workspace_err)?;
                ps["defaultProposalBase"]
                    .as_str()
                    .unwrap_or("main")
                    .to_owned()
            };
            call_signed_tool_via_service(
                default_client,
                default_store,
                default_signer,
                "ket_proposal_create",
                json!({
                    "slug": slug,
                    "actorId": default_signer.actor_id(),
                    "baseTrack": base_track,
                    "patchIds": patches,
                    "goalId": goal,
                    "complete": complete,
                }),
            )
            .map(Some)
        }
        track::Proposal::Combine {
            slug,
            base,
            sources,
        } => call_signed_tool_via_service(
            default_client,
            default_store,
            default_signer,
            "ket_proposal_combine",
            json!({
                "slug": slug,
                "actorId": default_signer.actor_id(),
                "baseTrack": base,
                "sourceSlugs": sources,
            }),
        )
        .map(Some),
        track::Proposal::Revise(args) => {
            let track::ReviseArgs {
                target,
                base,
                goal,
                patches,
            } = *args;
            run_revision_action_service(
                store_root,
                lens_dir,
                manifest,
                "ket_proposal_revise",
                &target,
                json!({"goalId": goal, "baseTrack": base, "patchIds": patches}),
            )
        }
        track::Proposal::Verify(args) => run_revision_action_service(
            store_root,
            lens_dir,
            manifest,
            "ket_proposal_verify",
            &args,
            json!({}),
        ),
        track::Proposal::Withdraw(args) => run_revision_action_service(
            store_root,
            lens_dir,
            manifest,
            "ket_proposal_withdraw",
            &args,
            json!({}),
        ),
        track::Proposal::Reject(args) => run_revision_action_service(
            store_root,
            lens_dir,
            manifest,
            "ket_proposal_review",
            &args.target,
            json!({"decision": "reject", "instructions": args.instructions}),
        ),
        track::Proposal::RequestChanges(args) => run_revision_action_service(
            store_root,
            lens_dir,
            manifest,
            "ket_proposal_review",
            &args.target,
            json!({"decision": "request_changes", "instructions": args.instructions}),
        ),
        track::Proposal::Approve {
            slug,
            target_track,
            expected_revision,
            key_file,
            cert_file,
        } => {
            let (c, st, s) = select_service_for_explicit_creds(
                store_root,
                Some(lens_dir),
                manifest,
                key_file.as_deref(),
                cert_file.as_deref(),
            )?;
            let mut payload = json!({
                "slug": slug,
                "approverId": s.actor_id(),
                "expectedRevision": expected_revision,
            });
            if let Some(track) = target_track {
                payload["targetTrack"] = json!(track);
            }
            call_signed_tool_via_service(&c, &st, &s, "ket_proposal_approve", payload).map(Some)
        }
    }
}

fn run_revision_action_service(
    store_root: &Path,
    lens_dir: &Path,
    manifest: Option<&LocalLensManifest>,
    name: &str,
    target: &track::RevisionArgs,
    mut args: Value,
) -> Result<Option<Value>, String> {
    let (c, st, s) = select_service_for_explicit_creds(
        store_root,
        Some(lens_dir),
        manifest,
        target.key_file.as_deref(),
        target.cert_file.as_deref(),
    )?;
    args["slug"] = json!(target.slug);
    args["expectedRevision"] = json!(target.expected_revision);
    args["actorId"] = json!(s.actor_id());
    call_signed_tool_via_service(&c, &st, &s, name, args).map(Some)
}

fn run_track_service(
    store_root: &Path,
    lens_dir: &Path,
    manifest: Option<&LocalLensManifest>,
    default_client: &UserServiceClient,
    default_store: &CanonicalStoreIdentity,
    default_signer: &CallerSigner,
    action: track::Action,
) -> Result<(), String> {
    let clock = SystemClock::new();
    let result = match action {
        track::Action::List => {
            let res = default_client
                .call_tool(default_store, default_signer, None, "ket_tracks", json!({}), &clock)
                .map_err(cli_contract::map_workspace_err)?;
            if cli_contract::is_json() {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                );
            } else if !cli_contract::is_quiet() {
                render_tracks_list(&res);
            }
            return Ok(());
        }
        track::Action::Show { name } => {
            let res = default_client
                .call_tool(
                    default_store,
                    default_signer,
                    None,
                    "ket_track_show",
                    json!({ "name": name }),
                    &clock,
                )
                .map_err(cli_contract::map_workspace_err)?;
            return render_track_show(&res);
        }
        track::Action::Create(args) => {
            let (c, st, s) = select_service_for_explicit_creds(
                store_root,
                Some(lens_dir),
                manifest,
                args.key_file.as_deref(),
                args.cert_file.as_deref(),
            )?;
            let mut payload = json!({
                "name": args.name,
                "actorId": s.actor_id(),
                "integrateFrom": args.integrate_from,
                "requireApproval": args.require_approval,
                "protected": args.protected,
                "initSecretScope": args.init_secret_scope,
            });
            if let Some(src) = args.from_track {
                payload["fromTrack"] = json!(src);
            }
            if let Some(tier_raw) = args.min_verification_tier {
                let tier = VerificationTier::parse(&tier_raw)?;
                payload["minVerificationTier"] = json!(tier.as_str());
            }
            if let Some(scope_raw) = args.secret_scope {
                payload["secretScope"] = secret_scope_to_json(&scope_raw)?;
            }
            call_signed_tool_via_service(&c, &st, &s, "ket_track_create", payload)?
        }
        track::Action::Update(args) => {
            let (c, st, s) = select_service_for_explicit_creds(
                store_root,
                Some(lens_dir),
                manifest,
                args.key_file.as_deref(),
                args.cert_file.as_deref(),
            )?;
            let mut payload = json!({
                "name": args.name,
                "actorId": s.actor_id(),
            });
            if let Some(req) = args.require_approval {
                payload["requireApproval"] = json!(req);
            }
            if let Some(raw_upstreams) = args.integrate_from {
                let list: Vec<String> = raw_upstreams
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect();
                payload["integrateFrom"] = json!(list);
            }
            if let Some(tier_raw) = args.min_verification_tier {
                let tier = VerificationTier::parse(&tier_raw)?;
                payload["minVerificationTier"] = json!(tier.as_str());
            }
            if let Some(scope_raw) = args.secret_scope {
                payload["secretScope"] = secret_scope_to_json(&scope_raw)?;
            }
            if let Some(prot) = args.protected {
                payload["protected"] = json!(prot);
            }
            call_signed_tool_via_service(&c, &st, &s, "ket_track_update", payload)?
        }
        track::Action::SetDefault(args) => {
            let (c, st, s) = select_service_for_explicit_creds(
                store_root,
                Some(lens_dir),
                manifest,
                args.key_file.as_deref(),
                args.cert_file.as_deref(),
            )?;
            let mut payload = json!({
                "actorId": s.actor_id(),
                "defaultLanding": args.name,
            });
            if let Some(base) = args.proposal_base {
                payload["defaultProposalBase"] = json!(base);
            }
            call_signed_tool_via_service(&c, &st, &s, "ket_track_set_default", payload)?
        }
        track::Action::Delete {
            name,
            dry_run,
            plan,
            key_file,
            cert_file,
        } => {
            let (c, st, s) = select_service_for_explicit_creds(
                store_root,
                Some(lens_dir),
                manifest,
                key_file.as_deref(),
                cert_file.as_deref(),
            )?;
            let ps = c
                .workspace_plan_state(
                    &st,
                    &s,
                    &WorkspacePlanStateRequest {
                        track: Some(name.clone()),
                        actor: None,
                    },
                    &clock,
                )
                .map_err(cli_contract::map_workspace_err)?;
            let tinfo = &ps["track"];
            let preview_state = json!({
                "logTip": ps["logTip"],
                "frontier": ps["frontier"],
                "track": name,
                "patchIds": tinfo["patchIds"],
                "protected": tinfo["protected"],
                "isDefaultLanding": tinfo["isDefaultLanding"],
                "isDefaultProposalBase": tinfo["isDefaultProposalBase"],
                "blockingProposals": tinfo["blockingProposals"],
            });
            let plan_id = cli_contract::compute_plan_digest("track-delete", &preview_state);
            let refresh_cmd = format!("ket track delete {name} --dry-run");
            let apply_cmd = format!("ket track delete {name} --plan {plan_id}");
            if dry_run {
                if cli_contract::is_json() {
                    let mut payload = preview_state;
                    payload["ok"] = json!(true);
                    payload["dryRun"] = json!(true);
                    payload["planId"] = json!(plan_id);
                    payload["nextSteps"] = json!([apply_cmd]);
                    cli_contract::emit_json_value(&payload)?;
                } else if !cli_contract::is_quiet() {
                    println!(
                        "Track delete preview (dry-run): {name} ({} patch(es), protected={}, blockingProposals={})",
                        tinfo["patchIds"].as_array().map_or(0, Vec::len),
                        tinfo["protected"].as_bool().unwrap_or(false),
                        tinfo["blockingProposals"].as_array().map_or(0, Vec::len)
                    );
                    println!("  planId: {plan_id}");
                    println!("Next: run `{apply_cmd}` to delete this track.");
                }
                return Ok(());
            }
            if let Some(ref supplied) = plan {
                cli_contract::verify_plan_digest("track delete", supplied, &plan_id, &refresh_cmd)?;
            }
            call_signed_tool_via_service(
                &c,
                &st,
                &s,
                "ket_track_delete",
                json!({
                    "name": name,
                    "actorId": s.actor_id(),
                }),
            )?
        }
        track::Action::SetApproval {
            track,
            require_approval,
            key_file,
            cert_file,
        } => {
            let (c, st, s) = select_service_for_explicit_creds(
                store_root,
                Some(lens_dir),
                manifest,
                key_file.as_deref(),
                cert_file.as_deref(),
            )?;
            call_signed_tool_via_service(
                &c,
                &st,
                &s,
                "ket_track_update",
                json!({
                    "name": track,
                    "actorId": s.actor_id(),
                    "requireApproval": require_approval,
                }),
            )?
        }
        track::Action::Proposal { action } => {
            match run_proposal_service(
                store_root,
                lens_dir,
                manifest,
                default_client,
                default_store,
                default_signer,
                *action,
            )? {
                Some(v) => v,
                None => return Ok(()),
            }
        }
        track::Action::Integrate(args) => {
            let (c, st, s) = select_service_for_explicit_creds(
                store_root,
                Some(lens_dir),
                manifest,
                args.key_file.as_deref(),
                args.cert_file.as_deref(),
            )?;
            call_signed_tool_via_service(
                &c,
                &st,
                &s,
                "ket_integrate",
                json!({
                    "fromTrack": args.from,
                    "toTrack": args.to,
                    "proposalSlug": args.from.strip_prefix("proposal:"),
                    "integratedBy": s.actor_id(),
                }),
            )?
        }
    };
    if result["ok"] != true {
        return Err(result["reason"]
            .as_str()
            .unwrap_or("Track update rejected")
            .into());
    }
    if result.get("currentRevision").is_some()
        || result.get("bundle").is_some()
        || result.get("cursor").is_some()
    {
        println!("{result}");
    } else {
        let tracks_res = default_client
            .call_tool(default_store, default_signer, None, "ket_tracks", json!({}), &clock)
            .map_err(cli_contract::map_workspace_err)?;
        render_tracks_list(&tracks_res);
    }
    Ok(())
}

fn edit_in_external_editor(language: &str, code: &str) -> Result<String, String> {
    let editor = std::env::var_os("VISUAL")
        .or_else(|| std::env::var_os("EDITOR"))
        .ok_or("Set VISUAL or EDITOR to an executable, or use --file / --from-lens")?;
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let path = tmp.path().join(format!("resolution.{language}"));
    fs::write(&path, code).map_err(|e| e.to_string())?;
    if !ProcessCommand::new(editor)
        .arg(&path)
        .status()
        .map_err(|e| e.to_string())?
        .success()
    {
        return Err("Editor failed. Resolution cancelled".into());
    }
    fs::read_to_string(path).map_err(|e| e.to_string())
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

/// Execute `ket resolve` through the per-user service with local patch verification and signing.
pub(super) fn run_resolve(
    client: &UserServiceClient,
    store: &CanonicalStoreIdentity,
    signer: &CallerSigner,
    args: &resolve::Args,
    lens_hint: Option<&DiscoveredLens>,
) -> Result<(), String> {
    let clock = SystemClock::new();
    let from_lens_resolved: Option<PathBuf> = if let Some(ref requested) = args.from_lens {
        if requested == Path::new(".") {
            if let Some(lens) = lens_hint {
                Some(lens.lens_root.clone())
            } else {
                let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
                Some(
                    cwd.ancestors()
                        .find(|p| p.join(".ket-lens/manifest.json").is_file())
                        .map_or_else(|| store.canonical_store_root.clone(), Path::to_path_buf),
                )
            }
        } else {
            if !requested.is_dir() {
                return Err(format!(
                    "Lens directory '{}' does not exist or is not a directory",
                    requested.display()
                ));
            }
            Some(requested.clone())
        }
    } else {
        None
    };

    let inspected = client
        .inspect_superposition(
            store,
            signer,
            &SuperpositionInspectRequest {
                target: args.target.clone(),
                from_lens: from_lens_resolved.clone(),
                from_file: args.from_file.clone(),
                include_text_merge: args.merge,
            },
            &clock,
        )
        .map_err(cli_contract::map_workspace_err)?;

    let as_json = cli_contract::is_json();
    if !as_json && !cli_contract::is_quiet() && args.from_lens.is_none() && args.from_file.is_none()
    {
        print_superposition_detail(
            &inspected["detail"],
            true,
            resolve::resolve_diff_format(None),
        )?;
    }

    let node_id = inspected["nodeId"]
        .as_str()
        .ok_or("Missing nodeId in superposition inspect response")?
        .to_owned();
    let frontier = inspected["frontier"]
        .as_str()
        .unwrap_or("F0")
        .to_owned();
    let expected: Vec<String> = serde_json::from_value(inspected["expectedParents"].clone())
        .map_err(|e| format!("Decode expectedParents: {e}"))?;
    let bodies: Vec<String> = serde_json::from_value(inspected["bodies"].clone())
        .map_err(|e| format!("Decode variant bodies: {e}"))?;
    let language = inspected["language"].as_str().unwrap_or("");

    let mut choices = Vec::new();
    let (code, lens_context) = if args.merge {
        use ket_lang::text_merge::{Choice, Conflict, Merge, STRATEGY};
        let tm = &inspected["textMerge"];
        let clean: Vec<String> = serde_json::from_value(tm["clean"].clone())
            .map_err(|e| format!("Decode textMerge.clean: {e}"))?;
        let conflicts_arr = tm["conflicts"]
            .as_array()
            .ok_or("Missing textMerge.conflicts")?;
        let mut conflicts = Vec::with_capacity(conflicts_arr.len());
        for c in conflicts_arr {
            conflicts.push(Conflict {
                base_start: c["baseStart"].as_u64().unwrap_or(0) as usize,
                base: c["base"].as_str().unwrap_or("").to_owned(),
                first: c["first"].as_str().unwrap_or("").to_owned(),
                second: c["second"].as_str().unwrap_or("").to_owned(),
            });
        }
        let plan = Merge {
            strategy: STRATEGY,
            clean,
            conflicts,
        };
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
                    let bytes = tree::read_bounded(Path::new(path))?;
                    remaining = remaining
                        .checked_sub(bytes.len())
                        .ok_or("Manual hunks exceed byte budget")?;
                    Choice::Manual(ket_lang::text_merge::validate(&bytes)?.to_owned())
                }
            });
        }
        let context = lens_hint.and_then(|lens| {
            let rel = inspected["filePath"].as_str()?;
            Some((lens.lens_root.clone(), rel.to_owned()))
        });
        (plan.resolve(&choices)?, context)
    } else if let Some(extracted) = inspected["extractedCode"].as_str() {
        let ctx = from_lens_resolved.and_then(|lr| {
            inspected["lensRelPath"]
                .as_str()
                .map(|rel| (lr, rel.to_owned()))
        });
        (extracted.to_owned(), ctx)
    } else if let Some(ref file) = args.file {
        (fs::read_to_string(file).map_err(|e| e.to_string())?, None)
    } else {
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
            let first = bodies.first().ok_or("No variants")?;
            (edit_in_external_editor(language, first)?, None)
        } else {
            let selected = choice
                .parse::<usize>()
                .ok()
                .and_then(|n| n.checked_sub(1))
                .and_then(|i| bodies.get(i))
                .cloned()
                .ok_or_else(|| "Resolution cancelled or invalid variant".to_owned())?;
            (selected, None)
        }
    };

    let (key, cert_json) = caller_key_and_cert_json(signer)?;
    let op_id = generate_operation_id("res")?;
    let mut correlation = args.correlation.parse()?;
    if let Some(lens) = lens_hint {
        correlation = lens.manifest.patch_correlation(correlation)?;
    }
    correlation
        .metadata
        .entry(OPERATION_ID_METADATA_KEY.to_owned())
        .or_insert_with(|| op_id.clone());
    let mut request = serde_json::to_value(&correlation).map_err(|e| e.to_string())?;
    request["nodeId"] = json!(node_id);
    request["actorId"] = json!(key.actor_id);
    request["code"] = json!(code);
    request["rationale"] = json!(args.message);
    request["prepareOnly"] = json!(true);
    request["operationId"] = json!(op_id);
    if args.merge {
        request.as_object_mut().unwrap().remove("code");
        request["textMerge"] = json!({
            "strategy": ket_lang::text_merge::STRATEGY,
            "parents": expected,
            "choices": choices,
        });
    }
    if let Some(ref c) = cert_json {
        request["cert"] = c.clone();
    }

    let prepared = client
        .call_tool(store, signer, None, "ket_resolve", request.clone(), &clock)
        .map_err(cli_contract::map_workspace_err)?;
    let mut patch: CausalPatch = serde_json::from_value(prepared["unsignedPatch"].clone())
        .map_err(|_| format!("Cannot prepare resolution: {prepared}"))?;
    if patch.correlation() != correlation
        || patch.author != key.actor_id
        || patch.base_frontier != frontier
        || patch.parents != expected
        || !matches!(patch.mutates.as_slice(),
            [GraphOp::ResolveSuperposition { node_id: target, supersedes, .. }]
            if *target == node_id && *supersedes == expected)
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

    let expected_digest = ket_crypto::patch_digest_sha512(&patch).ok();
    request["clientSignature"] = sign_patch(&mut patch, &key)?.into();
    request["prepareOnly"] = false.into();
    let result = submit_tool_with_reconciliation(
        client,
        store,
        signer,
        &op_id,
        "ket_resolve",
        request,
        expected_digest,
    )?;
    if result["ok"] != true {
        return Err(format_resolution_rejection(&result));
    }

    let new_frontier = result["frontier"]
        .as_str()
        .map_or_else(|| frontier.clone(), str::to_owned);
    let mut lens_refreshed = false;
    if let Some((lens_root, rel)) = lens_context {
        if lens_root.join(".ket-lens/manifest.json").is_file() {
            let refreshed = client
                .refresh_lens_after_resolve(
                    store,
                    signer,
                    &LensRefreshAfterResolveRequest {
                        lens_dir: lens_root.clone(),
                        node_id: node_id.clone(),
                        rel_path: Some(rel.clone()),
                    },
                    &clock,
                )
                .map_err(cli_contract::map_workspace_err)?;
            if refreshed["sourceDir"]
                .as_str()
                .is_some_and(|sd| Path::new(sd) == lens_root.as_path())
            {
                tree::after_land(&lens_root, &[rel])?;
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

/// Dispatch any non-`Resolve` `daily::Command` through the authenticated per-user service.
pub(super) fn run_daily_command(
    store_root: &Path,
    lens_dir: &Path,
    manifest: Option<&LocalLensManifest>,
    client: &UserServiceClient,
    store: &CanonicalStoreIdentity,
    signer: &CallerSigner,
    command: Command,
) -> Result<(), String> {
    let clock = SystemClock::new();
    match command {
        Command::Status => {
            let payload = client
                .lens_inspect(
                    store,
                    signer,
                    &LensInspectRequest {
                        lens_dir: lens_dir.to_path_buf(),
                        diff: false,
                        target: None,
                    },
                    &clock,
                )
                .map_err(cli_contract::map_workspace_err)?;
            render_status(payload)
        }
        Command::Diff(args) => {
            if cli_contract::is_json() && args.stat {
                return Err(CliError::invalid_invocation(
                    "--json cannot be combined with --stat",
                )
                .with_next_step(
                    "Use either `ket diff FROM..TO --json` or `ket diff FROM..TO --stat`.",
                )
                .into_tagged_string());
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
                let payload = client
                    .lens_inspect(
                        store,
                        signer,
                        &LensInspectRequest {
                            lens_dir: lens_dir.to_path_buf(),
                            diff: true,
                            target: args.target.clone(),
                        },
                        &clock,
                    )
                    .map_err(cli_contract::map_workspace_err)?;
                return render_local_diff(payload, args.format, args.target.is_some());
            };
            if from.is_empty() || to.is_empty() || to.contains("..") || args.format.is_some() {
                return Err("Expected FROM..TO [--json | --stat]".into());
            }
            let payload = client
                .range_diff(
                    store,
                    signer,
                    &RangeDiffRequest {
                        from: from.to_owned(),
                        to: to.to_owned(),
                        recorded: args.recorded,
                    },
                    &clock,
                )
                .map_err(cli_contract::map_workspace_err)?;
            render_range_diff(&payload, args.stat)
        }
        Command::Inventory {
            at,
            from,
            base_pin,
            cursor,
            limit,
        } => {
            let page = client
                .inventory(
                    store,
                    signer,
                    &InventoryRequest {
                        at,
                        from,
                        base_pin,
                        cursor,
                        limit,
                    },
                    &clock,
                )
                .map_err(cli_contract::map_workspace_err)?;
            println!(
                "{}",
                serde_json::to_string(&page).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::Log => {
            let payload = client
                .workspace_log(
                    store,
                    signer,
                    &WorkspaceLogRequest { revision: None },
                    &clock,
                )
                .map_err(cli_contract::map_workspace_err)?;
            render_log(&payload, None)
        }
        Command::Show { revision } => {
            let payload = client
                .workspace_log(
                    store,
                    signer,
                    &WorkspaceLogRequest {
                        revision: Some(revision.clone()),
                    },
                    &clock,
                )
                .map_err(cli_contract::map_workspace_err)?;
            render_log(&payload, Some(&revision))
        }
        Command::Checkout(args) => {
            let CheckoutArgs {
                frontier,
                path,
                plugin_root,
                offline,
                out,
            } = *args;
            let payload = client
                .workspace_checkout(
                    store,
                    signer,
                    &WorkspaceCheckoutRequest {
                        frontier,
                        out_dir: out.clone(),
                        paths: path,
                        plugin_root,
                        offline,
                    },
                    &clock,
                )
                .map_err(cli_contract::map_workspace_err)?;
            render_checkout(&payload, out.as_deref())
        }
        Command::Revert { patch } => {
            let (key, _) = caller_key_and_cert_json(signer)?;
            let cert = caller_cert(signer);
            let op_id = generate_operation_id("rev")?;
            let prepared = client
                .prepare_revert(
                    store,
                    signer,
                    &RevertPrepareRequest {
                        patch_id: patch.clone(),
                        actor_id: key.actor_id.clone(),
                        operation_id: Some(op_id.clone()),
                    },
                    &clock,
                )
                .map_err(cli_contract::map_workspace_err)?;
            let mut inverse_patch = prepared.unsigned_patch;
            if inverse_patch.author != key.actor_id
                || inverse_patch.metadata.get(OPERATION_ID_METADATA_KEY).map(String::as_str)
                    != Some(op_id.as_str())
            {
                return Err("Prepared revert patch failed local verification before signing".into());
            }
            sign_patch(&mut inverse_patch, &key)?;
            let (outcome, _) = submit_land_with_recovery(
                client,
                store,
                signer,
                &op_id,
                &inverse_patch,
                cert.as_ref(),
                false,
            )?;
            let LensPatchOutcome::Landed {
                patch_id: landed,
                frontier: new_frontier,
            } = outcome
            else {
                return Err(
                    "Inverse patch failed verification or conflicts with remaining work".into(),
                );
            };
            if cli_contract::is_json() {
                cli_contract::emit_json_value(&json!({
                    "ok": true,
                    "revertedPatchId": patch,
                    "inversePatchId": landed,
                    "frontier": new_frontier,
                    "nextSteps": ["ket sync"],
                }))?;
            } else if !cli_contract::is_quiet() {
                println!(
                    "Reverted {patch} with {landed} -> {new_frontier}. Run 'ket sync' to update files."
                );
            }
            Ok(())
        }
        Command::Goal { action } => match *action {
            goals::Action::Policy { mode } => {
                let _ = client
                    .set_goal_policy(store, signer, mode == "explicit", &clock)
                    .map_err(cli_contract::map_workspace_err)?;
                Ok(())
            }
            goals::Action::List { status, query } => {
                let views = client
                    .workspace_goals(
                        store,
                        signer,
                        &GoalsQueryRequest {
                            slug: None,
                            status,
                            query,
                        },
                        &clock,
                    )
                    .map_err(cli_contract::map_workspace_err)?;
                println!("{views}");
                Ok(())
            }
            goals::Action::Show { slug } => {
                let view = client
                    .workspace_goals(
                        store,
                        signer,
                        &GoalsQueryRequest {
                            slug: Some(slug),
                            status: None,
                            query: None,
                        },
                        &clock,
                    )
                    .map_err(cli_contract::map_workspace_err)?;
                println!("{view}");
                Ok(())
            }
            goals::Action::Switch { slug } => {
                let _ = client
                    .switch_lens_goal(
                        store,
                        signer,
                        &LensSwitchGoalRequest {
                            lens_dir: lens_dir.to_path_buf(),
                            slug,
                        },
                        &clock,
                    )
                    .map_err(cli_contract::map_workspace_err)?;
                Ok(())
            }
            goals::Action::Abort {
                slug,
                dry_run,
                plan,
                interactive,
            } => run_excise_service(
                store_root,
                lens_dir,
                manifest,
                None,
                Some(&slug),
                false,
                None,
                None,
                dry_run,
                plan.as_deref(),
                interactive,
            ),
            goals::Action::Revert { slug, track } => {
                let result = call_signed_tool_via_service(
                    client,
                    store,
                    signer,
                    "ket_goal_revert",
                    json!({"goalId": slug, "track": track, "actorId": signer.actor_id()}),
                )?;
                if result["ok"] != true {
                    return Err(result.to_string());
                }
                println!("{result}");
                Ok(())
            }
            goals::Action::Complete { slug } => {
                let result = call_signed_tool_via_service(
                    client,
                    store,
                    signer,
                    "ket_goal_complete",
                    json!({"goalId": slug, "actorId": signer.actor_id()}),
                )?;
                if result["ok"] != true {
                    return Err(result.to_string());
                }
                println!("{result}");
                Ok(())
            }
            goals::Action::Create {
                slug,
                title,
                description,
                metadata,
                target_tracks,
            } => {
                let meta = metadata
                    .map(|s| serde_json::from_str::<Value>(&s))
                    .transpose()
                    .map_err(|e| e.to_string())?;
                let tracks = (!target_tracks.is_empty()).then_some(target_tracks);
                let result = call_signed_tool_via_service(
                    client,
                    store,
                    signer,
                    "ket_goal_create",
                    json!({
                        "goalId": slug,
                        "title": title,
                        "description": description,
                        "metadata": meta,
                        "targetTracks": tracks,
                        "actorId": signer.actor_id(),
                    }),
                )?;
                if result["ok"] != true {
                    return Err(result.to_string());
                }
                println!("{result}");
                Ok(())
            }
        },
        Command::Track { action } => run_track_service(
            store_root,
            lens_dir,
            manifest,
            client,
            store,
            signer,
            action.map_or(track::Action::List, |a| *a),
        ),
        Command::Integrate(args) => run_track_service(
            store_root,
            lens_dir,
            manifest,
            client,
            store,
            signer,
            track::Action::Integrate(args),
        ),
        Command::Proposal { action } => run_track_service(
            store_root,
            lens_dir,
            manifest,
            client,
            store,
            signer,
            track::Action::Proposal { action },
        ),
        Command::Security(args) => {
            let SecurityArgs {
                action,
                target,
                expires_at,
                key_file,
                cert_file,
            } = *args;
            let (c, st, s) = select_service_for_explicit_creds(
                store_root,
                Some(lens_dir),
                manifest,
                key_file.as_deref(),
                cert_file.as_deref(),
            )?;
            let result = call_signed_tool_via_service(
                &c,
                &st,
                &s,
                "ket_security_response",
                json!({
                    "requesterId": s.actor_id(),
                    "action": action,
                    "target": target,
                    "expiresAt": expires_at,
                }),
            )?;
            if result["ok"] != true {
                return Err(result.to_string());
            }
            println!("{result}");
            Ok(())
        }
        Command::Excise(args) => {
            let ExciseArgs {
                actor,
                goal,
                whole_goals,
                dry_run,
                plan,
                interactive,
                key_file,
                cert_file,
            } = *args;
            run_excise_service(
                store_root,
                lens_dir,
                manifest,
                actor.as_deref(),
                goal.as_deref(),
                whole_goals,
                key_file.as_deref(),
                cert_file.as_deref(),
                dry_run,
                plan.as_deref(),
                interactive,
            )
        }
        Command::Resolve(_) => unreachable!(),
    }
}
