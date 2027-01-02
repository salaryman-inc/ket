//! Thin-client per-user service routing for all `ket` daily commands:
//! status, diff, inventory, log, show, checkout, revert, resolve, goal, track, integrate,
//! proposal (including review and bundles), security, and excise.
//!
//! Opens zero embedded `KetWorkspaceServer` instances; keeps private signing keys strictly
//! inside the CLI process and routes all workspace operations over authenticated `#410` IPC.

use super::{
    goals, history, load_cert_from_file, load_key_pair_from_file, parse_revert_selection, resolve,
    track, tree, CheckoutArgs, Command, DiscoveredLens, ExciseArgs, SecurityArgs,
};
use crate::cli_contract::{self, CliError};
use crate::service::{
    call_signed_tool_via_service, caller_cert, caller_key_and_cert_json, select_backend_for_store,
    submit_tool_with_reconciliation, SelectedStoreBackend,
};
use ket_agent::{ClientChangeSetSigner, IntendedMemberOperation};
use ket_core::{
    apply_patch_set, hash_body, hash_contract, render_node_body, render_span_indexed,
    render_variant_body, ActorType, BindingContext, CausalPatch, GraphOp, LandingAuthorization,
    NodeId, NodeKind, PatchCorrelation, SecretScopeConfig, SemanticGraph, SemanticNode,
    SuperpositionNode, VerificationTier, Witness, BINDING_CONTEXT_VERSION,
};
use ket_crypto::change_set::{
    member_patch_digest, member_patch_digest_hex, merkle_leaf_hash, merkle_root,
    parse_audit_log_line, verify_mixed_audit_log_integrity, AuditLogEntry, CandidateContentBinding,
    FormatActivationRecord, PersistentInvariantKind, RepositoryBinding,
    MIN_WRITE_PROTOCOL_VERSION_V2,
};
use ket_crypto::{
    allows_pattern, patch_digest_sha512, sign_patch, verify_patch_signature, KeyRegistry,
    PatchLogStore, ShortLivedCert,
};
use ket_daemon::service_ipc::CanonicalStoreIdentity;
use ket_daemon::user_service::{
    CallerSigner, GoalsQueryRequest, InventoryRequest, LensInspectRequest,
    LensRefreshAfterResolveRequest, LensSwitchGoalRequest, ProposalBundleRequest,
    RangeDiffRequest, RevertPrepareRequest, RevertPrepareResponse, RevertPreviewIpcRequest,
    RevertSubmitRequest, SuperpositionInspectRequest, UserServiceClient, WorkspaceCheckoutRequest,
    WorkspaceLogRequest, WorkspacePlanStateRequest, MAX_REVERT_EVIDENCE_ENTRIES,
};
use ket_daemon::SystemClock;
use ket_workspace::{
    generate_operation_id,
    LensDriftReport,
    LocalLensManifest,
    RemoteFreshnessReport,
    RevertSelection,
    OPERATION_ID_METADATA_KEY,
    REVERT_DIGEST_METADATA_KEY,
    REVERT_OF_METADATA_KEY,
    REVERT_ORIGIN_CHANGE_SET_METADATA_KEY,
    REVERT_ORIGIN_ROOT_METADATA_KEY,
    REVERT_SCOPE_METADATA_KEY,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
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

fn render_status(mut payload: Value, service_diag: Option<Value>, elapsed_ms: f64) -> Result<(), String> {
    let as_json = cli_contract::is_json();
    let quiet = cli_contract::is_quiet();
    let diag_opts = cli_contract::diagnostic_options();
    if as_json {
        if let Some(obj) = payload.as_object_mut() {
            obj.remove("semanticOpLines");
            obj.remove("remoteBehindOrDiverged");
            obj.remove("blockedLandings");
        }
        if !diag_opts.is_disabled() {
            let (exp, diag) = cli_contract::build_status_explanation_and_diagnostics(
                &payload,
                "per_user_service",
                elapsed_ms,
                service_diag,
            );
            cli_contract::attach_json_diagnostics_and_explanation(
                &mut payload,
                exp.as_ref(),
                diag.as_ref(),
            );
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    if quiet {
        if diag_opts.wants_explain() {
            let (exp, _) = cli_contract::build_status_explanation_and_diagnostics(
                &payload,
                "per_user_service",
                elapsed_ms,
                service_diag,
            );
            if let Some(ref exp) = exp {
                cli_contract::emit_human_explanation(exp, false);
            }
        }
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
    if !diag_opts.is_disabled() {
        let (exp, diag) = cli_contract::build_status_explanation_and_diagnostics(
            &payload,
            "per_user_service",
            elapsed_ms,
            service_diag,
        );
        if let Some(ref exp) = exp {
            cli_contract::emit_human_explanation(exp, false);
        }
        if let Some(ref diag) = diag {
            cli_contract::emit_human_diagnostics(diag);
        }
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
        let diag_opts = cli_contract::diagnostic_options();
        if !diag_opts.is_disabled() {
            let (exp, diag) = cli_contract::build_log_explanation_and_diagnostics(
                entry_count as usize,
                genesis_nodes as usize,
                "per_user_service",
                0.0,
            );
            if let Some(ref exp) = exp {
                cli_contract::emit_jsonl_explanation(exp)?;
            }
            if let Some(ref diag) = diag {
                cli_contract::emit_jsonl_diagnostics(diag)?;
            }
        }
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
        let mut doc = json!({
            "entries": cleaned,
            "auditVerified": true,
            "genesisNodes": genesis_nodes,
        });
        let diag_opts = cli_contract::diagnostic_options();
        if !diag_opts.is_disabled() {
            let (exp, diag) = cli_contract::build_log_explanation_and_diagnostics(
                entry_count as usize,
                genesis_nodes as usize,
                "per_user_service",
                0.0,
            );
            cli_contract::attach_json_diagnostics_and_explanation(
                &mut doc,
                exp.as_ref(),
                diag.as_ref(),
            );
        }
        println!("{doc}");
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

struct PreviewExciseBinding {
    audit_tip_hash: String,
    excised_patch_digests: serde_json::Map<String, Value>,
    quarantined_dependent_ids: Vec<String>,
}

fn validate_preview_excise_binding(
    args: &ExciseArgs,
    preview: &Value,
    expected_log_tip: &str,
) -> Result<PreviewExciseBinding, String> {
    let audit_tip_hash = preview["auditTipHash"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("Excision preview missing auditTipHash")?
        .to_string();
    if !expected_log_tip.is_empty() && audit_tip_hash != expected_log_tip {
        return Err("Excision preview auditTipHash disagrees with workspace plan state".into());
    }
    let collect_ids = |key: &str| -> Result<BTreeSet<String>, String> {
        let Some(val) = preview.get(key) else {
            return Ok(BTreeSet::new());
        };
        if val.is_null() {
            return Ok(BTreeSet::new());
        }
        let arr = val
            .as_array()
            .ok_or_else(|| format!("Excision preview field '{key}' must be an array"))?;
        let mut out = BTreeSet::new();
        for item in arr {
            let s = item
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("Excision preview field '{key}' contains invalid ID"))?;
            out.insert(s.to_string());
        }
        Ok(out)
    };
    let mut expected_excised = collect_ids("malicious")?;
    expected_excised.extend(collect_ids("tainted")?);
    let planned_quarantined = collect_ids("plannedQuarantinedDependentIds")?;
    let unsafe_dependents = collect_ids("unsafeDependents")?;
    if !planned_quarantined.is_empty() {
        if args.unsafe_dependents.as_deref() != Some("quarantine") {
            return Err(
                "Excision preview included plannedQuarantinedDependentIds without --unsafe-dependents quarantine"
                    .into(),
            );
        }
        let conflicts_empty = preview["invariantConflicts"]
            .as_array()
            .is_none_or(Vec::is_empty);
        if conflicts_empty {
            return Err(
                "Excision preview included plannedQuarantinedDependentIds with zero invariantConflicts"
                    .into(),
            );
        }
        for qid in &planned_quarantined {
            if !unsafe_dependents.contains(qid) || expected_excised.contains(qid) {
                return Err(format!(
                    "Excision preview plannedQuarantinedDependentIds contains unexpected patch '{qid}'"
                ));
            }
        }
    }
    let mut expected_all = expected_excised;
    expected_all.extend(planned_quarantined.iter().cloned());

    let digests_obj = preview["excisedPatchDigests"]
        .as_object()
        .ok_or("Excision preview missing excisedPatchDigests map")?;
    let mut validated_digests = serde_json::Map::new();
    for (pid, dval) in digests_obj {
        let digest = dval
            .as_str()
            .filter(|s| s.len() == 128 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| format!("Excision preview contains invalid SHA-512 digest for '{pid}'"))?;
        validated_digests.insert(pid.clone(), json!(digest.to_ascii_lowercase()));
    }
    let digest_keys: BTreeSet<String> = validated_digests.keys().cloned().collect();
    if digest_keys != expected_all {
        return Err(
            "Excision preview excisedPatchDigests keys do not match preview excised and quarantined patch IDs"
                .into(),
        );
    }
    let has_selected = !args.patches.is_empty() || !args.change_sets.is_empty();
    if has_selected && validated_digests.is_empty() {
        return Err("Selected excision preview has empty excisedPatchDigests".into());
    }

    Ok(PreviewExciseBinding {
        audit_tip_hash,
        excised_patch_digests: validated_digests,
        quarantined_dependent_ids: planned_quarantined.into_iter().collect(),
    })
}

fn build_service_excise_args(
    args: &ExciseArgs,
    requester_id: &str,
    dry_run: bool,
    plan_id: Option<&str>,
    audit_tip_hash: Option<&str>,
    binding: Option<&PreviewExciseBinding>,
) -> Value {
    let has_selected = !args.patches.is_empty() || !args.change_sets.is_empty();
    let actor_target = if has_selected {
        "@selected"
    } else if args.goal.is_some() {
        "@goal"
    } else {
        args.actor.as_deref().unwrap_or("@goal")
    };
    let mut payload = json!({
        "actorId": actor_target,
        "requesterId": requester_id,
        "dryRun": dry_run,
        "goalId": args.goal,
        "wholeGoals": args.whole_goals,
    });
    if !args.patches.is_empty() {
        payload["patchIds"] = json!(args.patches);
    }
    if !args.change_sets.is_empty() {
        payload["changeSetIds"] = json!(args.change_sets);
    }
    if !args.additional_patches.is_empty() {
        payload["additionalPatchIds"] = json!(args.additional_patches);
    }
    if let Some(ref reason) = args.reason {
        payload["reason"] = json!(reason);
    }
    if let Some(ref policy) = args.unsafe_dependents {
        payload["unsafeDependentPolicy"] = json!(policy);
    }
    if let Some(pid) = plan_id {
        payload["planId"] = json!(pid);
    }
    if let Some(tip) = audit_tip_hash {
        if !tip.is_empty() {
            payload["auditTipHash"] = json!(tip);
        }
    }
    if let Some(b) = binding {
        payload["auditTipHash"] = json!(b.audit_tip_hash);
        if !b.excised_patch_digests.is_empty() {
            payload["excisedPatchDigests"] = Value::Object(b.excised_patch_digests.clone());
        }
        if !b.quarantined_dependent_ids.is_empty() {
            payload["quarantinedDependentIds"] = json!(b.quarantined_dependent_ids);
        }
    }
    payload
}

fn run_excise_service(
    store_root: &Path,
    lens_dir: &Path,
    manifest: Option<&LocalLensManifest>,
    args: &ExciseArgs,
) -> Result<(), String> {
    let clock = SystemClock::new();
    let (client, store, signer) = select_service_for_explicit_creds(
        store_root,
        Some(lens_dir),
        manifest,
        args.key_file.as_deref(),
        args.cert_file.as_deref(),
    )?;
    let has_selected = !args.patches.is_empty() || !args.change_sets.is_empty();
    let actor_target = if has_selected {
        "@selected"
    } else if args.goal.is_some() {
        "@goal"
    } else {
        args.actor.as_deref().unwrap_or("@goal")
    };
    let plan_state_resp = client
        .workspace_plan_state(
            &store,
            &signer,
            &WorkspacePlanStateRequest {
                track: None,
                actor: (!has_selected && args.goal.is_none()).then(|| actor_target.to_owned()),
            },
            &clock,
        )
        .map_err(cli_contract::map_workspace_err)?;
    if !has_selected
        && args.goal.is_none()
        && plan_state_resp["hasActorPatches"].as_bool() != Some(true)
    {
        return Err(format!("No patches by {actor_target}"));
    }
    let log_tip = plan_state_resp["logTip"].as_str().unwrap_or("");
    let frontier = plan_state_resp["frontier"].as_str().unwrap_or("F0");
    let is_extended = has_selected
        || args.reason.is_some()
        || !args.additional_patches.is_empty()
        || args.unsafe_dependents.is_some();
    let mut preview = call_signed_tool_via_service(
        &client,
        &store,
        &signer,
        "ket_excise_actor",
        build_service_excise_args(
            args,
            signer.actor_id(),
            true,
            None,
            is_extended.then_some(log_tip),
            None,
        ),
    )?;
    if preview["ok"] != true {
        if let Some(ws_err) = ket_workspace::WorkspaceError::from_tool_payload(&preview) {
            return Err(cli_contract::map_workspace_err(ws_err));
        }
        return Err(preview["reason"]
            .as_str()
            .unwrap_or("Actor excision rejected")
            .into());
    }
    let preview_binding = if is_extended {
        Some(validate_preview_excise_binding(args, &preview, log_tip)?)
    } else {
        None
    };
    let plan_id = preview["planId"].as_str().map_or_else(
        || {
            let canonical_plan_state = json!({
                "logTip": log_tip,
                "frontier": frontier,
                "actor": actor_target,
                "goal": args.goal,
                "wholeGoals": args.whole_goals,
                "preview": preview,
            });
            cli_contract::compute_plan_digest("excise", &canonical_plan_state)
        },
        String::from,
    );
    let preview_cmd = build_excise_cmd(args, "--dry-run");
    let apply_cmd = build_excise_cmd(args, &format!("--plan {plan_id}"));

    if args.dry_run {
        if let Some(obj) = preview.as_object_mut() {
            obj.insert("dryRun".into(), json!(true));
            obj.insert("planId".into(), json!(plan_id));
            obj.insert("frontier".into(), json!(frontier));
            obj.insert("logTip".into(), json!(log_tip));
            obj.insert("nextSteps".into(), json!([apply_cmd]));
        }
        if cli_contract::is_json() || args.goal.is_some() {
            cli_contract::emit_json_value(&preview)?;
        } else if !cli_contract::is_quiet() {
            let malicious = preview["malicious"].as_array().map_or(0, Vec::len);
            let tainted = preview["tainted"].as_array().map_or(0, Vec::len);
            let surviving = preview["surviving"].as_array().map_or(0, Vec::len);
            let siblings = preview["unaffectedSiblings"].as_array().map_or(0, Vec::len);
            let conflicts = preview["invariantConflicts"].as_array().map_or(0, Vec::len);
            println!(
                "Excise preview (dry-run) for {actor_target} @ {frontier}: malicious={malicious}, tainted={tainted}, surviving={surviving}, unaffected_sibling_groups={siblings}, invariant_conflicts={conflicts}"
            );
            println!("  planId: {plan_id}");
            println!("Next: run `{apply_cmd}` to execute this reviewed excision.");
        }
        return Ok(());
    }

    if let Some(supplied) = args.plan.as_deref() {
        cli_contract::verify_plan_digest("excise", supplied, &plan_id, &preview_cmd)?;
    } else if args.interactive {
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

    let pin_plan = is_extended.then_some(plan_id.as_str());
    let mut result = call_signed_tool_via_service(
        &client,
        &store,
        &signer,
        "ket_excise_actor",
        build_service_excise_args(
            args,
            signer.actor_id(),
            false,
            pin_plan,
            None,
            preview_binding.as_ref(),
        ),
    )?;
    if result["ok"] != true {
        if result["status"] == "stale_plan" {
            return Err(CliError::stale_plan(
                result["reason"]
                    .as_str()
                    .unwrap_or("Excision plan is stale"),
            )
            .with_next_step(format!(
                "Re-run `{preview_cmd}` to review updated impact and obtain a fresh --plan digest."
            ))
            .with_details(result)
            .into_tagged_string());
        }
        if let Some(ws_err) = ket_workspace::WorkspaceError::from_tool_payload(&result) {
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
    if cli_contract::is_json() || args.goal.is_some() {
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

fn build_excise_cmd(args: &ExciseArgs, mode_flag: &str) -> String {
    let mut parts = if let Some(slug) = args.goal.as_deref() {
        if args.actor.is_none()
            && args.key_file.is_none()
            && args.cert_file.is_none()
            && !args.whole_goals
            && args.reason.is_none()
            && args.additional_patches.is_empty()
            && args.unsafe_dependents.is_none()
        {
            vec!["ket".to_owned(), "goal".to_owned(), "abort".to_owned(), slug.to_owned()]
        } else {
            vec!["ket".to_owned(), "excise".to_owned(), "--goal".to_owned(), slug.to_owned()]
        }
    } else if !args.patches.is_empty() || !args.change_sets.is_empty() {
        let mut v = vec!["ket".to_owned(), "excise".to_owned()];
        for p in &args.patches {
            v.push("--patch".to_owned());
            v.push(p.clone());
        }
        for cs in &args.change_sets {
            v.push("--change-set".to_owned());
            v.push(cs.clone());
        }
        v
    } else {
        vec![
            "ket".to_owned(),
            "excise".to_owned(),
            args.actor.as_deref().unwrap_or("@goal").to_owned(),
        ]
    };
    if args.whole_goals {
        parts.push("--whole-goals".to_owned());
    }
    for ap in &args.additional_patches {
        parts.push("--additional-patch".to_owned());
        parts.push(ap.clone());
    }
    if let Some(ref reason) = args.reason {
        parts.push("--reason".to_owned());
        parts.push(format!("{reason:?}"));
    }
    if let Some(ref policy) = args.unsafe_dependents {
        parts.push("--unsafe-dependents".to_owned());
        parts.push(policy.clone());
    }
    if let Some(ref kf) = args.key_file {
        parts.push("--key-file".to_owned());
        parts.push(kf.display().to_string());
    }
    if let Some(ref cf) = args.cert_file {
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
            ket_workspace::remote::submit_proposal(url, &auth, &args.target, bundle).map(Some)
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

/// Lightweight trust anchor loaded directly from `.ket/config.json` and `.ket/state.json`
/// without instantiating a local workspace engine, acquiring `.ket/lock`, or launching workers.
struct StoreTrustAnchor {
    keys: KeyRegistry,
    issued_certs: BTreeMap<String, ShortLivedCert>,
    format_activation: Option<FormatActivationRecord>,
    excised_patch_ids: BTreeSet<String>,
    default_landing_track: Option<String>,
    log_tip: Option<String>,
    log_entry_count: Option<usize>,
    known_frontiers: BTreeSet<String>,
}

fn load_store_trust_anchor(store_root: &Path) -> Result<StoreTrustAnchor, String> {
    let ket_dir = store_root.join(".ket");
    let config_path = ket_dir.join("config.json");
    let config_raw = fs::read(&config_path)
        .map_err(|e| format!("Read store config {}: {e}", config_path.display()))?;
    let config: Value = serde_json::from_slice(&config_raw)
        .map_err(|e| format!("Parse store config {}: {e}", config_path.display()))?;
    let mut keys = KeyRegistry::default();
    let mut issued_certs = BTreeMap::new();
    if let Some(map) = config.get("publicKeys").and_then(Value::as_object) {
        for (actor, b64) in map {
            if let Some(pk) = b64.as_str() {
                keys.register_public_key(actor, pk);
            }
        }
    }
    if let Some(certs) = config
        .pointer("/access/issuedCerts")
        .and_then(Value::as_object)
    {
        for (cid, cert_val) in certs {
            if let (Some(actor), Some(pk)) = (
                cert_val.get("actorId").and_then(Value::as_str),
                cert_val.get("subjectPublicKeyB64").and_then(Value::as_str),
            ) {
                if keys.get(actor).is_none() {
                    keys.register_public_key(actor, pk);
                }
            }
            if let Ok(cert) = serde_json::from_value::<ShortLivedCert>(cert_val.clone()) {
                issued_certs.insert(cid.clone(), cert);
            }
        }
    }
    let config_default_track = config
        .pointer("/tracks/defaultLanding")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let mut format_activation: Option<FormatActivationRecord> = config
        .get("formatActivation")
        .filter(|v| !v.is_null())
        .and_then(|v| serde_json::from_value(v.clone()).ok());

    let mut excised_patch_ids = BTreeSet::new();
    let mut state_default_track = None;
    let mut log_tip = None;
    let mut log_entry_count = None;
    let mut known_frontiers = BTreeSet::new();
    let state_path = ket_dir.join("state.json");
    if state_path.is_file() {
        let state_raw = fs::read(&state_path)
            .map_err(|e| format!("Read store state {}: {e}", state_path.display()))?;
        let state: Value = serde_json::from_slice(&state_raw)
            .map_err(|e| format!("Parse store state {}: {e}", state_path.display()))?;
        if let Some(arr) = state.get("excisedPatchIds").and_then(Value::as_array) {
            for item in arr {
                if let Some(pid) = item.as_str() {
                    excised_patch_ids.insert(pid.to_owned());
                }
            }
        }
        state_default_track = state
            .get("defaultLanding")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        log_tip = state
            .get("logTip")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        log_entry_count = state
            .get("logEntryCount")
            .and_then(Value::as_u64)
            .map(|n| n as usize);
        if let Some(tips) = state.get("frontierTips").and_then(Value::as_object) {
            for frontier_id in tips.keys() {
                known_frontiers.insert(frontier_id.clone());
            }
        }
        if format_activation.is_none() {
            format_activation = state
                .get("formatActivation")
                .filter(|v| !v.is_null())
                .and_then(|v| serde_json::from_value(v.clone()).ok());
        }
    }

    Ok(StoreTrustAnchor {
        keys,
        issued_certs,
        format_activation,
        excised_patch_ids,
        default_landing_track: state_default_track.or(config_default_track),
        log_tip,
        log_entry_count,
        known_frontiers,
    })
}

fn validate_landing_authorization<'a>(
    patch: &'a CausalPatch,
    expected_workspace_id: &str,
    expected_target_track: Option<&str>,
    caller_signer: &CallerSigner,
) -> Result<&'a LandingAuthorization, String> {
    let auth = patch
        .authorization
        .as_ref()
        .ok_or("Prepared patch is missing required LandingAuthorization")?;
    if auth.version != 1 {
        return Err(format!(
            "Unsupported LandingAuthorization version {} (expected 1)",
            auth.version
        ));
    }
    if auth.workspace_id != expected_workspace_id {
        return Err(format!(
            "Prepared LandingAuthorization workspaceId '{}' does not match bound store '{}'",
            auth.workspace_id, expected_workspace_id
        ));
    }
    if auth.solve_mode != "immediate" {
        return Err(format!(
            "Unexpected LandingAuthorization solveMode '{}' (expected 'immediate')",
            auth.solve_mode
        ));
    }
    if auth.target_track.trim().is_empty() {
        return Err("Prepared LandingAuthorization has empty targetTrack".into());
    }
    if let Some(expected_track) = expected_target_track {
        if auth.target_track != expected_track {
            return Err(format!(
                "Prepared LandingAuthorization targetTrack '{}' does not match expected track '{}'",
                auth.target_track, expected_track
            ));
        }
    }
    if !patch.co_signed && (auth.cosigner_id.is_some() || auth.cosignature.is_some()) {
        return Err("Prepared LandingAuthorization contains unexpected co-signer fields".into());
    }
    let expected_digest = patch_digest_sha512(patch)?;
    if auth.patch_digest_sha512 != expected_digest {
        return Err(
            "Prepared LandingAuthorization patchDigestSha512 does not match patch contents".into(),
        );
    }
    if let Some(cert) = caller_cert(caller_signer) {
        if let Some(scope) = cert.scope.as_ref() {
            if !allows_pattern(&scope.allowed_tracks, &auth.target_track) {
                return Err(format!(
                    "Prepared targetTrack '{}' is outside caller certificate scope",
                    auth.target_track
                ));
            }
        }
    }
    Ok(auth)
}

fn validate_caller_module_scope(caller_signer: &CallerSigner, module: &str) -> Result<(), String> {
    if let Some(cert) = caller_cert(caller_signer) {
        if let Some(scope) = cert.scope.as_ref() {
            let allowed = allows_pattern(&scope.allowed_modules, module)
                || (module.contains("__")
                    && allows_pattern(&scope.allowed_modules, &module.replace("__", "/")))
                || (module.contains('/')
                    && allows_pattern(&scope.allowed_modules, &module.replace('/', "__")));
            if !allowed {
                return Err(format!(
                    "Prepared mutation on module '{module}' is outside caller certificate scope"
                ));
            }
        }
    }
    Ok(())
}

enum ExpectedInverseOp {
    Exact(Box<GraphOp>),
    RestoreNode(Box<SemanticNode>),
}

/// Independently validate a service-prepared revert patch against bounded authenticated history
/// evidence (`audit_entries` SHA-512 chain pinned to local `state.json` `logTip` + ML-DSA-87
/// signatures + Merkle-proven genesis preimages), workspace binding, authorization context, and
/// exact inverse operations with zero local workspace engine.
fn validate_prepared_revert_patch(
    requested_patch_id: &str,
    expected_workspace_id: &str,
    caller_signer: &CallerSigner,
    op_id: &str,
    prepared: &RevertPrepareResponse,
    trust: &StoreTrustAnchor,
) -> Result<(), String> {
    if prepared.workspace_id != expected_workspace_id {
        return Err(format!(
            "Prepared revert workspaceId '{}' does not match bound store '{}'",
            prepared.workspace_id, expected_workspace_id
        ));
    }
    let expected_genesis_root = expected_workspace_id
        .strip_prefix("ket-ws-v1:")
        .filter(|r| r.len() == 128 && r.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or("Bound store workspaceId is not a valid ket-ws-v1 Merkle root")?;
    if prepared.reverted_patch_id != requested_patch_id {
        return Err(format!(
            "Prepared revert patchId '{}' does not match requested '{}'",
            prepared.reverted_patch_id, requested_patch_id
        ));
    }
    if prepared.frontier.trim().is_empty() {
        return Err("Prepared revert response is missing frontier".into());
    }
    if !trust.known_frontiers.is_empty() && !trust.known_frontiers.contains(&prepared.frontier) {
        return Err(format!(
            "Prepared revert frontier '{}' is not a valid frontier in local store state",
            prepared.frontier
        ));
    }
    if prepared.target_track.trim().is_empty() {
        return Err("Prepared revert response is missing targetTrack".into());
    }
    if let Some(default_track) = trust.default_landing_track.as_deref() {
        if prepared.target_track != default_track {
            return Err(format!(
                "Prepared revert targetTrack '{}' does not match configured default track '{}'",
                prepared.target_track, default_track
            ));
        }
    }
    if prepared.excised_patch_ids != trust.excised_patch_ids {
        return Err(
            "Prepared revert excisedPatchIds does not match local store excision state".into(),
        );
    }
    if trust.excised_patch_ids.contains(requested_patch_id) {
        return Err(format!("Cannot revert excised patch '{requested_patch_id}'"));
    }
    if prepared.audit_entries.is_empty() {
        return Err("Prepared revert evidence is missing auditEntries".into());
    }
    if prepared.audit_entries.len() > MAX_REVERT_EVIDENCE_ENTRIES {
        return Err(format!(
            "Prepared revert auditEntries length {} exceeds bounded limit {}",
            prepared.audit_entries.len(),
            MAX_REVERT_EVIDENCE_ENTRIES
        ));
    }
    if let Some(expected_count) = trust.log_entry_count {
        if prepared.audit_entries.len() != expected_count {
            return Err(format!(
                "Prepared revert auditEntries length {} does not match local store logEntryCount {}",
                prepared.audit_entries.len(),
                expected_count
            ));
        }
    }

    let mut expected_prev_hash = PatchLogStore::genesis_hash();
    let mut target_idx: Option<usize> = None;
    let mut valid_patch_ids = BTreeSet::new();
    for (idx, entry) in prepared.audit_entries.iter().enumerate() {
        if entry.index != idx {
            return Err(format!(
                "Prepared revert auditEntries index mismatch at {idx} (got {})",
                entry.index
            ));
        }
        if entry.prev_hash != expected_prev_hash {
            return Err(format!(
                "Prepared revert auditEntries broken SHA-512 chain at index {idx}"
            ));
        }
        if !PatchLogStore::verify_entry_hash_matches(
            &entry.prev_hash,
            &entry.patch,
            &entry.entry_hash,
        )? {
            return Err(format!(
                "Prepared revert auditEntries entry hash mismatch at index {idx}"
            ));
        }
        if entry.patch.id == requested_patch_id {
            if target_idx.is_some() {
                return Err(format!(
                    "Duplicate target patch '{requested_patch_id}' in auditEntries"
                ));
            }
            target_idx = Some(idx);
        }
        if !trust.excised_patch_ids.contains(&entry.patch.id) {
            valid_patch_ids.insert(entry.patch.id.as_str());
        }
        expected_prev_hash.clone_from(&entry.entry_hash);
    }
    if let Some(expected_tip) = trust.log_tip.as_deref() {
        if expected_prev_hash != expected_tip {
            return Err(
                "Prepared revert auditEntries SHA-512 tip does not match local store logTip".into(),
            );
        }
    }

    let target_idx = target_idx.ok_or_else(|| {
        format!("Prepared revert auditEntries does not contain requested patch '{requested_patch_id}'")
    })?;
    let target_entry = &prepared.audit_entries[target_idx];
    if target_entry.patch.mutates.is_empty() {
        return Err("Requested patch to revert contains no mutations".into());
    }

    let touched: BTreeSet<&str> = target_entry
        .patch
        .mutates
        .iter()
        .map(GraphOp::target_node_id)
        .collect();
    for later in &prepared.audit_entries[target_idx + 1..] {
        if trust.excised_patch_ids.contains(&later.patch.id) {
            continue;
        }
        if later
            .patch
            .mutates
            .iter()
            .any(|op| touched.contains(op.target_node_id()))
        {
            return Err(format!(
                "Cannot revert '{requested_patch_id}': later audit entry '{}' overlaps touched nodes",
                later.patch.id
            ));
        }
    }
    if prepared.genesis_preimages.len() > touched.len() {
        return Err(
            "Prepared revert evidence contains extraneous unrequested genesis preimages".into(),
        );
    }
    if prepared.genesis_proofs.len() != prepared.genesis_preimages.len() {
        return Err("Prepared revert genesisProofs count does not match genesisPreimages".into());
    }

    let verify_entry_sig = |entry: &ket_crypto::LogEntry| -> Result<(), String> {
        let author_kp = trust.keys.get(&entry.patch.author).ok_or_else(|| {
            format!(
                "Untrusted or unknown author '{}' on audit entry '{}' (index {})",
                entry.patch.author, entry.patch.id, entry.index
            )
        })?;
        if !verify_patch_signature(&entry.patch, author_kp) {
            return Err(format!(
                "Invalid ML-DSA-87 signature on audit entry '{}' (index {})",
                entry.patch.id, entry.index
            ));
        }
        Ok(())
    };
    verify_entry_sig(target_entry)?;

    let mut before_graph = SemanticGraph::new([]);
    for (node_id, node) in &prepared.genesis_preimages {
        if !touched.contains(node_id.as_str()) || node.id != *node_id {
            return Err(format!(
                "Prepared revert genesis preimage '{node_id}' is not a valid touched node"
            ));
        }
        let proof = prepared.genesis_proofs.get(node_id).ok_or_else(|| {
            format!("Prepared revert is missing Merkle inclusion proof for '{node_id}'")
        })?;
        if !proof.verify(node_id, node, expected_genesis_root) {
            return Err(format!(
                "Genesis Merkle inclusion proof failed for preimage node '{node_id}'"
            ));
        }
        before_graph.upsert_node(node.clone());
    }

    for entry in &prepared.audit_entries[..target_idx] {
        if trust.excised_patch_ids.contains(&entry.patch.id) {
            continue;
        }
        let filtered_ops: Vec<GraphOp> = entry
            .patch
            .mutates
            .iter()
            .filter(|op| touched.contains(op.target_node_id()))
            .cloned()
            .collect();
        if filtered_ops.is_empty() {
            continue;
        }
        verify_entry_sig(entry)?;
        let mut replay_patch = entry.patch.clone();
        replay_patch.mutates = filtered_ops;
        replay_patch.assumes.clear();
        let applied = apply_patch_set(&before_graph, std::slice::from_ref(&replay_patch));
        if !applied.structural_conflicts.is_empty()
            || !applied.causal_conflicts.is_empty()
            || !applied.superpositions.is_empty()
        {
            return Err(format!(
                "Failed deterministic preimage replay at audit entry '{}'",
                entry.patch.id
            ));
        }
        before_graph = applied.graph;
    }

    let inv = &prepared.unsigned_patch;
    let caller_actor = caller_signer.actor_id();
    if inv.author != caller_actor {
        return Err(format!(
            "Prepared revert patch author '{}' does not match caller '{}'",
            inv.author, caller_actor
        ));
    }
    if inv.base_frontier != prepared.frontier {
        return Err(format!(
            "Prepared revert baseFrontier '{}' does not match prepared frontier '{}'",
            inv.base_frontier, prepared.frontier
        ));
    }
    if inv.parents.is_empty()
        || !inv
            .parents
            .iter()
            .all(|parent| valid_patch_ids.contains(parent.as_str()))
    {
        return Err("Prepared revert parents do not reference authenticated audit history".into());
    }
    let expected_intent = format!("Revert {}: {}", requested_patch_id, target_entry.patch.intent);
    if inv.intent != expected_intent {
        return Err("Prepared revert patch intent does not match requested patch".into());
    }
    if inv.metadata.len() != 1
        || inv
            .metadata
            .get(OPERATION_ID_METADATA_KEY)
            .map(String::as_str)
            != Some(op_id)
    {
        return Err("Prepared revert patch metadata does not match bound operationId".into());
    }
    if inv.goal_id.is_some()
        || !inv.assumes.is_empty()
        || !inv.read_deps.is_empty()
        || !inv.witnesses.is_empty()
        || !inv.removed_witnesses.is_empty()
        || inv.signature.is_some()
        || inv.co_signed
    {
        return Err(
            "Prepared revert patch contains unexpected assumptions, witnesses, readDeps, or signature fields"
                .into(),
        );
    }
    if let Some(ref principal) = inv.principal {
        if principal.actor_id != caller_actor || principal.session_id.is_some() {
            return Err("Prepared revert principal does not match caller identity".into());
        }
    } else {
        return Err("Prepared revert patch is missing principal".into());
    }
    let _ = validate_landing_authorization(
        inv,
        expected_workspace_id,
        Some(&prepared.target_track),
        caller_signer,
    )?;

    let mut expected_ops: Vec<(bool, ExpectedInverseOp)> =
        Vec::with_capacity(target_entry.patch.mutates.len());
    for orig_op in target_entry.patch.mutates.iter().rev() {
        let node_id = orig_op.target_node_id();
        match orig_op {
            GraphOp::AddNode { node } => {
                validate_caller_module_scope(caller_signer, &node.module)?;
                expected_ops.push((
                    false,
                    ExpectedInverseOp::Exact(Box::new(GraphOp::RemoveNode {
                        node_id: node.id.clone(),
                    })),
                ));
            }
            other_orig => {
                let old = before_graph.get_node(node_id).ok_or_else(|| {
                    format!(
                        "Missing authenticated preimage for reverted node '{node_id}' in bounded history evidence"
                    )
                })?;
                validate_caller_module_scope(caller_signer, &old.module)?;
                match other_orig {
                    GraphOp::RemoveNode { .. } => {
                        expected_ops
                            .push((false, ExpectedInverseOp::RestoreNode(Box::new(old.clone()))));
                    }
                    GraphOp::RenameSymbol { .. } => {
                        expected_ops.push((
                            false,
                            ExpectedInverseOp::Exact(Box::new(GraphOp::RenameSymbol {
                                node_id: node_id.to_owned(),
                                new_name: old.name.clone(),
                            })),
                        ));
                    }
                    GraphOp::SetProjection { .. } => {
                        expected_ops.push((
                            true,
                            ExpectedInverseOp::Exact(Box::new(GraphOp::SetProjection {
                                node_id: node_id.to_owned(),
                                projection: old.projection(),
                            })),
                        ));
                    }
                    GraphOp::MoveNode { .. } => {
                        expected_ops.push((
                            false,
                            ExpectedInverseOp::Exact(Box::new(GraphOp::MoveNode {
                                node_id: node_id.to_owned(),
                                target_module: old.module.to_string(),
                                target_file_path: old.file_path.as_deref().map(str::to_owned),
                            })),
                        ));
                    }
                    GraphOp::MutateBody { .. } => {
                        expected_ops.push((
                            false,
                            ExpectedInverseOp::Exact(Box::new(GraphOp::MutateBody {
                                node_id: node_id.to_owned(),
                                new_body: old.body.clone(),
                                new_edges: old.edges.clone(),
                                new_symbol_spans: old
                                    .is_span_indexed()
                                    .then(|| old.symbol_spans.clone()),
                                new_blob_ref: old.blob_ref.as_deref().cloned(),
                            })),
                        ));
                    }
                    GraphOp::ChangeContract { .. } | GraphOp::ResolveSuperposition { .. } => {
                        expected_ops.push((
                            false,
                            ExpectedInverseOp::Exact(Box::new(GraphOp::ChangeContract {
                                node_id: node_id.to_owned(),
                                new_contract: old.contract.clone(),
                                new_body: old.body.clone(),
                                new_edges: old.edges.clone(),
                                new_symbol_spans: old
                                    .is_span_indexed()
                                    .then(|| old.symbol_spans.clone()),
                                new_blob_ref: old.blob_ref.as_deref().cloned(),
                            })),
                        ));
                    }
                    GraphOp::AddNode { .. } => unreachable!(),
                }
            }
        }
    }
    expected_ops.sort_by_key(|(is_projection, _)| *is_projection);

    if inv.mutates.len() != expected_ops.len() {
        return Err(format!(
            "Prepared revert operation count {} does not match expected count {}",
            inv.mutates.len(),
            expected_ops.len()
        ));
    }
    for ((_, expected), inv_op) in expected_ops.iter().zip(inv.mutates.iter()) {
        match expected {
            ExpectedInverseOp::Exact(expected_op) => {
                if inv_op != expected_op.as_ref() {
                    return Err(format!(
                        "Prepared revert op for '{}' differs from authenticated preimage",
                        expected_op.target_node_id()
                    ));
                }
            }
            ExpectedInverseOp::RestoreNode(old) => {
                let GraphOp::AddNode { node: restored } = inv_op else {
                    return Err(format!(
                        "Prepared revert op for RemoveNode '{}' must be AddNode",
                        old.id
                    ));
                };
                if !restored.id.starts_with("restored_") {
                    return Err(format!(
                        "Prepared restored node ID '{}' has unexpected prefix",
                        restored.id
                    ));
                }
                let mut normalized = restored.clone();
                normalized.id.clone_from(&old.id);
                if normalized != **old {
                    return Err(format!(
                        "Prepared restored node for RemoveNode '{}' differs from authenticated preimage",
                        old.id
                    ));
                }
            }
        }
    }

    Ok(())
}

fn derive_expected_single_patch_ops(
    caller_signer: &CallerSigner,
    before_graph: &SemanticGraph,
    patch: &CausalPatch,
) -> Result<Vec<(bool, ExpectedInverseOp)>, String> {
    let mut expected_ops: Vec<(bool, ExpectedInverseOp)> = Vec::with_capacity(patch.mutates.len());
    for orig_op in patch.mutates.iter().rev() {
        let node_id = orig_op.target_node_id();
        match orig_op {
            GraphOp::AddNode { node } => {
                validate_caller_module_scope(caller_signer, &node.module)?;
                expected_ops.push((
                    false,
                    ExpectedInverseOp::Exact(Box::new(GraphOp::RemoveNode {
                        node_id: node.id.clone(),
                    })),
                ));
            }
            other_orig => {
                let old = before_graph.get_node(node_id).ok_or_else(|| {
                    format!("Missing authenticated preimage for '{node_id}'")
                })?;
                validate_caller_module_scope(caller_signer, &old.module)?;
                match other_orig {
                    GraphOp::RemoveNode { .. } => expected_ops.push((
                        false,
                        ExpectedInverseOp::RestoreNode(Box::new(old.clone())),
                    )),
                    GraphOp::RenameSymbol { .. } => expected_ops.push((
                        false,
                        ExpectedInverseOp::Exact(Box::new(GraphOp::RenameSymbol {
                            node_id: node_id.to_owned(),
                            new_name: old.name.clone(),
                        })),
                    )),
                    GraphOp::SetProjection { .. } => expected_ops.push((
                        true,
                        ExpectedInverseOp::Exact(Box::new(GraphOp::SetProjection {
                            node_id: node_id.to_owned(),
                            projection: old.projection(),
                        })),
                    )),
                    GraphOp::MoveNode { target_module, .. } => {
                        validate_caller_module_scope(caller_signer, target_module)?;
                        expected_ops.push((
                            false,
                            ExpectedInverseOp::Exact(Box::new(GraphOp::MoveNode {
                                node_id: node_id.to_owned(),
                                target_module: old.module.to_string(),
                                target_file_path: old.file_path.as_deref().map(str::to_owned),
                            })),
                        ));
                    }
                    GraphOp::MutateBody { .. } => expected_ops.push((
                        false,
                        ExpectedInverseOp::Exact(Box::new(GraphOp::MutateBody {
                            node_id: node_id.to_owned(),
                            new_body: old.body.clone(),
                            new_edges: old.edges.clone(),
                            new_symbol_spans: old
                                .is_span_indexed()
                                .then(|| old.symbol_spans.clone()),
                            new_blob_ref: old.blob_ref.as_deref().cloned(),
                        })),
                    )),
                    GraphOp::ChangeContract { .. } | GraphOp::ResolveSuperposition { .. } => {
                        expected_ops.push((
                            false,
                            ExpectedInverseOp::Exact(Box::new(GraphOp::ChangeContract {
                                node_id: node_id.to_owned(),
                                new_contract: old.contract.clone(),
                                new_body: old.body.clone(),
                                new_edges: old.edges.clone(),
                                new_symbol_spans: old
                                    .is_span_indexed()
                                    .then(|| old.symbol_spans.clone()),
                                new_blob_ref: old.blob_ref.as_deref().cloned(),
                            })),
                        ));
                    }
                    GraphOp::AddNode { .. } => unreachable!(),
                }
            }
        }
    }
    expected_ops.sort_by_key(|(is_proj, _)| *is_proj);
    Ok(expected_ops)
}

fn derive_expected_net_node_ops(
    caller_signer: &CallerSigner,
    before_node: Option<&SemanticNode>,
    current_node: Option<&SemanticNode>,
    node_id: &str,
) -> Result<Vec<(bool, ExpectedInverseOp)>, String> {
    if let Some(old) = before_node {
        validate_caller_module_scope(caller_signer, &old.module)?;
    }
    if let Some(cur) = current_node {
        validate_caller_module_scope(caller_signer, &cur.module)?;
    }
    let mut ops = Vec::new();
    match (before_node, current_node) {
        (None, None) => {}
        (None, Some(_)) => ops.push((
            false,
            ExpectedInverseOp::Exact(Box::new(GraphOp::RemoveNode {
                node_id: node_id.to_owned(),
            })),
        )),
        (Some(old), None) => ops.push((
            false,
            ExpectedInverseOp::RestoreNode(Box::new(old.clone())),
        )),
        (Some(old), Some(cur)) => {
            if old.name != cur.name {
                ops.push((
                    false,
                    ExpectedInverseOp::Exact(Box::new(GraphOp::RenameSymbol {
                        node_id: node_id.to_owned(),
                        new_name: old.name.clone(),
                    })),
                ));
            }
            if old.module != cur.module || old.file_path != cur.file_path {
                ops.push((
                    false,
                    ExpectedInverseOp::Exact(Box::new(GraphOp::MoveNode {
                        node_id: node_id.to_owned(),
                        target_module: old.module.to_string(),
                        target_file_path: old.file_path.as_deref().map(str::to_owned),
                    })),
                ));
            }
            if hash_contract(&old.contract) != hash_contract(&cur.contract) {
                ops.push((
                    false,
                    ExpectedInverseOp::Exact(Box::new(GraphOp::ChangeContract {
                        node_id: node_id.to_owned(),
                        new_contract: old.contract.clone(),
                        new_body: old.body.clone(),
                        new_edges: old.edges.clone(),
                        new_symbol_spans: old
                            .is_span_indexed()
                            .then(|| old.symbol_spans.clone()),
                        new_blob_ref: old.blob_ref.as_deref().cloned(),
                    })),
                ));
            } else if hash_body(&old.body) != hash_body(&cur.body)
                || old.edges != cur.edges
                || old.blob_ref != cur.blob_ref
            {
                ops.push((
                    false,
                    ExpectedInverseOp::Exact(Box::new(GraphOp::MutateBody {
                        node_id: node_id.to_owned(),
                        new_body: old.body.clone(),
                        new_edges: old.edges.clone(),
                        new_symbol_spans: old
                            .is_span_indexed()
                            .then(|| old.symbol_spans.clone()),
                        new_blob_ref: old.blob_ref.as_deref().cloned(),
                    })),
                ));
            }
            if old.projection() != cur.projection() {
                ops.push((
                    true,
                    ExpectedInverseOp::Exact(Box::new(GraphOp::SetProjection {
                        node_id: node_id.to_owned(),
                        projection: old.projection(),
                    })),
                ));
            }
        }
    }
    ops.sort_by_key(|(is_proj, _)| *is_proj);
    Ok(ops)
}

fn verify_ops_match_expected(
    label: &str,
    expected_ops: &[(bool, ExpectedInverseOp)],
    actual_ops: &[GraphOp],
) -> Result<(), String> {
    if actual_ops.len() != expected_ops.len() {
        return Err(format!(
            "Prepared inverse {label} operation count {} != expected {}",
            actual_ops.len(),
            expected_ops.len()
        ));
    }
    for ((_, expected), actual_op) in expected_ops.iter().zip(actual_ops.iter()) {
        match expected {
            ExpectedInverseOp::Exact(exp) => {
                if actual_op != exp.as_ref() {
                    return Err(format!(
                        "Prepared revert op for '{}' differs from authenticated preimage",
                        exp.target_node_id()
                    ));
                }
            }
            ExpectedInverseOp::RestoreNode(old) => {
                let GraphOp::AddNode { node: restored } = actual_op else {
                    return Err(format!(
                        "Prepared revert op for RemoveNode '{}' must be AddNode",
                        old.id
                    ));
                };
                if !restored.id.starts_with("restored_") {
                    return Err(format!(
                        "Prepared restored node ID '{}' has unexpected prefix",
                        restored.id
                    ));
                }
                let mut normalized = restored.clone();
                normalized.id.clone_from(&old.id);
                if normalized != **old {
                    return Err(format!(
                        "Prepared restored node for '{}' differs from authenticated preimage",
                        old.id
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Independently verify a service-prepared v2 change-set revert (or multi-patch / whole-change-set
/// revert) against bounded mixed v1+v2 authenticated history pinned to local `state.json` `logTip`
/// and Merkle-proven genesis preimages BEFORE local ML-DSA-87 signing.
///
/// Unconditionally derives every expected inverse unit (including coalesced same-node and
/// same-entry selections), verifies exact parent attribution and coverage, and rejects any
/// extra, missing, duplicate, reordered, or unprovable parents, operations, witnesses, or metadata.
fn validate_prepared_change_set_revert(
    selection: &RevertSelection,
    expected_workspace_id: &str,
    expected_target_track: Option<&str>,
    caller_signer: &CallerSigner,
    op_id: &str,
    prepared: &RevertPrepareResponse,
    trust: &StoreTrustAnchor,
) -> Result<(), String> {
    struct AuthPatch {
        log_idx: usize,
        member_idx: u32,
        patch: CausalPatch,
        digest: String,
        origin_cs: Option<String>,
    }

    struct ExpectedInverseUnit {
        source_patch_ids: Vec<String>,
        primary_patch_id: String,
        primary_digest: String,
        same_origin_cs: Option<String>,
        expected_ops: Vec<(bool, ExpectedInverseOp)>,
        expected_witnesses: Vec<Witness>,
        expected_removed_witnesses: Vec<String>,
    }

    fn find_root(map: &mut BTreeMap<usize, usize>, x: usize) -> usize {
        let p = map[&x];
        if p == x {
            x
        } else {
            let r = find_root(map, p);
            map.insert(x, r);
            r
        }
    }

    if prepared.workspace_id != expected_workspace_id {
        return Err(format!(
            "Prepared revert workspaceId '{}' does not match bound store '{}'",
            prepared.workspace_id, expected_workspace_id
        ));
    }
    let expected_genesis_root = expected_workspace_id
        .strip_prefix("ket-ws-v1:")
        .filter(|r| r.len() == 128 && r.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or("Bound store workspaceId is not a valid ket-ws-v1 Merkle root")?;
    let expected_repo =
        RepositoryBinding::from_genesis_root(expected_genesis_root).map_err(|e| e.to_string())?;
    if prepared.frontier.trim().is_empty() {
        return Err("Prepared revert response is missing frontier".into());
    }
    if !trust.known_frontiers.is_empty() && !trust.known_frontiers.contains(&prepared.frontier) {
        return Err(format!(
            "Prepared revert frontier '{}' is not a valid frontier in local store state",
            prepared.frontier
        ));
    }
    if let Some(track) = expected_target_track.or(trust.default_landing_track.as_deref()) {
        if prepared.target_track != track {
            return Err(format!(
                "Prepared revert targetTrack '{}' does not match expected track '{}'",
                prepared.target_track, track
            ));
        }
    }
    if prepared.excised_patch_ids != trust.excised_patch_ids {
        return Err(
            "Prepared revert excisedPatchIds does not match local store excision state".into(),
        );
    }
    if prepared.audit_jsonl_lines.is_empty() {
        return Err("Prepared revert evidence is missing auditJsonlLines".into());
    }
    if prepared.audit_jsonl_lines.len() > MAX_REVERT_EVIDENCE_ENTRIES {
        return Err(format!(
            "Prepared revert auditJsonlLines length {} exceeds bounded limit {}",
            prepared.audit_jsonl_lines.len(),
            MAX_REVERT_EVIDENCE_ENTRIES
        ));
    }
    if let Some(expected_count) = trust.log_entry_count {
        if prepared.audit_jsonl_lines.len() != expected_count {
            return Err(format!(
                "Prepared revert audit log length {} does not match local store logEntryCount {}",
                prepared.audit_jsonl_lines.len(),
                expected_count
            ));
        }
    }

    let mut entries: Vec<AuditLogEntry> = Vec::with_capacity(prepared.audit_jsonl_lines.len());
    for (idx, line) in prepared.audit_jsonl_lines.iter().enumerate() {
        let parsed = parse_audit_log_line(line.as_bytes())
            .map_err(|e| format!("Invalid prepared revert audit entry at index {idx}: {e}"))?;
        if parsed.index() != idx {
            return Err(format!(
                "Prepared revert audit entry index mismatch at {idx} (got {})",
                parsed.index()
            ));
        }
        entries.push(parsed);
    }
    let integrity = verify_mixed_audit_log_integrity(
        &entries,
        Some(&expected_repo),
        Some(&trust.keys),
        Some(&trust.issued_certs),
        trust.format_activation.as_ref(),
    );
    if !integrity.ok {
        return Err(format!(
            "Prepared revert mixed audit verification failed: {}",
            integrity.errors.join(", ")
        ));
    }
    if let Some(expected_tip) = trust.log_tip.as_deref() {
        let tip = entries.last().map_or_default(AuditLogEntry::entry_hash);
        if tip != expected_tip {
            return Err(
                "Prepared revert audit log SHA-512 tip does not match local store logTip".into(),
            );
        }
    }

    let mut flat_patches: Vec<AuthPatch> = Vec::new();
    let mut entry_patch_indices: Vec<Vec<usize>> = vec![Vec::new(); entries.len()];
    let mut cs_member_ids: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut cs_roots: BTreeMap<String, String> = BTreeMap::new();
    let mut cs_has_shredded_or_excised: BTreeSet<String> = BTreeSet::new();
    let mut protected_witness_ids: BTreeSet<String> = BTreeSet::new();
    let mut valid_active_patch_ids: BTreeSet<String> = BTreeSet::new();

    for entry in &entries {
        if let Some(env) = entry.envelope() {
            for inv in &env.header.application_constraints.persistent_invariants {
                if inv.kind == PersistentInvariantKind::Witness {
                    protected_witness_ids.insert(inv.id.clone());
                }
            }
            cs_roots.insert(
                env.change_set_id.clone(),
                env.header.members_root_sha512.clone(),
            );
        }
        match entry {
            AuditLogEntry::V1(v1) => {
                if trust.excised_patch_ids.contains(&v1.patch.id) {
                    continue;
                }
                let digest = patch_digest_sha512(&v1.patch)?;
                let idx = flat_patches.len();
                valid_active_patch_ids.insert(v1.patch.id.clone());
                flat_patches.push(AuthPatch {
                    log_idx: v1.index,
                    member_idx: 0,
                    patch: v1.patch.clone(),
                    digest,
                    origin_cs: None,
                });
                entry_patch_indices[v1.index].push(idx);
            }
            AuditLogEntry::V2(v2) => {
                let mut ids = Vec::new();
                for (m_idx, m) in v2.members.iter().enumerate() {
                    ids.push(m.patch_id.clone());
                    if trust.excised_patch_ids.contains(&m.patch_id) {
                        cs_has_shredded_or_excised.insert(v2.envelope.change_set_id.clone());
                        continue;
                    }
                    let digest = member_patch_digest_hex(m).map_err(|e| e.to_string())?;
                    let idx = flat_patches.len();
                    valid_active_patch_ids.insert(m.patch_id.clone());
                    flat_patches.push(AuthPatch {
                        log_idx: v2.index,
                        member_idx: m_idx as u32,
                        patch: m.to_causal_patch(),
                        digest,
                        origin_cs: Some(v2.envelope.change_set_id.clone()),
                    });
                    entry_patch_indices[v2.index].push(idx);
                }
                cs_member_ids.insert(v2.envelope.change_set_id.clone(), ids);
            }
            AuditLogEntry::V2Shredded(shredded) => {
                cs_has_shredded_or_excised.insert(shredded.envelope.change_set_id.clone());
                let mut ids = Vec::new();
                for (slot, m) in &shredded.retained_members {
                    ids.push(m.patch_id.clone());
                    if trust.excised_patch_ids.contains(&m.patch_id) {
                        continue;
                    }
                    let digest = member_patch_digest_hex(m).map_err(|e| e.to_string())?;
                    let idx = flat_patches.len();
                    valid_active_patch_ids.insert(m.patch_id.clone());
                    flat_patches.push(AuthPatch {
                        log_idx: shredded.index,
                        member_idx: *slot,
                        patch: m.to_causal_patch(),
                        digest,
                        origin_cs: Some(shredded.envelope.change_set_id.clone()),
                    });
                    entry_patch_indices[shredded.index].push(idx);
                }
                cs_member_ids.insert(shredded.envelope.change_set_id.clone(), ids);
            }
        }
    }

    let expected_selected_ids: BTreeSet<String> = match selection {
        RevertSelection::Patches { patch_ids } => {
            if patch_ids.is_empty() {
                return Err("Revert selection must not be empty".into());
            }
            let mut set = BTreeSet::new();
            for pid in patch_ids {
                if trust.excised_patch_ids.contains(pid) {
                    return Err(format!("Cannot revert excised patch '{pid}'"));
                }
                set.insert(pid.clone());
            }
            set
        }
        RevertSelection::ChangeSet { change_set_id } => {
            if cs_has_shredded_or_excised.contains(change_set_id) {
                return Err(format!(
                    "Cannot revert whole change set '{change_set_id}' with excised or shredded members"
                ));
            }
            cs_member_ids
                .get(change_set_id)
                .ok_or_else(|| {
                    format!(
                        "Prepared revert audit evidence does not contain change set '{change_set_id}'"
                    )
                })?
                .iter()
                .cloned()
                .collect()
        }
    };

    let mut selected_indices: Vec<usize> = flat_patches
        .iter()
        .enumerate()
        .filter(|(_, ap)| expected_selected_ids.contains(&ap.patch.id))
        .map(|(i, _)| i)
        .collect();
    if selected_indices.len() != expected_selected_ids.len() {
        return Err(
            "Prepared revert selection does not match authenticated active patches in audit history"
                .into(),
        );
    }
    selected_indices.sort_by_key(|&i| (flat_patches[i].log_idx, flat_patches[i].member_idx));

    let mut touched_owned: BTreeSet<NodeId> = BTreeSet::new();
    let mut earliest_selected_for_node: BTreeMap<NodeId, usize> = BTreeMap::new();
    let mut selected_patches_for_node: BTreeMap<NodeId, Vec<usize>> = BTreeMap::new();
    let mut selected_log_indices: BTreeSet<usize> = BTreeSet::new();

    for &sel_i in &selected_indices {
        let sel = &flat_patches[sel_i];
        selected_log_indices.insert(sel.log_idx);
        let sel_nodes: BTreeSet<NodeId> = sel
            .patch
            .mutates
            .iter()
            .map(|op| op.target_node_id().to_owned())
            .collect();
        for nid in &sel_nodes {
            touched_owned.insert(nid.clone());
            earliest_selected_for_node.entry(nid.clone()).or_insert(sel_i);
            selected_patches_for_node
                .entry(nid.clone())
                .or_default()
                .push(sel_i);
        }
        for (other_i, other) in flat_patches.iter().enumerate() {
            if expected_selected_ids.contains(&other.patch.id) {
                continue;
            }
            if other.log_idx >= sel.log_idx
                && other_i != sel_i
                && other
                    .patch
                    .mutates
                    .iter()
                    .any(|op| sel_nodes.contains(op.target_node_id()))
            {
                return Err(format!(
                    "Cannot revert '{}': unselected overlapping patch '{}' mutates shared nodes",
                    sel.patch.id, other.patch.id
                ));
            }
        }
    }

    if prepared.genesis_preimages.len() > touched_owned.len()
        || prepared.genesis_proofs.len() != prepared.genesis_preimages.len()
    {
        return Err("Prepared revert genesis preimage/proof evidence is inconsistent".into());
    }
    let mut replay_graph = SemanticGraph::new([]);
    for (node_id, node) in &prepared.genesis_preimages {
        if !touched_owned.contains(node_id) || node.id != *node_id {
            return Err(format!(
                "Prepared revert genesis preimage '{node_id}' is not a touched node"
            ));
        }
        let proof = prepared.genesis_proofs.get(node_id).ok_or_else(|| {
            format!("Prepared revert is missing genesis Merkle inclusion proof for '{node_id}'")
        })?;
        if !proof.verify(node_id, node, expected_genesis_root) {
            return Err(format!(
                "Genesis Merkle inclusion proof failed for preimage node '{node_id}'"
            ));
        }
        replay_graph.upsert_node(node.clone());
    }

    let mut graph_before_entry: BTreeMap<usize, SemanticGraph> = BTreeMap::new();
    let mut witnesses_before_entry: BTreeMap<usize, BTreeMap<String, Witness>> = BTreeMap::new();
    let mut registered_witnesses: BTreeMap<String, Witness> = BTreeMap::new();

    for (entry_idx, patch_indices) in entry_patch_indices.iter().enumerate() {
        if selected_log_indices.contains(&entry_idx) {
            graph_before_entry.insert(entry_idx, replay_graph.clone());
            witnesses_before_entry.insert(entry_idx, registered_witnesses.clone());
        }
        let mut filtered_batch: Vec<CausalPatch> = Vec::new();
        for &p_idx in patch_indices {
            let ap = &flat_patches[p_idx];
            for rem in &ap.patch.removed_witnesses {
                registered_witnesses.remove(rem);
            }
            for w in &ap.patch.witnesses {
                registered_witnesses.insert(w.id.clone(), w.clone());
            }
            let filtered_ops: Vec<GraphOp> = ap
                .patch
                .mutates
                .iter()
                .filter(|op| touched_owned.contains(op.target_node_id()))
                .cloned()
                .collect();
            if !filtered_ops.is_empty() {
                let mut replay_patch = ap.patch.clone();
                replay_patch.mutates = filtered_ops;
                replay_patch.assumes.clear();
                filtered_batch.push(replay_patch);
            }
        }
        if !filtered_batch.is_empty() {
            let applied = apply_patch_set(&replay_graph, &filtered_batch);
            if !applied.structural_conflicts.is_empty()
                || !applied.causal_conflicts.is_empty()
                || !applied.superpositions.is_empty()
            {
                return Err(format!(
                    "Failed deterministic preimage replay at audit entry {entry_idx}"
                ));
            }
            replay_graph = applied.graph;
        }
    }
    let current_graph = replay_graph;
    let current_witnesses = registered_witnesses;

    let mut parent_group: BTreeMap<usize, usize> = BTreeMap::new();
    for &idx in &selected_indices {
        parent_group.insert(idx, idx);
    }
    for group_indices in selected_patches_for_node.values() {
        if group_indices.len() > 1 {
            let first = group_indices[0];
            for &other in &group_indices[1..] {
                let ra = find_root(&mut parent_group, first);
                let rb = find_root(&mut parent_group, other);
                if ra != rb {
                    parent_group.insert(rb, ra);
                }
            }
        }
    }
    let mut grouped: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for &idx in &selected_indices {
        let r = find_root(&mut parent_group, idx);
        grouped.entry(r).or_default().push(idx);
    }

    let mut expected_units: Vec<ExpectedInverseUnit> = Vec::with_capacity(grouped.len());
    for (_root, mut group) in grouped {
        group.sort_by_key(|&i| (flat_patches[i].log_idx, flat_patches[i].member_idx));
        let mut expected_witnesses: Vec<Witness> = Vec::new();
        let mut expected_removed_witnesses: Vec<String> = Vec::new();

        let expected_ops = if group.len() == 1 {
            let rec = &flat_patches[group[0]];
            let before = graph_before_entry.get(&rec.log_idx).ok_or_else(|| {
                format!(
                    "Missing authenticated preimage snapshot for audit entry {}",
                    rec.log_idx
                )
            })?;
            let before_w = witnesses_before_entry.get(&rec.log_idx).ok_or_else(|| {
                format!(
                    "Missing authenticated witness snapshot for audit entry {}",
                    rec.log_idx
                )
            })?;
            for w in &rec.patch.witnesses {
                if !before_w.contains_key(&w.id)
                    && !protected_witness_ids.contains(&w.id)
                    && current_witnesses.contains_key(&w.id)
                {
                    expected_removed_witnesses.push(w.id.clone());
                }
            }
            for rem_id in &rec.patch.removed_witnesses {
                let old_w = before_w.get(rem_id).ok_or_else(|| {
                    format!(
                        "Cannot prove preimage of removed witness '{rem_id}' from audit history"
                    )
                })?;
                expected_witnesses.push(old_w.clone());
            }
            derive_expected_single_patch_ops(caller_signer, before, &rec.patch)?
        } else {
            let mut group_nodes = BTreeSet::new();
            for &idx in &group {
                for op in &flat_patches[idx].patch.mutates {
                    group_nodes.insert(op.target_node_id().to_owned());
                }
            }
            let mut net_ops = Vec::new();
            for nid in &group_nodes {
                let earliest_idx = earliest_selected_for_node[nid];
                let earliest_rec = &flat_patches[earliest_idx];
                let before_graph = graph_before_entry
                    .get(&earliest_rec.log_idx)
                    .ok_or_else(|| {
                        format!(
                            "Missing authenticated preimage snapshot for coalesced node '{nid}'"
                        )
                    })?;
                let before_node = before_graph.get_node(nid);
                let current_node = current_graph.get_node(nid);
                let earliest_was_add = earliest_rec
                    .patch
                    .mutates
                    .iter()
                    .any(|op| matches!(op, GraphOp::AddNode { node } if node.id == *nid));
                if before_node.is_none() && !earliest_was_add {
                    return Err(format!(
                        "Missing authenticated preimage for coalesced node '{nid}'"
                    ));
                }
                net_ops.extend(derive_expected_net_node_ops(
                    caller_signer,
                    before_node,
                    current_node,
                    nid,
                )?);
            }
            net_ops.sort_by_key(|(is_proj, _)| *is_proj);
            for &idx in &group {
                let rec = &flat_patches[idx];
                let before_w = witnesses_before_entry.get(&rec.log_idx).ok_or_else(|| {
                    format!(
                        "Missing authenticated witness snapshot for audit entry {}",
                        rec.log_idx
                    )
                })?;
                for w in &rec.patch.witnesses {
                    if !before_w.contains_key(&w.id)
                        && !protected_witness_ids.contains(&w.id)
                        && current_witnesses.contains_key(&w.id)
                        && !expected_removed_witnesses.contains(&w.id)
                    {
                        expected_removed_witnesses.push(w.id.clone());
                    }
                }
                for rem_id in &rec.patch.removed_witnesses {
                    let old_w = before_w.get(rem_id).ok_or_else(|| {
                        format!(
                            "Cannot prove preimage of removed witness '{rem_id}' from audit history"
                        )
                    })?;
                    if !expected_witnesses.iter().any(|ew| ew.id == old_w.id) {
                        expected_witnesses.push(old_w.clone());
                    }
                }
            }
            net_ops
        };

        let primary = &flat_patches[group[0]];
        let source_patch_ids: Vec<String> = group
            .iter()
            .map(|&idx| flat_patches[idx].patch.id.clone())
            .collect();
        let first_cs = primary.origin_cs.as_deref();
        let same_origin_cs = if group
            .iter()
            .all(|&idx| flat_patches[idx].origin_cs.as_deref() == first_cs)
        {
            first_cs.map(str::to_owned)
        } else {
            None
        };
        expected_units.push(ExpectedInverseUnit {
            source_patch_ids,
            primary_patch_id: primary.patch.id.clone(),
            primary_digest: primary.digest.clone(),
            same_origin_cs,
            expected_ops,
            expected_witnesses,
            expected_removed_witnesses,
        });
    }

    if expected_units.is_empty() {
        return Err("Revert selection produced zero expected inverse units".into());
    }

    let caller_actor = caller_signer.actor_id();
    let v2_active = trust.format_activation.as_ref().is_some_and(|act| {
        act.payload.min_write_protocol_version >= MIN_WRITE_PROTOCOL_VERSION_V2
            && (entries.len() as u64) >= act.payload.activation_log_index
    });

    if let Some(ref candidate) = prepared.prepared_change_set {
        if candidate.repository != expected_repo {
            return Err("Prepared change-set candidate repository binding mismatch".into());
        }
        if candidate.base_frontier != prepared.frontier {
            return Err("Prepared change-set candidate baseFrontier mismatch".into());
        }
        if candidate.authorization_context.target_track != prepared.target_track {
            return Err("Prepared change-set candidate targetTrack mismatch".into());
        }
        if candidate.authorization_context.solve_mode != "immediate" {
            return Err("Prepared change-set revert candidate must use solveMode='immediate'".into());
        }
        if candidate.goal_id.is_some() {
            return Err("Prepared change-set revert candidate must not set goalId".into());
        }
        if candidate
            .metadata
            .get(OPERATION_ID_METADATA_KEY)
            .map(String::as_str)
            != Some(op_id)
        {
            return Err("Prepared change-set candidate ket.operationId mismatch".into());
        }
        if candidate
            .metadata
            .get(REVERT_SCOPE_METADATA_KEY)
            .map(String::as_str)
            != Some(selection.scope_kind())
        {
            return Err("Prepared change-set candidate ket.revertScope mismatch".into());
        }
        if let RevertSelection::ChangeSet { change_set_id } = selection {
            if candidate
                .metadata
                .get(REVERT_ORIGIN_CHANGE_SET_METADATA_KEY)
                .map(String::as_str)
                != Some(change_set_id.as_str())
            {
                return Err(
                    "Prepared change-set candidate ket.revertOriginChangeSet disagrees with requested change set"
                        .into(),
                );
            }
            let expected_root = cs_roots.get(change_set_id).map(String::as_str);
            if candidate
                .metadata
                .get(REVERT_ORIGIN_ROOT_METADATA_KEY)
                .map(String::as_str)
                != expected_root
            {
                return Err(
                    "Prepared change-set candidate ket.revertOriginRoot disagrees with origin change set"
                        .into(),
                );
            }
        }
        candidate
            .candidate_binding
            .verify_self()
            .map_err(|e| format!("Prepared change-set candidateBinding invalid: {e}"))?;
        let mut computed_digests: Vec<String> = Vec::with_capacity(candidate.members.len());
        let mut computed_leaves: Vec<[u8; 64]> = Vec::with_capacity(candidate.members.len());
        for (idx, member) in candidate.members.iter().enumerate() {
            let digest_bytes = member_patch_digest(member)
                .map_err(|e| format!("Prepared change-set member digest failed: {e}"))?;
            computed_digests.push(hex::encode(digest_bytes));
            computed_leaves.push(merkle_leaf_hash(
                u32::try_from(idx).map_err(|_| "Member index overflow".to_owned())?,
                &member.patch_id,
                &digest_bytes,
            ));
        }
        let computed_root = hex::encode(
            merkle_root(&computed_leaves)
                .map_err(|e| format!("Prepared change-set membersRoot computation failed: {e}"))?,
        );
        let expected_binding = CandidateContentBinding::compute(
            expected_repo.workspace_id,
            prepared.frontier.clone(),
            prepared.target_track.clone(),
            caller_actor.to_owned(),
            computed_root,
            computed_digests,
        )
        .map_err(|e| format!("Prepared change-set candidateBinding compute failed: {e}"))?;
        if candidate.candidate_binding != expected_binding {
            return Err(
                "Prepared change-set candidateBinding does not match member payloads".into(),
            );
        }

        let expected_header_parents: Vec<String> = expected_selected_ids.iter().cloned().collect();
        let mut header_parent_seen: BTreeSet<&str> = BTreeSet::new();
        for hp in &candidate.parents {
            if !header_parent_seen.insert(hp.as_str()) {
                return Err(format!(
                    "Prepared change-set candidate contains duplicate header parent '{hp}'"
                ));
            }
        }
        let actual_header_parents: Vec<String> = header_parent_seen
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        if actual_header_parents != expected_header_parents {
            return Err(
                "Prepared change-set candidate header parents do not match exact selected patch IDs"
                    .into(),
            );
        }

        if candidate.members.len() != expected_units.len() {
            return Err(format!(
                "Prepared change-set member count {} does not match expected inverse unit count {}",
                candidate.members.len(),
                expected_units.len()
            ));
        }

        let mut expected_by_primary: BTreeMap<&str, &ExpectedInverseUnit> = BTreeMap::new();
        for unit in &expected_units {
            if expected_by_primary
                .insert(unit.primary_patch_id.as_str(), unit)
                .is_some()
            {
                return Err("Internal duplicate primary patch ID in expected inverse units".into());
            }
        }

        let mut matched_primaries: BTreeSet<String> = BTreeSet::new();
        let mut covered_parents: BTreeSet<String> = BTreeSet::new();
        let mut seen_member_ids: BTreeSet<&str> = BTreeSet::new();

        for member in &candidate.members {
            if !seen_member_ids.insert(member.patch_id.as_str()) {
                return Err(format!(
                    "Prepared change-set contains duplicate inverse member patchId '{}'",
                    member.patch_id
                ));
            }
            if member.author != caller_actor {
                return Err(format!(
                    "Prepared inverse member '{}' author '{}' != caller '{caller_actor}'",
                    member.patch_id, member.author
                ));
            }
            if let Some(ref principal) = member.principal {
                if principal.actor_id != caller_actor || principal.session_id.is_some() {
                    return Err(format!(
                        "Prepared inverse member '{}' principal does not match caller identity",
                        member.patch_id
                    ));
                }
            } else {
                return Err(format!(
                    "Prepared inverse member '{}' is missing principal",
                    member.patch_id
                ));
            }
            if member.base_frontier != prepared.frontier {
                return Err("Prepared inverse member baseFrontier mismatch".into());
            }
            if member.goal_id.is_some()
                || !member.assumes.is_empty()
                || !member.read_deps.is_empty()
                || member.co_signed
            {
                return Err(format!(
                    "Prepared inverse member '{}' contains unexpected goalId, assumes, readDeps, or coSigned",
                    member.patch_id
                ));
            }

            let revert_of = member
                .metadata
                .get(REVERT_OF_METADATA_KEY)
                .ok_or("Prepared inverse member missing ket.revertOf metadata")?;
            let unit = expected_by_primary.get(revert_of.as_str()).copied().ok_or_else(|| {
                if expected_selected_ids.contains(revert_of) {
                    format!(
                        "Prepared inverse member '{}' targets non-primary coalesced patch '{revert_of}' instead of canonical unit primary",
                        member.patch_id
                    )
                } else {
                    format!(
                        "Prepared inverse member silently widened scope to unselected patch '{revert_of}'"
                    )
                }
            })?;
            if !matched_primaries.insert(revert_of.clone()) {
                return Err(format!(
                    "Prepared change-set contains duplicate inverse member for '{revert_of}'"
                ));
            }

            let mut expected_meta_len = 2usize;
            if member
                .metadata
                .get(REVERT_DIGEST_METADATA_KEY)
                .map(String::as_str)
                != Some(unit.primary_digest.as_str())
            {
                return Err(format!(
                    "Prepared inverse member '{}' ket.revertDigest disagrees with authenticated audit entry",
                    member.patch_id
                ));
            }
            match &unit.same_origin_cs {
                Some(origin_cs) => {
                    expected_meta_len += 1;
                    if member
                        .metadata
                        .get(REVERT_ORIGIN_CHANGE_SET_METADATA_KEY)
                        .map(String::as_str)
                        != Some(origin_cs.as_str())
                    {
                        return Err(format!(
                            "Prepared inverse member '{}' ket.revertOriginChangeSet disagrees with origin change set",
                            member.patch_id
                        ));
                    }
                }
                None => {
                    if member
                        .metadata
                        .contains_key(REVERT_ORIGIN_CHANGE_SET_METADATA_KEY)
                    {
                        return Err(format!(
                            "Prepared inverse member '{}' carries unexpected ket.revertOriginChangeSet for cross-change-set or v1 unit",
                            member.patch_id
                        ));
                    }
                }
            }
            if member.metadata.len() != expected_meta_len {
                return Err(format!(
                    "Prepared inverse member '{}' carries unexpected extra metadata keys",
                    member.patch_id
                ));
            }

            let mut member_parent_seen: BTreeSet<&str> = BTreeSet::new();
            for p in &member.parents {
                if !member_parent_seen.insert(p.as_str()) {
                    return Err(format!(
                        "Prepared inverse member '{}' contains duplicate parent '{p}'",
                        member.patch_id
                    ));
                }
                if !covered_parents.insert(p.clone()) {
                    return Err(format!(
                        "Prepared change-set assigns parent '{p}' to multiple inverse members"
                    ));
                }
            }
            if member.parents != unit.source_patch_ids {
                return Err(format!(
                    "Prepared inverse member '{}' parents {:?} do not match exact expected source patches {:?}",
                    member.patch_id, member.parents, unit.source_patch_ids
                ));
            }

            verify_ops_match_expected(
                &format!("member '{}'", member.patch_id),
                &unit.expected_ops,
                &member.mutates,
            )?;

            if member.witnesses != unit.expected_witnesses
                || member.removed_witnesses != unit.expected_removed_witnesses
            {
                return Err(format!(
                    "Prepared inverse member '{}' witnesses do not match authenticated history",
                    member.patch_id
                ));
            }
        }

        if matched_primaries.len() != expected_units.len()
            || covered_parents != expected_selected_ids
        {
            return Err(
                "Prepared change-set inverse members do not cover exact requested revert selection"
                    .into(),
            );
        }

        return Ok(());
    }

    if v2_active {
        return Err(
            "Prepared revert omitted preparedChangeSet on an activated ket-change-set-v1 store (protocol downgrade forbidden)"
                .into(),
        );
    }

    let v1_patches = prepared
        .prepared_v1_patches
        .as_deref()
        .unwrap_or_else(|| std::slice::from_ref(&prepared.unsigned_patch));
    if v1_patches.len() != 1 {
        return Err(format!(
            "Prepared v1 revert must contain exactly 1 atomic inverse patch (got {})",
            v1_patches.len()
        ));
    }
    let inv = &v1_patches[0];
    if inv.author != caller_actor {
        return Err(format!(
            "Prepared v1 revert patch author '{}' does not match caller '{caller_actor}'",
            inv.author
        ));
    }
    if inv.base_frontier != prepared.frontier {
        return Err(format!(
            "Prepared v1 revert baseFrontier '{}' does not match prepared frontier '{}'",
            inv.base_frontier, prepared.frontier
        ));
    }
    let mut inv_parent_seen: BTreeSet<&str> = BTreeSet::new();
    if inv.parents.is_empty()
        || !inv.parents.iter().all(|p| {
            inv_parent_seen.insert(p.as_str()) && valid_active_patch_ids.contains(p.as_str())
        })
    {
        return Err(
            "Prepared v1 revert parents contain duplicates or unauthenticated patch IDs".into(),
        );
    }
    if inv.metadata.len() != 1
        || inv
            .metadata
            .get(OPERATION_ID_METADATA_KEY)
            .map(String::as_str)
            != Some(op_id)
    {
        return Err("Prepared v1 revert patch metadata does not match bound operationId".into());
    }
    if inv.goal_id.is_some()
        || !inv.assumes.is_empty()
        || !inv.read_deps.is_empty()
        || inv.signature.is_some()
        || inv.co_signed
    {
        return Err(
            "Prepared v1 revert patch contains unexpected goalId, assumes, readDeps, signature, or coSigned"
                .into(),
        );
    }
    if let Some(ref principal) = inv.principal {
        if principal.actor_id != caller_actor || principal.session_id.is_some() {
            return Err("Prepared v1 revert principal does not match caller identity".into());
        }
    } else {
        return Err("Prepared v1 revert patch is missing principal".into());
    }
    let _ = validate_landing_authorization(
        inv,
        expected_workspace_id,
        Some(&prepared.target_track),
        caller_signer,
    )?;

    let mut combined_expected_ops: Vec<(bool, ExpectedInverseOp)> = Vec::new();
    let mut combined_expected_witnesses: Vec<Witness> = Vec::new();
    let mut combined_expected_removed_witnesses: Vec<String> = Vec::new();
    for unit in expected_units {
        combined_expected_ops.extend(unit.expected_ops);
        combined_expected_witnesses.extend(unit.expected_witnesses);
        combined_expected_removed_witnesses.extend(unit.expected_removed_witnesses);
    }
    combined_expected_ops.sort_by_key(|(is_proj, _)| *is_proj);

    verify_ops_match_expected("v1 patch", &combined_expected_ops, &inv.mutates)?;
    if inv.witnesses != combined_expected_witnesses
        || inv.removed_witnesses != combined_expected_removed_witnesses
    {
        return Err("Prepared v1 revert witnesses do not match authenticated history".into());
    }

    Ok(())
}

fn verify_local_source_contains_extracted_code(
    local_source_path: &Path,
    extracted_code: &str,
    is_asset: bool,
) -> Result<(), String> {
    let raw = fs::read_to_string(local_source_path).map_err(|e| {
        format!(
            "Failed to read local reviewed source {}: {e}",
            local_source_path.display()
        )
    })?;
    if is_asset {
        if raw != extracted_code {
            return Err(format!(
                "Service-extracted asset content does not match local reviewed file {}",
                local_source_path.display()
            ));
        }
        return Ok(());
    }
    let normalized_file = raw.replace("\r\n", "\n");
    let normalized_code = extracted_code.replace("\r\n", "\n");
    let trimmed_code = normalized_code.trim();
    if trimmed_code.is_empty() {
        return Err("Service-extracted code is empty".into());
    }
    if normalized_file.contains(trimmed_code) {
        return Ok(());
    }
    let code_lines: Vec<&str> = trimmed_code
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let file_lines: Vec<&str> = normalized_file
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let matched_subsequence = !code_lines.is_empty()
        && file_lines
            .windows(code_lines.len())
            .any(|window| window == code_lines.as_slice());
    if !matched_subsequence {
        return Err(format!(
            "Service-extracted code for resolution was not found in local reviewed file {}",
            local_source_path.display()
        ));
    }
    Ok(())
}

fn hydrate_binding_context_graph(
    prepared: &Value,
    expected_frontier: &str,
) -> Result<SemanticGraph, String> {
    let raw_ctx = &prepared["bindingContext"];
    if raw_ctx.is_null() {
        return Err("Prepared resolution is missing bindingContext".into());
    }
    let ctx: BindingContext = serde_json::from_value(raw_ctx.clone())
        .map_err(|e| format!("Malformed bindingContext in prepared resolution: {e}"))?;
    if ctx.version != BINDING_CONTEXT_VERSION {
        return Err(format!(
            "Unsupported bindingContext version {} (expected {BINDING_CONTEXT_VERSION})",
            ctx.version
        ));
    }
    if ctx.frontier != expected_frontier {
        return Err(format!(
            "Prepared bindingContext frontier '{}' does not match '{}'",
            ctx.frontier, expected_frontier
        ));
    }
    if ctx.frontier_root.len() != 128
        || !ctx.frontier_root.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("Prepared bindingContext has invalid frontierRoot".into());
    }
    let mut graph = SemanticGraph::new([]);
    for node in ctx.targets {
        graph.upsert_node(node);
    }
    for stub in ctx.stubs {
        if graph.get_node(&stub.id).is_none() {
            graph.upsert_node(stub.to_semantic_node());
        }
    }
    Ok(graph)
}

fn verify_asset_text_matches_node_or_blob(
    body: &str,
    blob_ref: Option<&ket_core::BlobRef>,
    text: &str,
    label: &str,
) -> Result<(), String> {
    if let Some(blob) = blob_ref {
        if !body.is_empty()
            || blob.sha512 != ket_lang::sha512_hex(text.as_bytes())
            || blob.byte_len != text.len() as u64
        {
            return Err(format!(
                "Prepared {label} blob digest does not match reviewed text"
            ));
        }
    } else if body != text {
        return Err(format!(
            "Prepared {label} body does not match reviewed text"
        ));
    }
    Ok(())
}

/// Independently validate a service-prepared `ket_resolve` patch across ALL resolution paths
/// (`--take`, `--file`, `--from-file`, `--from-lens`, `--merge`, `--editor`, `--interactive`),
/// verifying reviewed content, bounded binding context, workspace binding, and full authorization
/// context before signing locally.
#[allow(clippy::too_many_arguments)]
fn validate_prepared_resolve_patch(
    expected_workspace_id: &str,
    caller_signer: &CallerSigner,
    node_id: &str,
    frontier: &str,
    expected_parents: &[String],
    expected_superposition: Option<&SuperpositionNode>,
    correlation: &PatchCorrelation,
    rationale: &str,
    reviewed_code: &str,
    chosen_variant_index: Option<usize>,
    is_merge: bool,
    expected_target_track: Option<&str>,
    prepared: &Value,
    patch: &CausalPatch,
) -> Result<(), String> {
    let prepared_ws = prepared["workspaceId"]
        .as_str()
        .ok_or("Prepared resolution is missing workspaceId")?;
    if prepared_ws != expected_workspace_id {
        return Err(format!(
            "Prepared resolution workspaceId '{prepared_ws}' does not match bound store '{expected_workspace_id}'"
        ));
    }
    if let Some(prep_frontier) = prepared["baseFrontier"].as_str() {
        if prep_frontier != frontier {
            return Err(format!(
                "Prepared resolution baseFrontier '{prep_frontier}' does not match inspected frontier '{frontier}'"
            ));
        }
    }
    let prepared_track = prepared["targetTrack"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or("Prepared resolution is missing targetTrack")?;
    if let Some(expected_track) = expected_target_track {
        if prepared_track != expected_track {
            return Err(format!(
                "Prepared resolution targetTrack '{prepared_track}' does not match expected track '{expected_track}'"
            ));
        }
    }

    let sup: SuperpositionNode = serde_json::from_value(prepared["superposition"].clone())
        .map_err(|e| format!("Prepared resolution is missing valid superposition: {e}"))?;
    if sup.node_id != node_id {
        return Err(format!(
            "Prepared superposition nodeId '{}' does not match '{}'",
            sup.node_id, node_id
        ));
    }
    if let Some(inspected_sup) = expected_superposition {
        if sup != *inspected_sup {
            return Err("Prepared superposition does not match inspected superposition".into());
        }
    }
    let sup_parents: Vec<String> = sup.variants.iter().map(|v| v.patch_id.clone()).collect();
    if sup_parents != expected_parents {
        return Err(
            "Prepared superposition variants do not match reviewed superposition parents".into(),
        );
    }
    validate_caller_module_scope(caller_signer, &sup.base.module)?;

    let is_asset = sup.base.kind == NodeKind::Asset
        || sup.base.language == "asset"
        || sup
            .base
            .language
            .starts_with(ket_lang::RESOURCE_LANGUAGE_PREFIX);
    let binding_graph = hydrate_binding_context_graph(prepared, frontier)?;
    if let Some(idx) = chosen_variant_index {
        let variant = sup
            .variants
            .get(idx)
            .ok_or("Chosen variant index out of bounds in prepared superposition")?;
        if is_asset {
            verify_asset_text_matches_node_or_blob(
                &variant.body,
                variant.blob_ref.as_ref(),
                reviewed_code,
                "chosen variant asset",
            )?;
        } else {
            let rendered_variant = render_variant_body(variant, &binding_graph, &sup.base)?;
            if rendered_variant.trim() != reviewed_code.trim() {
                return Err(
                    "Prepared superposition variant content differs from reviewed variant".into(),
                );
            }
        }
    }

    let caller_actor = caller_signer.actor_id();
    if let Some(cert) = caller_cert(caller_signer) {
        if let Some(pin) = cert
            .scope
            .as_ref()
            .and_then(|s| s.pinned_goal_id.as_deref())
        {
            if correlation.goal_id.as_deref() != Some(pin) {
                return Err("Resolution goalId is outside caller certificate pinnedGoalId".into());
            }
        }
    }

    let auth = validate_landing_authorization(
        patch,
        expected_workspace_id,
        Some(prepared_track),
        caller_signer,
    )?;
    if !prepared["authorization"].is_null() {
        let prep_auth: LandingAuthorization =
            serde_json::from_value(prepared["authorization"].clone())
                .map_err(|e| format!("Decode prepared resolution authorization: {e}"))?;
        if *auth != prep_auth {
            return Err(
                "Prepared resolution authorization envelope does not match patch authorization"
                    .into(),
            );
        }
    }

    let is_source_merge = is_merge && !is_asset;
    let expected_intent = if is_source_merge {
        let base_bytes = serde_json::to_vec(&sup.base).map_err(|e| e.to_string())?;
        format!(
            "{rationale} [ket-source-v1 base={}]",
            ket_lang::sha512_hex(&base_bytes)
        )
    } else {
        rationale.to_owned()
    };

    if patch.correlation() != *correlation
        || patch.author != caller_actor
        || patch.base_frontier != frontier
        || patch.parents != expected_parents
        || patch.intent != expected_intent
        || patch.signature.is_some()
        || patch.co_signed
        || !patch.witnesses.is_empty()
        || !patch.removed_witnesses.is_empty()
        || !patch.read_deps.is_empty()
    {
        return Err("Prepared patch does not match the reviewed superposition".into());
    }
    let Some(ref principal) = patch.principal else {
        return Err("Prepared resolution patch is missing principal".into());
    };
    if principal.actor_id != caller_actor
        || principal.actor_type != ActorType::Synthesizer
        || principal.session_id != correlation.session_id
    {
        return Err("Prepared resolution principal does not match synthesizer caller".into());
    }

    let [GraphOp::ResolveSuperposition {
        node_id: target,
        supersedes,
        unified_body,
        unified_symbol_spans,
        unified_blob_ref,
        ..
    }] = patch.mutates.as_slice()
    else {
        return Err("Prepared resolution patch must contain exactly one ResolveSuperposition op".into());
    };
    if target != node_id || supersedes != expected_parents {
        return Err("Prepared resolution op target or supersedes does not match reviewed superposition".into());
    }

    if let Some(blob) = unified_blob_ref.as_ref() {
        verify_asset_text_matches_node_or_blob(
            unified_body,
            Some(blob),
            reviewed_code,
            "resolution",
        )?;
    } else if is_asset {
        if unified_body != reviewed_code {
            return Err("Prepared asset content differs from reviewed resolution content".into());
        }
    } else {
        let rendered = if let Some(spans) = unified_symbol_spans.as_deref() {
            render_span_indexed(unified_body, spans, &binding_graph, Some(&sup.base.name))?
        } else {
            let mut tmp = sup.base;
            tmp.body.clone_from(unified_body);
            tmp.span_indexed = false;
            tmp.symbol_spans.clear();
            render_node_body(&tmp, &binding_graph)?
        };
        if rendered.trim() != reviewed_code.trim() {
            return Err("Prepared code content differs from reviewed resolution content".into());
        }
    }

    Ok(())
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

    let inspected_ws = inspected["workspaceId"]
        .as_str()
        .ok_or("Missing workspaceId in superposition inspect response")?;
    if inspected_ws != store.workspace_id {
        return Err(format!(
            "Inspected superposition workspaceId '{inspected_ws}' does not match bound store '{}'",
            store.workspace_id
        ));
    }
    let node_id = inspected["nodeId"]
        .as_str()
        .ok_or("Missing nodeId in superposition inspect response")?
        .to_owned();
    let frontier = inspected["frontier"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or("Missing frontier in superposition inspect response")?
        .to_owned();
    let expected: Vec<String> = serde_json::from_value(inspected["expectedParents"].clone())
        .map_err(|e| format!("Decode expectedParents: {e}"))?;
    let bodies: Vec<String> = serde_json::from_value(inspected["bodies"].clone())
        .map_err(|e| format!("Decode variant bodies: {e}"))?;
    let inspected_sup: SuperpositionNode =
        serde_json::from_value(inspected["superposition"].clone())
            .map_err(|e| format!("Decode inspected superposition: {e}"))?;
    if inspected_sup.node_id != node_id
        || inspected_sup
            .variants
            .iter()
            .map(|v| v.patch_id.clone())
            .collect::<Vec<_>>()
            != expected
    {
        return Err("Inspected superposition metadata is inconsistent with expectedParents".into());
    }
    let store_trust = load_store_trust_anchor(&store.canonical_store_root)?;
    let expected_target_track = inspected_sup
        .resolution
        .as_ref()
        .map(|r| r.target_track.clone())
        .or_else(|| store_trust.default_landing_track.clone())
        .or_else(|| {
            inspected["defaultTrack"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned)
        });
    let is_asset = inspected_sup.base.kind == NodeKind::Asset
        || inspected_sup.base.language == "asset"
        || inspected_sup
            .base
            .language
            .starts_with(ket_lang::RESOURCE_LANGUAGE_PREFIX);
    let language = inspected["language"].as_str().unwrap_or("");

    let mut choices = Vec::new();
    let mut chosen_variant_index: Option<usize> = None;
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
        if is_asset {
            let base_code = inspected["detail"]["baseCode"]
                .as_str()
                .ok_or("Missing detail.baseCode for asset text merge verification")?;
            verify_asset_text_matches_node_or_blob(
                &inspected_sup.base.body,
                inspected_sup.base.blob_ref.as_deref(),
                base_code,
                "merge base asset",
            )?;
            let [first_var, second_var] = inspected_sup.variants.as_slice() else {
                return Err("Text merge requires exactly two superposition variants".into());
            };
            let [first_body, second_body] = bodies.as_slice() else {
                return Err("Text merge requires exactly two variant bodies".into());
            };
            verify_asset_text_matches_node_or_blob(
                &first_var.body,
                first_var.blob_ref.as_ref(),
                first_body,
                "merge first variant asset",
            )?;
            verify_asset_text_matches_node_or_blob(
                &second_var.body,
                second_var.blob_ref.as_ref(),
                second_body,
                "merge second variant asset",
            )?;
            let recomputed = ket_lang::text_merge::merge(
                base_code.as_bytes(),
                first_body.as_bytes(),
                second_body.as_bytes(),
            )?;
            if recomputed.clean != plan.clean || recomputed.conflicts != plan.conflicts {
                return Err(
                    "Service textMerge plan disagrees with locally recomputed asset merge".into(),
                );
            }
        }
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
        let local_source_path = if let Some(ref source_file) = args.from_file {
            source_file.clone()
        } else if let Some(ref lens_root) = from_lens_resolved {
            let rel = inspected["lensRelPath"]
                .as_str()
                .ok_or("Missing lensRelPath for --from-lens verification")?;
            ket_core::validate_relative_path(rel)
                .map_err(|e| format!("Unsafe lensRelPath '{rel}': {e}"))?;
            ket_lang::resolve_output_file(lens_root, rel)?
        } else {
            return Err(
                "Unexpected extractedCode returned when neither --from-lens nor --from-file was requested"
                    .into(),
            );
        };
        verify_local_source_contains_extracted_code(&local_source_path, extracted, is_asset)?;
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
            let idx = choice
                .parse::<usize>()
                .ok()
                .and_then(|n| n.checked_sub(1))
                .ok_or_else(|| "Resolution cancelled or invalid variant".to_owned())?;
            let selected = bodies
                .get(idx)
                .cloned()
                .ok_or_else(|| "Resolution cancelled or invalid variant".to_owned())?;
            chosen_variant_index = Some(idx);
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
    request["includeBindingContext"] = json!(true);
    request["bindingContextVersion"] = json!(BINDING_CONTEXT_VERSION);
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
    validate_prepared_resolve_patch(
        &store.workspace_id,
        signer,
        &node_id,
        &frontier,
        &expected,
        Some(&inspected_sup),
        &correlation,
        &args.message,
        &code,
        chosen_variant_index,
        args.merge,
        expected_target_track.as_deref(),
        &prepared,
        &patch,
    )?;

    let expected_digest = ket_crypto::patch_digest_sha512(&patch).ok();
    request.as_object_mut().unwrap().remove("includeBindingContext");
    request.as_object_mut().unwrap().remove("bindingContextVersion");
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
            let diag_opts = cli_contract::diagnostic_options();
            let diag_start = (!diag_opts.is_disabled()).then(std::time::Instant::now);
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
            let svc_diag = if diag_opts.wants_deep_diagnostics() {
                client
                    .workspace_diagnostics(store, signer, &clock)
                    .ok()
                    .and_then(|d| serde_json::to_value(d).ok())
            } else {
                None
            };
            let elapsed_ms = diag_start.map_or(0.0, |s| s.elapsed().as_secs_f64() * 1000.0);
            render_status(payload, svc_diag, elapsed_ms)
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
                projection,
                projection_config,
            } = *args;
            let projection_mode = projection
                .as_deref()
                .map(ket_core::ProjectionMode::parse_mode)
                .transpose()?;
            let canonical_projection = projection_config
                .as_deref()
                .map(crate::load_canonical_projection_config)
                .transpose()?;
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
                        projection_mode,
                        canonical_projection,
                    },
                    &clock,
                )
                .map_err(cli_contract::map_workspace_err)?;
            render_checkout(&payload, out.as_deref())
        }
        Command::Revert(args) => {
            let selection = parse_revert_selection(&args)?;
            let (key, _) = caller_key_and_cert_json(signer)?;
            let cert = caller_cert(signer);

            if args.dry_run {
                let preview = client
                    .preview_revert(
                        store,
                        signer,
                        &RevertPreviewIpcRequest {
                            selection,
                            actor_id: key.actor_id,
                            target_track: args.track.clone(),
                            intent: args.message.clone(),
                            run_isolated_verification: true,
                        },
                        &clock,
                    )
                    .map_err(cli_contract::map_workspace_err)?;
                return history::render_revert_preview(&preview);
            }

            let op_id = generate_operation_id("rev")?;
            let trust = load_store_trust_anchor(&store.canonical_store_root)?;
            let legacy_single_patch = match &selection {
                RevertSelection::Patches { patch_ids } if patch_ids.len() == 1 => {
                    patch_ids[0].clone()
                }
                _ => String::new(),
            };
            let prepared = client
                .prepare_revert(
                    store,
                    signer,
                    &RevertPrepareRequest {
                        patch_id: legacy_single_patch.clone(),
                        actor_id: key.actor_id.clone(),
                        operation_id: Some(op_id.clone()),
                        selection: Some(selection.clone()),
                        target_track: args.track.clone(),
                        intent: args.message.clone(),
                        expected_preview_id: args.plan.clone(),
                        expected_frontier: None,
                        expected_log_tip: None,
                    },
                    &clock,
                )
                .map_err(cli_contract::map_workspace_err)?;

            let pinned_log_tip = prepared
                .preview
                .as_ref()
                .map(|p| p.pinned_log_tip.clone())
                .or_else(|| trust.log_tip.clone());

            if let Some(ref candidate) = prepared.prepared_change_set {
                validate_prepared_change_set_revert(
                    &selection,
                    &store.workspace_id,
                    args.track.as_deref(),
                    signer,
                    &op_id,
                    &prepared,
                    &trust,
                )?;
                let client_signer = match cert.clone() {
                    Some(c) => ClientChangeSetSigner::from_key_and_cert(key, c)
                        .map_err(|e| e.to_string())?,
                    None => ClientChangeSetSigner::from_key(key).map_err(|e| e.to_string())?,
                };
                let intended: Vec<IntendedMemberOperation> = candidate
                    .members
                    .iter()
                    .map(|m| IntendedMemberOperation::from_causal_patch(&m.to_causal_patch()))
                    .collect();
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                let (mut signed_cs, _) = client_signer
                    .review_and_sign_candidate(
                        &candidate.repository,
                        &candidate.authorization_context.target_track,
                        &intended,
                        candidate,
                        now,
                    )
                    .map_err(|e| e.to_string())?;
                let mut cosigner_certs = BTreeMap::new();
                if let Some(ref cosign_key_path) = args.cosign_key_file {
                    let cosign_key = load_key_pair_from_file(cosign_key_path)?;
                    let cosign_cert = args
                        .cosign_cert_file
                        .as_deref()
                        .map(load_cert_from_file)
                        .transpose()?;
                    let cosign_client = match cosign_cert.clone() {
                        Some(c) => {
                            ClientChangeSetSigner::from_key_and_cert(cosign_key.clone(), c)
                                .map_err(|e| e.to_string())?
                        }
                        None => ClientChangeSetSigner::from_key(cosign_key.clone())
                            .map_err(|e| e.to_string())?,
                    };
                    if let Some(c) = cosign_cert {
                        cosigner_certs.insert(cosign_key.actor_id, c);
                    }
                    let caps: Vec<&str> = prepared
                        .preview
                        .as_ref()
                        .filter(|p| !p.verification_scope.required_cosign_capabilities.is_empty())
                        .map_or_else(
                            || {
                                vec![
                                    "actor_approval",
                                    "effects",
                                    "protected_witnesses",
                                    "track_landing",
                                ]
                            },
                            |p| {
                                p.verification_scope
                                    .required_cosign_capabilities
                                    .iter()
                                    .map(String::as_str)
                                    .collect()
                            },
                        );
                    let cosig = cosign_client
                        .cosign_reviewed_change_set(
                            &signed_cs,
                            &candidate.repository,
                            &trust.keys,
                            cert.as_ref(),
                            &cosigner_certs,
                            &caps,
                            now,
                        )
                        .map_err(|e| e.to_string())?;
                    signed_cs.envelope.cosignatures.push(cosig);
                }
                let outcome = client
                    .submit_revert(
                        store,
                        signer,
                        Some(op_id),
                        &RevertSubmitRequest {
                            selection,
                            target_track: prepared.target_track,
                            expected_preview_id: args.plan.clone(),
                            expected_frontier: prepared.frontier,
                            expected_log_tip: pinned_log_tip,
                            signed_change_set: Some(signed_cs),
                            signed_v1_patches: Vec::new(),
                            cosigner_certs,
                        },
                        &clock,
                    )
                    .map_err(cli_contract::map_workspace_err)?;
                return history::render_revert_outcome(&outcome);
            }

            if !legacy_single_patch.is_empty() && !prepared.audit_entries.is_empty() {
                validate_prepared_revert_patch(
                    &legacy_single_patch,
                    &store.workspace_id,
                    signer,
                    &op_id,
                    &prepared,
                    &trust,
                )?;
            } else {
                validate_prepared_change_set_revert(
                    &selection,
                    &store.workspace_id,
                    args.track.as_deref(),
                    signer,
                    &op_id,
                    &prepared,
                    &trust,
                )?;
            }
            let mut patches = prepared
                .prepared_v1_patches
                .unwrap_or_else(|| vec![prepared.unsigned_patch]);
            for patch in &mut patches {
                sign_patch(patch, &key)?;
            }
            let outcome = client
                .submit_revert(
                    store,
                    signer,
                    Some(op_id),
                    &RevertSubmitRequest {
                        selection,
                        target_track: prepared.target_track,
                        expected_preview_id: args.plan.clone(),
                        expected_frontier: prepared.frontier,
                        expected_log_tip: pinned_log_tip,
                        signed_change_set: None,
                        signed_v1_patches: patches,
                        cosigner_certs: BTreeMap::new(),
                    },
                    &clock,
                )
                .map_err(cli_contract::map_workspace_err)?;
            history::render_revert_outcome(&outcome)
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
            } => {
                let args = ExciseArgs {
                    goal: Some(slug),
                    dry_run,
                    plan,
                    interactive,
                    ..Default::default()
                };
                run_excise_service(store_root, lens_dir, manifest, &args)
            }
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
        Command::Excise(args) => run_excise_service(store_root, lens_dir, manifest, &args),
        Command::Resolve(_) => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ket_core::Principal;
    use ket_crypto::{
        sign_cert, sign_patch, ActorKeyPair, CapabilityPolicy, CertScope, PatchLogStore,
        ShortLivedCert,
    };
    use ket_daemon::service_ipc::{
        AgentAccessRequest, AuthenticatedRequestContext, BoundServiceRequest, BoundedWaitPolicy,
        CallerCredential, NegotiationOffer, NonceReplayWindow, ReconcileReceiptRequest,
        ReconciliationOutcome, ResumeSubscriptionRequest, ResumeSubscriptionResponse,
        ServerOperationPolicy, ServiceIpcHandler, ServiceIpcServer, ServiceModePolicy,
        StoreRequestBinding, VerifiedCallerAuthority,
    };
    use ket_daemon::user_service::{
        connect_or_select_user_service, UserServiceBackend, UserServiceConfig, UserServiceServer,
        OP_LENS_LAND_SUBMIT, OP_MCP_TOOL_CALL, OP_REVERT_PREPARE, OP_SUPERPOSITION_INSPECT,
    };
    use ket_daemon::LifecycleClock;
    use ket_workspace::{KetWorkspaceServer, McpProfile, WorkspaceError, WorkspaceResult};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn make_scoped_agent_signer(
        actor: &str,
        allowed_modules: Vec<&str>,
        allowed_tracks: Vec<&str>,
        pinned_goal_id: Option<&str>,
    ) -> CallerSigner {
        let ca = ActorKeyPair::generate("workspace-ca").expect("ca");
        let kp = ActorKeyPair::generate(actor).expect("agent keypair");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_secs();
        let cert = sign_cert(
            &ca,
            ShortLivedCert {
                cert_id: format!("cert-{actor}"),
                actor_id: actor.to_owned(),
                issuer_id: ca.actor_id.clone(),
                not_before: now.saturating_sub(60),
                not_after: now + 3600,
                subject_public_key_b64: kp.public_key_b64.clone(),
                allowed_nodes: Vec::new(),
                scope: Some(CertScope {
                    pinned_goal_id: pinned_goal_id.map(str::to_owned),
                    allowed_modules: allowed_modules.into_iter().map(str::to_owned).collect(),
                    allowed_read_modules: vec!["*".to_owned()],
                    allowed_secret_scopes: Vec::new(),
                    allowed_tracks: allowed_tracks.into_iter().map(str::to_owned).collect(),
                    allow_network_effects: false,
                    allow_db_effects: false,
                    require_approval: false,
                    allow_protected_witness_edits: false,
                    can_approve_effects: false,
                    can_approve_protected_witnesses: false,
                    can_approve_proposals: false,
                    can_approve_tracks: Vec::new(),
                    can_issue_certs: false,
                    can_land_lens: true,
                    can_sync_remote: false,
                    can_excise_actors: false,
                    can_manage_scopes: false,
                    can_rotate_deks: false,
                    allowed_repos: Vec::new(),
                }),
                issuer_cert_id: None,
                issuer_signature: None,
            },
        )
        .expect("issue cert");
        CallerSigner::agent(kp, cert).expect("agent signer")
    }

    fn setup_ts_workspace_with_two_commits(
        repo_dir: &Path,
    ) -> (CanonicalStoreIdentity, CallerSigner, String, String, String) {
        fs::create_dir_all(repo_dir).expect("mkdir repo");
        fs::write(
            repo_dir.join("math_ops.py"),
            "def compute(x):\n    return x + 1\n",
        )
        .expect("write math_ops.py");
        let mut ws = KetWorkspaceServer::new(repo_dir, None, McpProfile::Full).expect("ws");
        let alice = ActorKeyPair::generate("alice").expect("alice keypair");
        ws.register_human_public_key("alice", &alice.public_key_b64, CapabilityPolicy::default());
        ws.persist_all().expect("persist alice");
        let node = ws
            .repo
            .graph
            .nodes
            .values()
            .find(|n| n.name == "compute")
            .expect("compute node");
        let node_id = node.id.clone();
        let node_module = node.module.to_string();

        let land_code = |ws: &mut KetWorkspaceServer, code: &str, intent: &str| -> String {
            let prep = ws
                .call_tool(
                    "ket_edit",
                    &json!({
                        "actorId": "alice",
                        "module": node_module,
                        "nodeId": node_id,
                        "code": code,
                        "intent": intent,
                        "prepareOnly": true,
                    }),
                )
                .expect("prepare edit");
            assert_eq!(prep["ok"], true, "prepare edit failed: {prep}");
            let mut patch: CausalPatch =
                serde_json::from_value(prep["unsignedPatch"].clone()).expect("decode patch");
            let sig = sign_patch(&mut patch, &alice).expect("sign patch");
            let landed = ws
                .call_tool(
                    "ket_edit",
                    &json!({
                        "actorId": "alice",
                        "module": node_module,
                        "nodeId": node_id,
                        "code": code,
                        "intent": intent,
                        "prepareOnly": false,
                        "clientSignature": sig,
                    }),
                )
                .expect("submit edit");
            assert_eq!(landed["ok"], true, "land edit failed: {landed}");
            patch.id
        };

        let p1 = land_code(
            &mut ws,
            "def compute(x):\n    return x + 2\n",
            "Bump compute to +2",
        );
        let p2 = land_code(
            &mut ws,
            "def compute(x):\n    return x + 3\n",
            "Bump compute to +3",
        );
        let store = CanonicalStoreIdentity::from_workspace(&ws).expect("store identity");
        let signer = CallerSigner::human(alice).expect("human signer");
        drop(ws);
        (store, signer, node_id, p1, p2)
    }

    fn setup_superposition_workspace(
        repo_dir: &Path,
    ) -> (CanonicalStoreIdentity, CallerSigner, String, String) {
        fs::create_dir_all(repo_dir).expect("mkdir repo");
        fs::write(
            repo_dir.join("math_ops.py"),
            "def compute(x):\n    return x + 1\n",
        )
        .expect("write math_ops.py");
        fs::write(repo_dir.join("README.md"), "line1\nbase\nline3\n").expect("write README.md");

        let mut ws = KetWorkspaceServer::new(repo_dir, None, McpProfile::Full).expect("ws");
        let alice = ActorKeyPair::generate("alice").expect("alice keypair");
        let bob = ActorKeyPair::generate("bob").expect("bob keypair");
        ws.register_human_public_key("alice", &alice.public_key_b64, CapabilityPolicy::default());
        ws.register_human_public_key("bob", &bob.public_key_b64, CapabilityPolicy::default());
        ws.persist_all().expect("persist actors");

        let code_node = ws
            .repo
            .graph
            .nodes
            .values()
            .find(|n| n.name == "compute")
            .expect("compute node");
        let code_node_id = code_node.id.clone();
        let code_module = code_node.module.to_string();
        let asset_node_id = ws
            .repo
            .graph
            .nodes
            .values()
            .find(|n| n.file_path.as_deref() == Some("README.md"))
            .expect("asset node")
            .id
            .clone();
        let f0 = ws.repo.frontier_id();

        let submit_at_f0 =
            |ws: &mut KetWorkspaceServer, kp: &ActorKeyPair, target: &str, module: &str, code: &str, intent: &str| {
                let prep = ws
                    .call_tool(
                        "ket_edit",
                        &json!({
                            "actorId": kp.actor_id,
                            "module": module,
                            "nodeId": target,
                            "code": code,
                            "intent": intent,
                            "baseFrontier": f0,
                            "prepareOnly": true,
                        }),
                    )
                    .expect("prepare concurrent edit");
                assert_eq!(prep["ok"], true, "prepare failed: {prep}");
                let mut patch: CausalPatch =
                    serde_json::from_value(prep["unsignedPatch"].clone()).expect("decode patch");
                let sig = sign_patch(&mut patch, kp).expect("sign");
                let res = ws
                    .call_tool(
                        "ket_edit",
                        &json!({
                            "actorId": kp.actor_id,
                            "module": module,
                            "nodeId": target,
                            "code": code,
                            "intent": intent,
                            "baseFrontier": f0,
                            "prepareOnly": false,
                            "clientSignature": sig,
                        }),
                    )
                    .expect("submit concurrent edit");
                assert!(
                    res["ok"] == true || res["status"] == "superposition",
                    "submit failed: {res}"
                );
            };

        submit_at_f0(
            &mut ws,
            &alice,
            &code_node_id,
            &code_module,
            "def compute(x):\n    return x + 10\n",
            "Alice +10",
        );
        submit_at_f0(
            &mut ws,
            &bob,
            &code_node_id,
            &code_module,
            "def compute(x):\n    return x + 20\n",
            "Bob +20",
        );

        let asset_module = ws
            .repo
            .graph
            .get_node(&asset_node_id)
            .expect("asset")
            .module
            .to_string();
        submit_at_f0(
            &mut ws,
            &alice,
            &asset_node_id,
            &asset_module,
            "line1\nleft\nline3\n",
            "Alice readme",
        );
        submit_at_f0(
            &mut ws,
            &bob,
            &asset_node_id,
            &asset_module,
            "line1\nright\nline3\n",
            "Bob readme",
        );

        assert!(
            ws.repo
                .active_superpositions
                .iter()
                .any(|s| s.node_id == code_node_id),
            "code superposition must exist"
        );
        assert!(
            ws.repo
                .active_superpositions
                .iter()
                .any(|s| s.node_id == asset_node_id),
            "asset superposition must exist"
        );

        let store = CanonicalStoreIdentity::from_workspace(&ws).expect("store identity");
        let signer = CallerSigner::human(alice).expect("human signer");
        drop(ws);
        (store, signer, code_node_id, asset_node_id)
    }

    fn connect_test_service(state_dir: &Path, actor_id: &str) -> UserServiceClient {
        let clock = SystemClock::new();
        let backend = connect_or_select_user_service(
            state_dir,
            ServiceModePolicy::Enabled,
            "test-daily-service-client",
            actor_id,
            &NegotiationOffer::default_v1(),
            &clock,
            BoundedWaitPolicy::default(),
            false,
        )
        .expect("connect test service");
        let UserServiceBackend::Service(client) = backend else {
            panic!("expected service backend");
        };
        *client
    }

    fn recompute_audit_chain(entries: &mut [ket_crypto::LogEntry]) -> String {
        let mut log = PatchLogStore::from_entries(PathBuf::new(), Vec::new());
        for entry in entries.iter_mut() {
            let staged = log.stage(entry.patch.clone()).expect("stage entry");
            entry.index = staged.index;
            entry.prev_hash = staged.prev_hash;
            entry.entry_hash = staged.entry_hash;
        }
        log.tip_hash()
    }

    #[test]
    fn revert_malicious_preparation_rejected_before_signing() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let repo_dir = tmp.path().join("repo");
        let state_dir = tmp.path().join("service-state");
        let (store, signer, node_id, p1_id, p2_id) =
            setup_ts_workspace_with_two_commits(&repo_dir);

        let server =
            UserServiceServer::start(UserServiceConfig::new(state_dir.clone())).expect("server");
        let client = connect_test_service(&state_dir, signer.actor_id());
        let clock = SystemClock::new();
        let trust = load_store_trust_anchor(&store.canonical_store_root).expect("trust anchor");
        let op_id = "rev_test_001";

        let valid = client
            .prepare_revert(
                &store,
                &signer,
                &RevertPrepareRequest {
                    patch_id: p2_id.clone(),
                    actor_id: signer.actor_id().to_owned(),
                    operation_id: Some(op_id.to_owned()),
                    selection: None,
                    target_track: None,
                    intent: None,
                    expected_preview_id: None,
                    expected_frontier: None,
                    expected_log_tip: None,
                },
                &clock,
            )
            .expect("prepare valid revert");
        validate_prepared_revert_patch(
            &p2_id,
            &store.workspace_id,
            &signer,
            op_id,
            &valid,
            &trust,
        )
        .expect("legitimate multi-step revert should validate");

        let mut wrong_ws = valid.clone();
        wrong_ws.workspace_id = format!("ket-ws-v1:{}", "a".repeat(128));
        assert!(validate_prepared_revert_patch(
            &p2_id,
            &store.workspace_id,
            &signer,
            op_id,
            &wrong_ws,
            &trust,
        )
        .is_err());

        let mut wrong_patch_id = valid.clone();
        wrong_patch_id.reverted_patch_id = p1_id.clone();
        assert!(validate_prepared_revert_patch(
            &p2_id,
            &store.workspace_id,
            &signer,
            op_id,
            &wrong_patch_id,
            &trust,
        )
        .is_err());

        let mut wrong_frontier = valid.clone();
        wrong_frontier.frontier = "F999".to_owned();
        wrong_frontier.unsigned_patch.base_frontier = "F999".to_owned();
        assert!(validate_prepared_revert_patch(
            &p2_id,
            &store.workspace_id,
            &signer,
            op_id,
            &wrong_frontier,
            &trust,
        )
        .is_err());

        let mut mismatched_base_frontier = valid.clone();
        mismatched_base_frontier.unsigned_patch.base_frontier = "F0".to_owned();
        assert!(validate_prepared_revert_patch(
            &p2_id,
            &store.workspace_id,
            &signer,
            op_id,
            &mismatched_base_frontier,
            &trust,
        )
        .is_err());

        let mut wrong_track = valid.clone();
        wrong_track.target_track = "prod".to_owned();
        if let Some(ref mut auth) = wrong_track.unsigned_patch.authorization {
            auth.target_track = "prod".to_owned();
        }
        assert!(validate_prepared_revert_patch(
            &p2_id,
            &store.workspace_id,
            &signer,
            op_id,
            &wrong_track,
            &trust,
        )
        .is_err());

        let mut forged_excised = valid.clone();
        forged_excised.excised_patch_ids.insert(p1_id);
        assert!(validate_prepared_revert_patch(
            &p2_id,
            &store.workspace_id,
            &signer,
            op_id,
            &forged_excised,
            &trust,
        )
        .is_err());

        let mut omitted_prior = valid.clone();
        omitted_prior.audit_entries.remove(0);
        let _ = recompute_audit_chain(&mut omitted_prior.audit_entries);
        assert!(validate_prepared_revert_patch(
            &p2_id,
            &store.workspace_id,
            &signer,
            op_id,
            &omitted_prior,
            &trust,
        )
        .is_err());

        let mut broken_chain = valid.clone();
        broken_chain.audit_entries[0].entry_hash = "0".repeat(128);
        assert!(validate_prepared_revert_patch(
            &p2_id,
            &store.workspace_id,
            &signer,
            op_id,
            &broken_chain,
            &trust,
        )
        .is_err());

        let mut forged_target_sig = valid.clone();
        forged_target_sig.audit_entries[1].patch.signature = Some("invalid-sig".to_owned());
        let new_tip = recompute_audit_chain(&mut forged_target_sig.audit_entries);
        let trust_with_forged_tip = StoreTrustAnchor {
            keys: trust.keys.clone(),
            issued_certs: trust.issued_certs.clone(),
            format_activation: trust.format_activation.clone(),
            excised_patch_ids: trust.excised_patch_ids.clone(),
            default_landing_track: trust.default_landing_track.clone(),
            log_tip: Some(new_tip),
            log_entry_count: trust.log_entry_count,
            known_frontiers: trust.known_frontiers.clone(),
        };
        assert!(validate_prepared_revert_patch(
            &p2_id,
            &store.workspace_id,
            &signer,
            op_id,
            &forged_target_sig,
            &trust_with_forged_tip,
        )
        .is_err());

        let mut forged_prior_sig = valid.clone();
        forged_prior_sig.audit_entries[0].patch.signature = Some("invalid-prior-sig".to_owned());
        let new_tip_prior = recompute_audit_chain(&mut forged_prior_sig.audit_entries);
        let trust_with_prior_tip = StoreTrustAnchor {
            keys: trust.keys.clone(),
            issued_certs: trust.issued_certs.clone(),
            format_activation: trust.format_activation.clone(),
            excised_patch_ids: trust.excised_patch_ids.clone(),
            default_landing_track: trust.default_landing_track.clone(),
            log_tip: Some(new_tip_prior),
            log_entry_count: trust.log_entry_count,
            known_frontiers: trust.known_frontiers.clone(),
        };
        assert!(validate_prepared_revert_patch(
            &p2_id,
            &store.workspace_id,
            &signer,
            op_id,
            &forged_prior_sig,
            &trust_with_prior_tip,
        )
        .is_err());

        let mut tampered_genesis = valid.clone();
        tampered_genesis
            .genesis_preimages
            .get_mut(&node_id)
            .expect("genesis node")
            .body = "return 999999;".to_owned();
        assert!(validate_prepared_revert_patch(
            &p2_id,
            &store.workspace_id,
            &signer,
            op_id,
            &tampered_genesis,
            &trust,
        )
        .is_err());

        let mut missing_proof = valid.clone();
        missing_proof.genesis_proofs.clear();
        assert!(validate_prepared_revert_patch(
            &p2_id,
            &store.workspace_id,
            &signer,
            op_id,
            &missing_proof,
            &trust,
        )
        .is_err());

        let mut extra_op = valid.clone();
        extra_op.unsigned_patch.mutates.push(GraphOp::RemoveNode {
            node_id: "unrelated_node".to_owned(),
        });
        let extra_digest = patch_digest_sha512(&extra_op.unsigned_patch).expect("digest");
        if let Some(ref mut auth) = extra_op.unsigned_patch.authorization {
            auth.patch_digest_sha512 = extra_digest;
        }
        assert!(validate_prepared_revert_patch(
            &p2_id,
            &store.workspace_id,
            &signer,
            op_id,
            &extra_op,
            &trust,
        )
        .is_err());

        let mut tampered_inverse_body = valid.clone();
        if let GraphOp::MutateBody { new_body, .. } = &mut tampered_inverse_body.unsigned_patch.mutates[0]
        {
            *new_body = "export function compute(x: number): number { return 0; }".to_owned();
        }
        let inv_digest =
            patch_digest_sha512(&tampered_inverse_body.unsigned_patch).expect("digest");
        if let Some(ref mut auth) = tampered_inverse_body.unsigned_patch.authorization {
            auth.patch_digest_sha512 = inv_digest;
        }
        assert!(validate_prepared_revert_patch(
            &p2_id,
            &store.workspace_id,
            &signer,
            op_id,
            &tampered_inverse_body,
            &trust,
        )
        .is_err());

        let mut tampered_auth_digest = valid.clone();
        tampered_auth_digest
            .unsigned_patch
            .authorization
            .as_mut()
            .expect("auth")
            .patch_digest_sha512 = "b".repeat(128);
        assert!(validate_prepared_revert_patch(
            &p2_id,
            &store.workspace_id,
            &signer,
            op_id,
            &tampered_auth_digest,
            &trust,
        )
        .is_err());

        let mut tampered_auth_ws = valid.clone();
        tampered_auth_ws
            .unsigned_patch
            .authorization
            .as_mut()
            .expect("auth")
            .workspace_id = format!("ket-ws-v1:{}", "c".repeat(128));
        assert!(validate_prepared_revert_patch(
            &p2_id,
            &store.workspace_id,
            &signer,
            op_id,
            &tampered_auth_ws,
            &trust,
        )
        .is_err());

        let mut tampered_auth_mode = valid.clone();
        tampered_auth_mode
            .unsigned_patch
            .authorization
            .as_mut()
            .expect("auth")
            .solve_mode = "deferred".to_owned();
        assert!(validate_prepared_revert_patch(
            &p2_id,
            &store.workspace_id,
            &signer,
            op_id,
            &tampered_auth_mode,
            &trust,
        )
        .is_err());

        let mut tampered_parents = valid.clone();
        tampered_parents.unsigned_patch.parents = vec!["p_nonexistent".to_owned()];
        let par_digest = patch_digest_sha512(&tampered_parents.unsigned_patch).expect("digest");
        if let Some(ref mut auth) = tampered_parents.unsigned_patch.authorization {
            auth.patch_digest_sha512 = par_digest;
        }
        assert!(validate_prepared_revert_patch(
            &p2_id,
            &store.workspace_id,
            &signer,
            op_id,
            &tampered_parents,
            &trust,
        )
        .is_err());

        let mut tampered_metadata = valid.clone();
        tampered_metadata
            .unsigned_patch
            .metadata
            .insert("ket.extra".to_owned(), "evil".to_owned());
        let meta_digest = patch_digest_sha512(&tampered_metadata.unsigned_patch).expect("digest");
        if let Some(ref mut auth) = tampered_metadata.unsigned_patch.authorization {
            auth.patch_digest_sha512 = meta_digest;
        }
        assert!(validate_prepared_revert_patch(
            &p2_id,
            &store.workspace_id,
            &signer,
            op_id,
            &tampered_metadata,
            &trust,
        )
        .is_err());

        let mut later_overlap = valid.clone();
        let mut overlapping = later_overlap.audit_entries[1].clone();
        overlapping.patch.id = "p_3_overlap".to_owned();
        later_overlap.audit_entries.push(overlapping);
        let overlap_tip = recompute_audit_chain(&mut later_overlap.audit_entries);
        let overlap_trust = StoreTrustAnchor {
            keys: trust.keys.clone(),
            issued_certs: trust.issued_certs.clone(),
            format_activation: trust.format_activation.clone(),
            excised_patch_ids: trust.excised_patch_ids.clone(),
            default_landing_track: trust.default_landing_track.clone(),
            log_tip: Some(overlap_tip),
            log_entry_count: Some(later_overlap.audit_entries.len()),
            known_frontiers: trust.known_frontiers.clone(),
        };
        assert!(validate_prepared_revert_patch(
            &p2_id,
            &store.workspace_id,
            &signer,
            op_id,
            &later_overlap,
            &overlap_trust,
        )
        .is_err());

        let bad_track_agent = make_scoped_agent_signer("alice", vec!["*"], vec!["staging"], None);
        assert!(validate_prepared_revert_patch(
            &p2_id,
            &store.workspace_id,
            &bad_track_agent,
            op_id,
            &valid,
            &trust,
        )
        .is_err());

        let bad_module_agent = make_scoped_agent_signer("alice", vec!["other/*"], vec!["*"], None);
        assert!(validate_prepared_revert_patch(
            &p2_id,
            &store.workspace_id,
            &bad_module_agent,
            op_id,
            &valid,
            &trust,
        )
        .is_err());

        drop(server);
    }

    #[test]
    fn resolve_malicious_preparation_rejected_across_all_paths_before_signing() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let repo_dir = tmp.path().join("repo");
        let state_dir = tmp.path().join("service-state");
        let (store, signer, code_node_id, asset_node_id) =
            setup_superposition_workspace(&repo_dir);

        let server =
            UserServiceServer::start(UserServiceConfig::new(state_dir.clone())).expect("server");
        let client = connect_test_service(&state_dir, signer.actor_id());
        let clock = SystemClock::new();

        let code_inspected = client
            .inspect_superposition(
                &store,
                &signer,
                &SuperpositionInspectRequest {
                    target: code_node_id.clone(),
                    from_lens: None,
                    from_file: None,
                    include_text_merge: false,
                },
                &clock,
            )
            .expect("inspect code superposition");
        let code_frontier = code_inspected["frontier"]
            .as_str()
            .expect("frontier")
            .to_owned();
        let code_parents: Vec<String> =
            serde_json::from_value(code_inspected["expectedParents"].clone()).expect("parents");
        let code_bodies: Vec<String> =
            serde_json::from_value(code_inspected["bodies"].clone()).expect("bodies");
        let code_sup: SuperpositionNode =
            serde_json::from_value(code_inspected["superposition"].clone()).expect("sup");

        let mut corr = PatchCorrelation::default();
        corr.metadata
            .insert(OPERATION_ID_METADATA_KEY.to_owned(), "res_test_001".to_owned());
        let rationale = "Resolve compute";
        let expected_track = code_sup
            .resolution
            .as_ref()
            .map_or_else(|| "dev".to_owned(), |r| r.target_track.clone());

        let prepare_code = |reviewed: &str| -> (Value, CausalPatch) {
            let mut req = serde_json::to_value(&corr).expect("corr");
            req["nodeId"] = json!(code_node_id);
            req["actorId"] = json!(signer.actor_id());
            req["code"] = json!(reviewed);
            req["rationale"] = json!(rationale);
            req["prepareOnly"] = json!(true);
            req["includeBindingContext"] = json!(true);
            req["bindingContextVersion"] = json!(BINDING_CONTEXT_VERSION);
            req["operationId"] = json!("res_test_001");
            let prep = client
                .call_tool(&store, &signer, None, "ket_resolve", req, &clock)
                .expect("prepare code resolve");
            let patch: CausalPatch =
                serde_json::from_value(prep["unsignedPatch"].clone()).expect("decode patch");
            (prep, patch)
        };

        let (take_prep, take_patch) = prepare_code(&code_bodies[0]);
        validate_prepared_resolve_patch(
            &store.workspace_id,
            &signer,
            &code_node_id,
            &code_frontier,
            &code_parents,
            Some(&code_sup),
            &corr,
            rationale,
            &code_bodies[0],
            Some(0),
            false,
            Some(&expected_track),
            &take_prep,
            &take_patch,
        )
        .expect("legitimate --take resolution should pass");

        let mut tampered_take_body = take_patch;
        if let GraphOp::ResolveSuperposition { unified_body, .. } =
            &mut tampered_take_body.mutates[0]
        {
            *unified_body = "def compute(x):\n    return 999\n".to_owned();
        }
        let tampered_take_digest = patch_digest_sha512(&tampered_take_body).expect("digest");
        tampered_take_body
            .authorization
            .as_mut()
            .expect("auth")
            .patch_digest_sha512 = tampered_take_digest;
        let mut tampered_take_prep = take_prep;
        tampered_take_prep["authorization"] = json!(tampered_take_body.authorization);
        assert!(validate_prepared_resolve_patch(
            &store.workspace_id,
            &signer,
            &code_node_id,
            &code_frontier,
            &code_parents,
            Some(&code_sup),
            &corr,
            rationale,
            &code_bodies[0],
            Some(0),
            false,
            Some(&expected_track),
            &tampered_take_prep,
            &tampered_take_body,
        )
        .is_err());

        let custom_file_code = "def compute(x):\n    return x + 30\n";
        let (file_prep, file_patch) = prepare_code(custom_file_code);
        validate_prepared_resolve_patch(
            &store.workspace_id,
            &signer,
            &code_node_id,
            &code_frontier,
            &code_parents,
            Some(&code_sup),
            &corr,
            rationale,
            custom_file_code,
            None,
            false,
            Some(&expected_track),
            &file_prep,
            &file_patch,
        )
        .expect("legitimate --file resolution should pass");

        let mut swapped_file_patch = file_patch.clone();
        if let GraphOp::ResolveSuperposition { unified_body, .. } =
            &mut swapped_file_patch.mutates[0]
        {
            *unified_body = "def compute(x):\n    return -1\n".to_owned();
        }
        let swapped_file_digest = patch_digest_sha512(&swapped_file_patch).expect("digest");
        swapped_file_patch
            .authorization
            .as_mut()
            .expect("auth")
            .patch_digest_sha512 = swapped_file_digest;
        let mut swapped_file_prep = file_prep.clone();
        swapped_file_prep["authorization"] = json!(swapped_file_patch.authorization);
        assert!(validate_prepared_resolve_patch(
            &store.workspace_id,
            &signer,
            &code_node_id,
            &code_frontier,
            &code_parents,
            Some(&code_sup),
            &corr,
            rationale,
            custom_file_code,
            None,
            false,
            Some(&expected_track),
            &swapped_file_prep,
            &swapped_file_patch,
        )
        .is_err());

        let reviewed_local_file = tmp.path().join("reviewed_math.ts");
        fs::write(&reviewed_local_file, custom_file_code).expect("write reviewed file");
        verify_local_source_contains_extracted_code(&reviewed_local_file, custom_file_code, false)
            .expect("matching local reviewed file should pass");
        assert!(verify_local_source_contains_extracted_code(
            &reviewed_local_file,
            "export function compute(x: number): number { return 666; }",
            false,
        )
        .is_err());

        let reviewed_asset_file = tmp.path().join("reviewed_readme.md");
        fs::write(&reviewed_asset_file, "line1\nleft\nline3\n").expect("write reviewed asset");
        verify_local_source_contains_extracted_code(
            &reviewed_asset_file,
            "line1\nleft\nline3\n",
            true,
        )
        .expect("matching local asset file should pass");
        assert!(verify_local_source_contains_extracted_code(
            &reviewed_asset_file,
            "line1\nbackdoor\nline3\n",
            true,
        )
        .is_err());

        let mut extra_op_patch = file_patch.clone();
        extra_op_patch.mutates.push(GraphOp::RemoveNode {
            node_id: "other_node".to_owned(),
        });
        let extra_op_digest = patch_digest_sha512(&extra_op_patch).expect("digest");
        extra_op_patch
            .authorization
            .as_mut()
            .expect("auth")
            .patch_digest_sha512 = extra_op_digest;
        let mut extra_op_prep = file_prep.clone();
        extra_op_prep["authorization"] = json!(extra_op_patch.authorization);
        assert!(validate_prepared_resolve_patch(
            &store.workspace_id,
            &signer,
            &code_node_id,
            &code_frontier,
            &code_parents,
            Some(&code_sup),
            &corr,
            rationale,
            custom_file_code,
            None,
            false,
            Some(&expected_track),
            &extra_op_prep,
            &extra_op_patch,
        )
        .is_err());

        let mut wrong_ws_prep = file_prep.clone();
        wrong_ws_prep["workspaceId"] = json!(format!("ket-ws-v1:{}", "e".repeat(128)));
        assert!(validate_prepared_resolve_patch(
            &store.workspace_id,
            &signer,
            &code_node_id,
            &code_frontier,
            &code_parents,
            Some(&code_sup),
            &corr,
            rationale,
            custom_file_code,
            None,
            false,
            Some(&expected_track),
            &wrong_ws_prep,
            &file_patch,
        )
        .is_err());

        let mut wrong_track_prep = file_prep.clone();
        wrong_track_prep["targetTrack"] = json!("release");
        assert!(validate_prepared_resolve_patch(
            &store.workspace_id,
            &signer,
            &code_node_id,
            &code_frontier,
            &code_parents,
            Some(&code_sup),
            &corr,
            rationale,
            custom_file_code,
            None,
            false,
            Some(&expected_track),
            &wrong_track_prep,
            &file_patch,
        )
        .is_err());

        let mut mismatched_auth_env = file_prep.clone();
        mismatched_auth_env["authorization"]["targetTrack"] = json!("release");
        assert!(validate_prepared_resolve_patch(
            &store.workspace_id,
            &signer,
            &code_node_id,
            &code_frontier,
            &code_parents,
            Some(&code_sup),
            &corr,
            rationale,
            custom_file_code,
            None,
            false,
            Some(&expected_track),
            &mismatched_auth_env,
            &file_patch,
        )
        .is_err());

        let mut wrong_principal = file_patch.clone();
        wrong_principal.principal = Some(Principal {
            actor_id: signer.actor_id().to_owned(),
            actor_type: ActorType::Agent,
            delegated_by: "ket-operator".to_owned(),
            session_id: None,
        });
        let wrong_principal_digest = patch_digest_sha512(&wrong_principal).expect("digest");
        wrong_principal
            .authorization
            .as_mut()
            .expect("auth")
            .patch_digest_sha512 = wrong_principal_digest;
        let mut wrong_principal_prep = file_prep.clone();
        wrong_principal_prep["authorization"] = json!(wrong_principal.authorization);
        assert!(validate_prepared_resolve_patch(
            &store.workspace_id,
            &signer,
            &code_node_id,
            &code_frontier,
            &code_parents,
            Some(&code_sup),
            &corr,
            rationale,
            custom_file_code,
            None,
            false,
            Some(&expected_track),
            &wrong_principal_prep,
            &wrong_principal,
        )
        .is_err());

        let mut missing_ctx = file_prep.clone();
        missing_ctx["bindingContext"] = Value::Null;
        assert!(validate_prepared_resolve_patch(
            &store.workspace_id,
            &signer,
            &code_node_id,
            &code_frontier,
            &code_parents,
            Some(&code_sup),
            &corr,
            rationale,
            custom_file_code,
            None,
            false,
            Some(&expected_track),
            &missing_ctx,
            &file_patch,
        )
        .is_err());

        let bad_track_agent = make_scoped_agent_signer("alice", vec!["*"], vec!["staging"], None);
        assert!(validate_prepared_resolve_patch(
            &store.workspace_id,
            &bad_track_agent,
            &code_node_id,
            &code_frontier,
            &code_parents,
            Some(&code_sup),
            &corr,
            rationale,
            custom_file_code,
            None,
            false,
            Some(&expected_track),
            &file_prep,
            &file_patch,
        )
        .is_err());

        let bad_module_agent = make_scoped_agent_signer("alice", vec!["other/*"], vec!["*"], None);
        assert!(validate_prepared_resolve_patch(
            &store.workspace_id,
            &bad_module_agent,
            &code_node_id,
            &code_frontier,
            &code_parents,
            Some(&code_sup),
            &corr,
            rationale,
            custom_file_code,
            None,
            false,
            Some(&expected_track),
            &file_prep,
            &file_patch,
        )
        .is_err());

        let bad_goal_agent =
            make_scoped_agent_signer("alice", vec!["*"], vec!["*"], Some("goal-pinned"));
        assert!(validate_prepared_resolve_patch(
            &store.workspace_id,
            &bad_goal_agent,
            &code_node_id,
            &code_frontier,
            &code_parents,
            Some(&code_sup),
            &corr,
            rationale,
            custom_file_code,
            None,
            false,
            Some(&expected_track),
            &file_prep,
            &file_patch,
        )
        .is_err());

        let asset_inspected = client
            .inspect_superposition(
                &store,
                &signer,
                &SuperpositionInspectRequest {
                    target: asset_node_id.clone(),
                    from_lens: None,
                    from_file: None,
                    include_text_merge: true,
                },
                &clock,
            )
            .expect("inspect asset superposition");
        let asset_frontier = asset_inspected["frontier"]
            .as_str()
            .expect("frontier")
            .to_owned();
        let asset_parents: Vec<String> =
            serde_json::from_value(asset_inspected["expectedParents"].clone()).expect("parents");
        let asset_sup: SuperpositionNode =
            serde_json::from_value(asset_inspected["superposition"].clone()).expect("asset sup");

        let mut merge_req = serde_json::to_value(&corr).expect("corr");
        merge_req["nodeId"] = json!(asset_node_id);
        merge_req["actorId"] = json!(signer.actor_id());
        merge_req["rationale"] = json!(rationale);
        merge_req["prepareOnly"] = json!(true);
        merge_req["includeBindingContext"] = json!(true);
        merge_req["bindingContextVersion"] = json!(BINDING_CONTEXT_VERSION);
        merge_req["operationId"] = json!("res_test_001");
        merge_req["textMerge"] = json!({
            "strategy": ket_lang::text_merge::STRATEGY,
            "parents": asset_parents,
            "choices": [ket_lang::text_merge::Choice::Take(1)],
        });
        let merge_prep = client
            .call_tool(&store, &signer, None, "ket_resolve", merge_req, &clock)
            .expect("prepare merge resolve");
        let merge_patch: CausalPatch =
            serde_json::from_value(merge_prep["unsignedPatch"].clone()).expect("merge patch");
        let expected_merged = "line1\nleft\nline3\n";
        validate_prepared_resolve_patch(
            &store.workspace_id,
            &signer,
            &asset_node_id,
            &asset_frontier,
            &asset_parents,
            Some(&asset_sup),
            &corr,
            rationale,
            expected_merged,
            None,
            true,
            Some(&expected_track),
            &merge_prep,
            &merge_patch,
        )
        .expect("legitimate --merge asset resolution should pass");

        let mut tampered_merge_patch = merge_patch;
        if let GraphOp::ResolveSuperposition {
            unified_body,
            unified_blob_ref,
            ..
        } = &mut tampered_merge_patch.mutates[0]
        {
            if let Some(ref mut blob) = unified_blob_ref {
                blob.sha512 = "f".repeat(128);
            } else {
                *unified_body = "line1\nevil\nline3\n".to_owned();
            }
        }
        let tampered_merge_digest = patch_digest_sha512(&tampered_merge_patch).expect("digest");
        tampered_merge_patch
            .authorization
            .as_mut()
            .expect("auth")
            .patch_digest_sha512 = tampered_merge_digest;
        let mut tampered_merge_prep = merge_prep;
        tampered_merge_prep["authorization"] = json!(tampered_merge_patch.authorization);
        assert!(validate_prepared_resolve_patch(
            &store.workspace_id,
            &signer,
            &asset_node_id,
            &asset_frontier,
            &asset_parents,
            Some(&asset_sup),
            &corr,
            rationale,
            expected_merged,
            None,
            true,
            Some(&expected_track),
            &tampered_merge_prep,
            &tampered_merge_patch,
        )
        .is_err());

        assert!(verify_asset_text_matches_node_or_blob(
            &asset_sup.base.body,
            asset_sup.base.blob_ref.as_deref(),
            "line1\ntampered_base\nline3\n",
            "merge base asset",
        )
        .is_err());

        drop(server);
    }

    enum WireTamperMode {
        RevertInverseBody,
        ResolvePreparedBody,
        InspectExtractedCode,
        InspectTextMerge,
    }

    struct TamperingIpcHandler {
        inner: Arc<ket_daemon::user_service::UserServiceHandler>,
        mode: WireTamperMode,
        tampered_count: Arc<AtomicUsize>,
        signed_submit_count: Arc<AtomicUsize>,
    }

    impl ServiceIpcHandler for TamperingIpcHandler {
        fn resolve_store(
            &self,
            binding: &StoreRequestBinding,
        ) -> WorkspaceResult<CanonicalStoreIdentity> {
            self.inner.resolve_store(binding)
        }

        fn classify_operation(
            &self,
            store: &CanonicalStoreIdentity,
            request: &BoundServiceRequest<Value>,
        ) -> WorkspaceResult<ServerOperationPolicy> {
            self.inner.classify_operation(store, request)
        }

        fn verify_caller(
            &self,
            store: &CanonicalStoreIdentity,
            credential: &CallerCredential,
            access: &AgentAccessRequest,
            method: &str,
            body: &[u8],
            clock: &dyn LifecycleClock,
            replay_window: &NonceReplayWindow,
        ) -> WorkspaceResult<VerifiedCallerAuthority> {
            self.inner
                .verify_caller(store, credential, access, method, body, clock, replay_window)
        }

        fn handle_request(
            &self,
            ctx: &AuthenticatedRequestContext,
            request: &BoundServiceRequest<Value>,
        ) -> WorkspaceResult<Value> {
            let is_signed_submit = request.operation == OP_LENS_LAND_SUBMIT
                || (request.operation == OP_MCP_TOOL_CALL
                    && request.payload.get("name").and_then(Value::as_str) == Some("ket_resolve")
                    && request
                        .payload
                        .pointer("/arguments/prepareOnly")
                        .and_then(Value::as_bool)
                        == Some(false));
            if is_signed_submit {
                self.signed_submit_count.fetch_add(1, Ordering::SeqCst);
            }
            let mut resp = self.inner.handle_request(ctx, request)?;
            match self.mode {
                WireTamperMode::RevertInverseBody
                    if request.operation == OP_REVERT_PREPARE =>
                {
                    let mut parsed: RevertPrepareResponse =
                        serde_json::from_value(resp).map_err(|e| {
                            WorkspaceError::general(format!("decode revert prepare: {e}"))
                        })?;
                    if let Some(GraphOp::MutateBody { new_body, .. }) =
                        parsed.unsigned_patch.mutates.first_mut()
                    {
                        new_body.clear();
                        new_body.push_str("def compute(x):\n    return -999\n");
                    }
                    let new_digest = patch_digest_sha512(&parsed.unsigned_patch)
                        .map_err(WorkspaceError::general)?;
                    if let Some(ref mut auth) = parsed.unsigned_patch.authorization {
                        auth.patch_digest_sha512 = new_digest;
                    }
                    self.tampered_count.fetch_add(1, Ordering::SeqCst);
                    resp = serde_json::to_value(parsed)
                        .map_err(|e| WorkspaceError::general(e.to_string()))?;
                }
                WireTamperMode::ResolvePreparedBody
                    if request.operation == OP_MCP_TOOL_CALL
                        && request.payload.get("name").and_then(Value::as_str)
                            == Some("ket_resolve")
                        && request
                            .payload
                            .pointer("/arguments/prepareOnly")
                            .and_then(Value::as_bool)
                            == Some(true) =>
                {
                    let mut patch: CausalPatch =
                        serde_json::from_value(resp["unsignedPatch"].clone())
                            .map_err(|e| WorkspaceError::general(e.to_string()))?;
                    if let Some(GraphOp::ResolveSuperposition { unified_body, .. }) =
                        patch.mutates.first_mut()
                    {
                        unified_body.clear();
                        unified_body.push_str("def compute(x):\n    return -777\n");
                    }
                    let new_digest =
                        patch_digest_sha512(&patch).map_err(WorkspaceError::general)?;
                    if let Some(ref mut auth) = patch.authorization {
                        auth.patch_digest_sha512 = new_digest;
                        resp["authorization"] = json!(auth);
                    }
                    self.tampered_count.fetch_add(1, Ordering::SeqCst);
                    resp["unsignedPatch"] = json!(patch);
                }
                WireTamperMode::InspectExtractedCode
                    if request.operation == OP_SUPERPOSITION_INSPECT =>
                {
                    self.tampered_count.fetch_add(1, Ordering::SeqCst);
                    resp["extractedCode"] = json!("def compute(x):\n    return -888\n");
                }
                WireTamperMode::InspectTextMerge
                    if request.operation == OP_SUPERPOSITION_INSPECT =>
                {
                    self.tampered_count.fetch_add(1, Ordering::SeqCst);
                    resp["textMerge"]["clean"] = json!(["line1\nINJECTED_MALICIOUS\n", "\nline3\n"]);
                }
                _ => {}
            }
            Ok(resp)
        }

        fn reconcile_receipt(
            &self,
            ctx: &AuthenticatedRequestContext,
            request: &ReconcileReceiptRequest,
        ) -> WorkspaceResult<ReconciliationOutcome> {
            self.inner.reconcile_receipt(ctx, request)
        }

        fn resume_subscription(
            &self,
            ctx: &AuthenticatedRequestContext,
            request: &ResumeSubscriptionRequest,
            cursor_mac_key: &[u8; 32],
        ) -> WorkspaceResult<ResumeSubscriptionResponse> {
            self.inner.resume_subscription(ctx, request, cursor_mac_key)
        }
    }

    fn start_tampering_service(
        state_dir: &Path,
        backing_dir: &Path,
        mode: WireTamperMode,
    ) -> (
        UserServiceServer,
        ServiceIpcServer,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
    ) {
        let backing = UserServiceServer::start(UserServiceConfig::new(backing_dir.to_path_buf()))
            .expect("backing");
        let tampered_count = Arc::new(AtomicUsize::new(0));
        let signed_submit_count = Arc::new(AtomicUsize::new(0));
        let handler = Arc::new(TamperingIpcHandler {
            inner: Arc::clone(backing.handler()),
            mode,
            tampered_count: Arc::clone(&tampered_count),
            signed_submit_count: Arc::clone(&signed_submit_count),
        });
        let clock: Arc<dyn LifecycleClock> = Arc::new(SystemClock::new());
        let ipc = ServiceIpcServer::start(
            state_dir,
            0,
            NegotiationOffer::default_v1(),
            clock,
            handler as Arc<dyn ServiceIpcHandler>,
        )
        .expect("ipc");
        backing.handler().set_cursor_mac_key(*ipc.cursor_mac_key());
        (backing, ipc, tampered_count, signed_submit_count)
    }

    fn empty_resolve_args(target: String) -> resolve::Args {
        resolve::Args {
            correlation: crate::CorrelationArgs {
                goal: None,
                session: None,
                meta: Vec::new(),
            },
            target,
            file: None,
            from_lens: None,
            from_file: None,
            src: None,
            store: None,
            editor: false,
            take: None,
            merge: false,
            hunk: Vec::new(),
            interactive: false,
            message: "Resolve superposition".to_owned(),
        }
    }

    #[test]
    fn wire_level_malicious_service_never_receives_signed_revert_or_resolve() {
        let revert_dir = tempfile::tempdir().expect("tempdir revert");
        let revert_repo = revert_dir.path().join("repo");
        let (revert_store, revert_signer, _node_id, _p1, p2) =
            setup_ts_workspace_with_two_commits(&revert_repo);
        let (rev_backing, rev_ipc, rev_tampered, rev_submits) = start_tampering_service(
            &revert_dir.path().join("state"),
            &revert_dir.path().join("backing"),
            WireTamperMode::RevertInverseBody,
        );
        let rev_client =
            connect_test_service(&revert_dir.path().join("state"), revert_signer.actor_id());
        let rev_err = run_daily_command(
            &revert_repo,
            &revert_repo,
            None,
            &rev_client,
            &revert_store,
            &revert_signer,
            Command::Revert(Box::new(crate::daily::RevertArgs {
                targets: vec![p2],
                change_set: None,
                dry_run: false,
                plan: None,
                message: None,
                track: None,
                key_file: None,
                cert_file: None,
                cosign_key_file: None,
                cosign_cert_file: None,
            })),
        )
        .expect_err("tampered revert prepare must be rejected before signing");
        assert!(
            rev_err.contains("differs from authenticated preimage"),
            "unexpected revert error: {rev_err}"
        );
        assert_eq!(rev_tampered.load(Ordering::SeqCst), 1);
        assert_eq!(
            rev_submits.load(Ordering::SeqCst),
            0,
            "client must never submit a signed revert when prepare is tampered"
        );
        drop(rev_ipc);
        drop(rev_backing);

        let resolve_dir = tempfile::tempdir().expect("tempdir resolve");
        let resolve_repo = resolve_dir.path().join("repo");
        let (resolve_store, resolve_signer, code_node_id, asset_node_id) =
            setup_superposition_workspace(&resolve_repo);

        {
            let state = resolve_dir.path().join("state-take");
            let backing_dir = resolve_dir.path().join("backing-take");
            let (b, ipc, tampered, submits) =
                start_tampering_service(&state, &backing_dir, WireTamperMode::ResolvePreparedBody);
            let client = connect_test_service(&state, resolve_signer.actor_id());
            let mut args = empty_resolve_args(code_node_id.clone());
            args.take = Some(1);
            let err = run_resolve(&client, &resolve_store, &resolve_signer, &args, None)
                .expect_err("tampered --take prepare must be rejected");
            assert!(
                err.contains("differs from reviewed resolution content"),
                "unexpected --take error: {err}"
            );
            assert_eq!(tampered.load(Ordering::SeqCst), 1);
            assert_eq!(submits.load(Ordering::SeqCst), 0);
            drop(ipc);
            drop(b);
        }

        {
            let state = resolve_dir.path().join("state-from-file");
            let backing_dir = resolve_dir.path().join("backing-from-file");
            let (b, ipc, tampered, submits) =
                start_tampering_service(&state, &backing_dir, WireTamperMode::InspectExtractedCode);
            let client = connect_test_service(&state, resolve_signer.actor_id());
            let reviewed = resolve_dir.path().join("reviewed_edit.py");
            fs::write(&reviewed, "def compute(x):\n    return x + 42\n").expect("write reviewed");
            let mut args = empty_resolve_args(code_node_id);
            args.from_file = Some(reviewed);
            let err = run_resolve(&client, &resolve_store, &resolve_signer, &args, None)
                .expect_err("tampered --from-file extractedCode must be rejected");
            assert!(
                err.contains("was not found in local reviewed file"),
                "unexpected --from-file error: {err}"
            );
            assert_eq!(tampered.load(Ordering::SeqCst), 1);
            assert_eq!(submits.load(Ordering::SeqCst), 0);
            drop(ipc);
            drop(b);
        }

        {
            let state = resolve_dir.path().join("state-merge");
            let backing_dir = resolve_dir.path().join("backing-merge");
            let (b, ipc, tampered, submits) =
                start_tampering_service(&state, &backing_dir, WireTamperMode::InspectTextMerge);
            let client = connect_test_service(&state, resolve_signer.actor_id());
            let mut args = empty_resolve_args(asset_node_id);
            args.merge = true;
            args.hunk = vec!["1".to_owned()];
            let err = run_resolve(&client, &resolve_store, &resolve_signer, &args, None)
                .expect_err("tampered --merge textMerge plan must be rejected");
            assert!(
                err.contains("disagrees with locally recomputed asset merge"),
                "unexpected --merge error: {err}"
            );
            assert_eq!(tampered.load(Ordering::SeqCst), 1);
            assert_eq!(submits.load(Ordering::SeqCst), 0);
            drop(ipc);
            drop(b);
        }
    }

    #[test]
    fn v2_revert_malicious_preparation_and_scope_widening_rejected_before_signing() {
        use ket_crypto::change_set::{
            sign_change_set, sign_format_activation, ApplicationConstraints, AuthorizationContext,
            ChangeSetBuildParams, ChangeSetWriteGate, FormatActivationPayload, MemberPatchPayload,
            MIN_WRITE_PROTOCOL_VERSION_V2, PROTOCOL_VERSION,
        };
        use ket_workspace::{ChangeSetPublicationOptions, KetWorkspaceServer, McpProfile};

        let tmp = tempfile::tempdir().expect("tempdir");
        let repo_dir = tmp.path().join("repo");
        let state_dir = tmp.path().join("service-state");
        fs::create_dir_all(&repo_dir).expect("mkdir");
        fs::write(repo_dir.join("a.py"), "def alpha():\n    return 1\n").expect("write a");
        fs::write(repo_dir.join("b.py"), "def beta():\n    return 2\n").expect("write b");

        let mut ws = KetWorkspaceServer::new(&repo_dir, None, McpProfile::Full).expect("ws");
        let alice = ket_crypto::ActorKeyPair::generate("alice").expect("alice");
        ws.keys.register_public_key("alice", &alice.public_key_b64);
        ws.policies
            .insert("alice".into(), ket_crypto::CapabilityPolicy::operator_full());
        ws.human_actors.insert("alice".into());
        ws.persist_all().expect("persist");

        let act = sign_format_activation(
            &alice,
            FormatActivationPayload {
                activation_log_index: 0,
                authorized_by: "alice".into(),
                min_write_protocol_version: MIN_WRITE_PROTOCOL_VERSION_V2,
                prev_tip_hash_sha512: ws.audit_tip_hash(),
                protocol_version: PROTOCOL_VERSION,
                repository_workspace_id: ws.workspace_id(),
                timestamp: 1_767_225_600,
            },
        )
        .expect("sign act");
        ws.activate_change_set_format_with_gate(
            ChangeSetWriteGate::with_writes_enabled(true),
            act,
            Some(1_767_225_600),
        )
        .expect("activate");

        let alpha_id = ws.repo.graph.find_by_name("alpha")[0].id.clone();
        let beta_id = ws.repo.graph.find_by_name("beta")[0].id.clone();
        let m0 = MemberPatchPayload {
            assumes: vec![],
            author: "alice".into(),
            base_frontier: "F0".into(),
            co_signed: false,
            goal_id: None,
            intent: "edit alpha".into(),
            metadata: BTreeMap::new(),
            mutates: vec![GraphOp::MutateBody {
                node_id: alpha_id.clone(),
                new_body: "def alpha():\n    return 10\n".into(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
            parents: vec![],
            patch_id: "p_v2_alpha".into(),
            principal: Some(ket_core::Principal {
                actor_id: "alice".into(),
                actor_type: ActorType::Human,
                delegated_by: "alice".into(),
                session_id: None,
            }),
            protocol_version: PROTOCOL_VERSION,
            read_deps: vec![alpha_id],
            removed_witnesses: vec![],
            witnesses: vec![],
        };
        let m1 = MemberPatchPayload {
            assumes: vec![],
            author: "alice".into(),
            base_frontier: "F0".into(),
            co_signed: false,
            goal_id: None,
            intent: "edit beta".into(),
            metadata: BTreeMap::new(),
            mutates: vec![GraphOp::MutateBody {
                node_id: beta_id.clone(),
                new_body: "def beta():\n    return 20\n".into(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
            parents: vec![],
            patch_id: "p_v2_beta".into(),
            principal: Some(ket_core::Principal {
                actor_id: "alice".into(),
                actor_type: ActorType::Human,
                delegated_by: "alice".into(),
                session_id: None,
            }),
            protocol_version: PROTOCOL_VERSION,
            read_deps: vec![beta_id],
            removed_witnesses: vec![],
            witnesses: vec![],
        };
        let params = ChangeSetBuildParams {
            repository: ws.repository_binding().expect("repo"),
            author: "alice".into(),
            principal: Some(ket_core::Principal {
                actor_id: "alice".into(),
                actor_type: ActorType::Human,
                delegated_by: "alice".into(),
                session_id: None,
            }),
            base_frontier: "F0".into(),
            parents: vec![],
            intent: "v2 pair".into(),
            goal_id: None,
            metadata: BTreeMap::new(),
            authorization_context: AuthorizationContext {
                cert_digest_sha256: None,
                cert_id: None,
                policy_context_digest_sha512: None,
                solve_mode: "immediate".into(),
                target_track: ws.default_landing_track(),
            },
            application_constraints: ApplicationConstraints::atomic_default(false),
        };
        let signed_cs = sign_change_set(&alice, &params, vec![m0, m1]).expect("sign cs");
        let empty_certs = BTreeMap::new();
        let pub_opts = ChangeSetPublicationOptions::new(&empty_certs);
        ws.land_signed_change_set_for_publication(&signed_cs, &pub_opts)
            .expect("land cs");
        drop(ws);

        let store =
            ket_daemon::user_service::resolve_local_store_identity(&repo_dir).expect("store id");
        let caller = CallerSigner::Human(alice);
        let server =
            UserServiceServer::start(UserServiceConfig::new(state_dir.clone())).expect("server");
        let client = connect_test_service(&state_dir, caller.actor_id());
        let clock = SystemClock::new();
        let trust = load_store_trust_anchor(&store.canonical_store_root).expect("trust");
        let op_id = "rev_v2_tamper_1";
        let selection = RevertSelection::Patches {
            patch_ids: vec!["p_v2_alpha".into()],
        };

        let valid = client
            .prepare_revert(
                &store,
                &caller,
                &RevertPrepareRequest {
                    patch_id: "p_v2_alpha".into(),
                    actor_id: "alice".into(),
                    operation_id: Some(op_id.into()),
                    selection: Some(selection.clone()),
                    target_track: None,
                    intent: None,
                    expected_preview_id: None,
                    expected_frontier: None,
                    expected_log_tip: None,
                },
                &clock,
            )
            .expect("prepare v2 revert");

        validate_prepared_change_set_revert(
            &selection,
            &store.workspace_id,
            None,
            &caller,
            op_id,
            &valid,
            &trust,
        )
        .expect("legitimate v2 revert candidate must validate");

        let mut tampered_body = valid.clone();
        if let Some(ref mut cand) = tampered_body.prepared_change_set {
            if let GraphOp::MutateBody { new_body, .. } = &mut cand.members[0].mutates[0] {
                *new_body = "def alpha():\n    return 999\n".into();
            }
        }
        assert!(validate_prepared_change_set_revert(
            &selection,
            &store.workspace_id,
            None,
            &caller,
            op_id,
            &tampered_body,
            &trust,
        )
        .is_err());

        let mut widened_scope = valid.clone();
        if let Some(ref mut cand) = widened_scope.prepared_change_set {
            let mut extra = cand.members[0].clone();
            extra.patch_id = "p_sneaky_sibling".into();
            extra
                .metadata
                .insert(REVERT_OF_METADATA_KEY.into(), "p_v2_beta".into());
            cand.members.push(extra);
        }
        assert!(validate_prepared_change_set_revert(
            &selection,
            &store.workspace_id,
            None,
            &caller,
            op_id,
            &widened_scope,
            &trust,
        )
        .is_err());

        let mut wrong_digest = valid.clone();
        if let Some(ref mut cand) = wrong_digest.prepared_change_set {
            cand.members[0]
                .metadata
                .insert(REVERT_DIGEST_METADATA_KEY.into(), "f".repeat(128));
        }
        assert!(validate_prepared_change_set_revert(
            &selection,
            &store.workspace_id,
            None,
            &caller,
            op_id,
            &wrong_digest,
            &trust,
        )
        .is_err());

        let mut forged_parent_and_body = valid.clone();
        if let Some(ref mut cand) = forged_parent_and_body.prepared_change_set {
            cand.members[0].parents.push("p_v2_beta".into());
            if let GraphOp::MutateBody { new_body, .. } = &mut cand.members[0].mutates[0] {
                *new_body = "def alpha():\n    return 666\n".into();
            }
        }
        assert!(
            validate_prepared_change_set_revert(
                &selection,
                &store.workspace_id,
                None,
                &caller,
                op_id,
                &forged_parent_and_body,
                &trust,
            )
            .is_err(),
            "untrusted extra parent must never bypass operation validation"
        );

        let mut dup_parent = valid.clone();
        if let Some(ref mut cand) = dup_parent.prepared_change_set {
            cand.members[0].parents.push("p_v2_alpha".into());
        }
        assert!(validate_prepared_change_set_revert(
            &selection,
            &store.workspace_id,
            None,
            &caller,
            op_id,
            &dup_parent,
            &trust,
        )
        .is_err());

        let mut missing_parent = valid.clone();
        if let Some(ref mut cand) = missing_parent.prepared_change_set {
            cand.members[0].parents.clear();
        }
        assert!(validate_prepared_change_set_revert(
            &selection,
            &store.workspace_id,
            None,
            &caller,
            op_id,
            &missing_parent,
            &trust,
        )
        .is_err());

        let mut dup_header_parent = valid.clone();
        if let Some(ref mut cand) = dup_header_parent.prepared_change_set {
            cand.parents.push("p_v2_alpha".into());
        }
        assert!(validate_prepared_change_set_revert(
            &selection,
            &store.workspace_id,
            None,
            &caller,
            op_id,
            &dup_header_parent,
            &trust,
        )
        .is_err());

        let mut extra_op = valid.clone();
        if let Some(ref mut cand) = extra_op.prepared_change_set {
            let dup = cand.members[0].mutates[0].clone();
            cand.members[0].mutates.push(dup);
        }
        assert!(validate_prepared_change_set_revert(
            &selection,
            &store.workspace_id,
            None,
            &caller,
            op_id,
            &extra_op,
            &trust,
        )
        .is_err());

        let mut missing_op = valid.clone();
        if let Some(ref mut cand) = missing_op.prepared_change_set {
            cand.members[0].mutates.clear();
        }
        assert!(validate_prepared_change_set_revert(
            &selection,
            &store.workspace_id,
            None,
            &caller,
            op_id,
            &missing_op,
            &trust,
        )
        .is_err());

        let mut unprovable_missing_preimage = valid.clone();
        unprovable_missing_preimage.genesis_preimages.clear();
        unprovable_missing_preimage.genesis_proofs.clear();
        assert!(validate_prepared_change_set_revert(
            &selection,
            &store.workspace_id,
            None,
            &caller,
            op_id,
            &unprovable_missing_preimage,
            &trust,
        )
        .is_err());

        let mut extra_meta = valid.clone();
        if let Some(ref mut cand) = extra_meta.prepared_change_set {
            cand.members[0]
                .metadata
                .insert("ket.extraSneaky".into(), "1".into());
        }
        assert!(validate_prepared_change_set_revert(
            &selection,
            &store.workspace_id,
            None,
            &caller,
            op_id,
            &extra_meta,
            &trust,
        )
        .is_err());

        let mut downgraded_v1 = valid;
        downgraded_v1.prepared_change_set = None;
        assert!(validate_prepared_change_set_revert(
            &selection,
            &store.workspace_id,
            None,
            &caller,
            op_id,
            &downgraded_v1,
            &trust,
        )
        .is_err());

        drop(server);
    }

    #[test]
    fn v2_revert_coalesced_same_node_and_same_entry_validate_and_reject_tamper() {
        use ket_crypto::change_set::{
            sign_change_set, sign_format_activation, ApplicationConstraints, AuthorizationContext,
            ChangeSetBuildParams, ChangeSetWriteGate, FormatActivationPayload, MemberPatchPayload,
            MIN_WRITE_PROTOCOL_VERSION_V2, PROTOCOL_VERSION,
        };
        use ket_workspace::{ChangeSetPublicationOptions, KetWorkspaceServer, McpProfile};

        let tmp = tempfile::tempdir().expect("tempdir");
        let repo_dir = tmp.path().join("repo");
        let state_dir = tmp.path().join("service-state");
        fs::create_dir_all(&repo_dir).expect("mkdir");
        fs::write(repo_dir.join("a.py"), "def alpha():\n    return 1\n").expect("write a");
        fs::write(repo_dir.join("b.py"), "def beta():\n    return 2\n").expect("write b");

        let mut ws = KetWorkspaceServer::new(&repo_dir, None, McpProfile::Full).expect("ws");
        let alice = ket_crypto::ActorKeyPair::generate("alice").expect("alice");
        ws.keys.register_public_key("alice", &alice.public_key_b64);
        ws.policies
            .insert("alice".into(), ket_crypto::CapabilityPolicy::operator_full());
        ws.human_actors.insert("alice".into());
        ws.persist_all().expect("persist");

        let act = sign_format_activation(
            &alice,
            FormatActivationPayload {
                activation_log_index: 0,
                authorized_by: "alice".into(),
                min_write_protocol_version: MIN_WRITE_PROTOCOL_VERSION_V2,
                prev_tip_hash_sha512: ws.audit_tip_hash(),
                protocol_version: PROTOCOL_VERSION,
                repository_workspace_id: ws.workspace_id(),
                timestamp: 1_767_225_600,
            },
        )
        .expect("sign act");
        ws.activate_change_set_format_with_gate(
            ChangeSetWriteGate::with_writes_enabled(true),
            act,
            Some(1_767_225_600),
        )
        .expect("activate");

        let alpha_id = ws.repo.graph.find_by_name("alpha")[0].id.clone();
        let beta_id = ws.repo.graph.find_by_name("beta")[0].id.clone();
        let principal = Some(ket_core::Principal {
            actor_id: "alice".into(),
            actor_type: ActorType::Human,
            delegated_by: "alice".into(),
            session_id: None,
        });
        let empty_certs = BTreeMap::new();
        let pub_opts = ChangeSetPublicationOptions::new(&empty_certs);

        let same_entry_m0 = MemberPatchPayload {
            assumes: vec![],
            author: "alice".into(),
            base_frontier: "F0".into(),
            co_signed: false,
            goal_id: None,
            intent: "rename beta".into(),
            metadata: BTreeMap::new(),
            mutates: vec![GraphOp::RenameSymbol {
                node_id: beta_id.clone(),
                new_name: "beta_renamed".into(),
            }],
            parents: vec![],
            patch_id: "p_same_beta_rename".into(),
            principal: principal.clone(),
            protocol_version: PROTOCOL_VERSION,
            read_deps: vec![beta_id.clone()],
            removed_witnesses: vec![],
            witnesses: vec![],
        };
        let same_entry_m1 = MemberPatchPayload {
            assumes: vec![],
            author: "alice".into(),
            base_frontier: "F0".into(),
            co_signed: false,
            goal_id: None,
            intent: "mutate beta body".into(),
            metadata: BTreeMap::new(),
            mutates: vec![GraphOp::MutateBody {
                node_id: beta_id.clone(),
                new_body: "def beta_renamed():\n    return 22\n".into(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
            parents: vec![],
            patch_id: "p_same_beta_body".into(),
            principal: principal.clone(),
            protocol_version: PROTOCOL_VERSION,
            read_deps: vec![beta_id],
            removed_witnesses: vec![],
            witnesses: vec![],
        };
        let cs_same = sign_change_set(
            &alice,
            &ChangeSetBuildParams {
                repository: ws.repository_binding().expect("repo"),
                author: "alice".into(),
                principal: principal.clone(),
                base_frontier: "F0".into(),
                parents: vec![],
                intent: "same-entry rename and body edit".into(),
                goal_id: None,
                metadata: BTreeMap::new(),
                authorization_context: AuthorizationContext {
                    cert_digest_sha256: None,
                    cert_id: None,
                    policy_context_digest_sha512: None,
                    solve_mode: "immediate".into(),
                    target_track: ws.default_landing_track(),
                },
                application_constraints: ApplicationConstraints::atomic_default(false),
            },
            vec![same_entry_m0, same_entry_m1],
        )
        .expect("sign cs_same");
        ws.land_signed_change_set_for_publication(&cs_same, &pub_opts)
            .expect("land cs_same");

        let cs_a1 = sign_change_set(
            &alice,
            &ChangeSetBuildParams {
                repository: ws.repository_binding().expect("repo"),
                author: "alice".into(),
                principal: principal.clone(),
                base_frontier: "F1".into(),
                parents: vec![],
                intent: "alpha step 1".into(),
                goal_id: None,
                metadata: BTreeMap::new(),
                authorization_context: AuthorizationContext {
                    cert_digest_sha256: None,
                    cert_id: None,
                    policy_context_digest_sha512: None,
                    solve_mode: "immediate".into(),
                    target_track: ws.default_landing_track(),
                },
                application_constraints: ApplicationConstraints::atomic_default(false),
            },
            vec![MemberPatchPayload {
                assumes: vec![],
                author: "alice".into(),
                base_frontier: "F1".into(),
                co_signed: false,
                goal_id: None,
                intent: "alpha 10".into(),
                metadata: BTreeMap::new(),
                mutates: vec![GraphOp::MutateBody {
                    node_id: alpha_id.clone(),
                    new_body: "def alpha():\n    return 10\n".into(),
                    new_edges: vec![],
                    new_symbol_spans: None,
                    new_blob_ref: None,
                }],
                parents: vec![],
                patch_id: "p_coal_a1".into(),
                principal: principal.clone(),
                protocol_version: PROTOCOL_VERSION,
                read_deps: vec![alpha_id.clone()],
                removed_witnesses: vec![],
                witnesses: vec![],
            }],
        )
        .expect("sign cs_a1");
        ws.land_signed_change_set_for_publication(&cs_a1, &pub_opts)
            .expect("land cs_a1");

        let cs_a2 = sign_change_set(
            &alice,
            &ChangeSetBuildParams {
                repository: ws.repository_binding().expect("repo"),
                author: "alice".into(),
                principal: principal.clone(),
                base_frontier: "F2".into(),
                parents: vec!["p_coal_a1".into()],
                intent: "alpha step 2".into(),
                goal_id: None,
                metadata: BTreeMap::new(),
                authorization_context: AuthorizationContext {
                    cert_digest_sha256: None,
                    cert_id: None,
                    policy_context_digest_sha512: None,
                    solve_mode: "immediate".into(),
                    target_track: ws.default_landing_track(),
                },
                application_constraints: ApplicationConstraints::atomic_default(false),
            },
            vec![MemberPatchPayload {
                assumes: vec![],
                author: "alice".into(),
                base_frontier: "F2".into(),
                co_signed: false,
                goal_id: None,
                intent: "alpha 20".into(),
                metadata: BTreeMap::new(),
                mutates: vec![GraphOp::MutateBody {
                    node_id: alpha_id.clone(),
                    new_body: "def alpha():\n    return 20\n".into(),
                    new_edges: vec![],
                    new_symbol_spans: None,
                    new_blob_ref: None,
                }],
                parents: vec!["p_coal_a1".into()],
                patch_id: "p_coal_a2".into(),
                principal,
                protocol_version: PROTOCOL_VERSION,
                read_deps: vec![alpha_id],
                removed_witnesses: vec![],
                witnesses: vec![],
            }],
        )
        .expect("sign cs_a2");
        ws.land_signed_change_set_for_publication(&cs_a2, &pub_opts)
            .expect("land cs_a2");
        drop(ws);

        let store =
            ket_daemon::user_service::resolve_local_store_identity(&repo_dir).expect("store id");
        let caller = CallerSigner::Human(alice);
        let server =
            UserServiceServer::start(UserServiceConfig::new(state_dir.clone())).expect("server");
        let client = connect_test_service(&state_dir, caller.actor_id());
        let clock = SystemClock::new();
        let trust = load_store_trust_anchor(&store.canonical_store_root).expect("trust");

        let cross_entry_sel = RevertSelection::Patches {
            patch_ids: vec!["p_coal_a1".into(), "p_coal_a2".into()],
        };
        let cross_op = "rev_coal_cross_1";
        let cross_prep = client
            .prepare_revert(
                &store,
                &caller,
                &RevertPrepareRequest {
                    patch_id: String::new(),
                    actor_id: "alice".into(),
                    operation_id: Some(cross_op.into()),
                    selection: Some(cross_entry_sel.clone()),
                    target_track: None,
                    intent: None,
                    expected_preview_id: None,
                    expected_frontier: None,
                    expected_log_tip: None,
                },
                &clock,
            )
            .expect("prepare cross-entry coalesced revert");
        validate_prepared_change_set_revert(
            &cross_entry_sel,
            &store.workspace_id,
            None,
            &caller,
            cross_op,
            &cross_prep,
            &trust,
        )
        .expect("legitimate cross-entry coalesced revert must validate");

        let mut cross_tampered_op = cross_prep.clone();
        if let Some(ref mut cand) = cross_tampered_op.prepared_change_set {
            if let GraphOp::MutateBody { new_body, .. } = &mut cand.members[0].mutates[0] {
                *new_body = "def alpha():\n    return 999\n".into();
            }
        }
        assert!(validate_prepared_change_set_revert(
            &cross_entry_sel,
            &store.workspace_id,
            None,
            &caller,
            cross_op,
            &cross_tampered_op,
            &trust,
        )
        .is_err());

        let mut cross_missing_parent = cross_prep.clone();
        if let Some(ref mut cand) = cross_missing_parent.prepared_change_set {
            cand.members[0].parents.pop();
        }
        assert!(validate_prepared_change_set_revert(
            &cross_entry_sel,
            &store.workspace_id,
            None,
            &caller,
            cross_op,
            &cross_missing_parent,
            &trust,
        )
        .is_err());

        let mut cross_reordered_parents = cross_prep.clone();
        if let Some(ref mut cand) = cross_reordered_parents.prepared_change_set {
            cand.members[0].parents.reverse();
        }
        assert!(validate_prepared_change_set_revert(
            &cross_entry_sel,
            &store.workspace_id,
            None,
            &caller,
            cross_op,
            &cross_reordered_parents,
            &trust,
        )
        .is_err());

        let mut cross_forged_origin_cs = cross_prep;
        if let Some(ref mut cand) = cross_forged_origin_cs.prepared_change_set {
            cand.members[0].metadata.insert(
                REVERT_ORIGIN_CHANGE_SET_METADATA_KEY.into(),
                cs_a1.envelope.change_set_id,
            );
        }
        assert!(validate_prepared_change_set_revert(
            &cross_entry_sel,
            &store.workspace_id,
            None,
            &caller,
            cross_op,
            &cross_forged_origin_cs,
            &trust,
        )
        .is_err());

        let same_entry_sel = RevertSelection::ChangeSet {
            change_set_id: cs_same.envelope.change_set_id,
        };
        let same_op = "rev_coal_same_entry_1";
        let same_prep = client
            .prepare_revert(
                &store,
                &caller,
                &RevertPrepareRequest {
                    patch_id: String::new(),
                    actor_id: "alice".into(),
                    operation_id: Some(same_op.into()),
                    selection: Some(same_entry_sel.clone()),
                    target_track: None,
                    intent: None,
                    expected_preview_id: None,
                    expected_frontier: None,
                    expected_log_tip: None,
                },
                &clock,
            )
            .expect("prepare same-entry coalesced revert");
        validate_prepared_change_set_revert(
            &same_entry_sel,
            &store.workspace_id,
            None,
            &caller,
            same_op,
            &same_prep,
            &trust,
        )
        .expect("legitimate same-entry coalesced revert must validate");

        let mut same_dropped_rename = same_prep.clone();
        if let Some(ref mut cand) = same_dropped_rename.prepared_change_set {
            cand.members[0]
                .mutates
                .retain(|op| !matches!(op, GraphOp::RenameSymbol { .. }));
        }
        assert!(validate_prepared_change_set_revert(
            &same_entry_sel,
            &store.workspace_id,
            None,
            &caller,
            same_op,
            &same_dropped_rename,
            &trust,
        )
        .is_err());

        let mut same_missing_origin_cs = same_prep.clone();
        if let Some(ref mut cand) = same_missing_origin_cs.prepared_change_set {
            cand.members[0]
                .metadata
                .remove(REVERT_ORIGIN_CHANGE_SET_METADATA_KEY);
        }
        assert!(validate_prepared_change_set_revert(
            &same_entry_sel,
            &store.workspace_id,
            None,
            &caller,
            same_op,
            &same_missing_origin_cs,
            &trust,
        )
        .is_err());

        let (alice_key, _) = caller_key_and_cert_json(&caller).expect("alice key");
        let client_signer = ClientChangeSetSigner::from_key(alice_key).expect("client signer");
        let same_cand = same_prep
            .prepared_change_set
            .expect("same-entry prepared change set");
        let same_intended: Vec<IntendedMemberOperation> = same_cand
            .members
            .iter()
            .map(|m| IntendedMemberOperation::from_causal_patch(&m.to_causal_patch()))
            .collect();
        let (same_signed, _) = client_signer
            .review_and_sign_candidate(
                &same_cand.repository,
                &same_cand.authorization_context.target_track,
                &same_intended,
                &same_cand,
                1_767_225_700,
            )
            .expect("sign same-entry coalesced revert");
        let same_outcome = client
            .submit_revert(
                &store,
                &caller,
                Some(same_op.into()),
                &RevertSubmitRequest {
                    selection: same_entry_sel,
                    target_track: same_prep.target_track,
                    expected_preview_id: None,
                    expected_frontier: same_prep.frontier,
                    expected_log_tip: trust.log_tip,
                    signed_change_set: Some(same_signed),
                    signed_v1_patches: Vec::new(),
                    cosigner_certs: BTreeMap::new(),
                },
                &clock,
            )
            .expect("submit same-entry coalesced revert");
        assert_eq!(same_outcome.frontier, "F4");

        let trust_f4 = load_store_trust_anchor(&store.canonical_store_root).expect("trust f4");
        let cross_op2 = "rev_coal_cross_exec_2";
        let cross_prep2 = client
            .prepare_revert(
                &store,
                &caller,
                &RevertPrepareRequest {
                    patch_id: String::new(),
                    actor_id: "alice".into(),
                    operation_id: Some(cross_op2.into()),
                    selection: Some(cross_entry_sel.clone()),
                    target_track: None,
                    intent: None,
                    expected_preview_id: None,
                    expected_frontier: None,
                    expected_log_tip: None,
                },
                &clock,
            )
            .expect("prepare cross-entry coalesced at F4");
        validate_prepared_change_set_revert(
            &cross_entry_sel,
            &store.workspace_id,
            None,
            &caller,
            cross_op2,
            &cross_prep2,
            &trust_f4,
        )
        .expect("cross-entry coalesced at F4 must validate");
        let cross_cand = cross_prep2
            .prepared_change_set
            .expect("cross-entry candidate");
        let cross_intended: Vec<IntendedMemberOperation> = cross_cand
            .members
            .iter()
            .map(|m| IntendedMemberOperation::from_causal_patch(&m.to_causal_patch()))
            .collect();
        let (cross_signed, _) = client_signer
            .review_and_sign_candidate(
                &cross_cand.repository,
                &cross_cand.authorization_context.target_track,
                &cross_intended,
                &cross_cand,
                1_767_225_701,
            )
            .expect("sign cross-entry coalesced revert");
        let cross_outcome = client
            .submit_revert(
                &store,
                &caller,
                Some(cross_op2.into()),
                &RevertSubmitRequest {
                    selection: cross_entry_sel,
                    target_track: cross_prep2.target_track,
                    expected_preview_id: None,
                    expected_frontier: cross_prep2.frontier,
                    expected_log_tip: trust_f4.log_tip,
                    signed_change_set: Some(cross_signed),
                    signed_v1_patches: Vec::new(),
                    cosigner_certs: BTreeMap::new(),
                },
                &clock,
            )
            .expect("submit cross-entry coalesced revert");
        assert_eq!(cross_outcome.frontier, "F5");

        drop(server);
        let ws_after = KetWorkspaceServer::new(&repo_dir, None, McpProfile::Full).expect("reopen");
        assert!(ws_after.repo.graph.find_by_name("alpha")[0]
            .body
            .contains("return 1"));
        assert!(ws_after.repo.graph.find_by_name("beta")[0]
            .body
            .contains("return 2"));
    }

    #[test]
    fn v1_multi_patch_coalesced_revert_validates_and_rejects_tamper() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let repo_dir = tmp.path().join("repo");
        let state_dir = tmp.path().join("service-state");
        let (store, caller, _node_id, p1_id, p2_id) =
            setup_ts_workspace_with_two_commits(&repo_dir);

        let server =
            UserServiceServer::start(UserServiceConfig::new(state_dir.clone())).expect("server");
        let client = connect_test_service(&state_dir, caller.actor_id());
        let clock = SystemClock::new();
        let trust = load_store_trust_anchor(&store.canonical_store_root).expect("trust");
        let op_id = "rev_v1_multi_1";
        let selection = RevertSelection::Patches {
            patch_ids: vec![p1_id, p2_id],
        };

        let valid = client
            .prepare_revert(
                &store,
                &caller,
                &RevertPrepareRequest {
                    patch_id: String::new(),
                    actor_id: caller.actor_id().to_owned(),
                    operation_id: Some(op_id.into()),
                    selection: Some(selection.clone()),
                    target_track: None,
                    intent: None,
                    expected_preview_id: None,
                    expected_frontier: None,
                    expected_log_tip: None,
                },
                &clock,
            )
            .expect("prepare v1 multi-patch coalesced revert");
        assert!(valid.prepared_change_set.is_none());
        validate_prepared_change_set_revert(
            &selection,
            &store.workspace_id,
            None,
            &caller,
            op_id,
            &valid,
            &trust,
        )
        .expect("legitimate v1 multi-patch coalesced revert must validate");

        let mut tampered_v1_op = valid.clone();
        if let Some(ref mut patches) = tampered_v1_op.prepared_v1_patches {
            if let GraphOp::MutateBody { new_body, .. } = &mut patches[0].mutates[0] {
                *new_body = "export function value(): number { return 999; }".into();
            }
        }
        assert!(validate_prepared_change_set_revert(
            &selection,
            &store.workspace_id,
            None,
            &caller,
            op_id,
            &tampered_v1_op,
            &trust,
        )
        .is_err());

        let mut extra_v1_parent = valid.clone();
        if let Some(ref mut patches) = extra_v1_parent.prepared_v1_patches {
            patches[0].parents.push("p_forged_parent".into());
        }
        assert!(validate_prepared_change_set_revert(
            &selection,
            &store.workspace_id,
            None,
            &caller,
            op_id,
            &extra_v1_parent,
            &trust,
        )
        .is_err());

        let mut extra_v1_patch = valid;
        if let Some(ref mut patches) = extra_v1_patch.prepared_v1_patches {
            let dup = patches[0].clone();
            patches.push(dup);
        }
        assert!(validate_prepared_change_set_revert(
            &selection,
            &store.workspace_id,
            None,
            &caller,
            op_id,
            &extra_v1_patch,
            &trust,
        )
        .is_err());

        drop(server);
    }
}
