use super::{
    load_cert_from_file, load_key_pair_from_file, parse_revert_selection, resolve_lens_credentials,
    RevertArgs,
};
use ket_agent::{ClientChangeSetSigner, IntendedMemberOperation};
use ket_core::{apply_patch_set, CausalPatch, GraphOp, SemanticGraph};
use ket_crypto::change_set::{
    verify_envelope_crypto, verify_mixed_audit_log_integrity, AuditLogEntry,
};
use ket_crypto::{sign_patch, verify_patch_signature};
use ket_workspace::{
    generate_operation_id, ChangeSetPublicationOptions, KetWorkspaceServer, LocalLensManifest,
    PreparedRevertPayload, RevertExecutionOutcome, RevertPrepareOptions, RevertPreview,
    RevertPreviewRequest,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

struct HistoryPatchEntry {
    log_index: usize,
    entry_hash: String,
    change_set_id: Option<String>,
    member_index: Option<u32>,
    patch: CausalPatch,
    signature_verified: bool,
}

/// A solve or signed change set can advance several patches together. Never present an
/// intermediate patch inside a batch as a separately observed frontier.
struct History {
    groups: Vec<Vec<HistoryPatchEntry>>,
    all_entries: Vec<HistoryPatchEntry>,
    audit_entry_count: usize,
}

impl History {
    fn read(ws: &KetWorkspaceServer) -> Result<Self, String> {
        let audit_entries = ws.audit_entries()?;
        let audit_entry_count = audit_entries.len();
        let expected_repo = ws.repository_binding().map_err(|e| e.to_string())?;
        let mut all_entries = Vec::new();
        for entry in &audit_entries {
            match entry {
                AuditLogEntry::V1(v1) => {
                    let sig_ok = ws
                        .keys
                        .get(&v1.patch.author)
                        .is_some_and(|k| verify_patch_signature(&v1.patch, k));
                    all_entries.push(HistoryPatchEntry {
                        log_index: v1.index,
                        entry_hash: v1.entry_hash.clone(),
                        change_set_id: None,
                        member_index: None,
                        patch: v1.patch.clone(),
                        signature_verified: sig_ok,
                    });
                }
                AuditLogEntry::V2(v2) => {
                    let author_cert = v2
                        .envelope
                        .header
                        .authorization_context
                        .cert_id
                        .as_deref()
                        .and_then(|cid| ws.access.issued_certs.get(cid));
                    let env_ok = verify_envelope_crypto(
                        &v2.envelope,
                        &expected_repo,
                        &ws.keys,
                        author_cert,
                        &ws.access.issued_certs,
                        false,
                        None,
                    )
                    .is_ok();
                    for (idx, member) in v2.members.iter().enumerate() {
                        all_entries.push(HistoryPatchEntry {
                            log_index: v2.index,
                            entry_hash: v2.entry_hash.clone(),
                            change_set_id: Some(v2.envelope.change_set_id.clone()),
                            member_index: Some(idx as u32),
                            patch: member.to_causal_patch(),
                            signature_verified: env_ok,
                        });
                    }
                }
                AuditLogEntry::V2Shredded(shredded) => {
                    let author_cert = shredded
                        .envelope
                        .header
                        .authorization_context
                        .cert_id
                        .as_deref()
                        .and_then(|cid| ws.access.issued_certs.get(cid));
                    let env_ok = verify_envelope_crypto(
                        &shredded.envelope,
                        &expected_repo,
                        &ws.keys,
                        author_cert,
                        &ws.access.issued_certs,
                        false,
                        None,
                    )
                    .is_ok();
                    for (slot, member) in &shredded.retained_members {
                        all_entries.push(HistoryPatchEntry {
                            log_index: shredded.index,
                            entry_hash: shredded.entry_hash.clone(),
                            change_set_id: Some(shredded.envelope.change_set_id.clone()),
                            member_index: Some(*slot),
                            patch: member.to_causal_patch(),
                            signature_verified: env_ok,
                        });
                    }
                }
            }
        }

        let active_entries: Vec<HistoryPatchEntry> = all_entries
            .iter()
            .filter(|e| !ws.excised_patch_ids.contains(&e.patch.id))
            .map(|e| HistoryPatchEntry {
                log_index: e.log_index,
                entry_hash: e.entry_hash.clone(),
                change_set_id: e.change_set_id.clone(),
                member_index: e.member_index,
                patch: e.patch.clone(),
                signature_verified: e.signature_verified,
            })
            .collect();
        let count = ws.repo.frontier_index;
        let mut groups = vec![vec![]];
        let mut start = 0;
        for n in 1..=count {
            let frontier = format!("F{n}");
            let tips = ws.repo.tip_patch_ids_at(&frontier);
            let end = if !tips.is_empty() {
                start + tips.len()
            } else if active_entries.len() == count {
                n
            } else if let Some(cp) = ws.object_store.load_named_checkpoint(&frontier)? {
                active_entries.partition_point(|e| e.log_index < cp.log_entry_count)
            } else {
                return Err(format!("Missing audit boundary for {frontier}"));
            };
            if end <= start
                || end > active_entries.len()
                || (n == count && end != active_entries.len())
                || (!tips.is_empty()
                    && !active_entries[start..end]
                        .iter()
                        .map(|e| &e.patch.id)
                        .eq(&tips))
            {
                return Err(format!("Cannot identify audit entries for {frontier}"));
            }
            groups.push(
                active_entries[start..end]
                    .iter()
                    .map(|e| HistoryPatchEntry {
                        log_index: e.log_index,
                        entry_hash: e.entry_hash.clone(),
                        change_set_id: e.change_set_id.clone(),
                        member_index: e.member_index,
                        patch: e.patch.clone(),
                        signature_verified: e.signature_verified,
                    })
                    .collect(),
            );
            start = end;
        }
        Ok(Self {
            groups,
            all_entries,
            audit_entry_count,
        })
    }

    fn index(&self, frontier: &str) -> Result<usize, String> {
        frontier
            .strip_prefix('F')
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|i| *i < self.groups.len() && frontier == format!("F{i}"))
            .ok_or_else(|| format!("Unknown frontier {frontier}"))
    }

    fn graph(&self, ws: &KetWorkspaceServer, index: usize) -> Result<SemanticGraph, String> {
        if index == 0 {
            return Ok(ws.genesis_graph.clone());
        }
        if index == ws.repo.frontier_index {
            return Ok(ws.repo.graph.clone());
        }
        if let Some(graph) = ws.load_frontier_snapshot_readonly(&format!("F{index}"))? {
            return Ok(graph);
        }
        let mut graph = ws.genesis_graph.clone();
        for (n, group) in self.groups.iter().enumerate().take(index + 1).skip(1) {
            let patches: Vec<_> = group.iter().map(|e| e.patch.clone()).collect();
            let replay = apply_patch_set(&graph, &patches);
            if !replay.structural_conflicts.is_empty()
                || !replay.superpositions.is_empty()
                || !replay.causal_conflicts.is_empty()
            {
                return Err(format!("Cannot replay F{n} cleanly"));
            }
            graph = replay.graph;
        }
        Ok(graph)
    }
}

pub(super) fn graph_at(ws: &KetWorkspaceServer, frontier: &str) -> Result<SemanticGraph, String> {
    let history = History::read(ws)?;
    history.graph(ws, history.index(frontier)?)
}

pub(super) const fn operation(op: &GraphOp) -> &'static str {
    match op {
        GraphOp::AddNode { .. } => "AddNode",
        GraphOp::RemoveNode { .. } => "RemoveNode",
        GraphOp::MutateBody { .. } => "MutateBody",
        GraphOp::ChangeContract { .. } => "ChangeContract",
        GraphOp::RenameSymbol { .. } => "RenameSymbol",
        GraphOp::MoveNode { .. } => "MoveNode",
        GraphOp::SetProjection { .. } => "SetProjection",
        GraphOp::ResolveSuperposition { .. } => "ResolveSuperposition",
    }
}

fn verified(ws: &KetWorkspaceServer) -> Result<(), String> {
    let entries = ws.audit_entries()?;
    let expected_repo = ws.repository_binding().map_err(|e| e.to_string())?;
    let report = verify_mixed_audit_log_integrity(
        &entries,
        Some(&expected_repo),
        Some(&ws.keys),
        Some(&ws.access.issued_certs),
        ws.format_activation.as_ref(),
    );
    if !report.ok {
        return Err(format!(
            "Audit verification failed: {}",
            report.errors.join(", ")
        ));
    }
    Ok(())
}

pub(super) fn print(
    ws: &KetWorkspaceServer,
    revision: Option<&str>,
    json: bool,
) -> Result<(), String> {
    let jsonl = crate::cli_contract::is_jsonl();
    let quiet = crate::cli_contract::is_quiet();
    let history = History::read(ws)?;
    let mut labels = BTreeMap::new();
    for (n, group) in history.groups.iter().enumerate() {
        for e in group {
            labels.insert(e.patch.id.clone(), format!("F{n}"));
        }
    }
    let mut entries = Vec::new();
    let mut found = false;
    for e in history.all_entries.iter().rev() {
        let p = &e.patch;
        let label = labels.get(&p.id).map_or("excised", String::as_str);
        if revision.is_some_and(|s| {
            s != p.id && s != label && e.change_set_id.as_deref() != Some(s)
        }) {
            continue;
        }
        found = true;
        let signature = if e.signature_verified {
            "verified"
        } else {
            "INVALID"
        };
        if json || jsonl {
            let mut entry = serde_json::json!({
                "frontier": label, "patchId": p.id, "changeSetId": e.change_set_id,
                "memberIndex": e.member_index, "author": p.author, "intent": p.intent,
                "goalId": p.goal_id, "sessionId": p.session_id(), "metadata": p.metadata,
                "baseFrontier": p.base_frontier, "parents": p.parents,
                "index": e.log_index, "entryHash": e.entry_hash,
                "signatureVerified": e.signature_verified,
            });
            if revision.is_some() {
                entry["operations"] = serde_json::json!(p.mutates.iter().map(|op|
                    serde_json::json!({"kind": operation(op), "nodeId": op.target_node_id()})
                ).collect::<Vec<_>>());
            }
            if jsonl {
                let mut record = entry;
                if let Some(obj) = record.as_object_mut() {
                    obj.insert("type".into(), serde_json::json!("entry"));
                }
                crate::cli_contract::emit_jsonl_value(&record)?;
            } else {
                entries.push(entry);
            }
            continue;
        }
        if quiet {
            println!("{label}\t{}\t{}\t{}", p.id, p.author, p.intent);
            continue;
        }
        if let Some(ref cs_id) = e.change_set_id {
            println!(
                "{label}  {}  {}  changeSet={}  signature={signature}  {}",
                p.id, p.author, cs_id, p.intent
            );
        } else {
            println!(
                "{label}  {}  {}  signature={signature}  {}",
                p.id, p.author, p.intent
            );
        }
        println!(
            "  base={} parents=[{}] witnesses={}",
            p.base_frontier,
            p.parents.join(", "),
            p.witnesses.len()
        );
        if revision.is_some() {
            println!("  audit #{} SHA-512 {}", e.log_index, e.entry_hash);
            for op in &p.mutates {
                println!("  {} {}", operation(op), op.target_node_id());
            }
        }
    }
    if revision.is_none_or(|s| s == "F0") {
        if !json && !jsonl && !quiet {
            println!("F0  genesis  {} nodes", ws.genesis_graph.nodes.len());
        }
    } else if !found {
        return Err(format!("Unknown patch or frontier {}", revision.unwrap()));
    }
    verified(ws)?;
    let diag_opts = crate::cli_contract::diagnostic_options();
    if jsonl {
        crate::cli_contract::emit_jsonl_value(&serde_json::json!({
            "type": "summary",
            "auditVerified": true,
            "entryCount": history.audit_entry_count,
            "genesisNodes": ws.genesis_graph.nodes.len(),
        }))?;
        if !diag_opts.is_disabled() {
            let (exp, diag) = crate::cli_contract::build_log_explanation_and_diagnostics(
                history.audit_entry_count,
                ws.genesis_graph.nodes.len(),
                "standalone",
                0.0,
            );
            if let Some(ref exp) = exp {
                crate::cli_contract::emit_jsonl_explanation(exp)?;
            }
            if let Some(ref diag) = diag {
                crate::cli_contract::emit_jsonl_diagnostics(diag)?;
            }
        }
        return Ok(());
    }
    if json {
        let mut doc = serde_json::json!({
            "entries": entries,
            "auditVerified": true,
            "genesisNodes": ws.genesis_graph.nodes.len(),
        });
        if !diag_opts.is_disabled() {
            let (exp, diag) = crate::cli_contract::build_log_explanation_and_diagnostics(
                history.audit_entry_count,
                ws.genesis_graph.nodes.len(),
                "standalone",
                0.0,
            );
            crate::cli_contract::attach_json_diagnostics_and_explanation(
                &mut doc,
                exp.as_ref(),
                diag.as_ref(),
            );
        }
        println!("{doc}");
        return Ok(());
    }
    if !quiet {
        println!(
            "Audit verified: {} entries, SHA-512 chain and ML-DSA-87 signatures",
            history.audit_entry_count
        );
    }
    if !diag_opts.is_disabled() {
        let (exp, diag) = crate::cli_contract::build_log_explanation_and_diagnostics(
            history.audit_entry_count,
            ws.genesis_graph.nodes.len(),
            "standalone",
            0.0,
        );
        if let Some(ref exp) = exp {
            crate::cli_contract::emit_human_explanation(exp, false);
        }
        if let Some(ref diag) = diag {
            crate::cli_contract::emit_human_diagnostics(diag);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn checkout(
    ws: &KetWorkspaceServer,
    frontier: &str,
    out: Option<&Path>,
    paths: &[String],
    plugin_root: Option<&Path>,
    offline: bool,
    projection_mode: Option<ket_core::ProjectionMode>,
    projection_config: Option<&ket_core::CanonicalProjectionConfig>,
) -> Result<(), String> {
    verified(ws)?;
    let graph = if let Some(name) = frontier.strip_prefix("track:") {
        ket_workspace::plugins::track_graph(ws, name)?
    } else {
        match ws.release_graph(frontier)? {
            Some(graph) => graph,
            None => graph_at(ws, frontier)?,
        }
    };
    let as_json = crate::cli_contract::is_json();
    let quiet = crate::cli_contract::is_quiet();
    if !as_json && !quiet {
        println!(
            "{frontier}  {} nodes  root {}",
            graph.nodes.len(),
            graph.merkle_root_hex()
        );
    }
    if let Some(dir) = out {
        for node in graph.nodes.values() {
            ket_core::validate_node_paths(node)
                .map_err(|e| format!("Unsafe output path: {e}"))?;
        }
        let canonical_cfg =
            ws.effective_canonical_projection_config(&graph, projection_config)?;
        let effective_mode = projection_mode.unwrap_or(canonical_cfg.default_mode);
        let proj_opts = if effective_mode.is_canonical() {
            ket_core::CanonicalProjectionOptions::canonical(
                canonical_cfg,
                ket_core::CanonicalVisibilityContext::checkout_standard(),
            )?
        } else {
            ket_core::CanonicalProjectionOptions::preserved()
        };
        let registry = if let Some(mut portable) = ket_workspace::plugins::registry_for(
            &graph,
            ket_workspace::plugins::Operation::Project,
            paths,
            offline,
        )? {
            portable.set_canonical_projection_cache(std::sync::Arc::clone(
                ws.registry.canonical_projection_cache(),
            ));
            std::sync::Arc::new(portable)
        } else if let Some(root) = plugin_root {
            let mut registry = ket_lang::create_default_language_registry();
            registry.set_canonical_projection_cache(std::sync::Arc::clone(
                ws.registry.canonical_projection_cache(),
            ));
            let lock = ket_workspace::plugins::Lock::read(root)?;
            ket_workspace::plugins::register_lock(
                &mut registry,
                &lock,
                offline || ket_workspace::plugins::offline(),
            )?;
            std::sync::Arc::new(registry)
        } else if ws.registry.has_portable_packages() {
            let mut registry = ket_lang::create_default_language_registry();
            registry.set_canonical_projection_cache(std::sync::Arc::clone(
                ws.registry.canonical_projection_cache(),
            ));
            std::sync::Arc::new(registry)
        } else if offline {
            std::sync::Arc::new(ws.offline_language_registry()?)
        } else {
            std::sync::Arc::clone(&ws.registry)
        };
        let selected =
            |name: &str| paths.is_empty() || paths.iter().any(|p| Path::new(name).starts_with(p));
        for node in graph.nodes.values() {
            if node.file_path.as_deref().is_none_or(selected)
                && node.kind != ket_core::NodeKind::Asset
                && !node.kind.is_resource_semantic()
                && !node.kind.is_polyglot_resource()
                && !node.kind.is_secret()
                && !node.is_opaque_scope()
            {
                registry.get_adapter(&node.language)?;
            }
        }
        fs::create_dir(dir).map_err(|e| format!("Choose a new output directory: {e}"))?;
        let export_res = if paths.is_empty() {
            registry.export_polyglot_graph_with_options(&graph, dir, &proj_opts)
        } else {
            registry.export_selected_with_options(&graph, dir, &selected, &proj_opts)
        };
        let files = match export_res {
            Ok(files) => files,
            Err(err) => {
                let _ = fs::remove_dir(dir);
                return Err(err);
            }
        };
        if as_json {
            crate::cli_contract::emit_json_value(&serde_json::json!({
                "ok": true,
                "frontier": frontier,
                "nodes": graph.nodes.len(),
                "merkleRoot": graph.merkle_root_hex(),
                "outDir": dir,
                "projectionMode": effective_mode.as_str(),
                "exportedFiles": files,
            }))?;
        } else if !quiet {
            println!(
                "Exported {} files to {} (mode: {})",
                files.len(),
                dir.display(),
                effective_mode.as_str()
            );
        }
    } else if as_json {
        let nodes: Vec<_> = graph
            .nodes
            .values()
            .map(|node| {
                serde_json::json!({
                    "nodeId": node.id,
                    "module": node.module,
                    "name": node.name,
                })
            })
            .collect();
        crate::cli_contract::emit_json_value(&serde_json::json!({
            "ok": true,
            "frontier": frontier,
            "merkleRoot": graph.merkle_root_hex(),
            "nodes": nodes,
        }))?;
    } else if !quiet {
        for node in graph.nodes.values() {
            println!("  {}::{}  {}", node.module, node.name, node.id);
        }
    }
    Ok(())
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub(super) fn render_revert_preview(preview: &RevertPreview) -> Result<(), String> {
    if crate::cli_contract::is_json() {
        let mut val = serde_json::to_value(preview).map_err(|e| e.to_string())?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert("ok".into(), serde_json::json!(true));
            obj.insert("dryRun".into(), serde_json::json!(true));
            obj.insert("planId".into(), serde_json::json!(preview.preview_id));
        }
        return crate::cli_contract::emit_json_value(&val);
    }
    if crate::cli_contract::is_quiet() {
        println!(
            "{}\t{}\texecutable={}\tselected={}\tsiblings={}\tblockers={}",
            preview.preview_id,
            preview.pinned_frontier,
            preview.executable,
            preview.selected_patches.len(),
            preview.siblings.len(),
            preview.blockers.len()
        );
        return Ok(());
    }
    println!(
        "Revert preview (dry-run) @ {} [{}] protocol={} executable={}",
        preview.pinned_frontier, preview.target_track, preview.write_protocol, preview.executable
    );
    println!("  previewId: {}", preview.preview_id);
    println!(
        "  selected ({}): {}",
        preview.selected_patches.len(),
        preview
            .selected_patches
            .iter()
            .map(|p| p.patch_id.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
    if !preview.affected_nodes.is_empty() {
        println!(
            "  affected nodes ({}): {}",
            preview.affected_nodes.len(),
            preview
                .affected_nodes
                .iter()
                .map(|n| format!("{}::{} [{}]", n.module, n.name, n.inverse_operations.join(",")))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if !preview.siblings.is_empty() {
        println!("  siblings ({}):", preview.siblings.len());
        for sib in &preview.siblings {
            println!(
                "    {} [{}] status={} active={}",
                sib.patch_id, sib.origin_change_set_id, sib.status, sib.remains_active
            );
        }
    }
    if !preview.overlaps.is_empty() {
        println!("  overlaps ({}):", preview.overlaps.len());
        for ov in &preview.overlaps {
            println!("    {}", ov.reason);
        }
    }
    if !preview.downstream_dependencies.is_empty() {
        println!(
            "  downstream dependencies ({}):",
            preview.downstream_dependencies.len()
        );
        for dep in &preview.downstream_dependencies {
            println!(
                "    {} ({}, blocking={}): {}",
                dep.patch_id, dep.kind, dep.blocking, dep.reason
            );
        }
    }
    if !preview.persistent_invariants.is_empty() {
        println!(
            "  persistent invariants ({}):",
            preview.persistent_invariants.len()
        );
        for inv in &preview.persistent_invariants {
            println!(
                "    {} ({:?}, status={}, blocking={}): {}",
                inv.invariant_id, inv.kind, inv.status, inv.blocking, inv.reason
            );
        }
    }
    println!(
        "  verification scope: languages=[{}] witnesses={} suites={} probes={} requiresCosign={}",
        preview.verification_scope.languages.join(", "),
        preview.verification_scope.witness_ids.len(),
        preview.verification_scope.test_suite_names.len(),
        preview.verification_scope.landing_probe_names.len(),
        preview.verification_scope.requires_independent_cosign
    );
    println!(
        "  authorization: actor={} allowed={} requiresCosign={}",
        preview.authorization.actor_id,
        preview.authorization.allowed,
        preview.authorization.requires_independent_cosign
    );
    if !preview.blockers.is_empty() {
        println!("  blockers ({}):", preview.blockers.len());
        for b in &preview.blockers {
            println!("    [{}] {}", b.code, b.message);
        }
    }
    if !preview.remediation.is_empty() {
        println!("  remediation:");
        for r in &preview.remediation {
            println!("    - {r}");
        }
    }
    Ok(())
}

pub(super) fn render_revert_outcome(outcome: &RevertExecutionOutcome) -> Result<(), String> {
    let primary_reverted = outcome
        .reverted_change_set_id
        .as_deref()
        .or_else(|| outcome.reverted_patch_ids.first().map(String::as_str))
        .unwrap_or("");
    let primary_inverse = outcome
        .inverse_change_set_id
        .as_deref()
        .or_else(|| outcome.inverse_patch_ids.first().map(String::as_str))
        .unwrap_or("");
    if crate::cli_contract::is_json() {
        return crate::cli_contract::emit_json_value(&serde_json::json!({
            "ok": true,
            "writeProtocol": outcome.write_protocol,
            "previewId": outcome.preview_id,
            "baseFrontier": outcome.base_frontier,
            "frontier": outcome.frontier,
            "merkleRoot": outcome.merkle_root_hex,
            "revertedPatchId": primary_reverted,
            "revertedPatchIds": outcome.reverted_patch_ids,
            "revertedChangeSetId": outcome.reverted_change_set_id,
            "originChangeSetIds": outcome.origin_change_set_ids,
            "inversePatchId": outcome.inverse_patch_ids.first(),
            "inversePatchIds": outcome.inverse_patch_ids,
            "inverseChangeSetId": outcome.inverse_change_set_id,
            "preservedIndependentSiblings": outcome.preserved_independent_siblings,
            "deduplicated": outcome.deduplicated,
            "nextSteps": ["ket sync"],
        }));
    }
    if !crate::cli_contract::is_quiet() {
        if let Some(ref inv_cs) = outcome.inverse_change_set_id {
            println!(
                "Reverted {} with change set {inv_cs} ({}) -> {}. Run 'ket sync' to update files.",
                primary_reverted,
                outcome.inverse_patch_ids.join(", "),
                outcome.frontier
            );
        } else {
            println!(
                "Reverted {primary_reverted} with {primary_inverse} -> {}. Run 'ket sync' to update files.",
                outcome.frontier
            );
        }
    }
    Ok(())
}

pub(super) fn revert(
    ws: &mut KetWorkspaceServer,
    lens_dir: &Path,
    manifest: Option<&LocalLensManifest>,
    args: &RevertArgs,
) -> Result<(), String> {
    let selection = parse_revert_selection(args)?;
    let (key, cert, _) = resolve_lens_credentials(
        ws,
        Some(lens_dir),
        manifest,
        args.key_file.as_deref(),
        args.cert_file.as_deref(),
    )?;

    if args.dry_run {
        let preview = ws
            .preview_revert(&RevertPreviewRequest {
                selection,
                actor_id: &key.actor_id,
                actor_cert: cert.as_ref(),
                target_track: args.track.as_deref(),
                intent: args.message.as_deref(),
                run_isolated_verification: true,
            })
            .map_err(crate::cli_contract::map_workspace_err)?;
        return render_revert_preview(&preview);
    }

    let op_id = generate_operation_id("rev")?;
    let prepared = ws
        .prepare_revert_execution(&RevertPrepareOptions {
            selection: selection.clone(),
            actor_id: &key.actor_id,
            actor_cert: cert.as_ref(),
            target_track: args.track.as_deref(),
            intent: args.message.as_deref(),
            operation_id: &op_id,
            expected_preview_id: args.plan.as_deref(),
            expected_frontier: None,
            expected_log_tip: None,
        })
        .map_err(crate::cli_contract::map_workspace_err)?;

    let outcome = match prepared.payload {
        PreparedRevertPayload::ChangeSet { candidate } => {
            let candidate = *candidate;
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
            let now = unix_now_secs();
            let (mut signed, binding) = client_signer
                .review_and_sign_candidate(
                    &candidate.repository,
                    &candidate.authorization_context.target_track,
                    &intended,
                    &candidate,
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
                    Some(c) => ClientChangeSetSigner::from_key_and_cert(cosign_key.clone(), c)
                        .map_err(|e| e.to_string())?,
                    None => ClientChangeSetSigner::from_key(cosign_key.clone())
                        .map_err(|e| e.to_string())?,
                };
                if let Some(c) = cosign_cert {
                    cosigner_certs.insert(cosign_key.actor_id, c);
                }
                let caps: Vec<&str> = if prepared
                    .preview
                    .verification_scope
                    .required_cosign_capabilities
                    .is_empty()
                {
                    vec![
                        "actor_approval",
                        "effects",
                        "protected_witnesses",
                        "track_landing",
                    ]
                } else {
                    prepared
                        .preview
                        .verification_scope
                        .required_cosign_capabilities
                        .iter()
                        .map(String::as_str)
                        .collect()
                };
                let cosig = cosign_client
                    .cosign_reviewed_change_set(
                        &signed,
                        &candidate.repository,
                        &ws.keys,
                        cert.as_ref(),
                        &cosigner_certs,
                        &caps,
                        now,
                    )
                    .map_err(|e| e.to_string())?;
                signed.envelope.cosignatures.push(cosig);
            }
            let mut pub_opts = ChangeSetPublicationOptions::new(&cosigner_certs);
            pub_opts.verify.author_cert = cert.as_ref();
            pub_opts.verify.expected_candidate_binding = Some(&binding);
            pub_opts.verify.expected_target_track = Some(&prepared.preview.target_track);
            ws.execute_signed_revert_change_set(
                &signed,
                &selection,
                args.plan.as_deref(),
                &prepared.preview.pinned_frontier,
                Some(&prepared.preview.pinned_log_tip),
                &pub_opts,
            )
            .map_err(crate::cli_contract::map_workspace_err)?
        }
        PreparedRevertPayload::LegacyV1 { mut patches } => {
            for patch in &mut patches {
                sign_patch(patch, &key)?;
            }
            ws.execute_signed_v1_revert(
                &patches,
                &selection,
                &prepared.preview.target_track,
                cert.as_ref(),
                args.plan.as_deref(),
                &prepared.preview.pinned_frontier,
                Some(&prepared.preview.pinned_log_tip),
            )
            .map_err(crate::cli_contract::map_workspace_err)?
        }
    };

    render_revert_outcome(&outcome)
}
