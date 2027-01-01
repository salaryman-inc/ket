//! Legacy tentative record resolution on upgrade and finality event diffing.
//!
//! New local landings run all required checks and configured behavioral probes in
//! isolation before advancing the authoritative frontier and settle immediately on
//! publication. This module preserves safe, synchronous upgrade resolution for any
//! legacy `FinalityState::Tentative` records created by older Ket versions, without
//! spawning detached background probe workers.
use super::{KetWorkspaceServer, McpProfile, Transaction, WorkspaceLock};
use ket_core::{apply_patch_set, FinalityController, FinalityState, KetRepo};
use ket_lang::{replay_frontier_batch_on_repo, ProbeFailure};
use std::fs::{File, TryLockError};
use std::path::Path;

/// Compatibility no-op retained for CLI callers; local landings verify synchronously
/// before publication and no longer spawn detached background probe processes.
pub const fn use_probe_process() -> Result<(), String> {
    Ok(())
}

pub fn finality_events(
    previous: &FinalityController,
    current: &FinalityController,
) -> Vec<(&'static str, String)> {
    current
        .records
        .iter()
        .filter(|(id, record)| previous.records.get(*id) != Some(*record))
        .map(|(_, record)| {
            (
                ket_core::finality_event_type(&record.state),
                serde_json::json!(record).to_string(),
            )
        })
        .collect()
}

impl KetWorkspaceServer {
    fn tentative(&self, id: &str) -> bool {
        self.finality
            .records
            .get(id)
            .is_some_and(|r| r.state == FinalityState::Tentative)
            && !self.excised_patch_ids.contains(id)
    }

    /// Returns patch IDs of any unresolved legacy `FinalityState::Tentative` records.
    pub fn unresolved_legacy_tentative_ids(&self) -> Vec<String> {
        if self.has_v2_audit_entries() {
            return self
                .mixed_audit_entries
                .iter()
                .flat_map(ket_crypto::change_set::AuditLogEntry::patch_ids)
                .filter(|id| self.tentative(id))
                .collect();
        }
        self.log
            .entries
            .iter()
            .filter(|entry| self.tentative(&entry.patch.id))
            .map(|entry| entry.patch.id.clone())
            .collect()
    }

    /// Safely resolve legacy `FinalityState::Tentative` records on upgrade.
    ///
    /// - If no probes are configured, settles legacy tentative records cleanly under `.ket/lock`.
    /// - If probes are configured and trusted (`KET_TRUST_PROJECT_RUNNERS=1`), evaluates each
    ///   legacy tentative patch in log order outside `.ket/lock`, revalidates prefix and policy
    ///   under `.ket/lock`, and settles passing patches or rolls back failing ones while
    ///   preserving all `Settled` and independent patches.
    /// - If probes are untrusted or a runner errors/times out, keeps legacy tentative records
    ///   intact with an actionable reason (never silently settling or falsely rolling back).
    pub fn resolve_legacy_tentative_records(&mut self) -> Result<(), String> {
        let dir = self.store_root.join(".ket");
        if !dir.is_dir() {
            return Ok(());
        }
        let lock = self.lock_current()?;
        if !self.finality.records.keys().any(|id| self.tentative(id)) {
            return Ok(());
        }
        if !self.tests.has_local_landing_probes() {
            let ids = self.unresolved_legacy_tentative_ids();
            for id in ids {
                self.finality.settle_with_reason(
                    &id,
                    "Settled legacy tentative record on upgrade (no probes configured)",
                );
            }
            let job = self.reconcile(false)?;
            self.publish_locked()?;
            drop(lock);
            self.run_decisions(job)?;
            return Ok(());
        }
        if let Err(untrusted) = self.tests.require_trust() {
            let ids = self.unresolved_legacy_tentative_ids();
            let reason = format!("Legacy tentative record awaiting trusted upgrade resolution: {untrusted}");
            let mut changed = false;
            for id in ids {
                if let Some(rec) = self.finality.records.get_mut(&id) {
                    if rec.reason.as_deref() != Some(reason.as_str()) {
                        rec.reason = Some(reason.clone());
                        changed = true;
                    }
                }
            }
            if changed {
                self.disk_revision.set(None);
                self.persist_metadata()?;
            }
            return Ok(());
        }
        let worker = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("probes.lock"))
            .map_err(|e| e.to_string())?;
        match worker.try_lock() {
            Ok(()) => (),
            Err(TryLockError::WouldBlock) => return Ok(()),
            Err(TryLockError::Error(e)) => return Err(e.to_string()),
        }
        drop(lock);

        loop {
            let lock = self.lock_current()?;
            let all_audit = self.audit_entries()?;
            let job = all_audit.iter().find_map(|entry| {
                let ids: Vec<String> = entry
                    .patch_ids()
                    .into_iter()
                    .filter(|pid| self.tentative(pid))
                    .collect();
                if ids.is_empty() {
                    None
                } else {
                    Some((entry.index(), ids))
                }
            });
            let Some((index, group_ids)) = job else {
                drop(worker);
                return Ok(());
            };
            let id = group_ids[0].clone();
            if !self.tests.has_local_landing_probes() {
                let ids = self.unresolved_legacy_tentative_ids();
                for id in ids {
                    self.finality.settle_with_reason(
                        &id,
                        "Settled legacy tentative record on upgrade (no probes configured)",
                    );
                }
                let decision_job = self.reconcile(false)?;
                self.publish_locked()?;
                drop(lock);
                self.run_decisions(decision_job)?;
                drop(worker);
                return Ok(());
            }
            let history = self.history_hash(index + 1);
            let tests = self.tests.clone();
            let expected_repo = self.repository_binding().map_err(|e| e.to_string())?;
            let audit = ket_crypto::change_set::verify_mixed_audit_log_integrity(
                &all_audit,
                Some(&expected_repo),
                Some(&self.keys),
                Some(&self.access.issued_certs),
                self.format_activation.as_ref(),
            );
            if !audit.ok {
                return Err(audit.errors.join(", "));
            }
            let mut prefix = KetRepo::new(self.genesis_graph.clone(), vec![]);
            let prefix_patches: Vec<ket_core::CausalPatch> = all_audit[..=index]
                .iter()
                .flat_map(ket_crypto::change_set::AuditLogEntry::causal_patches)
                .filter(|patch| !self.excised_patch_ids.contains(&patch.id))
                .collect();
            let mut prefix_entries = prefix_patches.iter().peekable();
            while prefix_entries.peek().is_some() {
                let next = format!("F{}", prefix.frontier_index + 1);
                let tips = self.repo.tip_patch_ids_at(&next);
                let mut batch = Vec::new();
                if tips.is_empty() {
                    if let Some(patch) = prefix_entries.next() {
                        batch.push(patch.clone());
                    }
                } else {
                    for pid in &tips {
                        let Some(patch) = prefix_entries.peek().copied() else {
                            break;
                        };
                        if patch.id != *pid {
                            return Err(format!("Inconsistent frontier {next} during probe replay"));
                        }
                        batch.push(prefix_entries.next().unwrap().clone());
                    }
                    if batch.is_empty() {
                        if let Some(patch) = prefix_entries.next() {
                            batch.push(patch.clone());
                        }
                    }
                }
                replay_frontier_batch_on_repo(&self.registry, &mut prefix, &batch)?;
            }
            let mut probe_policy = self.sandbox_caps.apply_to_policy(
                ket_lang::SandboxPolicy::default()
                    .with_unsafe_allow_unsandboxed(self.unsafe_unsandboxed_witnesses),
            );
            if let Some(ref cancel) = self.verification_cancel {
                probe_policy = probe_policy.with_cancel(cancel.clone());
            }
            drop(lock);
            let outcome = tests.probe_with_sandbox_detailed(&self.registry, &prefix.graph, &probe_policy);
            let decision_lock = self.lock_current()?;
            if !self.tentative(&id)
                || self.tests != tests
                || self.audit_entry_count() <= index
                || self.history_hash(index + 1) != history
            {
                continue;
            }
            self.disk_revision.set(None);
            match outcome {
                Ok(None) => {
                    for gid in &group_ids {
                        self.finality.settle_with_reason(
                            gid,
                            "Settled legacy tentative record on upgrade after probes passed",
                        );
                    }
                }
                Ok(Some(failure)) => {
                    for gid in &group_ids {
                        if self.tentative(gid) {
                            self.rollback_probe(gid, &failure)?;
                        }
                    }
                }
                Err(error) => {
                    for gid in &group_ids {
                        if let Some(record) = self.finality.records.get_mut(gid) {
                            record.reason = Some(error.clone());
                        }
                    }
                    self.persist_metadata()?;
                    drop(decision_lock);
                    drop(worker);
                    return Ok(());
                }
            }
            let decision_job = self.reconcile(false)?;
            self.publish_locked()?;
            drop(decision_lock);
            self.run_decisions(decision_job)?;
        }
    }

    /// Ensure no legacy `Tentative` records remain unresolved before advancing the frontier.
    pub fn ensure_legacy_tentative_resolved_before_land(&mut self) -> Result<(), String> {
        if self.unresolved_legacy_tentative_ids().is_empty() {
            return Ok(());
        }
        self.resolve_legacy_tentative_records()?;
        let remaining = self.unresolved_legacy_tentative_ids();
        if !remaining.is_empty() {
            let detail = remaining
                .first()
                .and_then(|id| self.finality.records.get(id))
                .and_then(|rec| rec.reason.as_deref())
                .unwrap_or("legacy tentative verification did not complete");
            return Err(format!(
                "Cannot advance authoritative frontier while legacy tentative patch(es) remain unresolved ({}): {detail}",
                remaining.join(", ")
            ));
        }
        Ok(())
    }

    /// Rebuild the current view from the latest log, never from a saved copy
    /// of the pre-probe frontier. Ordinary parent links include unrelated work.
    fn rollback_probe(&mut self, id: &str, failure: &ProbeFailure) -> Result<(), String> {
        if !self.tentative(id) {
            return Err(format!("Refusing Loop-2 rollback of non-tentative patch {id}"));
        }
        let mut rebuilt = KetRepo::new(self.genesis_graph.clone(), vec![]);
        let mut removed = vec![id.to_owned()];
        let all_audit = self.audit_entries()?;
        let ordered_patches: Vec<(usize, ket_core::CausalPatch)> = all_audit
            .iter()
            .flat_map(|entry| {
                let idx = entry.index();
                entry
                    .causal_patches()
                    .into_iter()
                    .map(move |patch| (idx, patch))
            })
            .collect();
        let total_patches = ordered_patches.len();
        let entries: std::collections::BTreeMap<&str, (usize, &ket_core::CausalPatch)> =
            ordered_patches
                .iter()
                .map(|(idx, patch)| (patch.id.as_str(), (*idx, patch)))
                .collect();
        let target = entries.get(id).ok_or("Missing probe target")?.0;
        for index in 1..=self.repo.frontier_index {
            let tips = self.repo.tip_patch_ids_at(&format!("F{index}"));
            let mut kept_patches = vec![];
            let mut trial_graph = rebuilt.graph.clone();
            for pid in tips {
                if pid == id || self.excised_patch_ids.contains(&pid) {
                    continue;
                }
                let &(entry_index, patch) = entries
                    .get(pid.as_str())
                    .ok_or_else(|| format!("Unknown patch {pid} in frontier history"))?;
                let trial = apply_patch_set(&trial_graph, std::slice::from_ref(patch));
                if !trial.structural_conflicts.is_empty()
                    || !trial.superpositions.is_empty()
                    || !trial.causal_conflicts.is_empty()
                {
                    if !self.tentative(&pid) || entry_index < target {
                        return Err(format!(
                            "Failed to replay committed patch {}: {} structural, {} superpositions, {} causal conflicts",
                            patch.id,
                            trial.structural_conflicts.len(),
                            trial.superpositions.len(),
                            trial.causal_conflicts.len()
                        ));
                    }
                    removed.push(pid);
                } else {
                    trial_graph = trial.graph;
                    kept_patches.push(patch.clone());
                }
            }
            if !kept_patches.is_empty() {
                replay_frontier_batch_on_repo(&self.registry, &mut rebuilt, &kept_patches)?;
            }
        }
        if rebuilt.landed_patches.len() + removed.len() + self.excised_patch_ids.len()
            != total_patches
        {
            return Err("Incomplete frontier history, refusing Loop-2 rollback".into());
        }
        for pid in &removed {
            if !self.tentative(pid) {
                return Err(format!(
                    "Refusing Loop-2 rollback of non-tentative patch {pid}"
                ));
            }
        }
        for pid in removed {
            let is_primary = pid == id;
            let message = if is_primary {
                failure.reason.clone()
            } else if failure.is_structured_probe {
                format!("Cannot replay after rollback of {id}")
            } else {
                format!("Cannot replay after excision of {id}")
            };
            if failure.is_structured_probe {
                let ce = is_primary.then(|| failure.counterexample.clone()).flatten();
                self.finality.roll_back_tentative(&pid, &message, ce)?;
            } else {
                self.finality.excise_tentative(&pid, &message)?;
            }
            self.excised_patch_ids.insert(pid);
        }
        rebuilt.pending_patches = std::mem::take(&mut self.repo.pending_patches);
        rebuilt.active_superpositions = std::mem::take(&mut self.repo.active_superpositions);
        let mut active_conflicts = std::mem::take(&mut self.repo.active_causal_conflicts);
        active_conflicts.retain(|c| !c.patch_id.starts_with("stale_consumer:"));
        let tip_ids = rebuilt.tip_patch_ids_at(&rebuilt.frontier_id());
        active_conflicts.extend(rebuilt.graph.collect_stale_assumption_conflicts(&tip_ids));
        rebuilt.active_causal_conflicts = active_conflicts;
        self.repo = rebuilt;
        let mut ctx = self.security_context("");
        ctx.patch_id = Some(id.to_owned());
        self.security
            .send(crate::security::Kind::ProbeExcision, "", &ctx, "rollback");
        if !self.migrations.nodes.is_empty() {
            self.migrations.sync_with_graph(&self.repo.graph);
        }
        self.tracks.excise_patches(&self.excised_patch_ids);
        Ok(())
    }
}

/// Synchronously resolve any legacy `FinalityState::Tentative` records in `store`.
///
/// Retained as the backing implementation for the hidden `ket probe-worker` upgrade
/// compatibility command.
pub fn run_probe_worker(source: &Path, store: &Path) -> Result<(), String> {
    let dir = store.join(".ket");
    let lock = WorkspaceLock::acquire(&dir)?;
    Transaction::recover(&dir)?;
    let mut ws = KetWorkspaceServer::load_locked(
        source.into(),
        store.into(),
        McpProfile::Full,
        None,
        &lock,
        false,
        super::WorkspaceLoadReason::Initial,
    )?;
    drop(lock);
    ws.resolve_legacy_tentative_records()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ket_core::{CausalPatch, CounterexampleTrace, FinalityState};
    use ket_crypto::{sign_patch, ActorKeyPair, CapabilityPolicy};
    use serde_json::{json, Value};
    use std::fs;

    fn signed_land(
        ws: &mut KetWorkspaceServer,
        mut args: Value,
        key: &ActorKeyPair,
    ) -> Value {
        args["prepareOnly"] = json!(true);
        let prep = ws.call_tool("ket_land", &args).unwrap();
        assert_eq!(prep["ok"], true, "{prep}");
        let mut patch: CausalPatch =
            serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
        args["prepareOnly"] = json!(false);
        args["clientSignature"] = json!(sign_patch(&mut patch, key).unwrap());
        ws.call_tool("ket_land", &args).unwrap()
    }

    #[test]
    fn rollback_probe_cascades_dependent_tentative_while_preserving_settled_and_independent() {
        let src = tempfile::tempdir().unwrap();
        let store = tempfile::tempdir().unwrap();
        fs::write(
            src.path().join("m.py"),
            "def settled_fn():\n    return 1\n\ndef unrelated_fn():\n    return 10\n",
        )
        .unwrap();

        let mut ws = KetWorkspaceServer::new(
            src.path(),
            Some(store.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        let alice = ActorKeyPair::generate("alice").unwrap();
        ws.register_public_key_agent(
            "alice",
            &alice.public_key_b64,
            CapabilityPolicy::default(),
        );

        let r0 = signed_land(
            &mut ws,
            json!({
                "actorId": "alice",
                "module": "m",
                "symbol": "settled_fn",
                "code": "def settled_fn():\n    return 2\n"
            }),
            &alice,
        );
        assert_eq!(r0["ok"], true, "{r0}");
        let p0 = ws.log.entries[0].patch.id.clone();
        assert_eq!(ws.finality.records[&p0].state, FinalityState::Settled);

        let r1 = signed_land(
            &mut ws,
            json!({
                "actorId": "alice",
                "module": "m",
                "language": "py",
                "goalId":"ephemeral","symbol": "ephemeral_fn",
                "code": "def ephemeral_fn():\n    return 100\n"
            }),
            &alice,
        );
        assert_eq!(r1["ok"], true, "{r1}");
        let p1 = ws.log.entries[1].patch.id.clone();

        let r2 = signed_land(
            &mut ws,
            json!({
                "actorId": "alice",
                "module": "m",
                "language": "py",
                "goalId":"ephemeral","symbol": "ephemeral_fn",
                "code": "def ephemeral_fn():\n    return 200\n"
            }),
            &alice,
        );
        assert_eq!(r2["ok"], true, "{r2}");
        let p2 = ws.log.entries[2].patch.id.clone();
        assert!(matches!(
            ws.log.entries[1].patch.mutates.as_slice(),
            [ket_core::GraphOp::AddNode { .. }]
        ));
        assert!(matches!(
            ws.log.entries[2].patch.mutates.as_slice(),
            [ket_core::GraphOp::MutateBody { .. }]
        ));

        let r3 = signed_land(
            &mut ws,
            json!({
                "actorId": "alice",
                "module": "m",
                "symbol": "unrelated_fn",
                "code": "def unrelated_fn():\n    return 20\n"
            }),
            &alice,
        );
        assert_eq!(r3["ok"], true, "{r3}");
        let p3 = ws.log.entries[3].patch.id.clone();

        ws.finality.mark_tentative(&p1);
        ws.finality.mark_tentative(&p2);
        ws.finality.mark_tentative(&p3);

        let failure = ProbeFailure {
            probe_id: "ephemeral-fsm".to_string(),
            reason: "invariant violated".to_string(),
            is_structured_probe: true,
            counterexample: Some(CounterexampleTrace {
                runner_kind: "quint".to_string(),
                probe_id: Some("ephemeral-fsm".to_string()),
                property_name: Some("ephemeral_ok".to_string()),
                seed: Some("7".to_string()),
                minimal_input: Some("x = 1".to_string()),
                shrunk: true,
                steps: vec![],
                invariant_violated: Some("x > 0".to_string()),
                spec_file: None,
                target_nodes: vec![],
                replay_code: None,
                raw_excerpt: None,
            }),
        };

        assert!(ws.rollback_probe(&p0, &failure).is_err());
        assert_eq!(ws.finality.records[&p0].state, FinalityState::Settled);

        assert!(ws.complete_goal("ephemeral").is_err());
        ws.rollback_probe(&p1, &failure).unwrap();
        ws.refresh_goals();
        assert_eq!(
            ws.goals["ephemeral"].status,
            crate::workspace::GoalStatus::Degraded
        );
        assert!(ws.complete_goal("ephemeral").is_err());

        assert_eq!(ws.finality.records[&p0].state, FinalityState::Settled);
        assert_eq!(ws.finality.records[&p1].state, FinalityState::RolledBack);
        assert!(ws.finality.records[&p1].counterexample.is_some());
        assert_eq!(ws.finality.records[&p2].state, FinalityState::RolledBack);
        assert!(ws.finality.records[&p2].counterexample.is_none());
        assert_eq!(ws.finality.records[&p3].state, FinalityState::Tentative);

        assert!(ws.repo.graph.find_by_name("ephemeral_fn").is_empty());
        assert!(ws.repo.graph.find_by_name("settled_fn")[0]
            .body
            .contains("return 2"));
        assert!(ws.repo.graph.find_by_name("unrelated_fn")[0]
            .body
            .contains("return 20"));
        ws.finality.settle(&p3);
        ws.persist_all().unwrap();
        let repaired = signed_land(
            &mut ws,
            json!({"actorId":"alice","goalId":"ephemeral","symbol":"settled_fn","code":"def settled_fn():\n    return 5\n"}),
            &alice,
        );
        assert_eq!(repaired["ok"], true, "{repaired}");
        let ids = ws.tracks.tracks["dev"].patch_ids.clone();
        assert!(ws.guard_goals(&ids, "staging", None).is_err());
        ws.complete_goal("ephemeral").unwrap();
        ws.guard_goals(&ids, "staging", None).unwrap();
    }

    #[test]
    fn rollback_probe_relinks_polyglot_resources_and_passes_fsck() {
        let src = tempfile::tempdir().unwrap();
        let store = tempfile::tempdir().unwrap();
        let key_home = tempfile::tempdir().unwrap();
        fs::create_dir_all(src.path().join("src-tauri/src")).unwrap();
        fs::create_dir_all(src.path().join("src/routes")).unwrap();
        fs::write(
            src.path().join("src-tauri/src/commands.rs"),
            "#[tauri::command]\npub fn quote_order(order_id: String, subtotal: i64) -> i64 {\n    let _ = order_id;\n    subtotal + subtotal * 8 / 100\n}\n",
        )
        .unwrap();
        fs::write(
            src.path().join("src/routes/OrderPanel.svelte"),
            "<script lang=\"ts\">\nimport { invoke } from \"@tauri-apps/api/core\";\n\nexport async function submitOrder(orderId: string, subtotal: number): Promise<number> {\n  return await invoke<number>(\"quote_order\", { order_id: orderId, subtotal });\n}\n</script>\n\n<div>Order Panel</div>\n",
        )
        .unwrap();

        let (_, _, op) =
            super::super::init_ket_workspace_in(store.path(), "operator", Some(key_home.path()))
                .unwrap();
        let mut ws = KetWorkspaceServer::new_with_key_home(
            src.path(),
            Some(store.path().to_path_buf()),
            McpProfile::Full,
            Some(key_home.path().to_path_buf()),
        )
        .unwrap();
        ws.set_custom_verifier(Some(std::sync::Arc::new(
            |_: &ket_core::SemanticGraph, _: &[ket_core::Witness]| ket_core::VerificationResult {
                ok: true,
                type_errors: vec![],
                witness_results: vec![],
                timings: ket_core::VerificationTimings::default(),
                sandbox: None,
            },
        )));

        let rs_cmd_id = ws
            .repo
            .graph
            .nodes
            .values()
            .find(|n| n.language == "rs" && n.name == "quote_order")
            .unwrap()
            .id
            .clone();

        let r0 = signed_land(
            &mut ws,
            json!({
                "actorId": "operator",
                "nodeId": rs_cmd_id,
                "code": "#[tauri::command]\npub fn quote_order(order_id: String, subtotal: i64, currency: String) -> i64 {\n    let _ = (order_id, currency);\n    subtotal + subtotal * 8 / 100\n}"
            }),
            &op,
        );
        assert_eq!(r0["ok"], true, "{r0}");
        let root_f1 = ws.repo.graph.merkle_root_hex();
        assert!(ws
            .repo
            .graph
            .get_node("tauri_cmd_quote_order")
            .unwrap()
            .contract
            .signature
            .contains("currency: String"));

        let r1 = signed_land(
            &mut ws,
            json!({
                "actorId": "operator",
                "nodeId": rs_cmd_id,
                "code": "#[tauri::command]\npub fn quote_order(order_id: String, subtotal: i64, currency: String, discount: i64) -> i64 {\n    let _ = (order_id, currency);\n    subtotal - discount\n}"
            }),
            &op,
        );
        assert_eq!(r1["ok"], true, "{r1}");
        let p1 = ws.log.entries[1].patch.id.clone();
        assert!(ws
            .repo
            .graph
            .get_node("tauri_cmd_quote_order")
            .unwrap()
            .contract
            .signature
            .contains("discount: i64"));
        ws.finality.mark_tentative(&p1);

        let failure = ProbeFailure {
            probe_id: "discount-invariant".to_string(),
            reason: "negative total".to_string(),
            is_structured_probe: true,
            counterexample: None,
        };
        ws.rollback_probe(&p1, &failure).unwrap();
        assert_eq!(
            ws.repo.graph.merkle_root_hex(),
            root_f1,
            "probe rollback must reproduce exact polyglot-relinked F1 Merkle root"
        );
        let tauri_sig = &ws
            .repo
            .graph
            .get_node("tauri_cmd_quote_order")
            .unwrap()
            .contract
            .signature;
        assert!(tauri_sig.contains("currency: String"));
        assert!(!tauri_sig.contains("discount: i64"));
        ws.publish_locked().unwrap();

        let fsck_out =
            super::super::maintenance::fsck(store.path(), false, None).unwrap();
        assert!(
            fsck_out.starts_with("OK."),
            "fsck after polyglot probe rollback must pass: {fsck_out}"
        );
    }
}
