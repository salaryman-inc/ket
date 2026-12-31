//! Loop 2. The signed log and durable tentative records are the work queue.
//! Workers never hold the daemon mutex or workspace lock during a probe.
use super::{KetWorkspaceServer, McpProfile, Transaction, WorkspaceLock};
use ket_core::{apply_patch_set, FinalityController, FinalityState, KetRepo};
use ket_lang::{replay_frontier_batch_on_repo, ProbeFailure};
use std::fs::{File, TryLockError};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

static WORKER_EXE: OnceLock<PathBuf> = OnceLock::new();

/// Short-lived CLI clients use a child that can outlive the invoking process.
pub fn use_probe_process() -> Result<(), String> {
    let _ = WORKER_EXE.set(std::env::current_exe().map_err(|e| e.to_string())?);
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

    /// Run only after transaction publication. Disable Windows handle
    /// inheritance so captured CLI pipes reach EOF as soon as land returns.
    pub(super) fn schedule_probes(&self) {
        if !self.tests.has_background_probes()
            || self.tests.require_trust().is_err()
            || !self.finality.records.keys().any(|id| self.tentative(id))
        {
            return;
        }
        let source = self.source_dir.clone();
        let store = self.store_root.clone();
        if let Some(exe) = WORKER_EXE.get() {
            let mut worker = Command::new(exe);
            #[cfg(windows)]
            std::os::windows::process::CommandExt::inherit_handles(&mut worker, false);
            if self.unsafe_unsandboxed_witnesses {
                worker.env(ket_lang::UNSAFE_UNSANDBOXED_ENV, "1");
            }
            let spawn = worker
                .args(["probe-worker", "--"])
                .arg(&source)
                .arg(&store)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
            match spawn {
                Ok(mut process) => {
                    std::thread::spawn(move || {
                        let _ = process.wait();
                    });
                }
                Err(e) => eprintln!("Cannot start Loop-2 worker: {e}"),
            }
        } else {
            std::thread::spawn(move || {
                if let Err(e) = run_probe_worker(&source, &store) {
                    eprintln!("Loop-2 worker: {e}");
                }
            });
        }
    }

    /// Rebuild the current view from the latest log, never from a saved copy
    /// of the pre-probe frontier. Ordinary parent links include unrelated work.
    fn rollback_probe(&mut self, id: &str, failure: &ProbeFailure) -> Result<(), String> {
        if !self.tentative(id) {
            return Err(format!("Refusing Loop-2 rollback of non-tentative patch {id}"));
        }
        let mut rebuilt = KetRepo::new(self.genesis_graph.clone(), vec![]);
        let mut removed = vec![id.to_owned()];
        let entries: std::collections::BTreeMap<_, _> = self
            .log
            .entries
            .iter()
            .map(|entry| (entry.patch.id.as_str(), entry))
            .collect();
        let target = entries.get(id).ok_or("Missing probe target")?.index;
        for index in 1..=self.repo.frontier_index {
            let tips = self.repo.tip_patch_ids_at(&format!("F{index}"));
            let mut kept_patches = vec![];
            let mut trial_graph = rebuilt.graph.clone();
            for pid in tips {
                if pid == id || self.excised_patch_ids.contains(&pid) {
                    continue;
                }
                let entry = entries
                    .get(pid.as_str())
                    .ok_or_else(|| format!("Unknown patch {pid} in frontier history"))?;
                let trial = apply_patch_set(&trial_graph, std::slice::from_ref(&entry.patch));
                if !trial.structural_conflicts.is_empty()
                    || !trial.superpositions.is_empty()
                    || !trial.causal_conflicts.is_empty()
                {
                    if !self.tentative(&pid) || entry.index < target {
                        return Err(format!(
                            "Failed to replay committed patch {}: {} structural, {} superpositions, {} causal conflicts",
                            entry.patch.id,
                            trial.structural_conflicts.len(),
                            trial.superpositions.len(),
                            trial.causal_conflicts.len()
                        ));
                    }
                    removed.push(pid);
                } else {
                    trial_graph = trial.graph;
                    kept_patches.push(entry.patch.clone());
                }
            }
            if !kept_patches.is_empty() {
                replay_frontier_batch_on_repo(&self.registry, &mut rebuilt, &kept_patches)?;
            }
        }
        if rebuilt.landed_patches.len() + removed.len() + self.excised_patch_ids.len()
            != self.log.entries.len()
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

/// Drain tentative patches in log order.
///
/// A single worker lease spans the
/// unlocked probes. Before committing each result, recheck the prefix and
/// policy under the workspace lock. Release the lease under the same lock
/// when idle so a concurrent producer cannot miss a wake-up.
pub fn run_probe_worker(source: &Path, store: &Path) -> Result<(), String> {
    let dir = store.join(".ket");
    let lock = WorkspaceLock::acquire(&dir)?;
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
    loop {
        let lock = ws.lock_current()?;
        let job = ws.log.entries.iter().find(|e| ws.tentative(&e.patch.id));
        let Some(entry) = job.filter(|_| ws.tests.has_background_probes()) else {
            drop(worker);
            return Ok(());
        };
        let index = entry.index;
        let id = entry.patch.id.clone();
        let history = ws.history_hash(index + 1);
        let tests = ws.tests.clone();
        drop(lock);
        tests.require_trust()?;
        let audit = ws.log.verify_integrity(Some(&ws.keys));
        if !audit.ok {
            return Err(audit.errors.join(", "));
        }
        let mut prefix = KetRepo::new(ws.genesis_graph.clone(), vec![]);
        let mut prefix_entries = ws.log.entries[..=index]
            .iter()
            .filter(|entry| !ws.excised_patch_ids.contains(&entry.patch.id))
            .peekable();
        while prefix_entries.peek().is_some() {
            let next = format!("F{}", prefix.frontier_index + 1);
            let tips = ws.repo.tip_patch_ids_at(&next);
            let mut batch = Vec::new();
            if tips.is_empty() {
                if let Some(entry) = prefix_entries.next() {
                    batch.push(entry.patch.clone());
                }
            } else {
                for pid in &tips {
                    let Some(entry) = prefix_entries.peek().copied() else {
                        break;
                    };
                    if entry.patch.id != *pid {
                        return Err(format!("Inconsistent frontier {next} during probe replay"));
                    }
                    batch.push(prefix_entries.next().unwrap().patch.clone());
                }
                if batch.is_empty() {
                    if let Some(entry) = prefix_entries.next() {
                        batch.push(entry.patch.clone());
                    }
                }
            }
            replay_frontier_batch_on_repo(&ws.registry, &mut prefix, &batch)?;
        }
        let probe_policy = ws.sandbox_caps.apply_to_policy(
            ket_lang::SandboxPolicy::default()
                .with_unsafe_allow_unsandboxed(ws.unsafe_unsandboxed_witnesses),
        );
        let outcome =
            tests.probe_with_sandbox_detailed(&ws.registry, &prefix.graph, &probe_policy);
        let decision_lock = ws.lock_current()?;
        if !ws.tentative(&id)
            || ws.tests != tests
            || ws.log.entries.len() <= index
            || ws.history_hash(index + 1) != history
        {
            continue;
        }
        ws.disk_revision.set(None);
        match outcome {
            Ok(None) => ws.finality.settle(&id),
            Ok(Some(failure)) => ws.rollback_probe(&id, &failure)?,
            Err(error) => {
                if let Some(record) = ws.finality.records.get_mut(&id) {
                    record.reason = Some(error.clone());
                }
                ws.persist_metadata()?;
                return Err(error);
            }
        }
        let job = ws.reconcile(false)?;
        ws.publish_locked()?;
        drop(decision_lock);
        ws.run_decisions(job)?;
    }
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
