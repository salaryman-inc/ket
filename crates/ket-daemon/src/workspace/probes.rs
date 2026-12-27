//! Loop 2. The signed log and durable tentative records are the work queue.
//! Workers never hold the daemon mutex or workspace lock during a probe.
use super::{KetWorkspaceServer, McpProfile, Transaction, WorkspaceLock};
use ket_core::{FinalityController, FinalityState, KetRepo};
use ket_lang::ProbeFailure;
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
        .map(|(_, record)| ("finality", serde_json::json!(record).to_string()))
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
            let base = rebuilt.frontier_index;
            let mut kept = vec![];
            for pid in tips {
                if pid == id || self.excised_patch_ids.contains(&pid) {
                    continue;
                }
                let entry = entries
                    .get(pid.as_str())
                    .ok_or_else(|| format!("Unknown patch {pid} in frontier history"))?;
                rebuilt.frontier_index = base;
                if let Err(e) = rebuilt.replay_committed_patch(entry.patch.clone()) {
                    if !self.tentative(&pid) || entry.index < target {
                        return Err(e);
                    }
                    removed.push(pid);
                } else {
                    kept.push(pid);
                }
            }
            rebuilt.frontier_index = base + usize::from(!kept.is_empty());
            if !kept.is_empty() {
                rebuilt.frontier_tips.insert(rebuilt.frontier_id(), kept);
            }
        }
        if rebuilt.landed_patches.len() + removed.len() + self.excised_patch_ids.len()
            != self.log.entries.len()
        {
            return Err("Incomplete frontier history, refusing Loop-2 rollback".into());
        }
        for pid in removed {
            self.excised_patch_ids.insert(pid.clone());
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
                self.finality.roll_back(&pid, &message, ce);
            } else {
                self.finality.excise(&pid, &message);
            }
        }
        rebuilt.pending_patches = std::mem::take(&mut self.repo.pending_patches);
        rebuilt.active_superpositions = std::mem::take(&mut self.repo.active_superpositions);
        rebuilt.active_causal_conflicts = std::mem::take(&mut self.repo.active_causal_conflicts);
        self.repo = rebuilt;
        self.envs.excise_patches(&self.excised_patch_ids);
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
    let mut ws =
        KetWorkspaceServer::load_locked(source.into(), store.into(), McpProfile::Full, &lock)?;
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
        for entry in &ws.log.entries[..=index] {
            if !ws.excised_patch_ids.contains(&entry.patch.id) {
                prefix.replay_committed_patch(entry.patch.clone())?;
            }
        }
        let probe_policy = ket_lang::SandboxPolicy::default()
            .with_unsafe_allow_unsandboxed(ws.unsafe_unsandboxed_witnesses);
        let outcome =
            tests.probe_with_sandbox_detailed(&ws.registry, &prefix.graph, &probe_policy);
        let _lock = ws.lock_current()?;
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
        ws.publish_locked()?;
    }
}
