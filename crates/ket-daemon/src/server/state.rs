use super::handle_json_rpc;
use crate::workspace::{KetWorkspaceServer, ReadTracking};
use ket_core::SemanticGraph;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::{broadcast, Mutex as AsyncMutex};

pub(super) const EVENT_CAPACITY: usize = 128;
pub(super) type Update = (&'static str, String);

/// A structurally shared graph and its matching metadata, published as one unit.
/// Reads never acquire the solver's workspace mutex or the cross-process file lock.
pub(super) struct Snapshot {
    pub(super) status: Value,
    pub(super) envs: Value,
    pub(super) frontier: String,
    pub(super) graph: SemanticGraph,
    pub(super) tips: Vec<String>,
    tracking: ReadTracking,
    excised: BTreeSet<String>,
    finality: ket_core::FinalityController,
    pub(super) revision: String,
}

impl Snapshot {
    pub(super) fn capture(ws: &mut KetWorkspaceServer) -> Result<Self, String> {
        Ok(Self {
            status: ws.call_tool_locked("ket_status", &Value::Null)?,
            envs: ws.call_tool_locked("ket_envs", &Value::Null)?,
            frontier: ws.repo.frontier_id(),
            graph: ws.repo.graph.clone(),
            tips: ws.repo.tip_patch_ids_at(&ws.repo.frontier_id()),
            tracking: ws.read_tracking.clone(),
            excised: ws.excised_patch_ids.clone(),
            finality: ws.finality.clone(),
            revision: ws.revision_id()?,
        })
    }
    pub(super) fn changes(&self, previous: &Self, events: &broadcast::Sender<Update>) {
        if self.frontier != previous.frontier {
            let _ = events.send(("frontier", self.frontier.clone()));
        }
        if self.status["activeSuperpositions"] != previous.status["activeSuperpositions"]
            || self.status["activeCausalConflicts"] != previous.status["activeCausalConflicts"]
        {
            let count = self.status["activeSuperpositions"]
                .as_array()
                .map_or(0, Vec::len);
            let data = json!({"frontier": self.frontier, "count": count});
            let _ = events.send(("superposition", data.to_string()));
        }
        if self.frontier == previous.frontier {
            if self.status["pendingPatches"] != previous.status["pendingPatches"] {
                let _ = events.send(("pending", self.frontier.clone()));
            }
            if self.envs != previous.envs {
                let _ = events.send(("envs", self.frontier.clone()));
            }
        }
        if self.excised != previous.excised {
            let _ = events.send((
                "excision",
                json!({"frontier":self.frontier,"count":self.excised.len()}).to_string(),
            ));
        }
        for update in crate::workspace::finality_events(&previous.finality, &self.finality) {
            let _ = events.send(update);
        }
    }
    fn read(&self, name: &str, args: &Value) -> Result<Value, String> {
        match name {
            "ket_status" | "ket_explore" => Ok(self.status.clone()),
            "ket_envs" => Ok(self.envs.clone()),
            "ket_read" => self.tracking.read(&self.graph, &self.frontier, args),
            _ => Err(format!("Not a snapshot tool: {name}")),
        }
    }
}

pub(super) struct Dispatcher {
    workspace: Arc<Mutex<KetWorkspaceServer>>,
    writer: Arc<AsyncMutex<()>>,
    snapshot: RwLock<Arc<Snapshot>>,
    tools: Vec<Value>,
    pub(super) events: broadcast::Sender<Update>,
}

impl Dispatcher {
    pub(super) fn new(workspace: Arc<Mutex<KetWorkspaceServer>>) -> Result<Self, String> {
        let (snapshot, tools) = {
            let mut ws = workspace.lock().map_err(|e| e.to_string())?;
            let _lock = ws.lock_current()?;
            (Snapshot::capture(&mut ws)?, ws.get_tool_definitions())
        };
        Ok(Self {
            workspace,
            writer: Arc::default(),
            snapshot: RwLock::new(Arc::new(snapshot)),
            tools,
            events: broadcast::channel(EVENT_CAPACITY).0,
        })
    }
    pub(super) fn snapshot(&self) -> Arc<Snapshot> {
        self.snapshot.read().unwrap().clone()
    }

    /// Serialize writers before dispatch to the blocking pool. A cancelled HTTP
    /// request still runs publication to completion after its operation commits.
    pub(super) async fn write<T: Send + 'static>(
        self: &Arc<Self>,
        operation: impl FnOnce(&mut KetWorkspaceServer) -> Result<T, String> + Send + 'static,
    ) -> Result<T, String> {
        let permit = self.writer.clone().lock_owned().await;
        let state = self.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut ws = state.workspace.lock().map_err(|e| e.to_string())?;
            let result = operation(&mut ws);
            let _lock = ws.lock_current()?;
            let previous = state.snapshot();
            if previous.revision != ws.revision_id()? {
                let current = Arc::new(Snapshot::capture(&mut ws)?);
                *state.snapshot.write().unwrap() = current.clone();
                current.changes(&previous, &state.events);
            }
            result
        })
        .await
        .map_err(|e| e.to_string())?
    }

    pub(super) async fn rpc(self: &Arc<Self>, req: Value) -> Result<Value, String> {
        if matches!(
            req["method"].as_str(),
            Some("resources/list" | "resources/templates/list" | "resources/read")
        ) {
            return Ok(super::resources::rpc(
                &self.snapshot(),
                &req,
                &mut BTreeSet::new(),
            ));
        }
        let name = req["params"]["name"].as_str().unwrap_or_default();
        if req["method"] != "tools/call"
            || matches!(name, "ket_read" | "ket_status" | "ket_explore" | "ket_envs")
        {
            let view = self.snapshot();
            return Ok(handle_json_rpc(&req, &self.tools, |tool, args| {
                view.read(tool, args)
            }));
        }
        let state = self.clone();
        self.write(move |ws| {
            Ok(handle_json_rpc(&req, &state.tools, |tool, args| {
                ws.call_tool(tool, args)
            }))
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slow_consumer_lags_instead_of_retaining_history() {
        let (tx, mut rx) = broadcast::channel::<Update>(EVENT_CAPACITY);
        for i in 0..=EVENT_CAPACITY {
            tx.send(("frontier", format!("F{i}"))).unwrap();
        }
        assert_eq!(tx.len(), EVENT_CAPACITY);
        assert!(matches!(
            rx.try_recv(),
            Err(broadcast::error::TryRecvError::Lagged(1))
        ));
    }
}
