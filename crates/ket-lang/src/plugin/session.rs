use super::{ExternalPluginAdapter, SandboxPolicy, SandboxTelemetry};
use crate::sandbox::{spawn_sandboxed_interactive, SandboxBackend, SandboxedChild};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const IDLE: Duration = Duration::from_secs(60);

thread_local! {
    static LAUNCHER: Arc<()> = Arc::new(());
}

/// Bubblewrap's --die-with-parent follows the launching Linux thread, even
/// when the process-wide adapter survives a daemon runtime shutdown.
#[derive(Debug)]
struct Launcher(Option<std::sync::Weak<()>>);

impl Launcher {
    fn capture(backend: &str) -> Self {
        Self(
            (backend == SandboxBackend::LinuxBubblewrap.as_str())
                .then(|| LAUNCHER.with(Arc::downgrade)),
        )
    }

    fn alive(&self) -> bool {
        self.0
            .as_ref()
            .is_none_or(|owner| owner.strong_count() != 0)
    }
}

#[derive(Debug)]
struct Worker {
    launcher: Launcher,
    child: SandboxedChild,
    _scratch: tempfile::TempDir,
    policy: SandboxPolicy,
    last: Instant,
    sequence: u64,
    bind_graph: Option<ket_core::SemanticGraph>,
}

#[derive(Debug, Default)]
pub(super) struct Session(Arc<Mutex<Option<Worker>>>, OnceLock<()>);

impl Session {
    pub(super) fn invoke(
        &self,
        adapter: &ExternalPluginAdapter,
        method: &str,
        params: &Value,
        policy: &SandboxPolicy,
    ) -> Result<(Value, SandboxTelemetry), String> {
        self.exchange(adapter, method, params, policy, None)
    }

    pub(super) fn exchange(
        &self,
        adapter: &ExternalPluginAdapter,
        method: &str,
        params: &Value,
        policy: &SandboxPolicy,
        graph: Option<&ket_core::SemanticGraph>,
    ) -> Result<(Value, SandboxTelemetry), String> {
        let mut guard = self.0.lock().map_err(|e| e.to_string())?;
        let mut worker = if let Some(old) = guard
            .take()
            .filter(|w| &w.policy == policy && w.last.elapsed() < IDLE && w.launcher.alive())
        {
            old
        } else {
            let (scratch, program, args) = adapter.stage()?;
            let child = spawn_sandboxed_interactive(
                &program,
                &args.iter().map(String::as_str).collect::<Vec<_>>(),
                scratch.path(),
                policy,
            )
            .map_err(|e| e.to_string())?;
            self.1.get_or_init(|| {
                let weak = Arc::downgrade(&self.0);
                std::thread::spawn(move || {
                    let mut wait = IDLE;
                    loop {
                        std::thread::sleep(wait);
                        let Some(slot) = weak.upgrade() else { break };
                        let Ok(mut guard) = slot.lock() else { break };
                        let Some(worker) = guard.as_ref() else {
                            wait = IDLE;
                            continue;
                        };
                        wait = IDLE.saturating_sub(worker.last.elapsed());
                        if wait.is_zero() {
                            guard.take();
                            wait = IDLE;
                        }
                    }
                });
            });
            Worker {
                launcher: Launcher::capture(&child.telemetry().backend),
                child,
                _scratch: scratch,
                policy: policy.clone(),
                last: Instant::now(),
                sequence: 0,
                bind_graph: None,
            }
        };
        worker.sequence += 1;
        let mut request =
            json!({"jsonrpc":"2.0","id":worker.sequence,"method":method,"params":params});
        if let Some(graph) = graph {
            let context = &mut request["params"];
            let visible = |n: &ket_core::SemanticNode| {
                (n.language == adapter.pin.id || n.kind.is_polyglot_resource())
                    && !n.kind.is_secret()
                    && !n.is_opaque_scope()
            };
            if let Some(prev) = &worker.bind_graph {
                let changed = prev.diff_node_ids(graph);
                let mut updated = Vec::new();
                let mut removed = Vec::new();
                for id in changed {
                    if let Some(n) = graph.get_node(&id).filter(|n| visible(n)) {
                        updated.push(n);
                    } else if prev.get_node(&id).is_some_and(visible) {
                        removed.push(id);
                    }
                }
                context["upsert"] = json!(updated);
                context["remove"] = json!(removed);
            } else {
                context["nodes"] = json!(graph
                    .nodes
                    .values()
                    .filter(|n| visible(n))
                    .collect::<Vec<_>>());
            }
            worker.bind_graph = Some(graph.clone());
        }
        let start = Instant::now();
        let mut result = worker.reply(&request, policy, start)?;
        if method == "plugin/parse_files" && result["more"] == true {
            let expected = params["files"]
                .as_array()
                .ok_or("Missing input files")?
                .len();
            let mut files = Vec::new();
            loop {
                let page = result["files"].as_array_mut().ok_or("Invalid parse page")?;
                if page.is_empty() || page.len() > expected.saturating_sub(files.len()) {
                    return Err("Invalid parse page length".into());
                }
                files.append(page);
                if result["more"] != true {
                    break;
                }
                worker.sequence += 1;
                let next = json!({"jsonrpc":"2.0","id":worker.sequence,"method":"plugin/parse_next","params":{}});
                result = worker.reply(&next, policy, start)?;
            }
            result["files"] = Value::Array(files);
        }
        worker.last = Instant::now();
        let telemetry = worker.child.telemetry().clone();
        if !policy.bypass_verification_cache && !policy.has_redactions() {
            *guard = Some(worker);
        }
        Ok((result, telemetry))
    }
}

impl Worker {
    fn reply(
        &mut self,
        request: &Value,
        policy: &SandboxPolicy,
        start: Instant,
    ) -> Result<Value, String> {
        let line = request.to_string();
        let response = self
            .child
            .exchange(line, policy.timeout.saturating_sub(start.elapsed()))?;
        if response.len() > policy.max_output_bytes {
            return Err("Oversized plugin response".into());
        }
        let mut envelope: Value = serde_json::from_str(&response).map_err(|e| e.to_string())?;
        if envelope["jsonrpc"] != "2.0"
            || envelope["id"] != self.sequence
            || !envelope["error"].is_null()
        {
            let method = &request["method"];
            let detail: String = envelope["error"]["message"]
                .as_str()
                .unwrap_or("invalid envelope")
                .chars()
                .filter(|c| !c.is_control())
                .take(256)
                .collect();
            return Err(format!(
                "Invalid or rejected plugin response for {method}: {detail}"
            ));
        }
        envelope
            .get_mut("result")
            .map(Value::take)
            .ok_or_else(|| "Missing plugin result".into())
    }
}

#[cfg(test)]
mod tests {
    use super::{Launcher, SandboxBackend};

    #[test]
    fn bubblewrap_session_expires_with_its_launching_thread() {
        let (bound, independent) = std::thread::spawn(|| {
            let bound = Launcher::capture(SandboxBackend::LinuxBubblewrap.as_str());
            assert!(bound.alive());
            (bound, Launcher::capture("other"))
        })
        .join()
        .unwrap();
        assert!(!bound.alive());
        assert!(independent.alive());
    }
}
