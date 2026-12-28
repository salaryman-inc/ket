use super::{ExternalPluginAdapter, SandboxPolicy, SandboxTelemetry};
use crate::sandbox::{spawn_sandboxed_interactive, SandboxedChild};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const IDLE: Duration = Duration::from_secs(60);

#[derive(Debug)]
struct Worker {
    child: SandboxedChild,
    _scratch: tempfile::TempDir,
    policy: SandboxPolicy,
    last: Instant,
    sequence: u64,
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
        let mut guard = self.0.lock().map_err(|e| e.to_string())?;
        let mut worker = if let Some(old) = guard
            .take()
            .filter(|w| &w.policy == policy && w.last.elapsed() < IDLE)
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
                child,
                _scratch: scratch,
                policy: policy.clone(),
                last: Instant::now(),
                sequence: 0,
            }
        };
        worker.sequence += 1;
        let line = json!({"jsonrpc":"2.0","id":worker.sequence,"method":method,"params":params})
            .to_string();
        let response = worker.child.exchange(line, policy.timeout)?;
        if response.len() > policy.max_output_bytes {
            return Err("Oversized plugin response".into());
        }
        let envelope: Value = serde_json::from_str(&response).map_err(|e| e.to_string())?;
        if envelope["jsonrpc"] != "2.0"
            || envelope["id"] != worker.sequence
            || !envelope["error"].is_null()
        {
            return Err(format!("Invalid or rejected plugin response for {method}"));
        }
        let result = envelope
            .get("result")
            .ok_or("Missing plugin result")?
            .clone();
        worker.last = Instant::now();
        let telemetry = worker.child.telemetry().clone();
        if !policy.bypass_verification_cache && !policy.has_redactions() {
            *guard = Some(worker);
        }
        Ok((result, telemetry))
    }
}
