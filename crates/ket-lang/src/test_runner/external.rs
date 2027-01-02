//! External signed test runner plugin adapter communicating over sandboxed `ket.plugin/v2`
//! JSON-RPC 2.0 using the versioned `ket.test-runner/v1` contract.

use super::contract::{
    DiscoveryRequest, DiscoveryResponse, InvocationPlan, ParseResultsRequest, ParseResultsResponse,
    PlanRequest, RunnerPluginIdentity, TestRunnerCapabilities, TEST_RUNNER_CONTRACT_VERSION,
};
use super::registry::{TestRunnerPlugin, WarmWorkerLaunchSpec};
use crate::plugin::{ExternalPluginAdapter, V2};
use crate::sandbox::SandboxPolicy;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, OnceLock};

/// External test runner plugin backed by a verified, sandboxed [`ExternalPluginAdapter`].
#[derive(Debug, Clone)]
pub struct ExternalTestRunnerPlugin {
    adapter: Arc<ExternalPluginAdapter>,
    caps: OnceLock<TestRunnerCapabilities>,
}

impl ExternalTestRunnerPlugin {
    /// Wrap a verified [`ExternalPluginAdapter`] and negotiate `ket.test-runner/v1` capabilities.
    pub fn new(adapter: Arc<ExternalPluginAdapter>) -> Result<Self, String> {
        let plugin = Self {
            adapter,
            caps: OnceLock::new(),
        };
        let _ = plugin.capabilities()?;
        Ok(plugin)
    }

    /// Borrow the underlying verified plugin adapter.
    pub fn adapter(&self) -> &ExternalPluginAdapter {
        &self.adapter
    }
}

impl TestRunnerPlugin for ExternalTestRunnerPlugin {
    fn id(&self) -> &str {
        &self.adapter.pin().id
    }

    fn identity(&self) -> RunnerPluginIdentity {
        let caps = self.caps.get();
        RunnerPluginIdentity {
            plugin_id: self.adapter.pin().id.clone(),
            plugin_version: caps.map_or_else(|| "unknown".to_owned(), |c| c.plugin_version.clone()),
            contract_version: caps.map_or_else(
                || TEST_RUNNER_CONTRACT_VERSION.to_owned(),
                |c| c.contract_version.clone(),
            ),
            framework: caps.map_or_else(
                || self.adapter.pin().id.clone(),
                |c| c.framework.clone(),
            ),
            artifact_sha512: Some(self.adapter.pin().expected_sha512.clone()),
            first_party: false,
        }
    }

    fn capabilities(&self) -> Result<TestRunnerCapabilities, String> {
        if let Some(caps) = self.caps.get() {
            return Ok(caps.clone());
        }
        let outer = self.adapter.capabilities()?;
        if outer.protocol != V2 {
            return Err(format!(
                "Test runner plugin '{}' uses unsupported transport protocol '{}' (expected '{V2}')",
                self.adapter.pin().id,
                outer.protocol
            ));
        }
        let runner_caps = outer.test_runner.ok_or_else(|| {
            format!(
                "Plugin '{}' did not advertise `testRunner` capabilities in plugin/capabilities",
                self.adapter.pin().id
            )
        })?;
        runner_caps.validate(&self.adapter.pin().id)?;
        let _ = self.caps.set(runner_caps.clone());
        Ok(runner_caps)
    }

    fn discover(&self, request: &DiscoveryRequest) -> Result<DiscoveryResponse, String> {
        self.adapter
            .invoke_rpc_typed("test_runner/discover", request)
    }

    fn plan(&self, request: &PlanRequest) -> Result<InvocationPlan, String> {
        self.adapter.invoke_rpc_typed("test_runner/plan", request)
    }

    fn parse_results(&self, request: &ParseResultsRequest) -> Result<ParseResultsResponse, String> {
        self.adapter
            .invoke_rpc_typed("test_runner/parse_results", request)
    }

    fn warm_worker_launch(
        &self,
        command: &[String],
        options: &BTreeMap<String, String>,
    ) -> Result<Option<WarmWorkerLaunchSpec>, String> {
        let caps = self.capabilities()?;
        if !caps.supports_persistent_worker {
            return Ok(None);
        }
        let pin = self.adapter.pin();
        let entry_path = Path::new(&pin.entry_path);
        let bytes = fs::read(entry_path)
            .map_err(|e| format!("Read test runner plugin '{}': {e}", pin.id))?;
        let actual_sha = crate::sha512_hex(&bytes);
        if !actual_sha.eq_ignore_ascii_case(&pin.expected_sha512) {
            return Err(format!(
                "Test runner plugin '{}' SHA-512 mismatch while launching warm worker",
                pin.id
            ));
        }
        let orig_name = entry_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("test_runner_plugin")
            .to_owned();
        let (runtime_opt, runtime_args) = self.adapter.effective_runtime();
        let (program, mut args) = if let Some(runtime) = runtime_opt {
            let mut a = runtime_args;
            a.push("{STAGED_WORKER}".to_owned());
            (runtime, a)
        } else {
            ("{STAGED_WORKER}".to_owned(), runtime_args)
        };
        if !args.iter().any(|a| a == "--warm-worker") {
            args.push("--warm-worker".to_owned());
        }
        let mut h = Sha256::new();
        h.update(b"ket-ext-test-warm-worker-v1:");
        h.update(pin.id.as_bytes());
        h.update([0u8]);
        h.update(pin.expected_sha512.as_bytes());
        h.update([0u8]);
        for c in command {
            h.update(c.as_bytes());
            h.update([0u8]);
        }
        for (k, v) in options {
            h.update(k.as_bytes());
            h.update(*b"=");
            h.update(v.as_bytes());
            h.update([0u8]);
        }
        Ok(Some(WarmWorkerLaunchSpec {
            program,
            args,
            staged_file: Some((orig_name, bytes)),
            worker_fingerprint: hex::encode(h.finalize()),
        }))
    }

    fn effective_sandbox_policy(&self, base: &SandboxPolicy) -> SandboxPolicy {
        base.clone()
    }
}
