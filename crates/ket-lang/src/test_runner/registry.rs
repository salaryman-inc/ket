//! Test runner plugin trait, registry, version validation, and overlap diagnostics.

use super::contract::{
    DiscoveryRequest, DiscoveryResponse, InvocationPlan, OverlapPolicy, ParseResultsRequest,
    ParseResultsResponse, PlanRequest, RunnerPluginIdentity, TestRunnerCapabilities,
    TestRunnerConfig,
};
use crate::sandbox::SandboxPolicy;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, RwLock};

/// Executable contract implemented by both first-party and signed external test runner plugins.
pub trait TestRunnerPlugin: Send + Sync + fmt::Debug {
    /// Stable plugin identifier (e.g. `"pytest"`, `"jest"`, `"vitest"`, `"cargo"`, `"unittest"`).
    fn id(&self) -> &str;

    /// Immutable version and digest identity used in cache keys and diagnostics.
    fn identity(&self) -> RunnerPluginIdentity;

    /// Negotiated plugin capabilities under `ket.test-runner/v1`.
    fn capabilities(&self) -> Result<TestRunnerCapabilities, String>;

    /// Discover test suites and cases from the authorized graph snapshot.
    fn discover(&self, request: &DiscoveryRequest) -> Result<DiscoveryResponse, String>;

    /// Translate Ket's selected targets into a validated invocation plan.
    fn plan(&self, request: &PlanRequest) -> Result<InvocationPlan, String>;

    /// Normalize process output and report files into structured per-suite/per-case outcomes.
    fn parse_results(&self, request: &ParseResultsRequest) -> Result<ParseResultsResponse, String>;

    /// Optional command template used to launch a sandboxed persistent warm worker process.
    ///
    /// Returns `(program, args, staging_bytes)` when the plugin supports persistent warm workers.
    fn warm_worker_launch(
        &self,
        _command: &[String],
        _options: &BTreeMap<String, String>,
    ) -> Result<Option<WarmWorkerLaunchSpec>, String> {
        Ok(None)
    }

    /// Optional sandbox policy validation or extension for this plugin.
    fn effective_sandbox_policy(&self, base: &SandboxPolicy) -> SandboxPolicy {
        base.clone()
    }
}

/// Launch specification for spawning a sandboxed persistent warm test runner worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmWorkerLaunchSpec {
    pub program: String,
    pub args: Vec<String>,
    /// Optional script/binary content staged inside the worker scratch directory before launch.
    pub staged_file: Option<(String, Vec<u8>)>,
    /// Stable digest identifying the worker implementation and toolchain for cache/invalidation.
    pub worker_fingerprint: String,
}

/// Registry holding first-party and signed external test runner plugins independently of
/// [`crate::LanguageAdapter`].
#[derive(Default)]
pub struct TestRunnerRegistry {
    plugins: RwLock<BTreeMap<String, Arc<dyn TestRunnerPlugin>>>,
}

impl fmt::Debug for TestRunnerRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ids: Vec<String> = self
            .plugins
            .read()
            .map_or_default(|guard| guard.keys().cloned().collect());
        f.debug_struct("TestRunnerRegistry")
            .field("plugins", &ids)
            .finish()
    }
}

impl Clone for TestRunnerRegistry {
    fn clone(&self) -> Self {
        let cloned = self
            .plugins
            .read()
            .map_or_default(|guard| guard.clone());
        Self {
            plugins: RwLock::new(cloned),
        }
    }
}

impl TestRunnerRegistry {
    /// Construct an empty test runner registry.
    pub fn empty() -> Self {
        Self {
            plugins: RwLock::new(BTreeMap::new()),
        }
    }

    /// Construct a registry preloaded with Ket's first-party test runner plugins
    /// (`pytest`, `jest`, `vitest`, `cargo`, and `blood` compatibility).
    pub fn with_first_party_defaults() -> Self {
        let registry = Self::empty();
        for plugin in super::builtin::first_party_plugins() {
            registry.register(plugin);
        }
        registry
    }

    /// Register or replace a test runner plugin by its ID.
    pub fn register(&self, plugin: Arc<dyn TestRunnerPlugin>) {
        if let Ok(mut guard) = self.plugins.write() {
            guard.insert(plugin.id().to_owned(), plugin);
        }
    }

    /// Look up a registered test runner plugin by ID.
    pub fn get(&self, id: &str) -> Option<Arc<dyn TestRunnerPlugin>> {
        self.plugins
            .read()
            .ok()
            .and_then(|guard| guard.get(id).cloned())
    }

    /// Return `true` when a plugin with `id` is registered.
    pub fn contains(&self, id: &str) -> bool {
        self.plugins
            .read()
            .is_ok_and(|guard| guard.contains_key(id))
    }

    /// List all registered plugin IDs in deterministic sorted order.
    pub fn list_ids(&self) -> Vec<String> {
        self.plugins
            .read()
            .map_or_default(|guard| guard.keys().cloned().collect())
    }

    /// Resolve a configured runner plugin and validate its `ket.test-runner/v1` capabilities.
    pub fn resolve_and_validate(
        &self,
        config_key: &str,
        config: &TestRunnerConfig,
    ) -> Result<(Arc<dyn TestRunnerPlugin>, TestRunnerCapabilities), String> {
        let plugin_id = config.resolved_plugin_id(config_key);
        let plugin = self.get(plugin_id).ok_or_else(|| {
            let available = self.list_ids().join(", ");
            format!(
                "Unavailable test runner plugin '{plugin_id}' (configured under '{config_key}'). \
                 Install and pin it via `ket plugin install {plugin_id}` in ket.plugins. \
                 Available plugins: [{available}]"
            )
        })?;
        let caps = plugin.capabilities()?;
        caps.validate(plugin_id)?;
        Ok((plugin, caps))
    }
}

/// Resolved binding between a discovered suite and the runner(s) authorized to execute it.
#[derive(Debug, Clone)]
pub struct OverlapCheckEntry<'a> {
    pub runner_key: &'a str,
    pub plugin_id: &'a str,
    pub file_path: &'a str,
    pub suite_id: &'a str,
    pub has_explicit_filter: bool,
}

/// Detect overlapping suite/file discovery across multiple enabled runners and enforce
/// explicit selection diagnostics under `overlap_policy`.
pub fn check_overlapping_discovery(
    entries: &[OverlapCheckEntry<'_>],
    overlap_policy: OverlapPolicy,
    explicit_suite_owners: &BTreeMap<String, String>,
) -> Result<(), String> {
    let mut by_path: BTreeMap<&str, Vec<&OverlapCheckEntry<'_>>> = BTreeMap::new();
    for entry in entries {
        by_path.entry(entry.file_path).or_default().push(entry);
    }

    let mut conflicts = Vec::new();
    for (file_path, claimants) in by_path {
        let distinct_runners: BTreeSet<&str> = claimants.iter().map(|c| c.runner_key).collect();
        if distinct_runners.len() <= 1 {
            continue;
        }
        if let Some(owner) = explicit_suite_owners.get(file_path) {
            if distinct_runners.contains(owner.as_str()) {
                continue;
            }
            return Err(format!(
                "Explicit suite owner '{owner}' for '{file_path}' did not discover that file (claimed by: {})",
                distinct_runners.into_iter().collect::<Vec<_>>().join(", ")
            ));
        }
        if overlap_policy == OverlapPolicy::RunAll {
            continue;
        }
        let all_explicitly_filtered = claimants.iter().all(|c| c.has_explicit_filter);
        if all_explicitly_filtered {
            continue;
        }
        let names = distinct_runners.into_iter().collect::<Vec<_>>().join(", ");
        conflicts.push(format!("'{file_path}' claimed by [{names}]"));
    }

    if conflicts.is_empty() {
        return Ok(());
    }
    Err(format!(
        "Overlapping test discovery detected: {}. \
         Disambiguate with per-runner `include`/`exclude` globs, `tests.suiteOwners`, \
         or set `tests.overlapPolicy = \"run_all\"` to intentionally run multiple frameworks on the same files.",
        conflicts.join("; ")
    ))
}
