//! Independent, versioned test runner plugin contract (`ket.test-runner/v1`).
//!
//! Provides first-party and signed external runner execution, batching, sandboxed warm workers,
//! Cargo artifact reuse, and conformance verification.

pub mod builtin;
pub mod cargo_artifacts;
pub mod conformance;
pub mod contract;
pub mod executor;
pub mod external;
pub mod registry;
pub mod warm_worker;

pub use builtin::{
    first_party_plugins, BloodCompatRunnerPlugin, CargoRunnerPlugin, JestRunnerPlugin,
    PytestRunnerPlugin, VitestRunnerPlugin, FIRST_PARTY_RUNNER_VERSION,
};
pub use cargo_artifacts::{
    cargo_artifact_cache_len, clear_cargo_artifact_cache, parse_cargo_libtest_output,
    select_binaries_for_path, split_cargo_test_command, CargoArtifactAcquireResult,
    CompiledCargoBinary,
};
pub use conformance::{
    conformance_external_test_runner, run_test_runner_conformance, TestRunnerConformanceReport,
};
pub use contract::{
    path_matches_pattern, validate_discovery_response, validate_invocation_plan,
    validate_plugin_rel_path, BindingConfidence, DiscoveredCase, DiscoveredSuite,
    DiscoveryFileInput, DiscoveryRequest, DiscoveryResponse, DiscoverySymbolInput,
    InvocationBatch, InvocationPlan, NormalizedCaseResult, NormalizedSuiteReport, OverlapPolicy,
    ParseResultsRequest, ParseResultsResponse, PlanRequest, RunnerDiagnostic, RunnerExecutionMode,
    RunnerPluginIdentity, SelectedSuiteTarget, SemanticBinding, SourceLocation, TestGranularity,
    TestRunnerCapabilities, TestRunnerConfig, TestRunnerConformanceFixture, WarmRunRequest,
    WarmRunResponse, TEST_RUNNER_CAPABILITY, TEST_RUNNER_CONTRACT_VERSION,
};
pub use executor::{
    build_authorized_discovery_snapshot, discover_plugin_suite_infos,
    discover_plugin_suites_for_policy, resolve_configured_runners,
    verify_selected_suites_via_plugins, verify_suites_via_plugins, AuthorizedDiscoverySnapshot,
    ResolvedRunnerEntry,
};
pub use external::ExternalTestRunnerPlugin;
pub use registry::{
    check_overlapping_discovery, OverlapCheckEntry, TestRunnerPlugin, TestRunnerRegistry,
    WarmWorkerLaunchSpec,
};
pub use warm_worker::{
    compute_warm_worker_environment_fingerprint, retire_all_warm_test_workers,
    retire_warm_test_workers_for_actor, retire_warm_test_workers_for_store,
    run_on_warm_test_worker, warm_test_worker_stats, WarmTestWorkerKey, WarmTestWorkerPoolStats,
    WarmWorkerExecResult, PYTHON_PYTEST_WARM_WORKER_SCRIPT,
};
