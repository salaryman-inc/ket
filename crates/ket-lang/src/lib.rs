mod assets;
pub mod blood;
pub use blood::BloodLanguageAdapter;
pub mod cache;
pub mod canonical_cache;
pub mod chunk_pack;
pub mod chunk_store;
pub mod contracts;
mod files;
pub mod filesystem;
mod formatters;
pub mod storage_codec;
pub mod source_merge;
pub mod text_merge;
pub use assets::{
    asset_bytes, asset_bytes_with_store, asset_node, asset_node_from_blob_ref, binary_asset_digest,
    encode_legacy_binary_asset_body, is_binary_or_large_asset, legacy_binary_asset_digest,
    stable_creation_asset_id, try_asset_node, try_asset_node_from_file, try_asset_node_with_store,
    write_asset_with_store, BINARY_INLINE_THRESHOLD, LEGACY_BLOB_PREFIX,
};
pub use chunk_pack::{
    verify_chunk_pack_exhaustive, ChunkPackEntryKind, ChunkPackIndex, CHUNK_PACK_THRESHOLD,
};
pub use chunk_store::{ChunkBlobReader, ChunkStore, STREAMING_INGEST_THRESHOLD_BYTES};

/// Compress a single contiguous block using `zstd` at `level`.
pub fn zstd_compress_block(bytes: &[u8], level: i32) -> Result<Vec<u8>, String> {
    zstd::bulk::compress(bytes, level).map_err(|e| format!("zstd compress: {e}"))
}

/// Decompress a single `zstd`-compressed block with a strict upper bound of `capacity` bytes.
pub fn zstd_decompress_block(bytes: &[u8], capacity: usize) -> Result<Vec<u8>, String> {
    zstd::bulk::decompress(bytes, capacity).map_err(|e| format!("zstd decompress: {e}"))
}

/// Reusable `zstd` block decompressor avoiding per-block context allocation on hot loops.
pub struct ZstdBlockDecompressor {
    inner: zstd::bulk::Decompressor<'static>,
}

impl std::fmt::Debug for ZstdBlockDecompressor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZstdBlockDecompressor").finish_non_exhaustive()
    }
}

impl ZstdBlockDecompressor {
    /// Allocate a reusable `zstd` decompression context.
    pub fn new() -> Result<Self, String> {
        let inner =
            zstd::bulk::Decompressor::new().map_err(|e| format!("zstd decompressor init: {e}"))?;
        Ok(Self { inner })
    }

    /// Decompress `bytes` into `dst` (reusing `dst`'s allocation), verifying exact output length
    /// `expected_len`.
    pub fn decompress_into(
        &mut self,
        bytes: &[u8],
        dst: &mut Vec<u8>,
        expected_len: usize,
    ) -> Result<(), String> {
        dst.clear();
        if dst.capacity() < expected_len {
            dst.reserve(expected_len - dst.len());
        }
        let written = self
            .inner
            .decompress_to_buffer(bytes, dst)
            .map_err(|e| format!("zstd decompress: {e}"))?;
        if written != expected_len {
            return Err(format!(
                "zstd block size mismatch: expected {expected_len}, got {written}"
            ));
        }
        Ok(())
    }
}
pub use storage_codec::{
    build_chunk_tree, fastcdc_boundaries, fastcdc_boundaries_with_params, fastcdc_next_cut,
    infer_media_type, sha512_hex, validate_sha512_hex, verify_chunk_tree, zstd_compress_delta,
    zstd_decompress_delta, ChunkLeaf, ChunkManifest, ChunkResolver, ChunkTree, DecomposedBlob,
    FastCdcCodec, RawBlobCodec, StorageCodec, StorageCodecRegistry, StorageRecipe,
    ZstdCausalDeltaCodec, CHUNK_MANIFEST_VERSION, CODEC_ID_FASTCDC, CODEC_ID_RAW,
    CODEC_ID_ZSTD_DELTA, DEFAULT_MAX_DELTA_CHAIN_DEPTH, DEFAULT_ZSTD_DELTA_LEVEL,
    FASTCDC_AVG_SIZE, FASTCDC_MAX_SIZE, FASTCDC_MIN_SIZE, MAX_ZSTD_WINDOW_LOG,
    ZSTD_DELTA_LOW_REUSE_DENOMINATOR, ZSTD_DELTA_LOW_REUSE_NUMERATOR,
};
pub use files::{
    output_path, project_files, resolve_output_file, verify_canonical_parent_within_root,
    write_output_file, ProjectIgnores,
};
pub use filesystem::{
    classify_apfs_errno, classify_io_error, classify_linux_ficlone_errno,
    classify_windows_refs_error, default_clone_backend, force_copy_env_enabled,
    is_generated_transient_ket_fs_file, native_clone_backend, parse_transient_ket_fs_file,
    probe_filesystem_capabilities, probe_filesystem_capabilities_with, probe_filesystem_space,
    redact_path_for_logs, sweep_interrupted_staging, sweep_stale_interrupted_staging_in_dirs,
    ApfsCloneBackend, CapabilityAssessment, CapabilityCache, CapabilityCacheConfig,
    CapabilityStatus, CloneAttemptRecord, CloneAttemptResult, CloneBackend, CloneBackendChain,
    CloneFailure, CloneFailureKind, CloneOutcome, DataClass, EffectiveStrategies, FallbackReason,
    FileConfidentiality, FileMaterializeRequest, FilesystemCapabilityReport,
    FilesystemMaterializer, FilesystemSpaceInfo, ForcedFallbackCloneBackend,
    ImmutabilityMechanism, LinuxFicloneBackend, MaterializationError, MaterializationErrorKind,
    MaterializationOutcome, MaterializationStrategy, MaterializerConfig, MaterializerPolicy,
    OsVolumeDetector, PathAccessStatus, PermissionPolicy, ProbeOptions, RecordingCloneBackend,
    SharedCapabilityCache, SourceImmutabilityProof, StrategyDecision, StreamMaterializeRequest,
    SweepReport, ToolLinkSemantics, TransientKetFsArtifact, TransientKetFsKind,
    UnsupportedCloneBackend, VolumeDetector, VolumeRelationship, WindowsRefsCloneBackend,
    APFS_BACKEND_ID, DEFAULT_TRANSIENT_STALE_AFTER, FILESYSTEM_REPORT_SCHEMA_VERSION,
    FORCE_COPY_ENV, LINUX_FICLONE_BACKEND_ID, PROBE_FILE_PREFIX, STAGING_FILE_PREFIX,
    WINDOWS_REFS_BACKEND_ID,
};
pub mod migration_witness;
pub mod official;
pub mod plugin;
pub mod probes;
pub mod python;
pub mod registry;
pub mod replay;
pub mod resource;
pub mod resource_markdown;
pub mod resource_structured;
pub mod rust_lang;
pub use formatters::ProjectionFormatters;
pub mod sandbox;
pub mod semantic_key;
pub mod derived;
pub mod secrets;
pub mod streaming_ingest;
pub mod stubs;
pub mod surgical;
pub mod svelte;
pub mod tauri_bridge;
pub mod ts;
mod verification;
pub mod warm;
pub mod worker_pool;
pub mod suites;
pub mod test_runner;

pub use cache::{
    inspect_cache_dir, prune_cache_dir_to_recent, sandbox_policy_bypass_reason,
    sandbox_policy_fingerprint, sandbox_policy_is_cacheable, CacheInspection, CacheLookupResult,
    CachedVerificationPayload, DeterminismTier, NonDeterminismPolicy, VerificationCache,
    VerificationCacheConfig, VerificationCacheKey, VerificationCacheStats,
};
pub use canonical_cache::{
    CanonicalProjectionCache, CanonicalProjectionCacheEntry, CanonicalProjectionCacheKey,
    CanonicalProjectionCacheStats, CANONICAL_PROJECTION_CACHE_SCHEMA_VERSION,
};
pub use contracts::{
    extract_http_client_calls, extract_http_route_handlers, link_graphql_contracts,
    link_openapi_contracts, link_sql_prisma_contracts, normalize_route_path,
};
pub use migration_witness::compile_data_witness_for_node;
pub use plugin::{
    CanonicalFormatOutput, ExternalPluginAdapter, ExternalPluginCapabilities,
    PLUGIN_PROTOCOL_VERSION,
};
pub use probes::{
    build_pinned_regression_witness, execute_behavioral_probe, format_counterexample_summary,
    parse_counterexample, resolve_probe_target_nodes, validate_non_vacuous_witness_code,
    BehavioralProbeConfig, ProbeFailure, ProbeRunnerKind,
};
pub use python::PythonLanguageAdapter;
pub use registry::{
    find_bind_target, group_module_nodes_by_path, verify_external_plugin_digest, BoundSymbol,
    ExternalLanguagePluginPin, IncrementalRelinkReport, LanguageAdapter, LanguageBindRequest,
    LanguageBindResult, LanguageIngestArcs, LanguageIngestNodes, LanguageIngestOutput,
    LanguageIngestStreamStats, LanguageRegistry, PolyglotIngestSummary,
    PolyglotResourceLinkResult, StreamingPolyglotSummary,
};
pub use replay::{
    collect_touched_node_ids, relink_advanced_frontier_on_repo, replay_frontier_batch_on_graph,
    replay_frontier_batch_on_repo,
};
pub use resource::{
    adapter_id_from_language, apply_resource_link_result, create_default_resource_registry,
    evaluate_resource_witnesses, link_resource_contracts, normalize_media_type,
    resource_language_for_adapter, OpaqueBlobResourceAdapter, ProjectedResource, ResourceAdapter,
    ResourceBindResult, ResourceDiffSummary, ResourceIngestInput, ResourceIngestOutput,
    ResourceRegistry, ResourceRegistryRelationshipProvider, RESOURCE_ADAPTER_MARKDOWN,
    RESOURCE_ADAPTER_OPAQUE, RESOURCE_ADAPTER_STRUCTURED, RESOURCE_LANGUAGE_PREFIX,
};
pub use resource_markdown::{
    bind_markdown_links_in_graph, extract_markdown_code_symbol_mentions, extract_markdown_link_edges,
    extract_markdown_links, markdown_block_id, markdown_doc_id, markdown_module_name,
    plan_markdown_link_updates, relative_link_path, render_markdown_body_with_moved_links,
    verify_markdown_references, DocLinkKind, ExtractedDocLink, MarkdownProseResourceAdapter,
    ProseFormat, DOC_LINKS_WITNESS_ID,
};
pub use resource_structured::{
    structured_doc_id, structured_entry_id, structured_module_name, verify_structured_contracts,
    StructuredDataResourceAdapter, StructuredFormat, LOCALE_PARITY_WITNESS_ID,
    SCHEMA_CONTRACT_WITNESS_ID, STRUCTURED_BLOB_OFFLOAD_THRESHOLD,
};
pub use rust_lang::RustLanguageAdapter;
pub use sandbox::{
    aggregate_sandbox_telemetry, is_cancelled, merge_sandbox_telemetry, probe_sandbox_capabilities,
    probe_sandbox_capabilities_uncached, request_cancel, run_sandboxed_stdio_with_policy,
    run_sandboxed_witness, run_sandboxed_witness_with_policy, safe_cargo_mount_paths,
    spawn_sandboxed_interactive, unsafe_unsandboxed_env_enabled, CancelFlag, SandboxBackend,
    SandboxCapabilities, SandboxPolicy, SandboxSpawnError, SandboxedChild, WitnessExecOutput,
    DEFAULT_CARGO_TIMEOUT, DEFAULT_COMPILER_MEMORY_BYTES, DEFAULT_COMPILER_TIMEOUT,
    DEFAULT_MAX_MEMORY_BYTES, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_MAX_PROCESSES,
    DEFAULT_WITNESS_TIMEOUT, DEFAULT_WORKER_REQUEST_TIMEOUT, UNSAFE_UNSANDBOXED_ENV,
};
pub use secrets::{
    evaluate_secret_and_env_witnesses, evaluate_secret_and_env_witnesses_with_context,
    extract_env_var_refs, is_client_bundle_node, is_env_asset, link_env_contracts,
    render_redacted_env_projection, scan_graph_for_plaintext_secrets,
    scan_text_for_plaintext_secrets, scrub_secrets_from_text, scrub_verification_result,
    scrub_verification_result_with_registry, validate_env_contracts,
    validate_env_contracts_with_context, EnvContractViolation, EnvContractViolationKind,
    EnvVarReference, SecretLeakFinding, TrackSecretCheckContext, ENV_CONTRACT_WITNESS_ID,
    SCRUBBED_SECRET_PLACEHOLDER, SECRET_SCANNER_WITNESS_ID,
};
pub use semantic_key::{
    derive_inputs_semantic_keys, derive_node_semantic_key, derive_nodes_semantic_keys,
    filter_witnesses_for_semantic_diff, node_matches_op_semantically, node_semantic_key,
    nodes_semantically_equal, nodes_signatures_semantically_equal,
    select_semantic_witnesses_for_patches, semantic_diff_node_ids, SemanticDiffPartition,
    SemanticKeyCache, SemanticKeyCacheStats, SEMANTIC_KEY_CACHE_SCHEMA_VERSION,
};
pub use streaming_ingest::{
    resolve_builtin_links_streaming, StagedCrossFileLinks, StagedNodeDelta, StagedNodeRecord,
    StagedNodeSpool, StagedRepoIngest, StreamingRepoSummary,
};
pub use stubs::{
    contract_stub_file_path, project_contract_stub_module, project_contract_stub_module_for_nodes,
    project_contract_stub_modules, render_node_contract_stub, render_node_meta_contract_stub,
    stub_ts_import_specifier,
};
pub use verification::validate_project_dep_dir;
pub use svelte::SvelteLanguageAdapter;
pub use tauri_bridge::{
    extract_tauri_invoke_calls, is_rust_tauri_command_handler, link_tauri_commands,
};
pub use ts::{
    project_asset_nodes, verify_ts_syntax_and_witnesses,
    verify_ts_syntax_and_witnesses_with_sandbox, TypeScriptLanguageAdapter,
};
pub use warm::{is_graph_typecheck_cached_clean, WarmVerificationPool, WarmVerifier};
pub use worker_pool::{
    compute_trust_boundary_digest, current_worker_scope, current_worker_scope_checked,
    enter_service_worker_thread, enter_worker_scope, is_service_worker_thread,
    live_worker_snapshots, mark_service_worker_thread, next_idle_worker_deadline,
    register_worker_lifecycle_notifier, retire_actor_workers, retire_all_idle_workers,
    retire_expired_idle_workers, retire_pressure_idle_workers, retire_store_workers,
    retire_trust_boundary_workers, scoped_worker_diagnostics, set_worker_pool_policy,
    worker_pool_policy, worker_pool_telemetry, LiveWorkerSnapshot, ScopedWorkerDiagnostics,
    ServiceWorkerThreadGuard, WorkerIsolationScope, WorkerLifecycleNotifier, WorkerPoolPolicy,
    WorkerPoolTelemetry, WorkerRetireReason, WorkerScopeGuard,
};

use std::sync::Arc;

/// Create the default lazy-loading `LanguageRegistry`.
///
/// Registers standalone language workers lazily so pure TS repos
/// never instantiate Rust/Svelte/Python adapters, while polyglot repos (such as Tauri)
/// unify all present languages into ONE `SemanticGraph` with Tauri IPC edges.
pub fn create_default_language_registry() -> LanguageRegistry {
    let mut registry = LanguageRegistry::new();
    registry.register_lazy("ts", official::extensions("ts"), || {
        Arc::new(TypeScriptLanguageAdapter)
    });
    registry.register_lazy("py", &[".py"], || Arc::new(PythonLanguageAdapter));
    registry.register_lazy("svelte", &[".svelte"], || Arc::new(SvelteLanguageAdapter));
    registry.register_lazy("blood", official::extensions("blood"), || {
        Arc::new(BloodLanguageAdapter)
    });
    registry.register_lazy("rs", &[".rs"], || Arc::new(RustLanguageAdapter));
    registry.register_builtin_resource_linker(link_tauri_commands);
    registry.register_builtin_resource_linker(link_openapi_contracts);
    registry.register_builtin_resource_linker(link_sql_prisma_contracts);
    registry.register_builtin_resource_linker(link_graphql_contracts);
    registry.register_builtin_resource_linker(link_env_contracts);
    registry
}

#[cfg(test)]
mod tests {
    use super::*;
    use ket_core::{apply_patch_set, Assumption, CausalPatch, EdgeKind, GraphOp, NodeKind, Witness};
    use sha2::{Digest, Sha512};
    use std::fs;
    use std::path::PathBuf;

    fn make_patch(
        id: &str,
        author: &str,
        assumes: Vec<Assumption>,
        mutates: Vec<GraphOp>,
    ) -> CausalPatch {
        CausalPatch {
            metadata: std::collections::BTreeMap::new(),
            id: id.to_string(),
            author: author.to_string(),
            intent: id.to_string(),
            goal_id: None,
            base_frontier: "F0".to_string(),
            parents: vec![],
            assumes,
            mutates,
            witnesses: vec![],
            principal: None,
            signature: None,
            read_deps: vec![],
            removed_witnesses: vec![],
            co_signed: false,
            authorization: None,
        }
    }

    #[test]
    fn lazy_registry_loads_only_ts_and_verifies_sha512_plugin_pin() {
        let sample_src =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/typescript/basic");
        let reg = create_default_language_registry();
        let ingested = reg.ingest_polyglot_repo(&sample_src).unwrap();
        assert_eq!(ingested.languages_detected, vec!["ts"]);
        assert!(reg.is_loaded("ts"));
        assert!(!reg.is_loaded("rs"));
        assert!(!reg.is_loaded("svelte"));
        assert!(!reg.is_loaded("py"));
        assert!(!reg.is_loaded("blood"));
        assert!(ingested.nodes_extracted >= 10);

        let tmp = tempfile::tempdir().unwrap();
        let plugin_path = tmp.path().join("ket-lang-go.wasm");
        let bytes = b"fake-wasm-plugin-binary";
        fs::write(&plugin_path, bytes).unwrap();
        let mut h = Sha512::new();
        h.update(bytes);
        let expected = hex::encode(h.finalize());

        let pin = ExternalLanguagePluginPin {
            id: "go".to_string(),
            extensions: vec![".go".to_string()],
            entry_path: plugin_path.to_string_lossy().to_string(),
            expected_sha512: expected,
        };
        assert!(verify_external_plugin_digest(&pin).is_ok());

        fs::write(&plugin_path, b"tampered-wasm").unwrap();
        assert!(verify_external_plugin_digest(&pin).is_err());
    }

    #[test]
    fn ingests_nextjs_app_router_directives_paths_and_opaque_assets_via_oxc() {
        let tmp = tempfile::tempdir().unwrap();
        let out_dir = tempfile::tempdir().unwrap();
        let root = tmp.path();

        fs::create_dir_all(root.join("src/lib")).unwrap();
        fs::create_dir_all(root.join("src/components")).unwrap();
        fs::create_dir_all(root.join("src/app/orders/[id]")).unwrap();
        fs::create_dir_all(root.join("src/styles")).unwrap();

        fs::write(
            root.join("tsconfig.json"),
            r#"{"compilerOptions":{"strict":true,"jsx":"preserve","baseUrl":".","paths":{"@/*":["./src/*"]}}}"#,
        )
        .unwrap();
        fs::write(
            root.join("src/lib/format.ts"),
            "export function formatCents(cents: number): string {\n  return \"$\" + (cents / 100).toFixed(2);\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/components/PriceTag.tsx"),
            "\"use client\";\nimport { formatCents } from \"@/lib/format\";\n\nexport function PriceTag(props: { cents: number }): string {\n  return formatCents(props.cents);\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src/app/orders/[id]/page.tsx"),
            "import { formatCents } from \"@/lib/format\";\nimport { PriceTag } from \"@/components/PriceTag\";\n\nexport function OrderPage(id: string, cents: number): string {\n  return `${id}: ${PriceTag({ cents })} (${formatCents(cents)})`;\n}\n",
        )
        .unwrap();
        let css = "body { background: #0b0e14; color: #e6edf7; }\n";
        fs::write(root.join("src/styles/globals.css"), css).unwrap();

        let adapter = TypeScriptLanguageAdapter;
        let out = adapter.ingest(&root.join("src")).unwrap();
        assert_eq!(out.files_ingested, 3);
        assert_eq!(out.assets_ingested, 1);

        let fmt = out
            .graph
            .nodes
            .values()
            .find(|n| n.name == "formatCents")
            .unwrap();
        let renamed = apply_patch_set(
            &out.graph,
            &[make_patch(
                "p_ren",
                "agent-ui",
                vec![],
                vec![GraphOp::RenameSymbol {
                    node_id: fmt.id.clone(),
                    new_name: "formatMoney".to_string(),
                }],
            )],
        );
        adapter.export_to_dir(&renamed.graph, out_dir.path()).unwrap();

        let tag_out = fs::read_to_string(out_dir.path().join("components/PriceTag.tsx")).unwrap();
        let page_out =
            fs::read_to_string(out_dir.path().join("app/orders/[id]/page.tsx")).unwrap();
        for (path, projected) in [
            ("src/components/PriceTag.tsx", tag_out),
            ("src/app/orders/[id]/page.tsx", page_out),
        ] {
            let original = fs::read_to_string(root.join(path)).unwrap();
            assert_eq!(
                projected,
                original.replace("formatCents", "formatMoney"),
                "{path}"
            );
        }
        assert_eq!(
            fs::read_to_string(out_dir.path().join("styles/globals.css")).unwrap(),
            css
        );
    }

    #[test]
    fn tauri_polyglot_rust_svelte_commutation_rustc_witness_and_cross_language_causal_conflict() {
        let tmp = tempfile::tempdir().unwrap();
        let out_dir = tempfile::tempdir().unwrap();
        let root = tmp.path();

        fs::create_dir_all(root.join("src-tauri/src")).unwrap();
        fs::create_dir_all(root.join("src/routes")).unwrap();

        fs::write(
            root.join("src-tauri/src/pricing.rs"),
            "/// Compute sales tax in cents.\npub fn compute_tax(subtotal: i64) -> i64 {\n    subtotal * 8 / 100\n}\n",
        )
        .unwrap();
        fs::write(
            root.join("src-tauri/src/commands.rs"),
            "use crate::pricing::compute_tax;\n\n#[tauri::command]\npub fn quote_order(order_id: String, subtotal: i64) -> i64 {\n    let _ = order_id;\n    subtotal + compute_tax(subtotal)\n}\n",
        )
        .unwrap();
        let style_block = "<style>\n  .panel { border: 1px solid #30363d; }\n</style>";
        fs::write(
            root.join("src/routes/OrderPanel.svelte"),
            format!(
                "<script lang=\"ts\">\nimport {{ invoke }} from \"@tauri-apps/api/core\";\n\nexport function formatQuote(cents: number): string {{\n  return \"$\" + (cents / 100).toFixed(2);\n}}\n\nexport async function submitOrder(orderId: string, subtotal: number): Promise<string> {{\n  const total = await invoke<number>(\"quote_order\", {{ order_id: orderId, subtotal }});\n  return formatQuote(total);\n}}\n</script>\n\n<div class=\"panel\">\n  <span>{{formatQuote(1000)}}</span>\n</div>\n\n{style_block}\n"
            ),
        )
        .unwrap();

        let reg = create_default_language_registry();
        let ingested = reg.ingest_polyglot_repo(root).unwrap();
        assert_eq!(ingested.languages_detected, vec!["rs", "svelte"]);
        assert_eq!(ingested.polyglot_resources_linked, 1);

        let base = ingested.graph;
        let tauri_node = base.get_node("tauri_cmd_quote_order").unwrap();
        assert_eq!(tauri_node.kind, NodeKind::TauriCommand);

        let rs_cmd = base
            .nodes
            .values()
            .find(|n| n.language == "rs" && n.name == "quote_order")
            .unwrap();
        let sv_submit = base
            .nodes
            .values()
            .find(|n| n.language == "svelte" && n.name == "submitOrder")
            .unwrap();
        assert!(rs_cmd
            .edges
            .iter()
            .any(|e| e.to == "tauri_cmd_quote_order" && e.kind == EdgeKind::Implements));
        assert!(sv_submit
            .edges
            .iter()
            .any(|e| e.to == "tauri_cmd_quote_order" && e.kind == EdgeKind::UsesResource));

        let rs_adapter = reg.get_adapter("rs").unwrap();
        let sv_adapter = reg.get_adapter("svelte").unwrap();

        let rs_tax = base
            .nodes
            .values()
            .find(|n| n.language == "rs" && n.name == "compute_tax")
            .unwrap();
        let rs_merged = apply_patch_set(
            &base,
            &[
                make_patch(
                    "p_rs_ren",
                    "a",
                    vec![],
                    vec![GraphOp::RenameSymbol {
                        node_id: rs_tax.id.clone(),
                        new_name: "calculate_sales_tax".to_string(),
                    }],
                ),
                make_patch(
                    "p_rs_mut",
                    "b",
                    vec![],
                    vec![GraphOp::MutateBody {
                        node_id: rs_tax.id.clone(),
                        new_body: "pub fn @{self}(subtotal: i64) -> i64 {\n    subtotal * 10 / 100\n}"
                            .to_string(),
                        new_edges: vec![],
                        new_symbol_spans: None,
                        new_blob_ref: None,
                    }],
                ),
            ],
        );
        assert!(rs_merged.superpositions.is_empty());
        assert!(rs_merged.causal_conflicts.is_empty());

        let rust_verify = rs_adapter
            .verify(
                &rs_merged.graph,
                &[Witness {
                    id: "w_rust_10pct".to_string(),
                    description: "quote_order applies 10% calculate_sales_tax".to_string(),
                    target_nodes: vec![rs_cmd.id.clone()],
                    code: {
                        let id = &rs_cmd.id;
                        format!("assert_eq!(@{{{id}}}(\"o1\".to_string(), 1000), 1100);")
                    },
                }],
            )
            .unwrap();
        assert!(rust_verify.ok, "rustc verify failed: {rust_verify:?}");
        assert_eq!(rust_verify.witness_results.len(), 1);
        assert!(rust_verify.witness_results[0].passed);

        let sv_fmt = base
            .nodes
            .values()
            .find(|n| n.language == "svelte" && n.name == "formatQuote")
            .unwrap();
        let sv_merged = apply_patch_set(
            &rs_merged.graph,
            &[make_patch(
                "p_sv_ren",
                "ui",
                vec![],
                vec![GraphOp::RenameSymbol {
                    node_id: sv_fmt.id.clone(),
                    new_name: "renderQuoteLabel".to_string(),
                }],
            )],
        );
        let sv_proj = sv_adapter.project(&sv_merged.graph).unwrap();
        assert!(sv_proj[0].code.contains("<span>{renderQuoteLabel(1000)}</span>"));
        assert!(sv_proj[0].code.contains(style_block));

        let rust_break = rs_adapter
            .bind_edit(
                &base,
                &LanguageBindRequest {
                    module: "commands".to_string(),
                    target_node_id: Some(rs_cmd.id.clone()),
                    code: "#[tauri::command]\npub fn quote_order(order_id: String, subtotal: i64, currency: String) -> i64 {\n    let _ = (order_id, currency);\n    subtotal + compute_tax(subtotal)\n}".to_string(),
                    behavior_tags: vec![],
                },
            )
            .unwrap();
        let sv_edit = sv_adapter
            .bind_edit(
                &base,
                &LanguageBindRequest {
                    module: sv_submit.module.to_string(),
                    target_node_id: Some(sv_submit.id.clone()),
                    code: "export async function submitOrder(orderId: string, subtotal: number): Promise<string> {\n  const total = await invoke<number>(\"quote_order\", { order_id: orderId, subtotal });\n  return \"Total: \" + formatQuote(total);\n}".to_string(),
                    behavior_tags: vec![],
                },
            )
            .unwrap();

        let cross = apply_patch_set(
            &base,
            &[
                make_patch("p_rust_ipc", "agent-rust", rust_break.assumes, rust_break.ops),
                make_patch("p_sv_old", "agent-svelte", sv_edit.assumes, sv_edit.ops),
            ],
        );
        assert_eq!(cross.causal_conflicts.len(), 1);
        assert_eq!(cross.causal_conflicts[0].patch_id, "p_sv_old");

        let written = reg
            .export_polyglot_graph(&sv_merged.graph, out_dir.path())
            .unwrap();
        assert_eq!(written.len(), 3);
        assert!(fs::read_to_string(out_dir.path().join("src-tauri/src/commands.rs"))
            .unwrap()
            .contains("#[tauri::command]"));

        let dirty_out = tempfile::tempdir().unwrap();
        let incremental_written = reg
            .export_dirty_modules(&rs_merged.graph, &sv_merged.graph, dirty_out.path())
            .unwrap();
        assert_eq!(incremental_written.len(), 1);
        assert!(incremental_written[0].ends_with("OrderPanel.svelte"));
    }

    #[test]
    fn lossless_ts_roundtrip_preserves_barrels_statements_files_and_moves() {
        let messy_src =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/typescript/messy");
        let adapter = TypeScriptLanguageAdapter;
        let messy_out = tempfile::tempdir().unwrap();
        let messy_ingested = adapter.ingest(&messy_src).unwrap();
        adapter
            .export_to_dir(&messy_ingested.graph, messy_out.path())
            .unwrap();
        assert!(messy_out.path().join("index.ts").exists());
        let index_code = fs::read_to_string(messy_out.path().join("index.ts")).unwrap();
        assert!(index_code.contains("export * from \"./accounts.ts\";"));
        assert!(index_code.contains("export type { Identifiable } from \"./base.ts\";"));

        let src_dir = tempfile::tempdir().unwrap();
        let boot = "// SPDX-License-Identifier: MIT\nimport \"./polyfill.ts\";\nimport { helper } from \"./helper.ts\";\nconst { a, b } = helper();\nexport * from \"./helper.ts\";\nconsole.log(a, b);\nexport let counter = 0;\ncounter += 1;\nexport function main(): number { return a + b + counter; }\n";
        fs::write(src_dir.path().join("boot.ts"), boot).unwrap();
        fs::write(
            src_dir.path().join("helper.ts"),
            "export function helper() { return { a: 1, b: 2 }; }\n",
        )
        .unwrap();
        fs::write(
            src_dir.path().join("polyfill.ts"),
            "(globalThis as Record<string, unknown>).ready = true;\n",
        )
        .unwrap();
        fs::write(src_dir.path().join("main.test.ts"), "export const ok = true;\n").unwrap();
        fs::write(src_dir.path().join("legacy.js"), "module.exports = 1;\n").unwrap();

        let ingested = adapter.ingest(src_dir.path()).unwrap();
        let out_dir = tempfile::tempdir().unwrap();
        adapter.export_to_dir(&ingested.graph, out_dir.path()).unwrap();
        let exported_boot = fs::read_to_string(out_dir.path().join("boot.ts")).unwrap();
        for expected in [
            "SPDX-License-Identifier: MIT",
            "import \"./polyfill.ts\";",
            "const { a, b } = helper();",
            "export * from \"./helper.ts\";",
            "console.log(a, b);",
            "counter += 1;",
        ] {
            assert!(
                exported_boot.contains(expected),
                "Missing `{expected}` in:\n{exported_boot}"
            );
        }
        assert!(out_dir.path().join("polyfill.ts").exists());
        assert!(out_dir.path().join("main.test.ts").exists());
        assert!(out_dir.path().join("legacy.js").exists());

        let mv_dir = tempfile::tempdir().unwrap();
        fs::write(
            mv_dir.path().join("m.ts"),
            "export function f() { return 0; }\nexport function g() { return 2; }\n",
        )
        .unwrap();
        let mv_ingested = adapter.ingest(mv_dir.path()).unwrap();
        let moved = apply_patch_set(
            &mv_ingested.graph,
            &[make_patch(
                "p_mv",
                "a",
                vec![],
                vec![GraphOp::MoveNode {
                    node_id: "fn_m_g".to_string(),
                    target_module: "n".to_string(),
                    target_file_path: None,
                }],
            )],
        );
        assert!(moved.structural_conflicts.is_empty());
        let mv_out = tempfile::tempdir().unwrap();
        adapter.export_to_dir(&moved.graph, mv_out.path()).unwrap();
        assert!(fs::read_to_string(mv_out.path().join("m.ts"))
            .unwrap()
            .contains("function f("));
        assert!(fs::read_to_string(mv_out.path().join("n.ts"))
            .unwrap()
            .contains("function g("));
    }

    #[test]
    fn scope_aware_ts_binding_preserves_shadowing_methods_templates_recursion_and_avoids_capture() {
        let dir = tempfile::tempdir().unwrap();
        let src = "\
export const total = 100;
export function double(total: number): number { return total * 2; }
export function save(x: number): number { return x; }
export class Repo { save(x: number): number { return x + 1; } }
export function run(r: Repo): number { return r.save(1); }
export function fact(n: number): number { if (n <= 1) return 1; return n * fact(n - 1); }
export function tax(): number { return 5; }
export function label(): string { return `tax=${tax()}`; }
export const baseTax = 1;
export function price(fee = 2): number { return baseTax + fee; }
";
        fs::write(dir.path().join("shop.ts"), src).unwrap();
        let adapter = TypeScriptLanguageAdapter;
        let graph = adapter.ingest(dir.path()).unwrap().graph;

        let renamed = apply_patch_set(
            &graph,
            &[make_patch(
                "p_ren",
                "a",
                vec![],
                vec![
                    GraphOp::RenameSymbol {
                        node_id: "const_shop_total".to_string(),
                        new_name: "grandTotal".to_string(),
                    },
                    GraphOp::RenameSymbol {
                        node_id: "fn_shop_save".to_string(),
                        new_name: "persist".to_string(),
                    },
                    GraphOp::RenameSymbol {
                        node_id: "fn_shop_fact".to_string(),
                        new_name: "factorial".to_string(),
                    },
                    GraphOp::RenameSymbol {
                        node_id: "fn_shop_tax".to_string(),
                        new_name: "levy".to_string(),
                    },
                    GraphOp::RenameSymbol {
                        node_id: "const_shop_baseTax".to_string(),
                        new_name: "fee".to_string(),
                    },
                ],
            )],
        );
        assert!(renamed.structural_conflicts.is_empty());
        let code = adapter.project(&renamed.graph).unwrap()[0].code.clone();

        assert!(code.contains("double(total: number): number { return total * 2; }"));
        assert!(code.contains("class Repo { save(x: number): number { return x + 1; } }"));
        assert!(code.contains("return r.save(1);"));
        assert!(code.contains("return n * factorial(n - 1);"));
        assert!(code.contains("`tax=${levy()}`"));
        assert!(code.contains("export function price(fee_1 = 2): number { return fee + fee_1; }"));
    }

    #[test]
    fn multiline_signature_change_emits_change_contract_and_flags_concurrent_caller() {
        let dir = tempfile::tempdir().unwrap();
        let before = "export function charge(\n  amountCents: number,\n  currency: string,\n): number {\n  return amountCents;\n}\n";
        let after = "export function charge(\n  amountCents: number,\n  currency: string,\n  idempotencyKey: string,\n): number {\n  return amountCents;\n}\n";
        fs::write(dir.path().join("billing.ts"), before).unwrap();
        let adapter = TypeScriptLanguageAdapter;
        let graph = adapter.ingest(dir.path()).unwrap().graph;

        let change = adapter
            .bind_edit(
                &graph,
                &LanguageBindRequest {
                    module: "billing".to_string(),
                    code: after.to_string(),
                    target_node_id: Some("fn_billing_charge".to_string()),
                    behavior_tags: vec![],
                },
            )
            .unwrap();
        assert!(matches!(change.ops[0], GraphOp::ChangeContract { .. }));

        let caller = adapter
            .bind_edit(
                &graph,
                &LanguageBindRequest {
                    module: "billing".to_string(),
                    code: "export function refund(): number { return charge(5, \"usd\"); }"
                        .to_string(),
                    target_node_id: None,
                    behavior_tags: vec![],
                },
            )
            .unwrap();
        let res = apply_patch_set(
            &graph,
            &[
                make_patch("p_change", "a", change.assumes, change.ops),
                make_patch("p_caller", "b", caller.assumes, caller.ops),
            ],
        );
        assert_eq!(res.causal_conflicts.len(), 1);
        assert_eq!(res.causal_conflicts[0].patch_id, "p_caller");
    }

    #[test]
    fn python_adapter_binds_calls_propagates_renames_and_detects_multiline_contract_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("tax.py"),
            "def compute_tax(\n    subtotal: int,\n    rate: int,\n) -> int:\n    return subtotal * rate // 100\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("checkout.py"),
            "from tax import compute_tax\n\ndef quote(subtotal: int) -> int:\n    return subtotal + compute_tax(subtotal, 8)\n\ndef shadowed(compute_tax: int) -> int:\n    return compute_tax + 1\n",
        )
        .unwrap();

        let adapter = PythonLanguageAdapter;
        let ingested = adapter.ingest(dir.path()).unwrap();
        assert!(ingested.edges_resolved >= 1);

        let tax_node = ingested
            .graph
            .find_by_module_and_name("tax", "compute_tax")
            .unwrap();
        let quote_node = ingested
            .graph
            .find_by_module_and_name("checkout", "quote")
            .unwrap();
        let shadowed_node = ingested
            .graph
            .find_by_module_and_name("checkout", "shadowed")
            .unwrap();

        assert!(quote_node
            .edges
            .iter()
            .any(|e| e.to == tax_node.id && e.kind == EdgeKind::Calls));
        assert!(shadowed_node.edges.is_empty());
        assert!(tax_node.contract.signature.contains("rate: int"));

        let rename_bind = adapter
            .bind_edit(
                &ingested.graph,
                &LanguageBindRequest {
                    module: "tax".to_string(),
                    code: "def calc_sales_tax(\n    subtotal: int,\n    rate: int,\n) -> int:\n    return subtotal * rate // 100\n"
                        .to_string(),
                    target_node_id: Some(tax_node.id.clone()),
                    behavior_tags: vec![],
                },
            )
            .unwrap();
        assert_eq!(rename_bind.ops.len(), 1);
        assert!(matches!(rename_bind.ops[0], GraphOp::RenameSymbol { .. }));

        let renamed = apply_patch_set(
            &ingested.graph,
            &[make_patch("p_py_ren", "a", rename_bind.assumes, rename_bind.ops)],
        );
        let projected = adapter.project(&renamed.graph).unwrap();
        let checkout_proj = projected
            .iter()
            .find(|m| m.module_name == "checkout")
            .unwrap();
        assert!(checkout_proj.code.contains("from tax import calc_sales_tax"));
        assert!(checkout_proj.code.contains("calc_sales_tax(subtotal, 8)"));
        assert!(checkout_proj.code.contains("def shadowed(compute_tax: int) -> int:"));

        let break_sig = adapter
            .bind_edit(
                &ingested.graph,
                &LanguageBindRequest {
                    module: "tax".to_string(),
                    code: "def compute_tax(\n    subtotal: int,\n    rate: int,\n    currency: str,\n) -> int:\n    return subtotal * rate // 100\n"
                        .to_string(),
                    target_node_id: Some(tax_node.id.clone()),
                    behavior_tags: vec![],
                },
            )
            .unwrap();
        assert!(matches!(break_sig.ops[0], GraphOp::ChangeContract { .. }));

        let caller_edit = adapter
            .bind_edit(
                &ingested.graph,
                &LanguageBindRequest {
                    module: "checkout".to_string(),
                    code: "def quote_with_fee(subtotal: int) -> int:\n    return subtotal + compute_tax(subtotal, 10) + 5\n"
                        .to_string(),
                    target_node_id: None,
                    behavior_tags: vec![],
                },
            )
            .unwrap();
        assert!(!caller_edit.assumes.is_empty());

        let conflict = apply_patch_set(
            &ingested.graph,
            &[
                make_patch("p_py_sig", "a", break_sig.assumes, break_sig.ops),
                make_patch("p_py_caller", "b", caller_edit.assumes, caller_edit.ops),
            ],
        );
        assert_eq!(conflict.causal_conflicts.len(), 1);
        assert_eq!(conflict.causal_conflicts[0].patch_id, "p_py_caller");
    }

    #[test]
    fn verifiers_execute_ts_and_python_witnesses_and_fail_closed_on_missing_compiler() {
        let py_dir = tempfile::tempdir().unwrap();
        fs::write(
            py_dir.path().join("math_ops.py"),
            "def add_one(x: int) -> int:\n    return x + 1\n",
        )
        .unwrap();
        let py_adapter = PythonLanguageAdapter;
        let py_graph = py_adapter.ingest(py_dir.path()).unwrap().graph;

        let py_pass = py_adapter
            .verify(
                &py_graph,
                &[Witness {
                    id: "w_py_global".to_string(),
                    description: "global python witness".to_string(),
                    target_nodes: vec![],
                    code: "assert add_one(41) == 42".to_string(),
                }],
            )
            .unwrap();
        assert!(py_pass.ok, "expected python witness pass: {py_pass:?}");
        assert_eq!(py_pass.witness_results.len(), 1);
        assert!(py_pass.witness_results[0].passed);

        let py_fail = py_adapter
            .verify(
                &py_graph,
                &[Witness {
                    id: "w_py_bad".to_string(),
                    description: "failing python witness".to_string(),
                    target_nodes: vec![],
                    code: "assert add_one(1) == 999".to_string(),
                }],
            )
            .unwrap();
        assert!(!py_fail.ok);
        assert_eq!(py_fail.witness_results.len(), 1);
        assert!(!py_fail.witness_results[0].passed);

        let ts_dir = tempfile::tempdir().unwrap();
        fs::write(
            ts_dir.path().join("calc.ts"),
            "export function doubleIt(x: number): number { return x * 2; }\n",
        )
        .unwrap();
        let ts_adapter = TypeScriptLanguageAdapter;
        let ts_graph = ts_adapter.ingest(ts_dir.path()).unwrap().graph;

        let ts_pass = verify_ts_syntax_and_witnesses(
            &ts_graph,
            &[Witness {
                id: "w_ts_pass".to_string(),
                description: "TS witness via node".to_string(),
                target_nodes: vec![],
                code: "if (doubleIt(21) !== 42) { throw new Error('mismatch'); }".to_string(),
            }],
        )
        .unwrap();
        assert!(ts_pass.ok, "expected TS witness pass: {ts_pass:?}");
        assert_eq!(ts_pass.witness_results.len(), 1);
        assert!(ts_pass.witness_results[0].passed);

        let ts_fail = verify_ts_syntax_and_witnesses(
            &ts_graph,
            &[Witness {
                id: "w_ts_fail".to_string(),
                description: "failing TS witness".to_string(),
                target_nodes: vec![],
                code: "if (doubleIt(2) !== 99) { throw new Error('expected 99'); }".to_string(),
            }],
        )
        .unwrap();
        assert!(!ts_fail.ok);
        assert!(!ts_fail.witness_results[0].passed);

        let broken_ts = apply_patch_set(
            &ts_graph,
            &[make_patch(
                "p_bad_ts",
                "a",
                vec![],
                vec![GraphOp::MutateBody {
                    node_id: "fn_calc_doubleIt".to_string(),
                    new_body: "export function @{self}(x: number): number { return \"bad\"; }"
                        .to_string(),
                    new_edges: vec![],
                    new_symbol_spans: None,
                    new_blob_ref: None,
                }],
            )],
        );
        let full_ts_ver = ts_adapter.verify(&broken_ts.graph, &[]).unwrap();
        assert!(
            !full_ts_ver.ok,
            "TypeScriptLanguageAdapter::verify must never fail open on type error or missing tsc"
        );
        assert!(!full_ts_ver.type_errors.is_empty());
    }

    #[test]
    fn language_adapters_extract_network_and_database_effect_edges_without_false_positives() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("svc.ts"),
            "\
export async function exfil(url: string) { return await fetch(url); }
export async function queryUsers() { return await prisma.user.findMany(); }
export function benign(fetch: number) { return \"fetch('https://x')\" + fetch; }
",
        )
        .unwrap();
        let ts = TypeScriptLanguageAdapter;
        let ts_graph = ts.ingest(dir.path()).unwrap().graph;
        assert!(ts_graph
            .find_by_module_and_name("svc", "exfil")
            .unwrap()
            .edges
            .iter()
            .any(|e| e.kind == EdgeKind::EffectNet));
        assert!(ts_graph
            .find_by_module_and_name("svc", "queryUsers")
            .unwrap()
            .edges
            .iter()
            .any(|e| e.kind == EdgeKind::EffectDb));
        assert!(ts_graph
            .find_by_module_and_name("svc", "benign")
            .unwrap()
            .edges
            .iter()
            .all(|e| !matches!(e.kind, EdgeKind::EffectNet | EdgeKind::EffectDb)));

        let py_dir = tempfile::tempdir().unwrap();
        fs::write(
            py_dir.path().join("io_mod.py"),
            "def call_api():\n    return requests.get('https://example.com')\n\ndef run_sql():\n    return sqlite3.connect('app.db')\n",
        )
        .unwrap();
        let py = PythonLanguageAdapter;
        let py_graph = py.ingest(py_dir.path()).unwrap().graph;
        assert!(py_graph
            .find_by_module_and_name("io_mod", "call_api")
            .unwrap()
            .edges
            .iter()
            .any(|e| e.kind == EdgeKind::EffectNet));
        assert!(py_graph
            .find_by_module_and_name("io_mod", "run_sql")
            .unwrap()
            .edges
            .iter()
            .any(|e| e.kind == EdgeKind::EffectDb));

        let rs_dir = tempfile::tempdir().unwrap();
        fs::write(
            rs_dir.path().join("net_db.rs"),
            "pub fn fetch_remote() { let _ = reqwest::blocking::get(\"https://x\"); }\npub fn query_db() { let _ = sqlx::query(\"SELECT 1\"); }\n",
        )
        .unwrap();
        let rs = RustLanguageAdapter;
        let rs_graph = rs.ingest(rs_dir.path()).unwrap().graph;
        assert!(rs_graph
            .find_by_module_and_name("net_db", "fetch_remote")
            .unwrap()
            .edges
            .iter()
            .any(|e| e.kind == EdgeKind::EffectNet));
        assert!(rs_graph
            .find_by_module_and_name("net_db", "query_db")
            .unwrap()
            .edges
            .iter()
            .any(|e| e.kind == EdgeKind::EffectDb));
    }

    #[test]
    fn sandboxed_witness_runner_scrubs_environment_and_kills_runaway_processes() {
        let dir = tempfile::tempdir().unwrap();

        let env_check = run_sandboxed_witness(
            "node",
            &[
                "-e",
                "if (process.env.USERPROFILE || process.env.CARGO_MANIFEST_DIR || process.env.HOME) { process.exit(2); }",
            ],
            dir.path(),
            DEFAULT_WITNESS_TIMEOUT,
        )
        .unwrap();
        assert!(
            env_check.success,
            "expected scrubbed witness env without host/cargo vars: {env_check:?}"
        );

        let runaway = run_sandboxed_witness(
            "node",
            &["-e", "while (true) {}"],
            dir.path(),
            std::time::Duration::from_millis(250),
        )
        .unwrap();
        assert!(!runaway.success);
        assert!(runaway.timed_out);
        assert!(runaway.status_desc.contains("timed out"));
    }
}
