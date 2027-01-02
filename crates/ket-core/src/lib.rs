pub mod algebra;
pub mod asset_context;
pub mod binding;
pub mod cache;
pub mod cache_pool;
pub mod config;
pub mod events;
pub mod explain;
pub mod finality;
pub mod diff;
pub use diff::{diff_frontiers, SemanticFrontierDiff};
pub mod graph;
pub mod info_flow;
pub mod ingest_budget;
pub mod intern;
pub mod merkle;
pub mod migration;
pub mod path_safety;
pub mod projection;
pub mod redaction;
pub mod schema_change;
pub mod secrets;
pub mod semantic_key;
pub mod solver;
pub mod telemetry;
pub mod tracks;
pub mod types;
pub mod witness;

pub use algebra::{apply_patch_set, classify_op_pair, ApplyPatchSetResult};
pub use asset_context::{
    build_asset_context, is_asset_or_resource_meta, is_image_asset_path, AllowAllAssetVisibility,
    AssetAccessLevel, AssetContextCounters, AssetContextEntry, AssetContextLimits,
    AssetContextResult, AssetContextTruncationReason, AssetNodeView, AssetVisibilityPolicy,
    FallbackAssetRelationshipProvider, ResourceRelationCandidate, ResourceRelationDirection,
    ResourceRelationKind, ResourceRelationshipProvider, DEFAULT_ASSET_CONTEXT_MAX_BYTES,
    DEFAULT_ASSET_CONTEXT_MAX_DEPTH, DEFAULT_ASSET_CONTEXT_MAX_METADATA_BLOCKS,
    DEFAULT_ASSET_CONTEXT_MAX_REFS, MAX_ASSET_CONTEXT_BYTES, MAX_ASSET_CONTEXT_DEPTH,
    MAX_ASSET_CONTEXT_METADATA_BLOCKS, MAX_ASSET_CONTEXT_REFS,
};
pub use binding::{
    binding_node_digest, binding_stub_digest, BindingContext, BindingContextCacheHint,
    BindingSymbolStub, BINDING_CONTEXT_VERSION,
};
pub use cache::{
    detect_host_ram_bytes, parse_byte_size_str, BaselineMemoryBreakdown, BoundedArcLru,
    CacheHardLimits, CacheMetricsSnapshot, CachePressureLevel, CacheSlotId, HostMemoryTier,
    HostedCacheBudgets, ResolvedWorkspaceCacheConfig, SearchReadTelemetry, TenantBoundedArcLru,
    WorkspaceCacheBudgets, WorkspaceCacheMode, WorkspaceCachePoolSummary, WorkspaceMemoryReport,
    LOCKED_WORKSPACE_CACHE_BUDGET_16GIB_BYTES, LOCKED_WORKSPACE_CACHE_BUDGET_32PLUS_GIB_BYTES,
    LOCKED_WORKSPACE_CACHE_BUDGET_8GIB_BYTES,
};
pub use cache_pool::{AdmissionDecision, CacheReservation, SharedBoundedCache, WorkspaceCachePool};
pub use config::{
    default_machine_config_path, default_user_settings_path, default_value as config_default_value,
    effective_values_map, find_descriptor as find_config_descriptor, format_byte_size,
    is_forbidden_secret_key, load_all_layers, load_settings_file, looks_like_restricted_path,
    parse_json_value as parse_config_json_value, parse_str_value as parse_config_str_value,
    parse_strict_bool, resolve_config, resolve_config_strict, resolve_config_strict_with,
    resolve_config_with, resolve_layers, resolve_layers_strict, sanitize_config_value,
    sanitize_diagnostic_message, sanitize_display_string, save_settings_file,
    set_scoped_config_with, unknown_key_diagnostic, unset_scoped_config_with, ActiveConstraint,
    ConfigPaths, ConfigScope, ConfigValue, ConfigViolation, ConstraintRule, EffectiveConfigReport,
    LayerStatus, LayerTrace, LoadedLayers, PolicyAuthority, ScopeEntry, SettingDescriptor,
    SettingExplanation, ValueKind, CATALOG as CONFIG_CATALOG, CONFIG_FILE_SCHEMA_VERSION,
    REDACTED_RESTRICTED_PATH_MARKER,
};
pub use tracks::{
    proposal_patch_ids_digest, validate_track_name, ComposedProposalResult,
    IncompleteProposalRefresh, IncompleteRefreshReason, PersistedTrackState, Proposal,
    ProposalApprovalRecord, ProposalEvent, ProposalEventKind, ProposalHook, RefreshOptions,
    RefreshReport, RefreshStateKind, SecretScopeConfig, SpeculativeProposalResult,
    SpeculativeRefreshReport, TrackDefinition, TrackManager, TrackState, TrackUpdate, TracksConfig,
    VerificationTier,
};
pub use events::{
    event_types, extract_since_query_param, finality_event_type, generate_event_id,
    parse_sse_cursor, EventReplayBuffer, KetEvent, KetEventFamily, ReplayPlan, SseCursor,
    StreamConnectedPayload, StreamResetPayload, DEFAULT_EVENT_REPLAY_CAPACITY,
    KET_EVENT_SCHEMA_VERSION,
};
pub use explain::{
    dedup_preserve_order, evidence_reason_human, evidence_reason_is_uncertain,
    format_diagnostics_human, format_explanation_human, redact_diagnostic_json,
    redact_diagnostic_string, redact_runner_timing_breakdown, sanitize_host_paths,
    AffectedNodeProvenance, CacheDiagnosticsSummary,
    ConflictScopeItem, DecisionExplanation, DecisionOutcome, DecisionUncertainty, DeepDiagnostics,
    DiagnosticOptions, EvidenceDecisionExplanation, EvidenceExplanation, ExecutionTimings,
    ExplainedNode, ResourceConstraintsExplanation, TestSelectionProvenance, TestSelectionReason,
    TestSelectionStatus, VerboseDiagnostics, WorkspaceDiagnosticsState, EXPLAIN_SCHEMA_VERSION,
    MAX_EXPLAIN_AFFECTED_NODES, MAX_EXPLAIN_CHANGED_NODES, MAX_EXPLAIN_CONFLICTS,
    MAX_EXPLAIN_EVIDENCE_DECISIONS, MAX_EXPLAIN_PATHS_PER_TEST, MAX_EXPLAIN_PATH_HOPS,
    MAX_EXPLAIN_REMEDIATION, MAX_EXPLAIN_TEST_SELECTIONS, MAX_EXPLAIN_UNCERTAINTIES,
    REDACTED_HOST_PATH_MARKER, REDACTED_IDENTITY_MARKER, REDACTED_RESTRICTED_DEPENDENCY_MARKER,
};
pub use finality::{
    FinalityController, FinalityRecord, FinalityState, MetricEvent, MetricsSummary, MetricsTracker,
    NarrativeEntry, NarrativeLedger,
};
pub use graph::{
    compute_module_projection_digest, compute_node_projection_digest, extract_contract_refs,
    extract_node_refs, extract_node_refs_shared, extract_span_refs, extract_template_refs,
    format_contract_summary, hash_body, hash_contract, hash_contract_bytes, normalize_self_spans,
    normalize_ws_with_spans, prehash_semantic_node, prehash_semantic_node_with_digest,
    remap_source_layout, remap_symbol_spans, render_contract_signature,
    render_contract_signature_meta, render_contract_signature_normalized, render_node_body,
    render_span_indexed, render_variant_body, resolve_template, visit_contract_refs,
    visit_graph_op_refs, visit_node_refs, visit_template_refs, GraphAuxMeta, GraphIndexBacking,
    SemanticGraph,
};
pub use info_flow::{
    format_info_flow_violations, is_private_lens_meta, is_private_lens_node, is_private_lens_scope,
    is_restricted_export_path, node_confidentiality_level, node_meta_confidentiality_level,
    validate_patch_info_flow, BodyOnlyExportPolicy, ConfidentialityLevel, GitBlobManifest,
    GitBlobManifestEntry, GitExportBlobPolicy, GitExportPolicy, InfoFlowContext,
    InfoFlowViolation, InfoFlowViolationKind, OversizedBlobMode,
    DEFAULT_GIT_EXPORT_MAX_BLOB_BYTES, PRIVATE_LENS_DIR_PREFIX, PRIVATE_LENS_LANGUAGE,
    PRIVATE_LENS_MODULE_PREFIX,
};
pub use ingest_budget::{
    ByteBudgetGate, ByteBudgetMetrics, ByteBudgetPermit, IngestBudgetConfig, IngestHostProfile,
    DEFAULT_INGEST_SPOOL_THRESHOLD, DEFAULT_MAX_PARSE_FILE_BYTES, INGEST_BUDGET_ENV_KEYS,
};
pub use intern::{
    ArenaSpan, CompactStrArena, CompactStrArenaBuilder, InternerStats, NodeInternerStats,
    ScopedNodeInterner, ScopedStringInterner, SharedExternalImports, SharedStr,
};
pub use semantic_key::{
    canonical_edge_set, compute_node_semantic_source_digest, compute_semantic_source_digest,
    current_semantic_parser_version, node_depends_on_source_bytes_or_locations,
    nodes_have_same_semantic_surface, text_depends_on_source_bytes_or_locations,
    SemanticComparisonKey, SemanticKeyInput, SemanticKeyOutcome, RUST_SEMANTIC_PARSER_VERSION,
    TS_SEMANTIC_PARSER_VERSION,
};
pub use merkle::{
    compute_root_from_shard_summaries, compute_shard_summary_from_leaves,
    compute_single_leaf_hash_with, default_sha512, hash_key_merkle_with, GraphReadTelemetry,
    MerkleBacking, MerkleInclusionProof, MerkleNodeMap, MerkleShardLeaf, MerkleShardSummary,
    MerkleValue, PersistentMap, PrehashedMerkleEntry, Sha512Fn,
};
pub use migration::{
    BilingualMigrationTracker, BilingualNode, DataWitness, EquivalenceEvidence, LivePairState,
    MigrationContractHashes, MigrationNodeReport, MigrationStatus, MigrationSummary,
};
pub use path_safety::{
    is_protected_dir_name, is_protected_short_name, is_windows_reserved_device_name,
    validate_graph_op_paths, validate_node_paths, validate_path_component, validate_relative_path,
};
pub use projection::{
    CanonicalProjectionConfig, CanonicalProjectionOptions, CanonicalVisibilityContext, IndentStyle,
    LineEnding, ProjectionMode, RustCanonicalFormatConfig, RustFormatterBackend, RustTrailingComma,
    TsArrowParens, TsCanonicalFormatConfig, TsFormatterBackend, TsQuoteStyle, TsSemicolons,
    TsTrailingComma, CANONICAL_FORMAT_PROTOCOL, CANONICAL_PROJECTION_FILE,
    CANONICAL_PROJECTION_SCHEMA_VERSION, RUST_BUILTIN_FORMATTER_VERSION,
    TS_BUILTIN_FORMATTER_VERSION,
};
pub use redaction::{
    redact_json_value, redact_secret_patterns, redact_sensitive_text, RedactionRegistry,
    REDACTED_OPAQUE_SCOPE_MARKER, REDACTED_SECRET_MARKER,
};
pub use secrets::{
    infer_track_from_scope, opaque_scope_aad_contract_hash, secret_node_id, validate_env_key_name,
    validate_scope_id, BodyOnlyPlaintext, ConfidentialityEnvelope, ConfidentialityMode,
    EncryptedEnvValue, OpaqueNodePlaintext, SecretEnvelopeAad, SecretMetaSummary, SecretMetadata,
    SecretValueKind, OPAQUE_SCOPE_LANGUAGE, OPAQUE_SCOPE_MODULE, SECRETS_LANGUAGE, SECRETS_MODULE,
    SECRET_ENVELOPE_ALGORITHM,
};
pub use solver::{CausalDag, KetRepo};
pub use telemetry::{
    startup_profile_enabled, startup_profile_guard, startup_profile_mark_epoch,
    startup_profile_span, KetTelemetryLayer, OtlpSpanRecord, PhaseTimings, SecurityDenialEvent,
    StartupProfileSpan, TelemetryCollector, TelemetrySnapshot, TenantGcMetrics,
    TenantStorageMetrics, PHASE_TIMINGS_HEADER,
};
pub use types::*;
pub use witness::{WitnessIndex, WitnessSelection};

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::{Arc, Mutex};

    fn make_fn(id: &str, module: &str, name: &str, body: &str) -> SemanticNode {
        SemanticNode {
            id: id.to_string(),
            module: module.into(),
            kind: NodeKind::Function,
            name: name.to_string(),
            language: "ts".into(),
            file_path: None,
            directive: None,
            order_rank: None,
            leading_trivia: None,
            previous_names: vec![],
            exported: true,
            is_default_export: false,
            contract: Contract {
                signature: format!("export function {name}()"),
                behavior_tags: vec![],
                signature_spans: vec![],
            },
            body: body.to_string(),
            edges: vec![],
            external_imports: crate::SharedExternalImports::default(),
            symbol_spans: vec![],
            span_indexed: false,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        }
    }

    fn make_patch(id: &str, author: &str, mutates: Vec<GraphOp>) -> CausalPatch {
        CausalPatch {
            metadata: std::collections::BTreeMap::new(),
            id: id.to_string(),
            author: author.to_string(),
            intent: id.to_string(),
            goal_id: None,
            base_frontier: "F0".to_string(),
            parents: vec![],
            assumes: vec![],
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
    fn commutes_rename_and_mutate_body_order_independently() {
        let base = SemanticGraph::new([make_fn(
            "fn_tax",
            "pricing",
            "computeTax",
            "export function @{self}(x: number) { return x * 0.08; }",
        )]);
        let p_rename = make_patch(
            "p_rename",
            "a",
            vec![GraphOp::RenameSymbol {
                node_id: "fn_tax".to_string(),
                new_name: "calculateSalesTax".to_string(),
            }],
        );
        let p_body = make_patch(
            "p_body",
            "b",
            vec![GraphOp::MutateBody {
                node_id: "fn_tax".to_string(),
                new_body: "export function @{self}(x: number) { return x * 0.10; }".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        let ab = apply_patch_set(&base, &[p_rename.clone(), p_body.clone()]);
        let ba = apply_patch_set(&base, &[p_body.clone(), p_rename.clone()]);
        let mut tracks = TrackManager::new(base);
        tracks.record_patch(p_body);
        tracks
            .create_proposal("tax", "b", "staging", vec!["p_body".into()])
            .unwrap();
        tracks.land_in_track("staging", p_rename).unwrap();
        let delta = &tracks.tracks["staging"].patch_ids;
        let selected = &tracks.proposals["tax"].patch_ids;
        assert!(tracks.compatible_extension(delta, selected));
        let (_, merged) = tracks.proposal_integration_plan("tax", "staging").unwrap();
        assert_eq!(tracks.materialize_graph(&merged).unwrap(), ab.graph);
        tracks
            .patch_catalog
            .get_mut("p_body")
            .unwrap()
            .read_deps
            .push("fn_tax".into());
        assert!(!tracks.compatible_extension(delta, selected));
        assert!(ab.superpositions.is_empty());
        assert!(ab.structural_conflicts.is_empty());
        assert_eq!(ab.graph, ba.graph);
        let node = ab.graph.get_node("fn_tax").unwrap();
        assert_eq!(node.name, "calculateSalesTax");
        assert!(node.body.contains("0.10"));
    }

    #[test]
    fn forms_superposition_and_resolves_cleanly() {
        let base = SemanticGraph::new([make_fn(
            "fn_tax",
            "pricing",
            "computeTax",
            "export function @{self}(x: number) { return x * 0.08; }",
        )]);
        let mut repo = KetRepo::new(base, vec![]);
        repo.submit_patch(make_patch(
            "p1",
            "a",
            vec![GraphOp::MutateBody {
                node_id: "fn_tax".to_string(),
                new_body: "export function @{self}(x: number) { return x * 0.09; }".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        ));
        repo.submit_patch(make_patch(
            "p2",
            "b",
            vec![GraphOp::MutateBody {
                node_id: "fn_tax".to_string(),
                new_body: "export function @{self}(x: number) { return x * 0.12; }".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        ));

        let first_report = repo.solve(None);
        assert_eq!(first_report.active_superpositions.len(), 1);
        assert_eq!(first_report.new_frontier, "F0");

        repo.submit_patch(make_patch(
            "p_synth",
            "synthesizer",
            vec![GraphOp::ResolveSuperposition {
                node_id: "fn_tax".to_string(),
                unified_contract: Contract {
                    signature: "export function computeTax()".to_string(),
                    behavior_tags: vec!["unified".to_string()],
                signature_spans: vec![],
                },
                unified_body: "export function @{self}(x: number) { return x * 0.105; }".to_string(),
                unified_edges: vec![],
                supersedes: vec!["p1".to_string(), "p2".to_string()],
                unified_symbol_spans: None,
                unified_blob_ref: None,
            }],
        ));
        let resolved_report = repo.solve(None);
        assert!(resolved_report.active_superpositions.is_empty());
        assert_eq!(resolved_report.new_frontier, "F1");
        assert!(repo.graph.get_node("fn_tax").unwrap().body.contains("0.105"));
    }

    #[test]
    fn proposals_auto_rebase_and_emit_lifecycle_events() {
        struct RecordingHook(Arc<Mutex<Vec<ProposalEvent>>>);
        impl ProposalHook for RecordingHook {
            fn on_proposal_event(&self, event: &ProposalEvent) {
                self.0.lock().unwrap().push(event.clone());
            }
        }

        let base = SemanticGraph::new([make_fn(
            "fn_a",
            "m",
            "a",
            "export function @{self}() { return 1; }",
        )]);
        let mut mgr = TrackManager::new(base);
        let log = Arc::new(Mutex::new(Vec::new()));
        mgr.register_proposal_hook(Box::new(RecordingHook(log.clone())));

        let p_hotfix = make_patch(
            "p_hotfix",
            "ops",
            vec![GraphOp::AddNode {
                node: make_fn("fn_hotfix", "m", "hotfix", "export function @{self}() { return 2; }"),
            }],
        );
        let p_feat = make_patch(
            "p_feat",
            "agent",
            vec![GraphOp::AddNode {
                node: make_fn("fn_feat", "m", "feat", "export function @{self}() { return 3; }"),
            }],
        );
        mgr.record_patch(p_feat);

        let proposal = mgr
            .create_proposal("feat-x", "agent", "prod", vec!["p_feat".to_string()])
            .unwrap();
        assert!(proposal.clean);
        assert_eq!(proposal.base_frontier, "prod@F0");

        let mut p_hotfix = p_hotfix;
        p_hotfix.co_signed = true;
        mgr.land_in_track("prod", p_hotfix).unwrap();
        let proposal_after = mgr.proposals.get("feat-x").unwrap();
        assert_eq!(proposal_after.base_frontier, "prod@F1");
        assert_eq!(proposal_after.rebase_count, 1);
        assert!(proposal_after.clean);

        assert!(mgr.integrate_proposal("feat-x", "prod", "agent").is_err());
        mgr.approve_proposal("feat-x", "alice").unwrap();
        let prod = mgr.integrate_proposal("feat-x", "prod", "alice").unwrap();
        assert_eq!(prod.frontier_label(), "prod@F2");
        assert_eq!(prod.patch_ids.len(), 2);

        let events = log.lock().unwrap();
        assert_eq!(events.len(), 4);
        assert_eq!(events[0].kind, ProposalEventKind::Created);
        assert_eq!(events[1].kind, ProposalEventKind::Refreshed);
        assert_eq!(events[2].kind, ProposalEventKind::Approved);
        assert_eq!(events[3].kind, ProposalEventKind::Integrated);
    }

    fn lean_oracle_path() -> Option<PathBuf> {
        let oracle = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!(
            "../../spec/.lake/build/bin/spec-oracle{}",
            std::env::consts::EXE_SUFFIX
        ));
        if oracle.exists() {
            Some(oracle)
        } else if std::env::var_os("KET_REQUIRE_LEAN_ORACLE")
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        {
            panic!(
                "Compiled Lean 4 oracle missing at {} (KET_REQUIRE_LEAN_ORACLE is set; run `cd spec && lake build`)",
                oracle.display()
            );
        } else {
            eprintln!(
                "Skipping Lean 4 differential oracle check: {} not built (run `cd spec && lake build`, or set KET_REQUIRE_LEAN_ORACLE=1)",
                oracle.display()
            );
            None
        }
    }

    #[test]
    fn matches_compiled_lean4_spec_oracle_across_500_randomized_traces() {
        let Some(oracle) = lean_oracle_path() else {
            return;
        };

        let mut seed: u64 = 0x5EED_CAFE_1234_ABCD;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        let mut batch_lines = Vec::new();
        let mut rust_answers = Vec::new();

        let nodes = ["n1", "n2", "n3"];
        let mods = ["m1", "m2"];
        let names = ["alpha", "beta", "gamma"];
        let bodies = ["b1", "b2", "b3"];

        for _ in 0..350 {
            let gen_op = |rng: &mut dyn FnMut() -> u64| -> (String, GraphOp) {
                let kind = rng() % 8;
                let nid = nodes[(rng() as usize) % nodes.len()];
                let m = mods[(rng() as usize) % mods.len()];
                let nm = names[(rng() as usize) % names.len()];
                let b = bodies[(rng() as usize) % bodies.len()];
                match kind {
                    0 => (
                        format!("AddNode|{nid}|{m}|{nm}"),
                        GraphOp::AddNode {
                            node: make_fn(nid, m, nm, ""),
                        },
                    ),
                    1 => (
                        format!("RemoveNode|{nid}|_|_"),
                        GraphOp::RemoveNode {
                            node_id: nid.to_string(),
                        },
                    ),
                    2 => (
                        format!("MutateBody|{nid}|{b}|_"),
                        GraphOp::MutateBody {
                            node_id: nid.to_string(),
                            new_body: b.to_string(),
                            new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
                        },
                    ),
                    3 => (
                        format!("ChangeContract|{nid}|{nm}|{b}"),
                        GraphOp::ChangeContract {
                            node_id: nid.to_string(),
                            new_contract: Contract {
                                signature: nm.to_string(),
                                behavior_tags: vec![],
                signature_spans: vec![],
                            },
                            new_body: b.to_string(),
                            new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
                        },
                    ),
                    4 => (
                        format!("RenameSymbol|{nid}|{nm}|_"),
                        GraphOp::RenameSymbol {
                            node_id: nid.to_string(),
                            new_name: nm.to_string(),
                        },
                    ),
                    5 => {
                        let fp = if (rng() & 1) == 0 {
                            None
                        } else {
                            Some(format!("{m}.ts"))
                        };
                        let fp_arg = fp.as_deref().unwrap_or("_");
                        (
                            format!("MoveNode|{nid}|{m}|{fp_arg}"),
                            GraphOp::MoveNode {
                                node_id: nid.to_string(),
                                target_module: m.to_string(),
                                target_file_path: fp,
                            },
                        )
                    }
                    6 => (
                        format!("SetProjection|{nid}|{nm}|{nm}.ts"),
                        GraphOp::SetProjection {
                            node_id: nid.to_string(),
                            projection: NodeProjection {
                                file_path: Some(format!("{nm}.ts").into()),
                                ..NodeProjection::default()
                            },
                        },
                    ),
                    _ => (
                        format!("ResolveSuperposition|{nid}|{nm}|{b}"),
                        GraphOp::ResolveSuperposition {
                            node_id: nid.to_string(),
                            unified_contract: Contract {
                                signature: nm.to_string(),
                                behavior_tags: vec![],
                signature_spans: vec![],
                            },
                            unified_body: b.to_string(),
                            unified_edges: vec![],
                            supersedes: vec![],
                unified_symbol_spans: None,
                unified_blob_ref: None,
                        },
                    ),
                }
            };
            let (s1, op1) = gen_op(&mut next_u64);
            let (s2, op2) = gen_op(&mut next_u64);
            batch_lines.push(format!("classify|{s1}|{s2}"));
            rust_answers.push(classify_op_pair(&op1, &op2).as_oracle_str().to_string());
        }

        let mig_events = ["verify", "mutate_source", "mutate_target", "cutover"];
        let mig_statuses = ["unmigrated", "draft", "equivalent", "stale", "cutover"];
        for _ in 0..150 {
            let ev = mig_events[(next_u64() as usize) % mig_events.len()];
            let st_tag = mig_statuses[(next_u64() as usize) % mig_statuses.len()];
            let src_body = if next_u64() % 2 == 0 { "sh1" } else { "sh2" };
            let tgt_body = match next_u64() % 3 {
                0 => "th1",
                1 => "th2",
                _ => "_",
            };
            let src_contract = if next_u64() % 2 == 0 { "sc1" } else { "sc2" };
            let tgt_contract = if tgt_body == "_" {
                "_"
            } else if next_u64() % 2 == 0 {
                "tc1"
            } else {
                "tc2"
            };
            let live_src_exists = next_u64() % 5 != 0;
            let live_tgt_exists = next_u64() % 5 != 0;
            let live_src_body = if next_u64() % 2 == 0 { src_body } else { "sh_drift" };
            let live_tgt_body = if tgt_body != "_" && next_u64() % 2 == 0 {
                tgt_body
            } else {
                "th_drift"
            };
            let live_src_contract = if next_u64() % 2 == 0 { src_contract } else { "sc_drift" };
            let live_tgt_contract = if tgt_contract != "_" && next_u64() % 2 == 0 {
                tgt_contract
            } else {
                "tc_drift"
            };
            let req_wits: Vec<&str> = match next_u64() % 3 {
                0 => vec![],
                1 => vec!["w1"],
                _ => vec!["w1", "w2"],
            };
            let exec_wits: Vec<&str> = match next_u64() % 3 {
                0 => vec![],
                1 => vec!["w1"],
                _ => vec!["w1", "w2"],
            };
            let arg1 = if ev == "mutate_source" {
                if next_u64() % 2 == 0 { "sh1" } else { "sh3" }
            } else if ev == "mutate_target" {
                if next_u64() % 2 == 0 { "th1" } else { "th3" }
            } else if next_u64() % 2 == 0 {
                "true"
            } else {
                "false"
            };
            batch_lines.push(format!(
                "migration|{ev}|{st_tag}|{src_body}|{tgt_body}|{src_contract}|{tgt_contract}|{live_src_exists}|{live_tgt_exists}|{live_src_body}|{live_tgt_body}|{live_src_contract}|{live_tgt_contract}|{}|{}|{arg1}",
                req_wits.join(","),
                exec_wits.join(",")
            ));

            let init_ev = EquivalenceEvidence {
                source_hash: src_body.to_string(),
                target_hash: tgt_body.to_string(),
                contract_hashes: MigrationContractHashes {
                    source_contract_hash: src_contract.to_string(),
                    target_contract_hash: tgt_contract.to_string(),
                },
                executed_data_witnesses: exec_wits.iter().map(|s| (*s).to_string()).collect(),
            };
            let init_status = match st_tag {
                "unmigrated" => MigrationStatus::Unmigrated,
                "draft" => MigrationStatus::Draft,
                "equivalent" => MigrationStatus::Equivalent {
                    verified_hash: src_body.to_string(),
                    evidence: Some(init_ev),
                },
                "stale" => MigrationStatus::Stale {
                    old_hash: "old".to_string(),
                    new_hash: src_body.to_string(),
                },
                _ => MigrationStatus::Cutover,
            };
            let mut bnode = BilingualNode {
                node_id: "n_mig".to_string(),
                source_lang: "ts".to_string(),
                target_lang: "py".to_string(),
                source_body_hash: src_body.to_string(),
                target_body_hash: (tgt_body != "_").then(|| tgt_body.to_string()),
                source_contract_hash: Some(src_contract.to_string()),
                target_contract_hash: (tgt_contract != "_").then(|| tgt_contract.to_string()),
                status: init_status,
                target_node_id: (tgt_body != "_").then(|| "n_tgt".to_string()),
                data_witnesses: req_wits
                    .iter()
                    .map(|wid| DataWitness {
                        id: (*wid).to_string(),
                        input_json: "[]".to_string(),
                        expected_output_json: "null".to_string(),
                    })
                    .collect(),
                last_verification_note: None,
            };
            let live = LivePairState {
                source_exists: live_src_exists,
                target_exists: live_tgt_exists,
                live_source_body_hash: live_src_body.to_string(),
                live_target_body_hash: live_tgt_body.to_string(),
                live_source_contract_hash: live_src_contract.to_string(),
                live_target_contract_hash: live_tgt_contract.to_string(),
            };
            match ev {
                "verify" => bnode.verify_equivalence(
                    &live,
                    exec_wits.iter().map(|s| (*s).to_string()).collect(),
                    arg1 == "true",
                ),
                "mutate_source" => bnode.on_source_mutated(arg1),
                "mutate_target" => bnode.on_target_mutated(arg1),
                "cutover" => {
                    bnode.cutover(&live, arg1 == "true");
                }
                _ => {}
            }
            rust_answers.push(bnode.status.as_oracle_str());
        }

        for _ in 0..100 {
            let allow_net = next_u64() % 2 == 0;
            let b_net = next_u64() % 2 == 0;
            let c_net = next_u64() % 2 == 0;
            let spec_str = format!("a:b:false;b:c:{b_net};c::{c_net};unused::true");
            batch_lines.push(format!("pull-check|{allow_net}|a|{spec_str}"));

            let mut g = SemanticGraph::new([
                make_fn("a", "upstream", "a", ""),
                make_fn("b", "upstream", "b", ""),
                make_fn("c", "upstream", "c", ""),
                make_fn("unused", "upstream", "unused", ""),
            ]);
            g.add_edge(
                "a",
                Edge {
                    to: "b".into(),
                    kind: EdgeKind::Calls,
                },
            );
            g.add_edge(
                "b",
                Edge {
                    to: "c".into(),
                    kind: EdgeKind::Calls,
                },
            );
            if b_net {
                g.add_edge(
                    "b",
                    Edge {
                        to: "ext_net".into(),
                        kind: EdgeKind::EffectNet,
                    },
                );
            }
            if c_net {
                g.add_edge(
                    "c",
                    Edge {
                        to: "ext_net".into(),
                        kind: EdgeKind::EffectNet,
                    },
                );
            }
            g.add_edge(
                "unused",
                Edge {
                    to: "ext_net".into(),
                    kind: EdgeKind::EffectNet,
                },
            );

            let pulled = g.pull_subgraph(&["a".to_string()]);
            let ok = SemanticGraph::authorize_subgraph_pull(allow_net, &pulled);
            let names: Vec<String> = pulled.into_iter().map(|n| n.id).collect();
            rust_answers.push(format!("{ok}|{}", names.join(",")));
        }

        for idx in 0..50 {
            let new_name = names[(next_u64() as usize) % names.len()];
            let new_mod = mods[(next_u64() as usize) % mods.len()];
            let new_body = bodies[(next_u64() as usize) % bodies.len()];
            let new_sig = format!("sig{idx}");
            let write_tag = match next_u64() % 3 {
                0 => "MutateBody",
                1 => "ChangeContract",
                _ => "ResolveSuperposition",
            };
            let write_op = match write_tag {
                "MutateBody" => GraphOp::MutateBody {
                    node_id: "n1".to_string(),
                    new_body: new_body.to_string(),
                    new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
                },
                "ChangeContract" => GraphOp::ChangeContract {
                    node_id: "n1".to_string(),
                    new_contract: Contract {
                        signature: new_sig.clone(),
                        behavior_tags: vec![],
                signature_spans: vec![],
                    },
                    new_body: new_body.to_string(),
                    new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
                },
                _ => GraphOp::ResolveSuperposition {
                    node_id: "n1".to_string(),
                    unified_contract: Contract {
                        signature: new_sig.clone(),
                        behavior_tags: vec![],
                signature_spans: vec![],
                    },
                    unified_body: new_body.to_string(),
                    unified_edges: vec![],
                    supersedes: vec![],
                unified_symbol_spans: None,
                unified_blob_ref: None,
                },
            };
            let mv_fp = if (next_u64() & 1) == 0 {
                None
            } else {
                Some(format!("{new_mod}_moved.ts"))
            };
            let mv_fp_spec = mv_fp.as_deref().unwrap_or("_");
            let proj_fp = format!("{new_mod}_proj_{idx}.ts");
            let add_fp = format!("{new_mod}_added_{idx}.ts");
            let write_spec = if write_tag == "MutateBody" {
                format!("MutateBody,n1,{new_body},_")
            } else {
                format!("{write_tag},n1,{new_sig},{new_body}")
            };
            let base_csv = "n1,m1,init1,s0,b0,m1.ts;n2,m2,init2,s0,b0,m2.ts";
            let ops_list = vec![
                format!("RenameSymbol,n1,{new_name},_"),
                format!("MoveNode,n1,{new_mod},{mv_fp_spec}"),
                write_spec,
                format!("MutateBody,n2,{new_body},_"),
                format!("SetProjection,n2,proj,{proj_fp}"),
                format!("AddNode,n3,{new_mod},extra_{idx},{add_fp}"),
            ];
            let ops_csv_fwd = ops_list.join(";");
            let ops_csv_rev = ops_list.into_iter().rev().collect::<Vec<_>>().join(";");
            batch_lines.push(format!("apply-seq|{base_csv}|{ops_csv_fwd}|n1,n2,n3"));
            batch_lines.push(format!("apply-seq|{base_csv}|{ops_csv_rev}|n1,n2,n3"));

            let mut n1 = make_fn("n1", "m1", "init1", "b0");
            n1.contract.signature = "s0".to_string();
            n1.file_path = Some("m1.ts".into());
            let mut n2 = make_fn("n2", "m2", "init2", "b0");
            n2.contract.signature = "s0".to_string();
            n2.file_path = Some("m2.ts".into());
            let mut n3 = make_fn("n3", new_mod, &format!("extra_{idx}"), "");
            n3.contract.signature = String::new();
            n3.file_path = Some(add_fp.into());
            let base = SemanticGraph::new([n1, n2]);
            let patches = vec![
                make_patch(
                    "p_ren",
                    "a",
                    vec![GraphOp::RenameSymbol {
                        node_id: "n1".to_string(),
                        new_name: new_name.to_string(),
                    }],
                ),
                make_patch(
                    "p_mv",
                    "b",
                    vec![GraphOp::MoveNode {
                        node_id: "n1".to_string(),
                        target_module: new_mod.to_string(),
                        target_file_path: mv_fp,
                    }],
                ),
                make_patch("p_wr", "c", vec![write_op]),
                make_patch(
                    "p_n2",
                    "d",
                    vec![GraphOp::MutateBody {
                        node_id: "n2".to_string(),
                        new_body: new_body.to_string(),
                        new_edges: vec![],
                        new_symbol_spans: None,
                        new_blob_ref: None,
                    }],
                ),
                make_patch(
                    "p_proj",
                    "e",
                    vec![GraphOp::SetProjection {
                        node_id: "n2".to_string(),
                        projection: NodeProjection {
                            file_path: Some(proj_fp.into()),
                            ..NodeProjection::default()
                        },
                    }],
                ),
                make_patch("p_add", "f", vec![GraphOp::AddNode { node: n3 }]),
            ];
            let mut seq_fwd = base.clone();
            for patch in &patches {
                for op in &patch.mutates {
                    seq_fwd.apply_op(op).unwrap();
                }
            }
            let mut seq_rev = base.clone();
            for patch in patches.iter().rev() {
                for op in &patch.mutates {
                    seq_rev.apply_op(op).unwrap();
                }
            }
            let fwd = apply_patch_set(&base, &patches);
            let rev_patches: Vec<CausalPatch> = patches.into_iter().rev().collect();
            let rev = apply_patch_set(&base, &rev_patches);
            assert!(fwd.structural_conflicts.is_empty());
            assert!(fwd.superpositions.is_empty());
            assert_eq!(seq_fwd.merkle_root_hex(), seq_rev.merkle_root_hex());
            assert_eq!(fwd.graph.merkle_root_hex(), rev.graph.merkle_root_hex());
            assert_eq!(seq_fwd.merkle_root_hex(), fwd.graph.merkle_root_hex());
            let render = |g: &SemanticGraph, id: &str| match g.get_node(id) {
                None => format!("{id}=NONE"),
                Some(n) => format!(
                    "{id}={}/{}/{}/{}/{}",
                    n.module,
                    n.name,
                    n.contract.signature,
                    n.body,
                    n.file_path.as_deref().unwrap_or("_")
                ),
            };
            let fwd_rendered = format!(
                "{};{};{}",
                render(&fwd.graph, "n1"),
                render(&fwd.graph, "n2"),
                render(&fwd.graph, "n3")
            );
            let rev_rendered = format!(
                "{};{};{}",
                render(&rev.graph, "n1"),
                render(&rev.graph, "n2"),
                render(&rev.graph, "n3")
            );
            assert_eq!(fwd_rendered, rev_rendered);
            rust_answers.push(fwd_rendered);
            rust_answers.push(rev_rendered);
        }

        batch_lines.push("finality-probe|p0|p1:;p2:p1;p3:|p1|w_repro".to_string());
        rust_answers.push("p0|p3|w_repro".to_string());
        batch_lines.push("finality-probe|p0|p1:;p2:p1;p3:|p1|_".to_string());
        rust_answers.push("p0,p1|p2,p3|".to_string());
        batch_lines.push("finality-probe|p0|p1:;p2:p1;p3:|p0|w_stale".to_string());
        rust_answers.push("p0|p1,p2,p3|".to_string());
        batch_lines.push(
            "finality-excise-actor|mallory|p0:alice::::fn_a::;p1:mallory::::fn_a::|p2:bob::::fn_b:fn_a:;p3:carol::::fn_c::"
                .to_string(),
        );
        rust_answers.push("p0|p3".to_string());
        batch_lines.push("finality-local-land|p0||p1|passed|true|true".to_string());
        rust_answers.push("p0,p1|".to_string());
        batch_lines.push("finality-local-land|p0||p1|w_fail|true|true".to_string());
        rust_answers.push("p0|".to_string());
        batch_lines.push("finality-local-land|p0||p1|timed_out|true|true".to_string());
        rust_answers.push("p0|".to_string());
        batch_lines.push("finality-local-land|p0||p1|cancelled|true|true".to_string());
        rust_answers.push("p0|".to_string());
        batch_lines.push("finality-local-land|p0||p1|missing_runner|true|true".to_string());
        rust_answers.push("p0|".to_string());
        batch_lines.push("finality-local-land|p0||p1|passed|false|true".to_string());
        rust_answers.push("p0|".to_string());
        batch_lines.push("finality-local-land|p0||p1|passed|true|false".to_string());
        rust_answers.push("p0|".to_string());
        batch_lines.push("finality-local-land|p0|p_legacy|p1|passed|true|true".to_string());
        rust_answers.push("p0|p_legacy".to_string());

        let mut child = Command::new(&oracle)
            .arg("batch-oracle")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn spec-oracle");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(batch_lines.join("\n").as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());

        let lean_lines: Vec<String> = String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();

        assert_eq!(lean_lines.len(), rust_answers.len());
        for (i, (r, l)) in rust_answers.iter().zip(lean_lines.iter()).enumerate() {
            assert_eq!(
                r, l,
                "Lean 4 differential mismatch at trace {i} ({}): rust={r} lean={l}",
                batch_lines[i]
            );
        }
    }

    #[test]
    fn scales_to_ten_thousand_nodes_with_o1_clone_merkle_diff_and_dirty_cone_witnesses() {
        use std::time::Instant;

        let total_nodes = 10_000usize;
        let mut batch = Vec::with_capacity(total_nodes);
        for i in 0..total_nodes {
            let module = format!("mod_{}", i / 50);
            let mut node = make_fn(
                &format!("fn_{i}"),
                &module,
                &format!("func_{i}"),
                "export function @{self}(x: number) { return x + 1; }",
            );
            if i > 0 && i % 50 != 0 {
                node.edges.push(Edge {
                    to: format!("fn_{}", i - 1).into(),
                    kind: EdgeKind::Calls,
                });
            }
            batch.push(node);
        }
        let mut seq_graph = SemanticGraph::default();
        for node in batch.iter().take(500) {
            seq_graph.upsert_node(node.clone());
        }
        let bulk_500 = SemanticGraph::new(batch.iter().take(500).cloned());
        assert_eq!(seq_graph.merkle_root_hex(), bulk_500.merkle_root_hex());

        let graph = SemanticGraph::new(batch);
        assert_eq!(graph.nodes.len(), total_nodes);

        let t_clone = Instant::now();
        let snapshot = graph.clone();
        let clone_us = t_clone.elapsed().as_micros();
        assert!(clone_us < 10_000, "Expected O(1) structural clone, got {clone_us}us");
        assert_eq!(graph.merkle_root_hex(), snapshot.merkle_root_hex());

        let t_apply = Instant::now();
        let res = apply_patch_set(
            &graph,
            &[
                make_patch(
                    "p_scale_ren",
                    "agent-a",
                    vec![GraphOp::RenameSymbol {
                        node_id: "fn_5000".to_string(),
                        new_name: "func_5000_renamed".to_string(),
                    }],
                ),
                make_patch(
                    "p_scale_mut",
                    "agent-b",
                    vec![GraphOp::MutateBody {
                        node_id: "fn_5000".to_string(),
                        new_body: "export function @{self}(x: number) { return x + 2; }".to_string(),
                        new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
                    }],
                ),
            ],
        );
        let apply_ms = t_apply.elapsed().as_millis();
        assert!(res.superpositions.is_empty());
        assert!(res.structural_conflicts.is_empty());
        assert!(apply_ms < 500, "Expected fast O(log N) patch apply, got {apply_ms}ms");

        let changed = graph.diff_node_ids(&res.graph);
        assert_eq!(changed.len(), 1);
        assert!(changed.contains("fn_5000"));
        let dirty_mods = graph.dirty_modules(&res.graph);
        assert_eq!(dirty_mods.len(), 1);
        assert!(dirty_mods.contains("mod_100"));

        let mut witnesses = Vec::new();
        for i in 0..200 {
            let target = format!("fn_{}", i * 50);
            witnesses.push(Witness {
                id: format!("w_{i}"),
                description: format!("witness for {target}"),
                code: "true".to_string(),
                target_nodes: vec![target],
            });
        }
        let selected = res.graph.select_affected_witnesses(&changed, &witnesses);
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].id, "w_100");
    }

    #[test]
    fn merkle_diff_reports_exact_changed_keys_across_leaf_and_branch_splits() {
        let base = SemanticGraph::new([make_fn("fn_x", "m", "x", "1")]);
        let mut with_y = base.clone();
        with_y.upsert_node(make_fn("fn_y", "other", "y", "2"));

        assert_eq!(
            base.diff_node_ids(&with_y),
            std::iter::once("fn_y".to_string()).collect()
        );
        assert_eq!(
            base.dirty_modules(&with_y),
            std::iter::once("other".to_string()).collect()
        );
        assert_eq!(
            with_y.diff_node_ids(&base),
            std::iter::once("fn_y".to_string()).collect()
        );

        let mut modified_both = with_y;
        modified_both.upsert_node(make_fn("fn_x", "m", "x", "99"));
        assert_eq!(
            base.diff_node_ids(&modified_both),
            ["fn_x".to_string(), "fn_y".to_string()]
                .into_iter()
                .collect()
        );
    }

    #[test]
    fn resolve_superposition_conflicts_with_fresh_write_and_preserves_uncontested_sibling_ops() {
        let base = SemanticGraph::new([
            make_fn("x", "m", "x", "0"),
            make_fn("y", "m", "y", "0"),
        ]);
        let mutate_x_one = GraphOp::MutateBody {
            node_id: "x".to_string(),
            new_body: "1".to_string(),
            new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
        };
        let mutate_y_nine = GraphOp::MutateBody {
            node_id: "y".to_string(),
            new_body: "9".to_string(),
            new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
        };
        let mutate_x_two = GraphOp::MutateBody {
            node_id: "x".to_string(),
            new_body: "2".to_string(),
            new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
        };
        let resolve_x = GraphOp::ResolveSuperposition {
            node_id: "x".to_string(),
            unified_contract: Contract::default(),
            unified_body: "3".to_string(),
            unified_edges: vec![],
            supersedes: vec!["A".to_string(), "B".to_string()],
                unified_symbol_spans: None,
                unified_blob_ref: None,
        };
        let concurrent_x = GraphOp::MutateBody {
            node_id: "x".to_string(),
            new_body: "4".to_string(),
            new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
        };

        assert_eq!(
            classify_op_pair(&resolve_x, &concurrent_x),
            PairRelation::Superposition
        );
        assert_eq!(
            classify_op_pair(&resolve_x, &resolve_x),
            PairRelation::Superposition
        );

        let patch_a = make_patch("A", "a", vec![mutate_x_one, mutate_y_nine]);
        let patch_b = make_patch("B", "b", vec![mutate_x_two]);
        let patch_r = make_patch("R", "r", vec![resolve_x]);
        let patch_c = make_patch("C", "c", vec![concurrent_x]);

        let ab = apply_patch_set(
            &base,
            &[patch_a.clone(), patch_b.clone(), patch_r.clone(), patch_c.clone()],
        );
        let ba = apply_patch_set(
            &base,
            &[patch_a.clone(), patch_b.clone(), patch_c, patch_r.clone()],
        );
        assert_eq!(ab.superpositions.len(), 1);
        assert_eq!(ba.superpositions.len(), 1);
        assert_eq!(ab.graph, ba.graph);

        let mut repo = KetRepo::new(base, vec![]);
        repo.submit_patch(patch_a);
        repo.submit_patch(patch_b);
        assert_eq!(repo.solve(None).active_superpositions.len(), 1);
        repo.submit_patch(patch_r);
        let resolved = repo.solve(None);
        assert!(resolved.active_superpositions.is_empty());
        assert_eq!(repo.graph.get_node("x").unwrap().body, "3");
        assert_eq!(repo.graph.get_node("y").unwrap().body, "9");
    }

    #[test]
    fn rejects_namespace_collisions_across_adds_renames_and_moves() {
        let mut dup_v = make_fn("v", "m", "u", "2");
        dup_v.name = "u".to_string();
        let mut add_repo = KetRepo::new(SemanticGraph::default(), vec![]);
        add_repo.submit_patch(make_patch(
            "p_add_1",
            "a",
            vec![GraphOp::AddNode {
                node: make_fn("u", "m", "u", "1"),
            }],
        ));
        add_repo.submit_patch(make_patch(
            "p_add_2",
            "b",
            vec![GraphOp::AddNode { node: dup_v }],
        ));
        let add_report = add_repo.solve(None);
        assert!(add_report.advanced_patch_ids.is_empty());
        assert_eq!(add_repo.graph.find_by_name("u").len(), 0);

        let base = SemanticGraph::new([
            make_fn("fn_a", "pay", "charge", "1"),
            make_fn("fn_b", "pay", "other", "2"),
            make_fn("fn_r", "refunds", "charge", "3"),
        ]);

        let mut ren_add = KetRepo::new(base.clone(), vec![]);
        ren_add.submit_patch(make_patch(
            "p_ren",
            "a",
            vec![GraphOp::RenameSymbol {
                node_id: "fn_a".to_string(),
                new_name: "refund".to_string(),
            }],
        ));
        ren_add.submit_patch(make_patch(
            "p_add",
            "b",
            vec![GraphOp::AddNode {
                node: make_fn("fn_new", "pay", "refund", "4"),
            }],
        ));
        assert!(ren_add.solve(None).advanced_patch_ids.is_empty());

        let mut move_repo = KetRepo::new(base.clone(), vec![]);
        move_repo.submit_patch(make_patch(
            "p_mv",
            "a",
            vec![GraphOp::MoveNode {
                node_id: "fn_a".to_string(),
                target_module: "refunds".to_string(),
                target_file_path: None,
            }],
        ));
        assert!(move_repo.solve(None).advanced_patch_ids.is_empty());

        let mut dual_ren = KetRepo::new(base, vec![]);
        dual_ren.submit_patch(make_patch(
            "p1",
            "a",
            vec![GraphOp::RenameSymbol {
                node_id: "fn_a".to_string(),
                new_name: "dup".to_string(),
            }],
        ));
        dual_ren.submit_patch(make_patch(
            "p2",
            "b",
            vec![GraphOp::RenameSymbol {
                node_id: "fn_b".to_string(),
                new_name: "dup".to_string(),
            }],
        ));
        assert!(dual_ren.solve(None).advanced_patch_ids.is_empty());
    }

    #[test]
    fn partial_advance_never_commits_dangling_references() {
        let base = SemanticGraph::new([
            make_fn("x", "m", "x", "1"),
            make_fn("y", "m", "y", "@{z}()"),
            make_fn("z", "m", "z", "2"),
        ]);
        let patch_a = make_patch(
            "A",
            "a",
            vec![GraphOp::ChangeContract {
                node_id: "x".to_string(),
                new_contract: Contract {
                    signature: "() => string".to_string(),
                    behavior_tags: vec![],
                signature_spans: vec![],
                },
                new_body: "'1'".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        let mut patch_b = make_patch(
            "B",
            "b",
            vec![GraphOp::MutateBody {
                node_id: "y".to_string(),
                new_body: "3".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        patch_b.assumes.push(base.assume_contract("x").unwrap());
        let mut patch_c = make_patch(
            "C",
            "c",
            vec![GraphOp::RemoveNode {
                node_id: "z".to_string(),
            }],
        );
        patch_c.assumes.push(base.assume_contract("y").unwrap());

        let mut repo = KetRepo::new(base, vec![]);
        repo.submit_patch(patch_a);
        repo.submit_patch(patch_b);
        repo.submit_patch(patch_c);
        let report = repo.solve(None);
        assert_eq!(report.advanced_patch_ids, vec!["A"]);
        let node_y = repo.graph.get_node("y").unwrap();
        assert!(resolve_template(&node_y.body, &repo.graph, Some(node_y)).is_ok());
        assert!(repo.graph.get_node("z").is_some());

        let dep_base = SemanticGraph::new([
            make_fn("fn_a", "m", "a", "1"),
            make_fn("fn_util", "m", "util", "1"),
        ]);
        let mut held = make_patch(
            "p_held",
            "a",
            vec![
                GraphOp::AddNode {
                    node: make_fn("fn_x", "m", "x", "1"),
                },
                GraphOp::RenameSymbol {
                    node_id: "fn_a".to_string(),
                    new_name: "a2".to_string(),
                },
            ],
        );
        held.assumes.push(Assumption::Contract {
            node_id: "fn_util".to_string(),
            expected_contract_hash: "stale".to_string(),
            expected_summary: "old".to_string(),
        });
        let dependent = make_patch(
            "p_dependent",
            "b",
            vec![GraphOp::MutateBody {
                node_id: "fn_a".to_string(),
                new_body: "export function @{self}() { return @{fn_x}(); }".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        let mut dep_repo = KetRepo::new(dep_base, vec![]);
        dep_repo.submit_patch(held);
        dep_repo.submit_patch(dependent);
        let dep_report = dep_repo.solve(None);
        assert!(dep_report.advanced_patch_ids.is_empty());
        let node_a = dep_repo.graph.get_node("fn_a").unwrap();
        assert!(resolve_template(&node_a.body, &dep_repo.graph, Some(node_a)).is_ok());
    }

    #[test]
    fn query_assumptions_couple_with_writers_independent_of_submission_order() {
        let base = SemanticGraph::new([make_fn("summary", "other", "summary", "0")]);
        let mut reader = make_patch(
            "A",
            "a",
            vec![GraphOp::MutateBody {
                node_id: "summary".to_string(),
                new_body: "empty".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        reader
            .assumes
            .push(base.assume_query(QueryKind::ModuleNodes, "m"));
        let writer = make_patch(
            "B",
            "b",
            vec![GraphOp::AddNode {
                node: make_fn("x", "m", "x", "1"),
            }],
        );

        let mut ab = KetRepo::new(base.clone(), vec![]);
        ab.submit_patch(reader.clone());
        ab.submit_patch(writer.clone());
        let rep_ab = ab.solve(None);
        assert_eq!(rep_ab.advanced_patch_ids, vec!["B"]);
        assert_eq!(rep_ab.still_pending_patch_ids, vec!["A"]);

        let mut ba = KetRepo::new(base, vec![]);
        ba.submit_patch(writer);
        ba.submit_patch(reader);
        let rep_ba = ba.solve(None);
        assert_eq!(rep_ba.advanced_patch_ids, vec!["B"]);
        assert_eq!(rep_ba.still_pending_patch_ids, vec!["A"]);
    }

    #[test]
    fn rejects_concurrent_delete_vs_edge_caller_without_template_token() {
        let base = SemanticGraph::new([
            make_fn("fn_helper", "m", "helper", "export function @{self}() { return 1; }"),
            make_fn("fn_main", "m", "main", "export function @{self}() { return 0; }"),
        ]);
        let mut repo = KetRepo::new(base, vec![]);
        repo.submit_patch(make_patch(
            "p_del",
            "a",
            vec![GraphOp::RemoveNode {
                node_id: "fn_helper".to_string(),
            }],
        ));
        repo.submit_patch(make_patch(
            "p_call",
            "b",
            vec![GraphOp::MutateBody {
                node_id: "fn_main".to_string(),
                new_body: "export function @{self}() { return helper(); }".to_string(),
                new_edges: vec![Edge {
                    to: "fn_helper".into(),
                    kind: EdgeKind::Calls,
                }],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        ));
        let report = repo.solve(None);
        assert!(report.advanced_patch_ids.is_empty());
        assert!(repo.graph.get_node("fn_helper").is_some());
        assert_eq!(
            report.components[0].outcome,
            ComponentOutcome::StructuralConflict
        );
    }

    #[test]
    fn shared_read_assumptions_do_not_stall_unrelated_edits_behind_superposition() {
        let base = SemanticGraph::new([
            make_fn("fn_a", "m", "a", "1"),
            make_fn("fn_b", "m", "b", "1"),
            make_fn("fn_util", "m", "util", "1"),
        ]);
        let util_assumption = base.assume_contract("fn_util").unwrap();
        let mut p1 = make_patch(
            "p1",
            "a",
            vec![GraphOp::MutateBody {
                node_id: "fn_a".to_string(),
                new_body: "2".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        p1.assumes.push(util_assumption.clone());
        let p2 = make_patch(
            "p2",
            "b",
            vec![GraphOp::MutateBody {
                node_id: "fn_a".to_string(),
                new_body: "3".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        let mut p3 = make_patch(
            "p3_unrelated",
            "c",
            vec![GraphOp::MutateBody {
                node_id: "fn_b".to_string(),
                new_body: "4".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        p3.assumes.push(util_assumption);

        let mut repo = KetRepo::new(base, vec![]);
        repo.submit_patch(p1);
        repo.submit_patch(p2);
        repo.submit_patch(p3);
        let report = repo.solve(None);
        assert_eq!(report.advanced_patch_ids, vec!["p3_unrelated"]);
        assert_eq!(repo.graph.get_node("fn_b").unwrap().body, "4");
        assert_eq!(report.active_superpositions.len(), 1);
    }

    #[test]
    fn add_node_rejects_existing_and_tombstoned_ids_and_allocates_unique_ids() {
        let mut graph = SemanticGraph::new([make_fn("fn_a", "m", "a", "1")]);
        let overwrite = GraphOp::AddNode {
            node: make_fn("fn_a", "m", "hijacked", "2"),
        };
        assert!(graph.apply_op(&overwrite).is_err());
        assert_eq!(graph.get_node("fn_a").unwrap().name, "a");

        graph
            .apply_op(&GraphOp::RemoveNode {
                node_id: "fn_a".to_string(),
            })
            .unwrap();
        assert!(graph.is_tombstoned("fn_a"));
        assert!(graph
            .apply_op(&GraphOp::AddNode {
                node: make_fn("fn_a", "m", "resurrected", "3"),
            })
            .is_err());

        let first = graph.allocate_unique_id("fn", "m", "g");
        let second = graph.allocate_unique_id("fn", "m", "g");
        assert_ne!(first, second);
    }

    #[test]
    fn evict_node_and_tombstone_sync_helpers_preserve_exact_snapshot_state() {
        let mut a = make_fn("fn_a", "m", "a", "1");
        a.file_path = Some("m.ts".into());
        a.source_layout = Some(Box::new(SourceLayout {
            module: Some("m".into()),
            file_path: Some("m.ts".into()),
            file_header: Some("import x from 'y';".into()),
            module_node_ids: vec!["fn_a".into(), "fn_b".into()],
            ..SourceLayout::default()
        }));
        let mut b = make_fn("fn_b", "m", "b", "2");
        b.file_path = Some("m.ts".into());
        b.source_layout = Some(Box::new(SourceLayout::default()));
        let mut graph = SemanticGraph::new([a, b]);
        let det_id = graph.allocate_deterministic_id("fn", "m", "g");
        graph.upsert_node(make_fn(&det_id, "m", "g", "3"));
        assert_ne!(graph.allocate_deterministic_id("fn", "m", "g"), det_id);

        assert!(graph.evict_node(&det_id));
        assert!(!graph.is_tombstoned(&det_id));
        assert!(!graph.has_tombstones());
        assert_eq!(graph.allocate_deterministic_id("fn", "m", "g"), det_id);

        assert!(graph.evict_node("fn_a"));
        assert!(!graph.is_tombstoned("fn_a"));
        assert!(graph
            .get_node("fn_b")
            .unwrap()
            .source_layout
            .as_ref()
            .unwrap()
            .file_header
            .is_none());

        let base = graph.clone();
        assert_eq!(base.diff_tombstones(&graph), (vec![], vec![]));
        graph.mark_tombstone(&det_id);
        assert!(graph.has_tombstones());
        assert!(graph.is_tombstoned(&det_id));
        assert_ne!(graph.allocate_deterministic_id("fn", "m", "g"), det_id);
        assert_eq!(base.diff_tombstones(&graph), (vec![det_id.clone()], vec![]));
        assert_eq!(graph.diff_tombstones(&base), (vec![], vec![det_id.clone()]));

        let mut copied = SemanticGraph::default();
        copied.copy_tombstones_from(&graph);
        assert_eq!(graph.diff_tombstones(&copied), (vec![], vec![]));
        assert!(copied.is_tombstoned(&det_id));

        graph.clear_tombstone(&det_id);
        assert!(!graph.is_tombstoned(&det_id));
        assert!(!graph.has_tombstones());
        assert_eq!(graph.allocate_deterministic_id("fn", "m", "g"), det_id);
    }

    #[test]
    fn stale_base_write_forms_superposition_while_deliberate_f1_write_advances() {
        let base = SemanticGraph::new([
            make_fn("fn_a", "m", "a", "1"),
            make_fn("fn_b", "m", "b", "1"),
        ]);
        let mut repo = KetRepo::new(base, vec![]);
        repo.submit_patch(make_patch(
            "p_first",
            "a",
            vec![GraphOp::MutateBody {
                node_id: "fn_a".to_string(),
                new_body: "2".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        ));
        assert_eq!(repo.solve(None).new_frontier, "F1");

        let stale = make_patch(
            "p_stale_f0",
            "b",
            vec![GraphOp::MutateBody {
                node_id: "fn_a".to_string(),
                new_body: "3".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        repo.submit_patch(stale);
        let stale_report = repo.solve(None);
        assert!(stale_report.advanced_patch_ids.is_empty());
        assert_eq!(stale_report.active_superpositions.len(), 1);
        assert_eq!(repo.graph.get_node("fn_a").unwrap().body, "2");

        repo.withdraw_patch("p_stale_f0");
        let mut deliberate = make_patch(
            "p_fresh_f1",
            "b",
            vec![GraphOp::MutateBody {
                node_id: "fn_a".to_string(),
                new_body: "3".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        deliberate.base_frontier = "F1".to_string();
        repo.submit_patch(deliberate);
        let fresh_report = repo.solve(None);
        assert_eq!(fresh_report.advanced_patch_ids, vec!["p_fresh_f1"]);
        assert_eq!(repo.graph.get_node("fn_a").unwrap().body, "3");

        let mut contract_break = make_patch(
            "p_break",
            "a",
            vec![GraphOp::ChangeContract {
                node_id: "fn_a".to_string(),
                new_contract: Contract {
                    signature: "export function a(x: number)".to_string(),
                    behavior_tags: vec![],
                signature_spans: vec![],
                },
                new_body: "4".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        contract_break.base_frontier = "F2".to_string();
        repo.submit_patch(contract_break);
        assert_eq!(repo.solve(None).new_frontier, "F3");

        let mut stale_reader = make_patch(
            "p_reader_f2",
            "c",
            vec![GraphOp::MutateBody {
                node_id: "fn_b".to_string(),
                new_body: "calls a()".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        stale_reader.base_frontier = "F2".to_string();
        stale_reader.read_deps = vec!["fn_a".to_string()];
        repo.submit_patch(stale_reader);
        let dep_report = repo.solve(None);
        assert!(dep_report.advanced_patch_ids.is_empty());
        assert_eq!(dep_report.active_causal_conflicts.len(), 1);
    }

    #[test]
    fn sequential_track_history_materializes_integrates_and_creates_clean_proposals() {
        let base = SemanticGraph::new([make_fn("fn_a", "m", "a", "1")]);
        let mut mgr = TrackManager::new(base.clone());
        mgr.land_in_track(
            "dev",
            make_patch(
                "p1",
                "a",
                vec![GraphOp::MutateBody {
                    node_id: "fn_a".to_string(),
                    new_body: "2".to_string(),
                    new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
                }],
            ),
        )
        .unwrap();
        mgr.land_in_track(
            "dev",
            make_patch(
                "p2",
                "b",
                vec![GraphOp::MutateBody {
                    node_id: "fn_a".to_string(),
                    new_body: "3".to_string(),
                    new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
                }],
            ),
        )
        .unwrap();
        let staging = mgr.integrate_track("dev", "staging").unwrap();
        let mat = mgr.materialize_graph(&staging.patch_ids).unwrap();
        assert_eq!(mat.get_node("fn_a").unwrap().body, "3");

        mgr.record_patch(make_patch(
            "p_feat",
            "c",
            vec![GraphOp::AddNode {
                node: make_fn("fn_feat", "m", "feat", "4"),
            }],
        ));
        let pv = mgr
            .create_proposal("feat", "c", "staging", vec!["p_feat".to_string()])
            .unwrap();
        assert!(pv.clean);
        assert_eq!(pv.conflict_count, 0);

        let mut mgr2 = TrackManager::new(base);
        mgr2.land_in_track(
            "dev",
            make_patch(
                "p_add",
                "a",
                vec![GraphOp::AddNode {
                    node: make_fn("fn_new", "m", "fresh", "1"),
                }],
            ),
        )
        .unwrap();
        mgr2.land_in_track(
            "dev",
            make_patch(
                "p_edit",
                "b",
                vec![GraphOp::MutateBody {
                    node_id: "fn_new".to_string(),
                    new_body: "2".to_string(),
                    new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
                }],
            ),
        )
        .unwrap();
        let integrated = mgr2.integrate_track("dev", "staging").unwrap();
        let mat2 = mgr2.materialize_graph(&integrated.patch_ids).unwrap();
        assert_eq!(mat2.get_node("fn_new").unwrap().body, "2");
    }

    #[test]
    fn select_affected_witnesses_always_includes_global_witnesses_on_change() {
        let graph = SemanticGraph::new([make_fn("fn_a", "m", "a", "1")]);
        let witnesses = vec![
            Witness {
                id: "w_global".to_string(),
                description: "global invariant".to_string(),
                target_nodes: vec![],
                code: "assert(true)".to_string(),
            },
            Witness {
                id: "w_other".to_string(),
                description: "unrelated target".to_string(),
                target_nodes: vec!["fn_other".to_string()],
                code: "assert(true)".to_string(),
            },
        ];
        let mut changed = std::collections::BTreeSet::new();
        changed.insert("fn_a".to_string());
        let selected = graph.select_affected_witnesses(&changed, &witnesses);
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].id, "w_global");

        let index = WitnessIndex::from_witnesses(witnesses.clone());
        let indexed = graph.select_affected_witnesses_indexed(&changed, &index);
        assert_eq!(indexed.witnesses, selected);
        assert_eq!(indexed.examined_candidates, 1);

        let empty = std::collections::BTreeSet::new();
        let empty_indexed = graph.select_affected_witnesses_indexed(&empty, &index);
        assert!(empty_indexed.witnesses.is_empty());
        assert_eq!(empty_indexed.examined_candidates, 0);
    }

    #[test]
    fn select_affected_witnesses_indexed_preserves_order_deduplicates_and_matches_scan() {
        let mut n_a = make_fn("n_a", "m", "a", "1");
        let mut n_b = make_fn("n_b", "m", "b", "2");
        let mut n_c = make_fn("n_c", "m", "c", "3");
        let n_d = make_fn("n_d", "m", "d", "4");
        n_b.edges.push(Edge {
            to: "n_a".into(),
            kind: EdgeKind::Calls,
        });
        n_c.edges.push(Edge {
            to: "n_b".into(),
            kind: EdgeKind::Calls,
        });
        n_a.body = "return 1;".to_string();
        let graph = SemanticGraph::new([n_a, n_b, n_c, n_d]);

        let witnesses = vec![
            Witness {
                id: "w0_multi_and_dup".to_string(),
                description: "targets n_b twice and n_c once".to_string(),
                code: "true".to_string(),
                target_nodes: vec!["n_b".to_string(), "n_c".to_string(), "n_b".to_string()],
            },
            Witness {
                id: "w1_global_first".to_string(),
                description: "global 1".to_string(),
                code: "true".to_string(),
                target_nodes: vec![],
            },
            Witness {
                id: "w2_unrelated".to_string(),
                description: "targets n_d".to_string(),
                code: "true".to_string(),
                target_nodes: vec!["n_d".to_string()],
            },
            Witness {
                id: "w3_leaf".to_string(),
                description: "targets n_c".to_string(),
                code: "true".to_string(),
                target_nodes: vec!["n_c".to_string()],
            },
            Witness {
                id: "w4_root".to_string(),
                description: "targets n_a".to_string(),
                code: "true".to_string(),
                target_nodes: vec!["n_a".to_string()],
            },
            Witness {
                id: "w5_global_second".to_string(),
                description: "global 2".to_string(),
                code: "true".to_string(),
                target_nodes: vec![],
            },
        ];

        let index = WitnessIndex::from_witnesses(witnesses.clone());

        for subset in [
            vec![],
            vec!["n_a"],
            vec!["n_b"],
            vec!["n_c"],
            vec!["n_d"],
            vec!["n_a", "n_d"],
            vec!["n_missing"],
        ] {
            let changed: std::collections::BTreeSet<NodeId> =
                subset.into_iter().map(str::to_string).collect();
            let scanned = graph.select_affected_witnesses(&changed, &witnesses);
            let indexed = graph.select_affected_witnesses_indexed(&changed, &index);
            assert_eq!(indexed.witnesses, scanned);
        }

        let changed_a: std::collections::BTreeSet<NodeId> = ["n_a".to_string()].into();
        let res_a = graph.select_affected_witnesses_indexed(&changed_a, &index);
        let ids_a: Vec<&str> = res_a.witnesses.iter().map(|w| w.id.as_str()).collect();
        assert_eq!(
            ids_a,
            vec![
                "w0_multi_and_dup",
                "w1_global_first",
                "w3_leaf",
                "w4_root",
                "w5_global_second",
            ]
        );
        assert_eq!(res_a.examined_candidates, 6);

        let changed_d: std::collections::BTreeSet<NodeId> = ["n_d".to_string()].into();
        let res_d = graph.select_affected_witnesses_indexed(&changed_d, &index);
        let ids_d: Vec<&str> = res_d.witnesses.iter().map(|w| w.id.as_str()).collect();
        assert_eq!(ids_d, vec!["w1_global_first", "w2_unrelated", "w5_global_second"]);
        assert_eq!(res_d.examined_candidates, 3);
    }

    #[test]
    fn select_affected_witnesses_indexed_tracks_registration_removal_and_compaction() {
        let mut nodes = Vec::new();
        for i in 0..16 {
            let mut n = make_fn(&format!("n_{i}"), "m", &format!("f_{i}"), "1");
            if i % 4 != 0 {
                n.edges.push(Edge {
                    to: format!("n_{}", i - 1).into(),
                    kind: EdgeKind::Calls,
                });
            }
            nodes.push(n);
        }
        let graph = SemanticGraph::new(nodes);

        let mut index = WitnessIndex::new();
        let mut flat: Vec<Witness> = Vec::new();
        let mut seed: u64 = 0xD00D_F00D_1234_5678;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        let check_all = |graph: &SemanticGraph, index: &WitnessIndex, flat: &[Witness]| {
            assert_eq!(index.len(), flat.len());
            assert_eq!(index.to_vec(), flat);
            for root in [0usize, 4, 8, 12] {
                let changed: std::collections::BTreeSet<NodeId> =
                    [format!("n_{root}")].into();
                let scanned = graph.select_affected_witnesses(&changed, flat);
                let indexed = graph.select_affected_witnesses_indexed(&changed, index);
                assert_eq!(indexed.witnesses, scanned);
            }
        };

        for step in 0..120usize {
            let w = if step % 7 == 0 {
                Witness {
                    id: format!("w_{step}"),
                    description: "global".to_string(),
                    code: "true".to_string(),
                    target_nodes: vec![],
                }
            } else if step % 5 == 0 {
                let a = (next_u64() as usize) % 16;
                let b = (next_u64() as usize) % 16;
                Witness {
                    id: format!("w_{step}"),
                    description: "multi".to_string(),
                    code: "true".to_string(),
                    target_nodes: vec![format!("n_{a}"), format!("n_{b}"), format!("n_{a}")],
                }
            } else {
                let a = (next_u64() as usize) % 16;
                Witness {
                    id: format!("w_{step}"),
                    description: "single".to_string(),
                    code: "true".to_string(),
                    target_nodes: vec![format!("n_{a}")],
                }
            };
            index.register(w.clone());
            flat.push(w);
        }
        check_all(&graph, &index, &flat);

        for step in (0..100usize).step_by(1) {
            if step % 3 != 0 {
                let id = format!("w_{step}");
                assert!(index.remove(&id));
                assert!(!index.contains_id(&id));
                flat.retain(|w| w.id != id);
            }
        }
        assert!(!index.remove("w_nonexistent"));
        check_all(&graph, &index, &flat);

        let replacement = Witness {
            id: "w_1".to_string(),
            description: "reregistered".to_string(),
            code: "true".to_string(),
            target_nodes: vec!["n_15".to_string()],
        };
        index.register(replacement.clone());
        flat.push(replacement);
        check_all(&graph, &index, &flat);
    }

    #[test]
    fn select_affected_witnesses_solver_uses_index_across_solve_removal_and_replay() {
        let mut n0 = make_fn("n0", "m0", "f0", "0");
        let mut n1 = make_fn("n1", "m0", "f1", "1");
        let n2 = make_fn("n2", "m1", "f2", "2");
        n1.edges.push(Edge {
            to: "n0".into(),
            kind: EdgeKind::Calls,
        });
        n0.body = "return 0;".to_string();
        let base = SemanticGraph::new([n0, n1, n2]);

        let baseline = vec![
            Witness {
                id: "w_m0".to_string(),
                description: "covers n1".to_string(),
                code: "true".to_string(),
                target_nodes: vec!["n1".to_string()],
            },
            Witness {
                id: "w_global".to_string(),
                description: "global".to_string(),
                code: "true".to_string(),
                target_nodes: vec![],
            },
            Witness {
                id: "w_m1".to_string(),
                description: "covers n2".to_string(),
                code: "true".to_string(),
                target_nodes: vec!["n2".to_string()],
            },
        ];

        let mut repo = KetRepo::new(base.clone(), baseline.clone());
        let seen_batches: Arc<Mutex<Vec<Vec<String>>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen_batches);
        let verifier = move |_g: &SemanticGraph, ws: &[Witness]| {
            seen_clone
                .lock()
                .unwrap()
                .push(ws.iter().map(|w| w.id.clone()).collect());
            VerificationResult {
                ok: true,
                type_errors: vec![],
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
        };

        let mut p1 = make_patch(
            "p1",
            "a",
            vec![GraphOp::MutateBody {
                node_id: "n0".to_string(),
                new_body: "return 1;".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        p1.removed_witnesses = vec!["w_global".to_string()];
        p1.witnesses = vec![Witness {
            id: "w_new".to_string(),
            description: "new witness for n0".to_string(),
            code: "true".to_string(),
            target_nodes: vec!["n0".to_string()],
        }];
        repo.submit_patch(p1.clone());
        let report1 = repo.solve(Some(&verifier));
        assert_eq!(report1.advanced_patch_ids, vec!["p1"]);
        assert_eq!(
            seen_batches.lock().unwrap()[0],
            vec!["w_m0".to_string(), "w_new".to_string()]
        );
        assert!(!repo.registered_witnesses.contains_id("w_global"));
        assert!(repo.registered_witnesses.contains_id("w_new"));

        let mut p2 = make_patch(
            "p2",
            "a",
            vec![GraphOp::MutateBody {
                node_id: "n2".to_string(),
                new_body: "return 20;".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        p2.base_frontier = repo.frontier_id();
        p2.parents = vec!["p1".to_string()];
        repo.submit_patch(p2.clone());
        let report2 = repo.solve(Some(&verifier));
        assert_eq!(report2.advanced_patch_ids, vec!["p2"]);
        assert_eq!(seen_batches.lock().unwrap()[1], vec!["w_m1".to_string()]);

        let mut replayed = KetRepo::new(base, baseline);
        replayed.replay_committed_patch(p1).unwrap();
        replayed.replay_committed_patch(p2).unwrap();
        assert_eq!(replayed.registered_witnesses, repo.registered_witnesses);
        let changed: std::collections::BTreeSet<NodeId> = ["n0".to_string()].into();
        let flat = replayed.registered_witnesses.to_vec();
        assert_eq!(
            replayed
                .select_affected_witnesses(&replayed.graph, &changed)
                .witnesses,
            replayed.graph.select_affected_witnesses(&changed, &flat)
        );
    }

    #[test]
    fn tracks_block_unapproved_prod_land_and_proposal_self_approval() {
        let base = SemanticGraph::new([make_fn("fn_a", "m", "a", "1")]);
        let mut mgr = TrackManager::new(base);
        let p = make_patch(
            "p_direct",
            "agent-1",
            vec![GraphOp::MutateBody {
                node_id: "fn_a".to_string(),
                new_body: "2".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        assert!(mgr.land_in_track("prod", p.clone()).is_err());
        assert!(mgr.tracks["prod"].patch_ids.is_empty());

        mgr.record_patch(p);
        let _ = mgr
            .create_proposal("prop1", "agent-1", "prod", vec!["p_direct".to_string()])
            .unwrap();
        assert!(mgr.approve_proposal("prop1", "agent-1").is_err());
        assert!(mgr.integrate_proposal("prop1", "prod", "agent-1").is_err());

        mgr.approve_proposal("prop1", "human-reviewer").unwrap();
        let prod = mgr.integrate_proposal("prop1", "prod", "human-reviewer").unwrap();
        assert_eq!(prod.patch_ids, vec!["p_direct"]);
    }

    #[test]
    fn persistent_set_indexes_preserve_snapshot_isolation_on_large_single_module() {
        let mut nodes = Vec::with_capacity(2_000);
        nodes.push(make_fn("fn_hub", "mono", "hub", "return 0;"));
        for i in 0..1_999 {
            let mut n = make_fn(&format!("fn_{i}"), "mono", &format!("f_{i}"), "return @{fn_hub};");
            n.edges.push(Edge {
                to: "fn_hub".into(),
                kind: EdgeKind::Calls,
            });
            nodes.push(n);
        }
        let base = SemanticGraph::new(nodes);
        let mut next = base.clone();
        next.upsert_node(make_fn("fn_new", "mono", "brand_new", "return 1;"));
        next.remove_node("fn_0");

        assert_eq!(base.get_nodes_by_module("mono").len(), 2_000);
        assert_eq!(next.get_nodes_by_module("mono").len(), 2_000);
        assert!(base.get_node("fn_0").is_some());
        assert!(next.get_node("fn_0").is_none());
        assert!(base.get_node("fn_new").is_none());
        assert!(next.get_node("fn_new").is_some());
        assert_eq!(base.incoming_referrers("fn_hub").len(), 1_999);
        assert_eq!(next.incoming_referrers("fn_hub").len(), 1_998);
    }

    #[test]
    fn causal_dag_detects_stale_branch_writes_across_cold_checkpoint_and_matches_lean_oracle() {
        let mut dag = CausalDag::default();
        let p1 = make_patch(
            "p1",
            "a",
            vec![GraphOp::MutateBody {
                node_id: "fn_a".to_string(),
                new_body: "v1".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        let mut p2 = make_patch(
            "p2",
            "b",
            vec![GraphOp::MutateBody {
                node_id: "fn_a".to_string(),
                new_body: "v2".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        p2.parents = vec!["p1".to_string()];
        let mut p3_branch = make_patch(
            "p3",
            "c",
            vec![GraphOp::MutateBody {
                node_id: "fn_b".to_string(),
                new_body: "v3".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        p3_branch.parents = vec!["p1".to_string()];

        dag.record_committed(&p1);
        dag.record_committed(&p2);
        dag.record_committed(&p3_branch);

        assert!(dag.is_ancestor("p1", &["p2".to_string()]));
        assert!(dag.is_ancestor("p1", &["p3".to_string()]));
        assert!(!dag.is_ancestor("p2", &["p3".to_string()]));

        let mut stale_on_p3 = make_patch(
            "p4_stale",
            "d",
            vec![GraphOp::MutateBody {
                node_id: "fn_a".to_string(),
                new_body: "v4".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        stale_on_p3.base_frontier = "F3".to_string();
        stale_on_p3.parents = vec!["p3".to_string()];
        assert!(dag
            .concurrent_body_writer("fn_a", &stale_on_p3, "F3")
            .is_some());

        let mut descendant = stale_on_p3;
        descendant.id = "p5_desc".to_string();
        descendant.parents = vec!["p2".to_string(), "p3".to_string()];
        assert!(dag
            .concurrent_body_writer("fn_a", &descendant, "F3")
            .is_none());

        let Some(oracle) = lean_oracle_path() else {
            return;
        };
        let lines = [
            "dag-ancestor|p1;p2:p1;p3:p1;p4:p2,p3|p1|p4",
            "dag-ancestor|p1;p2:p1;p3:p1;p4:p2,p3|p2|p3",
            "dag-ancestor|p1;p2:p1;p3:p1;p4:p2,p3|p2|p4",
        ];
        let mut child = Command::new(&oracle)
            .arg("batch-oracle")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(lines.join("\n").as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        let lean_ans: Vec<String> = String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(lean_ans, vec!["true", "false", "true"]);
    }

    #[test]
    fn causal_heads_at_tracks_branched_dag_and_restores_identically() {
        let graph = SemanticGraph::new([
            make_fn("fn_a", "m0", "a", "return 0;"),
            make_fn("fn_b", "m1", "b", "return 0;"),
        ]);
        let mut repo = KetRepo::new(graph, vec![]);
        assert!(repo.causal_heads_at("F0").is_empty());

        let mut p1 = make_patch(
            "p1",
            "alice",
            vec![GraphOp::MutateBody {
                node_id: "fn_a".to_string(),
                new_body: "return 1;".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        p1.base_frontier = "F0".to_string();
        p1.parents = repo.causal_heads_at("F0");
        repo.submit_patch(p1);
        let r1 = repo.solve(None);
        assert_eq!(r1.new_frontier, "F1");
        assert_eq!(repo.causal_heads_at("F1"), vec!["p1".to_string()]);

        let mut p2 = make_patch(
            "p2",
            "bob",
            vec![GraphOp::MutateBody {
                node_id: "fn_b".to_string(),
                new_body: "return 2;".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        p2.base_frontier = "F1".to_string();
        p2.parents = repo.causal_heads_at("F1");
        repo.submit_patch(p2);
        let r2 = repo.solve(None);
        assert_eq!(r2.new_frontier, "F2");
        assert_eq!(repo.causal_heads_at("F2"), vec!["p2".to_string()]);

        let mut p3 = make_patch(
            "p3",
            "alice",
            vec![GraphOp::MutateBody {
                node_id: "fn_a".to_string(),
                new_body: "return 3;".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        p3.base_frontier = "F1".to_string();
        p3.parents = repo.causal_heads_at("F1");
        repo.submit_patch(p3);
        let r3 = repo.solve(None);
        assert_eq!(r3.new_frontier, "F3");
        assert_eq!(repo.tip_patch_ids_at("F3"), vec!["p3".to_string()]);
        assert_eq!(
            repo.causal_heads_at("F3"),
            vec!["p2".to_string(), "p3".to_string()]
        );
        assert_eq!(repo.causal_heads_at("F1"), vec!["p1".to_string()]);
        assert_eq!(repo.causal_heads_at("F2"), vec!["p2".to_string()]);

        let restored = CausalDag::from_restored(
            repo.dag.parents_by_patch.clone(),
            repo.dag.last_body_writer_by_node.clone(),
            repo.dag.last_name_writer_by_node.clone(),
            repo.dag.last_module_writer_by_node.clone(),
        );
        assert_eq!(restored, repo.dag);
        assert_eq!(restored.heads(), vec!["p2".to_string(), "p3".to_string()]);

        let mut p4 = make_patch(
            "p4",
            "bob",
            vec![GraphOp::MutateBody {
                node_id: "fn_b".to_string(),
                new_body: "return 4;".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        p4.base_frontier = "F3".to_string();
        p4.parents = repo.causal_heads_at("F3");
        repo.submit_patch(p4);
        let r4 = repo.solve(None);
        assert_eq!(r4.new_frontier, "F4");
        assert!(r4.active_superpositions.is_empty());
        assert_eq!(repo.causal_heads_at("F4"), vec!["p4".to_string()]);
        assert_eq!(
            repo.causal_heads_at("F3"),
            vec!["p2".to_string(), "p3".to_string()]
        );
    }

    #[test]
    #[allow(clippy::literal_string_with_formatting_args)]
    fn differential_index_updates_match_fresh_graph_and_preserve_snapshot_isolation() {
        let mut n0 = make_fn("n0", "m0", "alpha", "return 0;");
        let mut n1 = make_fn("n1", "m0", "beta", "return @{n0}();");
        n1.edges.push(Edge {
            to: "n0".into(),
            kind: EdgeKind::Calls,
        });
        let n2 = make_fn("n2", "m1", "gamma", "return 2;");
        n0.file_path = Some("src/m0.ts".into());
        let base = SemanticGraph::new([n0, n1, n2]);
        let snapshot = base.clone();

        let mut g = base;
        g.apply_op(&GraphOp::MutateBody {
            node_id: "n1".to_string(),
            new_body: "return @{n2}();".to_string(),
            new_edges: vec![Edge {
                to: "n2".into(),
                kind: EdgeKind::Calls,
            }],
                new_symbol_spans: None,
                new_blob_ref: None,
        })
        .unwrap();
        g.apply_op(&GraphOp::RenameSymbol {
            node_id: "n0".to_string(),
            new_name: "alpha_renamed".to_string(),
        })
        .unwrap();
        g.apply_op(&GraphOp::MoveNode {
            node_id: "n2".to_string(),
            target_module: "m0".to_string(),
            target_file_path: None,
        })
        .unwrap();
        g.apply_op(&GraphOp::SetProjection {
            node_id: "n1".to_string(),
            projection: NodeProjection {
                file_path: Some("src/custom.ts".into()),
                exported: false,
                ..NodeProjection::default()
            },
        })
        .unwrap();

        let rebuilt = SemanticGraph::new(g.nodes.values().cloned());
        assert_eq!(g.merkle_root_hex(), rebuilt.merkle_root_hex());
        assert_eq!(g.get_modules(), rebuilt.get_modules());
        for m in ["m0", "m1"] {
            let lhs: Vec<&str> = g
                .get_nodes_by_module(m)
                .into_iter()
                .map(|n| n.id.as_str())
                .collect();
            let rhs: Vec<&str> = rebuilt
                .get_nodes_by_module(m)
                .into_iter()
                .map(|n| n.id.as_str())
                .collect();
            assert_eq!(lhs, rhs);
        }
        for name in ["alpha", "alpha_renamed", "beta", "gamma"] {
            let lhs: Vec<&str> = g
                .find_by_name(name)
                .into_iter()
                .map(|n| n.id.as_str())
                .collect();
            let rhs: Vec<&str> = rebuilt
                .find_by_name(name)
                .into_iter()
                .map(|n| n.id.as_str())
                .collect();
            assert_eq!(lhs, rhs);
        }
        for id in ["n0", "n1", "n2"] {
            assert_eq!(g.incoming_referrers(id), rebuilt.incoming_referrers(id));
        }
        assert!(g.incoming_referrers("n0").is_empty());
        assert_eq!(
            g.incoming_referrers("n2"),
            std::iter::once("n1".to_string()).collect()
        );
        assert_eq!(
            snapshot.incoming_referrers("n0"),
            std::iter::once("n1".to_string()).collect()
        );
        assert!(snapshot.incoming_referrers("n2").is_empty());
        assert_eq!(snapshot.find_by_name("alpha").len(), 1);
        assert!(snapshot.find_by_name("alpha_renamed").is_empty());
        assert_eq!(snapshot.get_nodes_by_module("m1").len(), 1);
    }

    #[test]
    #[allow(clippy::literal_string_with_formatting_args)]
    fn multi_component_fast_path_matches_verified_apply_and_eager_hashing() {
        let base = SemanticGraph::new((0..200).map(|i| {
            let mut n = make_fn(
                &format!("f{i}"),
                &format!("m{}", i / 10),
                &format!("f{i}"),
                &format!("return {i};"),
            );
            if i % 10 != 0 {
                n.edges.push(Edge {
                    to: format!("f{}", i - 1).into(),
                    kind: EdgeKind::Calls,
                });
                n.body = format!("return @{{f{}}}() + 1;", i - 1);
            }
            n
        }));

        let patches = vec![
            make_patch(
                "p0",
                "a0",
                vec![GraphOp::MutateBody {
                    node_id: "f0".to_string(),
                    new_body: "return 1000;".to_string(),
                    new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
                }],
            ),
            make_patch(
                "p1",
                "a1",
                vec![GraphOp::ChangeContract {
                    node_id: "f40".to_string(),
                    new_contract: Contract {
                        signature: "export function f40(x: number)".to_string(),
                        behavior_tags: vec!["pure".to_string()],
                signature_spans: vec![],
                    },
                    new_body: "return 4000;".to_string(),
                    new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
                }],
            ),
            make_patch(
                "p2",
                "a2",
                vec![GraphOp::SetProjection {
                    node_id: "f80".to_string(),
                    projection: NodeProjection {
                        file_path: Some("src/m8.ts".into()),
                        order_rank: Some(99),
                        exported: true,
                        ..NodeProjection::default()
                    },
                }],
            ),
            make_patch(
                "p3",
                "a3",
                vec![GraphOp::MutateBody {
                    node_id: "f121".to_string(),
                    new_body: "return @{f120}() + 2;".to_string(),
                    new_edges: vec![Edge {
                        to: "f120".into(),
                        kind: EdgeKind::Calls,
                    }],
                new_symbol_spans: None,
                new_blob_ref: None,
                }],
            ),
            make_patch(
                "p4",
                "a4",
                vec![GraphOp::MutateBody {
                    node_id: "f160".to_string(),
                    new_body: "return 1600;".to_string(),
                    new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
                }],
            ),
        ];

        let mut fast_repo = KetRepo::new(base.clone(), vec![]);
        fast_repo.pending_patches.clone_from(&patches);
        let fast_report = fast_repo.solve(None);

        let always_ok = |_g: &SemanticGraph, _ws: &[Witness]| VerificationResult {
            ok: true,
            type_errors: vec![],
            witness_results: vec![],
            timings: VerificationTimings {
                projection_ms: 0.0,
                typecheck_ms: 0.0,
                witnesses_ms: 0.0,
                total_ms: 0.0,
                ..VerificationTimings::default()
            },
            sandbox: None,
        };
        let mut verified_repo = KetRepo::new(base.clone(), vec![]);
        verified_repo.pending_patches.clone_from(&patches);
        let verified_report = verified_repo.solve(Some(&always_ok));

        let applied = apply_patch_set(&base, &patches);
        let mut eager = base.clone();
        for p in &patches {
            eager.apply_op(&p.mutates[0]).unwrap();
        }
        let rebuilt = SemanticGraph::new(eager.nodes.values().cloned());

        assert_eq!(fast_report.advanced_patch_ids.len(), patches.len());
        assert_eq!(
            fast_report.advanced_patch_ids,
            verified_report.advanced_patch_ids
        );
        assert_eq!(fast_report.new_frontier, verified_report.new_frontier);
        assert_eq!(
            fast_repo.graph.merkle_root_hex(),
            verified_repo.graph.merkle_root_hex()
        );
        assert_eq!(
            fast_repo.graph.merkle_root_hex(),
            applied.graph.merkle_root_hex()
        );
        assert_eq!(fast_repo.graph.merkle_root_hex(), eager.merkle_root_hex());
        assert_eq!(fast_repo.graph.merkle_root_hex(), rebuilt.merkle_root_hex());
        assert_eq!(
            fast_repo.graph.diff_node_ids(&base),
            eager.diff_node_ids(&base)
        );
        assert_eq!(
            fast_repo.dag.parents_by_patch,
            verified_repo.dag.parents_by_patch
        );
        assert_eq!(
            fast_repo.dag.last_body_writer_by_node,
            verified_repo.dag.last_body_writer_by_node
        );
        assert_eq!(
            fast_repo.last_writer_by_node,
            verified_repo.last_writer_by_node
        );
        assert_eq!(fast_repo.landed_patches, verified_repo.landed_patches);
        assert_eq!(fast_repo.frontier_tips, verified_repo.frontier_tips);
        assert_eq!(
            fast_repo.graph_at_frontier("F0").unwrap().merkle_root_hex(),
            base.merkle_root_hex()
        );
    }

    #[test]
    #[allow(clippy::literal_string_with_formatting_args)]
    fn fast_path_falls_back_cleanly_on_missing_dangling_stale_and_causal_conflicts() {
        let base = SemanticGraph::new([
            make_fn("n0", "m0", "f0", "return 0;"),
            make_fn("n1", "m1", "f1", "return 1;"),
            make_fn("n2", "m2", "f2", "return 2;"),
            make_fn("n3", "m3", "f3", "return 3;"),
            make_fn("n4", "m4", "f4", "return 4;"),
        ]);
        let mut repo = KetRepo::new(base.clone(), vec![]);
        repo.submit_patch(make_patch(
            "p_init",
            "seed",
            vec![GraphOp::MutateBody {
                node_id: "n2".to_string(),
                new_body: "return 20;".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        ));
        assert_eq!(repo.solve(None).new_frontier, "F1");

        let mut p_ok = make_patch(
            "p_ok",
            "a0",
            vec![GraphOp::MutateBody {
                node_id: "n0".to_string(),
                new_body: "return 10;".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        p_ok.base_frontier = "F1".to_string();

        let mut p_missing = make_patch(
            "p_missing",
            "a1",
            vec![GraphOp::MutateBody {
                node_id: "does_not_exist".to_string(),
                new_body: "return 0;".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        p_missing.base_frontier = "F1".to_string();

        let mut p_dangling = make_patch(
            "p_dangling",
            "a2",
            vec![GraphOp::MutateBody {
                node_id: "n1".to_string(),
                new_body: "return @{ghost}();".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        p_dangling.base_frontier = "F1".to_string();

        let p_stale = make_patch(
            "p_stale",
            "a3",
            vec![GraphOp::MutateBody {
                node_id: "n2".to_string(),
                new_body: "return 21;".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );

        let mut p_bad_assume = make_patch(
            "p_bad_assume",
            "a4",
            vec![GraphOp::MutateBody {
                node_id: "n3".to_string(),
                new_body: "return 30;".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        p_bad_assume.base_frontier = "F1".to_string();
        p_bad_assume.assumes.push(Assumption::Contract {
            node_id: "n4".to_string(),
            expected_contract_hash: "wrong".to_string(),
            expected_summary: "wrong".to_string(),
        });

        repo.submit_patch(p_ok);
        repo.submit_patch(p_missing);
        repo.submit_patch(p_dangling);
        repo.submit_patch(p_stale);
        repo.submit_patch(p_bad_assume);

        let report = repo.solve(None);
        assert_eq!(report.advanced_patch_ids, vec!["p_ok"]);
        assert_eq!(report.new_frontier, "F2");
        assert_eq!(report.still_pending_patch_ids.len(), 4);
        assert_eq!(report.active_superpositions.len(), 1);
        assert_eq!(report.active_causal_conflicts.len(), 1);
        let rebuilt = SemanticGraph::new(repo.graph.nodes.values().cloned());
        assert_eq!(repo.graph.merkle_root_hex(), rebuilt.merkle_root_hex());
        assert_eq!(
            repo.graph_at_frontier("F0").unwrap().merkle_root_hex(),
            base.merkle_root_hex()
        );
    }

    #[test]
    #[allow(clippy::literal_string_with_formatting_args)]
    fn partition_writer_table_spills_past_inline_capacity_with_order_independence() {
        let mut nodes: Vec<SemanticNode> = (0..40)
            .map(|i| make_fn(&format!("n{i}"), &format!("m{i}"), &format!("f{i}"), "1"))
            .collect();
        nodes.push(make_fn("hub", "shared", "hub", "0"));
        let base = SemanticGraph::new(nodes);

        let mut patches = Vec::new();
        for i in 0..30 {
            patches.push(make_patch(
                &format!("p_clean_{i}"),
                &format!("a{i}"),
                vec![GraphOp::MutateBody {
                    node_id: format!("n{i}"),
                    new_body: format!("{}", i + 100),
                    new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
                }],
            ));
        }
        patches.push(make_patch(
            "p_sup_a",
            "sa",
            vec![GraphOp::MutateBody {
                node_id: "n30".to_string(),
                new_body: "v1".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        ));
        patches.push(make_patch(
            "p_sup_b",
            "sb",
            vec![GraphOp::MutateBody {
                node_id: "n30".to_string(),
                new_body: "v2".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        ));
        patches.push(make_patch(
            "p_dup_a",
            "da",
            vec![GraphOp::AddNode {
                node: make_fn("new_a", "shared", "clash", "1"),
            }],
        ));
        patches.push(make_patch(
            "p_dup_b",
            "db",
            vec![GraphOp::AddNode {
                node: make_fn("new_b", "shared", "clash", "2"),
            }],
        ));
        let mut p_query = make_patch(
            "p_query",
            "qa",
            vec![GraphOp::MutateBody {
                node_id: "n31".to_string(),
                new_body: "summary".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        p_query
            .assumes
            .push(base.assume_query(QueryKind::Callers, "hub"));
        patches.push(p_query);
        patches.push(make_patch(
            "p_caller_writer",
            "cw",
            vec![GraphOp::MutateBody {
                node_id: "n32".to_string(),
                new_body: "@{hub}()".to_string(),
                new_edges: vec![Edge {
                    to: "hub".into(),
                    kind: EdgeKind::Calls,
                }],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        ));

        let mut fwd_repo = KetRepo::new(base.clone(), vec![]);
        fwd_repo.pending_patches.clone_from(&patches);
        let fwd = fwd_repo.solve(None);

        let mut rev_repo = KetRepo::new(base, vec![]);
        rev_repo.pending_patches = patches.into_iter().rev().collect();
        let rev = rev_repo.solve(None);

        assert_eq!(fwd.advanced_patch_ids.len(), 31);
        assert_eq!(rev.advanced_patch_ids.len(), 31);
        assert_eq!(
            fwd_repo.graph.merkle_root_hex(),
            rev_repo.graph.merkle_root_hex()
        );
        assert_eq!(fwd.active_superpositions.len(), 1);
        assert_eq!(rev.active_superpositions.len(), 1);
        assert_eq!(fwd.active_causal_conflicts.len(), 1);
        assert_eq!(rev.active_causal_conflicts.len(), 1);
    }

    #[test]
    fn span_indexed_projection_preserves_literal_at_braces_and_commutes_with_rename() {
        let mut dep = make_fn(
            "fn_dep",
            "m",
            "compute",
            "export function compute(): string { return \"@{self}:@{fn_dep}\"; }",
        );
        dep.span_indexed = true;
        dep.symbol_spans = vec![SymbolSpanRef {
            start: 16,
            end: 23,
            target: SymbolRefTarget::SelfDecl,
            kind: SymbolSpanKind::Declaration,
            binding_mode: SpanBindingMode::Direct,
        }];
        let mut caller = make_fn(
            "fn_caller",
            "m",
            "render",
            "export function render(): string { return `@{raw}:${compute()}`; }",
        );
        caller.span_indexed = true;
        caller.edges = vec![Edge {
            to: "fn_dep".into(),
            kind: EdgeKind::Calls,
        }];
        caller.symbol_spans = vec![
            SymbolSpanRef {
                start: 16,
                end: 22,
                target: SymbolRefTarget::SelfDecl,
                kind: SymbolSpanKind::Declaration,
                binding_mode: SpanBindingMode::Direct,
            },
            SymbolSpanRef {
                start: 52,
                end: 59,
                target: SymbolRefTarget::Node {
                    node_id: "fn_dep".into(),
                },
                kind: SymbolSpanKind::Reference,
                binding_mode: SpanBindingMode::Direct,
            },
        ];
        let mut raw_stmt = make_fn(
            "stmt_raw",
            "m",
            "__stmt_1__",
            "console.log(\"@{self} @{fn_dep} @{dangling}\");",
        );
        raw_stmt.kind = NodeKind::Statement;
        raw_stmt.span_indexed = true;
        raw_stmt.symbol_spans = vec![];

        let base = SemanticGraph::new([dep.clone(), caller.clone(), raw_stmt.clone()]);
        assert_eq!(
            render_node_body(base.get_node("fn_dep").unwrap(), &base).unwrap(),
            dep.body
        );
        assert_eq!(
            render_node_body(base.get_node("fn_caller").unwrap(), &base).unwrap(),
            caller.body
        );
        assert_eq!(
            render_node_body(base.get_node("stmt_raw").unwrap(), &base).unwrap(),
            raw_stmt.body
        );

        let p_ren = make_patch(
            "p_ren",
            "a",
            vec![GraphOp::RenameSymbol {
                node_id: "fn_dep".to_string(),
                new_name: "calculate".to_string(),
            }],
        );
        let p_mut = make_patch(
            "p_mut",
            "b",
            vec![GraphOp::MutateBody {
                node_id: "fn_dep".to_string(),
                new_body: "export function compute(): string { return \"@{self}:v2\"; }".to_string(),
                new_edges: vec![],
                new_symbol_spans: Some(vec![SymbolSpanRef {
                    start: 16,
                    end: 23,
                    target: SymbolRefTarget::SelfDecl,
                    kind: SymbolSpanKind::Declaration,
                    binding_mode: SpanBindingMode::Direct,
                }]),
                new_blob_ref: None,
            }],
        );

        let ab = apply_patch_set(&base, &[p_ren.clone(), p_mut.clone()]);
        let ba = apply_patch_set(&base, &[p_mut, p_ren]);
        assert!(ab.structural_conflicts.is_empty());
        assert!(ab.superpositions.is_empty());
        assert_eq!(ab.graph, ba.graph);

        let rendered_dep = render_node_body(ab.graph.get_node("fn_dep").unwrap(), &ab.graph).unwrap();
        assert_eq!(
            rendered_dep,
            "export function calculate(): string { return \"@{self}:v2\"; }"
        );
        let rendered_caller =
            render_node_body(ab.graph.get_node("fn_caller").unwrap(), &ab.graph).unwrap();
        assert_eq!(
            rendered_caller,
            "export function render(): string { return `@{raw}:${calculate()}`; }"
        );

        let del_res = apply_patch_set(
            &ab.graph,
            &[make_patch(
                "p_del",
                "c",
                vec![GraphOp::RemoveNode {
                    node_id: "fn_dep".to_string(),
                }],
            )],
        );
        assert!(del_res
            .structural_conflicts
            .iter()
            .any(|c| c.kind == StructuralConflictKind::DanglingReference && c.node_id == "fn_dep"));
    }

    #[test]
    fn legacy_persisted_template_nodes_and_ops_deserialize_and_render_cleanly() {
        let legacy_node_json = r#"{
            "id": "fn_legacy_caller",
            "module": "billing",
            "kind": "function",
            "name": "quote",
            "language": "ts",
            "exported": true,
            "isDefaultExport": false,
            "contract": {
                "signature": "export function @{self}(x: number): number",
                "behaviorTags": []
            },
            "body": "export function @{self}(x: number): number { return @{fn_legacy_tax}(x) + \"@@{raw}\".length; }",
            "edges": [{"to": "fn_legacy_tax", "kind": "calls"}]
        }"#;
        let legacy_dep_json = r#"{
            "id": "fn_legacy_tax",
            "module": "billing",
            "kind": "function",
            "name": "salesTax",
            "language": "ts",
            "exported": true,
            "isDefaultExport": false,
            "contract": {
                "signature": "export function @{self}(x: number): number",
                "behaviorTags": []
            },
            "body": "export function @{self}(x: number): number { return x; }",
            "edges": []
        }"#;
        let legacy_op_json = r#"{
            "kind": "MutateBody",
            "nodeId": "fn_legacy_tax",
            "newBody": "export function @{self}(x: number): number { return x * 2; }",
            "newEdges": []
        }"#;

        let caller: SemanticNode = serde_json::from_str(legacy_node_json).unwrap();
        let dep: SemanticNode = serde_json::from_str(legacy_dep_json).unwrap();
        let op: GraphOp = serde_json::from_str(legacy_op_json).unwrap();

        assert!(!caller.is_span_indexed());
        assert!(caller.symbol_spans.is_empty());
        assert!(!serde_json::to_string(&op).unwrap().contains("newSymbolSpans"));
        assert!(!serde_json::to_string(&caller).unwrap().contains("symbolSpans"));
        assert!(!serde_json::to_string(&caller).unwrap().contains("spanIndexed"));

        let base = SemanticGraph::new([dep, caller]);
        assert!(base.incoming_referrers("fn_legacy_tax").contains("fn_legacy_caller"));
        let applied = apply_patch_set(&base, &[make_patch("p_leg", "a", vec![op])]);
        assert!(applied.structural_conflicts.is_empty());

        let rendered_caller =
            render_node_body(applied.graph.get_node("fn_legacy_caller").unwrap(), &applied.graph)
                .unwrap();
        assert_eq!(
            rendered_caller,
            "export function quote(x: number): number { return salesTax(x) + \"@{raw}\".length; }"
        );
        let rendered_sig = render_contract_signature(
            &applied.graph.get_node("fn_legacy_caller").unwrap().contract,
            &applied.graph,
            applied.graph.get_node("fn_legacy_caller"),
        )
        .unwrap();
        assert_eq!(rendered_sig, "export function quote(x: number): number");
    }

    #[test]
    fn move_node_commutes_with_distinct_set_projection_and_add_node_preserving_merkle_root() {
        let mut n1 = make_fn("n1", "src_mod", "fn1", "return 1;");
        n1.file_path = Some("src_mod.ts".into());
        let mut n2 = make_fn("n2", "target_mod", "fn2", "return 2;");
        n2.file_path = None;
        let base = SemanticGraph::new([n1, n2]);

        for target_file_path in [None, Some("explicit_target.ts".to_string())] {
            let move_op = GraphOp::MoveNode {
                node_id: "n1".to_string(),
                target_module: "target_mod".to_string(),
                target_file_path: target_file_path.clone(),
            };
            let proj_op = GraphOp::SetProjection {
                node_id: "n2".to_string(),
                projection: NodeProjection {
                    file_path: Some("target_mod_custom.ts".into()),
                    ..NodeProjection::default()
                },
            };
            assert_eq!(classify_op_pair(&move_op, &proj_op), PairRelation::Commutes);

            let mut ab = base.clone();
            ab.apply_op(&move_op).unwrap();
            ab.apply_op(&proj_op).unwrap();
            let mut ba = base.clone();
            ba.apply_op(&proj_op).unwrap();
            ba.apply_op(&move_op).unwrap();
            assert_eq!(ab.get_node("n1"), ba.get_node("n1"));
            assert_eq!(ab.get_node("n2"), ba.get_node("n2"));
            assert_eq!(ab.get_node("n1").unwrap().file_path.as_deref(), target_file_path.as_deref());
            assert_eq!(ab.merkle_root_hex(), ba.merkle_root_hex());

            let p_mv = make_patch("p_mv", "a", vec![move_op.clone()]);
            let p_proj = make_patch("p_proj", "b", vec![proj_op.clone()]);
            let res_ab = apply_patch_set(&base, &[p_mv.clone(), p_proj.clone()]);
            let res_ba = apply_patch_set(&base, &[p_proj, p_mv]);
            assert!(res_ab.structural_conflicts.is_empty());
            assert!(res_ba.structural_conflicts.is_empty());
            assert_eq!(res_ab.graph.merkle_root_hex(), res_ba.graph.merkle_root_hex());
            assert_eq!(res_ab.graph.merkle_root_hex(), ab.merkle_root_hex());

            let mut added_node = make_fn("n3", "target_mod", "fn3", "return 3;");
            added_node.file_path = Some("target_mod_added.ts".into());
            let add_op = GraphOp::AddNode { node: added_node };
            assert_eq!(classify_op_pair(&move_op, &add_op), PairRelation::Commutes);

            let mut mv_then_add = base.clone();
            mv_then_add.apply_op(&move_op).unwrap();
            mv_then_add.apply_op(&add_op).unwrap();
            let mut add_then_mv = base.clone();
            add_then_mv.apply_op(&add_op).unwrap();
            add_then_mv.apply_op(&move_op).unwrap();
            assert_eq!(mv_then_add.get_node("n1"), add_then_mv.get_node("n1"));
            assert_eq!(mv_then_add.get_node("n3"), add_then_mv.get_node("n3"));
            assert_eq!(
                mv_then_add.get_node("n1").unwrap().file_path.as_deref(),
                target_file_path.as_deref()
            );
            assert_eq!(mv_then_add.merkle_root_hex(), add_then_mv.merkle_root_hex());
        }

        let mv_a = GraphOp::MoveNode {
            node_id: "n1".to_string(),
            target_module: "target_mod".to_string(),
            target_file_path: Some("a.ts".to_string()),
        };
        let mv_b = GraphOp::MoveNode {
            node_id: "n1".to_string(),
            target_module: "target_mod".to_string(),
            target_file_path: Some("b.ts".to_string()),
        };
        assert_eq!(
            classify_op_pair(&mv_a, &mv_b),
            PairRelation::StructuralConflict
        );
        assert_eq!(classify_op_pair(&mv_a, &mv_a), PairRelation::Commutes);

        let legacy_move_json = r#"{"kind":"MoveNode","nodeId":"n1","targetModule":"target_mod"}"#;
        let parsed: GraphOp = serde_json::from_str(legacy_move_json).unwrap();
        assert_eq!(
            parsed,
            GraphOp::MoveNode {
                node_id: "n1".to_string(),
                target_module: "target_mod".to_string(),
                target_file_path: None,
            }
        );
        assert!(!serde_json::to_string(&parsed)
            .unwrap()
            .contains("targetFilePath"));
    }

    #[test]
    fn finality_controller_enforces_settled_immunity_for_tentative_rollback_and_allows_compromised_excision() {
        let mut fc = FinalityController::default();
        fc.mark_tentative("p_settled");
        fc.settle("p_settled");
        fc.mark_tentative("p_tent_excise");
        fc.mark_tentative("p_tent_rollback");

        assert!(fc.excise_tentative("p_settled", "probe failed").is_err());
        assert!(fc
            .roll_back_tentative("p_settled", "probe failed", None)
            .is_err());
        assert_eq!(fc.records["p_settled"].state, FinalityState::Settled);

        fc.excise_tentative("p_tent_excise", "probe failed").unwrap();
        assert_eq!(fc.records["p_tent_excise"].state, FinalityState::Excised);
        fc.roll_back_tentative("p_tent_rollback", "counterexample", None)
            .unwrap();
        assert_eq!(
            fc.records["p_tent_rollback"].state,
            FinalityState::RolledBack
        );

        fc.excise_compromised("p_settled", "compromised actor");
        assert_eq!(fc.records["p_settled"].state, FinalityState::Excised);
    }

    #[test]
    fn proposal_rejects_slug_overwrite_derives_authors_and_invalidates_approvals_on_rebase_and_excision() {
        let base = SemanticGraph::new(vec![
            make_fn("fn_a", "m", "a", "1"),
            make_fn("fn_b", "m", "b", "2"),
        ]);
        let mut mgr = TrackManager::new(base);
        let p_feat = make_patch(
            "p_feat",
            "agent-a",
            vec![GraphOp::MutateBody {
                node_id: "fn_a".to_string(),
                new_body: "export function a() { return 10; }".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        let p_other = make_patch(
            "p_other",
            "agent-b",
            vec![GraphOp::MutateBody {
                node_id: "fn_b".to_string(),
                new_body: "export function b() { return 20; }".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        mgr.record_patch(p_feat);
        mgr.record_patch(p_other.clone());

        let prop = mgr
            .create_proposal("feat-1", "spoofed-author", "prod", vec!["p_feat".to_string()])
            .unwrap();
        assert_eq!(prop.author, "agent-a");
        assert_eq!(prop.authors, vec!["agent-a".to_string()]);
        assert!(mgr.approve_proposal("feat-1", "agent-a").is_err());

        let overwrite_err = mgr
            .create_proposal("feat-1", "agent-b", "prod", vec!["p_other".to_string()])
            .unwrap_err();
        assert!(overwrite_err.contains("already exists"), "{overwrite_err}");

        let rec = ProposalApprovalRecord {
            workspace_id: "ws-1".to_string(),
            slug: "feat-1".to_string(),
            target_track: "staging".to_string(),
            base_frontier: prop.base_frontier.clone(),
            patch_ids_digest: prop.patch_ids_digest(),
            approver_id: "reviewer".to_string(),
            cert_id: None,
            nonce: "n-1".to_string(),
            timestamp: 100,
            signature: "sig".to_string(),
            approval_version: None,
            revision: None,
            genesis_merkle_root_sha512: None,
            selection_digest_sha512: None,
            approver_cert_digest_sha256: None,
            approver_public_key_sha512: None,
            integration_context_digest_sha512: None,
        };
        let approved = mgr.record_proposal_approval("feat-1", rec).unwrap();
        assert!(approved.has_approval_for("staging"));
        assert!(!approved.has_approval_for("prod"));
        assert!(mgr.integrate_proposal("feat-1", "prod", "reviewer").is_err());

        let prod_rec = ProposalApprovalRecord {
            workspace_id: "ws-1".to_string(),
            slug: "feat-1".to_string(),
            target_track: "prod".to_string(),
            base_frontier: prop.base_frontier.clone(),
            patch_ids_digest: prop.patch_ids_digest(),
            approver_id: "reviewer".to_string(),
            cert_id: None,
            nonce: "n-2".to_string(),
            timestamp: 101,
            signature: "sig2".to_string(),
            approval_version: None,
            revision: None,
            genesis_merkle_root_sha512: None,
            selection_digest_sha512: None,
            approver_cert_digest_sha256: None,
            approver_public_key_sha512: None,
            integration_context_digest_sha512: None,
        };
        let approved_prod = mgr.record_proposal_approval("feat-1", prod_rec).unwrap();
        assert!(approved_prod.has_approval_for("prod"));

        let mut p_prod = p_other;
        p_prod.co_signed = true;
        mgr.land_in_track("prod", p_prod).unwrap();
        let after_rebase = mgr.proposals["feat-1"].clone();
        assert_eq!(after_rebase.rebase_count, 1);
        assert!(after_rebase.approved_by.is_empty());
        assert!(after_rebase.approvals.is_empty());
        assert!(mgr.integrate_proposal("feat-1", "prod", "reviewer").is_err());

        let prod_rec_after = ProposalApprovalRecord {
            workspace_id: "ws-1".to_string(),
            slug: "feat-1".to_string(),
            target_track: "prod".to_string(),
            base_frontier: after_rebase.base_frontier.clone(),
            patch_ids_digest: after_rebase.patch_ids_digest(),
            approver_id: "reviewer".to_string(),
            cert_id: None,
            nonce: "n-3".to_string(),
            timestamp: 102,
            signature: "sig3".to_string(),
            approval_version: None,
            revision: None,
            genesis_merkle_root_sha512: None,
            selection_digest_sha512: None,
            approver_cert_digest_sha256: None,
            approver_public_key_sha512: None,
            integration_context_digest_sha512: None,
        };
        mgr.record_proposal_approval("feat-1", prod_rec_after).unwrap();
        assert_eq!(mgr.proposals["feat-1"].approvals.len(), 1);

        let mut excised = std::collections::BTreeSet::new();
        excised.insert("p_feat".to_string());
        mgr.excise_patches(&excised);
        let after_excise = &mgr.proposals["feat-1"];
        assert!(after_excise.patch_ids.is_empty());
        assert!(after_excise.approved_by.is_empty());
        assert!(after_excise.approvals.is_empty());
    }

    #[test]
    fn declarative_tracks_enforce_integrate_from_prevent_proposal_bypass_and_preserve_destination_work() {
        let base = SemanticGraph::new([
            make_fn("fn_a", "m", "a", "1"),
            make_fn("fn_b", "m", "b", "2"),
            make_fn("fn_c", "m", "c", "3"),
            make_fn("fn_d", "m", "d", "4"),
        ]);
        let cfg: TracksConfig = serde_json::from_value(serde_json::json!({
            "defaultLanding": "dev",
            "defaultProposalBase": "eu-prod",
            "definitions": {
                "dev": { "requireApproval": false },
                "qa": { "integrateFrom": ["dev"], "requireApproval": false, "secretScope": "secrets/qa" },
                "canary": { "integrateFrom": ["qa"], "requireApproval": false, "secretScope": null },
                "eu-prod": {
                    "integrateFrom": ["canary"],
                    "requireApproval": true,
                    "minVerificationTier": "runner_attested",
                    "secretScope": "secrets/eu-prod",
                    "protected": true
                },
                "release-1": {
                    "integrateFrom": ["eu-prod"],
                    "requireApproval": true,
                    "protected": true
                }
            }
        }))
        .unwrap();
        let mut mgr = TrackManager::from_config(base, &cfg).unwrap();
        assert_eq!(mgr.default_landing(None), "dev");
        assert_eq!(mgr.default_proposal_base(None), "eu-prod");
        assert_eq!(
            mgr.tracks["qa"].resolved_secret_scope().as_deref(),
            Some("secrets/qa")
        );
        assert_eq!(mgr.tracks["canary"].resolved_secret_scope(), None);

        let p_dev_only = make_patch(
            "p_dev_only",
            "alice",
            vec![GraphOp::MutateBody {
                node_id: "fn_a".to_string(),
                new_body: "10".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        let p_dst_only = make_patch(
            "p_dst_only",
            "ops",
            vec![GraphOp::MutateBody {
                node_id: "fn_b".to_string(),
                new_body: "20".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        let p_sec_fix = make_patch(
            "p_sec_fix",
            "alice",
            vec![GraphOp::MutateBody {
                node_id: "fn_c".to_string(),
                new_body: "30".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        let mut p_rel1_only = make_patch(
            "p_rel1_only",
            "ops",
            vec![GraphOp::MutateBody {
                node_id: "fn_d".to_string(),
                new_body: "40".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
        );
        p_rel1_only.co_signed = true;

        mgr.land_in_track("dev", p_dev_only).unwrap();
        mgr.land_in_track("qa", p_dst_only).unwrap();
        mgr.land_in_track("release-1", p_rel1_only).unwrap();

        assert!(mgr.integrate_track("dev", "canary").is_err());
        assert!(mgr.integrate_track("qa", "dev").is_ok());

        mgr.create_proposal("bypass-1", "alice", "eu-prod", vec!["p_dev_only".to_string()])
            .unwrap();
        mgr.approve_proposal("bypass-1", "reviewer").unwrap();
        let err = mgr.integrate_proposal("bypass-1", "eu-prod", "reviewer").unwrap_err();
        assert!(err.contains("integrateFrom"), "{err}");

        mgr.create_proposal("bypass-2", "alice", "canary", vec!["p_dev_only".to_string()])
            .unwrap();
        mgr.approve_proposal("bypass-2", "reviewer").unwrap();
        let err = mgr.integrate_proposal("bypass-2", "eu-prod", "reviewer").unwrap_err();
        assert!(err.contains("integrateFrom"), "{err}");

        let qa_after = mgr.integrate_track("dev", "qa").unwrap();
        assert!(qa_after.patch_ids.contains(&"p_dst_only".to_string()));
        assert!(qa_after.patch_ids.contains(&"p_dev_only".to_string()));

        assert!(mgr.integrate_track("canary", "qa").is_err());

        mgr.land_in_track("dev", p_sec_fix).unwrap();
        mgr.integrate_track("dev", "qa").unwrap();
        mgr.integrate_track("qa", "canary").unwrap();

        let prop_prod = mgr
            .create_proposal(
                "ship-prod",
                "alice",
                "eu-prod",
                vec!["p_dev_only".to_string(), "p_sec_fix".to_string()],
            )
            .unwrap();
        mgr.record_proposal_approval(
            "ship-prod",
            ProposalApprovalRecord {
                workspace_id: "ws-1".to_string(),
                slug: "ship-prod".to_string(),
                target_track: "eu-prod".to_string(),
                base_frontier: prop_prod.base_frontier.clone(),
                patch_ids_digest: prop_prod.patch_ids_digest(),
                approver_id: "reviewer".to_string(),
                cert_id: None,
                nonce: "n-prod".to_string(),
                timestamp: 200,
                signature: "sig".to_string(),
                approval_version: None,
                revision: None,
                genesis_merkle_root_sha512: None,
                selection_digest_sha512: None,
                approver_cert_digest_sha256: None,
                approver_public_key_sha512: None,
                integration_context_digest_sha512: None,
            },
        )
        .unwrap();
        let prod_after = mgr.integrate_proposal("ship-prod", "eu-prod", "reviewer").unwrap();
        assert!(prod_after.patch_ids.contains(&"p_dev_only".to_string()));
        assert!(prod_after.patch_ids.contains(&"p_sec_fix".to_string()));

        let backport = mgr
            .create_proposal("backport-sec", "alice", "release-1", vec!["p_sec_fix".to_string()])
            .unwrap();
        mgr.record_proposal_approval(
            "backport-sec",
            ProposalApprovalRecord {
                workspace_id: "ws-1".to_string(),
                slug: "backport-sec".to_string(),
                target_track: "release-1".to_string(),
                base_frontier: backport.base_frontier.clone(),
                patch_ids_digest: backport.patch_ids_digest(),
                approver_id: "reviewer".to_string(),
                cert_id: None,
                nonce: "n-bp".to_string(),
                timestamp: 201,
                signature: "sig".to_string(),
                approval_version: None,
                revision: None,
                genesis_merkle_root_sha512: None,
                selection_digest_sha512: None,
                approver_cert_digest_sha256: None,
                approver_public_key_sha512: None,
                integration_context_digest_sha512: None,
            },
        )
        .unwrap();
        let rel1_after = mgr
            .integrate_proposal("backport-sec", "release-1", "reviewer")
            .unwrap();
        assert_eq!(rel1_after.patch_ids, vec!["p_rel1_only", "p_sec_fix"]);
        assert!(!rel1_after.patch_ids.contains(&"p_dev_only".to_string()));
        assert!(mgr.integrate_track("release-1", "eu-prod").is_err());

        assert!(mgr.delete_track("eu-prod").is_err());
        assert!(mgr.delete_track("dev").is_err());
        assert!(mgr.delete_track("qa").is_err());
    }

    #[test]
    fn module_source_layout_handoff_commutes_across_remove_move_mutate_and_set_projection() {
        let mut n0 = make_fn("n0", "mod_a", "first", "pub fn first() {}");
        let mut n1 = make_fn("n1", "mod_a", "second", "pub fn second() {}");
        let mut n2 = make_fn("n2", "mod_a", "third", "pub fn third() {}");
        for n in [&mut n0, &mut n1, &mut n2] {
            n.language = "rs".into();
            n.file_path = Some("src/mod_a.rs".into());
        }
        let d0 = compute_node_projection_digest(&n0);
        let d1 = compute_node_projection_digest(&n1);
        let d2 = compute_node_projection_digest(&n2);
        n0.source_layout = Some(Box::new(SourceLayout {
            prefix: "\n".to_string(),
            prefix_sep_len: 1,
            suffix: String::new(),
            file_header: Some("// header\n".to_string()),
            header_sep: Some("\n".into()),
            file_suffix: Some("\n".into()),
            module: Some("mod_a".into()),
            file_path: Some("src/mod_a.rs".into()),
            module_node_ids: vec!["n0".into(), "n1".into(), "n2".into()],
            import_deps: vec![],
            projection_digest: Some("p".to_string()),
            node_projection_digest: Some(d0),
        }));
        n1.source_layout = Some(Box::new(SourceLayout {
            prefix: "\n\n".to_string(),
            prefix_sep_len: 2,
            node_projection_digest: Some(d1),
            ..SourceLayout::default()
        }));
        n2.source_layout = Some(Box::new(SourceLayout {
            prefix: "\n\n".to_string(),
            prefix_sep_len: 2,
            node_projection_digest: Some(d2),
            ..SourceLayout::default()
        }));
        let base = SemanticGraph::new([n0, n1.clone(), n2]);

        let p_rm0 = make_patch("p_rm0", "a", vec![GraphOp::RemoveNode { node_id: "n0".into() }]);
        let p_rm1 = make_patch("p_rm1", "b", vec![GraphOp::RemoveNode { node_id: "n1".into() }]);
        let ab = apply_patch_set(&base, &[p_rm0.clone(), p_rm1.clone()]);
        let ba = apply_patch_set(&base, &[p_rm1, p_rm0.clone()]);
        assert_eq!(ab.graph.merkle_root_hex(), ba.graph.merkle_root_hex());
        assert_eq!(
            ab.graph
                .get_node("n2")
                .unwrap()
                .source_layout
                .as_ref()
                .and_then(|l| l.file_header.as_deref()),
            Some("// header\n")
        );

        let mut updated_proj = n1.projection();
        updated_proj.leading_trivia = Some("/// changed".to_string());
        let p_proj1 = make_patch(
            "p_proj1",
            "b",
            vec![GraphOp::SetProjection {
                node_id: "n1".into(),
                projection: updated_proj,
            }],
        );
        let rp_ab = apply_patch_set(&base, &[p_rm0.clone(), p_proj1.clone()]);
        let rp_ba = apply_patch_set(&base, &[p_proj1, p_rm0.clone()]);
        assert_eq!(rp_ab.graph.merkle_root_hex(), rp_ba.graph.merkle_root_hex());

        let p_mv1 = make_patch(
            "p_mv1",
            "b",
            vec![GraphOp::MoveNode {
                node_id: "n1".into(),
                target_module: "mod_b".into(),
                target_file_path: Some("src/mod_b.rs".into()),
            }],
        );
        let mv_ab = apply_patch_set(&base, &[p_rm0.clone(), p_mv1.clone()]);
        let mv_ba = apply_patch_set(&base, &[p_mv1, p_rm0]);
        assert_eq!(mv_ab.graph.merkle_root_hex(), mv_ba.graph.merkle_root_hex());
        assert!(mv_ab.graph.get_node("n1").unwrap().source_layout.is_none());
        assert_eq!(
            mv_ab
                .graph
                .get_node("n2")
                .unwrap()
                .source_layout
                .as_ref()
                .and_then(|l| l.file_header.as_deref()),
            Some("// header\n")
        );
    }

    #[test]
    fn semantic_node_stays_compact_and_from_arcs_matches_new_across_parallel_threshold() {
        assert!(
            std::mem::size_of::<SemanticNode>() <= 512,
            "SemanticNode inline size regressed to {} bytes",
            std::mem::size_of::<SemanticNode>()
        );
        let count = 4_200usize;
        let mut nodes = Vec::with_capacity(count);
        for i in 0..count {
            let mut n = make_fn(
                &format!("fn_{i:05}"),
                &format!("mod_{:03}", i % 64),
                &format!("sym_{:04}", i % 512),
                &format!("pub fn sym() -> usize {{ {i} }}"),
            );
            if i > 0 {
                n.edges.push(Edge {
                    to: format!("fn_{:05}", i - 1).into(),
                    kind: EdgeKind::Calls,
                });
            }
            nodes.push(n);
        }
        let g_new = SemanticGraph::new(nodes.clone());
        let arcs: Vec<std::sync::Arc<SemanticNode>> =
            nodes.into_iter().map(std::sync::Arc::new).collect();
        let g_arcs = SemanticGraph::from_arcs(arcs);

        assert_eq!(g_new.merkle_root_hex(), g_arcs.merkle_root_hex());
        assert_eq!(g_new.get_modules(), g_arcs.get_modules());
        assert_eq!(
            g_new.get_nodes_by_module("mod_007").len(),
            g_arcs.get_nodes_by_module("mod_007").len()
        );
        assert_eq!(
            g_new.find_by_name("sym_0010").len(),
            g_arcs.find_by_name("sym_0010").len()
        );
        assert_eq!(
            g_new.incoming_referrers("fn_00000"),
            g_arcs.incoming_referrers("fn_00000")
        );
    }

    #[test]
    fn remove_patch_warms_base_reverse_edges_and_detects_dangling_references() {
        let count = 4_200usize;
        let mut nodes = Vec::with_capacity(count);
        for i in 0..count {
            let mut n = make_fn(
                &format!("fn_{i:05}"),
                &format!("mod_{:03}", i % 64),
                &format!("sym_{i:05}"),
                &format!("pub fn sym_{i:05}() -> usize {{ {i} }}"),
            );
            if i == 1 {
                n.edges.push(Edge {
                    to: "fn_00000".into(),
                    kind: EdgeKind::Calls,
                });
            }
            nodes.push(n);
        }
        let base = SemanticGraph::new(nodes);
        assert!(!base.has_initialized_reverse_edges());

        let dangling = apply_patch_set(
            &base,
            &[make_patch(
                "rm_referenced",
                "a",
                vec![GraphOp::RemoveNode {
                    node_id: "fn_00000".to_string(),
                }],
            )],
        );
        assert!(base.has_initialized_reverse_edges());
        assert_eq!(dangling.structural_conflicts.len(), 1);
        assert_eq!(
            dangling.structural_conflicts[0].kind,
            StructuralConflictKind::DanglingReference
        );

        let clean = apply_patch_set(
            &base,
            &[make_patch(
                "rm_leaf",
                "a",
                vec![GraphOp::RemoveNode {
                    node_id: "fn_04199".to_string(),
                }],
            )],
        );
        assert!(clean.structural_conflicts.is_empty());
        assert!(clean.graph.has_initialized_reverse_edges());
        assert!(clean.graph.get_node("fn_04199").is_none());
    }
}
