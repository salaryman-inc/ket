//! Compare individual cases against a base carrying only the candidate test node.
use super::{
    BTreeSet, LanguageRegistry, SandboxPolicy, SemanticGraph, VerificationResult, Witness,
    WitnessResult,
};
use crate::cache::{
    self, CacheLookupResult, CachedVerificationPayload, DeterminismTier, VerificationCacheKey,
};
use crate::{LanguageAdapter, VerificationCache};
use ket_core::{CheckDeterminismClass, EvidenceDecision, EvidenceOutcome, EvidenceReason};

fn languages(graph: &SemanticGraph) -> BTreeSet<&str> {
    graph
        .nodes
        .values()
        .filter(|n| !n.kind.is_secret() && !n.is_opaque_scope())
        .map(|n| n.language.as_str())
        .collect()
}

pub fn all_witnesses(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
) -> Result<Vec<Witness>, String> {
    let _workers = crate::official::Scope::enter(registry, graph)?;
    let mut witnesses = super::discover_witnesses(graph)?;
    for id in languages(graph)
        .into_iter()
        .filter(|id| registry.has_adapter(id))
    {
        witnesses.extend(
            registry
                .get_adapter(id)?
                .discover_tests(graph)?
                .into_iter()
                .map(|case| case.witness),
        );
    }
    Ok(witnesses)
}

type CaseSlot<'c> = Result<
    (&'c VerificationCache, VerificationCacheKey),
    (CheckDeterminismClass, EvidenceReason),
>;

fn blood_case_cache_slot<'c>(
    cache: &'c VerificationCache,
    adapter: &dyn LanguageAdapter,
    graph: &SemanticGraph,
    witness: &Witness,
    policy: &SandboxPolicy,
) -> CaseSlot<'c> {
    let tier = DeterminismTier::DeterministicUnit;
    if let Some(bypass) = cache::sandbox_policy_bypass_reason(policy) {
        cache.record_bypass();
        Err(bypass)
    } else {
        let (digest, net) = cache::full_language_subgraph_digest(graph, "blood", &["blood"]);
        let blood_ids: BTreeSet<ket_core::NodeId> = graph
            .nodes
            .values()
            .filter(|n| n.language == "blood")
            .map(|n| n.id.clone())
            .collect();
        let nondet = if net {
            Some((
                CheckDeterminismClass::NonDeterministic,
                EvidenceReason::NonDeterministicCheck,
            ))
        } else {
            cache::subgraph_nondeterminism_reason(graph, &blood_ids)
        };
        if let Some(bypass) = nondet {
            cache.record_bypass();
            Err(bypass)
        } else {
            let salt = Some(cache.effective_salt_for_policy(policy));
            match (
                cache::verifier_fingerprint_for_adapter_checked(
                    "blood-case",
                    adapter,
                    graph,
                    tier,
                    salt.as_deref(),
                    policy,
                ),
                cache::config_and_asset_digest_checked(graph, &[], None),
            ) {
                (Ok(verifier_fingerprint), Ok(config_and_asset_digest)) => Ok((
                    cache,
                    VerificationCacheKey {
                        verifier_fingerprint,
                        witness_or_suite_hash: cache::hash_inline_witness("blood", witness),
                        transitive_subgraph_digest: digest,
                        config_and_asset_digest,
                    },
                )),
                (Err(r), _) | (_, Err(r)) => {
                    cache.record_bypass();
                    Err((CheckDeterminismClass::EnvironmentDependent, r))
                }
            }
        }
    }
}

fn report(
    adapter: &dyn LanguageAdapter,
    graph: &SemanticGraph,
    witness: &Witness,
    policy: &SandboxPolicy,
    overlay: Option<&mut crate::blood::Overlay>,
    cache: Option<&VerificationCache>,
    result_out: &mut VerificationResult,
) -> Result<WitnessResult, String> {
    let tier = DeterminismTier::DeterministicUnit;
    let check_id = witness.id.clone();
    let slot = if overlay.is_none() {
        Err((
            CheckDeterminismClass::EnvironmentDependent,
            EvidenceReason::CacheDisabled,
        ))
    } else if let Some(cache) = cache {
        blood_case_cache_slot(cache, adapter, graph, witness, policy)
    } else {
        Err(cache::sandbox_policy_bypass_reason(policy).unwrap_or((
            CheckDeterminismClass::EnvironmentDependent,
            EvidenceReason::CacheDisabled,
        )))
    };
    let (store_slot, miss_class, miss_outcome, miss_reason) = match slot {
        Ok((store, key)) => match store.get_detailed(&key, tier) {
            CacheLookupResult::Hit(payload) => match *payload {
                CachedVerificationPayload::SuiteWitness { result }
                    if result.witness_id == witness.id =>
                {
                    result_out.timings.cache_hits += 1;
                    result_out.timings.evidence.record(EvidenceDecision {
                        check_id,
                        class: CheckDeterminismClass::EnvironmentDependent,
                        outcome: EvidenceOutcome::Reused,
                        reason: if result.passed {
                            EvidenceReason::CacheHitFull
                        } else {
                            EvidenceReason::CacheHitNegative
                        },
                        actual_executed: false,
                        detail: None,
                    });
                    return Ok(result);
                }
                _ => {
                    result_out.timings.cache_misses += 1;
                    (
                        Some((store, key)),
                        CheckDeterminismClass::EnvironmentDependent,
                        EvidenceOutcome::Recomputed,
                        EvidenceReason::CacheMiss,
                    )
                }
            },
            CacheLookupResult::Corrupt => {
                result_out.timings.cache_misses += 1;
                (
                    Some((store, key)),
                    CheckDeterminismClass::EnvironmentDependent,
                    EvidenceOutcome::Recomputed,
                    EvidenceReason::TamperedOrCorrupt,
                )
            }
            CacheLookupResult::Expired => {
                result_out.timings.cache_misses += 1;
                (
                    Some((store, key)),
                    CheckDeterminismClass::EnvironmentDependent,
                    EvidenceOutcome::Recomputed,
                    EvidenceReason::ExpiredTtl,
                )
            }
            CacheLookupResult::Bypassed(r) => (
                None,
                CheckDeterminismClass::EnvironmentDependent,
                EvidenceOutcome::Bypassed,
                r,
            ),
            CacheLookupResult::Miss => {
                result_out.timings.cache_misses += 1;
                (
                    Some((store, key)),
                    CheckDeterminismClass::EnvironmentDependent,
                    EvidenceOutcome::Recomputed,
                    EvidenceReason::CacheMiss,
                )
            }
        },
        Err((class, reason)) => (None, class, EvidenceOutcome::Bypassed, reason),
    };
    let cases = std::slice::from_ref(witness);
    let mut result = if let Some(overlay) = overlay {
        overlay.verify(graph, cases, policy)
    } else {
        adapter.verify_with_sandbox(graph, cases, policy)?
    };
    result_out.timings.evidence.record(EvidenceDecision {
        check_id,
        class: miss_class,
        outcome: miss_outcome,
        reason: miss_reason,
        actual_executed: true,
        detail: None,
    });
    if !result.type_errors.is_empty() || result.witness_results.len() != 1 {
        return Err(format!(
            "Expected one test outcome for {} without runner errors: {:?}",
            witness.id, result.type_errors
        ));
    }
    let row = result.witness_results.remove(0);
    if row.witness_id != witness.id || row.passed != result.ok {
        return Err(format!("Inconsistent test outcome for {}", witness.id));
    }
    if let Some((store, key)) = store_slot {
        store.put(
            &key,
            tier,
            CachedVerificationPayload::SuiteWitness {
                result: row.clone(),
            },
        );
    }
    Ok(row)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn verify(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    red_base: Option<&SemanticGraph>,
    selected: Option<&BTreeSet<String>>,
    options: (&[crate::BehavioralProbeConfig], Option<&VerificationCache>),
    skip_blood_compat: bool,
    policy: &SandboxPolicy,
    result: &mut VerificationResult,
) -> Result<(), String> {
    for id in languages(graph)
        .into_iter()
        .filter(|id| registry.has_adapter(id) && !(skip_blood_compat && *id == "blood"))
    {
        let disc_start = std::time::Instant::now();
        let adapter = registry.get_adapter(id)?;
        let cases = adapter.discover_tests(graph)?;
        let disc_ms = disc_start.elapsed().as_secs_f64() * 1000.0;
        if cases.is_empty() {
            continue;
        }
        let exec_start = std::time::Instant::now();
        let hits_before = result.timings.cache_hits;
        let misses_before = result.timings.cache_misses;
        let mut executed_cases = 0u32;
        let (probes, cache) = options;
        let native = id == "blood" && registry.native_blood();
        let mut green_overlay = native.then(Box::<crate::blood::Overlay>::default);
        let mut red_overlay = native.then(Box::<crate::blood::Overlay>::default);
        let previous = red_base
            .map(|g| adapter.discover_tests(g))
            .transpose()?
            .unwrap_or_default();
        for case in cases {
            let w = &case.witness;
            if selected.is_some_and(|ids| !ids.contains(&w.id)) {
                continue;
            }
            if native && selected.is_none() {
                let n = graph.get_node(&case.node_id).ok_or("Missing Blood case")?;
                let name = crate::blood::case_name(graph, n)?;
                if probes.iter().any(|p| {
                    p.kind.blood()
                        && p.run_as_background_probe
                        && p.id == name
                        && p.spec_files.first().map(String::as_str) == n.file_path.as_deref()
                }) {
                    continue;
                }
            }
            let mut green = report(
                adapter.as_ref(),
                graph,
                w,
                policy,
                green_overlay.as_deref_mut(),
                cache,
                result,
            )?;
            if let Some(base) = red_base.filter(|_| {
                green.passed
                    && !previous.iter().any(|old| {
                        old.node_id == case.node_id
                            && old.witness.id == w.id
                            && old.witness.code == w.code
                    })
            }) {
                let mut red = base.clone();
                red.upsert_node(
                    graph
                        .get_node(&case.node_id)
                        .ok_or("Missing plugin test node")?
                        .clone(),
                );
                if report(
                    adapter.as_ref(),
                    &red,
                    w,
                    policy,
                    red_overlay.as_deref_mut(),
                    cache,
                    result,
                )?
                .passed
                {
                    green.passed = false;
                    green.error = Some("Red-to-green rejected: case already passes on base".into());
                }
            }
            result.ok &= green.passed;
            result.witness_results.push(green);
            executed_cases = executed_cases.saturating_add(1);
        }
        if executed_cases > 0 {
            let exec_ms = exec_start.elapsed().as_secs_f64() * 1000.0;
            let hits = result.timings.cache_hits.saturating_sub(hits_before);
            let misses = result.timings.cache_misses.saturating_sub(misses_before);
            let per = ket_core::PerRunnerTimingSummary {
                runner_id: format!("{id}-compat"),
                plugin_version: crate::test_runner::FIRST_PARTY_RUNNER_VERSION.to_owned(),
                execution_mode: "compat".to_owned(),
                selection: ket_core::PhaseMeasurement::unavailable(
                    "language-provided test selection",
                ),
                runner_startup: ket_core::PhaseMeasurement::unavailable(
                    "compat adapter lifecycle managed by language host",
                ),
                discovery: ket_core::PhaseMeasurement::measured(disc_ms),
                compilation: ket_core::PhaseMeasurement::unavailable(
                    "compilation handled inside language-provided verifier",
                ),
                test_execution: ket_core::PhaseMeasurement::measured(exec_ms),
                result_processing: ket_core::PhaseMeasurement::unavailable(
                    "result normalization folded into language-provided verifier",
                ),
                invocations: executed_cases.saturating_sub(hits),
                batched_invocations: 0,
                worker_spawns: 0,
                worker_reuses: 0,
                worker_discards: 0,
                artifact_builds: 0,
                artifact_reuses: 0,
                evidence_hits: hits,
                evidence_misses: misses,
                widened_selections: 0,
            };
            let mut b = ket_core::RunnerTimingBreakdown {
                discovery: ket_core::PhaseMeasurement::measured(disc_ms),
                test_execution: ket_core::PhaseMeasurement::measured(exec_ms),
                invocations: per.invocations,
                evidence_hits: hits,
                evidence_misses: misses,
                runners: vec![per],
                ..ket_core::RunnerTimingBreakdown::default()
            };
            if let Some(ref mut existing) = result.timings.runner_breakdown {
                existing.merge(&b);
            } else {
                b.selection = ket_core::PhaseMeasurement::unavailable(
                    "language-provided test selection",
                );
                result.timings.runner_breakdown = Some(b);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ket_core::{Contract, Edge, EdgeKind, NodeKind, SemanticNode};

    fn blood_node(id: &str, edges: Vec<Edge>, tags: Vec<String>) -> SemanticNode {
        SemanticNode {
            id: id.to_owned(),
            module: "demo".into(),
            kind: NodeKind::Function,
            name: id.to_owned(),
            language: "blood".into(),
            file_path: Some("demo.blood".into()),
            directive: None,
            order_rank: None,
            leading_trivia: None,
            previous_names: vec![],
            exported: true,
            is_default_export: false,
            contract: Contract {
                signature: format!("fn {id}() -> i32"),
                behavior_tags: tags,
                signature_spans: vec![],
            },
            body: format!("fn {id}() -> i32 {{ 1 }}"),
            edges,
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: vec![],
            span_indexed: false,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        }
    }

    fn case() -> Witness {
        Witness {
            id: "blood:demo:case".into(),
            description: "case".into(),
            code: "test \"case\" { assert true }".into(),
            target_nodes: vec!["subject".into()],
        }
    }

    fn slot_reason(graph: &SemanticGraph) -> (Option<(CheckDeterminismClass, EvidenceReason)>, u64) {
        let cache = VerificationCache::in_memory(crate::VerificationCacheConfig::default());
        let before = cache.stats().bypassed_non_deterministic;
        let res = blood_case_cache_slot(
            &cache,
            &crate::BloodLanguageAdapter,
            graph,
            &case(),
            &SandboxPolicy::default(),
        );
        let after = cache.stats().bypassed_non_deterministic;
        (res.err(), after - before)
    }

    #[test]
    fn blood_case_reuse_bypasses_mutable_effects_and_nondeterminism_tags() {
        let effect = |kind: EdgeKind, to: &str| Edge {
            to: to.into(),
            kind,
        };
        let cases = [
            (
                SemanticGraph::new(vec![blood_node(
                    "subject",
                    vec![effect(EdgeKind::EffectDb, "effect:db:store")],
                    vec![],
                )]),
                CheckDeterminismClass::NonDeterministic,
                EvidenceReason::MutableExternalInput,
            ),
            (
                SemanticGraph::new(vec![blood_node(
                    "subject",
                    vec![effect(EdgeKind::EffectFs, "effect:fs:/tmp/x")],
                    vec![],
                )]),
                CheckDeterminismClass::NonDeterministic,
                EvidenceReason::MutableExternalInput,
            ),
            (
                SemanticGraph::new(vec![blood_node(
                    "subject",
                    vec![effect(EdgeKind::EffectEnv, "effect:env:HOME")],
                    vec![],
                )]),
                CheckDeterminismClass::NonDeterministic,
                EvidenceReason::MutableExternalInput,
            ),
            (
                SemanticGraph::new(vec![blood_node("subject", vec![], vec!["flaky".into()])]),
                CheckDeterminismClass::NonDeterministic,
                EvidenceReason::NonDeterministicCheck,
            ),
            (
                SemanticGraph::new(vec![blood_node(
                    "subject",
                    vec![],
                    vec!["external_state".into()],
                )]),
                CheckDeterminismClass::NonDeterministic,
                EvidenceReason::MutableExternalInput,
            ),
            (
                SemanticGraph::new(vec![blood_node(
                    "subject",
                    vec![],
                    vec!["unknown_input".into()],
                )]),
                CheckDeterminismClass::EnvironmentDependent,
                EvidenceReason::UnknownInput,
            ),
            (
                SemanticGraph::new(vec![blood_node(
                    "subject",
                    vec![effect(EdgeKind::EffectNet, "effect:net:https://example.invalid")],
                    vec![],
                )]),
                CheckDeterminismClass::NonDeterministic,
                EvidenceReason::NonDeterministicCheck,
            ),
        ];
        for (graph, class, reason) in &cases {
            let (err, bypasses) = slot_reason(graph);
            assert_eq!(err, Some((*class, *reason)), "graph {graph:?}");
            assert_eq!(bypasses, 1, "bypass must be recorded for {reason:?}");
        }

        let clean = SemanticGraph::new(vec![blood_node("subject", vec![], vec![])]);
        let (err, _) = slot_reason(&clean);
        assert!(
            err.is_none_or(|(class, reason)| class != CheckDeterminismClass::NonDeterministic
                && reason != EvidenceReason::MutableExternalInput),
            "clean deterministic blood case must not be classified non-deterministic: {err:?}"
        );

        let policy_bypass = SandboxPolicy::default().with_bypass_verification_cache(true);
        let cache = VerificationCache::in_memory(crate::VerificationCacheConfig::default());
        let res = blood_case_cache_slot(
            &cache,
            &crate::BloodLanguageAdapter,
            &clean,
            &case(),
            &policy_bypass,
        );
        assert_eq!(
            res.err(),
            Some((
                CheckDeterminismClass::EnvironmentDependent,
                EvidenceReason::FreshBypass
            ))
        );
    }
}
