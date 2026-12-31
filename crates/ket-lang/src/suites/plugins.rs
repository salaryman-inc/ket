//! Compare individual cases against a base carrying only the candidate test node.
use super::{
    BTreeSet, LanguageRegistry, SandboxPolicy, SemanticGraph, VerificationResult, Witness,
    WitnessResult,
};
use crate::cache::{self, CachedVerificationPayload, DeterminismTier, VerificationCacheKey};
use crate::{LanguageAdapter, VerificationCache};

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

fn report(
    adapter: &dyn LanguageAdapter,
    graph: &SemanticGraph,
    witness: &Witness,
    policy: &SandboxPolicy,
    overlay: Option<&mut crate::blood::Overlay>,
    cache: Option<&VerificationCache>,
) -> Result<WitnessResult, String> {
    let tier = DeterminismTier::DeterministicUnit;
    let slot = cache
        .filter(|_| overlay.is_some() && cache::sandbox_policy_is_cacheable(policy))
        .and_then(|cache| {
            let (digest, net) = cache::full_language_subgraph_digest(graph, "blood", &["blood"]);
            if net {
                return None;
            }
            let salt = cache.effective_salt_for_policy(policy);
            let key = VerificationCacheKey {
                verifier_fingerprint: cache::verifier_fingerprint_for_adapter(
                    "blood-case",
                    adapter,
                    graph,
                    tier,
                    Some(salt.as_str()),
                ),
                witness_or_suite_hash: cache::hash_inline_witness("blood", witness),
                transitive_subgraph_digest: digest,
                config_and_asset_digest: cache::config_and_asset_digest(graph, &[], None),
            };
            Some((cache, key))
        });
    if let Some((store, key)) = &slot {
        if let Some(CachedVerificationPayload::SuiteWitness { result }) = store.get(key, tier) {
            if result.witness_id == witness.id {
                return Ok(result);
            }
        }
    }
    let cases = std::slice::from_ref(witness);
    let mut result = if let Some(overlay) = overlay {
        overlay.verify(graph, cases, policy)
    } else {
        adapter.verify_with_sandbox(graph, cases, policy)?
    };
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
    if let Some((store, key)) = slot {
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

pub(super) fn verify(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    red_base: Option<&SemanticGraph>,
    selected: Option<&BTreeSet<String>>,
    options: (&[crate::BehavioralProbeConfig], Option<&VerificationCache>),
    policy: &SandboxPolicy,
    result: &mut VerificationResult,
) -> Result<(), String> {
    for id in languages(graph)
        .into_iter()
        .filter(|id| registry.has_adapter(id))
    {
        let adapter = registry.get_adapter(id)?;
        let cases = adapter.discover_tests(graph)?;
        if cases.is_empty() {
            continue;
        }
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
                )?
                .passed
                {
                    green.passed = false;
                    green.error = Some("Red-to-green rejected: case already passes on base".into());
                }
            }
            result.ok &= green.passed;
            result.witness_results.push(green);
        }
    }
    Ok(())
}
