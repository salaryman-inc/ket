//! Compare individual cases against a base carrying only the candidate test node.
use super::{
    BTreeSet, LanguageRegistry, SandboxPolicy, SemanticGraph, VerificationResult, Witness,
    WitnessResult,
};
use crate::LanguageAdapter;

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
) -> Result<WitnessResult, String> {
    let mut result = adapter.verify_with_sandbox(graph, std::slice::from_ref(witness), policy)?;
    if !result.type_errors.is_empty() || result.witness_results.len() != 1 {
        return Err(format!(
            "Expected one test outcome for {} without runner errors",
            witness.id
        ));
    }
    let row = result.witness_results.remove(0);
    if row.witness_id != witness.id || row.passed != result.ok {
        return Err(format!("Inconsistent test outcome for {}", witness.id));
    }
    Ok(row)
}

pub(super) fn verify(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    red_base: Option<&SemanticGraph>,
    selected: Option<&BTreeSet<String>>,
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
        let previous = red_base
            .map(|g| adapter.discover_tests(g))
            .transpose()?
            .unwrap_or_default();
        for case in cases {
            let w = &case.witness;
            if selected.is_some_and(|ids| !ids.contains(&w.id)) {
                continue;
            }
            let mut green = report(adapter.as_ref(), graph, w, policy)?;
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
                if report(adapter.as_ref(), &red, w, policy)?.passed {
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
