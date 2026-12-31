//! The outbound protocol carries immutable inputs, never a signing key or a checkout.
use ket_core::{SemanticGraph, Witness};
use ket_crypto::verification::{digest, Subject};
use ket_lang::suites::TestPolicy;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Job {
    pub subject: Subject,
    pub track: String,
    pub graph: SemanticGraph,
    pub base: SemanticGraph,
    pub witnesses: Vec<Witness>,
    pub tests: TestPolicy,
    pub lease: String,
}

/// Capture the same toolchain and dependency inputs as the verification cache.
pub fn environment(graph: &SemanticGraph, toolchain: &str) -> String {
    let mut snapshot = toolchain.to_string();
    let languages = graph
        .nodes
        .values()
        .map(|n| n.language.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    snapshot.push_str(&languages.len().to_string());
    for language in languages {
        snapshot.push_str(&ket_lang::cache::verifier_fingerprint_for_lang(
            "typecheck",
            language,
            graph,
            ket_lang::DeterminismTier::DeterministicTypecheck,
            None,
        ));
    }
    for hash in crate::workspace::dependency_fingerprints(graph).into_values() {
        snapshot.push_str(&hash);
    }
    ket_crypto::verification::fingerprint(graph, &snapshot)
}

impl Job {
    pub fn id(&self) -> Result<String, String> {
        digest(&self.subject)
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.subject.merkle_root_hex != self.graph.merkle_root_hex() {
            return Err("Verifier candidate mismatch".into());
        }
        if self
            .graph
            .nodes
            .values()
            .chain(self.base.nodes.values())
            .any(|n| n.kind.is_secret() || n.is_confidential() || n.is_opaque_scope())
        {
            return Err("Restricted inputs require a private verifier".into());
        }
        Ok(())
    }
}
