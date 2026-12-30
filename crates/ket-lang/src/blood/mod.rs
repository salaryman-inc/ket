//! Host-side verification, resource linking and shared Blood span utilities.
pub mod bind;
pub mod syntax;
mod verify;
use crate::{
    LanguageAdapter, LanguageBindRequest, LanguageBindResult, LanguageIngestOutput,
    PolyglotResourceLinkResult, SandboxPolicy,
};
use ket_core::{
    Edge, EdgeKind, ModuleName, NodeKind, ProjectedModule, SemanticGraph, SemanticNode,
    VerificationResult, Witness,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
pub(crate) use verify::{case_name, probe, run_probe, trace, verdict, Overlay};

#[derive(Debug, Default)]
pub struct BloodLanguageAdapter;

impl LanguageAdapter for BloodLanguageAdapter {
    crate::official::proxy!("blood");
    fn export_to_dir(&self, g: &SemanticGraph, dir: &Path) -> Result<Vec<String>, String> {
        self.project(g)?
            .into_iter()
            .map(|m| {
                crate::write_output_file(dir, &m.file_name, m.code)?;
                Ok(m.file_name)
            })
            .collect()
    }
    fn discover_tests(&self, g: &SemanticGraph) -> Result<Vec<crate::plugin::TestCase>, String> {
        g.nodes
            .values()
            .filter(|n| {
                n.language == "blood"
                    && (n.name.starts_with("test ") || n.name.starts_with("prop "))
            })
            .map(|n| {
                Ok(crate::plugin::TestCase {
                    node_id: n.id.clone(),
                    witness: Witness {
                        id: n.id.clone(),
                        description: n.name.clone(),
                        code: bind::render(g, n)?,
                        target_nodes: std::iter::once(n.id.clone())
                            .chain(n.edges.iter().map(|e| e.to.as_str().to_owned()))
                            .collect(),
                    },
                })
            })
            .collect()
    }
    fn verify(&self, g: &SemanticGraph, w: &[Witness]) -> Result<VerificationResult, String> {
        self.verify_with_sandbox(g, w, &SandboxPolicy::default())
    }
    fn verify_with_sandbox(
        &self,
        g: &SemanticGraph,
        w: &[Witness],
        policy: &SandboxPolicy,
    ) -> Result<VerificationResult, String> {
        Ok(Overlay::default().verify(g, w, policy))
    }
    fn extract_resources(&self, g: &SemanticGraph) -> Result<PolyglotResourceLinkResult, String> {
        let mut exports = BTreeMap::new();
        for n in g
            .nodes
            .values()
            .filter(|n| n.language == "blood" && n.kind == NodeKind::Function && n.exported)
        {
            for a in syntax::lex(&n.body)?.windows(5) {
                if a[0].text == "@" && a[1].text == "export" && a[2].text == "(" && a[4].text == ")"
                {
                    let key = a[3].text.trim_matches('"');
                    if exports.insert(key, n).is_some() {
                        return Err(format!("Ambiguous Blood export {key}"));
                    }
                }
            }
        }
        let mut links = PolyglotResourceLinkResult::default();
        if exports.is_empty() {
            return Ok(links);
        }
        for n in g
            .nodes
            .values()
            .filter(|n| matches!(n.language.as_str(), "ts" | "svelte"))
        {
            let Ok(tokens) = syntax::lex(&n.body) else {
                continue;
            };
            for call in tokens.windows(4) {
                if call[0].text == "exports" && call[1].text == "." && call[3].text == "(" {
                    if let Some(target) = exports.get(call[2].text) {
                        links.added_edges.push((
                            n.id.clone(),
                            Edge {
                                to: target.id.as_str().into(),
                                kind: EdgeKind::UsesResource,
                            },
                        ));
                        links
                            .added_assumptions
                            .push((n.id.clone(), g.assume_contract(&target.id)?));
                    }
                }
            }
        }
        Ok(links)
    }
}
