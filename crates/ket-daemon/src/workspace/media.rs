//! Bind a selected entry directly. A tile or symbol body is not a whole input file.
use super::KetWorkspaceServer;
use ket_core::{GraphOp, SuperpositionNode};
use ket_lang::{surgical::ResolvePayload, LanguageBindResult};

impl KetWorkspaceServer {
    pub(super) fn media_variant(
        &self,
        sup: &SuperpositionNode,
        payload: &ResolvePayload,
    ) -> Result<Option<LanguageBindResult>, String> {
        if !matches!(
            sup.base.language.as_str(),
            "resource:plugin/media/1" | "resource:plugin/vector/1"
        ) || !matches!(payload, ResolvePayload::Take(_))
        {
            return Ok(None);
        }
        let variant = payload
            .variant_index()
            .and_then(|index| sup.variants.get(index))
            .ok_or("Missing media variant")?;
        let mut candidate = self.repo.graph.clone();
        let mut node = sup.base.clone();
        node.body.clone_from(&variant.body);
        node.blob_ref = variant.blob_ref.clone().map(Box::new);
        node.contract.clone_from(&variant.contract);
        candidate.upsert_node(node);
        let registry = self.registry.resources();
        if let Some(failure) = registry
            .verify_resources(&candidate)
            .into_iter()
            .find(|w| !w.passed)
        {
            return Err(failure
                .error
                .unwrap_or_else(|| "Resource verification failed".into()));
        }
        let links = registry.extract_contracts(&candidate)?;
        Ok(Some(LanguageBindResult {
            ops: vec![GraphOp::ChangeContract {
                node_id: sup.node_id.clone(),
                new_contract: variant.contract.clone(),
                new_body: variant.body.clone(),
                new_edges: links
                    .added_edges
                    .into_iter()
                    .filter_map(|(id, edge)| (id == sup.node_id).then_some(edge))
                    .collect(),
                new_symbol_spans: Some(vec![]),
                new_blob_ref: variant.blob_ref.clone(),
            }],
            assumes: links
                .added_assumptions
                .into_iter()
                .filter_map(|(id, a)| (id == sup.node_id).then_some(a))
                .collect(),
            bound_symbols: vec![],
        }))
    }
}
