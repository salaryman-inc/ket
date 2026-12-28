use super::KetWorkspaceServer;
use ket_core::{GraphOp, NodeKind, SemanticNode, SuperpositionNode};
use ket_lang::text_merge::{self, Choice, Merge, MAX_BYTES};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    pub strategy: String,
    pub parents: Vec<String>,
    pub choices: Vec<Choice>,
}

impl KetWorkspaceServer {
    pub fn check_text_path(&self, path: &str) -> Result<(), String> {
        let leaf = path
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if self.superposition_policy.opaque_paths.contains(path)
            || leaf == ".env"
            || leaf.starts_with(".env.")
            || leaf
                .rsplit_once('.')
                .is_some_and(|(_, ext)| matches!(ext, "key" | "pem"))
        {
            return Err("Opaque or protected path".into());
        }
        Ok(())
    }

    pub fn text_asset(&self, node: &SemanticNode) -> Result<String, String> {
        let path = node.file_path.as_deref().ok_or("Missing asset path")?;
        self.check_text_path(path)?;
        if node.kind != NodeKind::Asset
            || node.language != "asset"
            || node.secret_metadata.is_some()
            || node.confidentiality.is_some()
            || node.body.starts_with(ket_lang::LEGACY_BLOB_PREFIX)
        {
            return Err("Protected or incompatible asset".into());
        }
        if node.body.len() > MAX_BYTES
            || node
                .blob_ref
                .as_ref()
                .is_some_and(|b| b.byte_len > MAX_BYTES as u64)
        {
            return Err("Text byte budget exceeded".into());
        }
        let bytes = self
            .read_asset_bytes(node)
            .map_err(|_| "Text asset bytes unavailable")?;
        if self.registry.claims_path(path, &bytes) {
            return Err("Path belongs to another handler".into());
        }
        Ok(text_merge::validate(&bytes)?.to_owned())
    }

    pub fn text_merge(&self, sup: &SuperpositionNode) -> Result<Merge, String> {
        let [first, second] = sup.variants.as_slice() else {
            return Err("Text merge requires exactly two writers".into());
        };
        let live = self
            .repo
            .graph
            .get_node(&sup.node_id)
            .ok_or("Missing current asset")?;
        if live.file_path != sup.base.file_path
            || live.language != sup.base.language
            || live.contract != sup.base.contract
            || live.confidentiality.is_some()
            || live.secret_metadata.is_some()
            || live.kind != NodeKind::Asset
        {
            return Err("Asset moved, protected or changed handler".into());
        }
        if first.patch_id == second.patch_id
            || self.repo.pending_patches.iter().any(|patch| {
                patch
                    .mutates
                    .iter()
                    .any(|op| op.target_node_id() == sup.node_id)
                    && !sup.variants.iter().any(|v| v.patch_id == patch.id)
            })
            || !(live == &sup.base
                || sup
                    .variants
                    .iter()
                    .any(|v| v.body == live.body && v.blob_ref == live.blob_ref))
        {
            return Err("Ambiguous writers or stale live asset".into());
        }
        let base = self.text_asset(&sup.base)?;
        let read = |v: &ket_core::SuperpositionVariant| -> Result<String, String> {
            let patch = self
                .repo
                .pending_patches
                .iter()
                .chain(&self.repo.landed_patches)
                .find(|p| p.id == v.patch_id)
                .or_else(|| self.tracks.patch_catalog.get(&v.patch_id))
                .or_else(|| {
                    self.log
                        .entries_from(0)
                        .ok()?
                        .iter()
                        .rev()
                        .find(|entry| entry.patch.id == v.patch_id)
                        .map(|entry| &entry.patch)
                })
                .filter(|p| !self.excised_patch_ids.contains(&p.id))
                .ok_or("Missing variant patch")?;
            let graph = self
                .load_frontier_snapshot_readonly(&patch.base_frontier)?
                .ok_or("Missing text base")?;
            let mut writes = patch
                .mutates
                .iter()
                .filter(|op| op.target_node_id() == sup.node_id);
            let matches = matches!(writes.next(),Some(GraphOp::MutateBody{new_body,new_blob_ref,new_edges,..})
                if new_body==&v.body && new_blob_ref==&v.blob_ref && new_edges==&v.edges);
            if graph.get_node(&sup.node_id) != Some(&sup.base)
                || v.contract != sup.base.contract
                || v.edges != sup.base.edges
                || !matches
                || writes.next().is_some()
            {
                return Err("Unverified common base or incompatible variant".into());
            }
            let mut node = sup.base.clone();
            node.body.clone_from(&v.body);
            node.blob_ref.clone_from(&v.blob_ref);
            self.text_asset(&node)
        };
        text_merge::merge(
            base.as_bytes(),
            read(first)?.as_bytes(),
            read(second)?.as_bytes(),
        )
    }
}

impl KetWorkspaceServer {
    pub(super) fn clean_resolution(
        &self,
        outcome: &super::LensPatchOutcome,
        actor: &str,
        correlation: &ket_core::PatchCorrelation,
    ) -> Option<(serde_json::Value, String)> {
        let super::LensPatchOutcome::Superposition {
            patch_id,
            superpositions,
            ..
        } = outcome
        else {
            return None;
        };
        let [detail] = superpositions.as_slice() else {
            return None;
        };
        let sup = self
            .repo
            .active_superpositions
            .iter()
            .find(|s| s.node_id == detail.node_id)?;
        let owner = sup.resolution.as_ref()?;
        if owner.owner_actor_id != actor
            || owner.escalated
            || !owner.can_self_resolve
            || !sup.variants.iter().any(|v| v.patch_id == *patch_id)
        {
            return None;
        }
        let code = self.text_merge(sup).ok()?.resolve(&[]).ok()?;
        Some((
            serde_json::json!({
                "nodeId":sup.node_id,"actorId":actor,"prepareOnly":true,
                "goalId":correlation.goal_id,
                "sessionId":correlation.session_id,
                "metadata":correlation.metadata,
                "rationale":"Merge independent text edits (ket-lines-v1)",
                "textMerge":{"strategy":text_merge::STRATEGY,"choices":[],"parents":sup.variants.iter().map(|v|&v.patch_id).collect::<Vec<_>>()}
            }),
            code,
        ))
    }

    pub(super) fn submit_clean_resolution(
        &mut self,
        daemon: Option<&crate::server::DaemonClient>,
        signer: &ket_crypto::ActorKeyPair,
        mut request: serde_json::Value,
        code: &str,
    ) -> Result<Option<String>, String> {
        let Some(sup) = self
            .repo
            .active_superpositions
            .iter()
            .find(|s| request["nodeId"] == s.node_id)
        else {
            return Ok(None);
        };
        let Some(owner) = &sup.resolution else {
            return Ok(None);
        };
        let track = owner.target_track.clone();
        let contract = sup.base.contract.clone();
        let frontier = self.repo.frontier_id();
        let workspace = self.workspace_id();
        let mut call = |args: &serde_json::Value| match daemon {
            Some(client) => client.call_tool("ket_resolve", args),
            None => self.call_tool("ket_resolve", args),
        };
        let prepared = call(&request)?;
        if prepared["ok"] != true {
            return Ok(None);
        }
        let mut patch: ket_core::CausalPatch =
            serde_json::from_value(prepared["unsignedPatch"].clone()).map_err(|e| e.to_string())?;
        let [GraphOp::ResolveSuperposition {
            node_id,
            unified_body,
            unified_blob_ref,
            supersedes,
            unified_edges,
            unified_contract,
            unified_symbol_spans,
        }] = patch.mutates.as_slice()
        else {
            return Ok(None);
        };
        if patch.correlation() != ket_core::PatchCorrelation::from_args(&request)?
            || patch.author != signer.actor_id
            || patch.base_frontier != frontier
            || *unified_contract != contract
            || unified_symbol_spans.as_ref().is_some_and(|s| !s.is_empty())
            || !patch.removed_witnesses.is_empty()
            || !patch.witnesses.is_empty()
            || patch.authorization.as_ref().is_none_or(|auth| {
                auth.target_track != track
                    || auth.workspace_id != workspace
                    || auth.solve_mode != "immediate"
            })
            || request["nodeId"] != *node_id
            || request["textMerge"]["parents"] != serde_json::json!(supersedes)
            || &patch.parents != supersedes
            || !unified_edges.is_empty()
        {
            return Ok(None);
        }
        match unified_blob_ref {
            None if unified_body == code => {}
            Some(blob)
                if unified_body.is_empty()
                    && blob.sha512 == ket_lang::sha512_hex(code.as_bytes()) => {}
            _ => return Ok(None),
        }
        request["clientSignature"] = ket_crypto::sign_patch(&mut patch, signer)?.into();
        request["prepareOnly"] = false.into();
        let result = call(&request)?;
        Ok((result["ok"] == true).then_some(patch.id))
    }
}
