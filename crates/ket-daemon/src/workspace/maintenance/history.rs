use super::{KetWorkspaceServer, KeyRegistry, PatchLogStore, Result, WorkspaceState};
use crate::FrontierCheckpoint;
use ket_core::{CausalPatch, GraphOp, SemanticGraph, TrackManager};
use ket_crypto::{
    canonical_proposal_approval_payload, verify_landing_approval, verify_patch_signature,
};
use ket_lang::{replay_frontier_batch_on_graph, LanguageRegistry};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn check(
    log: &PatchLogStore,
    state: Option<&WorkspaceState>,
    keys: &KeyRegistry,
    registry: &LanguageRegistry,
    genesis: SemanticGraph,
    manifests: &[(String, FrontierCheckpoint)],
) -> Result<(usize, SemanticGraph)> {
    let expected_workspace_id = format!("ket-ws-v1:{}", genesis.merkle_root_hex());
    let mut roots = BTreeMap::from([(0, (0, genesis.merkle_root_hex()))]);
    let mut committed = BTreeSet::new();
    for entry in &log.entries {
        let patch = &entry.patch;
        if patch.co_signed && patch.authorization.is_none() {
            return Err(format!(
                "Co-signed patch {} missing LandingAuthorization envelope",
                patch.id
            ));
        }
        if let Some(ref auth) = patch.authorization {
            if auth.version != 1 || auth.workspace_id != expected_workspace_id {
                return Err(format!(
                    "Invalid landing authorization workspace or version for {}",
                    patch.id
                ));
            }
        }
        if patch
            .principal
            .as_ref()
            .is_some_and(|p| p.actor_id != patch.author)
        {
            return Err(format!("Signer and author disagree for {}", patch.id));
        }
        let mut unique = BTreeSet::new();
        for parent in &patch.parents {
            let superseded = patch.mutates.iter().any(|op| {
                matches!(op,
                GraphOp::ResolveSuperposition{supersedes,..} if supersedes.contains(parent))
            }) && state.is_some_and(|s| s.track.patch_catalog.contains_key(parent));
            if parent == &patch.id
                || !unique.insert(parent)
                || (!committed.contains(parent) && !superseded)
            {
                return Err(format!("Invalid causal parent {parent} of {}", patch.id));
            }
        }
        if patch.id.is_empty() || !committed.insert(patch.id.clone()) {
            return Err(format!("Duplicate or empty patch ID {}", patch.id));
        }
    }
    let empty = BTreeSet::new();
    let excised = state.map_or(&empty, |s| &s.track.excised_patch_ids);
    let (final_index, final_graph) = if let Some(s) = state {
        if s.log_tip
            .as_ref()
            .is_some_and(|tip| tip != &log.tip_hash() || s.log_entry_count != log.entries.len())
            || (s.log_tip.is_none() && s.log_entry_count != 0)
        {
            return Err("state.json log tip or entry count mismatch".into());
        }
        check_state(s, log, keys, &committed, &genesis, &expected_workspace_id)?;
        let mut graph = genesis;
        let mut batch = Vec::new();
        let mut index = 0;
        for entry in &log.entries {
            if !excised.contains(&entry.patch.id) {
                batch.push(entry.patch.clone());
                let next = format!("F{}", index + 1);
                if !s.frontier_tips.is_empty() {
                    let tips = s
                        .frontier_tips
                        .get(&next)
                        .ok_or_else(|| format!("Missing frontier {next}"))?;
                    if tips.get(batch.len() - 1) != Some(&entry.patch.id) {
                        return Err(format!("Inconsistent frontier tips at {next}"));
                    }
                    if batch.len() < tips.len() {
                        continue;
                    }
                }
                let (replayed_graph, _) =
                    replay_frontier_batch_on_graph(registry, &graph, &batch)
                        .map_err(|err| format!("Cannot replay signed frontier {next}: {err}"))?;
                for node in replayed_graph.nodes.values() {
                    if node.kind.is_secret() {
                        ket_crypto::verify_secret_node_envelopes(
                            node,
                            Some(&expected_workspace_id),
                            keys,
                        )?;
                    }
                    if node.is_confidential() {
                        ket_crypto::verify_confidential_node_envelope(
                            node,
                            Some(&expected_workspace_id),
                            keys,
                        )?;
                    }
                }
                graph = replayed_graph;
                batch.clear();
                index += 1;
            }
            roots.insert(entry.index + 1, (index, graph.merkle_root_hex()));
        }
        if !batch.is_empty()
            || (!s.frontier_tips.is_empty()
                && (s.frontier_tips.len() != index + 1
                    || !s.frontier_tips.get("F0").is_some_and(Vec::is_empty)))
        {
            return Err("Inconsistent state.json frontier boundaries".into());
        }
        (index, graph)
    } else {
        (0, genesis)
    };
    for (name, cp) in manifests {
        let hash = KetWorkspaceServer::prefix_hash(log, cp.log_entry_count, excised);
        if cp
            .history_hash
            .as_ref()
            .is_some_and(|actual| actual != &hash)
        {
            if name != "latest" && name != "genesis" && !excised.is_empty() {
                continue;
            }
            return Err(format!("Checkpoint {name} history hash mismatch"));
        }
        if !roots
            .get(&cp.log_entry_count)
            .is_some_and(|(index, root)| *index == cp.frontier_index && *root == cp.merkle_root_hex)
        {
            return Err(format!("Checkpoint {name} disagrees with signed replay"));
        }
    }
    Ok((final_index, final_graph))
}

fn verify_catalog_patch(patch: &CausalPatch, keys: &KeyRegistry) -> Result<()> {
    let actor = patch
        .principal
        .as_ref()
        .map_or(&patch.author, |p| &p.actor_id);
    if actor != &patch.author
        || !keys
            .get(actor)
            .is_some_and(|key| verify_patch_signature(patch, key))
    {
        return Err(format!("Invalid catalog signature for {}", patch.id));
    }
    let needs_cosign = patch.co_signed
        || patch
            .authorization
            .as_ref()
            .is_some_and(|a| a.cosigner_id.is_some() || a.cosignature.is_some());
    if needs_cosign {
        let valid_cosign = patch.authorization.as_ref().is_some_and(|auth| {
            auth.cosigner_id
                .as_deref()
                .filter(|id| *id != actor.as_str())
                .and_then(|id| keys.get(id))
                .is_some_and(|cosigner| verify_landing_approval(auth, cosigner))
        });
        if !valid_cosign {
            return Err(format!(
                "Invalid catalog landing authorization co-signature for {}",
                patch.id
            ));
        }
    }
    Ok(())
}

fn check_state(
    s: &WorkspaceState,
    log: &PatchLogStore,
    keys: &KeyRegistry,
    committed: &BTreeSet<String>,
    genesis: &SemanticGraph,
    expected_workspace_id: &str,
) -> Result<()> {
    let track_state = &s.track;
    let excised = &track_state.excised_patch_ids;
    if !excised.is_subset(committed) {
        return Err("Unknown excised patch in state.json".into());
    }
    let finality = &s.finality;
    if !finality.records.is_empty() {
        for (id, record) in &finality.records {
            if id != &record.patch_id
                || !committed.contains(id)
                || record.state.is_removed() != excised.contains(id)
            {
                return Err(format!("Inconsistent finality for {id}"));
            }
        }
        if excised.iter().any(|id| !finality.records.contains_key(id)) {
            return Err("Missing excision finality record".into());
        }
    }
    let mut effective_catalog = BTreeMap::new();
    for entry in &log.entries {
        if let Some(existing) = track_state.patch_catalog.get(&entry.patch.id) {
            if existing != &entry.patch {
                return Err(format!(
                    "Patch catalog disagrees with log for {}",
                    entry.patch.id
                ));
            }
        }
        effective_catalog.insert(entry.patch.id.clone(), entry.patch.clone());
    }
    for (id, patch) in &track_state.patch_catalog {
        if id != &patch.id {
            return Err(format!("Invalid catalog ID {id}"));
        }
        if !committed.contains(id) {
            verify_catalog_patch(patch, keys)?;
            effective_catalog.insert(id.clone(), patch.clone());
        }
    }
    let mut pending = BTreeSet::new();
    for patch in &s.pending {
        if !pending.insert(&patch.id)
            || committed.contains(&patch.id)
            || effective_catalog.get(&patch.id) != Some(patch)
        {
            return Err(format!("Inconsistent pending patch {}", patch.id));
        }
    }
    if track_state.tracks.is_empty() {
        return Err("Invalid track configuration: no tracks defined".into());
    }
    let mut hydrated_track_state = track_state.clone();
    hydrated_track_state.patch_catalog = effective_catalog;
    let mut manager = TrackManager::new(genesis.clone());
    manager.restore_persisted_state(hydrated_track_state.clone());
    manager.validate_topology()?;
    let valid_ids = |ids: &[String]| {
        let mut seen = BTreeSet::new();
        ids.iter().all(|id| {
            hydrated_track_state.patch_catalog.contains_key(id)
                && !excised.contains(id)
                && seen.insert(id)
        })
    };
    let relink_registry = ket_lang::create_default_language_registry();
    let relink_step = |graph: &mut SemanticGraph, patch: &ket_core::CausalPatch| {
        let touched = ket_lang::collect_touched_node_ids(std::slice::from_ref(patch));
        relink_registry
            .relink_incremental(graph, &touched)
            .map(|_| ())
    };
    for (name, track) in &hydrated_track_state.tracks {
        if name != &track.name || !valid_ids(&track.patch_ids) {
            return Err(format!("Inconsistent track {name}"));
        }
        manager.materialize_graph_with(&track.patch_ids, relink_step)?;
    }
    for (name, proposal) in &hydrated_track_state.proposals {
        let mut authors = proposal.all_authors();
        for pid in &proposal.patch_ids {
            if let Some(patch) = hydrated_track_state.patch_catalog.get(pid) {
                authors.insert(patch.author.clone());
            }
        }
        let digest = proposal.patch_ids_digest();
        let approvals_valid = proposal.approvals.iter().all(|rec| {
            rec.workspace_id == expected_workspace_id
                && rec.slug == proposal.slug
                && track_state.tracks.contains_key(&rec.target_track)
                && rec.base_frontier == proposal.base_frontier
                && rec.patch_ids_digest == digest
                && !authors.contains(&rec.approver_id)
                && keys.get(&rec.approver_id).is_some_and(|kp| {
                    canonical_proposal_approval_payload(
                        &rec.workspace_id,
                        &rec.slug,
                        &rec.target_track,
                        &rec.base_frontier,
                        &rec.patch_ids_digest,
                        &rec.approver_id,
                        rec.cert_id.as_deref(),
                        &rec.nonce,
                        rec.timestamp,
                    )
                    .is_ok_and(|payload| kp.verify_bytes(&payload, &rec.signature))
                })
        });
        if name != &proposal.slug
            || !track_state.tracks.contains_key(&proposal.base_track)
            || !valid_ids(&proposal.patch_ids)
            || proposal.approved_by.iter().any(|a| authors.contains(a))
            || !approvals_valid
            || proposal.clean != (proposal.conflict_count == 0)
        {
            return Err(format!("Inconsistent proposal {name}"));
        }
    }
    Ok(())
}
