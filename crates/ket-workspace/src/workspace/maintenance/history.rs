use super::{KetWorkspaceServer, KeyRegistry, Result, WorkspaceState};
use crate::FrontierCheckpoint;
use ket_core::{CausalPatch, FinalityState, GraphOp, SemanticGraph, TrackManager};
use ket_crypto::change_set::{
    member_patch_digest_hex, mixed_log_tip_hash, proposal_approval_v3_signing_payload,
    proposal_selection_digest, verify_atomic_change_set_crypto, AuditLogEntry,
    ProposalApprovalV3Payload, ProposalSelection, ProposalSelectionMember, RepositoryBinding,
    PROPOSAL_APPROVAL_V3_VERSION, PROTOCOL_VERSION,
};
use ket_crypto::{
    canonical_proposal_approval_payload, verify_landing_approval, verify_patch_signature,
};
use ket_lang::{replay_frontier_batch_on_graph, LanguageRegistry};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn check(
    audit_entries: &[AuditLogEntry],
    state: Option<&WorkspaceState>,
    keys: &KeyRegistry,
    registry: &LanguageRegistry,
    genesis: SemanticGraph,
    manifests: &[(String, FrontierCheckpoint)],
) -> Result<(usize, SemanticGraph)> {
    let expected_workspace_id = format!("ket-ws-v1:{}", genesis.merkle_root_hex());
    let expected_repository = RepositoryBinding::from_genesis_root(genesis.merkle_root_hex())
        .map_err(|e| e.to_string())?;
    let mut verified_v2_superposition_patch_ids = BTreeSet::new();
    if let Some(s) = state {
        let empty_cosigners = BTreeMap::new();
        for (cs_id, cs) in &s.pending_change_sets {
            if cs_id != &cs.envelope.change_set_id {
                return Err(format!("Invalid pending change set key {cs_id}"));
            }
            verify_atomic_change_set_crypto(
                cs,
                &expected_repository,
                keys,
                None,
                &empty_cosigners,
                false,
                None,
            )
            .map_err(|e| format!("Invalid pending change set {cs_id}: {e}"))?;
        }
        for (cs_id, cs) in &s.superposition_change_sets {
            if cs_id != &cs.envelope.change_set_id {
                return Err(format!("Invalid superposition change set key {cs_id}"));
            }
            verify_atomic_change_set_crypto(
                cs,
                &expected_repository,
                keys,
                None,
                &empty_cosigners,
                false,
                None,
            )
            .map_err(|e| format!("Invalid superposition change set {cs_id}: {e}"))?;
            for m in &cs.members {
                verified_v2_superposition_patch_ids.insert(m.patch_id.clone());
            }
        }
    }
    let mut roots = BTreeMap::from([(0, (0, genesis.merkle_root_hex()))]);
    let mut committed = BTreeSet::new();
    let mut all_patches: Vec<(usize, CausalPatch)> = Vec::new();

    for entry in audit_entries {
        match entry {
            AuditLogEntry::V1(v1) => {
                let patch = &v1.patch;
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
                all_patches.push((v1.index, patch.clone()));
            }
            AuditLogEntry::V2(v2) => {
                for member in &v2.members {
                    let patch = member.to_causal_patch();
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
                        }) && (state.is_some_and(|s| s.track.patch_catalog.contains_key(parent))
                            || verified_v2_superposition_patch_ids.contains(parent));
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
                    all_patches.push((v2.index, patch));
                }
            }
            AuditLogEntry::V2Shredded(shredded) => {
                for (_, member) in &shredded.retained_members {
                    let patch = member.to_causal_patch();
                    if patch
                        .principal
                        .as_ref()
                        .is_some_and(|p| p.actor_id != patch.author)
                    {
                        return Err(format!("Signer and author disagree for {}", patch.id));
                    }
                    if patch.id.is_empty() || !committed.insert(patch.id.clone()) {
                        return Err(format!("Duplicate or empty patch ID {}", patch.id));
                    }
                    all_patches.push((shredded.index, patch));
                }
            }
        }
    }

    let empty = BTreeSet::new();
    let excised = state.map_or(&empty, |s| &s.track.excised_patch_ids);
    let tip_hash = mixed_log_tip_hash(audit_entries);
    let (final_index, final_graph) = if let Some(s) = state {
        if s.log_tip
            .as_ref()
            .is_some_and(|tip| tip != &tip_hash || s.log_entry_count != audit_entries.len())
            || (s.log_tip.is_none() && s.log_entry_count != 0)
        {
            return Err("state.json log tip or entry count mismatch".into());
        }
        check_state(
            s,
            audit_entries,
            &all_patches,
            keys,
            &committed,
            &genesis,
            &expected_workspace_id,
        )?;
        let mut graph = genesis;
        let mut batch = Vec::new();
        let mut index = 0;
        let mut patch_cursor = 0usize;
        for entry in audit_entries {
            let entry_idx = entry.index();
            while patch_cursor < all_patches.len() && all_patches[patch_cursor].0 == entry_idx {
                let patch = &all_patches[patch_cursor].1;
                patch_cursor += 1;
                if excised.contains(&patch.id) {
                    continue;
                }
                batch.push(patch.clone());
                let next = format!("F{}", index + 1);
                if !s.frontier_tips.is_empty() {
                    let tips = s
                        .frontier_tips
                        .get(&next)
                        .ok_or_else(|| format!("Missing frontier {next}"))?;
                    if tips.get(batch.len() - 1) != Some(&patch.id) {
                        return Err(format!("Inconsistent frontier tips at {next}"));
                    }
                    if batch.len() < tips.len() {
                        continue;
                    }
                } else if entry.is_v2() && patch_cursor < all_patches.len() && all_patches[patch_cursor].0 == entry_idx {
                    continue;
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
            if !batch.is_empty() && s.frontier_tips.is_empty() {
                let next = format!("F{}", index + 1);
                let (replayed_graph, _) =
                    replay_frontier_batch_on_graph(registry, &graph, &batch)
                        .map_err(|err| format!("Cannot replay signed frontier {next}: {err}"))?;
                graph = replayed_graph;
                batch.clear();
                index += 1;
            }
            roots.insert(entry_idx + 1, (index, graph.merkle_root_hex()));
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
        let tip = if cp.log_entry_count == 0 {
            None
        } else {
            audit_entries
                .get(cp.log_entry_count - 1)
                .map(AuditLogEntry::entry_hash)
        };
        let hash = KetWorkspaceServer::prefix_hash_from_tip(tip, excised);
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
    audit_entries: &[AuditLogEntry],
    all_patches: &[(usize, CausalPatch)],
    keys: &KeyRegistry,
    committed: &BTreeSet<String>,
    genesis: &SemanticGraph,
    expected_workspace_id: &str,
) -> Result<()> {
    let track_state = &s.track;
    let excised = &track_state.excised_patch_ids;
    let has_shredded = audit_entries.iter().any(AuditLogEntry::is_shredded);
    if !has_shredded && !excised.is_subset(committed) {
        return Err("Unknown excised patch in state.json".into());
    }
    let finality = &s.finality;
    if !finality.records.is_empty() {
        for (id, record) in &finality.records {
            if id != &record.patch_id
                || (!has_shredded && !committed.contains(id))
                || record.state.is_removed() != excised.contains(id)
            {
                return Err(format!("Inconsistent finality for {id}"));
            }
        }
        if excised.iter().any(|id| !finality.records.contains_key(id)) {
            return Err("Missing excision finality record".into());
        }
        for entry in audit_entries {
            if entry.is_v2() {
                let mut settled = 0usize;
                let mut unsettled = 0usize;
                for pid in entry.patch_ids() {
                    if excised.contains(&pid) {
                        continue;
                    }
                    match finality.records.get(&pid).map(|r| &r.state) {
                        Some(FinalityState::Settled) => settled += 1,
                        Some(_) | None => unsettled += 1,
                    }
                }
                if settled > 0 && unsettled > 0 {
                    return Err(format!(
                        "Change set {} has partially settled finality state",
                        entry.change_set_id().unwrap_or("<unknown>")
                    ));
                }
            }
        }
    }
    let mut effective_catalog = BTreeMap::new();
    for (_, patch) in all_patches {
        if let Some(existing) = track_state.patch_catalog.get(&patch.id) {
            if existing != patch {
                return Err(format!(
                    "Patch catalog disagrees with log for {}",
                    patch.id
                ));
            }
        }
        effective_catalog.insert(patch.id.clone(), patch.clone());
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
    let mut v2_member_meta: BTreeMap<String, (String, u32, String)> = BTreeMap::new();
    for entry in audit_entries {
        match entry {
            AuditLogEntry::V2(v2) => {
                for (idx, m) in v2.members.iter().enumerate() {
                    if let Ok(d) = member_patch_digest_hex(m) {
                        v2_member_meta.insert(
                            m.patch_id.clone(),
                            (v2.envelope.change_set_id.clone(), idx as u32, d),
                        );
                    }
                }
            }
            AuditLogEntry::V2Shredded(shredded) => {
                for (idx, m) in &shredded.retained_members {
                    if let Ok(d) = member_patch_digest_hex(m) {
                        v2_member_meta.insert(
                            m.patch_id.clone(),
                            (shredded.envelope.change_set_id.clone(), *idx, d),
                        );
                    }
                }
            }
            AuditLogEntry::V1(_) => {}
        }
    }
    let genesis_root_hex = genesis.merkle_root_hex();
    for (name, proposal) in &hydrated_track_state.proposals {
        let mut authors = proposal.all_authors();
        for pid in &proposal.patch_ids {
            if let Some(patch) = hydrated_track_state.patch_catalog.get(pid) {
                authors.insert(patch.author.clone());
            }
        }
        let digest = proposal.patch_ids_digest();
        let selection_digest_opt = {
            let mut members = Vec::with_capacity(proposal.patch_ids.len());
            let mut ok = true;
            for pid in &proposal.patch_ids {
                if let Some((cs_id, member_index, patch_digest_sha512)) = v2_member_meta.get(pid) {
                    members.push(ProposalSelectionMember {
                        change_set_id: cs_id.clone(),
                        member_index: *member_index,
                        patch_digest_sha512: patch_digest_sha512.clone(),
                        patch_id: pid.clone(),
                    });
                } else if let Some(patch) = hydrated_track_state.patch_catalog.get(pid) {
                    if let Ok(patch_digest_sha512) = ket_crypto::patch_digest_sha512(patch) {
                        members.push(ProposalSelectionMember {
                            change_set_id: format!("v1:{pid}"),
                            member_index: 0,
                            patch_digest_sha512,
                            patch_id: pid.clone(),
                        });
                    } else {
                        ok = false;
                        break;
                    }
                } else {
                    ok = false;
                    break;
                }
            }
            if ok && !members.is_empty() {
                proposal_selection_digest(&ProposalSelection {
                    members,
                    protocol_version: PROTOCOL_VERSION,
                })
                .ok()
            } else {
                None
            }
        };
        let approvals_valid = proposal.approvals.iter().all(|rec| {
            let base_ok = rec.workspace_id == expected_workspace_id
                && rec.slug == proposal.slug
                && track_state.tracks.contains_key(&rec.target_track)
                && rec.base_frontier == proposal.base_frontier
                && rec.patch_ids_digest == digest
                && rec
                    .revision
                    .is_none_or(|rev| rev == proposal.revision.unwrap_or(1))
                && !authors.contains(&rec.approver_id);
            if !base_ok {
                return false;
            }
            let Some(kp) = keys.get(&rec.approver_id) else {
                return false;
            };
            let key_alias = authors.iter().any(|author| {
                keys.get(author)
                    .is_some_and(|ak| ak.public_key_b64 == kp.public_key_b64)
            });
            if key_alias {
                return false;
            }
            if rec.is_v3() {
                let Some(ref sel_digest) = rec.selection_digest_sha512 else {
                    return false;
                };
                if selection_digest_opt.as_deref() != Some(sel_digest.as_str()) {
                    return false;
                }
                let payload = ProposalApprovalV3Payload {
                    approver_cert_digest_sha256: rec.approver_cert_digest_sha256.clone(),
                    approver_cert_id: rec.cert_id.clone(),
                    approver_id: rec.approver_id.clone(),
                    base_frontier: rec.base_frontier.clone(),
                    genesis_merkle_root_sha512: rec
                        .genesis_merkle_root_sha512
                        .clone()
                        .unwrap_or_else(|| genesis_root_hex.clone()),
                    nonce: rec.nonce.clone(),
                    protocol_version: PROPOSAL_APPROVAL_V3_VERSION,
                    revision: rec.revision.unwrap_or_else(|| proposal.revision.unwrap_or(1)),
                    selection_digest_sha512: sel_digest.clone(),
                    slug: rec.slug.clone(),
                    target_track: rec.target_track.clone(),
                    timestamp: rec.timestamp,
                    workspace_id: rec.workspace_id.clone(),
                };
                proposal_approval_v3_signing_payload(&payload)
                    .is_ok_and(|bytes| kp.verify_bytes(&bytes, &rec.signature))
            } else {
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
            }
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
