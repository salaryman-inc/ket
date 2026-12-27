use super::handle_json_rpc;
use crate::workspace::{
    check_tool_profile, unix_now_secs, KetWorkspaceServer, McpProfile, ReadAuthoritySnapshot,
    ReadTracking,
};
use ket_core::{EdgeKind, GraphOp, SemanticGraph};
use ket_crypto::{verify_landing_approval, verify_patch_signature};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::{broadcast, Mutex as AsyncMutex};

pub(super) const EVENT_CAPACITY: usize = 128;
pub(super) type Update = (&'static str, String);

/// A structurally shared graph and its matching metadata, published as one unit.
/// Reads never acquire the solver's workspace mutex or the cross-process file lock.
pub(super) struct Snapshot {
    pub(super) status: Value,
    pub(super) envs: Value,
    pub(super) frontier: String,
    pub(super) graph: SemanticGraph,
    pub(super) tips: Vec<String>,
    pub(super) ui_state: Value,
    tracking: ReadTracking,
    authority: ReadAuthoritySnapshot,
    excised: BTreeSet<String>,
    finality: ket_core::FinalityController,
    pub(super) revision: String,
}

const fn op_kind_name(op: &GraphOp) -> &'static str {
    match op {
        GraphOp::SetProjection { .. } => "SetProjection",
        GraphOp::AddNode { .. } => "AddNode",
        GraphOp::RemoveNode { .. } => "RemoveNode",
        GraphOp::MutateBody { .. } => "MutateBody",
        GraphOp::ChangeContract { .. } => "ChangeContract",
        GraphOp::RenameSymbol { .. } => "RenameSymbol",
        GraphOp::MoveNode { .. } => "MoveNode",
        GraphOp::ResolveSuperposition { .. } => "ResolveSuperposition",
    }
}

fn build_ui_state(
    ws: &KetWorkspaceServer,
    status: &Value,
    envs: &Value,
    frontier: &str,
    tips: &[String],
) -> Result<Value, String> {
    let merkle_root = ws.repo.graph.merkle_root_hex();
    let mut latest_provenance: BTreeMap<String, Value> = BTreeMap::new();
    let entries = ws.log.entries.try_as_slice()?;
    let mut audit_entries = Vec::with_capacity(entries.len());

    for entry in entries {
        let patch = &entry.patch;
        let has_signature = patch.signature.is_some();
        let author_sig_ok = ws
            .keys
            .get(&patch.author)
            .is_some_and(|kp| verify_patch_signature(patch, kp));
        let cosign_needed = patch.co_signed
            || patch
                .authorization
                .as_ref()
                .is_some_and(|a| a.cosigner_id.is_some() || a.cosignature.is_some());
        let cosign_ok = !cosign_needed
            || patch.authorization.as_ref().is_some_and(|auth| {
                auth.cosigner_id
                    .as_deref()
                    .filter(|id| *id != patch.author.as_str())
                    .and_then(|id| ws.keys.get(id))
                    .is_some_and(|cosigner| verify_landing_approval(auth, cosigner))
            });
        let signature_verified = author_sig_ok && cosign_ok;
        let mutated_nodes: Vec<String> = patch
            .mutates
            .iter()
            .map(|op| op.target_node_id().to_string())
            .collect();
        let op_kinds: Vec<&'static str> = patch.mutates.iter().map(op_kind_name).collect();
        let excised = ws.excised_patch_ids.contains(&patch.id);
        let finality = ws
            .finality
            .records
            .get(&patch.id)
            .map(|r| &r.state);
        let cosigner_id = patch
            .authorization
            .as_ref()
            .and_then(|a| a.cosigner_id.clone());

        if !excised {
            let prov = json!({
                "patchId": patch.id,
                "author": patch.author,
                "intent": patch.intent,
                "goalId": patch.goal_id,
                "baseFrontier": patch.base_frontier,
                "signatureVerified": signature_verified,
            });
            for nid in &mutated_nodes {
                latest_provenance.insert(nid.clone(), prov.clone());
            }
        }

        audit_entries.push(json!({
            "index": entry.index,
            "prevHash": entry.prev_hash,
            "entryHash": entry.entry_hash,
            "patchId": patch.id,
            "author": patch.author,
            "intent": patch.intent,
            "goalId": patch.goal_id,
            "baseFrontier": patch.base_frontier,
            "parents": patch.parents,
            "mutatedNodes": mutated_nodes,
            "opKinds": op_kinds,
            "coSigned": patch.co_signed,
            "cosignerId": cosigner_id,
            "hasSignature": has_signature,
            "signatureVerified": signature_verified,
            "excised": excised,
            "finality": finality,
        }));
    }

    let superpositions: Vec<Value> = ws
        .repo
        .active_superpositions
        .iter()
        .map(|sup| {
            let base_code = ket_core::render_node_body(&sup.base, &ws.repo.graph)
                .unwrap_or_else(|_| sup.base.body.clone());
            let variants: Vec<Value> = sup
                .variants
                .iter()
                .map(|v| {
                    let rendered = ket_core::render_variant_body(v, &ws.repo.graph, &sup.base)
                        .unwrap_or_else(|_| v.body.clone());
                    let contract_changed = v.contract.signature != sup.base.contract.signature
                        || v.contract.behavior_tags != sup.base.contract.behavior_tags;
                    let has_effect_net = v.edges.iter().any(|e| e.kind == EdgeKind::EffectNet);
                    let has_effect_db = v.edges.iter().any(|e| e.kind == EdgeKind::EffectDb);
                    json!({
                        "patchId": v.patch_id,
                        "author": v.author,
                        "intent": v.intent,
                        "baseFrontier": v.base_frontier,
                        "signature": v.contract.signature,
                        "behaviorTags": v.contract.behavior_tags,
                        "contractChanged": contract_changed,
                        "renderedCode": rendered,
                        "edges": v.edges,
                        "hasEffectNet": has_effect_net,
                        "hasEffectDb": has_effect_db,
                        "witnesses": v.witnesses,
                    })
                })
                .collect();
            json!({
                "nodeId": sup.node_id,
                "symbol": format!("{}::{}", sup.base.module, sup.base.name),
                "module": sup.base.module,
                "name": sup.base.name,
                "kind": sup.base.kind,
                "language": sup.base.language,
                "filePath": sup.base.file_path,
                "baseSignature": sup.base.contract.signature,
                "baseBehaviorTags": sup.base.contract.behavior_tags,
                "baseCode": base_code,
                "baseEdges": sup.base.edges,
                "variants": variants,
            })
        })
        .collect();

    let pending_patches: Vec<Value> = ws
        .repo
        .pending_patches
        .iter()
        .map(|p| {
            let has_net = p
                .mutates
                .iter()
                .any(|op| op.edges().iter().any(|e| e.kind == EdgeKind::EffectNet));
            let has_db = p
                .mutates
                .iter()
                .any(|op| op.edges().iter().any(|e| e.kind == EdgeKind::EffectDb));
            json!({
                "id": p.id,
                "author": p.author,
                "intent": p.intent,
                "goalId": p.goal_id,
                "baseFrontier": p.base_frontier,
                "parents": p.parents,
                "mutatedNodes": p.mutates.iter().map(GraphOp::target_node_id).collect::<Vec<_>>(),
                "hasEffectNet": has_net,
                "hasEffectDb": has_db,
                "coSigned": p.co_signed,
            })
        })
        .collect();

    let mut narrative_goals: BTreeMap<String, Vec<&ket_core::NarrativeEntry>> = BTreeMap::new();
    for item in &ws.narrative.entries {
        narrative_goals
            .entry(item.goal_id.clone())
            .or_default()
            .push(item);
    }

    let mut actor_ids: BTreeSet<&String> = ws.keys.keys.keys().collect();
    actor_ids.extend(ws.policies.keys());
    actor_ids.extend(ws.access.active_certs.keys());
    let actors: Vec<Value> = actor_ids
        .into_iter()
        .map(|id| {
            let pol = ws.effective_actor_policy(id);
            json!({
                "actorId": id,
                "role": ws.actor_role(id),
                "revoked": ws.access.revoked_actors.contains_key(id),
                "enrolled": ws.policies.contains_key(id),
                "activeCertId": ws.access.active_certs.get(id),
                "capabilities": pol.map(|p| json!({
                    "allowedNodes": p.allowed_nodes,
                    "allowNewNetworkEffect": p.allow_new_network_effect,
                    "allowNewDbEffect": p.allow_new_db_effect,
                    "allowProtectedWitnessEdits": p.allow_protected_witness_edits,
                    "canApprovePreviews": p.can_approve_previews,
                    "canApproveEffects": p.can_approve_effects,
                    "canApproveProtectedWitnesses": p.can_approve_protected_witnesses,
                    "canApproveEnvs": p.can_approve_envs,
                    "canIssueCerts": p.can_issue_certs,
                    "canLandLens": p.can_land_lens,
                    "canSyncRemote": p.can_sync_remote,
                    "canExciseActors": p.can_excise_actors,
                    "canManagePolicy": p.can_manage_policy,
                    "requireApproval": ws.access.require_approval.contains(id),
                })),
            })
        })
        .collect();

    let nodes: Vec<Value> = ws
        .repo
        .graph
        .nodes
        .values()
        .map(|n| {
            json!({
                "id": n.id,
                "symbol": format!("{}::{}", n.module, n.name),
                "module": n.module,
                "name": n.name,
                "kind": n.kind,
                "language": n.language,
                "filePath": n.file_path,
                "signature": n.contract.signature,
                "behaviorTags": n.contract.behavior_tags,
                "edges": n.edges,
                "recentProvenance": latest_provenance.get(&n.id),
            })
        })
        .collect();

    Ok(json!({
        "ok": true,
        "frontier": frontier,
        "merkleRoot": merkle_root,
        "workspaceId": ws.workspace_id(),
        "sourceDir": ws.source_dir.to_string_lossy(),
        "nodeCount": ws.repo.graph.nodes.len(),
        "tips": tips,
        "status": status,
        "envs": envs,
        "superpositions": superpositions,
        "causalConflicts": ws.repo.active_causal_conflicts,
        "pendingPatches": pending_patches,
        "auditLog": {
            "integrity": status["logIntegrity"],
            "entries": audit_entries,
        },
        "narrative": {
            "entries": ws.narrative.entries,
            "goals": narrative_goals,
        },
        "actors": actors,
        "nodes": nodes,
    }))
}

impl Snapshot {
    pub(super) fn capture(ws: &mut KetWorkspaceServer) -> Result<Self, String> {
        let status = ws.call_tool_locked("ket_status", &Value::Null)?;
        let envs = ws.call_tool_locked("ket_envs", &Value::Null)?;
        let frontier = ws.repo.frontier_id();
        let tips = ws.repo.tip_patch_ids_at(&frontier);
        let ui_state = build_ui_state(ws, &status, &envs, &frontier, &tips)?;
        Ok(Self {
            status,
            envs,
            frontier,
            graph: ws.repo.graph.clone(),
            tips,
            ui_state,
            tracking: ws.read_tracking.clone(),
            authority: ReadAuthoritySnapshot::from_workspace(ws),
            excised: ws.excised_patch_ids.clone(),
            finality: ws.finality.clone(),
            revision: ws.revision_id()?,
        })
    }
    pub(super) fn changes(&self, previous: &Self, events: &broadcast::Sender<Update>) {
        if self.frontier != previous.frontier {
            let _ = events.send(("frontier", self.frontier.clone()));
        }
        if self.status["activeSuperpositions"] != previous.status["activeSuperpositions"]
            || self.status["activeCausalConflicts"] != previous.status["activeCausalConflicts"]
        {
            let count = self.status["activeSuperpositions"]
                .as_array()
                .map_or(0, Vec::len);
            let data = json!({"frontier": self.frontier, "count": count});
            let _ = events.send(("superposition", data.to_string()));
        }
        if self.frontier == previous.frontier {
            if self.status["pendingPatches"] != previous.status["pendingPatches"] {
                let _ = events.send(("pending", self.frontier.clone()));
            }
            if self.envs != previous.envs {
                let _ = events.send(("envs", self.frontier.clone()));
            }
        }
        if self.excised != previous.excised {
            let _ = events.send((
                "excision",
                json!({"frontier":self.frontier,"count":self.excised.len()}).to_string(),
            ));
        }
        for update in crate::workspace::finality_events(&previous.finality, &self.finality) {
            let _ = events.send(update);
        }
    }
    fn read(&self, name: &str, args: &Value) -> Result<Value, String> {
        match name {
            "ket_status" | "ket_explore" => Ok(self.status.clone()),
            "ket_envs" => Ok(self.envs.clone()),
            "ket_read" => self.tracking.read_authenticated(
                &self.graph,
                &self.frontier,
                args,
                unix_now_secs(),
                |actor, cert| self.authority.verify_actor(actor, cert),
            ),
            _ => Err(format!("Not a snapshot tool: {name}")),
        }
    }
}

pub(super) struct Dispatcher {
    workspace: Arc<Mutex<KetWorkspaceServer>>,
    writer: Arc<AsyncMutex<()>>,
    snapshot: RwLock<Arc<Snapshot>>,
    profile: McpProfile,
    tools: Vec<Value>,
    pub(super) events: broadcast::Sender<Update>,
}

impl Dispatcher {
    pub(super) fn new(workspace: Arc<Mutex<KetWorkspaceServer>>) -> Result<Self, String> {
        let (snapshot, tools, profile) = {
            let mut ws = workspace.lock().map_err(|e| e.to_string())?;
            let _lock = ws.lock_current()?;
            (Snapshot::capture(&mut ws)?, ws.get_tool_definitions(), ws.profile)
        };
        Ok(Self {
            workspace,
            writer: Arc::default(),
            snapshot: RwLock::new(Arc::new(snapshot)),
            profile,
            tools,
            events: broadcast::channel(EVENT_CAPACITY).0,
        })
    }
    pub(super) fn snapshot(&self) -> Arc<Snapshot> {
        self.snapshot.read().unwrap().clone()
    }

    /// Run a non-mutating workspace query against the latest committed disk revision.
    pub(super) async fn query<T: Send + 'static>(
        self: &Arc<Self>,
        operation: impl FnOnce(&mut KetWorkspaceServer) -> Result<T, String> + Send + 'static,
    ) -> Result<T, String> {
        let state = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut ws = state.workspace.lock().map_err(|e| e.to_string())?;
            let _lock = ws.lock_current()?;
            operation(&mut ws)
        })
        .await
        .map_err(|e| e.to_string())?
    }

    /// Serialize writers before dispatch to the blocking pool. A cancelled HTTP
    /// request still runs publication to completion after its operation commits.
    pub(super) async fn write<T: Send + 'static>(
        self: &Arc<Self>,
        operation: impl FnOnce(&mut KetWorkspaceServer) -> Result<T, String> + Send + 'static,
    ) -> Result<T, String> {
        let permit = self.writer.clone().lock_owned().await;
        let state = self.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut ws = state.workspace.lock().map_err(|e| e.to_string())?;
            let result = operation(&mut ws);
            let _lock = ws.lock_current()?;
            let previous = state.snapshot();
            if previous.revision != ws.revision_id()? {
                let current = Arc::new(Snapshot::capture(&mut ws)?);
                *state.snapshot.write().unwrap() = current.clone();
                current.changes(&previous, &state.events);
            }
            result
        })
        .await
        .map_err(|e| e.to_string())?
    }

    pub(super) async fn rpc(self: &Arc<Self>, req: Value) -> Result<Value, String> {
        if matches!(
            req["method"].as_str(),
            Some("resources/list" | "resources/templates/list" | "resources/read")
        ) {
            return Ok(super::resources::rpc(
                &self.snapshot(),
                &req,
                &mut BTreeSet::new(),
            ));
        }
        let name = req["params"]["name"].as_str().unwrap_or_default();
        if req["method"] != "tools/call"
            || matches!(name, "ket_read" | "ket_status" | "ket_explore" | "ket_envs")
        {
            let view = self.snapshot();
            let profile = self.profile;
            return Ok(handle_json_rpc(&req, &self.tools, |tool, args| {
                check_tool_profile(profile, tool)?;
                view.read(tool, args)
            }));
        }
        let state = self.clone();
        self.write(move |ws| {
            Ok(handle_json_rpc(&req, &state.tools, |tool, args| {
                ws.call_tool(tool, args)
            }))
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slow_consumer_lags_instead_of_retaining_history() {
        let (tx, mut rx) = broadcast::channel::<Update>(EVENT_CAPACITY);
        for i in 0..=EVENT_CAPACITY {
            tx.send(("frontier", format!("F{i}"))).unwrap();
        }
        assert_eq!(tx.len(), EVENT_CAPACITY);
        assert!(matches!(
            rx.try_recv(),
            Err(broadcast::error::TryRecvError::Lagged(1))
        ));
    }
}
