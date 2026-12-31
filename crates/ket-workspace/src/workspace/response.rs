//! Local signed response actions.
use super::{
    apply_patch_set, json, unix_now_secs, BTreeSet, CausalPatch, KetWorkspaceServer, Kind,
    SecurityContext, ShortLivedCert, Value,
};

impl KetWorkspaceServer {
    pub(super) fn consume_preview_nonce(
        &self,
        nonce: &str,
        timestamp: u64,
        now: u64,
    ) -> Result<(), String> {
        let path = self.store_root.join(".ket/preview-nonces.json");
        let mut seen: std::collections::BTreeMap<String, u64> = match std::fs::read(&path) {
            Ok(data) => serde_json::from_slice(&data).map_err(|e| e.to_string())?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => std::collections::BTreeMap::new(),
            Err(e) => return Err(e.to_string()),
        };
        seen.retain(|_, end| *end >= now);
        if seen
            .insert(
                nonce.into(),
                timestamp.saturating_add(super::DEFAULT_ACTION_MAX_AGE_SECS),
            )
            .is_some()
        {
            return Err("Replayed preview nonce".into());
        }
        super::write_atomic(
            &path,
            &serde_json::to_vec(&seen).map_err(|e| e.to_string())?,
        )
    }
    pub(super) fn paused(&self, patch: &CausalPatch) -> bool {
        self.restrictions.held.contains_key(&patch.id)
            || (!patch.co_signed
                && self.stepped(
                    &patch.author,
                    self.pending_certs.get(&patch.id).map(|(cert, _)| cert),
                ))
    }

    pub(super) fn stepped(&self, actor: &str, cert: Option<&ShortLivedCert>) -> bool {
        self.restrictions
            .stepped(actor, cert, &self.access.issued_certs, unix_now_secs())
    }
    pub(super) fn security_context(&self, actor: &str) -> SecurityContext {
        SecurityContext {
            frontier_id: Some(self.repo.frontier_id()),
            ..Default::default()
        }
        .certificate(
            self.access
                .active_certs
                .get(actor)
                .and_then(|id| self.access.issued_certs.get(id)),
        )
    }
    pub(super) fn inspect_effects(
        &self,
        patch: &CausalPatch,
        cert: Option<&ShortLivedCert>,
    ) -> Result<(), String> {
        if self.security.0.is_none() {
            return Ok(());
        }
        let mut candidate = apply_patch_set(&self.repo.graph, std::slice::from_ref(patch)).graph;
        let touched = patch
            .mutates
            .iter()
            .map(|op| op.target_node_id().to_string())
            .collect::<BTreeSet<_>>();
        if candidate.nodes.len() > 256 {
            let mut sub_nodes = Vec::new();
            let mut seen = BTreeSet::new();
            for nid in &touched {
                if let Some(node) = candidate.get_node(nid) {
                    if seen.insert(node.id.clone()) {
                        sub_nodes.push(node.clone());
                    }
                }
            }
            for res in candidate.polyglot_resource_nodes() {
                if seen.insert(res.id.clone()) {
                    sub_nodes.push(res.clone());
                }
            }
            let mut sub = ket_core::SemanticGraph::new(sub_nodes);
            let relink_report = self.registry.relink_incremental(&mut sub, &touched)?;
            for nid in &touched {
                if let Some(updated) = sub.get_node(nid) {
                    candidate.upsert_node(updated.clone());
                }
            }
            for rid in &relink_report.updated_resource_ids {
                if let Some(res) = sub.get_node(rid) {
                    candidate.upsert_node(res.clone());
                }
            }
        } else {
            self.registry.relink_incremental(&mut candidate, &touched)?;
        }
        let mut red = self.redaction_snapshot();
        red.register_graph_opaque_nodes(&candidate);
        let mut ctx = self.security_context(&patch.author).certificate(cert);
        ctx.patch_id = Some(red.redact_text(&patch.id));
        self.security.graph_change(
            &self.repo.graph,
            &candidate,
            &patch.author,
            ctx,
            &red,
            &touched,
        );
        Ok(())
    }
    pub(super) fn security_response(&mut self, args: &Value) -> Result<Value, String> {
        let who = args["requesterId"].as_str().ok_or("requesterId required")?;
        let (key, policy) = match self.actor_credentials(who, args) {
            Ok(v) => v,
            Err(v) => return Ok(v),
        };
        if !policy.policy.can_manage_policy {
            return Ok(self.reject(who, "canManagePolicy required"));
        }
        let action = args["action"].as_str().ok_or("action required")?;
        let id = args["target"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or("target required")?;
        let (owner, code) = match action {
            "quarantine" | "release" => {
                let Some(p) = self.repo.pending_patches.iter().find(|p| p.id == id) else {
                    return Ok(self.reject(who, "Unknown pending patch"));
                };
                if self.restrictions.held.contains_key(id) != (action == "release") {
                    return Ok(self.reject(who, "Invalid hold transition"));
                }
                (
                    p.author.clone(),
                    if action == "release" {
                        "release"
                    } else {
                        "quarantine"
                    },
                )
            }
            "step-up" => (id.to_owned(), "step_up"),
            "step-up-cert" => (
                self.access
                    .issued_certs
                    .get(id)
                    .ok_or("Unknown certificate")?
                    .actor_id
                    .clone(),
                "step_up_cert",
            ),
            _ => return Err("Invalid response action".into()),
        };
        if owner == who
            || self
                .keys
                .get(&owner)
                .is_some_and(|other| other.public_key_b64 == key.public_key_b64)
        {
            return Ok(self.reject(who, "Independent reviewer required"));
        }
        let until = if args["expiresAt"].is_null() {
            u64::MAX
        } else {
            args["expiresAt"]
                .as_u64()
                .filter(|t| *t > unix_now_secs())
                .ok_or("Invalid expiry")?
        };
        let digest = if matches!(action, "quarantine" | "release") {
            self.repo
                .pending_patches
                .iter()
                .find(|p| p.id == id)
                .map(ket_crypto::patch_digest_sha512)
                .transpose()?
        } else {
            None
        };
        let target = json!({"action":action,"target":id,"owner":owner,"expiresAt":until,"patchDigest":digest});
        match self.prepare_or_verify_rpc_action(
            "ket_security_response",
            who,
            &key,
            &target,
            args,
            args["signature"].as_str(),
        ) {
            Ok(Some(v)) | Err(v) => return Ok(v),
            Ok(None) => {}
        }
        match action {
            "quarantine" => {
                self.restrictions.held.insert(id.into(), owner);
            }
            "release" => {
                self.restrictions.held.remove(id);
            }
            _ => self
                .restrictions
                .tighten(&owner, (action == "step-up-cert").then_some(id), until),
        }
        self.security
            .send(Kind::Response, who, &self.security_context(who), code);
        Ok(json!({"ok":true,"target":target}))
    }
}
