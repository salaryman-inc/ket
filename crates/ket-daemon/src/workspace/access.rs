//! Repository trust, authority and certificate constraints.
use super::KetWorkspaceServer;
use ket_core::{CausalPatch, GraphOp};
use ket_crypto::{
    authorize_patch, sign_cert, verify_signed_cert_offline, ActorKeyPair, AuthDecision,
    CapabilityPolicy, CertDecision, CertScope, ShortLivedCert,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Default, Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AccessControl {
    pub ci_actors: BTreeSet<String>,
    pub revoked_actors: BTreeMap<String, ActorRole>,
    pub require_human_approval: BTreeSet<String>,
    /// Pin the latest certificate, including before the agent first connects.
    pub active_certs: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ActorRole {
    Human,
    Agent,
    Ci,
}

pub(super) struct EffectivePolicy {
    policy: CapabilityPolicy,
    cert: Option<ShortLivedCert>,
}

fn allows(patterns: &[String], value: &str) -> bool {
    patterns.iter().any(|s| s == "*" || s == value)
}

fn deny(reason: &str) -> AuthDecision {
    AuthDecision::DeniedEscalation {
        reason: reason.into(),
    }
}

impl EffectivePolicy {
    pub(super) fn record_cert(self, ws: &mut KetWorkspaceServer, patch_id: &str, env: &str) {
        if let Some(cert) = self.cert {
            ws.pending_certs.insert(patch_id.into(), (cert, env.into()));
        }
    }

    pub(super) fn authorize(
        &self,
        ws: &KetWorkspaceServer,
        patch: &CausalPatch,
        env: &str,
    ) -> AuthDecision {
        if let Some(scope) = self.cert.as_ref().and_then(|c| c.scope.as_ref()) {
            if !allows(&scope.allowed_envs, env) {
                return deny("environment_out_of_scope");
            }
            if scope.require_human_approval && !patch.human_co_signed {
                return deny("human_approval_required");
            }
            for op in &patch.mutates {
                let allowed = |module: &str| allows(&scope.allowed_modules, module);
                let in_scope = match op {
                    GraphOp::AddNode { node } => allowed(&node.module),
                    _ => ws
                        .repo
                        .graph
                        .get_node(op.target_node_id())
                        .is_some_and(|node| allowed(&node.module)),
                };
                if !in_scope
                    || matches!(op, GraphOp::MoveNode { target_module, .. } if !allowed(target_module))
                {
                    return deny("module_out_of_scope");
                }
            }
        }
        ws.authorize_local(&self.policy, patch)
    }
}

impl KetWorkspaceServer {
    pub(super) fn authorize_local(
        &self,
        policy: &CapabilityPolicy,
        patch: &CausalPatch,
    ) -> AuthDecision {
        if self.access.require_human_approval.contains(&patch.author) && !patch.human_co_signed {
            return deny("human_approval_required");
        }
        authorize_patch(policy, patch)
    }

    pub fn actor_role(&self, id: &str) -> ActorRole {
        if let Some(role) = self.access.revoked_actors.get(id) {
            *role
        } else if self.human_actors.contains(id) {
            ActorRole::Human
        } else if self.access.ci_actors.contains(id) {
            ActorRole::Ci
        } else {
            ActorRole::Agent
        }
    }

    pub fn enroll_actor(&mut self, key: &ActorKeyPair, role: ActorRole) -> Result<(), String> {
        key.validate_public()?;
        self.mutate(false, |ws| {
            let id = &key.actor_id;
            if ws.access.revoked_actors.contains_key(id)
                || ws.policies.contains_key(id)
                || ws
                    .keys
                    .get(id)
                    .is_some_and(|old| old.public_key_b64 != key.public_key_b64)
            {
                return Err("Actor already enrolled, revoked or has a different audit key".into());
            }
            ws.register_public_key_agent(id, &key.public_key_b64, default_policy(false));
            match role {
                ActorRole::Human => {
                    ws.human_actors.insert(id.clone());
                }
                ActorRole::Ci => {
                    ws.access.ci_actors.insert(id.clone());
                }
                ActorRole::Agent => (),
            }
            Ok(())
        })
    }

    /// Retain the audit key, drop active credentials and withdraw pending work.
    pub fn revoke_actor(&mut self, id: &str) -> Result<(), String> {
        self.mutate(false, |ws| {
            if ws.keys.get(id).is_none() && !ws.trusted_cas.contains_key(id) {
                return Err(format!("Unknown actor {id}"));
            }
            ws.access
                .revoked_actors
                .insert(id.to_owned(), ws.actor_role(id));
            ws.human_actors.remove(id);
            ws.trusted_cas.remove(id);
            ws.policies.remove(id);
            if let Some(cert) = ws.access.active_certs.remove(id) {
                ws.revoke_cert(cert);
            }
            for preview in ws.envs.previews.values_mut() {
                preview.approved_by.retain(|actor| actor != id);
            }
            let pending: Vec<_> = ws
                .repo
                .pending_patches
                .iter()
                .filter(|patch| patch.author == id)
                .map(|patch| patch.id.clone())
                .collect();
            for pid in pending {
                ws.call_tool_locked("ket_withdraw", &json!({"patchId": pid}))?;
            }
            Ok(())
        })
    }

    pub fn update_policy(
        &mut self,
        id: &str,
        update: impl FnOnce(&mut CapabilityPolicy, &mut bool),
    ) -> Result<(), String> {
        self.mutate(false, |ws| {
            let policy = ws
                .policies
                .get_mut(id)
                .ok_or("No active policy for actor")?;
            let mut approval = ws.access.require_human_approval.contains(id);
            update(policy, &mut approval);
            if approval {
                ws.access.require_human_approval.insert(id.to_owned());
            } else {
                ws.access.require_human_approval.remove(id);
            }
            Ok(())
        })
    }

    pub fn issue_agent_cert(
        &mut self,
        key: &ActorKeyPair,
        ttl: u64,
        nodes: Vec<String>,
        scope: CertScope,
    ) -> Result<ShortLivedCert, String> {
        key.validate_public()?;
        if !(1..=86400).contains(&ttl) {
            return Err("TTL must be 1 to 86400 seconds".into());
        }
        self.mutate(false, |ws| {
            let issuer = ws.local_signer()?;
            let id = &key.actor_id;
            if ws.human_actors.contains(id)
                || ws.access.revoked_actors.contains_key(id)
                || ws
                    .keys
                    .get(id)
                    .is_some_and(|k| k.public_key_b64 != key.public_key_b64)
            {
                return Err("Expected a non-revoked agent with a matching public key".into());
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|e| e.to_string())?;
            let cert = sign_cert(
                &issuer,
                ShortLivedCert {
                    cert_id: issuer.new_cert_id()?,
                    actor_id: id.clone(),
                    issuer_id: issuer.actor_id.clone(),
                    not_before: now.as_secs(),
                    not_after: now.as_secs() + ttl,
                    subject_public_key_b64: key.public_key_b64.clone(),
                    allowed_nodes: nodes,
                    scope: Some(scope),
                    issuer_signature: None,
                },
            )?;
            ws.add_trusted_ca(&issuer);
            ws.remember_signer(key);
            ws.policies
                .entry(id.clone())
                .or_insert_with(|| default_policy(true));
            if let Some(old) = ws
                .access
                .active_certs
                .insert(id.clone(), cert.cert_id.clone())
            {
                ws.revoke_cert(old);
            }
            Ok(cert)
        })
    }

    pub fn verify_agent_cert(&self, cert: &ShortLivedCert) -> Result<(), CertDecision> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let decision =
            verify_signed_cert_offline(&self.trusted_cas, &self.revoked_cert_ids, now, cert);
        if decision != CertDecision::Valid {
            return Err(decision);
        }
        if self.access.revoked_actors.contains_key(&cert.actor_id)
            || self.access.revoked_actors.contains_key(&cert.issuer_id)
            || self
                .access
                .active_certs
                .get(&cert.actor_id)
                .is_some_and(|id| id != &cert.cert_id)
        {
            return Err(CertDecision::DeniedRevoked {
                cert_id: cert.cert_id.clone(),
            });
        }
        if self
            .keys
            .get(&cert.actor_id)
            .is_some_and(|key| key.public_key_b64 != cert.subject_public_key_b64)
        {
            return Err(CertDecision::DeniedInvalidSignature);
        }
        Ok(())
    }

    pub(super) fn actor_credentials(
        &mut self,
        actor: &str,
        args: &Value,
    ) -> Result<(ActorKeyPair, EffectivePolicy), Value> {
        if self.access.revoked_actors.contains_key(actor) {
            return Err(self.reject(actor, "actor_revoked"));
        }
        if args["cert"].is_null() {
            if self.access.active_certs.contains_key(actor) {
                return Err(self.reject(actor, "certificate_required"));
            }
            return match (self.keys.get(actor), self.policies.get(actor)) {
                (Some(key), Some(policy)) => Ok((
                    key.clone(),
                    EffectivePolicy {
                        policy: policy.clone(),
                        cert: None,
                    },
                )),
                _ => Err(self.reject(actor, "unknown_actor_not_registered")),
            };
        }
        let Ok(cert) = serde_json::from_value::<ShortLivedCert>(args["cert"].clone()) else {
            return Err(self.reject(actor, "invalid_certificate"));
        };
        if cert.actor_id != actor {
            return Err(self.reject(actor, "cert_actor_mismatch"));
        }
        if let Err(decision) = self.verify_agent_cert(&cert) {
            let mut rejection = self.reject(actor, "invalid_certificate");
            rejection["certDecision"] = json!(decision);
            return Err(rejection);
        }
        let key = ActorKeyPair {
            actor_id: cert.actor_id.clone(),
            algorithm: "ML-DSA-87".to_string(),
            public_key_b64: cert.subject_public_key_b64.clone(),
            private_key_b64: None,
        };
        Ok((key, self.cert_policy(cert)))
    }

    pub(super) fn check_pending_authority(&self, patch: &CausalPatch) -> Result<(), String> {
        let id = &patch.author;
        let allowed = if let Some((cert, env)) = self.pending_certs.get(&patch.id) {
            &cert.actor_id == id
                && self.verify_agent_cert(cert).is_ok()
                && self.cert_policy(cert.clone()).authorize(self, patch, env)
                    == AuthDecision::Allowed
        } else {
            !self.access.active_certs.contains_key(id)
                && self
                    .policies
                    .get(id)
                    .is_some_and(|p| self.authorize_local(p, patch) == AuthDecision::Allowed)
        };
        if !allowed || self.access.revoked_actors.contains_key(id) {
            return Err(format!("Pending patch {} no longer authorized. Withdraw it with ket_withdraw and sign a fresh proposal.", patch.id));
        }
        Ok(())
    }

    fn cert_policy(&self, cert: ShortLivedCert) -> EffectivePolicy {
        let mut policy = self
            .policies
            .get(&cert.actor_id)
            .cloned()
            .unwrap_or_else(|| default_policy(cert.scope.is_some()));
        if !allows(&cert.allowed_nodes, "*") {
            if allows(&policy.allowed_nodes, "*") {
                policy.allowed_nodes.clone_from(&cert.allowed_nodes);
            } else {
                policy
                    .allowed_nodes
                    .retain(|n| cert.allowed_nodes.contains(n));
            }
        }
        if let Some(scope) = &cert.scope {
            policy.allow_new_network_effect &= scope.allow_network_effects;
            policy.allow_new_db_effect &= scope.allow_db_effects;
        }
        EffectivePolicy {
            policy,
            cert: Some(cert),
        }
    }
}

fn default_policy(allow_effects: bool) -> CapabilityPolicy {
    CapabilityPolicy {
        allowed_nodes: vec!["*".into()],
        allow_new_network_effect: allow_effects,
        allow_new_db_effect: allow_effects,
        protected_witnesses: vec![],
    }
}
