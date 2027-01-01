//! Repository trust, authority and certificate constraints.
use super::KetWorkspaceServer;
use ket_core::{CausalPatch, GraphOp, NodeKind};
use ket_crypto::{
    allows_pattern, authorize_patch_with_context, canonical_cert_payload, cert_digest_sha256,
    intersect_capability_policies, intersect_patterns, sign_cert, verify_cert_attenuation,
    verify_signed_cert_with_crl, ActorKeyPair, AuthDecision, CapabilityPolicy, CertDecision,
    CertScope, KeyRegistry, ShortLivedCert, SignedCrl,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_MAX_VERIFIED_CERTS: usize = 256;

#[derive(Debug, Clone)]
struct VerifiedCertEntry {
    cert: ShortLivedCert,
    subject_key: ActorKeyPair,
    policy: CapabilityPolicy,
    last_used: u64,
}

#[derive(Debug)]
struct VerifiedCertCacheInner {
    max_entries: usize,
    tick: u64,
    entries: BTreeMap<(String, String, String), VerifiedCertEntry>,
    hits: u64,
    misses: u64,
    evictions: u64,
    invalidations: u64,
}

impl Default for VerifiedCertCacheInner {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_VERIFIED_CERTS,
            tick: 0,
            entries: BTreeMap::new(),
            hits: 0,
            misses: 0,
            evictions: 0,
            invalidations: 0,
        }
    }
}

/// Bounded verified-certificate cache keyed by `(authorityFingerprint, certId, certDigest)`.
///
/// Time validity (`notBefore`/`notAfter`), revocation lists, and active-cert pinning are
/// always re-checked live on every lookup so expired or revoked credentials never hit.
#[derive(Debug, Clone, Default)]
pub(crate) struct VerifiedCertCache(Arc<Mutex<VerifiedCertCacheInner>>);

impl VerifiedCertCache {
    pub(crate) fn clear(&self) {
        let mut inner = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !inner.entries.is_empty() {
            inner.entries.clear();
            inner.invalidations = inner.invalidations.saturating_add(1);
        }
    }

    pub(crate) fn set_max_entries(&self, max_entries: usize) {
        let mut inner = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.max_entries = max_entries.max(1);
        while inner.entries.len() > inner.max_entries {
            if let Some(oldest) = inner
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(k, _)| k.clone())
            {
                inner.entries.remove(&oldest);
                inner.evictions = inner.evictions.saturating_add(1);
            } else {
                break;
            }
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .len()
    }

    pub(crate) fn cache_metrics(&self) -> ket_core::CacheMetricsSnapshot {
        let inner = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry_est = 16_384u64;
        let resident = (inner.entries.len() as u64).saturating_mul(entry_est);
        let budget = (inner.max_entries as u64).saturating_mul(entry_est);
        let total = inner.hits.saturating_add(inner.misses);
        let mut snap = ket_core::CacheMetricsSnapshot {
            name: "verified_certs".into(),
            budget_bytes: budget,
            baseline_budget_bytes: budget,
            hard_limit_bytes: Some(budget),
            resident_bytes: resident,
            pinned_resident_bytes: 0,
            pinned_evicted_bytes: 0,
            effective_live_bytes: resident,
            entry_count: inner.entries.len(),
            pinned_entry_count: 0,
            shared_holders: Arc::strong_count(&self.0),
            hits: inner.hits,
            misses: inner.misses,
            hit_rate: if total > 0 {
                inner.hits as f64 / total as f64
            } else {
                0.0
            },
            evictions: inner.evictions,
            pinned_evictions: 0,
            oversized_bypasses: 0,
            over_budget_events: 0,
            is_over_budget: resident > budget,
            reloads: 0,
            reload_bytes: 0,
            reload_us_sum: 0,
            invalidations: inner.invalidations,
            ..ket_core::CacheMetricsSnapshot::default()
        };
        snap.recompute_pressure();
        snap
    }

    fn get(
        &self,
        authority_fp: &str,
        cert_id: &str,
        cert_digest: &str,
    ) -> Option<(ShortLivedCert, ActorKeyPair, CapabilityPolicy)> {
        let mut inner = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.tick = inner.tick.saturating_add(1);
        let tick = inner.tick;
        let key = (
            authority_fp.to_owned(),
            cert_id.to_owned(),
            cert_digest.to_owned(),
        );
        let Some(entry) = inner.entries.get_mut(&key) else {
            inner.misses = inner.misses.saturating_add(1);
            return None;
        };
        entry.last_used = tick;
        let out = (
            entry.cert.clone(),
            entry.subject_key.clone(),
            entry.policy.clone(),
        );
        inner.hits = inner.hits.saturating_add(1);
        Some(out)
    }

    fn remove(&self, authority_fp: &str, cert_id: &str, cert_digest: &str) {
        let key = (
            authority_fp.to_owned(),
            cert_id.to_owned(),
            cert_digest.to_owned(),
        );
        let mut inner = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if inner.entries.remove(&key).is_some() {
            inner.invalidations = inner.invalidations.saturating_add(1);
        }
    }

    fn insert(
        &self,
        authority_fp: String,
        cert: ShortLivedCert,
        cert_digest: String,
        subject_key: ActorKeyPair,
        policy: CapabilityPolicy,
    ) {
        let mut inner = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.tick = inner.tick.saturating_add(1);
        let tick = inner.tick;
        let key = (authority_fp, cert.cert_id.clone(), cert_digest);
        if !inner.entries.contains_key(&key) && inner.entries.len() >= inner.max_entries {
            if let Some(oldest) = inner
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(k, _)| k.clone())
            {
                inner.entries.remove(&oldest);
                inner.evictions = inner.evictions.saturating_add(1);
            }
        }
        inner.entries.insert(
            key,
            VerifiedCertEntry {
                cert,
                subject_key,
                policy,
                last_used: tick,
            },
        );
    }
}

fn parse_cert_ref(val: &Value) -> Result<(&str, &str), (String, Option<CertDecision>)> {
    let cert_id = val["certId"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ("invalid_certificate".to_owned(), None))?;
    let cert_digest = val["certDigest"]
        .as_str()
        .map(str::trim)
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| ("invalid_certificate".to_owned(), None))?;
    Ok((cert_id, cert_digest))
}

fn check_cached_cert_live(
    access: &AccessControl,
    revoked_cert_ids: &[String],
    signed_crls: &[SignedCrl],
    cert: &ShortLivedCert,
    now: u64,
) -> Result<(), CertDecision> {
    if now < cert.not_before {
        return Err(CertDecision::DeniedNotYetValid {
            now,
            not_before: cert.not_before,
        });
    }
    if now >= cert.not_after {
        return Err(CertDecision::DeniedExpired {
            now,
            not_after: cert.not_after,
        });
    }
    if access.revoked_actors.contains_key(&cert.actor_id)
        || access.revoked_actors.contains_key(&cert.issuer_id)
        || is_actor_revoked_by_crl(signed_crls, &cert.actor_id, now)
        || is_actor_revoked_by_crl(signed_crls, &cert.issuer_id, now)
        || revoked_cert_ids.iter().any(|id| id == &cert.cert_id)
        || signed_crls.iter().any(|crl| {
            crl.entries.iter().any(|entry| {
                now >= entry.revoked_at
                    && (entry.cert_id == cert.cert_id
                        || entry.actor_id.as_deref() == Some(cert.actor_id.as_str()))
            })
        })
        || access
            .active_certs
            .get(&cert.actor_id)
            .is_some_and(|id| id != &cert.cert_id)
    {
        return Err(CertDecision::DeniedRevoked {
            cert_id: cert.cert_id.clone(),
        });
    }
    if let Some(parent_id) = &cert.issuer_cert_id {
        let Some(parent) = access.issued_certs.get(parent_id) else {
            return Err(CertDecision::DeniedRevoked {
                cert_id: cert.cert_id.clone(),
            });
        };
        check_cached_cert_live(access, revoked_cert_ids, signed_crls, parent, now)?;
    }
    Ok(())
}

fn compute_authority_fingerprint(
    keys: &KeyRegistry,
    policies: &BTreeMap<String, CapabilityPolicy>,
    access: &AccessControl,
    trusted_cas: &BTreeMap<String, ActorKeyPair>,
    revoked_cert_ids: &[String],
    signed_crls: &[SignedCrl],
) -> String {
    let key_pubs: BTreeMap<&str, &str> = keys
        .keys
        .iter()
        .map(|(id, kp)| (id.as_str(), kp.public_key_b64.as_str()))
        .collect();
    let ca_pubs: BTreeMap<&str, &str> = trusted_cas
        .iter()
        .map(|(id, kp)| (id.as_str(), kp.public_key_b64.as_str()))
        .collect();
    let payload = serde_json::to_vec(&json!({
        "keys": key_pubs,
        "trustedCas": ca_pubs,
        "policies": policies,
        "revokedActors": &access.revoked_actors,
        "activeCerts": &access.active_certs,
        "revokedCertIds": revoked_cert_ids,
        "signedCrls": signed_crls,
    }))
    .unwrap_or_default();
    hex::encode(Sha256::digest(&payload))
}

/// Lightweight snapshot of actor keys, policies, and CA revocation state for lock-free authenticated reads.
#[derive(Debug, Clone)]
pub struct ReadAuthoritySnapshot {
    keys: KeyRegistry,
    policies: BTreeMap<String, CapabilityPolicy>,
    access: AccessControl,
    trusted_cas: BTreeMap<String, ActorKeyPair>,
    revoked_cert_ids: Vec<String>,
    signed_crls: Vec<SignedCrl>,
    authority_fingerprint: String,
    verified_certs: VerifiedCertCache,
}

impl ReadAuthoritySnapshot {
    pub fn from_workspace(ws: &KetWorkspaceServer) -> Self {
        let authority_fingerprint = compute_authority_fingerprint(
            &ws.keys,
            &ws.policies,
            &ws.access,
            &ws.trusted_cas,
            &ws.revoked_cert_ids,
            &ws.signed_crls,
        );
        Self {
            keys: ws.keys.clone(),
            policies: ws.policies.clone(),
            access: ws.access.clone(),
            trusted_cas: ws.trusted_cas.clone(),
            revoked_cert_ids: ws.revoked_cert_ids.clone(),
            signed_crls: ws.signed_crls.clone(),
            authority_fingerprint,
            verified_certs: ws.verified_certs.clone(),
        }
    }

    /// Retain only the credential, never its old permissions. First-time signer
    /// registration can change the authority fingerprint during a submission.
    pub fn capture_notice_certificate(&self, args: &mut Value) {
        if !args["cert"].is_null() || args["certRef"].is_null() {
            return;
        }
        let Ok((id, digest)) = parse_cert_ref(&args["certRef"]) else {
            return;
        };
        if let Some((cert, _, _)) = self.verified_certs.get(&self.authority_fingerprint, id, digest) {
            args["cert"] = serde_json::json!(cert);
            args["certRef"] = Value::Null;
        }
    }

    pub fn resolve_actor_policy(
        &self,
        actor: &str,
        cert_val: &Value,
    ) -> Result<(ActorKeyPair, CapabilityPolicy), (String, Option<CertDecision>)> {
        self.resolve_actor_policy_with_ref(actor, cert_val, &Value::Null)
            .map(|(key, policy, _)| (key, policy))
    }

    pub fn resolve_actor_policy_from_args(
        &self,
        actor: &str,
        args: &Value,
    ) -> Result<(ActorKeyPair, CapabilityPolicy, bool), (String, Option<CertDecision>)> {
        self.resolve_actor_policy_with_ref(actor, &args["cert"], &args["certRef"])
    }

    fn resolve_actor_policy_with_ref(
        &self,
        actor: &str,
        cert_val: &Value,
        cert_ref_val: &Value,
    ) -> Result<(ActorKeyPair, CapabilityPolicy, bool), (String, Option<CertDecision>)> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        if self.access.revoked_actors.contains_key(actor)
            || is_actor_revoked_by_crl(&self.signed_crls, actor, now)
        {
            return Err(("actor_revoked".into(), None));
        }
        if !cert_val.is_null() && !cert_ref_val.is_null() {
            return Err(("ambiguous_credentials".into(), None));
        }
        if !cert_ref_val.is_null() {
            let (cert_id, cert_digest) = parse_cert_ref(cert_ref_val)?;
            if self.revoked_cert_ids.iter().any(|id| id == cert_id) {
                return Err((
                    "invalid_certificate".into(),
                    Some(CertDecision::DeniedRevoked {
                        cert_id: cert_id.to_owned(),
                    }),
                ));
            }
            if let Some((cert, subject_key, policy)) =
                self.verified_certs
                    .get(&self.authority_fingerprint, cert_id, cert_digest)
            {
                if cert.actor_id != actor {
                    return Err(("cert_actor_mismatch".into(), None));
                }
                if let Err(decision) = check_cached_cert_live(
                    &self.access,
                    &self.revoked_cert_ids,
                    &self.signed_crls,
                    &cert,
                    now,
                ) {
                    self.verified_certs
                        .remove(&self.authority_fingerprint, cert_id, cert_digest);
                    return Err(("invalid_certificate".into(), Some(decision)));
                }
                return Ok((subject_key, policy, true));
            }
            return Err(("cert_ref_unknown".into(), None));
        }
        if cert_val.is_null() {
            if self.access.active_certs.contains_key(actor) {
                return Err(("certificate_required".into(), None));
            }
            return match (self.keys.get(actor), self.policies.get(actor)) {
                (Some(key), Some(policy)) => Ok((key.clone(), policy.clone(), false)),
                _ => Err(("unknown_actor_not_registered".into(), None)),
            };
        }
        let Ok(cert) = serde_json::from_value::<ShortLivedCert>(cert_val.clone()) else {
            return Err(("invalid_certificate".into(), None));
        };
        if cert.actor_id != actor {
            return Err(("cert_actor_mismatch".into(), None));
        }
        let cert_digest = cert_digest_sha256(&cert);
        if let Some((cached_cert, subject_key, policy)) =
            self.verified_certs
                .get(&self.authority_fingerprint, &cert.cert_id, &cert_digest)
        {
            if cached_cert == cert {
                if let Err(decision) = check_cached_cert_live(
                    &self.access,
                    &self.revoked_cert_ids,
                    &self.signed_crls,
                    &cached_cert,
                    now,
                ) {
                    self.verified_certs.remove(
                        &self.authority_fingerprint,
                        &cert.cert_id,
                        &cert_digest,
                    );
                    return Err(("invalid_certificate".into(), Some(decision)));
                }
                return Ok((subject_key, policy, true));
            }
        }
        if let Err(decision) = verify_cert_chain_with(
            &self.trusted_cas,
            &self.revoked_cert_ids,
            &self.signed_crls,
            &self.access,
            &self.policies,
            &self.keys,
            &cert,
            now,
            &mut BTreeSet::new(),
        ) {
            return Err(("invalid_certificate".into(), Some(decision)));
        }
        let policy = resolve_cert_policy_from_maps(
            &self.access,
            &self.policies,
            &self.trusted_cas,
            &cert,
            &mut BTreeSet::new(),
        );
        let subject_key = ActorKeyPair {
            actor_id: cert.actor_id.clone(),
            algorithm: "ML-DSA-87".to_string(),
            public_key_b64: cert.subject_public_key_b64.clone(),
            private_key_b64: None,
        };
        self.verified_certs.insert(
            self.authority_fingerprint.clone(),
            cert,
            cert_digest,
            subject_key.clone(),
            policy.clone(),
        );
        Ok((subject_key, policy, false))
    }

    /// Compute a stable hex digest of policy, certificate, revocation, and CRL state.
    pub fn fingerprint(&self) -> String {
        self.authority_fingerprint.clone()
    }
}

/// Compute a 16-hex fingerprint of an effective read [`CapabilityPolicy`] for event cursors.
pub fn policy_fingerprint(policy: Option<&CapabilityPolicy>) -> String {
    let Some(p) = policy else {
        return "anon000000000000".to_owned();
    };
    let payload = serde_json::to_vec(&json!({
        "allowedNodes": &p.allowed_nodes,
        "allowedReadModules": &p.allowed_read_modules,
        "allowedSecretScopes": &p.allowed_secret_scopes,
        "canManagePolicy": p.can_manage_policy,
        "canApproveProposals": p.can_approve_proposals,
        "canApproveTracks": &p.can_approve_tracks,
    }))
    .unwrap_or_default();
    hex::encode(Sha256::digest(&payload))[..16].to_owned()
}

fn resolve_cert_policy_from_maps(
    access: &AccessControl,
    policies: &BTreeMap<String, CapabilityPolicy>,
    trusted_cas: &BTreeMap<String, ActorKeyPair>,
    cert: &ShortLivedCert,
    visited: &mut BTreeSet<String>,
) -> CapabilityPolicy {
    if !visited.insert(cert.cert_id.clone()) {
        return CapabilityPolicy::default();
    }
    let mut policy = if let Some(parent_id) = &cert.issuer_cert_id {
        access
            .issued_certs
            .get(parent_id)
            .map_or_else(CapabilityPolicy::default, |parent| {
                resolve_cert_policy_from_maps(access, policies, trusted_cas, parent, visited)
            })
    } else if let Some(issuer_policy) = policies.get(&cert.issuer_id) {
        issuer_policy.clone()
    } else if trusted_cas.contains_key(&cert.issuer_id) {
        if cert.scope.is_some() {
            CapabilityPolicy::operator_full()
        } else {
            CapabilityPolicy::default()
        }
    } else {
        CapabilityPolicy::default()
    };

    if let Some(enrolled) = policies.get(&cert.actor_id) {
        policy = intersect_policies(&policy, enrolled);
    }

    policy.allowed_nodes = intersect_patterns(&policy.allowed_nodes, &cert.allowed_nodes);
    if let Some(scope) = &cert.scope {
        policy.allowed_read_modules =
            intersect_patterns(&policy.allowed_read_modules, &scope.allowed_read_modules);
        policy.allowed_secret_scopes =
            intersect_patterns(&policy.allowed_secret_scopes, &scope.allowed_secret_scopes);
        policy.allow_new_network_effect &= scope.allow_network_effects;
        policy.allow_new_db_effect &= scope.allow_db_effects;
        policy.allow_protected_witness_edits &= scope.allow_protected_witness_edits;
        policy.can_approve_effects &= scope.can_approve_effects;
        policy.can_approve_protected_witnesses &= scope.can_approve_protected_witnesses;
        policy.can_approve_proposals &= scope.can_approve_proposals;
        policy.can_approve_tracks =
            intersect_patterns(&policy.can_approve_tracks, &scope.can_approve_tracks);
        policy.can_issue_certs &= scope.can_issue_certs;
        policy.can_land_lens &= scope.can_land_lens;
        policy.can_sync_remote &= scope.can_sync_remote;
        policy.can_excise_actors &= scope.can_excise_actors;
        policy.can_manage_scopes &= scope.can_manage_scopes;
        policy.can_rotate_deks &= scope.can_rotate_deks;
    } else {
        policy = intersect_policies(&policy, &CapabilityPolicy::default());
    }
    policy.can_manage_policy = false;
    policy.can_declassify = false;
    policy
}

fn is_actor_revoked_by_crl(signed_crls: &[SignedCrl], actor: &str, now: u64) -> bool {
    signed_crls.iter().any(|crl| {
        crl.entries
            .iter()
            .any(|entry| entry.actor_id.as_deref() == Some(actor) && now >= entry.revoked_at)
    })
}

#[allow(clippy::too_many_arguments)]
fn verify_cert_chain_with(
    trusted_cas: &BTreeMap<String, ActorKeyPair>,
    revoked_cert_ids: &[String],
    signed_crls: &[SignedCrl],
    access: &AccessControl,
    policies: &BTreeMap<String, CapabilityPolicy>,
    keys: &KeyRegistry,
    cert: &ShortLivedCert,
    now: u64,
    visited: &mut BTreeSet<String>,
) -> Result<(), CertDecision> {
    if !visited.insert(cert.cert_id.clone()) {
        return Err(CertDecision::DeniedRevoked {
            cert_id: cert.cert_id.clone(),
        });
    }
    let decision =
        verify_signed_cert_with_crl(trusted_cas, revoked_cert_ids, signed_crls, now, cert);
    if decision != CertDecision::Valid {
        if matches!(decision, CertDecision::DeniedRevoked { .. }) {
            tracing::warn!(
                target: "ket.telemetry",
                event = "security_denial",
                category = "revoked_crl",
                actor = %cert.actor_id,
                reason = %decision.as_oracle_str(),
            );
        } else {
            tracing::warn!(
                target: "ket.telemetry",
                event = "security_denial",
                category = "invalid_signature",
                actor = %cert.actor_id,
                reason = %decision.as_oracle_str(),
            );
        }
        return Err(decision);
    }
    if access.revoked_actors.contains_key(&cert.actor_id)
        || access.revoked_actors.contains_key(&cert.issuer_id)
        || access
            .active_certs
            .get(&cert.actor_id)
            .is_some_and(|id| id != &cert.cert_id)
    {
        return Err(CertDecision::DeniedRevoked {
            cert_id: cert.cert_id.clone(),
        });
    }
    if policies
        .get(&cert.issuer_id)
        .is_some_and(|p| !p.can_issue_certs)
    {
        return Err(CertDecision::DeniedUntrustedIssuer {
            issuer_id: cert.issuer_id.clone(),
        });
    }
    if keys
        .get(&cert.actor_id)
        .is_some_and(|key| key.public_key_b64 != cert.subject_public_key_b64)
    {
        return Err(CertDecision::DeniedInvalidSignature);
    }
    if let Some(parent_id) = &cert.issuer_cert_id {
        let Some(parent) = access.issued_certs.get(parent_id) else {
            return Err(CertDecision::DeniedRevoked {
                cert_id: cert.cert_id.clone(),
            });
        };
        if parent.actor_id != cert.issuer_id {
            return Err(CertDecision::DeniedInvalidSignature);
        }
        if !parent.scope.as_ref().is_some_and(|s| s.can_issue_certs) {
            return Err(CertDecision::DeniedUntrustedIssuer {
                issuer_id: cert.issuer_id.clone(),
            });
        }
        if let Err(parent_err) = verify_cert_chain_with(
            trusted_cas,
            revoked_cert_ids,
            signed_crls,
            access,
            policies,
            keys,
            parent,
            now,
            visited,
        ) {
            return match parent_err {
                CertDecision::DeniedExpired { .. } => Err(CertDecision::DeniedExpired {
                    now,
                    not_after: parent.not_after,
                }),
                _ => Err(CertDecision::DeniedRevoked {
                    cert_id: cert.cert_id.clone(),
                }),
            };
        }
    } else if access.active_certs.contains_key(&cert.issuer_id) {
        return Err(CertDecision::DeniedUntrustedIssuer {
            issuer_id: cert.issuer_id.clone(),
        });
    }
    Ok(())
}

#[derive(Default, Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AccessControl {
    pub ci_actors: BTreeSet<String>,
    pub revoked_actors: BTreeMap<String, ActorRole>,
    #[serde(default, alias = "requireHumanApproval")]
    pub require_approval: BTreeSet<String>,
    /// Pin the latest certificate, including before the actor first connects.
    pub active_certs: BTreeMap<String, String>,
    /// Track `cert_id -> issuer_actor_id` for delegation auditing and cascading revocation.
    #[serde(default)]
    pub cert_issuers: BTreeMap<String, String>,
    /// Track `cert_id -> parent_cert_id` when a cert-authenticated principal sub-delegates.
    #[serde(default)]
    pub cert_parent_certs: BTreeMap<String, String>,
    /// Retain issued certificate records so ancestor validity can be checked offline.
    #[serde(default)]
    pub issued_certs: BTreeMap<String, ShortLivedCert>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ActorRole {
    Human,
    Agent,
    Ci,
}

#[derive(Debug, Clone)]
pub struct EffectivePolicy {
    pub policy: CapabilityPolicy,
    pub cert: Option<ShortLivedCert>,
}

pub(super) fn allows(patterns: &[String], value: &str) -> bool {
    allows_pattern(patterns, value)
}

fn intersect_policies(a: &CapabilityPolicy, b: &CapabilityPolicy) -> CapabilityPolicy {
    intersect_capability_policies(a, b)
}

pub(super) fn deny(reason: &str) -> AuthDecision {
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

    pub(super) fn requires_approval(&self, ws: &KetWorkspaceServer, actor_id: &str) -> bool {
        ws.stepped(actor_id, self.cert.as_ref())
            || ws.access.require_approval.contains(actor_id)
            || self
                .cert
                .as_ref()
                .and_then(|c| c.scope.as_ref())
                .is_some_and(|s| s.require_approval)
    }

    pub(super) fn covers_patch_modules(
        &self,
        ws: &KetWorkspaceServer,
        patch: &CausalPatch,
    ) -> bool {
        self.covers_patch_modules_on_graph(&ws.repo.graph, patch)
    }

    pub(super) fn covers_patch_modules_on_graph(
        &self,
        graph: &ket_core::SemanticGraph,
        patch: &CausalPatch,
    ) -> bool {
        let Some(scope) = self.cert.as_ref().and_then(|c| c.scope.as_ref()) else {
            return true;
        };
        let allowed = |module: &str| allows(&scope.allowed_modules, module);
        for op in &patch.mutates {
            let in_scope = match op {
                GraphOp::AddNode { node } => allowed(&node.module),
                _ => graph
                    .get_node(op.target_node_id())
                    .is_some_and(|node| allowed(&node.module)),
            };
            if !in_scope
                || matches!(op, GraphOp::MoveNode { target_module, .. } if !allowed(target_module))
            {
                return false;
            }
        }
        true
    }

    pub(super) fn authorize(
        &self,
        ws: &KetWorkspaceServer,
        patch: &CausalPatch,
        track: &str,
    ) -> AuthDecision {
        if ws.stepped(&patch.author, self.cert.as_ref()) && !patch.co_signed {
            return deny("approval_required");
        }
        if let Some(scope) = self.cert.as_ref().and_then(|c| c.scope.as_ref()) {
            if scope.check_goal(patch).is_err() {
                return deny("goal_out_of_scope");
            }
            if !allows(&scope.allowed_tracks, track) {
                return deny("track_out_of_scope");
            }
            if scope.require_approval && !patch.co_signed {
                return deny("approval_required");
            }
            if !self.covers_patch_modules(ws, patch) {
                return deny("module_out_of_scope");
            }
        }
        ws.authorize_local(&self.policy, patch)
    }
}

impl KetWorkspaceServer {
    pub(crate) fn protected_spec_patterns(&self) -> Vec<String> {
        self.tests.configured_spec_files()
    }

    pub(super) fn patch_touched_witness_targets(&self, patch: &CausalPatch) -> Vec<String> {
        let mut out = BTreeSet::new();
        for op in &patch.mutates {
            let target_id = op.target_node_id();
            out.insert(target_id.to_string());
            if let GraphOp::AddNode { node } = op {
                if let Some(ref fp) = node.file_path {
                    out.insert(fp.to_string());
                    out.insert(format!("suite:{fp}"));
                }
                if node.kind == NodeKind::Asset {
                    out.insert(node.name.clone());
                    out.insert(format!("suite:{}", node.name));
                }
            }
            if let Some(node) = self.repo.graph.get_node(target_id) {
                if let Some(ref fp) = node.file_path {
                    out.insert(fp.to_string());
                    out.insert(format!("suite:{fp}"));
                }
                if node.kind == NodeKind::Asset {
                    out.insert(node.name.clone());
                    out.insert(format!("suite:{}", node.name));
                }
            }
        }
        out.into_iter().collect()
    }

    pub(super) fn authorize_local(
        &self,
        policy: &CapabilityPolicy,
        patch: &CausalPatch,
    ) -> AuthDecision {
        if patch.goal_id.as_ref().is_some_and(|id| {
            !super::goals::valid(id)
                || self.goals.get(id).map_or(self.require_explicit_goals, |g| {
                    g.status == super::GoalStatus::Aborted
                })
        }) {
            return deny("unknown_or_aborted_goal");
        }
        if (self.stepped(&patch.author, None)
            || self.access.require_approval.contains(&patch.author))
            && !patch.co_signed
        {
            return deny("approval_required");
        }
        let extra_protected = self.protected_spec_patterns();
        let touched = self.patch_touched_witness_targets(patch);
        authorize_patch_with_context(policy, patch, &extra_protected, &touched)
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
            let policy = match role {
                ActorRole::Human => CapabilityPolicy::operator_enrolled(),
                ActorRole::Ci | ActorRole::Agent => CapabilityPolicy::default(),
            };
            ws.register_public_key_agent(id, &key.public_key_b64, policy);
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

    /// Retain the audit key, drop active credentials, cascade-revoke delegated certs, and withdraw pending work.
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

            let mut to_revoke: BTreeSet<String> = BTreeSet::new();
            if let Some(cert) = ws.access.active_certs.remove(id) {
                to_revoke.insert(cert);
            }
            for (cert_id, issuer) in &ws.access.cert_issuers {
                if issuer == id {
                    to_revoke.insert(cert_id.clone());
                }
            }
            loop {
                let mut added = Vec::new();
                for (child_id, parent_id) in &ws.access.cert_parent_certs {
                    if to_revoke.contains(parent_id) && !to_revoke.contains(child_id) {
                        added.push(child_id.clone());
                    }
                }
                if added.is_empty() {
                    break;
                }
                to_revoke.extend(added);
            }
            for cert_id in to_revoke {
                ws.revoke_cert(cert_id);
            }

            for proposal in ws.tracks.proposals.values_mut() {
                proposal.remove_approvals_for(id);
            }
            let pending: Vec<_> = ws
                .repo
                .pending_patches
                .iter()
                .filter(|patch| patch.author == id)
                .map(|patch| patch.id.clone())
                .collect();
            for pid in pending {
                ws.withdraw_patch_locked(&pid);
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
            let mut approval = ws.access.require_approval.contains(id);
            if let Some(policy) = ws.policies.get_mut(id) {
                update(policy, &mut approval);
            } else if ws.access.active_certs.contains_key(id)
                && !ws.access.revoked_actors.contains_key(id)
            {
                let mut probe = CapabilityPolicy::default();
                update(&mut probe, &mut approval);
                if probe != CapabilityPolicy::default() {
                    return Err(
                        "Actor is certificate-scoped; enroll the actor or issue a new certificate to modify capabilities"
                            .into(),
                    );
                }
            } else {
                return Err("No active policy for actor".into());
            }
            if approval {
                ws.access.require_approval.insert(id.to_owned());
            } else {
                ws.access.require_approval.remove(id);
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
        let issuer = self.local_signer()?;
        self.issue_cert_by(&issuer, None, key, ttl, nodes, scope)
    }

    /// Issue an attenuated short-lived certificate signed by any active principal holding `canIssueCerts`.
    /// When `issuer_cert` is supplied, the child certificate is strictly attenuated against both
    /// the issuer's repository policy and the issuer's own certificate scope and validity window.
    pub fn issue_cert_by(
        &mut self,
        issuer: &ActorKeyPair,
        issuer_cert: Option<&ShortLivedCert>,
        key: &ActorKeyPair,
        ttl: u64,
        nodes: Vec<String>,
        scope: CertScope,
    ) -> Result<ShortLivedCert, String> {
        key.validate_public()?;
        if issuer.private_key_b64.is_none() {
            return Err("Issuer key does not contain a private signing key".into());
        }
        if !(1..=86400).contains(&ttl) {
            return Err("TTL must be 1 to 86400 seconds".into());
        }
        self.mutate(false, |ws| {
            let issuer_id = &issuer.actor_id;
            if ws.access.revoked_actors.contains_key(issuer_id) {
                return Err(format!("Issuer {issuer_id} is revoked"));
            }
            let issuer_eff = if let Some(ic) = issuer_cert {
                if ic.actor_id != *issuer_id {
                    return Err("Issuer certificate actor mismatch".into());
                }
                if ic.subject_public_key_b64 != issuer.public_key_b64 {
                    return Err("Issuer key does not match issuer certificate public key".into());
                }
                ws.verify_agent_cert(ic)
                    .map_err(|d| format!("Issuer certificate invalid: {}", d.as_oracle_str()))?;
                ws.cert_policy(ic.clone())
            } else {
                if ws.access.active_certs.contains_key(issuer_id) {
                    return Err(format!(
                        "Issuer {issuer_id} requires its active certificate for sub-delegation"
                    ));
                }
                let Some(reg) = ws.keys.get(issuer_id) else {
                    return Err(format!("Unknown issuer {issuer_id}"));
                };
                if reg.public_key_b64 != issuer.public_key_b64 {
                    return Err(format!("Issuer key mismatch for {issuer_id}"));
                }
                let Some(policy) = ws.policies.get(issuer_id).cloned() else {
                    return Err(format!("No active policy for issuer {issuer_id}"));
                };
                EffectivePolicy { policy, cert: None }
            };

            let id = &key.actor_id;
            if ws.access.revoked_actors.contains_key(id)
                || ws
                    .keys
                    .get(id)
                    .is_some_and(|k| k.public_key_b64 != key.public_key_b64)
            {
                return Err("Expected a non-revoked actor with a matching public key".into());
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|e| e.to_string())?
                .as_secs();
            let unsigned = ShortLivedCert {
                cert_id: issuer.new_cert_id()?,
                actor_id: id.clone(),
                issuer_id: issuer_id.clone(),
                not_before: now,
                not_after: now + ttl,
                subject_public_key_b64: key.public_key_b64.clone(),
                allowed_nodes: nodes,
                scope: Some(scope),
                issuer_cert_id: issuer_cert.map(|c| c.cert_id.clone()),
                issuer_signature: None,
            };
            verify_cert_attenuation(
                &issuer_eff.policy,
                issuer_eff.requires_approval(ws, issuer_id),
                issuer_cert,
                &unsigned,
            )?;
            let cert = sign_cert(issuer, unsigned)?;
            Ok(ws.commit_issued_cert(issuer, key, cert))
        })
    }

    /// Validate and register a locally-signed short-lived agent certificate without requiring
    /// either the issuer's or the subject's private key in the workspace process.
    pub fn register_signed_cert(
        &mut self,
        issuer_public: &ActorKeyPair,
        issuer_cert: Option<&ShortLivedCert>,
        subject_public: &ActorKeyPair,
        cert: &ShortLivedCert,
        ttl: u64,
    ) -> Result<ShortLivedCert, String> {
        issuer_public.validate_public()?;
        subject_public.validate_public()?;
        if !(1..=86400).contains(&ttl) {
            return Err("TTL must be 1 to 86400 seconds".into());
        }
        if cert.actor_id != subject_public.actor_id {
            return Err("Certificate subject does not match public key".into());
        }
        if cert.subject_public_key_b64 != subject_public.public_key_b64 {
            return Err("Certificate subject does not match public key".into());
        }
        if cert.issuer_id != issuer_public.actor_id {
            return Err("Certificate issuer mismatch".into());
        }
        if cert.issuer_cert_id != issuer_cert.map(|c| c.cert_id.clone()) {
            return Err("Certificate issuer_cert_id mismatch".into());
        }
        if cert.not_after.saturating_sub(cert.not_before) != ttl {
            return Err("Certificate validity window does not match requested TTL".into());
        }
        let sig = cert
            .issuer_signature
            .as_deref()
            .ok_or_else(|| "Certificate missing issuer signature".to_string())?;
        let payload = canonical_cert_payload(cert)?;
        if !issuer_public.verify_bytes(&payload, sig) {
            return Err("Invalid ML-DSA-87 certificate signature".into());
        }
        self.mutate(false, |ws| {
            let issuer_id = &issuer_public.actor_id;
            if ws.access.revoked_actors.contains_key(issuer_id) {
                return Err(format!("Issuer {issuer_id} is revoked"));
            }
            let issuer_eff = if let Some(ic) = issuer_cert {
                if ic.actor_id != *issuer_id {
                    return Err("Issuer certificate actor mismatch".into());
                }
                if ic.subject_public_key_b64 != issuer_public.public_key_b64 {
                    return Err("Issuer key does not match issuer certificate public key".into());
                }
                ws.verify_agent_cert(ic)
                    .map_err(|d| format!("Issuer certificate invalid: {}", d.as_oracle_str()))?;
                ws.cert_policy(ic.clone())
            } else {
                if ws.access.active_certs.contains_key(issuer_id) {
                    return Err(format!(
                        "Issuer {issuer_id} requires its active certificate for sub-delegation"
                    ));
                }
                let Some(reg) = ws.keys.get(issuer_id) else {
                    return Err(format!("Unknown issuer {issuer_id}"));
                };
                if reg.public_key_b64 != issuer_public.public_key_b64 {
                    return Err(format!("Issuer key mismatch for {issuer_id}"));
                }
                let Some(policy) = ws.policies.get(issuer_id).cloned() else {
                    return Err(format!("No active policy for issuer {issuer_id}"));
                };
                EffectivePolicy { policy, cert: None }
            };

            let id = &subject_public.actor_id;
            if ws.access.revoked_actors.contains_key(id)
                || ws
                    .keys
                    .get(id)
                    .is_some_and(|k| k.public_key_b64 != subject_public.public_key_b64)
            {
                return Err("Expected a non-revoked actor with a matching public key".into());
            }
            verify_cert_attenuation(
                &issuer_eff.policy,
                issuer_eff.requires_approval(ws, issuer_id),
                issuer_cert,
                cert,
            )?;
            Ok(ws.commit_issued_cert(
                &issuer_public.public_only(),
                &subject_public.public_only(),
                cert.clone(),
            ))
        })
    }

    fn commit_issued_cert(
        &mut self,
        issuer: &ActorKeyPair,
        key: &ActorKeyPair,
        cert: ShortLivedCert,
    ) -> ShortLivedCert {
        let issuer_id = &issuer.actor_id;
        let id = &key.actor_id;
        self.add_trusted_ca(issuer);
        self.remember_signer(key);
        self.access
            .cert_issuers
            .insert(cert.cert_id.clone(), issuer_id.clone());
        if let Some(parent_id) = &cert.issuer_cert_id {
            self.access
                .cert_parent_certs
                .insert(cert.cert_id.clone(), parent_id.clone());
        }
        self.access
            .issued_certs
            .insert(cert.cert_id.clone(), cert.clone());
        self.security.send(
            crate::security::Kind::CertLifecycle,
            &cert.actor_id,
            &self.security_context(&cert.actor_id).certificate(Some(&cert)),
            if cert.issuer_cert_id.is_some() {
                "delegated"
            } else {
                "issued"
            },
        );
        if let Some(old) = self
            .access
            .active_certs
            .insert(id.clone(), cert.cert_id.clone())
        {
            self.revoke_cert(old);
        }
        cert
    }

    pub fn verify_agent_cert(&self, cert: &ShortLivedCert) -> Result<(), CertDecision> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.verify_cert_chain(cert, now, &mut BTreeSet::new())
    }

    fn verify_cert_chain(
        &self,
        cert: &ShortLivedCert,
        now: u64,
        visited: &mut BTreeSet<String>,
    ) -> Result<(), CertDecision> {
        verify_cert_chain_with(
            &self.trusted_cas,
            &self.revoked_cert_ids,
            &self.signed_crls,
            &self.access,
            &self.policies,
            &self.keys,
            cert,
            now,
            visited,
        )
    }

    pub(crate) fn authority_fingerprint(&self) -> String {
        compute_authority_fingerprint(
            &self.keys,
            &self.policies,
            &self.access,
            &self.trusted_cas,
            &self.revoked_cert_ids,
            &self.signed_crls,
        )
    }

    /// Clear the in-memory verified-certificate cache so subsequent requests run full verification.
    pub fn clear_verified_cert_cache(&self) {
        self.verified_certs.clear();
    }

    /// Configure the bounded capacity of the verified-certificate cache (useful for eviction testing).
    pub fn set_verified_cert_cache_capacity(&self, max_entries: usize) {
        self.verified_certs.set_max_entries(max_entries);
    }

    /// Current entry count in the bounded verified-certificate cache.
    pub fn verified_cert_cache_len(&self) -> usize {
        self.verified_certs.len()
    }

    pub(crate) fn resolve_actor_authority(
        &self,
        actor: &str,
        cert_val: &Value,
    ) -> Result<(ActorKeyPair, EffectivePolicy), (String, Option<CertDecision>)> {
        self.resolve_actor_authority_with_ref(actor, cert_val, &Value::Null)
            .map(|(kp, eff, _)| (kp, eff))
    }

    pub fn resolve_actor_authority_from_args(
        &self,
        actor: &str,
        args: &Value,
    ) -> Result<(ActorKeyPair, EffectivePolicy, bool), (String, Option<CertDecision>)> {
        self.resolve_actor_authority_with_ref(actor, &args["cert"], &args["certRef"])
    }

    fn resolve_actor_authority_with_ref(
        &self,
        actor: &str,
        cert_val: &Value,
        cert_ref_val: &Value,
    ) -> Result<(ActorKeyPair, EffectivePolicy, bool), (String, Option<CertDecision>)> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        if self.access.revoked_actors.contains_key(actor)
            || is_actor_revoked_by_crl(&self.signed_crls, actor, now)
        {
            return Err(("actor_revoked".into(), None));
        }
        if !cert_val.is_null() && !cert_ref_val.is_null() {
            return Err(("ambiguous_credentials".into(), None));
        }
        let authority_fp = self.authority_fingerprint();
        if !cert_ref_val.is_null() {
            let (cert_id, cert_digest) = parse_cert_ref(cert_ref_val)?;
            if self.revoked_cert_ids.iter().any(|id| id == cert_id) {
                return Err((
                    "invalid_certificate".into(),
                    Some(CertDecision::DeniedRevoked {
                        cert_id: cert_id.to_owned(),
                    }),
                ));
            }
            if let Some((cert, subject_key, policy)) =
                self.verified_certs.get(&authority_fp, cert_id, cert_digest)
            {
                if cert.actor_id != actor {
                    return Err(("cert_actor_mismatch".into(), None));
                }
                if let Err(decision) = check_cached_cert_live(
                    &self.access,
                    &self.revoked_cert_ids,
                    &self.signed_crls,
                    &cert,
                    now,
                ) {
                    self.verified_certs
                        .remove(&authority_fp, cert_id, cert_digest);
                    return Err(("invalid_certificate".into(), Some(decision)));
                }
                return Ok((
                    subject_key,
                    EffectivePolicy {
                        policy,
                        cert: Some(cert),
                    },
                    true,
                ));
            }
            return Err(("cert_ref_unknown".into(), None));
        }
        if cert_val.is_null() {
            if self.access.active_certs.contains_key(actor) {
                return Err(("certificate_required".into(), None));
            }
            return match (self.keys.get(actor), self.policies.get(actor)) {
                (Some(key), Some(policy)) => Ok((
                    key.clone(),
                    EffectivePolicy {
                        policy: policy.clone(),
                        cert: None,
                    },
                    false,
                )),
                _ => Err(("unknown_actor_not_registered".into(), None)),
            };
        }
        let Ok(cert) = serde_json::from_value::<ShortLivedCert>(cert_val.clone()) else {
            return Err(("invalid_certificate".into(), None));
        };
        if cert.actor_id != actor {
            return Err(("cert_actor_mismatch".into(), None));
        }
        let cert_digest = cert_digest_sha256(&cert);
        if let Some((cached_cert, subject_key, policy)) =
            self.verified_certs
                .get(&authority_fp, &cert.cert_id, &cert_digest)
        {
            if cached_cert == cert {
                if let Err(decision) = check_cached_cert_live(
                    &self.access,
                    &self.revoked_cert_ids,
                    &self.signed_crls,
                    &cached_cert,
                    now,
                ) {
                    self.verified_certs
                        .remove(&authority_fp, &cert.cert_id, &cert_digest);
                    return Err(("invalid_certificate".into(), Some(decision)));
                }
                return Ok((
                    subject_key,
                    EffectivePolicy {
                        policy,
                        cert: Some(cached_cert),
                    },
                    true,
                ));
            }
        }
        if let Err(decision) = self.verify_agent_cert(&cert) {
            return Err(("invalid_certificate".into(), Some(decision)));
        }
        let key = ActorKeyPair {
            actor_id: cert.actor_id.clone(),
            algorithm: "ML-DSA-87".to_string(),
            public_key_b64: cert.subject_public_key_b64.clone(),
            private_key_b64: None,
        };
        let eff = self.cert_policy(cert.clone());
        self.verified_certs.insert(
            authority_fp,
            cert,
            cert_digest,
            key.clone(),
            eff.policy.clone(),
        );
        Ok((key, eff, false))
    }

    /// Resolve an actor's current effective policy for inspection/UI, intersecting active
    /// certificate scope with issuer policy and re-verifying certificate validity.
    pub fn effective_actor_policy(&self, actor: &str) -> Option<CapabilityPolicy> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        if self.access.revoked_actors.contains_key(actor)
            || is_actor_revoked_by_crl(&self.signed_crls, actor, now)
        {
            return None;
        }
        if let Some(cert_id) = self.access.active_certs.get(actor) {
            let cert = self.access.issued_certs.get(cert_id)?;
            self.verify_agent_cert(cert).ok()?;
            return Some(self.cert_policy(cert.clone()).policy);
        }
        self.policies.get(actor).cloned()
    }

    pub(super) fn actor_credentials(
        &mut self,
        actor: &str,
        args: &Value,
    ) -> Result<(ActorKeyPair, EffectivePolicy), Value> {
        let cred_start = std::time::Instant::now();
        let res = self.resolve_actor_authority_from_args(actor, args);
        self.last_phase_timings.credential_us += ket_core::PhaseTimings::elapsed_us(cred_start);
        match res {
            Ok((kp, eff, hit)) => {
                if eff.cert.is_some() {
                    if hit {
                        self.last_phase_timings.cache_hits =
                            self.last_phase_timings.cache_hits.saturating_add(1);
                    } else {
                        self.last_phase_timings.cache_misses =
                            self.last_phase_timings.cache_misses.saturating_add(1);
                    }
                }
                Ok((kp, eff))
            }
            Err((reason, cert_decision)) => {
                if reason == "cert_ref_unknown" {
                    self.last_phase_timings.cache_misses =
                        self.last_phase_timings.cache_misses.saturating_add(1);
                }
                let mut rejection = self.reject(actor, &reason);
                if reason == "cert_ref_unknown" {
                    rejection["retryWithFullCert"] = json!(true);
                }
                if let Some(decision) = cert_decision {
                    rejection["certDecision"] = json!(decision);
                }
                Err(rejection)
            }
        }
    }

    pub(super) fn check_pending_authority(&self, patch: &CausalPatch) -> Result<(), String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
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
        if !allowed
            || self.access.revoked_actors.contains_key(id)
            || is_actor_revoked_by_crl(&self.signed_crls, id, now)
        {
            return Err(format!("Pending patch {} no longer authorized. Withdraw it with ket_withdraw and sign a fresh proposal.", patch.id));
        }
        Ok(())
    }

    fn resolve_cert_policy_recursive(
        &self,
        cert: &ShortLivedCert,
        visited: &mut BTreeSet<String>,
    ) -> CapabilityPolicy {
        if !visited.insert(cert.cert_id.clone()) {
            return CapabilityPolicy::default();
        }
        let mut policy = if let Some(parent_id) = &cert.issuer_cert_id {
            self.access
                .issued_certs
                .get(parent_id)
                .map_or_else(CapabilityPolicy::default, |parent| {
                    self.resolve_cert_policy_recursive(parent, visited)
                })
        } else if let Some(issuer_policy) = self.policies.get(&cert.issuer_id) {
            issuer_policy.clone()
        } else if self.trusted_cas.contains_key(&cert.issuer_id) {
            if cert.scope.is_some() {
                CapabilityPolicy::operator_full()
            } else {
                CapabilityPolicy::default()
            }
        } else {
            CapabilityPolicy::default()
        };

        if let Some(enrolled) = self.policies.get(&cert.actor_id) {
            policy = intersect_policies(&policy, enrolled);
        }

        policy.allowed_nodes = intersect_patterns(&policy.allowed_nodes, &cert.allowed_nodes);
        if let Some(scope) = &cert.scope {
            policy.allowed_read_modules =
                intersect_patterns(&policy.allowed_read_modules, &scope.allowed_read_modules);
            policy.allowed_secret_scopes =
                intersect_patterns(&policy.allowed_secret_scopes, &scope.allowed_secret_scopes);
            policy.allow_new_network_effect &= scope.allow_network_effects;
            policy.allow_new_db_effect &= scope.allow_db_effects;
            policy.allow_protected_witness_edits &= scope.allow_protected_witness_edits;
            policy.can_approve_effects &= scope.can_approve_effects;
            policy.can_approve_protected_witnesses &= scope.can_approve_protected_witnesses;
            policy.can_approve_proposals &= scope.can_approve_proposals;
            policy.can_approve_tracks =
                intersect_patterns(&policy.can_approve_tracks, &scope.can_approve_tracks);
            policy.can_issue_certs &= scope.can_issue_certs;
            policy.can_land_lens &= scope.can_land_lens;
            policy.can_sync_remote &= scope.can_sync_remote;
            policy.can_excise_actors &= scope.can_excise_actors;
            policy.can_manage_scopes &= scope.can_manage_scopes;
            policy.can_rotate_deks &= scope.can_rotate_deks;
        } else {
            policy = intersect_policies(&policy, &CapabilityPolicy::default());
        }
        policy.can_manage_policy = false;
        policy.can_declassify = false;
        policy
    }

    pub(super) fn cert_policy(&self, cert: ShortLivedCert) -> EffectivePolicy {
        let policy = self.resolve_cert_policy_recursive(&cert, &mut BTreeSet::new());
        EffectivePolicy {
            policy,
            cert: Some(cert),
        }
    }

    /// Restrict diagnostics to no modules if the caller's authority cannot be resolved.
    pub(crate) fn diagnostic_policy_for_actor(
        &self,
        actor_id: &str,
        cert: Option<&ShortLivedCert>,
    ) -> CapabilityPolicy {
        serde_json::to_value(cert)
            .ok()
            .and_then(|value| self.resolve_actor_authority(actor_id, &value).ok())
            .map_or_else(
                || CapabilityPolicy {
                    allowed_nodes: Vec::new(),
                    allowed_read_modules: Vec::new(),
                    ..CapabilityPolicy::default()
                },
                |(_, effective)| effective.policy,
            )
    }
}
