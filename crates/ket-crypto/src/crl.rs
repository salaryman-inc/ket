//! Signed Certificate Revocation Lists (CRLs) using ML-DSA-87 signatures.
//!
//! CRLs are published by a Certificate Authority (such as `ket-server`) and verified
//! completely offline by both hosted servers and local `ket` workspaces.

use crate::{
    verify_cert_attenuation, verify_signed_cert_offline, ActorKeyPair, CapabilityPolicy,
    CertDecision, ShortLivedCert,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_CERT_CHAIN_DEPTH: usize = 8;

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(v: &bool) -> bool {
    !*v
}

/// Individual revocation record inside a [`SignedCrl`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrlEntry {
    pub cert_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
    pub revoked_at: u64,
    pub reason: String,
    /// Optional certificate expiration timestamp (`not_after`) enabling safe CRL pruning once expired.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// When `true`, explicitly marks an actor's historical patches as excised rather than merely revoking future authority.
    #[serde(default, skip_serializing_if = "is_false")]
    pub excise_history: bool,
}

/// ML-DSA-87 signed Certificate Revocation List published by a Ket CA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedCrl {
    pub version: u32,
    pub issuer_id: String,
    pub sequence: u64,
    pub issued_at: u64,
    pub next_update: u64,
    #[serde(default)]
    pub entries: Vec<CrlEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_signature: Option<String>,
}

/// Prune cert-scoped CRL entries whose underlying certificate has expired (`now > expires_at`)
/// while retaining permanent actor-level revocations and unexpired entries.
pub fn prune_expired_crl_entries(entries: &mut Vec<CrlEntry>, now: u64) -> usize {
    let before = entries.len();
    entries.retain(|entry| {
        if entry.actor_id.is_some() || entry.excise_history {
            return true;
        }
        entry.expires_at.is_none_or(|exp| now <= exp)
    });
    before.saturating_sub(entries.len())
}

/// Produce the canonical signing bytes for a [`SignedCrl`].
pub fn canonical_crl_payload(crl: &SignedCrl) -> Result<Vec<u8>, String> {
    let mut unsigned = crl.clone();
    unsigned.issuer_signature = None;
    crate::canonical_domain_payload(b"ket-crl-v1:", &unsigned)
}

/// Sign a [`SignedCrl`] with the CA's ML-DSA-87 private key.
pub fn sign_crl(ca_keys: &ActorKeyPair, mut crl: SignedCrl) -> Result<SignedCrl, String> {
    if crl.version != 1 {
        return Err(format!("Unsupported CRL version {}", crl.version));
    }
    if crl.issuer_id != ca_keys.actor_id {
        return Err("CRL issuer_id does not match CA actor_id".into());
    }
    if crl.next_update < crl.issued_at {
        return Err("CRL next_update cannot precede issued_at".into());
    }
    let payload = canonical_crl_payload(&crl)?;
    let sig = ca_keys.sign_bytes(&payload)?;
    if !ca_keys.verify_bytes(&payload, &sig) {
        return Err("CA private key does not match public key".into());
    }
    crl.issuer_signature = Some(sig);
    Ok(crl)
}

/// Verify a [`SignedCrl`]'s ML-DSA-87 signature against the CA public key.
pub fn verify_crl_signature(ca_pub: &ActorKeyPair, crl: &SignedCrl) -> bool {
    if crl.version != 1 || crl.issuer_id != ca_pub.actor_id {
        return false;
    }
    let Some(sig) = crl.issuer_signature.as_deref() else {
        return false;
    };
    let Ok(payload) = canonical_crl_payload(crl) else {
        return false;
    };
    ca_pub.verify_bytes(&payload, sig)
}

/// Verify a [`SignedCrl`] completely offline against trusted CA public keys at explicit timestamp `now`,
/// enforcing both cryptographic signature validity and `now <= crl.next_update` freshness.
pub fn verify_crl_offline_at(
    trusted_cas: &BTreeMap<String, ActorKeyPair>,
    crl: &SignedCrl,
    now: u64,
) -> Result<(), String> {
    if crl.version != 1 {
        return Err(format!("Unsupported CRL version {}", crl.version));
    }
    if crl.next_update < crl.issued_at {
        return Err(format!(
            "Invalid CRL window: next_update {} < issued_at {} from '{}'",
            crl.next_update, crl.issued_at, crl.issuer_id
        ));
    }
    let Some(ca) = trusted_cas.get(&crl.issuer_id) else {
        return Err(format!("Untrusted CRL issuer '{}'", crl.issuer_id));
    };
    if !verify_crl_signature(ca, crl) {
        return Err(format!(
            "Invalid ML-DSA-87 signature on CRL sequence {} from '{}'",
            crl.sequence, crl.issuer_id
        ));
    }
    if now < crl.issued_at {
        return Err(format!(
            "CRL sequence {} from '{}' not yet valid until {} (now={})",
            crl.sequence, crl.issuer_id, crl.issued_at, now
        ));
    }
    if now > crl.next_update {
        return Err(format!(
            "CRL sequence {} from '{}' expired at {} (now={})",
            crl.sequence, crl.issuer_id, crl.next_update, now
        ));
    }
    Ok(())
}

/// Verify a [`SignedCrl`] completely offline against trusted CA public keys at the current wall-clock time.
pub fn verify_crl_offline(
    trusted_cas: &BTreeMap<String, ActorKeyPair>,
    crl: &SignedCrl,
) -> Result<(), String> {
    verify_crl_offline_at(trusted_cas, crl, current_unix_secs())
}

fn latest_trusted_crls<'a>(
    trusted_cas: &BTreeMap<String, ActorKeyPair>,
    crls: &'a [SignedCrl],
) -> BTreeMap<String, &'a SignedCrl> {
    let mut latest: BTreeMap<String, &'a SignedCrl> = BTreeMap::new();
    for crl in crls {
        let Some(ca) = trusted_cas.get(&crl.issuer_id) else {
            continue;
        };
        if !verify_crl_signature(ca, crl) {
            continue;
        }
        match latest.get(&crl.issuer_id) {
            Some(existing) if existing.sequence >= crl.sequence => {}
            _ => {
                latest.insert(crl.issuer_id.clone(), crl);
            }
        }
    }
    latest
}

fn check_cert_against_crls(
    trusted_cas: &BTreeMap<String, ActorKeyPair>,
    crls: &[SignedCrl],
    now: u64,
    cert: &ShortLivedCert,
) -> Result<Vec<String>, CertDecision> {
    let mut revoked = Vec::new();
    let latest = latest_trusted_crls(trusted_cas, crls);
    for crl in latest.values() {
        if crl.next_update < crl.issued_at || now < crl.issued_at || now > crl.next_update {
            return Err(CertDecision::DeniedStaleCrl {
                issuer_id: crl.issuer_id.clone(),
                now,
                next_update: crl.next_update,
            });
        }
        for entry in &crl.entries {
            let matches_cert = entry.cert_id == cert.cert_id
                || cert
                    .issuer_cert_id
                    .as_deref()
                    .is_some_and(|parent_id| parent_id == entry.cert_id)
                || entry.actor_id.as_deref().is_some_and(|revoked_actor| {
                    revoked_actor == cert.actor_id || revoked_actor == cert.issuer_id
                });
            if matches_cert {
                revoked.push(cert.cert_id.clone());
            } else {
                revoked.push(entry.cert_id.clone());
            }
        }
    }
    Ok(revoked)
}

/// Verify a [`ShortLivedCert`] offline against trusted CAs, local revoked IDs, and signed CRLs.
///
/// Enforces `now <= crl.next_update` on trusted CA CRLs and applies trusted root CA CRLs
/// regardless of whether `crl.issuer_id == cert.issuer_id` so sub-delegated certificates
/// cannot bypass root CA revocations.
pub fn verify_signed_cert_with_crl(
    trusted_cas: &BTreeMap<String, ActorKeyPair>,
    local_revoked_cert_ids: &[String],
    crls: &[SignedCrl],
    now: u64,
    cert: &ShortLivedCert,
) -> CertDecision {
    let mut combined_revoked: Vec<String> = local_revoked_cert_ids.to_vec();
    match check_cert_against_crls(trusted_cas, crls, now, cert) {
        Ok(crl_revoked) => combined_revoked.extend(crl_revoked),
        Err(stale) => return stale,
    }
    verify_signed_cert_offline(trusted_cas, &combined_revoked, now, cert)
}

fn policy_from_cert(cert: &ShortLivedCert) -> CapabilityPolicy {
    let mut policy = CapabilityPolicy {
        allowed_nodes: cert.allowed_nodes.clone(),
        ..CapabilityPolicy::default()
    };
    if let Some(scope) = &cert.scope {
        policy.allow_new_network_effect = scope.allow_network_effects;
        policy.allow_new_db_effect = scope.allow_db_effects;
        policy.allow_protected_witness_edits = scope.allow_protected_witness_edits;
        policy.can_approve_effects = scope.can_approve_effects;
        policy.can_approve_protected_witnesses = scope.can_approve_protected_witnesses;
        policy.can_approve_proposals = scope.can_approve_proposals;
        policy.can_approve_tracks.clone_from(&scope.can_approve_tracks);
        policy.can_issue_certs = scope.can_issue_certs;
        policy.can_land_lens = scope.can_land_lens;
        policy.can_sync_remote = scope.can_sync_remote;
        policy.can_excise_actors = scope.can_excise_actors;
    }
    policy
}

/// Verify a leaf [`ShortLivedCert`] and its optional delegation chain (`chain`) up to `root_cas`.
///
/// Checks CRL freshness and root CA revocations across every link in the chain, validates each
/// ML-DSA-87 signature and `[not_before, not_after]` window, and enforces strict monotonic
/// capability attenuation from each parent to its child. Returns the verified chain ordered
/// from the root-CA-issued certificate down to `leaf`.
pub fn verify_cert_chain_with_crl(
    root_cas: &BTreeMap<String, ActorKeyPair>,
    local_revoked_cert_ids: &[String],
    crls: &[SignedCrl],
    now: u64,
    leaf: &ShortLivedCert,
    chain: &[ShortLivedCert],
) -> Result<Vec<ShortLivedCert>, String> {
    let mut chain_by_id: BTreeMap<&str, &ShortLivedCert> = BTreeMap::new();
    for c in chain {
        chain_by_id.insert(c.cert_id.as_str(), c);
    }

    let mut reversed: Vec<ShortLivedCert> = Vec::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut current = leaf.clone();

    loop {
        if reversed.len() >= MAX_CERT_CHAIN_DEPTH {
            return Err("Certificate delegation chain exceeds maximum depth".into());
        }
        if !seen_ids.insert(current.cert_id.clone()) {
            return Err(format!(
                "Cycle detected in certificate delegation chain at '{}'",
                current.cert_id
            ));
        }
        let is_root_issued =
            current.issuer_cert_id.is_none() && root_cas.contains_key(&current.issuer_id);
        reversed.push(current.clone());
        if is_root_issued {
            break;
        }
        let Some(parent_id) = current.issuer_cert_id.as_deref() else {
            return Err(format!(
                "denied_untrusted_issuer:{}",
                current.issuer_id
            ));
        };
        let Some(parent) = chain_by_id.get(parent_id).copied() else {
            return Err(format!(
                "Missing parent certificate '{parent_id}' in delegation chain for '{}'",
                current.cert_id
            ));
        };
        if parent.actor_id != current.issuer_id {
            return Err(format!(
                "Parent certificate '{parent_id}' actor '{}' does not match child issuer '{}'",
                parent.actor_id, current.issuer_id
            ));
        }
        current = parent.clone();
    }

    reversed.reverse();

    let root_cert = &reversed[0];
    let root_decision =
        verify_signed_cert_with_crl(root_cas, local_revoked_cert_ids, crls, now, root_cert);
    if root_decision != CertDecision::Valid {
        return Err(root_decision.as_oracle_str());
    }

    for pair in reversed.windows(2) {
        let parent = &pair[0];
        let child = &pair[1];
        let Some(parent_scope) = parent.scope.as_ref() else {
            return Err(format!(
                "Parent certificate '{}' lacks explicit scope for sub-delegation",
                parent.cert_id
            ));
        };
        if !parent_scope.can_issue_certs {
            return Err(format!(
                "Parent certificate '{}' lacks canIssueCerts capability",
                parent.cert_id
            ));
        }
        let parent_key = ActorKeyPair {
            actor_id: parent.actor_id.clone(),
            algorithm: "ML-DSA-87".to_string(),
            public_key_b64: parent.subject_public_key_b64.clone(),
            private_key_b64: None,
        };
        parent_key.validate_public()?;

        let mut combined_trusted = root_cas.clone();
        combined_trusted.insert(parent_key.actor_id.clone(), parent_key);
        let child_decision = verify_signed_cert_with_crl(
            &combined_trusted,
            local_revoked_cert_ids,
            crls,
            now,
            child,
        );
        if child_decision != CertDecision::Valid {
            return Err(child_decision.as_oracle_str());
        }

        let parent_policy = policy_from_cert(parent);
        verify_cert_attenuation(
            &parent_policy,
            parent_scope.require_approval,
            Some(parent),
            child,
        )?;
    }

    Ok(reversed)
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{sign_cert, CertScope};

    #[allow(clippy::too_many_arguments)]
    fn make_scoped_cert(
        issuer_kp: &ActorKeyPair,
        cert_id: &str,
        actor_id: &str,
        subject_kp: &ActorKeyPair,
        not_before: u64,
        not_after: u64,
        issuer_cert_id: Option<String>,
        scope: CertScope,
    ) -> ShortLivedCert {
        sign_cert(
            issuer_kp,
            ShortLivedCert {
                cert_id: cert_id.to_string(),
                actor_id: actor_id.to_string(),
                issuer_id: issuer_kp.actor_id.clone(),
                not_before,
                not_after,
                subject_public_key_b64: subject_kp.public_key_b64.clone(),
                allowed_nodes: vec!["*".to_string()],
                scope: Some(scope),
                issuer_cert_id,
                issuer_signature: None,
            },
        )
        .unwrap()
    }

    #[test]
    fn crl_enforces_next_update_freshness_root_ca_subdelegation_revocation_and_pruning() {
        let ca = ActorKeyPair::generate("root-ca").unwrap();
        let parent_kp = ActorKeyPair::generate("parent-agent").unwrap();
        let child_kp = ActorKeyPair::generate("child-agent").unwrap();
        let mut root_cas = BTreeMap::new();
        root_cas.insert(ca.actor_id.clone(), ca.public_only());

        let parent_cert = make_scoped_cert(
            &ca,
            "parent-1",
            "parent-agent",
            &parent_kp,
            1000,
            5000,
            None,
            CertScope {
                can_issue_certs: true,
                can_sync_remote: true,
                allowed_repos: vec!["acme/*".to_string()],
                ..CertScope::default()
            },
        );
        let child_cert = make_scoped_cert(
            &parent_kp,
            "child-1",
            "child-agent",
            &child_kp,
            1000,
            4000,
            Some("parent-1".to_string()),
            CertScope {
                can_sync_remote: true,
                allowed_repos: vec!["acme/payments".to_string()],
                ..CertScope::default()
            },
        );

        let fresh_crl = sign_crl(
            &ca,
            SignedCrl {
                version: 1,
                issuer_id: ca.actor_id.clone(),
                sequence: 1,
                issued_at: 1000,
                next_update: 2000,
                entries: vec![],
                issuer_signature: None,
            },
        )
        .unwrap();

        assert!(verify_crl_offline_at(&root_cas, &fresh_crl, 1500).is_ok());
        assert!(verify_crl_offline_at(&root_cas, &fresh_crl, 2001).is_err());

        assert_eq!(
            verify_signed_cert_with_crl(&root_cas, &[], std::slice::from_ref(&fresh_crl), 1500, &parent_cert),
            CertDecision::Valid
        );
        assert!(matches!(
            verify_signed_cert_with_crl(&root_cas, &[], std::slice::from_ref(&fresh_crl), 2001, &parent_cert),
            CertDecision::DeniedStaleCrl { .. }
        ));

        let chain = verify_cert_chain_with_crl(
            &root_cas,
            &[],
            std::slice::from_ref(&fresh_crl),
            1500,
            &child_cert,
            std::slice::from_ref(&parent_cert),
        )
        .unwrap();
        assert_eq!(chain.len(), 2);

        let stale_chain_err = verify_cert_chain_with_crl(
            &root_cas,
            &[],
            std::slice::from_ref(&fresh_crl),
            2001,
            &child_cert,
            std::slice::from_ref(&parent_cert),
        )
        .unwrap_err();
        assert!(stale_chain_err.contains("denied_stale_crl"));

        let child_revoked_crl = sign_crl(
            &ca,
            SignedCrl {
                version: 1,
                issuer_id: ca.actor_id.clone(),
                sequence: 2,
                issued_at: 1100,
                next_update: 3000,
                entries: vec![CrlEntry {
                    cert_id: "child-1".to_string(),
                    actor_id: None,
                    revoked_at: 1100,
                    reason: "child_compromised".to_string(),
                    expires_at: Some(4000),
                    excise_history: false,
                }],
                issuer_signature: None,
            },
        )
        .unwrap();

        let mut combined_trusted = root_cas.clone();
        combined_trusted.insert(parent_kp.actor_id.clone(), parent_kp.public_only());
        assert!(matches!(
            verify_signed_cert_with_crl(
                &combined_trusted,
                &[],
                std::slice::from_ref(&child_revoked_crl),
                1500,
                &child_cert,
            ),
            CertDecision::DeniedRevoked { ref cert_id } if cert_id == "child-1"
        ));

        let child_chain_revoked = verify_cert_chain_with_crl(
            &root_cas,
            &[],
            std::slice::from_ref(&child_revoked_crl),
            1500,
            &child_cert,
            std::slice::from_ref(&parent_cert),
        )
        .unwrap_err();
        assert!(child_chain_revoked.contains("denied_revoked"));

        let parent_revoked_crl = sign_crl(
            &ca,
            SignedCrl {
                version: 1,
                issuer_id: ca.actor_id.clone(),
                sequence: 3,
                issued_at: 1200,
                next_update: 3000,
                entries: vec![CrlEntry {
                    cert_id: "parent-1".to_string(),
                    actor_id: Some("parent-agent".to_string()),
                    revoked_at: 1200,
                    reason: "parent_compromised".to_string(),
                    expires_at: None,
                    excise_history: false,
                }],
                issuer_signature: None,
            },
        )
        .unwrap();
        let parent_chain_revoked = verify_cert_chain_with_crl(
            &root_cas,
            &[],
            std::slice::from_ref(&parent_revoked_crl),
            1500,
            &child_cert,
            std::slice::from_ref(&parent_cert),
        )
        .unwrap_err();
        assert!(parent_chain_revoked.contains("denied_revoked"));

        let mut prune_list = vec![
            CrlEntry {
                cert_id: "expired-cert".to_string(),
                actor_id: None,
                revoked_at: 1000,
                reason: "rotated".to_string(),
                expires_at: Some(1400),
                excise_history: false,
            },
            CrlEntry {
                cert_id: "active-cert".to_string(),
                actor_id: None,
                revoked_at: 1000,
                reason: "revoked".to_string(),
                expires_at: Some(2500),
                excise_history: false,
            },
            CrlEntry {
                cert_id: "actor-rev".to_string(),
                actor_id: Some("bad-actor".to_string()),
                revoked_at: 1000,
                reason: "offboarded".to_string(),
                expires_at: Some(1400),
                excise_history: false,
            },
        ];
        assert_eq!(prune_expired_crl_entries(&mut prune_list, 1500), 1);
        assert_eq!(prune_list.len(), 2);
        assert!(prune_list.iter().any(|e| e.cert_id == "active-cert"));
        assert!(prune_list.iter().any(|e| e.cert_id == "actor-rev"));
    }
}
