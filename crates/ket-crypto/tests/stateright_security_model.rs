//! Exhaustive finite-state model check using `stateright` for `ket-crypto`
//! delegated ML-DSA-87 certificate chains, signed CRL sequencing, stale-CRL fail-closed
//! enforcement, rollback-replay resistance, and expired CRL entry pruning.

use ket_crypto::{
    prune_expired_crl_entries, sign_cert, sign_crl, verify_cert_chain_with_crl, ActorKeyPair,
    CertScope, CrlEntry, ShortLivedCert, SignedCrl,
};
use stateright::{Checker, Model, Property};
use std::collections::BTreeMap;

/// Pre-signed ML-DSA-87 fixtures enabling fast exhaustive BFS over real cryptographic verification.
#[derive(Debug, Clone)]
struct CertChainCrlModel {
    root_cas: BTreeMap<String, ActorKeyPair>,
    ca_keys: ActorKeyPair,
    manager_cert: ShortLivedCert,
    agent_leaf_cert: ShortLivedCert,
    crl_empty_seq1: SignedCrl,
    crl_revoke_leaf_seq2: SignedCrl,
    crl_revoke_manager_cert_seq2: SignedCrl,
    crl_revoke_manager_actor_seq2: SignedCrl,
    crl_revoke_agent_actor_seq2: SignedCrl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum CrlFlavor {
    EmptySeq1,
    RevokeLeafSeq2,
    RevokeManagerCertSeq2,
    RevokeManagerActorSeq2,
    RevokeAgentActorSeq2,
    RevokeLeafPrunedAt250Seq3,
    RevokeManagerActorPrunedAt250Seq3,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SecurityState {
    now: u64,
    delivered_crls: Vec<CrlFlavor>,
    leaf_revoked: bool,
    manager_revoked: bool,
    actor_revoked: bool,
    leaf_verified_when_forbidden: bool,
    depth: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SecurityAction {
    PublishCrl(CrlFlavor),
    ReplayOldEmptySeq1,
    AdvanceTime(u64),
    PruneAndPublishSeq3,
}

impl CertChainCrlModel {
    fn new() -> Self {
        let ca_keys = ActorKeyPair::generate("root-ca").expect("ca keygen");
        let manager_keys = ActorKeyPair::generate("manager").expect("manager keygen");
        let agent_keys = ActorKeyPair::generate("agent").expect("agent keygen");

        let manager_scope = CertScope {
            allowed_modules: vec!["pricing/*".to_string()],
            allowed_tracks: vec!["dev".to_string(), "staging".to_string()],
            can_issue_certs: true,
            ..CertScope::default()
        };
        let agent_scope = CertScope {
            allowed_modules: vec!["pricing/tax".to_string()],
            allowed_tracks: vec!["dev".to_string()],
            can_issue_certs: false,
            ..CertScope::default()
        };

        let manager_cert = sign_cert(
            &ca_keys,
            ShortLivedCert {
                cert_id: "cert-manager-1".to_string(),
                actor_id: "manager".to_string(),
                issuer_id: "root-ca".to_string(),
                not_before: 100,
                not_after: 200,
                subject_public_key_b64: manager_keys.public_key_b64.clone(),
                allowed_nodes: vec!["*".to_string()],
                scope: Some(manager_scope),
                issuer_cert_id: None,
                issuer_signature: None,
            },
        )
        .expect("sign manager cert");

        let agent_leaf_cert = sign_cert(
            &manager_keys,
            ShortLivedCert {
                cert_id: "cert-agent-1".to_string(),
                actor_id: "agent".to_string(),
                issuer_id: "manager".to_string(),
                not_before: 100,
                not_after: 180,
                subject_public_key_b64: agent_keys.public_key_b64,
                allowed_nodes: vec!["n1".to_string()],
                scope: Some(agent_scope),
                issuer_cert_id: Some("cert-manager-1".to_string()),
                issuer_signature: None,
            },
        )
        .expect("sign agent cert");

        let mk_crl = |seq: u64, next_update: u64, entries: Vec<CrlEntry>| {
            sign_crl(
                &ca_keys,
                SignedCrl {
                    version: 1,
                    issuer_id: "root-ca".to_string(),
                    sequence: seq,
                    issued_at: 100,
                    next_update,
                    entries,
                    issuer_signature: None,
                },
            )
            .expect("sign crl")
        };

        let crl_empty_seq1 = mk_crl(1, 220, vec![]);
        let crl_revoke_leaf_seq2 = mk_crl(
            2,
            220,
            vec![CrlEntry {
                cert_id: "cert-agent-1".to_string(),
                actor_id: None,
                revoked_at: 120,
                reason: "leaf compromised".to_string(),
                expires_at: Some(180),
                excise_history: false,
            }],
        );
        let crl_revoke_manager_cert_seq2 = mk_crl(
            2,
            220,
            vec![CrlEntry {
                cert_id: "cert-manager-1".to_string(),
                actor_id: None,
                revoked_at: 120,
                reason: "manager cert compromised".to_string(),
                expires_at: Some(200),
                excise_history: false,
            }],
        );
        let crl_revoke_manager_actor_seq2 = mk_crl(
            2,
            220,
            vec![CrlEntry {
                cert_id: "cert-manager-1".to_string(),
                actor_id: Some("manager".to_string()),
                revoked_at: 120,
                reason: "manager actor revoked".to_string(),
                expires_at: Some(200),
                excise_history: true,
            }],
        );
        let crl_revoke_agent_actor_seq2 = mk_crl(
            2,
            220,
            vec![CrlEntry {
                cert_id: "cert-other".to_string(),
                actor_id: Some("agent".to_string()),
                revoked_at: 120,
                reason: "agent actor revoked".to_string(),
                expires_at: Some(180),
                excise_history: false,
            }],
        );

        let mut root_cas = BTreeMap::new();
        root_cas.insert("root-ca".to_string(), ca_keys.public_only());

        Self {
            root_cas,
            ca_keys,
            manager_cert,
            agent_leaf_cert,
            crl_empty_seq1,
            crl_revoke_leaf_seq2,
            crl_revoke_manager_cert_seq2,
            crl_revoke_manager_actor_seq2,
            crl_revoke_agent_actor_seq2,
        }
    }

    fn resolve_crl(&self, flavor: CrlFlavor) -> SignedCrl {
        match flavor {
            CrlFlavor::EmptySeq1 => self.crl_empty_seq1.clone(),
            CrlFlavor::RevokeLeafSeq2 => self.crl_revoke_leaf_seq2.clone(),
            CrlFlavor::RevokeManagerCertSeq2 => self.crl_revoke_manager_cert_seq2.clone(),
            CrlFlavor::RevokeManagerActorSeq2 => self.crl_revoke_manager_actor_seq2.clone(),
            CrlFlavor::RevokeAgentActorSeq2 => self.crl_revoke_agent_actor_seq2.clone(),
            CrlFlavor::RevokeLeafPrunedAt250Seq3 => {
                let mut entries = self.crl_revoke_leaf_seq2.entries.clone();
                let _ = prune_expired_crl_entries(&mut entries, 250);
                sign_crl(
                    &self.ca_keys,
                    SignedCrl {
                        version: 1,
                        issuer_id: "root-ca".to_string(),
                        sequence: 3,
                        issued_at: 250,
                        next_update: 300,
                        entries,
                        issuer_signature: None,
                    },
                )
                .expect("sign pruned seq3")
            }
            CrlFlavor::RevokeManagerActorPrunedAt250Seq3 => {
                let mut entries = self.crl_revoke_manager_actor_seq2.entries.clone();
                let _ = prune_expired_crl_entries(&mut entries, 250);
                sign_crl(
                    &self.ca_keys,
                    SignedCrl {
                        version: 1,
                        issuer_id: "root-ca".to_string(),
                        sequence: 3,
                        issued_at: 250,
                        next_update: 300,
                        entries,
                        issuer_signature: None,
                    },
                )
                .expect("sign pruned actor seq3")
            }
        }
    }

    fn verify_leaf(&self, state: &SecurityState) -> bool {
        let crls: Vec<SignedCrl> = state
            .delivered_crls
            .iter()
            .map(|&f| self.resolve_crl(f))
            .collect();
        verify_cert_chain_with_crl(
            &self.root_cas,
            &[],
            &crls,
            state.now,
            &self.agent_leaf_cert,
            std::slice::from_ref(&self.manager_cert),
        )
        .is_ok()
    }
}

impl Model for CertChainCrlModel {
    type State = SecurityState;
    type Action = SecurityAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![SecurityState {
            now: 150,
            delivered_crls: vec![CrlFlavor::EmptySeq1],
            leaf_revoked: false,
            manager_revoked: false,
            actor_revoked: false,
            leaf_verified_when_forbidden: false,
            depth: 0,
        }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.depth >= 3 {
            return;
        }
        let has_seq2 = state.delivered_crls.iter().any(|f| {
            matches!(
                f,
                CrlFlavor::RevokeLeafSeq2
                    | CrlFlavor::RevokeManagerCertSeq2
                    | CrlFlavor::RevokeManagerActorSeq2
                    | CrlFlavor::RevokeAgentActorSeq2
            )
        });
        if has_seq2 {
            actions.push(SecurityAction::ReplayOldEmptySeq1);
            actions.push(SecurityAction::PruneAndPublishSeq3);
        } else {
            actions.push(SecurityAction::PublishCrl(CrlFlavor::RevokeLeafSeq2));
            actions.push(SecurityAction::PublishCrl(CrlFlavor::RevokeManagerCertSeq2));
            actions.push(SecurityAction::PublishCrl(CrlFlavor::RevokeManagerActorSeq2));
            actions.push(SecurityAction::PublishCrl(CrlFlavor::RevokeAgentActorSeq2));
        }
        for target_time in [90u64, 150, 190, 230] {
            if target_time != state.now {
                actions.push(SecurityAction::AdvanceTime(target_time));
            }
        }
    }

    fn next_state(&self, last_state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = last_state.clone();
        next.depth += 1;

        match action {
            SecurityAction::PublishCrl(flavor) => {
                next.delivered_crls.push(flavor);
                match flavor {
                    CrlFlavor::RevokeLeafSeq2 => next.leaf_revoked = true,
                    CrlFlavor::RevokeManagerCertSeq2 => next.manager_revoked = true,
                    CrlFlavor::RevokeManagerActorSeq2 | CrlFlavor::RevokeAgentActorSeq2 => {
                        next.actor_revoked = true;
                    }
                    _ => {}
                }
            }
            SecurityAction::ReplayOldEmptySeq1 => {
                next.delivered_crls.push(CrlFlavor::EmptySeq1);
            }
            SecurityAction::AdvanceTime(t) => {
                next.now = t;
            }
            SecurityAction::PruneAndPublishSeq3 => {
                if next.delivered_crls.contains(&CrlFlavor::RevokeLeafSeq2) {
                    next.delivered_crls
                        .push(CrlFlavor::RevokeLeafPrunedAt250Seq3);
                    next.now = 250;
                } else if next
                    .delivered_crls
                    .contains(&CrlFlavor::RevokeManagerActorSeq2)
                {
                    next.delivered_crls
                        .push(CrlFlavor::RevokeManagerActorPrunedAt250Seq3);
                } else {
                    return None;
                }
            }
        }

        let latest_next_update = next
            .delivered_crls
            .iter()
            .map(|&f| {
                let c = self.resolve_crl(f);
                (c.sequence, c.next_update)
            })
            .max_by_key(|(seq, _)| *seq)
            .map_or(u64::MAX, |(_, nu)| nu);

        let crl_stale = next.now > latest_next_update;
        let cert_out_of_window = next.now < 100 || next.now > 180;
        let must_fail = next.leaf_revoked
            || next.manager_revoked
            || next.actor_revoked
            || crl_stale
            || cert_out_of_window;

        let verified = self.verify_leaf(&next);
        if must_fail && verified {
            next.leaf_verified_when_forbidden = true;
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::<Self>::always(
                "revoked, expired, not-yet-valid, or stale-CRL delegated cert never verifies",
                |_, s| !s.leaf_verified_when_forbidden,
            ),
            Property::<Self>::sometimes("valid delegated chain verifies before revocation", |m, s| {
                !s.leaf_revoked && !s.manager_revoked && !s.actor_revoked && m.verify_leaf(s)
            }),
            Property::<Self>::sometimes(
                "replaying old empty seq1 after revocation still rejects leaf",
                |m, s| {
                    s.delivered_crls
                        .iter()
                        .filter(|f| **f == CrlFlavor::EmptySeq1)
                        .count()
                        >= 2
                        && (s.leaf_revoked || s.manager_revoked || s.actor_revoked)
                        && !m.verify_leaf(s)
                },
            ),
        ]
    }
}

#[test]
fn stateright_cert_chain_and_crl_revocation_invariants() {
    CertChainCrlModel::new()
        .checker()
        .spawn_bfs()
        .join()
        .assert_properties();
}
