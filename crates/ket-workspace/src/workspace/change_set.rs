//! Live workspace verification bridge and write gate for `ket-change-set-v1` (`#389`).
//!
//! Connects `ket-crypto::change_set` to [`KetWorkspaceServer`]'s live trust roots, policies,
//! revocations, CRLs, tracks, and committed patch history while keeping production writes
//! strictly gated (`ChangeSetWriteGate::disabled()`) until `#390`–`#395` complete.

use super::{unix_now_secs, KetWorkspaceServer};
use ket_core::{ActorId, Assumption, GraphOp, SemanticNode};
use ket_crypto::change_set::{
    generate_authorized_partial_read, verify_change_set_for_landing, verify_partial_change_set,
    AuthorizedPartialReadBundle, BoundedChangeSetVerificationCache, CandidateContentBinding,
    ChangeSetError, ChangeSetErrorCode, ChangeSetReplayGuard, ChangeSetWriteGate,
    LiveAuthorityContext, MemberPatchPayload, MemberReadScope, MemberVerificationContext,
    PartialVerificationAuthorization, ReplayPolicy, RepositoryBinding, SignedChangeSet,
    VerificationOptions, VerifiedChangeSet, VerifiedPartialChangeSet,
};
use ket_crypto::ShortLivedCert;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Options passed to [`KetWorkspaceServer::verify_change_set_for_landing`].
#[derive(Debug, Clone)]
pub struct WorkspaceChangeSetVerifyOptions<'a> {
    pub expected_target_track: Option<&'a str>,
    pub expected_base_frontier: Option<&'a str>,
    pub require_pre_publication_verified: bool,
    pub author_cert: Option<&'a ShortLivedCert>,
    pub cosigner_certs: &'a BTreeMap<ActorId, ShortLivedCert>,
    pub expected_candidate_binding: Option<&'a CandidateContentBinding>,
    pub expected_policy_context_digest_sha512: Option<&'a str>,
    pub repo_name: Option<&'a str>,
    pub replay_policy: ReplayPolicy,
    pub now_unix: Option<u64>,
}

impl<'a> WorkspaceChangeSetVerifyOptions<'a> {
    /// Construct strict default workspace verification options.
    pub const fn new(cosigner_certs: &'a BTreeMap<ActorId, ShortLivedCert>) -> Self {
        Self {
            expected_target_track: None,
            expected_base_frontier: None,
            require_pre_publication_verified: true,
            author_cert: None,
            cosigner_certs,
            expected_candidate_binding: None,
            expected_policy_context_digest_sha512: None,
            repo_name: None,
            replay_policy: ReplayPolicy::RejectDuplicate,
            now_unix: None,
        }
    }
}

impl KetWorkspaceServer {
    /// Return the active `ket-change-set-v1` production write gate.
    ///
    /// Strictly disabled in `#389`; all production writes continue using `ket-patch-v1:` until
    /// persistence (`#390`), sync, recovery, and rollout checklist gates complete.
    pub const fn change_set_write_gate(&self) -> ChangeSetWriteGate {
        ChangeSetWriteGate::disabled()
    }

    /// Derive the normative `ket-change-set-v1` [`RepositoryBinding`] for this workspace.
    pub fn repository_binding(&self) -> Result<RepositoryBinding, ChangeSetError> {
        RepositoryBinding::from_genesis_root(self.genesis_graph.merkle_root_hex())
    }

    fn build_member_verification_contexts(
        &self,
        signed: &SignedChangeSet,
    ) -> Vec<MemberVerificationContext> {
        signed
            .members
            .iter()
            .map(|member| {
                let patch = member.to_causal_patch();
                let mut modules = BTreeSet::new();
                for op in &member.mutates {
                    match op {
                        GraphOp::AddNode { node } => {
                            modules.insert(node.module.to_string());
                        }
                        GraphOp::MoveNode {
                            node_id,
                            target_module,
                            ..
                        } => {
                            if let Some(existing) = self.repo.graph.get_node(node_id) {
                                modules.insert(existing.module.to_string());
                            }
                            modules.insert(target_module.clone());
                        }
                        _ => {
                            if let Some(existing) = self.repo.graph.get_node(op.target_node_id()) {
                                modules.insert(existing.module.to_string());
                            }
                        }
                    }
                }
                MemberVerificationContext {
                    touched_modules: modules.into_iter().collect(),
                    touched_witness_targets: self.patch_touched_witness_targets(&patch),
                }
            })
            .collect()
    }

    /// Verify a signed change set against this workspace's live authority, tracks, revocations,
    /// CRLs, per-member capability policies, committed patch history, and replay guard.
    ///
    /// Even on a verification cache hit, every live authority, policy, revocation, CRL,
    /// certificate, candidate binding, Merkle root, and replay check runs in full.
    pub fn verify_change_set_for_landing(
        &self,
        signed: &SignedChangeSet,
        options: &WorkspaceChangeSetVerifyOptions<'_>,
        replay_guard: &ChangeSetReplayGuard,
        cache: Option<&BoundedChangeSetVerificationCache>,
    ) -> Result<VerifiedChangeSet, ChangeSetError> {
        let expected_repository = self.repository_binding()?;
        let target_track = options
            .expected_target_track
            .unwrap_or(&signed.envelope.header.authorization_context.target_track);
        let Some(track) = self.tracks.tracks.get(target_track) else {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                format!("Unknown target track '{target_track}'"),
            ));
        };

        for member in &signed.members {
            if self.has_committed_patch(&member.patch_id) {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::DuplicatePatchId,
                    format!(
                        "Member patchId '{}' already exists in committed workspace history",
                        member.patch_id
                    ),
                ));
            }
        }

        let member_contexts = self.build_member_verification_contexts(signed);
        let revoked_actors: BTreeSet<ActorId> = self.access.revoked_actors.keys().cloned().collect();
        let extra_protected = self.protected_spec_patterns();
        let now_unix = options.now_unix.unwrap_or_else(unix_now_secs);

        let authority = LiveAuthorityContext {
            keys: &self.keys,
            policies: &self.policies,
            trusted_cas: &self.trusted_cas,
            revoked_actors: &revoked_actors,
            revoked_cert_ids: &self.revoked_cert_ids,
            active_certs: &self.access.active_certs,
            issued_certs: &self.access.issued_certs,
            signed_crls: &self.signed_crls,
            require_approval_actors: &self.access.require_approval,
            track_requires_approval: track.require_approval,
            extra_protected_patterns: &extra_protected,
            expected_policy_context_digest_sha512: options.expected_policy_context_digest_sha512,
            repo_name: options.repo_name,
            now_unix,
        };

        let verify_opts = VerificationOptions {
            expected_repository: &expected_repository,
            expected_target_track: options.expected_target_track,
            expected_base_frontier: options.expected_base_frontier,
            require_pre_publication_verified: options.require_pre_publication_verified,
            author_cert: options.author_cert,
            cosigner_certs: options.cosigner_certs,
            member_contexts: &member_contexts,
            expected_candidate_binding: options.expected_candidate_binding,
            replay_policy: options.replay_policy,
        };

        verify_change_set_for_landing(signed, &verify_opts, &authority, replay_guard, cache)
    }

    /// Caller-provided restrictions may narrow access but cannot relabel a signed target.
    fn validate_read_scope(
        &self,
        member: &MemberPatchPayload,
        scope: &MemberReadScope,
    ) -> Result<(), ChangeSetError> {
        let denied = || ChangeSetError::new(
            ChangeSetErrorCode::UnauthorizedPartialRead,
            "Member scope does not cover the signed workspace targets",
        );
        let covers_module = |module: &str| scope.modules.iter().any(|m| m == module);
        let covers_node = |node: &SemanticNode| {
            covers_module(&node.module) && node.confidentiality_scope().is_none_or(|secret| {
                scope.secret_scopes.iter().any(|s| s == secret)
            })
        };
        let covers_id = |id: &str| {
            if let Some(node) = self.repo.graph.get_node(id) {
                return covers_node(node);
            }
            member.mutates.iter().any(|op| matches!(op,
                GraphOp::AddNode { node } if node.id == id && covers_node(node)))
        };
        for op in &member.mutates {
            if !covers_id(op.target_node_id()) {
                return Err(denied());
            }
            match op {
                GraphOp::AddNode { node } if !covers_node(node) => return Err(denied()),
                GraphOp::MoveNode { target_module, .. } if !covers_module(target_module) => {
                    return Err(denied());
                }
                _ => {}
            }
        }
        for assumption in &member.assumes {
            let covered = match assumption {
                Assumption::Contract { node_id, .. } | Assumption::BehaviorTag { node_id, .. } => covers_id(node_id),
                Assumption::Query { expected_node_ids, .. } => expected_node_ids.iter().all(|id| covers_id(id)),
            };
            if !covered {
                return Err(denied());
            }
        }
        if !member.read_deps.iter()
            .chain(member.witnesses.iter().flat_map(|w| &w.target_nodes))
            .all(|id| covers_id(id))
        {
            return Err(denied());
        }
        Ok(())
    }

    /// Generate on-demand Merkle inclusion evidence for an authorized partial read using
    /// `reader_actor_id`'s live effective workspace read policy.
    pub fn generate_authorized_partial_change_set_read(
        &self,
        signed: &SignedChangeSet,
        reader_actor_id: &str,
        reader_cert: Option<&ShortLivedCert>,
        member_scopes: &[MemberReadScope],
    ) -> Result<AuthorizedPartialReadBundle, ChangeSetError> {
        let cert_val = match reader_cert {
            Some(c) => serde_json::to_value(c).map_err(|e| {
                ChangeSetError::new(ChangeSetErrorCode::CredentialRejected, e.to_string())
            })?,
            None => Value::Null,
        };
        let (_key, eff) = self
            .resolve_actor_authority(reader_actor_id, &cert_val)
            .map_err(|(reason, decision)| {
                let detail = decision.map_or(reason, |d| d.as_oracle_str());
                ChangeSetError::new(ChangeSetErrorCode::CredentialRejected, detail)
            })?;
        if signed.envelope.header.repository != self.repository_binding()? {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::UnauthorizedPartialRead,
                "Partial read requires the workspace repository binding",
            ));
        }
        for (member, scope) in signed.members.iter().zip(member_scopes) {
            self.validate_read_scope(member, scope)?;
        }
        generate_authorized_partial_read(signed, &eff.policy, member_scopes)
    }

    /// Verify an [`AuthorizedPartialReadBundle`] against this workspace's repository binding,
    /// live reader policy, unmodified envelope signatures, and per-member Merkle inclusion proofs.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_authorized_partial_change_set_read(
        &self,
        bundle: &AuthorizedPartialReadBundle,
        reader_actor_id: &str,
        reader_cert: Option<&ShortLivedCert>,
        retained_member_scopes: &[MemberReadScope],
        author_cert: Option<&ShortLivedCert>,
        cosigner_certs: &BTreeMap<ActorId, ShortLivedCert>,
        cache: Option<&BoundedChangeSetVerificationCache>,
    ) -> Result<VerifiedPartialChangeSet, ChangeSetError> {
        let expected_repository = self.repository_binding()?;
        let cert_val = match reader_cert {
            Some(c) => serde_json::to_value(c).map_err(|e| {
                ChangeSetError::new(ChangeSetErrorCode::CredentialRejected, e.to_string())
            })?,
            None => Value::Null,
        };
        let (_key, eff) = self
            .resolve_actor_authority(reader_actor_id, &cert_val)
            .map_err(|(reason, decision)| {
                let detail = decision.map_or(reason, |d| d.as_oracle_str());
                ChangeSetError::new(ChangeSetErrorCode::CredentialRejected, detail)
            })?;
        for (retained, scope) in bundle.retained_members.iter().zip(retained_member_scopes) {
            self.validate_read_scope(&retained.member, scope)?;
        }
        let auth = PartialVerificationAuthorization::AuthorizedRead {
            reader_policy: &eff.policy,
            member_scopes: retained_member_scopes,
        };
        verify_partial_change_set(
            &bundle.envelope,
            &bundle.retained_members,
            &expected_repository,
            &self.keys,
            author_cert,
            cosigner_certs,
            &auth,
            cache,
        )
    }
}
