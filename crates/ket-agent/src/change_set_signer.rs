//! Shared client-side `ket-change-set-v1` signing contract across `#406` (foreground MCP)
//! and `#411` (thin CLI / per-user service).
//!
//! Enforces Ket's zero-trust client signing invariants:
//! - Private `ML-DSA-87` signing keys stay strictly in-process on the client and are NEVER
//!   serialized into requests or transmitted to daemons/servers.
//! - Candidates prepared by a daemon or workspace are verified by reconstructing and comparing
//!   all intended per-patch operations, dependencies, assumptions, witnesses, principals, and
//!   candidate content bindings BEFORE signing.
//! - Single-patch (`N = 1`) and multi-patch (`N > 1`) landings use one unified signer contract.

use ket_core::{
    ActorId, Assumption, CausalPatch, FrontierId, GraphOp, NodeId, PatchId, Principal, Witness,
};
use ket_crypto::change_set::{
    build_change_set_header, cosign_change_set, sign_change_set, validate_patch_id,
    verify_pre_cosign_manifest, ApplicationConstraints, AuthorizationContext,
    CandidateContentBinding, ChangeSetBuildParams, ChangeSetCosignature, ChangeSetError,
    ChangeSetErrorCode, MemberPatchPayload, RepositoryBinding, SignedChangeSet,
    MAX_CHANGE_SET_MEMBERS,
};
use ket_crypto::{allows_pattern, cert_digest_sha256, ActorKeyPair, KeyRegistry, ShortLivedCert};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

/// Client-side intended operation specification for a single member patch prior to signing.
///
/// Compared field-for-field against a daemon/workspace-prepared [`MemberPatchPayload`] so
/// an intermediary can never inject, drop, reorder, or alter intended mutations or witnesses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntendedMemberOperation {
    pub author: ActorId,
    pub principal: Option<Principal>,
    pub intent: String,
    pub goal_id: Option<String>,
    pub parents: Vec<PatchId>,
    pub assumes: Vec<Assumption>,
    pub mutates: Vec<GraphOp>,
    pub witnesses: Vec<Witness>,
    pub read_deps: Vec<NodeId>,
    pub removed_witnesses: Vec<String>,
    pub co_signed: bool,
    pub metadata: BTreeMap<String, String>,
}

impl IntendedMemberOperation {
    /// Build an intended member specification from a locally constructed [`CausalPatch`].
    pub fn from_causal_patch(patch: &CausalPatch) -> Self {
        Self {
            author: patch.author.clone(),
            principal: patch.principal.clone(),
            intent: patch.intent.clone(),
            goal_id: patch.goal_id.clone(),
            parents: patch.parents.clone(),
            assumes: patch.assumes.clone(),
            mutates: patch.mutates.clone(),
            witnesses: patch.witnesses.clone(),
            read_deps: patch.read_deps.clone(),
            removed_witnesses: patch.removed_witnesses.clone(),
            co_signed: patch.co_signed,
            metadata: patch.metadata.clone(),
        }
    }
}

/// Unsigned change-set candidate returned by local or daemon preparation prior to client signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedChangeSetCandidate {
    pub repository: RepositoryBinding,
    pub base_frontier: FrontierId,
    pub parents: Vec<PatchId>,
    pub intent: String,
    pub goal_id: Option<String>,
    pub metadata: BTreeMap<String, String>,
    pub authorization_context: AuthorizationContext,
    pub application_constraints: ApplicationConstraints,
    pub members: Vec<MemberPatchPayload>,
    pub candidate_binding: CandidateContentBinding,
}

impl PreparedChangeSetCandidate {
    /// Construct a self-consistent unsigned candidate with computed [`CandidateContentBinding`].
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        repository: RepositoryBinding,
        author: ActorId,
        principal: Option<Principal>,
        base_frontier: FrontierId,
        parents: Vec<PatchId>,
        intent: String,
        goal_id: Option<String>,
        metadata: BTreeMap<String, String>,
        authorization_context: AuthorizationContext,
        application_constraints: ApplicationConstraints,
        members: Vec<MemberPatchPayload>,
    ) -> Result<Self, ChangeSetError> {
        let params = ChangeSetBuildParams {
            repository: repository.clone(),
            author: author.clone(),
            principal,
            base_frontier: base_frontier.clone(),
            parents: parents.clone(),
            intent: intent.clone(),
            goal_id: goal_id.clone(),
            metadata: metadata.clone(),
            authorization_context: authorization_context.clone(),
            application_constraints: application_constraints.clone(),
        };
        let (header, digests) = build_change_set_header(&params, &members)?;
        let candidate_binding = CandidateContentBinding::compute(
            repository.workspace_id.clone(),
            base_frontier.clone(),
            authorization_context.target_track.clone(),
            author,
            header.members_root_sha512,
            digests,
        )?;
        Ok(Self {
            repository,
            base_frontier,
            parents,
            intent,
            goal_id,
            metadata,
            authorization_context,
            application_constraints,
            members,
            candidate_binding,
        })
    }
}

/// Shared zero-trust client-side signer for `ket-change-set-v1` across `#406` and `#411`.
///
/// Private key material is held strictly in memory on the client and redacted from `Debug`.
#[derive(Clone)]
pub struct ClientChangeSetSigner {
    key: Arc<ActorKeyPair>,
    cert: Option<ShortLivedCert>,
}

impl fmt::Debug for ClientChangeSetSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientChangeSetSigner")
            .field("actor_id", &self.key.actor_id)
            .field("cert_id", &self.cert.as_ref().map(|c| c.cert_id.as_str()))
            .field("private_key", &"<redacted>")
            .finish()
    }
}

impl ClientChangeSetSigner {
    /// Create a client signer backed by a local enrolled `ML-DSA-87` key pair (no certificate).
    pub fn from_key(key: ActorKeyPair) -> Result<Self, ChangeSetError> {
        Self::validate_keypair(&key)?;
        Ok(Self {
            key: Arc::new(key),
            cert: None,
        })
    }

    /// Create a client signer backed by a local `ML-DSA-87` key pair and short-lived certificate.
    pub fn from_key_and_cert(
        key: ActorKeyPair,
        cert: ShortLivedCert,
    ) -> Result<Self, ChangeSetError> {
        Self::validate_keypair(&key)?;
        let actor_matches = key.actor_id == cert.actor_id;
        let pk_matches = key.public_key_b64 == cert.subject_public_key_b64;
        if !actor_matches || !pk_matches || cert.cert_id.trim().is_empty() {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::CredentialRejected,
                "Client signing key does not match ShortLivedCert subject",
            ));
        }
        Ok(Self {
            key: Arc::new(key),
            cert: Some(cert),
        })
    }

    /// Create a client signer sharing an already-owned `Arc<ActorKeyPair>` and optional cert.
    pub(crate) fn from_shared(
        key: Arc<ActorKeyPair>,
        cert: Option<ShortLivedCert>,
    ) -> Result<Self, ChangeSetError> {
        Self::validate_keypair(&key)?;
        if let Some(ref c) = cert {
            let actor_matches = key.actor_id == c.actor_id;
            let pk_matches = key.public_key_b64 == c.subject_public_key_b64;
            if !actor_matches || !pk_matches || c.cert_id.trim().is_empty() {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::CredentialRejected,
                    "Client signing key does not match ShortLivedCert subject",
                ));
            }
        }
        Ok(Self { key, cert })
    }

    fn validate_keypair(key: &ActorKeyPair) -> Result<(), ChangeSetError> {
        if key.private_key_b64.is_none() {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::MissingOrInvalidSignature,
                "ClientChangeSetSigner requires a local private ML-DSA-87 signing key",
            ));
        }
        key.validate_public().map_err(|e| {
            ChangeSetError::new(ChangeSetErrorCode::MissingOrInvalidSignature, e)
        })?;
        let probe = b"ket-change-set-client-signer-check";
        let sig = key.sign_bytes(probe).map_err(|e| {
            ChangeSetError::new(ChangeSetErrorCode::MissingOrInvalidSignature, e)
        })?;
        if !key.verify_bytes(probe, &sig) {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::InvalidAuthorSignature,
                "Local private key failed cryptographic self-check",
            ));
        }
        Ok(())
    }

    /// Return the authenticated actor identifier bound to this client signer.
    pub fn actor_id(&self) -> &str {
        &self.key.actor_id
    }

    /// Return a strictly public-only copy of the signer's key (private key is never returned).
    pub fn public_key(&self) -> ActorKeyPair {
        self.key.public_only()
    }

    /// Borrow the active short-lived certificate, if this signer is certificate-backed.
    pub const fn cert(&self) -> Option<&ShortLivedCert> {
        self.cert.as_ref()
    }

    fn check_local_cert_binding(
        &self,
        auth_ctx: &AuthorizationContext,
        goal_id: Option<&str>,
        now_unix: u64,
    ) -> Result<(), ChangeSetError> {
        match &self.cert {
            Some(cert) => {
                if now_unix < cert.not_before || now_unix > cert.not_after {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::CredentialRejected,
                        format!(
                            "Local certificate '{}' is outside validity window [{}, {}] at {now_unix}",
                            cert.cert_id, cert.not_before, cert.not_after
                        ),
                    ));
                }
                let expected_digest = cert_digest_sha256(cert);
                if auth_ctx.cert_id.as_deref() != Some(cert.cert_id.as_str())
                    || auth_ctx.cert_digest_sha256.as_deref() != Some(expected_digest.as_str())
                {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::CredentialRejected,
                        "Candidate authorizationContext certId/certDigestSha256 disagrees with local client certificate",
                    ));
                }
                if let Some(ref scope) = cert.scope {
                    if !allows_pattern(&scope.allowed_tracks, &auth_ctx.target_track) {
                        return Err(ChangeSetError::new(
                            ChangeSetErrorCode::PolicyViolation,
                            format!(
                                "Local certificate does not permit targetTrack '{}'",
                                auth_ctx.target_track
                            ),
                        ));
                    }
                    if scope.pinned_goal_id.is_some()
                        && scope.pinned_goal_id.as_deref() != goal_id
                    {
                        return Err(ChangeSetError::new(
                            ChangeSetErrorCode::PolicyViolation,
                            "Candidate goalId disagrees with local certificate pinnedGoalId",
                        ));
                    }
                }
            }
            None => {
                if auth_ctx.cert_id.is_some() || auth_ctx.cert_digest_sha256.is_some() {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::CredentialRejected,
                        "Candidate binds a certificate but local signer is not certificate-backed",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Reconstruct and compare all intended member operations against `candidate`, verify
    /// repository, track, credential, and [`CandidateContentBinding`] equivalence, and sign
    /// locally with one mandatory `ML-DSA-87` signature.
    pub fn review_and_sign_candidate(
        &self,
        expected_repository: &RepositoryBinding,
        expected_target_track: &str,
        intended_members: &[IntendedMemberOperation],
        candidate: &PreparedChangeSetCandidate,
        now_unix: u64,
    ) -> Result<(SignedChangeSet, CandidateContentBinding), ChangeSetError> {
        expected_repository.validate()?;
        candidate.repository.validate()?;
        if &candidate.repository != expected_repository {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::RepositoryMismatch,
                "Prepared candidate repository disagrees with expected repository",
            ));
        }
        if candidate.authorization_context.target_track != expected_target_track {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                format!(
                    "Prepared candidate targetTrack '{}' disagrees with expected '{expected_target_track}'",
                    candidate.authorization_context.target_track
                ),
            ));
        }
        self.check_local_cert_binding(
            &candidate.authorization_context,
            candidate.goal_id.as_deref(),
            now_unix,
        )?;

        if intended_members.is_empty() || candidate.members.is_empty() {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::EmptyChangeSet,
                "Change set candidate must contain at least one member",
            ));
        }
        if intended_members.len() > MAX_CHANGE_SET_MEMBERS
            || candidate.members.len() > MAX_CHANGE_SET_MEMBERS
        {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::MemberCountExceeded,
                "Prepared candidate exceeds MAX_CHANGE_SET_MEMBERS",
            ));
        }
        if intended_members.len() != candidate.members.len() {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::AtomicLandingIncomplete,
                format!(
                    "Prepared candidate member count ({}) disagrees with intended count ({})",
                    candidate.members.len(),
                    intended_members.len()
                ),
            ));
        }

        let mut seen_patch_ids = BTreeSet::new();
        let expected_principal = intended_members[0].principal.clone();
        for (idx, (intended, member)) in intended_members
            .iter()
            .zip(candidate.members.iter())
            .enumerate()
        {
            validate_patch_id(&member.patch_id)?;
            if !seen_patch_ids.insert(member.patch_id.as_str()) {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::DuplicatePatchId,
                    format!("Prepared candidate duplicates patchId '{}'", member.patch_id),
                ));
            }
            if intended.author != self.key.actor_id || member.author != self.key.actor_id {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::CrossAuthorMember,
                    format!("Member {idx} author does not match local client signer"),
                ));
            }
            if member.principal != intended.principal || member.principal != expected_principal {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::PrincipalMismatch,
                    format!("Member {idx} principal disagrees with intended principal"),
                ));
            }
            if member.base_frontier != candidate.base_frontier {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::MemberBaseFrontierMismatch,
                    format!("Member {idx} baseFrontier disagrees with candidate baseFrontier"),
                ));
            }
            let matches_intended = member.intent == intended.intent
                && member.goal_id == intended.goal_id
                && member.parents == intended.parents
                && member.assumes == intended.assumes
                && member.mutates == intended.mutates
                && member.witnesses == intended.witnesses
                && member.read_deps == intended.read_deps
                && member.removed_witnesses == intended.removed_witnesses
                && member.co_signed == intended.co_signed
                && member.metadata == intended.metadata;
            if !matches_intended {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::CandidateBindingMismatch,
                    format!(
                        "Prepared member {idx} ('{}') diverged from locally reconstructed intended operations",
                        member.patch_id
                    ),
                ));
            }
        }

        let params = ChangeSetBuildParams {
            repository: candidate.repository.clone(),
            author: self.key.actor_id.clone(),
            principal: expected_principal,
            base_frontier: candidate.base_frontier.clone(),
            parents: candidate.parents.clone(),
            intent: candidate.intent.clone(),
            goal_id: candidate.goal_id.clone(),
            metadata: candidate.metadata.clone(),
            authorization_context: candidate.authorization_context.clone(),
            application_constraints: candidate.application_constraints.clone(),
        };
        let (reconstructed_header, digests) = build_change_set_header(&params, &candidate.members)?;
        let recomputed_binding = CandidateContentBinding::compute(
            candidate.repository.workspace_id.clone(),
            candidate.base_frontier.clone(),
            candidate.authorization_context.target_track.clone(),
            self.key.actor_id.clone(),
            reconstructed_header.members_root_sha512,
            digests,
        )?;
        candidate.candidate_binding.verify_self()?;
        if recomputed_binding != candidate.candidate_binding {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::CandidateBindingMismatch,
                "Prepared candidate content binding disagrees with reconstructed member manifest",
            ));
        }

        let signed = sign_change_set(&self.key, &params, candidate.members.clone())?;
        let mut local_keys = KeyRegistry::default();
        local_keys.register_public_key(&self.key.actor_id, &self.key.public_key_b64);
        let empty_cosig_certs = BTreeMap::new();
        let verified = verify_pre_cosign_manifest(
            &signed,
            expected_repository,
            &local_keys,
            self.cert.as_ref(),
            &empty_cosig_certs,
            true,
        )?;
        if verified.candidate_binding != recomputed_binding {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::CandidateBindingMismatch,
                "Signed change set binding disagrees with verified candidate binding",
            ));
        }
        Ok((signed, recomputed_binding))
    }

    /// Sign locally constructed members directly (for standalone local clients) and return
    /// both the signed change set and its [`CandidateContentBinding`].
    pub fn sign_local_members(
        &self,
        params: &ChangeSetBuildParams,
        members: Vec<MemberPatchPayload>,
        now_unix: u64,
    ) -> Result<(SignedChangeSet, CandidateContentBinding), ChangeSetError> {
        if params.author != self.key.actor_id {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::CrossAuthorMember,
                "Build params author does not match local client signer",
            ));
        }
        self.check_local_cert_binding(
            &params.authorization_context,
            params.goal_id.as_deref(),
            now_unix,
        )?;
        let signed = sign_change_set(&self.key, params, members)?;
        let mut local_keys = KeyRegistry::default();
        local_keys.register_public_key(&self.key.actor_id, &self.key.public_key_b64);
        let empty_cosig_certs = BTreeMap::new();
        let verified = verify_pre_cosign_manifest(
            &signed,
            &params.repository,
            &local_keys,
            self.cert.as_ref(),
            &empty_cosig_certs,
            true,
        )?;
        Ok((signed, verified.candidate_binding))
    }

    /// Independently review the full manifest of `signed` and produce a `ket-change-set-cosign-v1:`
    /// co-signature using this client's private `ML-DSA-87` key.
    #[allow(clippy::too_many_arguments)]
    pub fn cosign_reviewed_change_set(
        &self,
        signed: &SignedChangeSet,
        expected_repository: &RepositoryBinding,
        keys: &KeyRegistry,
        author_cert: Option<&ShortLivedCert>,
        cosigner_certs: &BTreeMap<ActorId, ShortLivedCert>,
        approved_capabilities: &[&str],
        now_unix: u64,
    ) -> Result<ChangeSetCosignature, ChangeSetError> {
        if let Some(ref cert) = self.cert {
            if now_unix < cert.not_before || now_unix > cert.not_after {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::CredentialRejected,
                    format!(
                        "Co-signer certificate '{}' is outside validity window [{}, {}] at {now_unix}",
                        cert.cert_id, cert.not_before, cert.not_after
                    ),
                ));
            }
        }
        let _ = verify_pre_cosign_manifest(
            signed,
            expected_repository,
            keys,
            author_cert,
            cosigner_certs,
            true,
        )?;
        cosign_change_set(
            &self.key,
            &signed.envelope,
            self.cert.as_ref(),
            approved_capabilities,
        )
    }
}
