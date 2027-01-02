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

use ket_core::ActorId;
use ket_crypto::change_set::{
    cosign_change_set, sign_change_set, verify_pre_cosign_manifest, AuthorizationContext,
    CandidateContentBinding, ChangeSetBuildParams, ChangeSetCosignature, ChangeSetError,
    ChangeSetErrorCode, MemberPatchPayload, RepositoryBinding, SignedChangeSet,
};
use ket_crypto::{allows_pattern, cert_digest_sha256, ActorKeyPair, KeyRegistry, ShortLivedCert};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

pub use ket_crypto::change_set::{IntendedMemberOperation, PreparedChangeSetCandidate};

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
        candidate.review_and_sign_with_key(
            &self.key,
            self.cert.as_ref(),
            expected_repository,
            expected_target_track,
            intended_members,
            now_unix,
        )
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
