//! Client-side `ket-change-set-v1` signing and non-circular identifier derivation.
//!
//! All production signatures use hedged FIPS 204 `ML-DSA-87` via [`ActorKeyPair::sign_bytes`]
//! (`fips204::ml_dsa_87`, context `b"ket-cnsa-2.0"`, `OsRng`). Private keys remain strictly
//! client-side and are never embedded in envelopes or transmitted to daemons/servers.

use super::canonical::{
    domain_jcs_payload, jcs_encode, public_key_sha512_hex, validate_lower_hex, validate_patch_id,
};
use super::merkle::{member_patch_digest, merkle_leaf_hash, merkle_root};
use super::types::{
    ApplicationConstraints, AuthorizationContext, CandidateContentBinding, ChangeSetCosignPayload,
    ChangeSetCosignature, ChangeSetEnvelope, ChangeSetHeader, FormatActivationPayload,
    FormatActivationRecord, IntendedMemberOperation, LogEntryV2Body, MemberPatchPayload,
    PreparedChangeSetCandidate, ProposalApprovalV3, ProposalApprovalV3Payload, ProposalSelection,
    RepositoryBinding, SignatureBlock, SignedChangeSet,
};
use super::{
    ChangeSetError, ChangeSetErrorCode, ALLOWED_COSIGN_CAPABILITIES, CHANGE_SET_ID_PREFIX,
    DOMAIN_CHANGE_SET_COSIGN_V1, DOMAIN_CHANGE_SET_ID_V1, DOMAIN_CHANGE_SET_V1,
    DOMAIN_FORMAT_ACTIVATION_V1, DOMAIN_LOG_ENTRY_V2, DOMAIN_PROPOSAL_APPROVE_V3,
    DOMAIN_PROPOSAL_SELECTION_V1, MAX_CHANGE_SET_MEMBERS, MIN_WRITE_PROTOCOL_VERSION_V2,
    ML_DSA_ALGORITHM, ML_DSA_CONTEXT, PROPOSAL_APPROVAL_V3_VERSION, PROTOCOL_VERSION,
};
use crate::{allows_pattern, cert_digest_sha256, fast_sha512, ActorKeyPair, KeyRegistry, ShortLivedCert};
use ket_core::{ActorId, FrontierId, PatchId, Principal};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet};

/// Layer 3a non-circular `changeSetId`:
/// `"cs1_" || hex_lower(SHA-512(b"ket-change-set-id-v1:" || JCS(header)))`.
pub fn derive_change_set_id(header: &ChangeSetHeader) -> Result<String, ChangeSetError> {
    let payload = domain_jcs_payload(DOMAIN_CHANGE_SET_ID_V1, header)?;
    Ok(format!(
        "{CHANGE_SET_ID_PREFIX}{}",
        hex::encode(fast_sha512(&payload))
    ))
}

/// Layer 3b canonical `ML-DSA-87` author signing payload: `b"ket-change-set-v1:" || JCS(header)`.
pub fn author_signing_payload(header: &ChangeSetHeader) -> Result<Vec<u8>, ChangeSetError> {
    domain_jcs_payload(DOMAIN_CHANGE_SET_V1, header)
}

/// Layer 4 canonical `ML-DSA-87` co-signer signing payload:
/// `b"ket-change-set-cosign-v1:" || JCS(payload)`.
pub fn cosign_signing_payload(
    payload: &ChangeSetCosignPayload,
) -> Result<Vec<u8>, ChangeSetError> {
    domain_jcs_payload(DOMAIN_CHANGE_SET_COSIGN_V1, payload)
}

/// Canonical ordered proposal selection digest:
/// `hex_lower(SHA-512(b"ket-proposal-selection-v1:" || JCS(selection)))`.
pub fn proposal_selection_digest(selection: &ProposalSelection) -> Result<String, ChangeSetError> {
    if selection.protocol_version != PROTOCOL_VERSION {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::UnsupportedProtocolVersion,
            format!(
                "Unsupported ProposalSelection protocolVersion {}",
                selection.protocol_version
            ),
        ));
    }
    if selection.members.is_empty() {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::EmptyChangeSet,
            "ProposalSelection must contain at least one member",
        ));
    }
    let payload = domain_jcs_payload(DOMAIN_PROPOSAL_SELECTION_V1, selection)?;
    Ok(hex::encode(fast_sha512(&payload)))
}

/// Canonical `ML-DSA-87` signing payload for independent proposal approvals:
/// `b"ket-proposal-approve-v3:" || JCS(payload)`.
pub fn proposal_approval_v3_signing_payload(
    payload: &ProposalApprovalV3Payload,
) -> Result<Vec<u8>, ChangeSetError> {
    if payload.protocol_version != PROPOSAL_APPROVAL_V3_VERSION {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::UnsupportedProtocolVersion,
            format!(
                "Unsupported ProposalApprovalV3 protocolVersion {}",
                payload.protocol_version
            ),
        ));
    }
    domain_jcs_payload(DOMAIN_PROPOSAL_APPROVE_V3, payload)
}

/// Canonical `ML-DSA-87` signing payload for repository format-activation records:
/// `b"ket-format-activation-v1:" || JCS(payload)`.
pub fn format_activation_signing_payload(
    payload: &FormatActivationPayload,
) -> Result<Vec<u8>, ChangeSetError> {
    if payload.protocol_version != PROTOCOL_VERSION {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::UnsupportedProtocolVersion,
            format!(
                "Unsupported FormatActivationPayload protocolVersion {}",
                payload.protocol_version
            ),
        ));
    }
    domain_jcs_payload(DOMAIN_FORMAT_ACTIVATION_V1, payload)
}

/// Compute the `ket-log-entry-v2:` audit log chain hash for `#390` persistence (`spec-v1.md` §8.2):
/// `hex_lower(SHA-512(b"ket-log-entry-v2:" || utf8(prev_hash) || b"|" || JCS(body)))`.
pub fn log_entry_v2_hash(prev_hash: &str, body: &LogEntryV2Body) -> Result<String, ChangeSetError> {
    if prev_hash.is_empty() {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::NonCanonicalEncoding,
            "Audit log prevHash must be non-empty",
        ));
    }
    let body_jcs = jcs_encode(body)?;
    let mut hasher = Sha512::new();
    hasher.update(DOMAIN_LOG_ENTRY_V2);
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"|");
    hasher.update(&body_jcs);
    Ok(hex::encode(hasher.finalize()))
}

/// Input parameters for constructing a canonical [`ChangeSetHeader`] prior to client signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeSetBuildParams {
    pub repository: RepositoryBinding,
    pub author: ActorId,
    pub principal: Option<Principal>,
    pub base_frontier: FrontierId,
    pub parents: Vec<PatchId>,
    pub intent: String,
    pub goal_id: Option<String>,
    pub metadata: BTreeMap<String, String>,
    pub authorization_context: AuthorizationContext,
    pub application_constraints: ApplicationConstraints,
}

/// Validate all member and header invariants and construct the Layer 2 [`ChangeSetHeader`]
/// along with computed per-member `patchDigestSha512` values.
///
/// Uses the exact same commitment path for singleton (`N = 1`) and multi-patch (`N > 1`) sets.
pub fn build_change_set_header(
    params: &ChangeSetBuildParams,
    members: &[MemberPatchPayload],
) -> Result<(ChangeSetHeader, Vec<String>), ChangeSetError> {
    if members.is_empty() {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::EmptyChangeSet,
            "Change set must contain at least one member patch",
        ));
    }
    if members.len() > MAX_CHANGE_SET_MEMBERS {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::MemberCountExceeded,
            format!(
                "Change set member count {} exceeds MAX_CHANGE_SET_MEMBERS ({MAX_CHANGE_SET_MEMBERS})",
                members.len()
            ),
        ));
    }
    params.repository.validate()?;
    params.authorization_context.validate()?;
    params.application_constraints.validate(true)?;

    if params.author.trim().is_empty() {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::MissingOrInvalidSignature,
            "Header author must be non-empty",
        ));
    }
    if params.base_frontier.trim().is_empty() {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::MemberBaseFrontierMismatch,
            "Header baseFrontier must be non-empty",
        ));
    }
    if params.intent.trim().is_empty() {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::NonCanonicalEncoding,
            "Header intent must be non-empty",
        ));
    }
    if let Some(ref goal) = params.goal_id {
        if goal.trim().is_empty() {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::NonCanonicalEncoding,
                "Header goalId must be non-empty when present",
            ));
        }
    }
    if let Some(ref principal) = params.principal {
        if principal.actor_id != params.author {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::PrincipalMismatch,
                "Header principal.actorId must equal header.author",
            ));
        }
    }
    ket_core::validate_metadata(&params.metadata)
        .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::NonCanonicalEncoding, e))?;

    let mut seen_header_parents = BTreeSet::new();
    for parent in &params.parents {
        if !seen_header_parents.insert(parent.as_str()) {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::NonCanonicalEncoding,
                format!("Duplicate parent '{parent}' in header.parents"),
            ));
        }
    }

    let mut id_to_index: BTreeMap<&str, usize> = BTreeMap::new();
    for (idx, member) in members.iter().enumerate() {
        if member.protocol_version != PROTOCOL_VERSION {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::UnsupportedProtocolVersion,
                format!("Unsupported member protocolVersion {}", member.protocol_version),
            ));
        }
        if member.author != params.author {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::CrossAuthorMember,
                format!(
                    "Member {idx} author '{}' disagrees with header author '{}'",
                    member.author, params.author
                ),
            ));
        }
        if member.principal != params.principal {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::PrincipalMismatch,
                format!("Member {idx} principal disagrees with header principal"),
            ));
        }
        if member.base_frontier != params.base_frontier {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::MemberBaseFrontierMismatch,
                format!(
                    "Member {idx} baseFrontier '{}' disagrees with header '{}'",
                    member.base_frontier, params.base_frontier
                ),
            ));
        }
        if params.goal_id.is_some() && member.goal_id != params.goal_id {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                format!("Member {idx} goalId disagrees with header goalId"),
            ));
        }
        if member.co_signed && !params.application_constraints.requires_independent_cosign {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                format!(
                    "Member {idx} sets coSigned=true while header requiresIndependentCosign=false"
                ),
            ));
        }
        if id_to_index.insert(member.patch_id.as_str(), idx).is_some() {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::DuplicatePatchId,
                format!("Duplicate member patchId '{}'", member.patch_id),
            ));
        }
        member.validate_structure()?;
    }

    for hp in &params.parents {
        if id_to_index.contains_key(hp.as_str()) {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::NonTopologicalIntraParent,
                format!("header.parents must not reference member patchId '{hp}'"),
            ));
        }
    }

    for (idx, member) in members.iter().enumerate() {
        for p in &member.parents {
            if let Some(&target_idx) = id_to_index.get(p.as_str()) {
                if target_idx >= idx {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::NonTopologicalIntraParent,
                        format!(
                            "Member {idx} references sibling '{p}' at index {target_idx} >= {idx}"
                        ),
                    ));
                }
            }
        }
    }

    let mut digests_hex = Vec::with_capacity(members.len());
    let mut leaves = Vec::with_capacity(members.len());
    for (idx, member) in members.iter().enumerate() {
        let digest = member_patch_digest(member)?;
        leaves.push(merkle_leaf_hash(idx as u32, &member.patch_id, &digest));
        digests_hex.push(hex::encode(digest));
    }

    let root_hex = hex::encode(merkle_root(&leaves)?);
    let member_count = u32::try_from(members.len()).map_err(|_| {
        ChangeSetError::new(
            ChangeSetErrorCode::MemberCountExceeded,
            "memberCount exceeds u32",
        )
    })?;

    let header = ChangeSetHeader {
        application_constraints: params.application_constraints.clone(),
        author: params.author.clone(),
        authorization_context: params.authorization_context.clone(),
        base_frontier: params.base_frontier.clone(),
        goal_id: params.goal_id.clone(),
        intent: params.intent.clone(),
        member_count,
        members_root_sha512: root_hex,
        metadata: params.metadata.clone(),
        parents: params.parents.clone(),
        principal: params.principal.clone(),
        protocol_version: PROTOCOL_VERSION,
        repository: params.repository.clone(),
    };
    Ok((header, digests_hex))
}

fn require_signing_key(kp: &ActorKeyPair, expected_actor: &str) -> Result<String, ChangeSetError> {
    if kp.actor_id != expected_actor {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::MissingOrInvalidSignature,
            format!(
                "Signing key actor '{}' does not match expected actor '{expected_actor}'",
                kp.actor_id
            ),
        ));
    }
    if kp.private_key_b64.is_none() {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::MissingOrInvalidSignature,
            format!("Actor '{}' key has no local private signing material", kp.actor_id),
        ));
    }
    kp.validate_public().map_err(|e| {
        ChangeSetError::new(
            ChangeSetErrorCode::MissingOrInvalidSignature,
            format!("Invalid ML-DSA-87 public key: {e}"),
        )
    })?;
    public_key_sha512_hex(kp)
}

/// Sign a single-author `ket-change-set-v1` envelope locally using one mandatory `ML-DSA-87` signature.
///
/// Uses the exact same path for singleton (`N = 1`) and multi-patch (`N > 1`) change sets.
pub fn sign_change_set(
    author_key: &ActorKeyPair,
    params: &ChangeSetBuildParams,
    members: Vec<MemberPatchPayload>,
) -> Result<SignedChangeSet, ChangeSetError> {
    let signer_public_key_sha512 = require_signing_key(author_key, &params.author)?;
    let (header, _) = build_change_set_header(params, &members)?;
    let change_set_id = derive_change_set_id(&header)?;
    let signing_bytes = author_signing_payload(&header)?;
    let signature_b64 = author_key.sign_bytes(&signing_bytes).map_err(|e| {
        ChangeSetError::new(ChangeSetErrorCode::MissingOrInvalidSignature, e)
    })?;
    if !author_key.verify_bytes(&signing_bytes, &signature_b64) {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::InvalidAuthorSignature,
            "Author private key does not match public key",
        ));
    }
    let envelope = ChangeSetEnvelope {
        author_signature: SignatureBlock {
            algorithm: ML_DSA_ALGORITHM.to_owned(),
            ml_dsa_context: ML_DSA_CONTEXT.to_owned(),
            signature_b64,
            signer_public_key_sha512,
        },
        change_set_id,
        cosignatures: Vec::new(),
        header,
        protocol_version: PROTOCOL_VERSION,
    };
    Ok(SignedChangeSet { envelope, members })
}

/// Produce an independent `ket-change-set-cosign-v1:` `ML-DSA-87` co-signature over `envelope`.
///
/// Enforces separation of duties (`cosigner != author` and `pk_cosigner != pk_author`) before
/// signing and canonicalizes `approved_capabilities` in strictly sorted unique order.
pub fn cosign_change_set(
    cosigner_key: &ActorKeyPair,
    envelope: &ChangeSetEnvelope,
    cosigner_cert: Option<&ShortLivedCert>,
    approved_capabilities: &[&str],
) -> Result<ChangeSetCosignature, ChangeSetError> {
    if envelope.protocol_version != PROTOCOL_VERSION
        || envelope.header.protocol_version != PROTOCOL_VERSION
    {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::UnsupportedProtocolVersion,
            "Unsupported envelope or header protocolVersion for co-signing",
        ));
    }
    if cosigner_key.actor_id == envelope.header.author {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::SelfCosignForbidden,
            "Author cannot self-cosign their own change set",
        ));
    }
    let cosigner_public_key_sha512 = require_signing_key(cosigner_key, &cosigner_key.actor_id)?;
    if cosigner_public_key_sha512 == envelope.author_signature.signer_public_key_sha512 {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::CosignerKeyAliasForbidden,
            "Co-signer cannot share the author's ML-DSA-87 public key",
        ));
    }
    let expected_cs_id = derive_change_set_id(&envelope.header)?;
    if envelope.change_set_id != expected_cs_id {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::ChangeSetIdMismatch,
            "Refusing to co-sign an envelope with a mismatched changeSetId",
        ));
    }

    let mut caps_set = BTreeSet::new();
    for &cap in approved_capabilities {
        if !ALLOWED_COSIGN_CAPABILITIES.contains(&cap) {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::InvalidCosignature,
                format!("Unsupported approvedCapability '{cap}'"),
            ));
        }
        caps_set.insert(cap.to_owned());
    }
    if caps_set.is_empty() {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::InvalidCosignature,
            "approvedCapabilities must be non-empty",
        ));
    }

    let (cosigner_cert_id, cosigner_cert_digest_sha256) = match cosigner_cert {
        Some(cert) => {
            let actor_matches = cert.actor_id == cosigner_key.actor_id;
            let key_matches = cert.subject_public_key_b64 == cosigner_key.public_key_b64;
            if !actor_matches || !key_matches {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::CredentialRejected,
                    "Co-signer certificate does not match co-signer key",
                ));
            }
            (Some(cert.cert_id.clone()), Some(cert_digest_sha256(cert)))
        }
        None => (None, None),
    };

    let payload = ChangeSetCosignPayload {
        approved_capabilities: caps_set.into_iter().collect(),
        base_frontier: envelope.header.base_frontier.clone(),
        change_set_id: expected_cs_id,
        cosigner_cert_digest_sha256,
        cosigner_cert_id,
        cosigner_id: cosigner_key.actor_id.clone(),
        member_count: envelope.header.member_count,
        members_root_sha512: envelope.header.members_root_sha512.clone(),
        protocol_version: PROTOCOL_VERSION,
        repository_workspace_id: envelope.header.repository.workspace_id.clone(),
        solve_mode: envelope.header.authorization_context.solve_mode.clone(),
        target_track: envelope.header.authorization_context.target_track.clone(),
    };
    let signing_bytes = cosign_signing_payload(&payload)?;
    let signature_b64 = cosigner_key.sign_bytes(&signing_bytes).map_err(|e| {
        ChangeSetError::new(ChangeSetErrorCode::InvalidCosignature, e)
    })?;
    if !cosigner_key.verify_bytes(&signing_bytes, &signature_b64) {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::InvalidCosignature,
            "Co-signer private key does not match public key",
        ));
    }
    Ok(ChangeSetCosignature {
        algorithm: ML_DSA_ALGORITHM.to_owned(),
        cosigner_public_key_sha512,
        ml_dsa_context: ML_DSA_CONTEXT.to_owned(),
        payload,
        signature_b64,
    })
}

/// Sign an independent `ket-proposal-approve-v3:` proposal approval with `approver_key`.
pub fn sign_proposal_approval_v3(
    approver_key: &ActorKeyPair,
    payload: ProposalApprovalV3Payload,
) -> Result<ProposalApprovalV3, ChangeSetError> {
    if payload.protocol_version != PROPOSAL_APPROVAL_V3_VERSION {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::UnsupportedProtocolVersion,
            format!(
                "Unsupported ProposalApprovalV3 protocolVersion {}",
                payload.protocol_version
            ),
        ));
    }
    let approver_public_key_sha512 = require_signing_key(approver_key, &payload.approver_id)?;
    let repo = RepositoryBinding {
        genesis_merkle_root_sha512: payload.genesis_merkle_root_sha512.clone(),
        workspace_id: payload.workspace_id.clone(),
    };
    repo.validate()?;
    validate_lower_hex(
        &payload.selection_digest_sha512,
        128,
        ChangeSetErrorCode::InvalidProposalApproval,
        "selectionDigestSha512",
    )?;
    if payload.nonce.trim().is_empty() || payload.slug.trim().is_empty() {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::InvalidProposalApproval,
            "ProposalApprovalV3 nonce and slug must be non-empty",
        ));
    }
    let signing_bytes = proposal_approval_v3_signing_payload(&payload)?;
    let signature_b64 = approver_key.sign_bytes(&signing_bytes).map_err(|e| {
        ChangeSetError::new(ChangeSetErrorCode::InvalidProposalApproval, e)
    })?;
    if !approver_key.verify_bytes(&signing_bytes, &signature_b64) {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::InvalidProposalApproval,
            "Approver private key does not match public key",
        ));
    }
    Ok(ProposalApprovalV3 {
        algorithm: ML_DSA_ALGORITHM.to_owned(),
        approver_public_key_sha512,
        ml_dsa_context: ML_DSA_CONTEXT.to_owned(),
        payload,
        signature_b64,
    })
}

/// Sign a repository `FormatActivationRecord` (`ket-format-activation-v1:`).
pub fn sign_format_activation(
    operator_key: &ActorKeyPair,
    payload: FormatActivationPayload,
) -> Result<FormatActivationRecord, ChangeSetError> {
    if payload.protocol_version != PROTOCOL_VERSION {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::UnsupportedProtocolVersion,
            format!(
                "Unsupported FormatActivationPayload protocolVersion {}",
                payload.protocol_version
            ),
        ));
    }
    if payload.min_write_protocol_version < MIN_WRITE_PROTOCOL_VERSION_V2 {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::ProtocolDowngradeForbidden,
            "FormatActivationPayload minWriteProtocolVersion must be >= 2",
        ));
    }
    validate_lower_hex(
        &payload.prev_tip_hash_sha512,
        128,
        ChangeSetErrorCode::NonCanonicalEncoding,
        "prevTipHashSha512",
    )?;
    let signer_public_key_sha512 = require_signing_key(operator_key, &payload.authorized_by)?;
    let signing_bytes = format_activation_signing_payload(&payload)?;
    let signature_b64 = operator_key.sign_bytes(&signing_bytes).map_err(|e| {
        ChangeSetError::new(ChangeSetErrorCode::MissingOrInvalidSignature, e)
    })?;
    if !operator_key.verify_bytes(&signing_bytes, &signature_b64) {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::InvalidAuthorSignature,
            "Operator private key does not match public key",
        ));
    }
    Ok(FormatActivationRecord {
        payload,
        signature: SignatureBlock {
            algorithm: ML_DSA_ALGORITHM.to_owned(),
            ml_dsa_context: ML_DSA_CONTEXT.to_owned(),
            signature_b64,
            signer_public_key_sha512,
        },
    })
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

    /// Review all intended member operations against this prepared candidate, verify
    /// repository, track, credential, and [`CandidateContentBinding`] equivalence, and sign
    /// locally with one mandatory `ML-DSA-87` signature.
    #[allow(clippy::too_many_arguments)]
    pub fn review_and_sign_with_key(
        &self,
        signer_key: &ActorKeyPair,
        signer_cert: Option<&ShortLivedCert>,
        expected_repository: &RepositoryBinding,
        expected_target_track: &str,
        intended_members: &[IntendedMemberOperation],
        now_unix: u64,
    ) -> Result<(SignedChangeSet, CandidateContentBinding), ChangeSetError> {
        expected_repository.validate()?;
        self.repository.validate()?;
        if &self.repository != expected_repository {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::RepositoryMismatch,
                "Prepared candidate repository disagrees with expected repository",
            ));
        }
        if self.authorization_context.target_track != expected_target_track {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                format!(
                    "Prepared candidate targetTrack '{}' disagrees with expected '{expected_target_track}'",
                    self.authorization_context.target_track
                ),
            ));
        }
        match signer_cert {
            Some(cert) => {
                if signer_key.actor_id != cert.actor_id
                    || cert.cert_id.trim().is_empty()
                {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::CredentialRejected,
                        "Client signing key does not match ShortLivedCert subject",
                    ));
                }
                if signer_key.public_key_b64 != cert.subject_public_key_b64 {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::CredentialRejected,
                        "Client signing key public key does not match ShortLivedCert subject",
                    ));
                }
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
                if self.authorization_context.cert_id.as_deref() != Some(cert.cert_id.as_str())
                    || self.authorization_context.cert_digest_sha256.as_deref()
                        != Some(expected_digest.as_str())
                {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::CredentialRejected,
                        "Candidate authorizationContext certId/certDigestSha256 disagrees with local client certificate",
                    ));
                }
                if let Some(ref scope) = cert.scope {
                    if !allows_pattern(&scope.allowed_tracks, &self.authorization_context.target_track)
                    {
                        return Err(ChangeSetError::new(
                            ChangeSetErrorCode::PolicyViolation,
                            format!(
                                "Local certificate does not permit targetTrack '{}'",
                                self.authorization_context.target_track
                            ),
                        ));
                    }
                    if scope.pinned_goal_id.is_some()
                        && scope.pinned_goal_id.as_deref() != self.goal_id.as_deref()
                    {
                        return Err(ChangeSetError::new(
                            ChangeSetErrorCode::PolicyViolation,
                            "Candidate goalId disagrees with local certificate pinnedGoalId",
                        ));
                    }
                }
            }
            None => {
                if self.authorization_context.cert_id.is_some()
                    || self.authorization_context.cert_digest_sha256.is_some()
                {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::CredentialRejected,
                        "Candidate binds a certificate but local signer is not certificate-backed",
                    ));
                }
            }
        }

        if intended_members.is_empty() || self.members.is_empty() {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::EmptyChangeSet,
                "Change set candidate must contain at least one member",
            ));
        }
        if intended_members.len() > MAX_CHANGE_SET_MEMBERS
            || self.members.len() > MAX_CHANGE_SET_MEMBERS
        {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::MemberCountExceeded,
                "Prepared candidate exceeds MAX_CHANGE_SET_MEMBERS",
            ));
        }
        if intended_members.len() != self.members.len() {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::AtomicLandingIncomplete,
                format!(
                    "Prepared candidate member count ({}) disagrees with intended count ({})",
                    self.members.len(),
                    intended_members.len()
                ),
            ));
        }

        let mut seen_patch_ids = BTreeSet::new();
        let expected_principal = intended_members[0].principal.clone();
        for (idx, (intended, member)) in intended_members
            .iter()
            .zip(self.members.iter())
            .enumerate()
        {
            validate_patch_id(&member.patch_id)?;
            if !seen_patch_ids.insert(member.patch_id.as_str()) {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::DuplicatePatchId,
                    format!("Prepared candidate duplicates patchId '{}'", member.patch_id),
                ));
            }
            if intended.author != signer_key.actor_id || member.author != signer_key.actor_id {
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
            if member.base_frontier != self.base_frontier {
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
            repository: self.repository.clone(),
            author: signer_key.actor_id.clone(),
            principal: expected_principal,
            base_frontier: self.base_frontier.clone(),
            parents: self.parents.clone(),
            intent: self.intent.clone(),
            goal_id: self.goal_id.clone(),
            metadata: self.metadata.clone(),
            authorization_context: self.authorization_context.clone(),
            application_constraints: self.application_constraints.clone(),
        };
        let (reconstructed_header, digests) = build_change_set_header(&params, &self.members)?;
        let recomputed_binding = CandidateContentBinding::compute(
            self.repository.workspace_id.clone(),
            self.base_frontier.clone(),
            self.authorization_context.target_track.clone(),
            signer_key.actor_id.clone(),
            reconstructed_header.members_root_sha512,
            digests,
        )?;
        self.candidate_binding.verify_self()?;
        if recomputed_binding != self.candidate_binding {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::CandidateBindingMismatch,
                "Prepared candidate content binding disagrees with reconstructed member manifest",
            ));
        }

        let signed = sign_change_set(signer_key, &params, self.members.clone())?;
        let mut local_keys = KeyRegistry::default();
        local_keys.register_public_key(&signer_key.actor_id, &signer_key.public_key_b64);
        let empty_cosig_certs = BTreeMap::new();
        let verified = super::verify::verify_pre_cosign_manifest(
            &signed,
            expected_repository,
            &local_keys,
            signer_cert,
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
}
