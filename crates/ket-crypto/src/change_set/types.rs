//! Normative `ket-change-set-v1` wire data structures (`docs/change-sets/spec-v1.md` §5, §7, §8, §10).

use super::canonical::{decode_sha512_hex, domain_jcs_payload, validate_lower_hex, validate_patch_id};
use super::{
    ChangeSetError, ChangeSetErrorCode, DOMAIN_CANDIDATE_BINDING_V1, PROTOCOL_VERSION,
    WORKSPACE_ID_PREFIX,
};
use crate::fast_sha512;
use ket_core::{
    ActorId, Assumption, CausalPatch, FrontierId, GraphOp, NodeId, PatchId, Principal, Witness,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Repository identity bound into `ChangeSetHeader` (`spec-v1.md` §5.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RepositoryBinding {
    pub genesis_merkle_root_sha512: String,
    pub workspace_id: String,
}

impl RepositoryBinding {
    /// Construct a valid repository binding from a 128-char lowercase hex SHA-512 genesis root.
    pub fn from_genesis_root(
        genesis_merkle_root_sha512: impl Into<String>,
    ) -> Result<Self, ChangeSetError> {
        let genesis = genesis_merkle_root_sha512.into();
        validate_lower_hex(
            &genesis,
            128,
            ChangeSetErrorCode::RepositoryMismatch,
            "genesisMerkleRootSha512",
        )?;
        let workspace_id = format!("{WORKSPACE_ID_PREFIX}{genesis}");
        Ok(Self {
            genesis_merkle_root_sha512: genesis,
            workspace_id,
        })
    }

    /// Validate internal consistency (`workspaceId == "ket-ws-v1:" + genesisMerkleRootSha512`).
    pub fn validate(&self) -> Result<(), ChangeSetError> {
        let _ = decode_sha512_hex(
            &self.genesis_merkle_root_sha512,
            ChangeSetErrorCode::RepositoryMismatch,
        )?;
        let expected = format!("{WORKSPACE_ID_PREFIX}{}", self.genesis_merkle_root_sha512);
        if self.workspace_id != expected {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::RepositoryMismatch,
                "workspaceId must equal 'ket-ws-v1:' + genesisMerkleRootSha512",
            ));
        }
        Ok(())
    }
}

/// Authorization context bound into `ChangeSetHeader` (`spec-v1.md` §5.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthorizationContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_digest_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_context_digest_sha512: Option<String>,
    pub solve_mode: String,
    pub target_track: String,
}

impl AuthorizationContext {
    /// Validate `solveMode`, `targetTrack`, and optional certificate/policy digest fields.
    pub fn validate(&self) -> Result<(), ChangeSetError> {
        if !matches!(self.solve_mode.as_str(), "immediate" | "queue") {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                format!(
                    "Invalid solveMode '{}': expected 'immediate' or 'queue'",
                    self.solve_mode
                ),
            ));
        }
        if self.target_track.trim().is_empty() || self.target_track.trim() != self.target_track {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                "targetTrack must be a non-empty trimmed string",
            ));
        }
        match (&self.cert_id, &self.cert_digest_sha256) {
            (None, None) => {}
            (Some(cid), Some(digest)) => {
                if cid.trim().is_empty() || cid.trim() != cid {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::ConstraintViolation,
                        "certId must be non-empty when present",
                    ));
                }
                validate_lower_hex(
                    digest,
                    64,
                    ChangeSetErrorCode::NonCanonicalEncoding,
                    "certDigestSha256",
                )?;
            }
            _ => {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::ConstraintViolation,
                    "certId and certDigestSha256 must either both be present or both be omitted",
                ));
            }
        }
        if let Some(ref policy_digest) = self.policy_context_digest_sha512 {
            validate_lower_hex(
                policy_digest,
                128,
                ChangeSetErrorCode::NonCanonicalEncoding,
                "policyContextDigestSha512",
            )?;
        }
        Ok(())
    }
}

/// Kind of persistent semantic invariant evaluated independently of change-set membership.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistentInvariantKind {
    Witness,
    Contract,
    Schema,
    ApiMigration,
}

/// Named persistent invariant declared on a change set (`spec-v1.md` §5.3 & §6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PersistentInvariant {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub id: String,
    pub kind: PersistentInvariantKind,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_nodes: Vec<NodeId>,
}

/// Normative landing, ordering, grouping, co-sign, and subset constraints (`spec-v1.md` §5.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApplicationConstraints {
    pub landing_mode: String,
    pub order_semantics: String,
    pub persistent_grouping: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub persistent_invariants: Vec<PersistentInvariant>,
    pub pre_publication_verified: bool,
    pub requires_independent_cosign: bool,
    pub subset_application: String,
}

impl ApplicationConstraints {
    /// Construct the normative v1 `atomic_all` constraints with `prePublicationVerified = true`.
    pub fn atomic_default(requires_independent_cosign: bool) -> Self {
        Self {
            landing_mode: "atomic_all".to_owned(),
            order_semantics: "serialization_only_non_causal".to_owned(),
            persistent_grouping: "none".to_owned(),
            persistent_invariants: Vec::new(),
            pre_publication_verified: true,
            requires_independent_cosign,
            subset_application: "requires_explicit_authorization".to_owned(),
        }
    }

    /// Validate all v1 constraint invariants.
    pub fn validate(&self, require_pre_publication_verified: bool) -> Result<(), ChangeSetError> {
        if self.landing_mode != "atomic_all"
            || self.order_semantics != "serialization_only_non_causal"
            || self.persistent_grouping != "none"
            || self.subset_application != "requires_explicit_authorization"
        {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                "Invalid v1 applicationConstraints enum value",
            ));
        }
        if require_pre_publication_verified && !self.pre_publication_verified {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                "Local landing requires applicationConstraints.prePublicationVerified == true",
            ));
        }
        for inv in &self.persistent_invariants {
            if inv.id.trim().is_empty() {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::ConstraintViolation,
                    "PersistentInvariant.id must be non-empty",
                ));
            }
            if inv.target_nodes.iter().any(|n| n.trim().is_empty()) {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::ConstraintViolation,
                    "PersistentInvariant.targetNodes must not contain empty node IDs",
                ));
            }
        }
        Ok(())
    }
}

/// Layer 0 unsigned, non-circular causal patch content of one member (`spec-v1.md` §5.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MemberPatchPayload {
    pub assumes: Vec<Assumption>,
    pub author: ActorId,
    pub base_frontier: FrontierId,
    pub co_signed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_id: Option<String>,
    pub intent: String,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "ket_core::deserialize_metadata"
    )]
    pub metadata: BTreeMap<String, String>,
    pub mutates: Vec<GraphOp>,
    pub parents: Vec<PatchId>,
    pub patch_id: PatchId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<Principal>,
    pub protocol_version: u32,
    pub read_deps: Vec<NodeId>,
    pub removed_witnesses: Vec<String>,
    pub witnesses: Vec<Witness>,
}

impl MemberPatchPayload {
    /// Convert a Ket [`CausalPatch`] into a canonical Layer 0 `MemberPatchPayload`,
    /// preserving per-patch ID, dependencies, assumptions, witnesses, principal, and metadata.
    pub fn from_causal_patch(patch: &CausalPatch) -> Result<Self, ChangeSetError> {
        let member = Self {
            assumes: patch.assumes.clone(),
            author: patch.author.clone(),
            base_frontier: patch.base_frontier.clone(),
            co_signed: patch.co_signed,
            goal_id: patch.goal_id.clone(),
            intent: patch.intent.clone(),
            metadata: patch.metadata.clone(),
            mutates: patch.mutates.clone(),
            parents: patch.parents.clone(),
            patch_id: patch.id.clone(),
            principal: patch.principal.clone(),
            protocol_version: PROTOCOL_VERSION,
            read_deps: patch.read_deps.clone(),
            removed_witnesses: patch.removed_witnesses.clone(),
            witnesses: patch.witnesses.clone(),
        };
        member.validate_structure()?;
        Ok(member)
    }

    /// Reconstruct an unsigned [`CausalPatch`] preserving every causal and semantic field.
    pub fn to_causal_patch(&self) -> CausalPatch {
        CausalPatch {
            id: self.patch_id.clone(),
            author: self.author.clone(),
            intent: self.intent.clone(),
            goal_id: self.goal_id.clone(),
            base_frontier: self.base_frontier.clone(),
            parents: self.parents.clone(),
            assumes: self.assumes.clone(),
            mutates: self.mutates.clone(),
            witnesses: self.witnesses.clone(),
            principal: self.principal.clone(),
            signature: None,
            read_deps: self.read_deps.clone(),
            removed_witnesses: self.removed_witnesses.clone(),
            co_signed: self.co_signed,
            authorization: None,
            metadata: self.metadata.clone(),
        }
    }

    /// Validate self-contained Layer 0 invariants on this member payload.
    pub fn validate_structure(&self) -> Result<(), ChangeSetError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::UnsupportedProtocolVersion,
                format!("Unsupported member protocolVersion {}", self.protocol_version),
            ));
        }
        validate_patch_id(&self.patch_id)?;
        if self.author.trim().is_empty() {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::MissingOrInvalidSignature,
                "Member author must be non-empty",
            ));
        }
        if self.base_frontier.trim().is_empty() {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::MemberBaseFrontierMismatch,
                "Member baseFrontier must be non-empty",
            ));
        }
        if self.intent.trim().is_empty() {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::NonCanonicalEncoding,
                "Member intent must be non-empty",
            ));
        }
        if let Some(ref goal) = self.goal_id {
            if goal.trim().is_empty() {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::NonCanonicalEncoding,
                    "Member goalId must be non-empty when present",
                ));
            }
        }
        if let Some(ref principal) = self.principal {
            if principal.actor_id != self.author {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::PrincipalMismatch,
                    format!(
                        "Member '{}' principal.actorId '{}' != author '{}'",
                        self.patch_id, principal.actor_id, self.author
                    ),
                ));
            }
        }
        ket_core::validate_metadata(&self.metadata).map_err(|e| {
            ChangeSetError::new(ChangeSetErrorCode::NonCanonicalEncoding, e)
        })?;
        let mut seen_parents = std::collections::BTreeSet::new();
        for parent in &self.parents {
            if parent == &self.patch_id {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::NonTopologicalIntraParent,
                    format!("Member '{}' references itself as a parent", self.patch_id),
                ));
            }
            if !seen_parents.insert(parent.as_str()) {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::NonCanonicalEncoding,
                    format!(
                        "Member '{}' contains duplicate parent '{parent}'",
                        self.patch_id
                    ),
                ));
            }
        }
        Ok(())
    }
}

/// Layer 2 canonical header signed by the change-set author (`spec-v1.md` §5.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangeSetHeader {
    pub application_constraints: ApplicationConstraints,
    pub author: ActorId,
    pub authorization_context: AuthorizationContext,
    pub base_frontier: FrontierId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_id: Option<String>,
    pub intent: String,
    pub member_count: u32,
    pub members_root_sha512: String,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "ket_core::deserialize_metadata"
    )]
    pub metadata: BTreeMap<String, String>,
    pub parents: Vec<PatchId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<Principal>,
    pub protocol_version: u32,
    pub repository: RepositoryBinding,
}

/// Mandatory FIPS 204 `ML-DSA-87` signature block (`spec-v1.md` §5.4 & §10.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignatureBlock {
    pub algorithm: String,
    pub ml_dsa_context: String,
    pub signature_b64: String,
    pub signer_public_key_sha512: String,
}

/// Canonical payload signed by an independent co-signer (`spec-v1.md` §7.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangeSetCosignPayload {
    pub approved_capabilities: Vec<String>,
    pub base_frontier: FrontierId,
    pub change_set_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cosigner_cert_digest_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cosigner_cert_id: Option<String>,
    pub cosigner_id: ActorId,
    pub member_count: u32,
    pub members_root_sha512: String,
    pub protocol_version: u32,
    pub repository_workspace_id: String,
    pub solve_mode: String,
    pub target_track: String,
}

/// Independent `ML-DSA-87` co-signature attached to [`ChangeSetEnvelope`] (`spec-v1.md` §7.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangeSetCosignature {
    pub algorithm: String,
    pub cosigner_public_key_sha512: String,
    pub ml_dsa_context: String,
    pub payload: ChangeSetCosignPayload,
    pub signature_b64: String,
}

/// Layer 3 & 4 immutable signed change-set envelope (`spec-v1.md` §5.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangeSetEnvelope {
    pub author_signature: SignatureBlock,
    pub change_set_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cosignatures: Vec<ChangeSetCosignature>,
    pub header: ChangeSetHeader,
    pub protocol_version: u32,
}

/// Sibling position inside an RFC 9162 Merkle inclusion proof (`spec-v1.md` §5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MerkleSide {
    Left,
    Right,
}

/// Single step in a [`MemberInclusionProof`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MerkleSibling {
    pub hash_sha512: String,
    pub side: MerkleSide,
}

/// On-demand `O(log N)` RFC 9162 Merkle inclusion proof authenticating one member (`spec-v1.md` §5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MemberInclusionProof {
    pub index: u32,
    pub patch_digest_sha512: String,
    pub patch_id: PatchId,
    pub siblings: Vec<MerkleSibling>,
}

/// Retained or partially synced member paired with its Merkle inclusion proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RetainedMember {
    pub inclusion_proof: MemberInclusionProof,
    pub index: u32,
    pub member: MemberPatchPayload,
}

/// Leaf-hash tombstone replacing an excised or crypto-shredded confidential sibling (`spec-v1.md` §8.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExcisedLeafTombstone {
    pub index: u32,
    pub leaf_hash_sha512: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shredded_scope_id: Option<String>,
}

/// Single selected member reference inside a [`ProposalSelection`] (`spec-v1.md` §7.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProposalSelectionMember {
    pub change_set_id: String,
    pub member_index: u32,
    pub patch_digest_sha512: String,
    pub patch_id: PatchId,
}

/// Ordered proposal selection hashed under `ket-proposal-selection-v1:` (`spec-v1.md` §7.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProposalSelection {
    pub members: Vec<ProposalSelectionMember>,
    pub protocol_version: u32,
}

/// Canonical payload signed by an independent proposal reviewer (`spec-v1.md` §7.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProposalApprovalV3Payload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_cert_digest_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_cert_id: Option<String>,
    pub approver_id: ActorId,
    pub base_frontier: FrontierId,
    pub genesis_merkle_root_sha512: String,
    pub nonce: String,
    pub protocol_version: u32,
    pub revision: u64,
    pub selection_digest_sha512: String,
    pub slug: String,
    pub target_track: String,
    pub timestamp: u64,
    pub workspace_id: String,
}

/// Signed independent proposal approval (`ket-proposal-approve-v3:`, `spec-v1.md` §7.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProposalApprovalV3 {
    pub algorithm: String,
    pub approver_public_key_sha512: String,
    pub ml_dsa_context: String,
    pub payload: ProposalApprovalV3Payload,
    pub signature_b64: String,
}

/// Canonical payload activating v2 change-set writes with monotonic downgrade ratchet (`spec-v1.md` §10.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FormatActivationPayload {
    pub activation_log_index: u64,
    pub authorized_by: ActorId,
    pub min_write_protocol_version: u32,
    pub prev_tip_hash_sha512: String,
    pub protocol_version: u32,
    pub repository_workspace_id: String,
    pub timestamp: u64,
}

/// Signed repository format-activation record (`ket-format-activation-v1:`, `spec-v1.md` §10.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FormatActivationRecord {
    pub payload: FormatActivationPayload,
    pub signature: SignatureBlock,
}

/// Canonical body hashed by `ket-log-entry-v2:` for `#390` audit log chaining (`spec-v1.md` §8.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LogEntryV2Body {
    pub envelope: ChangeSetEnvelope,
    pub index: usize,
    pub members: Vec<MemberPatchPayload>,
}

/// Persisted v2 audit log record handed off to `#390` (`schemaVersion: 2` disk framing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LogEntryV2 {
    pub schema_version: u32,
    pub index: usize,
    pub prev_hash: String,
    pub entry_hash: String,
    pub envelope: ChangeSetEnvelope,
    pub members: Vec<MemberPatchPayload>,
}

/// Complete client-signed change set ready for full manifest verification and `#390` persistence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedChangeSet {
    pub envelope: ChangeSetEnvelope,
    pub members: Vec<MemberPatchPayload>,
}

/// On-demand authorized partial read bundle carrying the unmodified envelope and proofs only for
/// members the requesting principal is permitted to read (`spec-v1.md` §8.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthorizedPartialReadBundle {
    pub envelope: ChangeSetEnvelope,
    pub retained_members: Vec<RetainedMember>,
    pub total_member_count: u32,
    pub omitted_member_count: u32,
}

/// Content-addressed candidate binding tying verification and submission to identical contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CandidateContentBinding {
    pub author: ActorId,
    pub base_frontier: FrontierId,
    pub candidate_digest_sha512: String,
    pub member_count: u32,
    pub member_patch_digests_sha512: Vec<String>,
    pub members_root_sha512: String,
    pub target_track: String,
    pub workspace_id: String,
}

impl CandidateContentBinding {
    /// Compute the deterministic binding digest for verified candidate contents.
    pub fn compute(
        workspace_id: impl Into<String>,
        base_frontier: impl Into<String>,
        target_track: impl Into<String>,
        author: impl Into<String>,
        members_root_sha512: impl Into<String>,
        member_patch_digests_sha512: Vec<String>,
    ) -> Result<Self, ChangeSetError> {
        let workspace_id = workspace_id.into();
        let base_frontier = base_frontier.into();
        let target_track = target_track.into();
        let author = author.into();
        let members_root_sha512 = members_root_sha512.into();
        let member_count = u32::try_from(member_patch_digests_sha512.len()).map_err(|_| {
            ChangeSetError::new(
                ChangeSetErrorCode::MemberCountExceeded,
                "Candidate member count overflow",
            )
        })?;
        let preimage = serde_json::json!({
            "author": &author,
            "baseFrontier": &base_frontier,
            "memberCount": member_count,
            "memberPatchDigestsSha512": &member_patch_digests_sha512,
            "membersRootSha512": &members_root_sha512,
            "targetTrack": &target_track,
            "workspaceId": &workspace_id,
        });
        let payload = domain_jcs_payload(DOMAIN_CANDIDATE_BINDING_V1, &preimage)?;
        let candidate_digest_sha512 = hex::encode(fast_sha512(&payload));
        Ok(Self {
            author,
            base_frontier,
            candidate_digest_sha512,
            member_count,
            member_patch_digests_sha512,
            members_root_sha512,
            target_track,
            workspace_id,
        })
    }

    /// Recompute `candidateDigestSha512` and verify self-consistency.
    pub fn verify_self(&self) -> Result<(), ChangeSetError> {
        let expected = Self::compute(
            self.workspace_id.clone(),
            self.base_frontier.clone(),
            self.target_track.clone(),
            self.author.clone(),
            self.members_root_sha512.clone(),
            self.member_patch_digests_sha512.clone(),
        )?;
        if expected != *self {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::CandidateBindingMismatch,
                "Candidate content binding digest does not match its fields",
            ));
        }
        Ok(())
    }
}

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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreparedChangeSetCandidate {
    pub repository: RepositoryBinding,
    pub base_frontier: FrontierId,
    pub parents: Vec<PatchId>,
    pub intent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_id: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
    pub authorization_context: AuthorizationContext,
    pub application_constraints: ApplicationConstraints,
    pub members: Vec<MemberPatchPayload>,
    pub candidate_binding: CandidateContentBinding,
}
