//! Mandatory signed change sets (`ket-change-set-v1`) and RFC 9162 Merkle inclusion proofs.
//!
//! Implements the reviewed `ket-change-set-v1` protocol (`docs/change-sets/spec-v1.md`) using
//! Ket's existing FIPS 204 `ML-DSA-87` (`fips204::ml_dsa_87`, context `ket-cnsa-2.0`) and
//! FIPS 180-4 `SHA-512` / `SHA-256` primitives with zero new cryptographic algorithms.
//!
//! Production change-set writes remain strictly gated ([`ChangeSetWriteGate`]) until
//! persistence (`#390`), unified landing (`#391`), selective revert (`#392`), surgical excision
//! (`#393`), proposals (`#394`), partial sync (`#395`), and rollout gates pass.

pub mod audit_log;
pub mod canonical;
pub mod merkle;
pub mod sign;
pub mod types;
pub mod verify;

use serde::{Deserialize, Serialize};
use std::fmt;

pub use audit_log::{
    encode_audit_log_object, inspect_audit_log_schema_version, mixed_log_tip_hash,
    parse_audit_log_jsonl_slice, parse_audit_log_line, parse_audit_log_object,
    read_audit_log_jsonl_locked, sign_mixed_log_tip, verify_mixed_audit_log_integrity,
    verify_mixed_log_tip, AuditLogEntry, ShreddedLogEntryV2, AUDIT_LOG_SCHEMA_VERSION_V2,
};

pub use canonical::{
    decode_canonical_b64, decode_sha512_hex, domain_jcs_payload, is_lower_hex, jcs_encode,
    jcs_encode_value, parse_canonical_json, parse_canonical_struct, public_key_sha512_hex,
    validate_lower_hex, validate_patch_id,
};
pub use merkle::{
    expected_proof_sides, generate_inclusion_proof, generate_inclusion_proof_from_leaves,
    generate_inclusion_proof_with_tombstones, member_patch_digest, member_patch_digest_hex,
    merkle_leaf_hash, merkle_node_hash, merkle_root, reconstruct_root_with_tombstones,
    verify_inclusion_proof,
};
pub use sign::{
    author_signing_payload, build_change_set_header, cosign_change_set, cosign_signing_payload,
    derive_change_set_id, format_activation_signing_payload, log_entry_v2_hash,
    proposal_approval_v3_signing_payload, proposal_selection_digest, sign_change_set,
    sign_format_activation, sign_proposal_approval_v3, ChangeSetBuildParams,
};
pub use types::{
    ApplicationConstraints, AuthorizationContext, AuthorizedPartialReadBundle,
    CandidateContentBinding, ChangeSetCosignPayload, ChangeSetCosignature, ChangeSetEnvelope,
    ChangeSetHeader, ExcisedLeafTombstone, FormatActivationPayload, FormatActivationRecord,
    IntendedMemberOperation, LogEntryV2, LogEntryV2Body, MemberInclusionProof, MemberPatchPayload,
    MerkleSibling, MerkleSide, PersistentInvariant, PersistentInvariantKind,
    PreparedChangeSetCandidate, ProposalApprovalV3, ProposalApprovalV3Payload, ProposalSelection,
    ProposalSelectionMember, RepositoryBinding, RetainedMember, SignatureBlock, SignedChangeSet,
};
pub use verify::{
    generate_authorized_partial_read, verify_atomic_change_set_crypto,
    verify_change_set_for_landing, verify_downgrade_guard, verify_envelope_crypto,
    verify_format_activation_record, verify_partial_change_set, verify_pre_cosign_manifest,
    verify_proposal_approval_v3,
    BoundedChangeSetVerificationCache, ChangeSetReplayGuard, ChangeSetVerificationCacheStats,
    LiveAuthorityContext, MemberReadScope, MemberVerificationContext, PartialAuthorizationKind,
    PartialVerificationAuthorization, ReplayPolicy, VerificationOptions, VerifiedChangeSet,
    VerifiedEnvelope, VerifiedPartialChangeSet, VerifiedRetainedMember,
    DEFAULT_REPLAY_NONCE_CAPACITY, DEFAULT_REPLAY_SKEW_SECS, DEFAULT_VERIFICATION_CACHE_ENTRIES,
};

/// Normative protocol identifier for `ket-change-set-v1`.
pub const PROTOCOL_ID: &str = "ket-change-set-v1";

/// Normative protocol version for change-set envelopes, headers, members, and selections.
pub const PROTOCOL_VERSION: u32 = 1;

/// Normative protocol version for `ket-proposal-approve-v3:` payloads.
pub const PROPOSAL_APPROVAL_V3_VERSION: u32 = 3;

/// Normative minimum write protocol version after signed format activation.
pub const MIN_WRITE_PROTOCOL_VERSION_V2: u32 = 2;

/// Maximum number of member patches permitted in one `ket-change-set-v1` envelope.
pub const MAX_CHANGE_SET_MEMBERS: usize = 1024;

/// Mandatory FIPS 204 signature algorithm identifier.
pub const ML_DSA_ALGORITHM: &str = "ML-DSA-87";

/// Mandatory FIPS 204 ML-DSA-87 signature context string.
pub const ML_DSA_CONTEXT: &str = "ket-cnsa-2.0";

/// Prefix for non-circular change-set identifiers (`cs1_<128-hex>`).
pub const CHANGE_SET_ID_PREFIX: &str = "cs1_";

/// Prefix for workspace identifiers (`ket-ws-v1:<128-hex>`).
pub const WORKSPACE_ID_PREFIX: &str = "ket-ws-v1:";

/// Domain tag for Layer 0 member patch digests (`SHA-512`).
pub const DOMAIN_CS_PATCH_V1: &[u8] = b"ket-cs-patch-v1:";

/// Domain tag for Layer 1 Merkle leaf hashes (`SHA-512`).
pub const DOMAIN_CS_LEAF_V1: &[u8] = b"ket-cs-leaf-v1:";

/// Domain tag for Layer 1 Merkle internal node hashes (`SHA-512`).
pub const DOMAIN_CS_NODE_V1: &[u8] = b"ket-cs-node-v1:";

/// Domain tag for Layer 3a `changeSetId` derivation (`SHA-512`).
pub const DOMAIN_CHANGE_SET_ID_V1: &[u8] = b"ket-change-set-id-v1:";

/// Domain tag for Layer 3b author `ML-DSA-87` signature over `ChangeSetHeader`.
pub const DOMAIN_CHANGE_SET_V1: &[u8] = b"ket-change-set-v1:";

/// Domain tag for Layer 4 independent co-signer `ML-DSA-87` signature.
pub const DOMAIN_CHANGE_SET_COSIGN_V1: &[u8] = b"ket-change-set-cosign-v1:";

/// Domain tag for ordered proposal selection digests (`SHA-512`).
pub const DOMAIN_PROPOSAL_SELECTION_V1: &[u8] = b"ket-proposal-selection-v1:";

/// Domain tag for independent `ML-DSA-87` proposal approvals over selections.
pub const DOMAIN_PROPOSAL_APPROVE_V3: &[u8] = b"ket-proposal-approve-v3:";

/// Domain tag for v2 audit log hash-chain entries (`SHA-512`).
pub const DOMAIN_LOG_ENTRY_V2: &[u8] = b"ket-log-entry-v2:";

/// Domain tag for signed repository format-activation records (`ML-DSA-87`).
pub const DOMAIN_FORMAT_ACTIVATION_V1: &[u8] = b"ket-format-activation-v1:";

/// Domain tag for v2 remote sync HEAD signatures (`ML-DSA-87`).
pub const DOMAIN_SYNC_V2: &[u8] = b"ket-sync-v2:";

/// Domain tag for candidate content binding digests (`SHA-512`).
pub const DOMAIN_CANDIDATE_BINDING_V1: &[u8] = b"ket-cs-candidate-binding-v1:";

/// Canonical allowed `approvedCapabilities` tokens in `ChangeSetCosignPayload`.
pub const ALLOWED_COSIGN_CAPABILITIES: &[&str] = &[
    "actor_approval",
    "effects",
    "protected_witnesses",
    "track_landing",
];

/// Default production write gate state: strictly disabled until rollout gates pass.
pub const DEFAULT_CHANGE_SET_WRITES_ENABLED: bool = false;

/// Explicit rollout gate controlling whether `ket-change-set-v1` production writes are enabled.
///
/// Defaults to disabled (`false`) so all repositories continue writing `ket-patch-v1:` until
/// persistence (`#390`), sync, recovery, and rollout checklist gates are satisfied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChangeSetWriteGate {
    writes_enabled: bool,
}

impl ChangeSetWriteGate {
    /// Construct the default fail-closed write gate with production writes disabled.
    pub const fn disabled() -> Self {
        Self {
            writes_enabled: DEFAULT_CHANGE_SET_WRITES_ENABLED,
        }
    }

    /// Construct an explicitly gated configuration (only for future rollout activation or tests).
    pub const fn with_writes_enabled(writes_enabled: bool) -> Self {
        Self { writes_enabled }
    }

    /// Return `true` only when `ket-change-set-v1` production writes have been explicitly enabled.
    pub const fn is_enabled(self) -> bool {
        self.writes_enabled
    }

    /// Fail closed with [`ChangeSetErrorCode::WriteGated`] while production writes remain gated.
    pub fn require_writes_enabled(self) -> Result<(), ChangeSetError> {
        if self.writes_enabled {
            Ok(())
        } else {
            Err(ChangeSetError::new(
                ChangeSetErrorCode::WriteGated,
                "ket-change-set-v1 production writes are gated until persistence (#390), sync, and rollout gates complete",
            ))
        }
    }
}

/// Deterministic error code registry aligned with `docs/change-sets/spec-v1.md` §11.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ChangeSetErrorCode {
    UnsupportedProtocolVersion,
    NonCanonicalEncoding,
    EmptyChangeSet,
    MemberCountExceeded,
    AtomicLandingIncomplete,
    CrossAuthorMember,
    PrincipalMismatch,
    MemberBaseFrontierMismatch,
    DuplicatePatchId,
    NonTopologicalIntraParent,
    PatchDigestMismatch,
    MembersRootMismatch,
    InvalidMerkleProof,
    ChangeSetIdMismatch,
    RepositoryMismatch,
    ConstraintViolation,
    MissingOrInvalidSignature,
    InvalidAuthorSignature,
    SelfCosignForbidden,
    CosignerKeyAliasForbidden,
    InvalidCosignature,
    InvalidProposalApproval,
    ProtocolDowngradeForbidden,
    PolicyViolation,
    CredentialRejected,
    ReplayRejected,
    CandidateBindingMismatch,
    UnauthorizedPartialRead,
    WriteGated,
}

impl ChangeSetErrorCode {
    /// Return the canonical machine-readable error code string from `spec-v1.md` §11.
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::UnsupportedProtocolVersion => "UNSUPPORTED_PROTOCOL_VERSION",
            Self::NonCanonicalEncoding => "NON_CANONICAL_ENCODING",
            Self::EmptyChangeSet => "EMPTY_CHANGE_SET",
            Self::MemberCountExceeded => "MEMBER_COUNT_EXCEEDED",
            Self::AtomicLandingIncomplete => "ATOMIC_LANDING_INCOMPLETE",
            Self::CrossAuthorMember => "CROSS_AUTHOR_MEMBER",
            Self::PrincipalMismatch => "PRINCIPAL_MISMATCH",
            Self::MemberBaseFrontierMismatch => "MEMBER_BASE_FRONTIER_MISMATCH",
            Self::DuplicatePatchId => "DUPLICATE_PATCH_ID",
            Self::NonTopologicalIntraParent => "NON_TOPOLOGICAL_INTRA_PARENT",
            Self::PatchDigestMismatch => "PATCH_DIGEST_MISMATCH",
            Self::MembersRootMismatch => "MEMBERS_ROOT_MISMATCH",
            Self::InvalidMerkleProof => "INVALID_MERKLE_PROOF",
            Self::ChangeSetIdMismatch => "CHANGE_SET_ID_MISMATCH",
            Self::RepositoryMismatch => "REPOSITORY_MISMATCH",
            Self::ConstraintViolation => "CONSTRAINT_VIOLATION",
            Self::MissingOrInvalidSignature => "MISSING_OR_INVALID_SIGNATURE",
            Self::InvalidAuthorSignature => "INVALID_AUTHOR_SIGNATURE",
            Self::SelfCosignForbidden => "SELF_COSIGN_FORBIDDEN",
            Self::CosignerKeyAliasForbidden => "COSIGNER_KEY_ALIAS_FORBIDDEN",
            Self::InvalidCosignature => "INVALID_COSIGNATURE",
            Self::InvalidProposalApproval => "INVALID_PROPOSAL_APPROVAL",
            Self::ProtocolDowngradeForbidden => "PROTOCOL_DOWNGRADE_FORBIDDEN",
            Self::PolicyViolation => "POLICY_VIOLATION",
            Self::CredentialRejected => "CREDENTIAL_REJECTED",
            Self::ReplayRejected => "REPLAY_REJECTED",
            Self::CandidateBindingMismatch => "CANDIDATE_BINDING_MISMATCH",
            Self::UnauthorizedPartialRead => "UNAUTHORIZED_PARTIAL_READ",
            Self::WriteGated => "WRITE_GATED",
        }
    }
}

impl fmt::Display for ChangeSetErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_code())
    }
}

/// Structured fail-closed error returned by `ket-change-set-v1` signing and verification APIs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeSetError {
    pub code: ChangeSetErrorCode,
    pub detail: String,
}

impl ChangeSetError {
    /// Construct a typed `ket-change-set-v1` error with canonical code and diagnostic message.
    pub fn new(code: ChangeSetErrorCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }

    /// Return the canonical `spec-v1.md` §11 error code string.
    pub const fn code_str(&self) -> &'static str {
        self.code.as_code()
    }
}

impl fmt::Display for ChangeSetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_code(), self.detail)
    }
}

impl std::error::Error for ChangeSetError {}
