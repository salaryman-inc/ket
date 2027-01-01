//! Full manifest verification, authorized partial verification, live authority checks,
//! per-member capability policy enforcement, replay protection, and bounded verification caching.
//!
//! Security invariants:
//! - Single-patch (`N = 1`) and multi-patch (`N > 1`) change sets use the exact same verification path.
//! - The bounded verification cache stores ONLY immutable cryptographic signature-verification facts
//!   and NEVER bypasses live revocation, CRL freshness, certificate validity, capability policies,
//!   member Merkle-root recomputation, candidate content binding, or replay protection.
//! - Membership in a change set NEVER authorizes applying a strict subset without an explicit
//!   authorization record (`ProposalApprovalV3` or `ExcisionRetention`).

use super::canonical::{
    decode_canonical_b64, jcs_encode, public_key_sha512_hex, validate_lower_hex,
};
use super::merkle::{
    generate_inclusion_proof_from_leaves, member_patch_digest, merkle_leaf_hash, merkle_root,
    reconstruct_root_with_tombstones, verify_inclusion_proof,
};
use super::sign::{
    author_signing_payload, cosign_signing_payload, derive_change_set_id,
    format_activation_signing_payload, proposal_approval_v3_signing_payload,
    proposal_selection_digest,
};
use super::types::{
    AuthorizedPartialReadBundle, CandidateContentBinding, ChangeSetEnvelope, ExcisedLeafTombstone,
    FormatActivationRecord, ProposalApprovalV3, ProposalSelection, RepositoryBinding,
    RetainedMember, SignedChangeSet,
};
use super::{
    ChangeSetError, ChangeSetErrorCode, ALLOWED_COSIGN_CAPABILITIES, MAX_CHANGE_SET_MEMBERS,
    MIN_WRITE_PROTOCOL_VERSION_V2, ML_DSA_ALGORITHM, ML_DSA_CONTEXT, PROPOSAL_APPROVAL_V3_VERSION,
    PROTOCOL_VERSION,
};
use crate::{
    allows_pattern, authorize_cosigner_with_context, authorize_patch_with_context,
    cert_digest_sha256, fast_sha512, first_protected_witness_violation,
    intersect_capability_policies, intersect_patterns, verify_cert_chain_with_crl,
    verify_signed_cert_with_crl, ActorKeyPair, AuthDecision, CapabilityPolicy, CertDecision,
    KeyRegistry, ShortLivedCert, SignedCrl,
};
use fips204::ml_dsa_87;
use ket_core::{ActorId, CausalPatch, EdgeKind, PatchId};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex};

/// Default maximum cached verified envelope crypto entries.
pub const DEFAULT_VERIFICATION_CACHE_ENTRIES: usize = 256;

/// Default maximum tracked replay nonces in [`ChangeSetReplayGuard`].
pub const DEFAULT_REPLAY_NONCE_CAPACITY: usize = 8192;

/// Default maximum clock skew / replay window in seconds for timestamped nonces.
pub const DEFAULT_REPLAY_SKEW_SECS: u64 = 300;

/// Snapshot of [`BoundedChangeSetVerificationCache`] metrics.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChangeSetVerificationCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub invalidations: u64,
    pub entry_count: usize,
    pub max_entries: usize,
}

#[derive(Debug, Clone)]
struct CachedCryptoEntry {
    actors: BTreeSet<ActorId>,
    last_used: u64,
}

#[derive(Debug)]
struct VerificationCacheInner {
    max_entries: usize,
    tick: u64,
    entries: BTreeMap<[u8; 64], CachedCryptoEntry>,
    hits: u64,
    misses: u64,
    evictions: u64,
    invalidations: u64,
}

impl Default for VerificationCacheInner {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_VERIFICATION_CACHE_ENTRIES,
            tick: 0,
            entries: BTreeMap::new(),
            hits: 0,
            misses: 0,
            evictions: 0,
            invalidations: 0,
        }
    }
}

/// Bounded verification cache storing ONLY immutable ML-DSA-87 cryptographic signature checks.
///
/// Revocation, CRL freshness, certificate validity, capability policies, member Merkle-root
/// integrity, candidate bindings, and replay protection are ALWAYS evaluated live on every call.
#[derive(Debug, Clone, Default)]
pub struct BoundedChangeSetVerificationCache(Arc<Mutex<VerificationCacheInner>>);

impl BoundedChangeSetVerificationCache {
    /// Construct a bounded cache holding at most `max_entries` verified cryptographic tuples.
    pub fn new(max_entries: usize) -> Self {
        let inner = VerificationCacheInner {
            max_entries: max_entries.max(1),
            ..VerificationCacheInner::default()
        };
        Self(Arc::new(Mutex::new(inner)))
    }

    /// Update the maximum entry bound, evicting least-recently-used entries immediately if needed.
    pub fn set_max_entries(&self, max_entries: usize) {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.max_entries = max_entries.max(1);
        evict_to_bound(&mut guard);
    }

    /// Clear all cached verification entries.
    pub fn invalidate_all(&self) {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.entries.is_empty() {
            guard.entries.clear();
            guard.invalidations = guard.invalidations.saturating_add(1);
        }
    }

    /// Evict all cached entries involving `actor_id` as author or co-signer.
    pub fn invalidate_actor(&self, actor_id: &str) {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = guard.entries.len();
        guard
            .entries
            .retain(|_, entry| !entry.actors.contains(actor_id));
        let removed = before.saturating_sub(guard.entries.len());
        if removed > 0 {
            guard.invalidations = guard.invalidations.saturating_add(removed as u64);
        }
    }

    /// Return current hit/miss/eviction/invalidation counters.
    pub fn stats(&self) -> ChangeSetVerificationCacheStats {
        let guard = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ChangeSetVerificationCacheStats {
            hits: guard.hits,
            misses: guard.misses,
            evictions: guard.evictions,
            invalidations: guard.invalidations,
            entry_count: guard.entries.len(),
            max_entries: guard.max_entries,
        }
    }

    fn lookup(&self, key: &[u8; 64]) -> bool {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.tick = guard.tick.saturating_add(1);
        let tick = guard.tick;
        if let Some(entry) = guard.entries.get_mut(key) {
            entry.last_used = tick;
            guard.hits = guard.hits.saturating_add(1);
            true
        } else {
            guard.misses = guard.misses.saturating_add(1);
            false
        }
    }

    fn insert(&self, key: [u8; 64], actors: BTreeSet<ActorId>) {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.tick = guard.tick.saturating_add(1);
        let tick = guard.tick;
        if !guard.entries.contains_key(&key) {
            while guard.entries.len() >= guard.max_entries {
                if let Some(oldest) = guard
                    .entries
                    .iter()
                    .min_by_key(|(_, e)| e.last_used)
                    .map(|(k, _)| *k)
                {
                    guard.entries.remove(&oldest);
                    guard.evictions = guard.evictions.saturating_add(1);
                } else {
                    break;
                }
            }
        }
        guard.entries.insert(
            key,
            CachedCryptoEntry {
                actors,
                last_used: tick,
            },
        );
    }
}

fn evict_to_bound(guard: &mut VerificationCacheInner) {
    while guard.entries.len() > guard.max_entries {
        if let Some(oldest) = guard
            .entries
            .iter()
            .min_by_key(|(_, e)| e.last_used)
            .map(|(k, _)| *k)
        {
            guard.entries.remove(&oldest);
            guard.evictions = guard.evictions.saturating_add(1);
        } else {
            break;
        }
    }
}

fn compute_envelope_crypto_cache_key(
    envelope: &ChangeSetEnvelope,
    canonical_header_bytes: &[u8],
    author_pk_b64: &str,
    cosigner_pks: &[(&str, &str)],
) -> [u8; 64] {
    let mut buf = Vec::with_capacity(canonical_header_bytes.len() + 512);
    buf.extend_from_slice(b"ket-cs-verify-cache-v1:");
    buf.extend_from_slice(envelope.change_set_id.as_bytes());
    buf.push(0);
    buf.extend_from_slice(canonical_header_bytes);
    buf.push(0);
    buf.extend_from_slice(author_pk_b64.as_bytes());
    buf.push(0);
    buf.extend_from_slice(envelope.author_signature.signature_b64.as_bytes());
    buf.push(0);
    for (cosig, (cid, cpk)) in envelope.cosignatures.iter().zip(cosigner_pks.iter()) {
        buf.extend_from_slice(cid.as_bytes());
        buf.push(0);
        buf.extend_from_slice(cpk.as_bytes());
        buf.push(0);
        buf.extend_from_slice(cosig.signature_b64.as_bytes());
        buf.push(0);
        if let Ok(payload_bytes) = jcs_encode(&cosig.payload) {
            buf.extend_from_slice(&payload_bytes);
        }
        buf.push(0);
    }
    fast_sha512(&buf)
}

/// Replay-handling policy when an identical `changeSetId` or `(actorId, operationId)` reappears.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReplayPolicy {
    /// Reject any previously committed `changeSetId` or reused `operationId`.
    #[default]
    RejectDuplicate,
    /// Permit idempotent verification if the exact same `(actorId, operationId)` maps to the exact
    /// same `changeSetId`, while still rejecting conflicting payloads or colliding `patchId`s.
    AllowIdempotentSameChangeSet,
}

#[derive(Debug, Default)]
struct ReplayGuardState {
    committed_change_set_ids: BTreeSet<String>,
    committed_patch_ids: BTreeSet<PatchId>,
    operation_map: BTreeMap<(ActorId, String), String>,
    operation_order: VecDeque<(ActorId, String)>,
    nonces: HashMap<String, u64>,
    nonce_order: VecDeque<(String, u64)>,
}

/// Bounded anti-replay guard tracking committed change-set IDs, committed patch IDs,
/// idempotent `(actorId, ket.operationId)` bindings, and single-use approval nonces.
#[derive(Debug)]
pub struct ChangeSetReplayGuard {
    max_operation_entries: usize,
    max_nonce_entries: usize,
    skew_secs: u64,
    state: Mutex<ReplayGuardState>,
}

impl Default for ChangeSetReplayGuard {
    fn default() -> Self {
        Self::new(
            DEFAULT_REPLAY_NONCE_CAPACITY,
            DEFAULT_REPLAY_NONCE_CAPACITY,
            DEFAULT_REPLAY_SKEW_SECS,
        )
    }
}

impl ChangeSetReplayGuard {
    /// Construct a replay guard with explicit capacity bounds and clock-skew window.
    pub fn new(max_operation_entries: usize, max_nonce_entries: usize, skew_secs: u64) -> Self {
        Self {
            max_operation_entries: max_operation_entries.max(16),
            max_nonce_entries: max_nonce_entries.max(16),
            skew_secs: skew_secs.max(1),
            state: Mutex::new(ReplayGuardState::default()),
        }
    }

    /// Seed already-committed patch IDs (for example from existing audit history).
    pub fn seed_committed_patch_ids(&self, patch_ids: impl IntoIterator<Item = PatchId>) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.committed_patch_ids.extend(patch_ids);
    }

    /// Seed an already-committed change set and its member patch IDs.
    pub fn record_committed_landing(
        &self,
        change_set_id: &str,
        author: &str,
        operation_id: Option<&str>,
        member_patch_ids: &[PatchId],
    ) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .committed_change_set_ids
            .insert(change_set_id.to_owned());
        for pid in member_patch_ids {
            guard.committed_patch_ids.insert(pid.clone());
        }
        if let Some(op_id) = operation_id {
            let key = (author.to_owned(), op_id.to_owned());
            if !guard.operation_map.contains_key(&key) {
                while guard.operation_map.len() >= self.max_operation_entries {
                    if let Some(oldest) = guard.operation_order.pop_front() {
                        guard.operation_map.remove(&oldest);
                    } else {
                        break;
                    }
                }
                guard.operation_order.push_back(key.clone());
            }
            guard.operation_map.insert(key, change_set_id.to_owned());
        }
    }

    /// Validate that a candidate landing does not replay an already-committed change set,
    /// collide with an existing `patchId`, or conflict with a prior `(actorId, operationId)`.
    pub fn check_landing_replay(
        &self,
        change_set_id: &str,
        author: &str,
        operation_id: Option<&str>,
        member_patch_ids: &[PatchId],
        policy: ReplayPolicy,
    ) -> Result<(), ChangeSetError> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(op_id) = operation_id {
            let key = (author.to_owned(), op_id.to_owned());
            if let Some(existing_cs_id) = guard.operation_map.get(&key) {
                if existing_cs_id != change_set_id {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::ReplayRejected,
                        format!(
                            "operationId '{op_id}' for actor '{author}' already bound to change set '{existing_cs_id}'"
                        ),
                    ));
                }
                if policy == ReplayPolicy::RejectDuplicate {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::ReplayRejected,
                        format!("Replayed operationId '{op_id}' for change set '{change_set_id}'"),
                    ));
                }
                return Ok(());
            }
        }
        if guard.committed_change_set_ids.contains(change_set_id) {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ReplayRejected,
                format!("Change set '{change_set_id}' has already been committed"),
            ));
        }
        for pid in member_patch_ids {
            if guard.committed_patch_ids.contains(pid) {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::DuplicatePatchId,
                    format!("Member patchId '{pid}' collides with already-committed history"),
                ));
            }
        }
        Ok(())
    }

    /// Verify timestamp freshness against `now_unix` and atomically record `(scope, nonce)`.
    pub fn check_and_record_nonce(
        &self,
        scope: &str,
        nonce: &str,
        timestamp_unix: u64,
        now_unix: u64,
    ) -> Result<(), ChangeSetError> {
        if nonce.trim().is_empty()
            || nonce.len() > 128
            || nonce.chars().any(char::is_control)
            || nonce.trim() != nonce
        {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ReplayRejected,
                "Malformed anti-replay nonce",
            ));
        }
        if now_unix.abs_diff(timestamp_unix) > self.skew_secs {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ReplayRejected,
                format!(
                    "Approval timestamp {timestamp_unix} outside replay window (±{}s from {now_unix})",
                    self.skew_secs
                ),
            ));
        }
        let key = format!("{scope}:{nonce}");
        let expiry = now_unix.saturating_add(self.skew_secs.saturating_mul(2));
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while let Some((_, oldest_exp)) = guard.nonce_order.front() {
            if *oldest_exp <= now_unix {
                if let Some((old_key, old_exp)) = guard.nonce_order.pop_front() {
                    if guard.nonces.get(&old_key).copied() == Some(old_exp) {
                        guard.nonces.remove(&old_key);
                    }
                }
            } else {
                break;
            }
        }
        if guard.nonces.get(&key).is_some_and(|exp| *exp > now_unix) {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ReplayRejected,
                format!("Replayed nonce '{nonce}' in scope '{scope}'"),
            ));
        }
        while guard.nonces.len() >= self.max_nonce_entries {
            if let Some((old_key, old_exp)) = guard.nonce_order.pop_front() {
                if guard.nonces.get(&old_key).copied() == Some(old_exp) {
                    guard.nonces.remove(&old_key);
                }
            } else {
                break;
            }
        }
        guard.nonces.insert(key.clone(), expiry);
        guard.nonce_order.push_back((key, expiry));
        Ok(())
    }
}

/// Optional per-member module/witness context used for capability and `CertScope` checks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemberVerificationContext {
    /// Modules touched by this member's `GraphOp`s (checked against `CertScope::allowed_modules`).
    pub touched_modules: Vec<String>,
    /// Additional protected witness / spec file paths touched by this member.
    pub touched_witness_targets: Vec<String>,
}

/// Module and confidentiality scopes attached to a member patch for authorized partial reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemberReadScope {
    /// Modules read/touched by this member (every module must pass `reader_policy.allows_read_module`).
    pub modules: Vec<String>,
    /// Confidentiality/secret scopes referenced by this member (every scope must pass `allows_secret_scope`).
    pub secret_scopes: Vec<String>,
}

/// Live trust, revocation, certificate, and capability policy state evaluated on every verification.
#[derive(Debug, Clone)]
pub struct LiveAuthorityContext<'a> {
    pub keys: &'a KeyRegistry,
    pub policies: &'a BTreeMap<ActorId, CapabilityPolicy>,
    pub trusted_cas: &'a BTreeMap<String, ActorKeyPair>,
    pub revoked_actors: &'a BTreeSet<ActorId>,
    pub revoked_cert_ids: &'a [String],
    pub active_certs: &'a BTreeMap<ActorId, String>,
    pub issued_certs: &'a BTreeMap<String, ShortLivedCert>,
    pub signed_crls: &'a [SignedCrl],
    pub require_approval_actors: &'a BTreeSet<ActorId>,
    pub track_requires_approval: bool,
    pub extra_protected_patterns: &'a [String],
    pub expected_policy_context_digest_sha512: Option<&'a str>,
    pub repo_name: Option<&'a str>,
    pub now_unix: u64,
}

/// Verification constraints bound to the target repository, frontier, track, credentials, and candidate.
#[derive(Debug, Clone)]
pub struct VerificationOptions<'a> {
    pub expected_repository: &'a RepositoryBinding,
    pub expected_target_track: Option<&'a str>,
    pub expected_base_frontier: Option<&'a str>,
    pub require_pre_publication_verified: bool,
    pub author_cert: Option<&'a ShortLivedCert>,
    pub cosigner_certs: &'a BTreeMap<ActorId, ShortLivedCert>,
    pub member_contexts: &'a [MemberVerificationContext],
    pub expected_candidate_binding: Option<&'a CandidateContentBinding>,
    pub replay_policy: ReplayPolicy,
}

impl<'a> VerificationOptions<'a> {
    /// Construct strict default verification options targeting `expected_repository`.
    pub const fn for_repository(
        expected_repository: &'a RepositoryBinding,
        cosigner_certs: &'a BTreeMap<ActorId, ShortLivedCert>,
    ) -> Self {
        Self {
            expected_repository,
            expected_target_track: None,
            expected_base_frontier: None,
            require_pre_publication_verified: true,
            author_cert: None,
            cosigner_certs,
            member_contexts: &[],
            expected_candidate_binding: None,
            replay_policy: ReplayPolicy::RejectDuplicate,
        }
    }
}

/// Result of verifying a [`ChangeSetEnvelope`]'s structure, identity, and `ML-DSA-87` signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEnvelope {
    pub change_set_id: String,
    pub canonical_header_sha512: String,
    pub author_signing_payload_sha512: String,
    pub author_public_key_sha512: String,
    pub verified_cosigners: Vec<ActorId>,
    pub crypto_cache_hit: bool,
}

/// Result of full atomic change-set verification (structure + Merkle manifest + live authority).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedChangeSet {
    pub change_set_id: String,
    pub canonical_header_sha512: String,
    pub author_signing_payload_sha512: String,
    pub members_root_sha512: String,
    pub member_patch_digests_sha512: Vec<String>,
    pub member_leaf_hashes_sha512: Vec<String>,
    pub candidate_binding: CandidateContentBinding,
    pub verified_author: ActorId,
    pub verified_cosigners: Vec<ActorId>,
    pub crypto_cache_hit: bool,
}

/// Explicit authorization basis for partial change-set verification (`spec-v1.md` §6 & §8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartialAuthorizationKind {
    /// Authorized partial read only; NEVER authorizes applying this subset as a landing.
    AuthorizedRead,
    /// Explicitly authorized by an independent `ket-proposal-approve-v3:` signature.
    ProposalSubsetAuthorized,
    /// Verified surviving history after authorized excision / crypto-shredding.
    ExcisionRetentionVerified,
}

/// Verified member returned from partial verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRetainedMember {
    pub index: u32,
    pub patch_id: PatchId,
    pub patch_digest_sha512: String,
}

/// Result of verifying a partial/subset view of a change set against an explicit authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPartialChangeSet {
    pub change_set_id: String,
    pub members_root_sha512: String,
    pub total_member_count: u32,
    pub authorization_kind: PartialAuthorizationKind,
    pub verified_members: Vec<VerifiedRetainedMember>,
    pub crypto_cache_hit: bool,
}

/// Explicit authorization evidence required to verify any strict subset of a change set.
#[derive(Debug)]
pub enum PartialVerificationAuthorization<'a> {
    /// Partial read authorized by `reader_policy` (non-applicable read-only view).
    AuthorizedRead {
        reader_policy: &'a CapabilityPolicy,
        member_scopes: &'a [MemberReadScope],
    },
    /// Strict subset explicitly authorized by an independent `ProposalApprovalV3`.
    ProposalApproval {
        selection: &'a ProposalSelection,
        approval: &'a ProposalApprovalV3,
        expected_slug: &'a str,
        expected_revision: u64,
        expected_target_track: &'a str,
        expected_base_frontier: &'a str,
        authority: Option<&'a LiveAuthorityContext<'a>>,
        replay_guard: Option<&'a ChangeSetReplayGuard>,
    },
    /// Surviving subset paired with leaf tombstones after authorized excision / crypto-shredding.
    ExcisionRetention {
        tombstones: &'a [ExcisedLeafTombstone],
        excised_actor: &'a str,
        excision_authorized_by: &'a str,
        authority: Option<&'a LiveAuthorityContext<'a>>,
    },
}

fn is_actor_revoked_by_crl(signed_crls: &[SignedCrl], actor: &str, now_unix: u64) -> bool {
    signed_crls.iter().any(|crl| {
        crl.entries
            .iter()
            .any(|entry| entry.actor_id.as_deref() == Some(actor) && now_unix >= entry.revoked_at)
    })
}

fn resolve_actor_key_for_envelope<'a>(
    actor_id: &str,
    keys: &'a KeyRegistry,
    cert: Option<&'a ShortLivedCert>,
) -> Result<ActorKeyPair, ChangeSetError> {
    if let Some(c) = cert {
        if c.actor_id != actor_id {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::CredentialRejected,
                format!(
                    "Certificate actor '{}' does not match claimed actor '{actor_id}'",
                    c.actor_id
                ),
            ));
        }
        if let Some(enrolled) = keys.get(actor_id) {
            if enrolled.public_key_b64 != c.subject_public_key_b64 {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::CredentialRejected,
                    format!(
                        "Certificate public key for '{actor_id}' disagrees with enrolled public key"
                    ),
                ));
            }
        }
        let kp = ActorKeyPair {
            actor_id: c.actor_id.clone(),
            algorithm: ML_DSA_ALGORITHM.to_owned(),
            public_key_b64: c.subject_public_key_b64.clone(),
            private_key_b64: None,
        };
        kp.validate_public().map_err(|e| {
            ChangeSetError::new(ChangeSetErrorCode::CredentialRejected, e)
        })?;
        return Ok(kp);
    }
    keys.get(actor_id).cloned().ok_or_else(|| {
        ChangeSetError::new(
            ChangeSetErrorCode::MissingOrInvalidSignature,
            format!("Unknown actor '{actor_id}'"),
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn verify_envelope_crypto_inner(
    envelope: &ChangeSetEnvelope,
    expected_repository: &RepositoryBinding,
    keys: &KeyRegistry,
    author_cert: Option<&ShortLivedCert>,
    cosigner_certs: &BTreeMap<ActorId, ShortLivedCert>,
    require_pre_publication_verified: bool,
    allow_pending_cosign: bool,
    cache: Option<&BoundedChangeSetVerificationCache>,
) -> Result<VerifiedEnvelope, ChangeSetError> {
    if envelope.protocol_version != PROTOCOL_VERSION
        || envelope.header.protocol_version != PROTOCOL_VERSION
    {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::UnsupportedProtocolVersion,
            format!(
                "Unsupported envelope ({}) or header ({}) protocolVersion",
                envelope.protocol_version, envelope.header.protocol_version
            ),
        ));
    }

    let header = &envelope.header;
    let member_count = header.member_count as usize;
    if member_count == 0 {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::EmptyChangeSet,
            "header.memberCount must be >= 1",
        ));
    }
    if member_count > MAX_CHANGE_SET_MEMBERS {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::MemberCountExceeded,
            format!("header.memberCount {member_count} exceeds {MAX_CHANGE_SET_MEMBERS}"),
        ));
    }

    expected_repository.validate()?;
    header.repository.validate()?;
    if &header.repository != expected_repository {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::RepositoryMismatch,
            "header.repository disagrees with expected repository binding",
        ));
    }

    if header.author.trim().is_empty() {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::MissingOrInvalidSignature,
            "header.author must be non-empty",
        ));
    }
    if header.base_frontier.trim().is_empty() {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::MemberBaseFrontierMismatch,
            "header.baseFrontier must be non-empty",
        ));
    }
    if header.intent.trim().is_empty() {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::NonCanonicalEncoding,
            "header.intent must be non-empty",
        ));
    }
    ket_core::validate_metadata(&header.metadata)
        .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::NonCanonicalEncoding, e))?;
    let mut seen_header_parents = BTreeSet::new();
    for parent in &header.parents {
        if !seen_header_parents.insert(parent.as_str()) {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::NonCanonicalEncoding,
                format!("Duplicate parent '{parent}' in header.parents"),
            ));
        }
    }
    validate_lower_hex(
        &header.members_root_sha512,
        128,
        ChangeSetErrorCode::MembersRootMismatch,
        "membersRootSha512",
    )?;
    if let Some(ref principal) = header.principal {
        if principal.actor_id != header.author {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::PrincipalMismatch,
                "header.principal.actorId must equal header.author",
            ));
        }
    }

    header.authorization_context.validate()?;
    header
        .application_constraints
        .validate(require_pre_publication_verified)?;

    let expected_cs_id = derive_change_set_id(header)?;
    if envelope.change_set_id != expected_cs_id {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::ChangeSetIdMismatch,
            "envelope.changeSetId disagrees with derived header identity",
        ));
    }

    let author_kp = resolve_actor_key_for_envelope(&header.author, keys, author_cert)?;
    let author_pk_sha512 = public_key_sha512_hex(&author_kp)?;

    let sig = &envelope.author_signature;
    if sig.algorithm != ML_DSA_ALGORITHM
        || sig.ml_dsa_context != ML_DSA_CONTEXT
        || sig.signer_public_key_sha512 != author_pk_sha512
    {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::MissingOrInvalidSignature,
            "Invalid authorSignature algorithm, context, or public key fingerprint",
        ));
    }
    let _ = decode_canonical_b64(&sig.signature_b64, ml_dsa_87::SIG_LEN)?;

    if !allow_pending_cosign
        && header.application_constraints.requires_independent_cosign
        && envelope.cosignatures.is_empty()
    {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::MissingOrInvalidSignature,
            "Change set requires at least one independent co-signature",
        ));
    }

    let mut seen_cosigners = BTreeSet::new();
    let mut seen_cosigner_pks = BTreeSet::new();
    let mut resolved_cosigners: Vec<(ActorKeyPair, String)> =
        Vec::with_capacity(envelope.cosignatures.len());

    for cosig in &envelope.cosignatures {
        let payload = &cosig.payload;
        if payload.cosigner_id == header.author {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::SelfCosignForbidden,
                "Author cannot self-cosign their own change set",
            ));
        }
        if !seen_cosigners.insert(payload.cosigner_id.clone()) {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::InvalidCosignature,
                format!("Duplicate co-signer '{}'", payload.cosigner_id),
            ));
        }
        let cosig_cert = cosigner_certs.get(&payload.cosigner_id);
        let cosigner_kp = resolve_actor_key_for_envelope(&payload.cosigner_id, keys, cosig_cert)
            .map_err(|_| {
                ChangeSetError::new(
                    ChangeSetErrorCode::InvalidCosignature,
                    format!("Unknown or invalid co-signer '{}'", payload.cosigner_id),
                )
            })?;
        let cosigner_pk_sha512 = public_key_sha512_hex(&cosigner_kp)?;
        if cosigner_pk_sha512 == author_pk_sha512
            || cosigner_kp.public_key_b64 == author_kp.public_key_b64
        {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::CosignerKeyAliasForbidden,
                format!(
                    "Co-signer '{}' shares the author's ML-DSA-87 public key",
                    payload.cosigner_id
                ),
            ));
        }
        if !seen_cosigner_pks.insert(cosigner_pk_sha512.clone()) {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::InvalidCosignature,
                "Duplicate co-signer public key across co-signatures",
            ));
        }
        if cosig.algorithm != ML_DSA_ALGORITHM
            || cosig.ml_dsa_context != ML_DSA_CONTEXT
            || cosig.cosigner_public_key_sha512 != cosigner_pk_sha512
        {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::InvalidCosignature,
                "Invalid co-signature algorithm, context, or public key fingerprint",
            ));
        }
        let _ = decode_canonical_b64(&cosig.signature_b64, ml_dsa_87::SIG_LEN)?;
        if payload.protocol_version != PROTOCOL_VERSION
            || payload.change_set_id != expected_cs_id
            || payload.members_root_sha512 != header.members_root_sha512
            || payload.member_count != header.member_count
            || payload.repository_workspace_id != header.repository.workspace_id
            || payload.target_track != header.authorization_context.target_track
            || payload.solve_mode != header.authorization_context.solve_mode
            || payload.base_frontier != header.base_frontier
        {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::InvalidCosignature,
                "Co-signature payload field binding disagrees with header",
            ));
        }
        match (&payload.cosigner_cert_id, &payload.cosigner_cert_digest_sha256) {
            (None, None) => {}
            (Some(cid), Some(digest)) => {
                if cid.trim().is_empty() {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::InvalidCosignature,
                        "Co-signer certId must be non-empty",
                    ));
                }
                validate_lower_hex(
                    digest,
                    64,
                    ChangeSetErrorCode::InvalidCosignature,
                    "cosignerCertDigestSha256",
                )?;
            }
            _ => {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::InvalidCosignature,
                    "cosignerCertId and cosignerCertDigestSha256 must both be set or both omitted",
                ));
            }
        }
        let caps = &payload.approved_capabilities;
        let mut sorted_unique = caps.clone();
        sorted_unique.sort();
        sorted_unique.dedup();
        if caps.is_empty()
            || *caps != sorted_unique
            || !caps
                .iter()
                .all(|c| ALLOWED_COSIGN_CAPABILITIES.contains(&c.as_str()))
        {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::InvalidCosignature,
                "Co-signature approvedCapabilities must be non-empty, sorted, deduplicated, and valid",
            ));
        }
        resolved_cosigners.push((cosigner_kp, cosigner_pk_sha512));
    }

    let canonical_header_bytes = jcs_encode(header)?;
    let signing_payload = author_signing_payload(header)?;
    let cosigner_pk_pairs: Vec<(&str, &str)> = resolved_cosigners
        .iter()
        .map(|(kp, _)| (kp.actor_id.as_str(), kp.public_key_b64.as_str()))
        .collect();
    let cache_key = compute_envelope_crypto_cache_key(
        envelope,
        &canonical_header_bytes,
        &author_kp.public_key_b64,
        &cosigner_pk_pairs,
    );

    let crypto_cache_hit = if let Some(c) = cache {
        c.lookup(&cache_key)
    } else {
        false
    };

    if !crypto_cache_hit {
        if !author_kp.verify_bytes(&signing_payload, &sig.signature_b64) {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::InvalidAuthorSignature,
                "ML-DSA-87 author signature verification failed",
            ));
        }
        for (cosig, (cosigner_kp, _)) in envelope.cosignatures.iter().zip(resolved_cosigners.iter())
        {
            let cosign_bytes = cosign_signing_payload(&cosig.payload)?;
            if !cosigner_kp.verify_bytes(&cosign_bytes, &cosig.signature_b64) {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::InvalidCosignature,
                    format!(
                        "ML-DSA-87 co-signature verification failed for '{}'",
                        cosig.payload.cosigner_id
                    ),
                ));
            }
        }
        if let Some(c) = cache {
            let mut actors = BTreeSet::new();
            actors.insert(header.author.clone());
            for cosig in &envelope.cosignatures {
                actors.insert(cosig.payload.cosigner_id.clone());
            }
            c.insert(cache_key, actors);
        }
    }

    Ok(VerifiedEnvelope {
        change_set_id: expected_cs_id,
        canonical_header_sha512: hex::encode(fast_sha512(&canonical_header_bytes)),
        author_signing_payload_sha512: hex::encode(fast_sha512(&signing_payload)),
        author_public_key_sha512: author_pk_sha512,
        verified_cosigners: envelope
            .cosignatures
            .iter()
            .map(|c| c.payload.cosigner_id.clone())
            .collect(),
        crypto_cache_hit,
    })
}

/// Verify [`ChangeSetEnvelope`] structure, repository binding, non-circular `changeSetId`,
/// mandatory `ML-DSA-87` author signature, and all attached `ML-DSA-87` co-signatures.
///
/// When `cache` is provided, only immutable ML-DSA-87 signature checks may hit the cache;
/// all structural, repository, track, frontier, constraint, and separation-of-duties checks
/// run live on every call.
#[allow(clippy::too_many_arguments)]
pub fn verify_envelope_crypto(
    envelope: &ChangeSetEnvelope,
    expected_repository: &RepositoryBinding,
    keys: &KeyRegistry,
    author_cert: Option<&ShortLivedCert>,
    cosigner_certs: &BTreeMap<ActorId, ShortLivedCert>,
    require_pre_publication_verified: bool,
    cache: Option<&BoundedChangeSetVerificationCache>,
) -> Result<VerifiedEnvelope, ChangeSetError> {
    verify_envelope_crypto_inner(
        envelope,
        expected_repository,
        keys,
        author_cert,
        cosigner_certs,
        require_pre_publication_verified,
        false,
        cache,
    )
}

/// Verify an author-signed change set and complete member manifest BEFORE a required independent
/// co-signature has been attached (for client author self-checks and reviewer pre-cosign review).
///
/// Never use this function for landing admission; landing MUST call [`verify_atomic_change_set_crypto`]
/// or [`verify_change_set_for_landing`], which enforce required co-signatures fail-closed.
pub fn verify_pre_cosign_manifest(
    signed: &SignedChangeSet,
    expected_repository: &RepositoryBinding,
    keys: &KeyRegistry,
    author_cert: Option<&ShortLivedCert>,
    cosigner_certs: &BTreeMap<ActorId, ShortLivedCert>,
    require_pre_publication_verified: bool,
) -> Result<VerifiedChangeSet, ChangeSetError> {
    let verified_env = verify_envelope_crypto_inner(
        &signed.envelope,
        expected_repository,
        keys,
        author_cert,
        cosigner_certs,
        require_pre_publication_verified,
        true,
        None,
    )?;
    verify_members_against_envelope(signed, verified_env)
}

/// Verify the complete member manifest and envelope cryptographically (offline / pure check).
///
/// Uses the exact same path for singleton (`N = 1`) and multi-patch (`N > 1`) change sets.
pub fn verify_atomic_change_set_crypto(
    signed: &SignedChangeSet,
    expected_repository: &RepositoryBinding,
    keys: &KeyRegistry,
    author_cert: Option<&ShortLivedCert>,
    cosigner_certs: &BTreeMap<ActorId, ShortLivedCert>,
    require_pre_publication_verified: bool,
    cache: Option<&BoundedChangeSetVerificationCache>,
) -> Result<VerifiedChangeSet, ChangeSetError> {
    let verified_env = verify_envelope_crypto(
        &signed.envelope,
        expected_repository,
        keys,
        author_cert,
        cosigner_certs,
        require_pre_publication_verified,
        cache,
    )?;
    verify_members_against_envelope(signed, verified_env)
}

fn verify_members_against_envelope(
    signed: &SignedChangeSet,
    verified_env: VerifiedEnvelope,
) -> Result<VerifiedChangeSet, ChangeSetError> {
    let header = &signed.envelope.header;
    let member_count = header.member_count as usize;
    if signed.members.len() != member_count {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::AtomicLandingIncomplete,
            format!(
                "Expected {member_count} members for atomic_all landing, got {}",
                signed.members.len()
            ),
        ));
    }

    let mut id_to_index: BTreeMap<&str, usize> = BTreeMap::new();
    for (idx, member) in signed.members.iter().enumerate() {
        if member.protocol_version != PROTOCOL_VERSION {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::UnsupportedProtocolVersion,
                format!("Unsupported member protocolVersion {}", member.protocol_version),
            ));
        }
        if member.author != header.author {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::CrossAuthorMember,
                format!(
                    "Member {idx} author '{}' disagrees with header author '{}'",
                    member.author, header.author
                ),
            ));
        }
        if member.principal != header.principal {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::PrincipalMismatch,
                format!("Member {idx} principal disagrees with header principal"),
            ));
        }
        if member.base_frontier != header.base_frontier {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::MemberBaseFrontierMismatch,
                format!(
                    "Member {idx} baseFrontier '{}' disagrees with header '{}'",
                    member.base_frontier, header.base_frontier
                ),
            ));
        }
        if header.goal_id.is_some() && member.goal_id != header.goal_id {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                format!("Member {idx} goalId disagrees with header goalId"),
            ));
        }
        if member.co_signed && !header.application_constraints.requires_independent_cosign {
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

    for hp in &header.parents {
        if id_to_index.contains_key(hp.as_str()) {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::NonTopologicalIntraParent,
                format!("header.parents must not reference member patchId '{hp}'"),
            ));
        }
    }

    for (idx, member) in signed.members.iter().enumerate() {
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

    let mut digests = Vec::with_capacity(member_count);
    let mut leaves = Vec::with_capacity(member_count);
    let mut leaves_hex = Vec::with_capacity(member_count);
    for (idx, member) in signed.members.iter().enumerate() {
        let digest = member_patch_digest(member)?;
        let leaf = merkle_leaf_hash(idx as u32, &member.patch_id, &digest);
        digests.push(hex::encode(digest));
        leaves_hex.push(hex::encode(leaf));
        leaves.push(leaf);
    }

    let root_hex = hex::encode(merkle_root(&leaves)?);
    if header.members_root_sha512 != root_hex {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::MembersRootMismatch,
            "Recomputed membersRootSha512 disagrees with header",
        ));
    }

    let candidate_binding = CandidateContentBinding::compute(
        header.repository.workspace_id.clone(),
        header.base_frontier.clone(),
        header.authorization_context.target_track.clone(),
        header.author.clone(),
        root_hex.clone(),
        digests.clone(),
    )?;

    Ok(VerifiedChangeSet {
        change_set_id: verified_env.change_set_id,
        canonical_header_sha512: verified_env.canonical_header_sha512,
        author_signing_payload_sha512: verified_env.author_signing_payload_sha512,
        members_root_sha512: root_hex,
        member_patch_digests_sha512: digests,
        member_leaf_hashes_sha512: leaves_hex,
        candidate_binding,
        verified_author: header.author.clone(),
        verified_cosigners: verified_env.verified_cosigners,
        crypto_cache_hit: verified_env.crypto_cache_hit,
    })
}

fn resolve_cert_policy_live(
    authority: &LiveAuthorityContext<'_>,
    cert: &ShortLivedCert,
    visited: &mut BTreeSet<String>,
) -> CapabilityPolicy {
    if !visited.insert(cert.cert_id.clone()) {
        return CapabilityPolicy::default();
    }
    let mut policy = if let Some(parent_id) = &cert.issuer_cert_id {
        authority
            .issued_certs
            .get(parent_id)
            .map_or_else(CapabilityPolicy::default, |parent| {
                resolve_cert_policy_live(authority, parent, visited)
            })
    } else if let Some(issuer_policy) = authority.policies.get(&cert.issuer_id) {
        issuer_policy.clone()
    } else if authority.trusted_cas.contains_key(&cert.issuer_id) {
        if cert.scope.is_some() {
            CapabilityPolicy::operator_full()
        } else {
            CapabilityPolicy::default()
        }
    } else {
        CapabilityPolicy::default()
    };

    if let Some(enrolled) = authority.policies.get(&cert.actor_id) {
        policy = intersect_capability_policies(&policy, enrolled);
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
        policy = intersect_capability_policies(&policy, &CapabilityPolicy::default());
    }
    policy.can_manage_policy = false;
    policy.can_declassify = false;
    policy
}

fn verify_trusted_crl_freshness(
    trusted_cas: &BTreeMap<String, ActorKeyPair>,
    signed_crls: &[SignedCrl],
    now_unix: u64,
) -> Result<(), ChangeSetError> {
    let mut latest: BTreeMap<&str, &SignedCrl> = BTreeMap::new();
    for crl in signed_crls {
        let Some(ca) = trusted_cas.get(&crl.issuer_id) else {
            continue;
        };
        if !crate::verify_crl_signature(ca, crl) {
            continue;
        }
        match latest.get(crl.issuer_id.as_str()) {
            Some(existing) if existing.sequence >= crl.sequence => {}
            _ => {
                latest.insert(crl.issuer_id.as_str(), crl);
            }
        }
    }
    for crl in latest.values() {
        if crl.next_update < crl.issued_at || now_unix < crl.issued_at || now_unix > crl.next_update
        {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::CredentialRejected,
                format!(
                    "Trusted CA '{}' CRL sequence {} is stale or not yet valid at {now_unix}",
                    crl.issuer_id, crl.sequence
                ),
            ));
        }
    }
    Ok(())
}

fn verify_actor_live_authority(
    authority: &LiveAuthorityContext<'_>,
    actor_id: &str,
    expected_cert_id: Option<&str>,
    expected_cert_digest: Option<&str>,
    presented_cert: Option<&ShortLivedCert>,
) -> Result<(CapabilityPolicy, bool), ChangeSetError> {
    verify_trusted_crl_freshness(authority.trusted_cas, authority.signed_crls, authority.now_unix)?;
    if authority.revoked_actors.contains(actor_id)
        || is_actor_revoked_by_crl(authority.signed_crls, actor_id, authority.now_unix)
    {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::CredentialRejected,
            format!("Actor '{actor_id}' is revoked"),
        ));
    }

    if let Some(pinned_cert_id) = authority.active_certs.get(actor_id) {
        if expected_cert_id != Some(pinned_cert_id.as_str()) {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::CredentialRejected,
                format!("Actor '{actor_id}' requires active certificate '{pinned_cert_id}'"),
            ));
        }
    }

    if let Some(cid) = expected_cert_id {
        let cert = presented_cert.ok_or_else(|| {
            ChangeSetError::new(
                ChangeSetErrorCode::CredentialRejected,
                format!("Missing ShortLivedCert '{cid}' for actor '{actor_id}'"),
            )
        })?;
        if cert.actor_id != actor_id || cert.cert_id != cid {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::CredentialRejected,
                format!(
                    "Presented certificate ({}/{}) does not match expected ({actor_id}/{cid})",
                    cert.actor_id, cert.cert_id
                ),
            ));
        }
        let actual_digest = cert_digest_sha256(cert);
        if expected_cert_digest != Some(actual_digest.as_str()) {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::CredentialRejected,
                format!("Certificate digest mismatch for '{cid}'"),
            ));
        }
        if authority.revoked_actors.contains(&cert.issuer_id)
            || is_actor_revoked_by_crl(authority.signed_crls, &cert.issuer_id, authority.now_unix)
        {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::CredentialRejected,
                format!("Certificate issuer '{}' is revoked", cert.issuer_id),
            ));
        }
        if authority
            .policies
            .get(&cert.issuer_id)
            .is_some_and(|p| !p.can_issue_certs)
        {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::CredentialRejected,
                format!("Certificate issuer '{}' lacks canIssueCerts", cert.issuer_id),
            ));
        }
        if let Some(enrolled_kp) = authority.keys.get(actor_id) {
            if enrolled_kp.public_key_b64 != cert.subject_public_key_b64 {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::CredentialRejected,
                    format!("Certificate public key disagrees with enrolled key for '{actor_id}'"),
                ));
            }
        }

        let mut combined_cas = authority.trusted_cas.clone();
        for (id, kp) in &authority.keys.keys {
            if authority
                .policies
                .get(id)
                .is_some_and(|p| p.can_issue_certs)
                && !authority.revoked_actors.contains(id)
            {
                combined_cas.entry(id.clone()).or_insert_with(|| kp.public_only());
            }
        }

        if cert.issuer_cert_id.is_some() {
            let chain: Vec<ShortLivedCert> = authority.issued_certs.values().cloned().collect();
            verify_cert_chain_with_crl(
                &combined_cas,
                authority.revoked_cert_ids,
                authority.signed_crls,
                authority.now_unix,
                cert,
                &chain,
            )
            .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::CredentialRejected, e))?;
        } else {
            let decision = verify_signed_cert_with_crl(
                &combined_cas,
                authority.revoked_cert_ids,
                authority.signed_crls,
                authority.now_unix,
                cert,
            );
            if decision != CertDecision::Valid {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::CredentialRejected,
                    format!("Certificate rejected: {}", decision.as_oracle_str()),
                ));
            }
        }

        let effective = resolve_cert_policy_live(authority, cert, &mut BTreeSet::new());
        let cert_requires_approval = cert
            .scope
            .as_ref()
            .is_some_and(|s| s.require_approval);
        let requires_approval =
            cert_requires_approval || authority.require_approval_actors.contains(actor_id);
        return Ok((effective, requires_approval));
    }

    if presented_cert.is_some() {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::CredentialRejected,
            format!("Certificate presented for '{actor_id}' but envelope omits certId binding"),
        ));
    }

    let policy = authority.policies.get(actor_id).cloned().ok_or_else(|| {
        ChangeSetError::new(
            ChangeSetErrorCode::CredentialRejected,
            format!("Actor '{actor_id}' has no enrolled capability policy"),
        )
    })?;
    let requires_approval = authority.require_approval_actors.contains(actor_id);
    Ok((policy, requires_approval))
}

fn patch_needs_effect_approval(author_policy: &CapabilityPolicy, patch: &CausalPatch) -> bool {
    let has_net = patch
        .mutates
        .iter()
        .any(|op| op.edges().iter().any(|e| e.kind == EdgeKind::EffectNet));
    let has_db = patch
        .mutates
        .iter()
        .any(|op| op.edges().iter().any(|e| e.kind == EdgeKind::EffectDb));
    let has_fs = patch
        .mutates
        .iter()
        .any(|op| op.edges().iter().any(|e| e.kind == EdgeKind::EffectFs));
    (!author_policy.allow_new_network_effect && has_net)
        || (!author_policy.allow_new_db_effect && has_db)
        || has_fs
}

fn patch_needs_protected_witness_approval(
    author_policy: &CapabilityPolicy,
    patch: &CausalPatch,
    extra_protected_patterns: &[String],
    touched_targets: &[String],
) -> bool {
    if author_policy.allow_protected_witness_edits {
        return false;
    }
    let mut combined = author_policy.protected_witnesses.clone();
    combined.extend(extra_protected_patterns.iter().cloned());
    first_protected_witness_violation(&combined, patch, touched_targets).is_some()
}

/// Verify a signed change set for atomic landing against live authority and replay state.
///
/// Combines cryptographic manifest verification, candidate content binding, replay protection,
/// live credential/revocation/CRL checks, per-member capability policy enforcement, and
/// independent co-signer capability verification. Even on a verification cache hit, every live
/// authority, policy, revocation, CRL, certificate, candidate binding, Merkle root, and replay
/// check executes in full.
pub fn verify_change_set_for_landing(
    signed: &SignedChangeSet,
    options: &VerificationOptions<'_>,
    authority: &LiveAuthorityContext<'_>,
    replay_guard: &ChangeSetReplayGuard,
    cache: Option<&BoundedChangeSetVerificationCache>,
) -> Result<VerifiedChangeSet, ChangeSetError> {
    let verified = verify_atomic_change_set_crypto(
        signed,
        options.expected_repository,
        authority.keys,
        options.author_cert,
        options.cosigner_certs,
        options.require_pre_publication_verified,
        cache,
    )?;

    let header = &signed.envelope.header;
    if let Some(expected_track) = options.expected_target_track {
        if header.authorization_context.target_track != expected_track {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                format!(
                    "Header targetTrack '{}' disagrees with expected '{expected_track}'",
                    header.authorization_context.target_track
                ),
            ));
        }
    }
    if let Some(expected_frontier) = options.expected_base_frontier {
        if header.base_frontier != expected_frontier {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::MemberBaseFrontierMismatch,
                format!(
                    "Header baseFrontier '{}' disagrees with expected '{expected_frontier}'",
                    header.base_frontier
                ),
            ));
        }
    }
    if let Some(expected_policy_digest) = authority.expected_policy_context_digest_sha512 {
        if header
            .authorization_context
            .policy_context_digest_sha512
            .as_deref()
            != Some(expected_policy_digest)
        {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::PolicyViolation,
                "Header policyContextDigestSha512 disagrees with live policy context",
            ));
        }
    }
    if let Some(expected_binding) = options.expected_candidate_binding {
        expected_binding.verify_self()?;
        if &verified.candidate_binding != expected_binding {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::CandidateBindingMismatch,
                "Submitted change set does not match verified candidate content binding",
            ));
        }
    }

    let member_patch_ids: Vec<PatchId> = signed
        .members
        .iter()
        .map(|m| m.patch_id.clone())
        .collect();
    let operation_id = header
        .metadata
        .get(ket_core::OPERATION_ID_METADATA_KEY)
        .map(String::as_str);
    replay_guard.check_landing_replay(
        &verified.change_set_id,
        &header.author,
        operation_id,
        &member_patch_ids,
        options.replay_policy,
    )?;

    let (author_policy, author_requires_approval) = verify_actor_live_authority(
        authority,
        &header.author,
        header.authorization_context.cert_id.as_deref(),
        header.authorization_context.cert_digest_sha256.as_deref(),
        options.author_cert,
    )?;

    if let Some(cert) = options.author_cert {
        if let Some(ref scope) = cert.scope {
            if !allows_pattern(
                &scope.allowed_tracks,
                &header.authorization_context.target_track,
            ) {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::PolicyViolation,
                    format!(
                        "Author certificate does not permit targetTrack '{}'",
                        header.authorization_context.target_track
                    ),
                ));
            }
            if let Some(repo_name) = authority.repo_name {
                if !scope.allowed_repos.is_empty()
                    && !allows_pattern(&scope.allowed_repos, repo_name)
                {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::PolicyViolation,
                        format!("Author certificate does not permit repository '{repo_name}'"),
                    ));
                }
            }
            if scope.pinned_goal_id.is_some() && scope.pinned_goal_id != header.goal_id {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::PolicyViolation,
                    "Header goalId disagrees with author certificate pinnedGoalId",
                ));
            }
        }
    }

    if !options.member_contexts.is_empty() && options.member_contexts.len() != signed.members.len() {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::PolicyViolation,
            format!(
                "member_contexts length ({}) must equal memberCount ({})",
                options.member_contexts.len(),
                signed.members.len()
            ),
        ));
    }

    let mut required_capabilities: BTreeSet<&'static str> = BTreeSet::new();
    let mut member_patches = Vec::with_capacity(signed.members.len());
    let mut any_member_cosigned = false;

    for (idx, member) in signed.members.iter().enumerate() {
        let patch = member.to_causal_patch();
        let ctx = options.member_contexts.get(idx);
        let touched_targets = ctx.map_or(&[][..], |c| c.touched_witness_targets.as_slice());

        if let Some(cert) = options.author_cert {
            if let Some(ref scope) = cert.scope {
                scope
                    .check_goal(&patch)
                    .map_err(|e| ChangeSetError::new(ChangeSetErrorCode::PolicyViolation, e))?;
                if let Some(member_ctx) = ctx {
                    for module in &member_ctx.touched_modules {
                        if !allows_pattern(&scope.allowed_modules, module) {
                            return Err(ChangeSetError::new(
                                ChangeSetErrorCode::PolicyViolation,
                                format!(
                                    "Member {idx} ('{}') touches module '{module}' outside certificate allowedModules",
                                    member.patch_id
                                ),
                            ));
                        }
                    }
                } else if !scope.allowed_modules.iter().any(|p| p == "*") {
                    for op in &member.mutates {
                        match op {
                            ket_core::GraphOp::AddNode { node } => {
                                if !allows_pattern(&scope.allowed_modules, &node.module) {
                                    return Err(ChangeSetError::new(
                                        ChangeSetErrorCode::PolicyViolation,
                                        format!(
                                            "Member {idx} ('{}') adds node in module '{}' outside certificate allowedModules",
                                            member.patch_id, node.module
                                        ),
                                    ));
                                }
                            }
                            ket_core::GraphOp::MoveNode { target_module, .. } => {
                                if !allows_pattern(&scope.allowed_modules, target_module) {
                                    return Err(ChangeSetError::new(
                                        ChangeSetErrorCode::PolicyViolation,
                                        format!(
                                            "Member {idx} ('{}') moves node into module '{target_module}' outside certificate allowedModules",
                                            member.patch_id
                                        ),
                                    ));
                                }
                                return Err(ChangeSetError::new(
                                    ChangeSetErrorCode::PolicyViolation,
                                    format!(
                                        "Member {idx} ('{}') requires member_contexts to verify source module against restricted certificate allowedModules",
                                        member.patch_id
                                    ),
                                ));
                            }
                            _ => {
                                return Err(ChangeSetError::new(
                                    ChangeSetErrorCode::PolicyViolation,
                                    format!(
                                        "Member {idx} ('{}') requires member_contexts to verify touched modules against restricted certificate allowedModules",
                                        member.patch_id
                                    ),
                                ));
                            }
                        }
                    }
                }
            }
        }

        let decision = authorize_patch_with_context(
            &author_policy,
            &patch,
            authority.extra_protected_patterns,
            touched_targets,
        );
        if decision != AuthDecision::Allowed {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::PolicyViolation,
                format!(
                    "Member {idx} ('{}') rejected by capability policy: {}",
                    member.patch_id,
                    decision.as_oracle_str()
                ),
            ));
        }

        if patch_needs_effect_approval(&author_policy, &patch) {
            required_capabilities.insert("effects");
        }
        if patch_needs_protected_witness_approval(
            &author_policy,
            &patch,
            authority.extra_protected_patterns,
            touched_targets,
        ) {
            required_capabilities.insert("protected_witnesses");
        }
        if member.co_signed {
            any_member_cosigned = true;
        }
        member_patches.push(patch);
    }

    if authority.track_requires_approval {
        required_capabilities.insert("track_landing");
    }
    if author_requires_approval {
        required_capabilities.insert("actor_approval");
    }

    let must_have_cosign = !required_capabilities.is_empty()
        || any_member_cosigned
        || header.application_constraints.requires_independent_cosign;

    if must_have_cosign {
        if !header.application_constraints.requires_independent_cosign {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::ConstraintViolation,
                "Policy requires independent co-signature but header.applicationConstraints.requiresIndependentCosign is false",
            ));
        }
        if signed.envelope.cosignatures.is_empty() {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::MissingOrInvalidSignature,
                "Missing required independent co-signature",
            ));
        }
    }

    let mut live_cosigners: Vec<(&super::types::ChangeSetCosignature, CapabilityPolicy)> =
        Vec::with_capacity(signed.envelope.cosignatures.len());
    for cosig in &signed.envelope.cosignatures {
        let cosig_cert = options.cosigner_certs.get(&cosig.payload.cosigner_id);
        let (cosigner_policy, _) = verify_actor_live_authority(
            authority,
            &cosig.payload.cosigner_id,
            cosig.payload.cosigner_cert_id.as_deref(),
            cosig.payload.cosigner_cert_digest_sha256.as_deref(),
            cosig_cert,
        )?;
        if let Some(cert) = cosig_cert {
            if let Some(ref scope) = cert.scope {
                if let Some(repo_name) = authority.repo_name {
                    if !scope.allowed_repos.is_empty()
                        && !allows_pattern(&scope.allowed_repos, repo_name)
                    {
                        return Err(ChangeSetError::new(
                            ChangeSetErrorCode::PolicyViolation,
                            format!(
                                "Co-signer '{}' certificate does not permit repository '{repo_name}'",
                                cosig.payload.cosigner_id
                            ),
                        ));
                    }
                }
            }
        }
        live_cosigners.push((cosig, cosigner_policy));
    }

    if must_have_cosign {
        let mut any_cosigner_satisfies_all = false;
        let mut last_err = String::from("No independent co-signer satisfied all required capabilities");
        for (cosig, cosigner_policy) in &live_cosigners {
            let declared_caps: BTreeSet<&str> = cosig
                .payload
                .approved_capabilities
                .iter()
                .map(String::as_str)
                .collect();
            let missing_declared: Vec<&str> = required_capabilities
                .iter()
                .copied()
                .filter(|req| !declared_caps.contains(req))
                .collect();
            if !missing_declared.is_empty() {
                last_err = format!(
                    "Co-signer '{}' did not declare required approvedCapabilities {:?}",
                    cosig.payload.cosigner_id, missing_declared
                );
                continue;
            }
            let mut all_members_ok = true;
            for (idx, patch) in member_patches.iter().enumerate() {
                let touched_targets = options
                    .member_contexts
                    .get(idx)
                    .map_or(&[][..], |c| c.touched_witness_targets.as_slice());
                if let Err(err) = authorize_cosigner_with_context(
                    &author_policy,
                    author_requires_approval,
                    &cosig.payload.cosigner_id,
                    cosigner_policy,
                    patch,
                    &header.authorization_context.target_track,
                    authority.track_requires_approval,
                    authority.extra_protected_patterns,
                    touched_targets,
                ) {
                    last_err = format!("Member {idx} ('{}'): {err}", patch.id);
                    all_members_ok = false;
                    break;
                }
            }
            if all_members_ok {
                any_cosigner_satisfies_all = true;
                break;
            }
        }
        if !any_cosigner_satisfies_all {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::PolicyViolation,
                last_err,
            ));
        }
    }

    Ok(verified)
}

fn member_read_authorized(reader_policy: &CapabilityPolicy, scope: &MemberReadScope) -> bool {
    if scope.modules.is_empty() && scope.secret_scopes.is_empty() {
        return false;
    }
    scope
        .modules
        .iter()
        .all(|m| reader_policy.allows_read_module(m))
        && scope
            .secret_scopes
            .iter()
            .all(|s| reader_policy.allows_secret_scope(s))
}

/// Generate on-demand Merkle inclusion evidence for an authorized partial read (`spec-v1.md` §8.3).
///
/// Only members whose modules and secret scopes are authorized by `reader_policy` are included;
/// unauthorized sibling payloads and `patchId`s are hidden behind 64-byte `SHA-512` Merkle siblings.
pub fn generate_authorized_partial_read(
    signed: &SignedChangeSet,
    reader_policy: &CapabilityPolicy,
    member_scopes: &[MemberReadScope],
) -> Result<AuthorizedPartialReadBundle, ChangeSetError> {
    let total = signed.envelope.header.member_count as usize;
    if total == 0 || signed.members.len() != total {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::AtomicLandingIncomplete,
            format!(
                "Cannot generate partial read proofs: expected {total} members, got {}",
                signed.members.len()
            ),
        ));
    }
    if member_scopes.len() != total {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::UnauthorizedPartialRead,
            "member_scopes length must match memberCount (fail-closed)",
        ));
    }

    let mut digests_hex = Vec::with_capacity(total);
    let mut leaves = Vec::with_capacity(total);
    for (idx, member) in signed.members.iter().enumerate() {
        let digest = member_patch_digest(member)?;
        leaves.push(merkle_leaf_hash(idx as u32, &member.patch_id, &digest));
        digests_hex.push(hex::encode(digest));
    }
    let root_hex = hex::encode(merkle_root(&leaves)?);
    if root_hex != signed.envelope.header.members_root_sha512 {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::MembersRootMismatch,
            "Source change set membersRootSha512 disagrees with recomputed Merkle root",
        ));
    }

    let mut retained_members = Vec::new();
    for idx in 0..total {
        if !member_read_authorized(reader_policy, &member_scopes[idx]) {
            continue;
        }
        let proof = generate_inclusion_proof_from_leaves(
            &leaves,
            idx,
            &signed.members[idx].patch_id,
            &digests_hex[idx],
        )?;
        retained_members.push(RetainedMember {
            inclusion_proof: proof,
            index: idx as u32,
            member: signed.members[idx].clone(),
        });
    }

    let retained_count = u32::try_from(retained_members.len()).unwrap_or(u32::MAX);
    let total_u32 = signed.envelope.header.member_count;
    Ok(AuthorizedPartialReadBundle {
        envelope: signed.envelope.clone(),
        retained_members,
        total_member_count: total_u32,
        omitted_member_count: total_u32.saturating_sub(retained_count),
    })
}

/// Verify an independent `ket-proposal-approve-v3:` signature over `selection` (`spec-v1.md` §7.2).
///
/// Enforces separation of duties (`approver != author` and `pk_approver != pk_author` for every
/// author in `forbidden_authors`), live authority/revocation/CRL checks when `authority` is
/// provided, and single-use replay nonce checking when `replay_guard` is provided.
#[allow(clippy::too_many_arguments)]
pub fn verify_proposal_approval_v3(
    selection: &ProposalSelection,
    approval: &ProposalApprovalV3,
    expected_repository: &RepositoryBinding,
    expected_slug: &str,
    expected_revision: u64,
    expected_target_track: &str,
    expected_base_frontier: &str,
    forbidden_authors: &BTreeSet<ActorId>,
    keys: &KeyRegistry,
    approver_cert: Option<&ShortLivedCert>,
    authority: Option<&LiveAuthorityContext<'_>>,
    replay_guard: Option<&ChangeSetReplayGuard>,
) -> Result<String, ChangeSetError> {
    let payload = &approval.payload;
    if payload.protocol_version != PROPOSAL_APPROVAL_V3_VERSION {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::UnsupportedProtocolVersion,
            format!(
                "Unsupported ProposalApprovalV3 protocolVersion {}",
                payload.protocol_version
            ),
        ));
    }
    expected_repository.validate()?;
    if payload.workspace_id != expected_repository.workspace_id
        || payload.genesis_merkle_root_sha512 != expected_repository.genesis_merkle_root_sha512
    {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::RepositoryMismatch,
            "ProposalApprovalV3 repository binding disagrees with expected repository",
        ));
    }
    if payload.slug != expected_slug
        || payload.revision != expected_revision
        || payload.target_track != expected_target_track
        || payload.base_frontier != expected_base_frontier
    {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::InvalidProposalApproval,
            "ProposalApprovalV3 slug, revision, targetTrack, or baseFrontier mismatch",
        ));
    }

    let sel_digest = proposal_selection_digest(selection)?;
    if payload.selection_digest_sha512 != sel_digest {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::InvalidProposalApproval,
            "ProposalApprovalV3 selectionDigestSha512 disagrees with ProposalSelection",
        ));
    }

    if forbidden_authors.contains(&payload.approver_id) {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::SelfCosignForbidden,
            format!(
                "Approver '{}' cannot approve a proposal containing their own patches",
                payload.approver_id
            ),
        ));
    }

    let approver_kp = resolve_actor_key_for_envelope(&payload.approver_id, keys, approver_cert)
        .map_err(|_| {
            ChangeSetError::new(
                ChangeSetErrorCode::InvalidProposalApproval,
                format!("Unknown or invalid proposal approver '{}'", payload.approver_id),
            )
        })?;
    let approver_pk_sha512 = public_key_sha512_hex(&approver_kp)?;

    for author in forbidden_authors {
        if let Some(author_kp) = keys.get(author) {
            if author_kp.public_key_b64 == approver_kp.public_key_b64 {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::CosignerKeyAliasForbidden,
                    format!(
                        "Approver '{}' shares the ML-DSA-87 public key of author '{author}'",
                        payload.approver_id
                    ),
                ));
            }
        }
    }

    if approval.algorithm != ML_DSA_ALGORITHM
        || approval.ml_dsa_context != ML_DSA_CONTEXT
        || approval.approver_public_key_sha512 != approver_pk_sha512
    {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::InvalidProposalApproval,
            "Invalid ProposalApprovalV3 algorithm, context, or public key fingerprint",
        ));
    }
    let _ = decode_canonical_b64(&approval.signature_b64, ml_dsa_87::SIG_LEN)?;
    let signing_bytes = proposal_approval_v3_signing_payload(payload)?;
    if !approver_kp.verify_bytes(&signing_bytes, &approval.signature_b64) {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::InvalidProposalApproval,
            "ML-DSA-87 proposal approval signature verification failed",
        ));
    }

    if let Some(auth) = authority {
        let (approver_policy, _) = verify_actor_live_authority(
            auth,
            &payload.approver_id,
            payload.approver_cert_id.as_deref(),
            payload.approver_cert_digest_sha256.as_deref(),
            approver_cert,
        )?;
        if !approver_policy.can_approve_proposals
            || !allows_pattern(&approver_policy.can_approve_tracks, expected_target_track)
        {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::PolicyViolation,
                format!(
                    "Approver '{}' lacks canApproveProposals or canApproveTracks for '{expected_target_track}'",
                    payload.approver_id
                ),
            ));
        }
        if let Some(guard) = replay_guard {
            guard.check_and_record_nonce(
                &format!("proposal-approve:{expected_slug}:r{expected_revision}"),
                &payload.nonce,
                payload.timestamp,
                auth.now_unix,
            )?;
        }
    } else if let Some(guard) = replay_guard {
        guard.check_and_record_nonce(
            &format!("proposal-approve:{expected_slug}:r{expected_revision}"),
            &payload.nonce,
            payload.timestamp,
            payload.timestamp,
        )?;
    }

    Ok(sel_digest)
}

/// Verify an authorized partial/subset view of a change set against an unmodified envelope,
/// per-member RFC 9162 Merkle inclusion proofs, and an explicit [`PartialVerificationAuthorization`].
///
/// Membership alone never authorizes applying a subset; callers must supply an explicit
/// authorization variant (`AuthorizedRead`, `ProposalApproval`, or `ExcisionRetention`).
#[allow(clippy::too_many_arguments)]
pub fn verify_partial_change_set(
    envelope: &ChangeSetEnvelope,
    retained_members: &[RetainedMember],
    expected_repository: &RepositoryBinding,
    keys: &KeyRegistry,
    author_cert: Option<&ShortLivedCert>,
    cosigner_certs: &BTreeMap<ActorId, ShortLivedCert>,
    authorization: &PartialVerificationAuthorization<'_>,
    cache: Option<&BoundedChangeSetVerificationCache>,
) -> Result<VerifiedPartialChangeSet, ChangeSetError> {
    let verified_env = verify_envelope_crypto(
        envelope,
        expected_repository,
        keys,
        author_cert,
        cosigner_certs,
        true,
        cache,
    )?;
    if retained_members.is_empty() {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::EmptyChangeSet,
            "Partial change set must include at least one retained member",
        ));
    }

    let header = &envelope.header;
    let mut seen_indices = BTreeSet::new();
    let mut seen_patch_ids = BTreeSet::new();
    let mut verified_members = Vec::with_capacity(retained_members.len());

    for item in retained_members {
        if item.index != item.inclusion_proof.index {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::InvalidMerkleProof,
                format!(
                    "Retained member index {} disagrees with proof index {}",
                    item.index, item.inclusion_proof.index
                ),
            ));
        }
        if !seen_indices.insert(item.index) {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::InvalidMerkleProof,
                format!("Duplicate retained member slot index {}", item.index),
            ));
        }
        if item.member.protocol_version != PROTOCOL_VERSION {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::UnsupportedProtocolVersion,
                format!(
                    "Unsupported retained member protocolVersion {}",
                    item.member.protocol_version
                ),
            ));
        }
        if item.member.author != header.author {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::CrossAuthorMember,
                format!(
                    "Retained member {} author '{}' disagrees with header '{}'",
                    item.index, item.member.author, header.author
                ),
            ));
        }
        if item.member.principal != header.principal {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::PrincipalMismatch,
                format!("Retained member {} principal disagrees with header", item.index),
            ));
        }
        if item.member.base_frontier != header.base_frontier {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::MemberBaseFrontierMismatch,
                format!(
                    "Retained member {} baseFrontier '{}' disagrees with header '{}'",
                    item.index, item.member.base_frontier, header.base_frontier
                ),
            ));
        }
        if !seen_patch_ids.insert(item.member.patch_id.clone()) {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::DuplicatePatchId,
                format!("Duplicate retained patchId '{}'", item.member.patch_id),
            ));
        }
        item.member.validate_structure()?;
        let digest = verify_inclusion_proof(
            &item.member,
            &item.inclusion_proof,
            header.member_count,
            &header.members_root_sha512,
        )?;
        verified_members.push(VerifiedRetainedMember {
            index: item.index,
            patch_id: item.member.patch_id.clone(),
            patch_digest_sha512: digest,
        });
    }

    let authorization_kind = match authorization {
        PartialVerificationAuthorization::AuthorizedRead {
            reader_policy,
            member_scopes,
        } => {
            if member_scopes.len() != retained_members.len() {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::UnauthorizedPartialRead,
                    "member_scopes length must match retained_members length",
                ));
            }
            for (idx, scope) in member_scopes.iter().enumerate() {
                if !member_read_authorized(reader_policy, scope) {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::UnauthorizedPartialRead,
                        format!(
                            "Reader lacks read or secret scope permission for retained member {idx}"
                        ),
                    ));
                }
            }
            PartialAuthorizationKind::AuthorizedRead
        }
        PartialVerificationAuthorization::ProposalApproval {
            selection,
            approval,
            expected_slug,
            expected_revision,
            expected_target_track,
            expected_base_frontier,
            authority,
            replay_guard,
        } => {
            let mut forbidden_authors = BTreeSet::new();
            forbidden_authors.insert(header.author.clone());
            let _ = verify_proposal_approval_v3(
                selection,
                approval,
                expected_repository,
                expected_slug,
                *expected_revision,
                expected_target_track,
                expected_base_frontier,
                &forbidden_authors,
                keys,
                None,
                *authority,
                *replay_guard,
            )?;
            for vm in &verified_members {
                let matched = selection.members.iter().any(|sel| {
                    let same_cs = sel.change_set_id == verified_env.change_set_id;
                    let same_idx = sel.member_index == vm.index;
                    let same_patch = sel.patch_id == vm.patch_id
                        && sel.patch_digest_sha512 == vm.patch_digest_sha512;
                    same_cs && same_idx && same_patch
                });
                if !matched {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::InvalidProposalApproval,
                        format!(
                            "Retained member '{}' (index {}) is not authorized by ProposalSelection",
                            vm.patch_id, vm.index
                        ),
                    ));
                }
            }
            PartialAuthorizationKind::ProposalSubsetAuthorized
        }
        PartialVerificationAuthorization::ExcisionRetention {
            tombstones,
            excised_actor,
            excision_authorized_by,
            authority,
        } => {
            if *excision_authorized_by == *excised_actor {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::SelfCosignForbidden,
                    "Excised actor cannot authorize their own excision",
                ));
            }
            if let (Some(excised_kp), Some(signer_kp)) =
                (keys.get(excised_actor), keys.get(excision_authorized_by))
            {
                if excised_kp.public_key_b64 == signer_kp.public_key_b64 {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::CosignerKeyAliasForbidden,
                        "Excision authorizer cannot share the excised actor's ML-DSA-87 public key",
                    ));
                }
            }
            if let Some(auth) = authority {
                let (signer_policy, _) =
                    verify_actor_live_authority(auth, excision_authorized_by, None, None, None)?;
                if !signer_policy.can_excise_actors {
                    return Err(ChangeSetError::new(
                        ChangeSetErrorCode::PolicyViolation,
                        format!(
                            "Excision authorizer '{excision_authorized_by}' lacks canExciseActors"
                        ),
                    ));
                }
            }
            let reconstructed =
                reconstruct_root_with_tombstones(header.member_count, retained_members, tombstones)?;
            if reconstructed != header.members_root_sha512 {
                return Err(ChangeSetError::new(
                    ChangeSetErrorCode::MembersRootMismatch,
                    "Reconstructed Merkle root from retained members and tombstones disagrees with header",
                ));
            }
            PartialAuthorizationKind::ExcisionRetentionVerified
        }
    };

    Ok(VerifiedPartialChangeSet {
        change_set_id: verified_env.change_set_id,
        members_root_sha512: header.members_root_sha512.clone(),
        total_member_count: header.member_count,
        authorization_kind,
        verified_members,
        crypto_cache_hit: verified_env.crypto_cache_hit,
    })
}

/// Verify a signed [`FormatActivationRecord`] (`ket-format-activation-v1:`, `spec-v1.md` §10.1).
pub fn verify_format_activation_record(
    record: &FormatActivationRecord,
    expected_repository: &RepositoryBinding,
    keys: &KeyRegistry,
    authority: Option<&LiveAuthorityContext<'_>>,
) -> Result<String, ChangeSetError> {
    let payload = &record.payload;
    if payload.protocol_version != PROTOCOL_VERSION {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::UnsupportedProtocolVersion,
            format!(
                "Unsupported FormatActivationRecord protocolVersion {}",
                payload.protocol_version
            ),
        ));
    }
    if payload.min_write_protocol_version < MIN_WRITE_PROTOCOL_VERSION_V2 {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::ProtocolDowngradeForbidden,
            "FormatActivationRecord minWriteProtocolVersion must be >= 2",
        ));
    }
    expected_repository.validate()?;
    if payload.repository_workspace_id != expected_repository.workspace_id {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::RepositoryMismatch,
            "FormatActivationRecord repositoryWorkspaceId disagrees with expected repository",
        ));
    }
    validate_lower_hex(
        &payload.prev_tip_hash_sha512,
        128,
        ChangeSetErrorCode::NonCanonicalEncoding,
        "prevTipHashSha512",
    )?;
    let kp = keys.get(&payload.authorized_by).ok_or_else(|| {
        ChangeSetError::new(
            ChangeSetErrorCode::MissingOrInvalidSignature,
            format!("Unknown format activation signer '{}'", payload.authorized_by),
        )
    })?;
    let pk_sha512 = public_key_sha512_hex(kp)?;
    if record.signature.algorithm != ML_DSA_ALGORITHM
        || record.signature.ml_dsa_context != ML_DSA_CONTEXT
        || record.signature.signer_public_key_sha512 != pk_sha512
    {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::MissingOrInvalidSignature,
            "Invalid FormatActivationRecord signature metadata",
        ));
    }
    let _ = decode_canonical_b64(&record.signature.signature_b64, ml_dsa_87::SIG_LEN)?;
    let signing_bytes = format_activation_signing_payload(payload)?;
    if !kp.verify_bytes(&signing_bytes, &record.signature.signature_b64) {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::InvalidAuthorSignature,
            "ML-DSA-87 signature verification failed on FormatActivationRecord",
        ));
    }
    if let Some(auth) = authority {
        let (policy, _) =
            verify_actor_live_authority(auth, &payload.authorized_by, None, None, None)?;
        if !policy.can_manage_policy {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::PolicyViolation,
                format!(
                    "Format activation signer '{}' lacks canManagePolicy",
                    payload.authorized_by
                ),
            ));
        }
    }
    Ok(hex::encode(fast_sha512(&signing_bytes)))
}

/// Enforce monotonic post-activation protocol downgrade protection (`spec-v1.md` §10.2).
pub fn verify_downgrade_guard(
    activation_log_index: u64,
    min_write_protocol_version: u32,
    submitted_entry_log_index: u64,
    submitted_entry_protocol_version: u32,
) -> Result<(), ChangeSetError> {
    if submitted_entry_log_index >= activation_log_index
        && submitted_entry_protocol_version < min_write_protocol_version
    {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::ProtocolDowngradeForbidden,
            format!(
                "Log entry at index {submitted_entry_log_index} uses protocol v{submitted_entry_protocol_version} < v{min_write_protocol_version} after activation at {activation_log_index}"
            ),
        ));
    }
    Ok(())
}
