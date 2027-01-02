//! `#387` (`ket-change-set-v1`, commit `d6848f3`) aligned signed change-set encoding, real
//! `ML-DSA-87` signing and cold verification, RFC 9162 left-balanced `SHA-512` Merkle trees and
//! inclusion proofs, Base64 JSONL vs raw-signature `KETL1`/`KETL2` compacted binary archives,
//! and selective revert and actor excision verification for issue `#388`.
//!
//! Strictly isolated inside `ket bench` so production write/storage paths and the frozen `#377`
//! v1 budget contract remain untouched until `#387` and `#388` pass rollout review.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ket_core::{
    apply_patch_set, Assumption, CausalPatch, GraphOp, Principal, SemanticGraph, Witness,
};
use ket_crypto::{
    fast_sha512, partition_for_excision_with_base, sign_patch, verify_patch_signature,
    ActorKeyPair, KeyRegistry, LogEntry, PatchLogStore,
};
use ket_lang::{LanguageAdapter, RustLanguageAdapter};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

/// Raw FIPS 204 `ML-DSA-87` signature size in bytes (`fips204::ml_dsa_87::SIG_LEN`).
pub(super) const RAW_ML_DSA_87_SIG_BYTES: u64 = 4_627;

/// Standard padded Base64 length of a 4,627-byte `ML-DSA-87` signature (`ceil(4627/3)*4`).
pub(super) const B64_ML_DSA_87_SIG_BYTES: u64 = 6_172;

/// Base64 inflation overhead per `ML-DSA-87` signature (`6,172 - 4,627 = 1,545 B`).
pub(super) const B64_SIG_INFLATION_BYTES: u64 = B64_ML_DSA_87_SIG_BYTES - RAW_ML_DSA_87_SIG_BYTES;

/// Raw `SHA-512` digest length in bytes.
pub(super) const SHA512_RAW_BYTES: usize = 64;

/// Number of entries per zstd-compressed block in `KETL1` and `KETL2` sealed archives.
pub(super) const SEALED_ENTRIES_PER_BLOCK: usize = 64;

/// Zstd compression level matching production `log_pack.rs`.
pub(super) const SEALED_ZSTD_LEVEL: i32 = 3;

const ML_DSA_CONTEXT: &str = "ket-cnsa-2.0";
const ML_DSA_ALGORITHM: &str = "ML-DSA-87";

const PATCH_DIGEST_DOMAIN_TAG: &[u8] = b"ket-cs-patch-v1:";
const MERKLE_LEAF_DOMAIN_TAG: &[u8] = b"ket-cs-leaf-v1:";
const MERKLE_NODE_DOMAIN_TAG: &[u8] = b"ket-cs-node-v1:";
const CHANGE_SET_ID_DOMAIN_TAG: &[u8] = b"ket-change-set-id-v1:";
const CHANGE_SET_SIGN_DOMAIN_TAG: &[u8] = b"ket-change-set-v1:";
const CHANGE_SET_COSIGN_DOMAIN_TAG: &[u8] = b"ket-change-set-cosign-v1:";
const LOG_ENTRY_V2_DOMAIN_TAG: &[u8] = b"ket-log-entry-v2:";

const KETL1_MAGIC: &[u8; 8] = b"KETL1\0\0\0";
const KETL1_FOOTER_MAGIC: &[u8; 8] = b"KTL1END\0";
const KETL2_MAGIC: &[u8; 8] = b"KETL2\0\0\0";
const KETL2_FOOTER_MAGIC: &[u8; 8] = b"KTL2END\0";
const ARCHIVE_SCHEMA_VERSION_V1: u32 = 1;
const ARCHIVE_SCHEMA_VERSION_V2: u32 = 2;
const FLAG_ZSTD: u32 = 1;

const PER_PATCH_HEADER_LEN: usize = 32;
const PER_PATCH_BLOCK_META_LEN: usize = 168;
const ARCHIVE_FOOTER_LEN: usize = 80;

const CS_HEADER_LEN: usize = 40;
const CS_BLOCK_META_LEN: usize = 184;
const CS_PATCH_INDEX_ENTRY_LEN: usize = 44;

/// Explicit `#387` (`ket-change-set-v1`, commit `d6848f3`) encoding parameters serialized into
/// every `#388` report for full reproducibility and Base64-vs-raw accounting transparency.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct EncodingAssumptions {
    pub(super) spec_status: &'static str,
    pub(super) spec_commit: &'static str,
    pub(super) spec_document: &'static str,
    pub(super) spec_vectors: &'static str,
    pub(super) reconciliation_note: &'static str,
    pub(super) protocol: &'static str,
    pub(super) protocol_version: u32,
    pub(super) signature_algorithm: &'static str,
    pub(super) ml_dsa_context: &'static str,
    pub(super) ml_dsa_87_raw_sig_bytes: u64,
    pub(super) ml_dsa_87_b64_sig_bytes: u64,
    pub(super) ml_dsa_87_b64_inflation_bytes: u64,
    pub(super) hash_algorithm: &'static str,
    pub(super) hash_raw_bytes: usize,
    pub(super) hash_hex_bytes: usize,
    pub(super) patch_digest_domain_tag: &'static str,
    pub(super) merkle_leaf_domain_tag: &'static str,
    pub(super) merkle_node_domain_tag: &'static str,
    pub(super) change_set_id_domain_tag: &'static str,
    pub(super) envelope_domain_tag: &'static str,
    pub(super) cosign_domain_tag: &'static str,
    pub(super) log_entry_v2_domain_tag: &'static str,
    pub(super) merkle_tree_rule: &'static str,
    pub(super) canonical_encoding: &'static str,
    pub(super) pre_compact_wire_encoding: &'static str,
    pub(super) compacted_per_patch_magic: &'static str,
    pub(super) compacted_change_set_magic: &'static str,
    pub(super) compacted_block_entries: usize,
    pub(super) compacted_zstd_level: i32,
    pub(super) raw_signatures_outside_zstd: bool,
    pub(super) compact_proof_header_bytes: usize,
    pub(super) compact_proof_sibling_bytes: usize,
    pub(super) patch_to_envelope_index_entry_bytes: usize,
    pub(super) non_circular_id_rule: &'static str,
    pub(super) bound_envelope_fields: Vec<&'static str>,
    pub(super) application_constraints_default: ApplicationConstraints,
    pub(super) v1_contract_path: &'static str,
    pub(super) v1_contract_unchanged: bool,
    pub(super) v1_current_signed_target_bytes: u64,
    pub(super) v1_current_signed_ceiling_bytes: u64,
    pub(super) successor_envelope_target_bytes: u64,
    pub(super) successor_envelope_ceiling_bytes: u64,
    pub(super) successor_small_patch_target_bytes: u64,
    pub(super) successor_small_patch_ceiling_bytes: u64,
}

impl EncodingAssumptions {
    /// Return the `#387` (`d6848f3`) aligned `ket-change-set-v1` encoding parameters.
    pub(super) fn spec_v1_aligned() -> Self {
        Self {
            spec_status: "aligned-with-387-spec-v1-d6848f3",
            spec_commit: "d6848f3",
            spec_document: "docs/change-sets/spec-v1.md",
            spec_vectors: "docs/change-sets/vectors/v1/vectors.json",
            reconciliation_note: "Aligned to #387 ket-change-set-v1 (d6848f3): JCS-Ket-v1 canonical JSON, RFC 9162 left-balanced SHA-512 Merkle tree, cs1_<128-hex> IDs, exact domain tags, and explicit Base64 wire/JSONL vs raw-signature KETL2 compacted storage accounting.",
            protocol: "ket-change-set-v1",
            protocol_version: 1,
            signature_algorithm: ML_DSA_ALGORITHM,
            ml_dsa_context: ML_DSA_CONTEXT,
            ml_dsa_87_raw_sig_bytes: RAW_ML_DSA_87_SIG_BYTES,
            ml_dsa_87_b64_sig_bytes: B64_ML_DSA_87_SIG_BYTES,
            ml_dsa_87_b64_inflation_bytes: B64_SIG_INFLATION_BYTES,
            hash_algorithm: "SHA-512",
            hash_raw_bytes: SHA512_RAW_BYTES,
            hash_hex_bytes: SHA512_RAW_BYTES * 2,
            patch_digest_domain_tag: "ket-cs-patch-v1:",
            merkle_leaf_domain_tag: "ket-cs-leaf-v1:",
            merkle_node_domain_tag: "ket-cs-node-v1:",
            change_set_id_domain_tag: "ket-change-set-id-v1:",
            envelope_domain_tag: "ket-change-set-v1:",
            cosign_domain_tag: "ket-change-set-cosign-v1:",
            log_entry_v2_domain_tag: "ket-log-entry-v2:",
            merkle_tree_rule: "RFC 9162 left-balanced split (k = largest power of 2 < N)",
            canonical_encoding: "JCS-Ket-v1 (RFC 8785 subset) + KETL2 sealed archive",
            pre_compact_wire_encoding: "JCS-Ket-v1 JSONL with Base64 signatureB64 (6,172 B/sig)",
            compacted_per_patch_magic: "KETL1",
            compacted_change_set_magic: "KETL2",
            compacted_block_entries: SEALED_ENTRIES_PER_BLOCK,
            compacted_zstd_level: SEALED_ZSTD_LEVEL,
            raw_signatures_outside_zstd: true,
            compact_proof_header_bytes: 8,
            compact_proof_sibling_bytes: 1 + SHA512_RAW_BYTES,
            patch_to_envelope_index_entry_bytes: CS_PATCH_INDEX_ENTRY_LEN,
            non_circular_id_rule: "cs1_ || hex_lower(SHA-512(ket-change-set-id-v1: || JCS(ChangeSetHeader)))",
            bound_envelope_fields: vec![
                "applicationConstraints",
                "author",
                "authorizationContext",
                "baseFrontier",
                "goalId",
                "intent",
                "memberCount",
                "membersRootSha512",
                "metadata",
                "parents",
                "principal",
                "protocolVersion",
                "repository",
            ],
            application_constraints_default: ApplicationConstraints::atomic_default(false),
            v1_contract_path: "benchmarks/resources/v1.json",
            v1_contract_unchanged: true,
            v1_current_signed_target_bytes: 5_120,
            v1_current_signed_ceiling_bytes: 6_144,
            successor_envelope_target_bytes: 5_120,
            successor_envelope_ceiling_bytes: 6_144,
            successor_small_patch_target_bytes: 512,
            successor_small_patch_ceiling_bytes: 1_024,
        }
    }
}

/// Canonical `JCS-Ket-v1` (RFC 8785 subset) serializer: recursively sorts all JSON object keys
/// in ascending lexicographic UTF-8/ASCII order and emits compact UTF-8 JSON without whitespace.
pub(super) fn to_jcs_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let raw = serde_json::to_value(value).map_err(|e| format!("JCS value conversion failed: {e}"))?;
    let sorted = sort_json_value(raw)?;
    serde_json::to_vec(&sorted).map_err(|e| format!("JCS serialization failed: {e}"))
}

fn sort_json_value(value: Value) -> Result<Value, String> {
    Ok(match value {
        Value::Object(map) => {
            let mut ordered = BTreeMap::new();
            for (k, v) in map {
                if !k.is_ascii() {
                    return Err("JCS-Ket-v1 requires ASCII keys".into());
                }
                ordered.insert(k, sort_json_value(v)?);
            }
            let mut out = Map::with_capacity(ordered.len());
            for (k, v) in ordered {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items.into_iter().map(sort_json_value).collect::<Result<_, _>>()?,
        ),
        Value::Number(ref n)
            if n.as_i64().is_none_or(|i| i.unsigned_abs() > 9_007_199_254_740_991) =>
        {
            return Err("JCS-Ket-v1 requires safe integers".into());
        }
        other => other,
    })
}

fn domain_prefixed_jcs<T: Serialize>(domain_tag: &[u8], value: &T) -> Result<Vec<u8>, String> {
    if domain_tag.is_empty() {
        return Err("Empty domain-separation tag forbidden".into());
    }
    let jcs = to_jcs_bytes(value)?;
    let mut out = Vec::with_capacity(domain_tag.len() + jcs.len());
    out.extend_from_slice(domain_tag);
    out.extend_from_slice(&jcs);
    Ok(out)
}

/// Repository binding per `#387` §5.3 (`workspaceId == "ket-ws-v1:" + genesisMerkleRootSha512`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RepositoryBinding {
    pub(super) genesis_merkle_root_sha512: String,
    pub(super) workspace_id: String,
}

impl RepositoryBinding {
    /// Construct a valid repository binding from a 128-hex lowercase `SHA-512` genesis root.
    pub(super) fn from_genesis_root(genesis_merkle_root_sha512: String) -> Self {
        let workspace_id = format!("ket-ws-v1:{genesis_merkle_root_sha512}");
        Self {
            genesis_merkle_root_sha512,
            workspace_id,
        }
    }

    /// Derive a 128-hex lowercase `SHA-512` binding from a `SemanticGraph`.
    pub(super) fn from_genesis_graph(genesis: &SemanticGraph) -> Self {
        let digest = hex::encode(fast_sha512(genesis.merkle_root_hex().as_bytes()));
        Self::from_genesis_root(digest)
    }

    fn validate(&self) -> Result<(), String> {
        let _ = decode_sha512_hex(&self.genesis_merkle_root_sha512)?;
        let expected = format!("ket-ws-v1:{}", self.genesis_merkle_root_sha512);
        if self.workspace_id != expected {
            return Err("REPOSITORY_MISMATCH: workspaceId disagrees with genesisMerkleRootSha512".into());
        }
        Ok(())
    }
}

/// Explicit application constraints per `#387` §5.3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ApplicationConstraints {
    pub(super) landing_mode: String,
    pub(super) order_semantics: String,
    pub(super) persistent_grouping: String,
    pub(super) pre_publication_verified: bool,
    pub(super) requires_independent_cosign: bool,
    pub(super) subset_application: String,
}

impl ApplicationConstraints {
    /// Normative v1 application constraints per `#387` §5.3.
    pub(super) fn atomic_default(requires_independent_cosign: bool) -> Self {
        Self {
            landing_mode: "atomic_all".to_owned(),
            order_semantics: "serialization_only_non_causal".to_owned(),
            persistent_grouping: "none".to_owned(),
            pre_publication_verified: true,
            requires_independent_cosign,
            subset_application: "requires_explicit_authorization".to_owned(),
        }
    }

    fn validate(&self) -> Result<(), String> {
        if self.landing_mode != "atomic_all"
            || self.order_semantics != "serialization_only_non_causal"
            || self.persistent_grouping != "none"
            || !self.pre_publication_verified
            || self.subset_application != "requires_explicit_authorization"
        {
            return Err("CONSTRAINT_VIOLATION: invalid applicationConstraints".into());
        }
        Ok(())
    }
}

/// Authorization context per `#387` §5.3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AuthorizationContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) cert_digest_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) cert_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) policy_context_digest_sha512: Option<String>,
    pub(super) solve_mode: String,
    pub(super) target_track: String,
}

/// Layer 0 `MemberPatchPayload` per `#387` §5.1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct MemberPatchPayload {
    pub(super) assumes: Vec<Assumption>,
    pub(super) author: String,
    pub(super) base_frontier: String,
    pub(super) co_signed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) goal_id: Option<String>,
    pub(super) intent: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) metadata: BTreeMap<String, String>,
    pub(super) mutates: Vec<GraphOp>,
    pub(super) parents: Vec<String>,
    pub(super) patch_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) principal: Option<Principal>,
    pub(super) protocol_version: u32,
    pub(super) read_deps: Vec<String>,
    pub(super) removed_witnesses: Vec<String>,
    pub(super) witnesses: Vec<Witness>,
}

impl MemberPatchPayload {
    /// Convert a Ket [`CausalPatch`] into a canonical Layer 0 `MemberPatchPayload`.
    pub(super) fn from_causal_patch(patch: &CausalPatch, base_frontier: &str) -> Self {
        Self {
            assumes: patch.assumes.clone(),
            author: patch.author.clone(),
            base_frontier: base_frontier.to_owned(),
            co_signed: patch.co_signed,
            goal_id: patch.goal_id.clone(),
            intent: patch.intent.clone(),
            metadata: patch.metadata.clone(),
            mutates: patch.mutates.clone(),
            parents: patch.parents.clone(),
            patch_id: patch.id.clone(),
            principal: patch.principal.clone(),
            protocol_version: 1,
            read_deps: patch.read_deps.clone(),
            removed_witnesses: patch.removed_witnesses.clone(),
            witnesses: patch.witnesses.clone(),
        }
    }

    /// Reconstruct an unsigned [`CausalPatch`] for solver/excision replay.
    pub(super) fn to_causal_patch(&self) -> CausalPatch {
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
}

/// Layer 2 `ChangeSetHeader` per `#387` §5.3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ChangeSetHeader {
    pub(super) application_constraints: ApplicationConstraints,
    pub(super) author: String,
    pub(super) authorization_context: AuthorizationContext,
    pub(super) base_frontier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) goal_id: Option<String>,
    pub(super) intent: String,
    pub(super) member_count: u32,
    pub(super) members_root_sha512: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) metadata: BTreeMap<String, String>,
    pub(super) parents: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) principal: Option<Principal>,
    pub(super) protocol_version: u32,
    pub(super) repository: RepositoryBinding,
}

/// Author signature record inside `ChangeSetEnvelope` per `#387` §5.4.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AuthorSignature {
    pub(super) algorithm: String,
    pub(super) ml_dsa_context: String,
    pub(super) signature_b64: String,
    pub(super) signer_public_key_sha512: String,
}

/// Canonical payload signed by an independent co-signer per `#387` §7.1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ChangeSetCosignPayload {
    pub(super) approved_capabilities: Vec<String>,
    pub(super) base_frontier: String,
    pub(super) change_set_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) cosigner_cert_digest_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) cosigner_cert_id: Option<String>,
    pub(super) cosigner_id: String,
    pub(super) member_count: u32,
    pub(super) members_root_sha512: String,
    pub(super) protocol_version: u32,
    pub(super) repository_workspace_id: String,
    pub(super) solve_mode: String,
    pub(super) target_track: String,
}

/// Independent co-signature attached to `ChangeSetEnvelope.cosignatures` per `#387` §7.1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ChangeSetCosignature {
    pub(super) algorithm: String,
    pub(super) cosigner_public_key_sha512: String,
    pub(super) ml_dsa_context: String,
    pub(super) payload: ChangeSetCosignPayload,
    pub(super) signature_b64: String,
}

/// Layer 3 & 4 `ChangeSetEnvelope` per `#387` §5.4 (`cosignatures` omitted when empty).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ChangeSetEnvelope {
    pub(super) author_signature: AuthorSignature,
    pub(super) change_set_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) cosignatures: Vec<ChangeSetCosignature>,
    pub(super) header: ChangeSetHeader,
    pub(super) protocol_version: u32,
}

/// Body hashed by `ket-log-entry-v2:` per `#387` §8.2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct LogEntryV2Body {
    pub(super) envelope: ChangeSetEnvelope,
    pub(super) index: usize,
    pub(super) members: Vec<MemberPatchPayload>,
}

/// Retained `LogEntryV2` audit log record (`schemaVersion: 2` disk framing outside signed body).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ChangeSetLogEntry {
    pub(super) schema_version: u32,
    pub(super) index: usize,
    pub(super) prev_hash: String,
    pub(super) entry_hash: String,
    pub(super) envelope: ChangeSetEnvelope,
    pub(super) members: Vec<MemberPatchPayload>,
}

/// One sibling step in a `#387` RFC 9162 `MemberInclusionProof`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct MerkleSibling {
    pub(super) hash_sha512: String,
    pub(super) side: String,
}

/// Canonical `#387` §5.2 `MemberInclusionProof` authenticating one member against `membersRootSha512`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct MemberInclusionProof {
    pub(super) index: u32,
    pub(super) patch_digest_sha512: String,
    pub(super) patch_id: String,
    pub(super) siblings: Vec<MerkleSibling>,
}

impl MemberInclusionProof {
    /// Encode as canonical `JCS-Ket-v1` wire JSON bytes.
    pub(super) fn encode_jcs_json(&self) -> Result<Vec<u8>, String> {
        to_jcs_bytes(self)
    }

    /// Encode in compact binary form (`index: u32 | member_count: u32 | (side: u8 | raw64) * depth`).
    pub(super) fn encode_compact_binary(&self, member_count: u32) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(8 + self.siblings.len() * (1 + SHA512_RAW_BYTES));
        out.extend_from_slice(&self.index.to_le_bytes());
        out.extend_from_slice(&member_count.to_le_bytes());
        for sib in &self.siblings {
            let side_byte = match sib.side.as_str() {
                "left" => 0u8,
                "right" => 1u8,
                other => return Err(format!("Invalid Merkle sibling side '{other}'")),
            };
            out.push(side_byte);
            out.extend_from_slice(&decode_sha512_hex(&sib.hash_sha512)?);
        }
        Ok(out)
    }

    /// Decode a compact binary inclusion proof.
    pub(super) fn decode_compact_binary(
        bytes: &[u8],
        patch_id: String,
        patch_digest_sha512: String,
    ) -> Result<(Self, u32), String> {
        let step = 1 + SHA512_RAW_BYTES;
        if bytes.len() < 8 || !(bytes.len() - 8).is_multiple_of(step) {
            return Err("INVALID_MERKLE_PROOF: invalid compact binary proof length".into());
        }
        let index = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let member_count = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let count = (bytes.len() - 8) / step;
        let mut siblings = Vec::with_capacity(count);
        for i in 0..count {
            let base = 8 + i * step;
            let side = match bytes[base] {
                0 => "left".to_owned(),
                1 => "right".to_owned(),
                _ => return Err("INVALID_MERKLE_PROOF: invalid compact side byte".into()),
            };
            let hash_sha512 = hex::encode(&bytes[base + 1..base + step]);
            siblings.push(MerkleSibling { hash_sha512, side });
        }
        Ok((
            Self {
                index,
                patch_digest_sha512,
                patch_id,
                siblings,
            },
            member_count,
        ))
    }

    /// Verify against `(member_count, expected_root_hex)` using `#387` §5.2 RFC 9162 rules.
    pub(super) fn verify(&self, member_count: u32, expected_root_hex: &str) -> Result<bool, String> {
        if member_count == 0 || self.index >= member_count {
            return Ok(false);
        }
        let expected_sides = expected_rfc9162_sides(self.index as usize, member_count as usize);
        if self.siblings.len() != expected_sides.len() {
            return Ok(false);
        }
        let digest_bytes = decode_sha512_hex(&self.patch_digest_sha512)?;
        let mut acc = merkle_leaf_hash(self.index, &self.patch_id, &digest_bytes);
        for (sib, &expected_side) in self.siblings.iter().zip(expected_sides.iter()) {
            if sib.side != expected_side {
                return Ok(false);
            }
            let sib_bytes = decode_sha512_hex(&sib.hash_sha512)?;
            acc = if sib.side == "right" {
                merkle_node_hash(&acc, &sib_bytes)
            } else {
                merkle_node_hash(&sib_bytes, &acc)
            };
        }
        Ok(hex::encode(acc) == expected_root_hex)
    }
}

/// Exact component byte breakdown for a sealed `KETL1` per-patch archive.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct PerPatchArchiveAccounting {
    pub(super) total_bytes: u64,
    pub(super) raw_signature_bytes: u64,
    pub(super) compressed_payload_bytes: u64,
    pub(super) index_and_framing_bytes: u64,
    pub(super) entry_count: usize,
    pub(super) block_count: usize,
}

/// Exact component byte breakdown for a sealed `KETL2` change-set archive (`spec-v1.md` §8.2).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct ChangeSetArchiveAccounting {
    pub(super) total_bytes: u64,
    pub(super) raw_envelope_signature_bytes: u64,
    pub(super) compressed_envelope_metadata_bytes: u64,
    pub(super) compressed_member_payload_bytes: u64,
    pub(super) envelope_index_bytes: u64,
    pub(super) patch_to_envelope_index_bytes: u64,
    pub(super) framing_and_footer_bytes: u64,
    pub(super) envelope_total_bytes: u64,
    pub(super) member_total_bytes_excluding_envelope: u64,
    pub(super) change_set_count: usize,
    pub(super) total_member_patches: usize,
    pub(super) block_count: usize,
    pub(super) total_signatures_count: usize,
}

/// Measured results of verifying selective revert and actor excision on retained histories.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct RevertAndExcisionReport {
    pub(super) selective_revert_ok: bool,
    pub(super) selective_revert_envelope_preserved_post_compact: bool,
    pub(super) selective_revert_proofs_verified: usize,
    pub(super) selective_revert_compact_proof_bundle_bytes: u64,
    pub(super) selective_revert_json_proof_bundle_bytes: u64,
    pub(super) actor_excision_ok: bool,
    pub(super) actor_excision_envelope_preserved_post_compact: bool,
    pub(super) actor_excision_excised_patches: usize,
    pub(super) actor_excision_tainted_patches: usize,
    pub(super) actor_excision_surviving_patches: usize,
    pub(super) actor_excision_compact_proof_bundle_bytes: u64,
    pub(super) actor_excision_json_proof_bundle_bytes: u64,
    pub(super) tamper_fail_closed_ok: bool,
    pub(super) spec_v1_vectors_aligned_ok: bool,
}

fn decode_sha512_hex(hex_str: &str) -> Result<[u8; SHA512_RAW_BYTES], String> {
    if hex_str.len() != SHA512_RAW_BYTES * 2
        || !hex_str.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!("Invalid lowercase SHA-512 hex string of length {}", hex_str.len()));
    }
    let bytes = hex::decode(hex_str).map_err(|e| format!("Invalid SHA-512 hex: {e}"))?;
    let mut out = [0u8; SHA512_RAW_BYTES];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, String> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| "Truncated archive u32".to_string())?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Result<u64, String> {
    let slice = bytes
        .get(offset..offset + 8)
        .ok_or_else(|| "Truncated archive u64".to_string())?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

/// Compute `SHA-512(raw2592(pk))` lowercase hex fingerprint for an actor's `ML-DSA-87` public key.
pub(super) fn public_key_sha512_hex(kp: &ActorKeyPair) -> Result<String, String> {
    let raw = B64
        .decode(&kp.public_key_b64)
        .map_err(|e| format!("Decode ML-DSA-87 public key base64: {e}"))?;
    Ok(hex::encode(fast_sha512(&raw)))
}

/// Layer 0 member patch digest: `SHA-512(b"ket-cs-patch-v1:" || JCS(MemberPatchPayload))`.
pub(super) fn member_patch_digest(member: &MemberPatchPayload) -> Result<[u8; SHA512_RAW_BYTES], String> {
    let payload = domain_prefixed_jcs(PATCH_DIGEST_DOMAIN_TAG, member)?;
    Ok(fast_sha512(&payload))
}

/// Layer 1 leaf hash per `#387` §5.2:
/// `SHA-512(b"ket-cs-leaf-v1:" || u32_be(index) || u32_be(len(patchId)) || utf8(patchId) || raw64(patchDigest))`.
pub(super) fn merkle_leaf_hash(
    index: u32,
    patch_id: &str,
    patch_digest: &[u8; SHA512_RAW_BYTES],
) -> [u8; SHA512_RAW_BYTES] {
    let id_bytes = patch_id.as_bytes();
    let mut hasher = Sha512::new();
    hasher.update(MERKLE_LEAF_DOMAIN_TAG);
    hasher.update(index.to_be_bytes());
    hasher.update((id_bytes.len() as u32).to_be_bytes());
    hasher.update(id_bytes);
    hasher.update(patch_digest);
    hasher.finalize().into()
}

/// Layer 1 internal node hash per `#387` §5.2: `SHA-512(b"ket-cs-node-v1:" || raw64(left) || raw64(right))`.
fn merkle_node_hash(
    left: &[u8; SHA512_RAW_BYTES],
    right: &[u8; SHA512_RAW_BYTES],
) -> [u8; SHA512_RAW_BYTES] {
    let mut hasher = Sha512::new();
    hasher.update(MERKLE_NODE_DOMAIN_TAG);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

const fn largest_power_of_two_less_than(n: usize) -> usize {
    1usize << (n - 1).ilog2()
}

/// RFC 9162 left-balanced Merkle Tree Hash (`MTH`) per `#387` §5.2.
pub(super) fn rfc9162_mth(leaves: &[[u8; SHA512_RAW_BYTES]]) -> Result<[u8; SHA512_RAW_BYTES], String> {
    match leaves.len() {
        0 => Err("EMPTY_CHANGE_SET: cannot compute Merkle root of zero leaves".into()),
        1 => Ok(leaves[0]),
        n => {
            let k = largest_power_of_two_less_than(n);
            let left = rfc9162_mth(&leaves[..k])?;
            let right = rfc9162_mth(&leaves[k..])?;
            Ok(merkle_node_hash(&left, &right))
        }
    }
}

fn rfc9162_path(
    index: usize,
    leaves: &[[u8; SHA512_RAW_BYTES]],
) -> Result<Vec<MerkleSibling>, String> {
    let n = leaves.len();
    if n <= 1 {
        return Ok(Vec::new());
    }
    let k = largest_power_of_two_less_than(n);
    if index < k {
        let mut path = rfc9162_path(index, &leaves[..k])?;
        let right = rfc9162_mth(&leaves[k..])?;
        path.push(MerkleSibling {
            hash_sha512: hex::encode(right),
            side: "right".to_owned(),
        });
        Ok(path)
    } else {
        let mut path = rfc9162_path(index - k, &leaves[k..])?;
        let left = rfc9162_mth(&leaves[..k])?;
        path.push(MerkleSibling {
            hash_sha512: hex::encode(left),
            side: "left".to_owned(),
        });
        Ok(path)
    }
}

fn expected_rfc9162_sides(index: usize, n: usize) -> Vec<&'static str> {
    if n <= 1 {
        return Vec::new();
    }
    let k = largest_power_of_two_less_than(n);
    if index < k {
        let mut sides = expected_rfc9162_sides(index, k);
        sides.push("right");
        sides
    } else {
        let mut sides = expected_rfc9162_sides(index - k, n - k);
        sides.push("left");
        sides
    }
}

/// Generate a `#387` §5.2 RFC 9162 `MemberInclusionProof` for `leaf_index` in `entry`.
pub(super) fn generate_inclusion_proof(
    entry: &ChangeSetLogEntry,
    leaf_index: usize,
) -> Result<MemberInclusionProof, String> {
    if leaf_index >= entry.members.len() {
        return Err(format!(
            "INVALID_MERKLE_PROOF: leaf index {leaf_index} >= {}",
            entry.members.len()
        ));
    }
    let mut digests = Vec::with_capacity(entry.members.len());
    let mut leaves = Vec::with_capacity(entry.members.len());
    for (idx, member) in entry.members.iter().enumerate() {
        let d = member_patch_digest(member)?;
        leaves.push(merkle_leaf_hash(idx as u32, &member.patch_id, &d));
        digests.push(d);
    }
    let siblings = rfc9162_path(leaf_index, &leaves)?;
    Ok(MemberInclusionProof {
        index: u32::try_from(leaf_index).map_err(|_| "leaf index overflow")?,
        patch_digest_sha512: hex::encode(digests[leaf_index]),
        patch_id: entry.members[leaf_index].patch_id.clone(),
        siblings,
    })
}

/// Layer 3a non-circular `changeSetId`: `"cs1_" || hex_lower(SHA-512("ket-change-set-id-v1:" || JCS(header)))`.
pub(super) fn derive_change_set_id(header: &ChangeSetHeader) -> Result<String, String> {
    let payload = domain_prefixed_jcs(CHANGE_SET_ID_DOMAIN_TAG, header)?;
    Ok(format!("cs1_{}", hex::encode(fast_sha512(&payload))))
}

/// Layer 3b canonical author signing payload: `b"ket-change-set-v1:" || JCS(header)`.
pub(super) fn canonical_author_signing_payload(header: &ChangeSetHeader) -> Result<Vec<u8>, String> {
    domain_prefixed_jcs(CHANGE_SET_SIGN_DOMAIN_TAG, header)
}

/// Layer 4 canonical co-sign payload: `b"ket-change-set-cosign-v1:" || JCS(payload)`.
pub(super) fn canonical_cosign_payload(payload: &ChangeSetCosignPayload) -> Result<Vec<u8>, String> {
    domain_prefixed_jcs(CHANGE_SET_COSIGN_DOMAIN_TAG, payload)
}

/// Sign one `#387` `ket-change-set-v1` single-author change set using real FIPS 204 `ML-DSA-87`.
#[allow(clippy::too_many_arguments)]
pub(super) fn sign_change_set(
    keypair: &ActorKeyPair,
    repository: &RepositoryBinding,
    base_frontier: &str,
    parents: Vec<String>,
    intent: &str,
    target_track: &str,
    solve_mode: &str,
    raw_patches: &[CausalPatch],
    cosigner: Option<&ActorKeyPair>,
) -> Result<(ChangeSetEnvelope, Vec<MemberPatchPayload>, f64), String> {
    if raw_patches.is_empty() {
        return Err("EMPTY_CHANGE_SET: cannot sign empty change set".into());
    }
    if raw_patches.len() > 1024 {
        return Err("MEMBER_COUNT_EXCEEDED: max 1024 members per change set".into());
    }
    repository.validate()?;
    let mut seen_ids = BTreeSet::new();
    for patch in raw_patches {
        if patch.author != keypair.actor_id {
            return Err(format!(
                "CROSS_AUTHOR_MEMBER: patch '{}' authored by '{}' cannot be signed by '{}'",
                patch.id, patch.author, keypair.actor_id
            ));
        }
        if !seen_ids.insert(patch.id.as_str()) {
            return Err(format!("DUPLICATE_PATCH_ID: {}", patch.id));
        }
    }

    let start = Instant::now();
    let mut members = Vec::with_capacity(raw_patches.len());
    let mut leaves = Vec::with_capacity(raw_patches.len());
    let mut any_cosigned = cosigner.is_some();
    for (idx, patch) in raw_patches.iter().enumerate() {
        let member = MemberPatchPayload::from_causal_patch(patch, base_frontier);
        any_cosigned |= member.co_signed;
        let digest = member_patch_digest(&member)?;
        leaves.push(merkle_leaf_hash(idx as u32, &member.patch_id, &digest));
        members.push(member);
    }
    let members_root_sha512 = hex::encode(rfc9162_mth(&leaves)?);
    let principal = raw_patches.first().and_then(|p| p.principal.clone());
    let goal_id = raw_patches.first().and_then(|p| p.goal_id.clone());

    let header = ChangeSetHeader {
        application_constraints: ApplicationConstraints::atomic_default(any_cosigned),
        author: keypair.actor_id.clone(),
        authorization_context: AuthorizationContext {
            cert_digest_sha256: None,
            cert_id: None,
            policy_context_digest_sha512: None,
            solve_mode: solve_mode.to_owned(),
            target_track: target_track.to_owned(),
        },
        base_frontier: base_frontier.to_owned(),
        goal_id,
        intent: intent.to_owned(),
        member_count: u32::try_from(members.len()).map_err(|_| "member_count overflow")?,
        members_root_sha512: members_root_sha512.clone(),
        metadata: BTreeMap::new(),
        parents,
        principal,
        protocol_version: 1,
        repository: repository.clone(),
    };
    let change_set_id = derive_change_set_id(&header)?;
    let signing_payload = canonical_author_signing_payload(&header)?;
    let signature_b64 = keypair.sign_bytes(&signing_payload)?;
    let signer_public_key_sha512 = public_key_sha512_hex(keypair)?;

    let mut cosignatures = Vec::new();
    if let Some(reviewer) = cosigner {
        if reviewer.actor_id == keypair.actor_id {
            return Err("SELF_COSIGN_FORBIDDEN: cosigner equals author".into());
        }
        let cosigner_pk_sha512 = public_key_sha512_hex(reviewer)?;
        if cosigner_pk_sha512 == signer_public_key_sha512 {
            return Err("COSIGNER_KEY_ALIAS_FORBIDDEN: cosigner shares author public key".into());
        }
        let cosign_payload = ChangeSetCosignPayload {
            approved_capabilities: vec!["effects".to_owned(), "track_landing".to_owned()],
            base_frontier: base_frontier.to_owned(),
            change_set_id: change_set_id.clone(),
            cosigner_cert_digest_sha256: None,
            cosigner_cert_id: None,
            cosigner_id: reviewer.actor_id.clone(),
            member_count: header.member_count,
            members_root_sha512,
            protocol_version: 1,
            repository_workspace_id: repository.workspace_id.clone(),
            solve_mode: solve_mode.to_owned(),
            target_track: target_track.to_owned(),
        };
        let cs_bytes = canonical_cosign_payload(&cosign_payload)?;
        let cs_sig = reviewer.sign_bytes(&cs_bytes)?;
        cosignatures.push(ChangeSetCosignature {
            algorithm: ML_DSA_ALGORITHM.to_owned(),
            cosigner_public_key_sha512: cosigner_pk_sha512,
            ml_dsa_context: ML_DSA_CONTEXT.to_owned(),
            payload: cosign_payload,
            signature_b64: cs_sig,
        });
    }

    let elapsed_us = start.elapsed().as_secs_f64() * 1e6;
    Ok((
        ChangeSetEnvelope {
            author_signature: AuthorSignature {
                algorithm: ML_DSA_ALGORITHM.to_owned(),
                ml_dsa_context: ML_DSA_CONTEXT.to_owned(),
                signature_b64,
                signer_public_key_sha512,
            },
            change_set_id,
            cosignatures,
            header,
            protocol_version: 1,
        },
        members,
        elapsed_us,
    ))
}

/// Compute `#387` §8.2 `ket-log-entry-v2:` audit log chain hash.
pub(super) fn compute_log_entry_v2_hash(
    prev_hash: &str,
    index: usize,
    envelope: &ChangeSetEnvelope,
    members: &[MemberPatchPayload],
) -> Result<String, String> {
    let body = LogEntryV2Body {
        envelope: envelope.clone(),
        index,
        members: members.to_vec(),
    };
    let body_jcs = to_jcs_bytes(&body)?;
    let mut preimage =
        Vec::with_capacity(LOG_ENTRY_V2_DOMAIN_TAG.len() + prev_hash.len() + 1 + body_jcs.len());
    preimage.extend_from_slice(LOG_ENTRY_V2_DOMAIN_TAG);
    preimage.extend_from_slice(prev_hash.as_bytes());
    preimage.push(b'|');
    preimage.extend_from_slice(&body_jcs);
    Ok(hex::encode(fast_sha512(&preimage)))
}

/// Verify a `#387` `ChangeSetEnvelope` (including author ML-DSA-87 signature, public key
/// fingerprint, non-circular `changeSetId`, constraints, and any independent co-signatures).
pub(super) fn verify_change_set_envelope(
    envelope: &ChangeSetEnvelope,
    registry: &KeyRegistry,
) -> Result<(), String> {
    if envelope.protocol_version != 1 || envelope.header.protocol_version != 1 {
        return Err("UNSUPPORTED_PROTOCOL_VERSION".into());
    }
    if envelope.header.member_count == 0 {
        return Err("EMPTY_CHANGE_SET".into());
    }
    if envelope.header.member_count > 1024 {
        return Err("MEMBER_COUNT_EXCEEDED".into());
    }
    envelope.header.repository.validate()?;
    envelope.header.application_constraints.validate()?;

    let expected_id = derive_change_set_id(&envelope.header)?;
    if envelope.change_set_id != expected_id {
        return Err("CHANGE_SET_ID_MISMATCH".into());
    }
    if envelope.author_signature.algorithm != ML_DSA_ALGORITHM
        || envelope.author_signature.ml_dsa_context != ML_DSA_CONTEXT
    {
        return Err("MISSING_OR_INVALID_SIGNATURE: wrong algorithm or context".into());
    }
    let signer = registry
        .get(&envelope.header.author)
        .ok_or_else(|| format!("Unknown change-set author '{}'", envelope.header.author))?;
    let expected_pk_sha512 = public_key_sha512_hex(signer)?;
    if envelope.author_signature.signer_public_key_sha512 != expected_pk_sha512 {
        return Err("MISSING_OR_INVALID_SIGNATURE: signerPublicKeySha512 mismatch".into());
    }
    let payload = canonical_author_signing_payload(&envelope.header)?;
    if !signer.verify_bytes(&payload, &envelope.author_signature.signature_b64) {
        return Err(format!(
            "INVALID_AUTHOR_SIGNATURE for change set '{}'",
            envelope.change_set_id
        ));
    }

    if envelope.header.application_constraints.requires_independent_cosign
        && envelope.cosignatures.is_empty()
    {
        return Err("MISSING_OR_INVALID_SIGNATURE: required independent cosignature absent".into());
    }
    for cosig in &envelope.cosignatures {
        if cosig.algorithm != ML_DSA_ALGORITHM || cosig.ml_dsa_context != ML_DSA_CONTEXT {
            return Err("INVALID_COSIGNATURE: wrong algorithm or context".into());
        }
        if cosig.payload.cosigner_id == envelope.header.author {
            return Err("SELF_COSIGN_FORBIDDEN".into());
        }
        if cosig.cosigner_public_key_sha512 == envelope.author_signature.signer_public_key_sha512 {
            return Err("COSIGNER_KEY_ALIAS_FORBIDDEN".into());
        }
        if cosig.payload.protocol_version != 1
            || cosig.payload.change_set_id != envelope.change_set_id
            || cosig.payload.members_root_sha512 != envelope.header.members_root_sha512
            || cosig.payload.member_count != envelope.header.member_count
            || cosig.payload.repository_workspace_id != envelope.header.repository.workspace_id
            || cosig.payload.base_frontier != envelope.header.base_frontier
            || cosig.payload.target_track != envelope.header.authorization_context.target_track
            || cosig.payload.solve_mode != envelope.header.authorization_context.solve_mode
        {
            return Err("INVALID_COSIGNATURE: bound fields disagree with header".into());
        }
        let reviewer = registry
            .get(&cosig.payload.cosigner_id)
            .ok_or_else(|| format!("Unknown cosigner '{}'", cosig.payload.cosigner_id))?;
        let reviewer_pk_sha512 = public_key_sha512_hex(reviewer)?;
        if cosig.cosigner_public_key_sha512 != reviewer_pk_sha512 {
            return Err("INVALID_COSIGNATURE: cosignerPublicKeySha512 mismatch".into());
        }
        let cs_bytes = canonical_cosign_payload(&cosig.payload)?;
        if !reviewer.verify_bytes(&cs_bytes, &cosig.signature_b64) {
            return Err("INVALID_COSIGNATURE: ML-DSA-87 verification failed".into());
        }
    }
    Ok(())
}

/// Sign every patch independently using Ket's current per-patch `ML-DSA-87` format.
pub(super) fn sign_per_patch_log(
    keypair: &ActorKeyPair,
    raw_patches: &[CausalPatch],
    prev_hash: &mut String,
    next_index: &mut usize,
) -> Result<(Vec<LogEntry>, f64), String> {
    let start = Instant::now();
    let mut entries = Vec::with_capacity(raw_patches.len());
    for raw in raw_patches {
        let mut p = raw.clone();
        p.signature = None;
        let _ = sign_patch(&mut p, keypair)?;
        let entry_hash = PatchLogStore::compute_entry_hash(prev_hash, &p)?;
        entries.push(LogEntry {
            index: *next_index,
            prev_hash: prev_hash.clone(),
            entry_hash: entry_hash.clone(),
            patch: p,
        });
        *prev_hash = entry_hash;
        *next_index += 1;
    }
    let elapsed_us = start.elapsed().as_secs_f64() * 1e6;
    Ok((entries, elapsed_us))
}

/// Serialize per-patch log entries to JSONL bytes (Base64 pre-compaction baseline).
pub(super) fn encode_per_patch_jsonl(entries: &[LogEntry]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(entries.len() * 7_500);
    for entry in entries {
        serde_json::to_writer(&mut out, entry).map_err(|e| format!("JSONL encode failed: {e}"))?;
        out.push(b'\n');
    }
    Ok(out)
}

/// Serialize `#387` `LogEntryV2` change-set entries to canonical `JCS-Ket-v1` JSONL bytes
/// (Base64 pre-compaction wire/append-tail storage).
pub(super) fn encode_change_set_jsonl(entries: &[ChangeSetLogEntry]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(entries.len() * 9_000);
    for entry in entries {
        let jcs = to_jcs_bytes(entry)?;
        out.extend_from_slice(&jcs);
        out.push(b'\n');
    }
    Ok(out)
}

struct PerPatchBlockRaw {
    compressed: Vec<u8>,
    uncompressed_len: u32,
    raw_sigs: Vec<u8>,
    prev_hash: [u8; 64],
    tip_hash: [u8; 64],
    start_index: u64,
    count: u32,
}

/// Seal per-patch `LogEntry` records into a verified `KETL1` binary archive matching production
/// `log_pack.rs` (raw decoded `ML-DSA-87` signatures stored outside zstd level-3 64-entry blocks).
pub(super) fn encode_per_patch_sealed_archive(
    entries: &[LogEntry],
) -> Result<(Vec<u8>, PerPatchArchiveAccounting, f64), String> {
    if entries.is_empty() {
        return Err("Cannot seal empty per-patch log".into());
    }
    let start = Instant::now();
    let chunks: Vec<&[LogEntry]> = entries.chunks(SEALED_ENTRIES_PER_BLOCK).collect();
    let mut blocks: Vec<PerPatchBlockRaw> = Vec::with_capacity(chunks.len());
    let mut total_compressed_payload = 0u64;
    let mut total_raw_sigs = 0u64;

    for (chunk_idx, slice) in chunks.iter().enumerate() {
        let start_index = (chunk_idx * SEALED_ENTRIES_PER_BLOCK) as u64;
        let prev_hash = decode_sha512_hex(&slice[0].prev_hash)?;
        let tip_hash = decode_sha512_hex(&slice[slice.len() - 1].entry_hash)?;
        let mut raw_payload = Vec::with_capacity(slice.len() * 512);
        let mut raw_sigs = Vec::with_capacity(slice.len() * (RAW_ML_DSA_87_SIG_BYTES as usize));
        for entry in *slice {
            let mut stripped = entry.patch.clone();
            let mut flags = 0u8;
            let mut sig_len = 0u32;
            if let Some(sig) = stripped.signature.as_deref() {
                let decoded = B64
                    .decode(sig)
                    .map_err(|e| format!("Decode patch signature: {e}"))?;
                sig_len = u32::try_from(decoded.len()).map_err(|_| "sig_len overflow")?;
                raw_sigs.extend_from_slice(&decoded);
                stripped.signature = None;
                flags |= 1;
            }
            let patch_json = serde_json::to_vec(&stripped)
                .map_err(|e| format!("Serialize patch {}: {e}", entry.patch.id))?;
            let patch_len = u32::try_from(patch_json.len()).map_err(|_| "patch_len overflow")?;
            raw_payload.push(flags);
            if (flags & 1) != 0 {
                raw_payload.extend_from_slice(&sig_len.to_le_bytes());
            }
            raw_payload.extend_from_slice(&patch_len.to_le_bytes());
            raw_payload.extend_from_slice(&patch_json);
        }
        let uncompressed_len =
            u32::try_from(raw_payload.len()).map_err(|_| "block uncompressed overflow")?;
        let compressed = ket_lang::zstd_compress_block(&raw_payload, SEALED_ZSTD_LEVEL)?;
        total_compressed_payload += compressed.len() as u64;
        total_raw_sigs += raw_sigs.len() as u64;
        blocks.push(PerPatchBlockRaw {
            compressed,
            uncompressed_len,
            raw_sigs,
            prev_hash,
            tip_hash,
            start_index,
            count: slice.len() as u32,
        });
    }

    let mut cur_offset = PER_PATCH_HEADER_LEN as u64;
    let mut meta_table = Vec::with_capacity(blocks.len() * PER_PATCH_BLOCK_META_LEN);
    let mut body = Vec::new();
    for b in &blocks {
        let payload_offset = cur_offset;
        body.extend_from_slice(&b.compressed);
        cur_offset += b.compressed.len() as u64;
        let sigs_offset = cur_offset;
        body.extend_from_slice(&b.raw_sigs);
        cur_offset += b.raw_sigs.len() as u64;

        meta_table.extend_from_slice(&b.start_index.to_le_bytes());
        meta_table.extend_from_slice(&b.count.to_le_bytes());
        meta_table.extend_from_slice(&payload_offset.to_le_bytes());
        meta_table.extend_from_slice(&(b.compressed.len() as u32).to_le_bytes());
        meta_table.extend_from_slice(&b.uncompressed_len.to_le_bytes());
        meta_table.extend_from_slice(&sigs_offset.to_le_bytes());
        meta_table.extend_from_slice(&(b.raw_sigs.len() as u32).to_le_bytes());
        meta_table.extend_from_slice(&b.prev_hash);
        meta_table.extend_from_slice(&b.tip_hash);
    }
    let index_offset = cur_offset;
    let mut buf = Vec::with_capacity(
        PER_PATCH_HEADER_LEN + body.len() + meta_table.len() + ARCHIVE_FOOTER_LEN,
    );
    buf.extend_from_slice(KETL1_MAGIC);
    buf.extend_from_slice(&ARCHIVE_SCHEMA_VERSION_V1.to_le_bytes());
    buf.extend_from_slice(&FLAG_ZSTD.to_le_bytes());
    buf.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    buf.extend_from_slice(&(blocks.len() as u32).to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&body);
    buf.extend_from_slice(&meta_table);
    buf.extend_from_slice(&index_offset.to_le_bytes());
    let file_sha512 = fast_sha512(&buf);
    buf.extend_from_slice(&file_sha512);
    buf.extend_from_slice(KETL1_FOOTER_MAGIC);

    let index_and_framing =
        (PER_PATCH_HEADER_LEN + meta_table.len() + ARCHIVE_FOOTER_LEN) as u64;
    let accounting = PerPatchArchiveAccounting {
        total_bytes: buf.len() as u64,
        raw_signature_bytes: total_raw_sigs,
        compressed_payload_bytes: total_compressed_payload,
        index_and_framing_bytes: index_and_framing,
        entry_count: entries.len(),
        block_count: blocks.len(),
    };
    let elapsed_us = start.elapsed().as_secs_f64() * 1e6;
    Ok((buf, accounting, elapsed_us))
}

/// Sequentially replay committed patches in log order onto `genesis`, failing on any conflict.
pub(super) fn replay_patches_sequentially(
    genesis: &SemanticGraph,
    patches: &[CausalPatch],
) -> Result<SemanticGraph, String> {
    let mut graph = genesis.clone();
    for patch in patches {
        let applied = apply_patch_set(&graph, std::slice::from_ref(patch));
        if !applied.superpositions.is_empty()
            || !applied.causal_conflicts.is_empty()
            || !applied.structural_conflicts.is_empty()
        {
            return Err(format!(
                "Conflict while replaying committed patch '{}'",
                patch.id
            ));
        }
        graph = applied.graph;
    }
    Ok(graph)
}

/// Cold-verify a sealed `KETL1` per-patch archive: `SHA-512` footer, zstd decode, hash chain,
/// real `ML-DSA-87` signature verification on every patch, and full historical replay.
pub(super) fn cold_verify_per_patch_archive(
    archive: &[u8],
    registry: &KeyRegistry,
    genesis: &SemanticGraph,
) -> Result<(SemanticGraph, Vec<LogEntry>, f64), String> {
    let start = Instant::now();
    if archive.len() < PER_PATCH_HEADER_LEN + ARCHIVE_FOOTER_LEN {
        return Err("Truncated per-patch archive".into());
    }
    if &archive[0..8] != KETL1_MAGIC {
        return Err("Invalid KETL1 magic".into());
    }
    let version = read_u32_le(archive, 8)?;
    if version != ARCHIVE_SCHEMA_VERSION_V1 {
        return Err(format!("Unsupported KETL1 schema version {version}"));
    }
    let footer_start = archive.len() - ARCHIVE_FOOTER_LEN;
    if &archive[footer_start + 72..footer_start + 80] != KETL1_FOOTER_MAGIC {
        return Err("Invalid KETL1 footer magic".into());
    }
    let declared_sha512 = &archive[footer_start + 8..footer_start + 72];
    let actual_sha512 = fast_sha512(&archive[..footer_start + 8]);
    if actual_sha512.as_slice() != declared_sha512 {
        return Err("KETL1 SHA-512 integrity check failed".into());
    }

    let entry_count = usize::try_from(read_u64_le(archive, 16)?).map_err(|_| "count overflow")?;
    let block_count = read_u32_le(archive, 24)? as usize;
    let index_offset = usize::try_from(read_u64_le(archive, footer_start)?).map_err(|_| "offset")?;
    if index_offset + block_count * PER_PATCH_BLOCK_META_LEN != footer_start {
        return Err("KETL1 layout mismatch".into());
    }

    let mut entries = Vec::with_capacity(entry_count);
    let mut expected_prev = PatchLogStore::genesis_hash();
    for b in 0..block_count {
        let base = index_offset + b * PER_PATCH_BLOCK_META_LEN;
        let start_idx = read_u64_le(archive, base)? as usize;
        let count = read_u32_le(archive, base + 8)? as usize;
        let payload_off = read_u64_le(archive, base + 12)? as usize;
        let payload_compressed_len = read_u32_le(archive, base + 20)? as usize;
        let payload_raw_len = read_u32_le(archive, base + 24)? as usize;
        let sigs_off = read_u64_le(archive, base + 28)? as usize;
        let sigs_len = read_u32_le(archive, base + 36)? as usize;
        let block_prev = hex::encode(&archive[base + 40..base + 104]);
        let block_tip = hex::encode(&archive[base + 104..base + 168]);
        if block_prev != expected_prev {
            return Err("KETL1 block prev_hash chain broken".into());
        }
        let raw_payload = ket_lang::zstd_decompress_block(
            &archive[payload_off..payload_off + payload_compressed_len],
            payload_raw_len,
        )?;
        let raw_sigs = &archive[sigs_off..sigs_off + sigs_len];

        let mut pos = 0usize;
        let mut sig_pos = 0usize;
        let mut prev = block_prev;
        for offset in 0..count {
            let flags = *raw_payload.get(pos).ok_or("Truncated KETL1 entry flags")?;
            pos += 1;
            let sig = if (flags & 1) != 0 {
                let slen = read_u32_le(&raw_payload, pos)? as usize;
                pos += 4;
                let sbytes = raw_sigs
                    .get(sig_pos..sig_pos + slen)
                    .ok_or("Truncated KETL1 sig stream")?;
                sig_pos += slen;
                Some(B64.encode(sbytes))
            } else {
                None
            };
            let plen = read_u32_le(&raw_payload, pos)? as usize;
            pos += 4;
            let mut patch: CausalPatch = serde_json::from_slice(&raw_payload[pos..pos + plen])
                .map_err(|e| format!("Decode KETL1 patch: {e}"))?;
            pos += plen;
            patch.signature = sig;

            let signer = registry
                .get(&patch.author)
                .ok_or_else(|| format!("Unknown patch author '{}'", patch.author))?;
            if !verify_patch_signature(&patch, signer) {
                return Err(format!("ML-DSA-87 signature verification failed for {}", patch.id));
            }
            let entry_hash = PatchLogStore::compute_entry_hash(&prev, &patch)?;
            entries.push(LogEntry {
                index: start_idx + offset,
                prev_hash: prev,
                entry_hash: entry_hash.clone(),
                patch,
            });
            prev = entry_hash;
        }
        if prev != block_tip {
            return Err("KETL1 block tip hash mismatch".into());
        }
        expected_prev = prev;
    }

    let patches: Vec<CausalPatch> = entries.iter().map(|e| e.patch.clone()).collect();
    let replayed = replay_patches_sequentially(genesis, &patches)?;
    let elapsed_us = start.elapsed().as_secs_f64() * 1e6;
    Ok((replayed, entries, elapsed_us))
}

struct CsBlockRaw {
    start_index: u64,
    entry_count: u32,
    env_compressed: Vec<u8>,
    env_uncompressed_len: u32,
    members_compressed: Vec<u8>,
    members_uncompressed_len: u32,
    raw_sigs: Vec<u8>,
    prev_hash: [u8; 64],
    tip_hash: [u8; 64],
}

/// Seal `#387` `LogEntryV2` change-set entries into a verified `KETL2` binary archive storing
/// raw decoded `ML-DSA-87` author signatures and co-signatures outside zstd level-3 blocks
/// (eliminating Base64 inflation) while separating compressed envelopes, member payloads, and indexes.
pub(super) fn encode_change_set_sealed_archive(
    entries: &[ChangeSetLogEntry],
) -> Result<(Vec<u8>, ChangeSetArchiveAccounting, f64), String> {
    if entries.is_empty() {
        return Err("Cannot seal empty change-set log".into());
    }
    let start = Instant::now();
    let chunks: Vec<&[ChangeSetLogEntry]> = entries.chunks(SEALED_ENTRIES_PER_BLOCK).collect();

    let mut blocks = Vec::with_capacity(chunks.len());
    let mut patch_index_raw = Vec::new();
    let mut total_env_compressed = 0u64;
    let mut total_members_compressed = 0u64;
    let mut total_raw_sigs = 0u64;
    let mut total_member_patches = 0usize;
    let mut total_signatures_count = 0usize;

    for (chunk_idx, slice) in chunks.iter().enumerate() {
        let start_index = (chunk_idx * SEALED_ENTRIES_PER_BLOCK) as u64;
        let prev_hash = decode_sha512_hex(&slice[0].prev_hash)?;
        let tip_hash = decode_sha512_hex(&slice[slice.len() - 1].entry_hash)?;
        let mut raw_env_stream = Vec::with_capacity(slice.len() * 1_024);
        let mut raw_member_stream = Vec::with_capacity(slice.len() * 1_024);
        let mut raw_sigs = Vec::with_capacity(slice.len() * (RAW_ML_DSA_87_SIG_BYTES as usize));

        for entry in *slice {
            let mut stripped_env = entry.envelope.clone();
            let sig_bytes = B64
                .decode(&stripped_env.author_signature.signature_b64)
                .map_err(|e| format!("Decode author signature: {e}"))?;
            let sig_len = u32::try_from(sig_bytes.len()).map_err(|_| "sig_len overflow")?;
            raw_sigs.extend_from_slice(&sig_bytes);
            total_signatures_count += 1;
            stripped_env.author_signature.signature_b64.clear();

            let cosig_count =
                u32::try_from(stripped_env.cosignatures.len()).map_err(|_| "cosig count overflow")?;
            let mut cosig_lens = Vec::with_capacity(stripped_env.cosignatures.len());
            for cosig in &mut stripped_env.cosignatures {
                let raw_csig = B64
                    .decode(&cosig.signature_b64)
                    .map_err(|e| format!("Decode cosignature: {e}"))?;
                cosig_lens.push(u32::try_from(raw_csig.len()).map_err(|_| "cosig len overflow")?);
                raw_sigs.extend_from_slice(&raw_csig);
                total_signatures_count += 1;
                cosig.signature_b64.clear();
            }

            let env_jcs = to_jcs_bytes(&stripped_env)?;
            let env_len = u32::try_from(env_jcs.len()).map_err(|_| "env_len overflow")?;
            raw_env_stream.extend_from_slice(&sig_len.to_le_bytes());
            raw_env_stream.extend_from_slice(&cosig_count.to_le_bytes());
            for clen in cosig_lens {
                raw_env_stream.extend_from_slice(&clen.to_le_bytes());
            }
            raw_env_stream.extend_from_slice(&env_len.to_le_bytes());
            raw_env_stream.extend_from_slice(&env_jcs);

            let mcount = u32::try_from(entry.members.len()).map_err(|_| "member count overflow")?;
            raw_member_stream.extend_from_slice(&mcount.to_le_bytes());
            for (m_idx, member) in entry.members.iter().enumerate() {
                let member_jcs = to_jcs_bytes(member)?;
                let plen = u32::try_from(member_jcs.len()).map_err(|_| "member len overflow")?;
                raw_member_stream.extend_from_slice(&(m_idx as u32).to_le_bytes());
                raw_member_stream.extend_from_slice(&plen.to_le_bytes());
                raw_member_stream.extend_from_slice(&member_jcs);

                let patch_id_hash = fast_sha512(member.patch_id.as_bytes());
                patch_index_raw.extend_from_slice(&patch_id_hash[..32]);
                patch_index_raw.extend_from_slice(&(entry.index as u64).to_le_bytes());
                patch_index_raw.extend_from_slice(&(m_idx as u32).to_le_bytes());
                total_member_patches += 1;
            }
        }

        let env_uncompressed_len =
            u32::try_from(raw_env_stream.len()).map_err(|_| "env block overflow")?;
        let members_uncompressed_len =
            u32::try_from(raw_member_stream.len()).map_err(|_| "member block overflow")?;
        let env_compressed = ket_lang::zstd_compress_block(&raw_env_stream, SEALED_ZSTD_LEVEL)?;
        let members_compressed =
            ket_lang::zstd_compress_block(&raw_member_stream, SEALED_ZSTD_LEVEL)?;
        total_env_compressed += env_compressed.len() as u64;
        total_members_compressed += members_compressed.len() as u64;
        total_raw_sigs += raw_sigs.len() as u64;
        blocks.push(CsBlockRaw {
            start_index,
            entry_count: slice.len() as u32,
            env_compressed,
            env_uncompressed_len,
            members_compressed,
            members_uncompressed_len,
            raw_sigs,
            prev_hash,
            tip_hash,
        });
    }

    let mut cur_offset = CS_HEADER_LEN as u64;
    let mut meta_table = Vec::with_capacity(blocks.len() * CS_BLOCK_META_LEN);
    let mut body = Vec::new();
    for b in &blocks {
        let env_offset = cur_offset;
        body.extend_from_slice(&b.env_compressed);
        cur_offset += b.env_compressed.len() as u64;

        let members_offset = cur_offset;
        body.extend_from_slice(&b.members_compressed);
        cur_offset += b.members_compressed.len() as u64;

        let sigs_offset = cur_offset;
        body.extend_from_slice(&b.raw_sigs);
        cur_offset += b.raw_sigs.len() as u64;

        meta_table.extend_from_slice(&b.start_index.to_le_bytes());
        meta_table.extend_from_slice(&b.entry_count.to_le_bytes());
        meta_table.extend_from_slice(&env_offset.to_le_bytes());
        meta_table.extend_from_slice(&(b.env_compressed.len() as u32).to_le_bytes());
        meta_table.extend_from_slice(&b.env_uncompressed_len.to_le_bytes());
        meta_table.extend_from_slice(&members_offset.to_le_bytes());
        meta_table.extend_from_slice(&(b.members_compressed.len() as u32).to_le_bytes());
        meta_table.extend_from_slice(&b.members_uncompressed_len.to_le_bytes());
        meta_table.extend_from_slice(&sigs_offset.to_le_bytes());
        meta_table.extend_from_slice(&(b.raw_sigs.len() as u32).to_le_bytes());
        meta_table.extend_from_slice(&b.prev_hash);
        meta_table.extend_from_slice(&b.tip_hash);
    }

    let patch_index_compressed =
        ket_lang::zstd_compress_block(&patch_index_raw, SEALED_ZSTD_LEVEL)?;
    let patch_index_offset = cur_offset;
    let patch_index_compressed_bytes = patch_index_compressed.len() as u64;
    let patch_index_raw_len =
        u32::try_from(patch_index_raw.len()).map_err(|_| "patch index overflow")?;
    body.extend_from_slice(&patch_index_compressed);
    cur_offset += patch_index_compressed_bytes;

    let block_index_offset = cur_offset;
    let mut buf = Vec::with_capacity(
        CS_HEADER_LEN + body.len() + meta_table.len() + ARCHIVE_FOOTER_LEN,
    );
    buf.extend_from_slice(KETL2_MAGIC);
    buf.extend_from_slice(&ARCHIVE_SCHEMA_VERSION_V2.to_le_bytes());
    buf.extend_from_slice(&FLAG_ZSTD.to_le_bytes());
    buf.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    buf.extend_from_slice(&(blocks.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(total_member_patches as u32).to_le_bytes());
    buf.extend_from_slice(&(patch_index_offset as u32).to_le_bytes());
    buf.extend_from_slice(&patch_index_raw_len.to_le_bytes());
    buf.extend_from_slice(&body);
    buf.extend_from_slice(&meta_table);
    buf.extend_from_slice(&block_index_offset.to_le_bytes());
    let file_sha512 = fast_sha512(&buf);
    buf.extend_from_slice(&file_sha512);
    buf.extend_from_slice(KETL2_FOOTER_MAGIC);

    let envelope_index_bytes = meta_table.len() as u64;
    let framing_and_footer_bytes = (CS_HEADER_LEN + ARCHIVE_FOOTER_LEN) as u64;
    let envelope_total_bytes =
        total_raw_sigs + total_env_compressed + envelope_index_bytes + framing_and_footer_bytes;
    let member_total_bytes_excluding_envelope =
        total_members_compressed + patch_index_compressed_bytes;

    let accounting = ChangeSetArchiveAccounting {
        total_bytes: buf.len() as u64,
        raw_envelope_signature_bytes: total_raw_sigs,
        compressed_envelope_metadata_bytes: total_env_compressed,
        compressed_member_payload_bytes: total_members_compressed,
        envelope_index_bytes,
        patch_to_envelope_index_bytes: patch_index_compressed_bytes,
        framing_and_footer_bytes,
        envelope_total_bytes,
        member_total_bytes_excluding_envelope,
        change_set_count: entries.len(),
        total_member_patches,
        block_count: blocks.len(),
        total_signatures_count,
    };
    let elapsed_us = start.elapsed().as_secs_f64() * 1e6;
    Ok((buf, accounting, elapsed_us))
}

/// Cold-verify a sealed `KETL2` change-set archive: `SHA-512` footer, zstd decode, `ket-log-entry-v2:`
/// hash chain, real `ML-DSA-87` envelope & co-signature verification, full RFC 9162 `membersRootSha512`
/// recomputation, member-author/frontier consistency checks, and full historical replay.
pub(super) fn cold_verify_change_set_archive(
    archive: &[u8],
    registry: &KeyRegistry,
    genesis: &SemanticGraph,
) -> Result<(SemanticGraph, Vec<ChangeSetLogEntry>, f64), String> {
    let start = Instant::now();
    if archive.len() < CS_HEADER_LEN + ARCHIVE_FOOTER_LEN {
        return Err("Truncated KETL2 archive".into());
    }
    if &archive[0..8] != KETL2_MAGIC {
        return Err("Invalid KETL2 magic".into());
    }
    let version = read_u32_le(archive, 8)?;
    if version != ARCHIVE_SCHEMA_VERSION_V2 {
        return Err(format!("Unsupported KETL2 schema version {version}"));
    }
    let footer_start = archive.len() - ARCHIVE_FOOTER_LEN;
    if &archive[footer_start + 72..footer_start + 80] != KETL2_FOOTER_MAGIC {
        return Err("Invalid KETL2 footer magic".into());
    }
    let declared_sha512 = &archive[footer_start + 8..footer_start + 72];
    let actual_sha512 = fast_sha512(&archive[..footer_start + 8]);
    if actual_sha512.as_slice() != declared_sha512 {
        return Err("KETL2 SHA-512 integrity check failed".into());
    }

    let entry_count = usize::try_from(read_u64_le(archive, 16)?).map_err(|_| "count overflow")?;
    let block_count = read_u32_le(archive, 24)? as usize;
    let declared_members = read_u32_le(archive, 28)? as usize;
    let patch_index_offset = read_u32_le(archive, 32)? as usize;
    let patch_index_raw_len = read_u32_le(archive, 36)? as usize;
    let block_index_offset =
        usize::try_from(read_u64_le(archive, footer_start)?).map_err(|_| "offset")?;
    if block_index_offset + block_count * CS_BLOCK_META_LEN != footer_start {
        return Err("KETL2 block index layout mismatch".into());
    }
    let patch_index_raw = ket_lang::zstd_decompress_block(
        &archive[patch_index_offset..block_index_offset],
        patch_index_raw_len,
    )?;
    if patch_index_raw.len() != declared_members * CS_PATCH_INDEX_ENTRY_LEN {
        return Err("KETL2 patch-to-envelope index size mismatch".into());
    }

    let mut entries = Vec::with_capacity(entry_count);
    let mut all_patches = Vec::with_capacity(declared_members);
    let mut expected_prev = PatchLogStore::genesis_hash();
    for b in 0..block_count {
        let base = block_index_offset + b * CS_BLOCK_META_LEN;
        let start_idx = read_u64_le(archive, base)? as usize;
        let count = read_u32_le(archive, base + 8)? as usize;
        let env_off = read_u64_le(archive, base + 12)? as usize;
        let env_compressed_bytes = read_u32_le(archive, base + 20)? as usize;
        let env_raw_bytes = read_u32_le(archive, base + 24)? as usize;
        let mem_off = read_u64_le(archive, base + 28)? as usize;
        let mem_compressed_bytes = read_u32_le(archive, base + 36)? as usize;
        let mem_raw_bytes = read_u32_le(archive, base + 40)? as usize;
        let sigs_off = read_u64_le(archive, base + 44)? as usize;
        let raw_sig_stream_bytes = read_u32_le(archive, base + 52)? as usize;
        let block_prev = hex::encode(&archive[base + 56..base + 120]);
        let block_tip = hex::encode(&archive[base + 120..base + 184]);
        if block_prev != expected_prev {
            return Err("KETL2 block hash chain broken".into());
        }

        let raw_env = ket_lang::zstd_decompress_block(
            &archive[env_off..env_off + env_compressed_bytes],
            env_raw_bytes,
        )?;
        let raw_mem = ket_lang::zstd_decompress_block(
            &archive[mem_off..mem_off + mem_compressed_bytes],
            mem_raw_bytes,
        )?;
        let raw_sigs = &archive[sigs_off..sigs_off + raw_sig_stream_bytes];

        let mut epos = 0usize;
        let mut mpos = 0usize;
        let mut spos = 0usize;
        let mut prev = block_prev;
        for offset in 0..count {
            let entry_sig_bytes = read_u32_le(&raw_env, epos)? as usize;
            epos += 4;
            let cosig_count = read_u32_le(&raw_env, epos)? as usize;
            epos += 4;
            let mut cosig_lens = Vec::with_capacity(cosig_count);
            for _ in 0..cosig_count {
                cosig_lens.push(read_u32_le(&raw_env, epos)? as usize);
                epos += 4;
            }
            let json_payload_bytes = read_u32_le(&raw_env, epos)? as usize;
            epos += 4;
            let mut envelope: ChangeSetEnvelope =
                serde_json::from_slice(&raw_env[epos..epos + json_payload_bytes])
                    .map_err(|e| format!("Decode KETL2 envelope: {e}"))?;
            epos += json_payload_bytes;

            let sig_slice = raw_sigs
                .get(spos..spos + entry_sig_bytes)
                .ok_or("Truncated KETL2 signature stream")?;
            spos += entry_sig_bytes;
            envelope.author_signature.signature_b64 = B64.encode(sig_slice);

            if envelope.cosignatures.len() != cosig_count {
                return Err("KETL2 cosignature count mismatch".into());
            }
            for (cosig, clen) in envelope.cosignatures.iter_mut().zip(cosig_lens) {
                let cslice = raw_sigs
                    .get(spos..spos + clen)
                    .ok_or("Truncated KETL2 cosignature stream")?;
                spos += clen;
                cosig.signature_b64 = B64.encode(cslice);
            }

            verify_change_set_envelope(&envelope, registry)?;

            let mcount = read_u32_le(&raw_mem, mpos)? as usize;
            mpos += 4;
            if mcount != envelope.header.member_count as usize {
                return Err("ATOMIC_LANDING_INCOMPLETE: member count disagrees with header".into());
            }
            let mut leaves = Vec::with_capacity(mcount);
            let mut members = Vec::with_capacity(mcount);
            let mut seen_ids = BTreeSet::new();
            for expected_idx in 0..mcount {
                let member_index = read_u32_le(&raw_mem, mpos)?;
                mpos += 4;
                if member_index as usize != expected_idx {
                    return Err("KETL2 member index out of order".into());
                }
                let plen = read_u32_le(&raw_mem, mpos)? as usize;
                mpos += 4;
                let member: MemberPatchPayload =
                    serde_json::from_slice(&raw_mem[mpos..mpos + plen])
                        .map_err(|e| format!("Decode KETL2 member patch: {e}"))?;
                mpos += plen;
                if member.protocol_version != 1 {
                    return Err("UNSUPPORTED_PROTOCOL_VERSION".into());
                }
                if member.author != envelope.header.author {
                    return Err("CROSS_AUTHOR_MEMBER".into());
                }
                if member.base_frontier != envelope.header.base_frontier {
                    return Err("MEMBER_BASE_FRONTIER_MISMATCH".into());
                }
                if !seen_ids.insert(member.patch_id.clone()) {
                    return Err("DUPLICATE_PATCH_ID".into());
                }
                let digest = member_patch_digest(&member)?;
                leaves.push(merkle_leaf_hash(member_index, &member.patch_id, &digest));
                all_patches.push(member.to_causal_patch());
                members.push(member);
            }
            let computed_root = hex::encode(rfc9162_mth(&leaves)?);
            if computed_root != envelope.header.members_root_sha512 {
                return Err("MEMBERS_ROOT_MISMATCH".into());
            }
            let index = start_idx + offset;
            let entry_hash = compute_log_entry_v2_hash(&prev, index, &envelope, &members)?;
            entries.push(ChangeSetLogEntry {
                schema_version: ARCHIVE_SCHEMA_VERSION_V2,
                index,
                prev_hash: prev,
                entry_hash: entry_hash.clone(),
                envelope,
                members,
            });
            prev = entry_hash;
        }
        if prev != block_tip {
            return Err("KETL2 block tip hash mismatch".into());
        }
        expected_prev = prev;
    }

    if all_patches.len() != declared_members {
        return Err("KETL2 total member count mismatch".into());
    }
    let replayed = replay_patches_sequentially(genesis, &all_patches)?;
    let elapsed_us = start.elapsed().as_secs_f64() * 1e6;
    Ok((replayed, entries, elapsed_us))
}

fn project_rust_map(graph: &SemanticGraph) -> Result<BTreeMap<String, String>, String> {
    let modules = RustLanguageAdapter.project(graph)?;
    let mut map = BTreeMap::new();
    for m in modules {
        map.insert(m.file_name, m.code);
    }
    Ok(map)
}

/// Deterministically verify that this `#388` encoder produces byte-for-byte identical digests,
/// RFC 9162 Merkle roots, non-circular `changeSetId`, author signing payloads, and inclusion
/// proofs as `#387` commit `d6848f3:docs/change-sets/vectors/v1/vectors.json`.
pub(super) fn verify_spec_v1_alignment_vectors() -> Result<bool, String> {
    let repo_root = "a1".repeat(64);
    let repository = RepositoryBinding::from_genesis_root(repo_root);
    let mut member_meta = BTreeMap::new();
    member_meta.insert("ket.operationId".to_owned(), "op-singleton-001".to_owned());
    let principal = Some(Principal {
        actor_id: "alice".to_owned(),
        actor_type: ket_core::ActorType::Agent,
        delegated_by: "operator-root".to_owned(),
        session_id: Some("sess-cs-v1-001".to_owned()),
    });
    let member = MemberPatchPayload {
        assumes: vec![],
        author: "alice".to_owned(),
        base_frontier: "F10".to_owned(),
        co_signed: false,
        goal_id: Some("goal-pricing-fix".to_owned()),
        intent: "Guard zero quantity in pricing".to_owned(),
        metadata: member_meta.clone(),
        mutates: vec![GraphOp::MutateBody {
            node_id: "fn_pricing_discount".to_owned(),
            new_body: "export function discount(q: number): number { return q <= 0 ? 0 : q * 5; }"
                .to_owned(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        parents: vec!["p_9_root".to_owned()],
        patch_id: "p_10_alice".to_owned(),
        principal: principal.clone(),
        protocol_version: 1,
        read_deps: vec!["fn_pricing_discount".to_owned()],
        removed_witnesses: vec![],
        witnesses: vec![],
    };

    let patch_digest = member_patch_digest(&member)?;
    let patch_digest_hex = hex::encode(patch_digest);
    if patch_digest_hex
        != "1edcf0c22b3357f59b488f2eeb7ff9f3f479f67a622cf87200261fecc3955aa5fa0435fe0fe87a66bba39b00a877f125fc846e6d405caa9b0bd06b6c9a01141e"
    {
        return Err(format!("singleton_basic patchDigestSha512 mismatch: {patch_digest_hex}"));
    }

    let leaf = merkle_leaf_hash(0, &member.patch_id, &patch_digest);
    let root_hex = hex::encode(rfc9162_mth(&[leaf])?);
    if root_hex
        != "66e5f07e218ab4dd2800fa12636d50cfd4baddb6dfe512ac8eb5cfb7d41cc6c6f4dd277942fae6e1be74642b5297690b03462aceab43c2aa48eaf754c0299f79"
    {
        return Err(format!("singleton_basic membersRootSha512 mismatch: {root_hex}"));
    }

    let header = ChangeSetHeader {
        application_constraints: ApplicationConstraints::atomic_default(false),
        author: "alice".to_owned(),
        authorization_context: AuthorizationContext {
            cert_digest_sha256: None,
            cert_id: None,
            policy_context_digest_sha512: None,
            solve_mode: "immediate".to_owned(),
            target_track: "dev".to_owned(),
        },
        base_frontier: "F10".to_owned(),
        goal_id: Some("goal-pricing-fix".to_owned()),
        intent: "Fix zero-quantity discount guard".to_owned(),
        member_count: 1,
        members_root_sha512: root_hex,
        metadata: member_meta,
        parents: vec!["p_9_root".to_owned()],
        principal,
        protocol_version: 1,
        repository,
    };

    let header_sha = hex::encode(fast_sha512(&to_jcs_bytes(&header)?));
    if header_sha
        != "70e259cd7676d8c66dddea7ef3cdf95586e0f0b3f46d0ea01072dd9cb3099e8fec8b3789d88c7f4e1e658ee5ac1a243c0f1c2122f96bd1ec582910f9b613e487"
    {
        return Err(format!("singleton_basic canonicalHeaderSha512 mismatch: {header_sha}"));
    }

    let cs_id = derive_change_set_id(&header)?;
    if cs_id
        != "cs1_f0433bfd56c13109b4d4ade6a39f035a71818124d2b8822e0a7690cfcb065dd79e5730bcddb285c986886fff9ae7bf3a40244fff51dfed40676cab9599b68797"
    {
        return Err(format!("singleton_basic changeSetId mismatch: {cs_id}"));
    }

    let sign_sha = hex::encode(fast_sha512(&canonical_author_signing_payload(&header)?));
    if sign_sha
        != "2021c7aba7b902a1ab31ea0a791f83a4c6e60458d6fefd82bd55251a3b873b3b923850c8dc17e3488bf3db8ab9705370100587e5522903ab0b12461a4cb0b87c"
    {
        return Err(format!("singleton_basic authorSigningPayloadSha512 mismatch: {sign_sha}"));
    }

    let five_leaves = [
        decode_sha512_hex("32d95462130d00b2958bbd78cd4ed35fb204815c7d640c1d542d4ea29594700727a557e647a8aa32711627070db378104a9b7aad31b4239213a61074c2bf9afb")?,
        decode_sha512_hex("5954a588c6c01ca9b9af4af40c88c93506003ee7d2683729cdff0c4445fe71d7e92ce905b19b66bfb88397bea955f249a6d2184f3e160b1bf657a6f5676f2338")?,
        decode_sha512_hex("051368560bc3f4ed281ede9e87b67f58eb91e90ecca318b350b7de26c94c5b167fd9c782bc40cb879068c484f439eafc340d8deccdf5da7ea4f17ab57eb4c10b")?,
        decode_sha512_hex("c9ad8a1c35ec19125becda28b725a155d4036e1d0fac8d3885d9a8e734e5d93a5803fb3a15c1ee62f0cd61de687c5111fc2e877ab4277df01f42f032eb52ca9d")?,
        decode_sha512_hex("dda22e9171cdaded801c611d08515f4fdb59728d3343d518f2ef6670f755ec7f780880244ada5101f8a1c15d9d2a78b98b90f7a0b2d9b3f8570ceaf399e8b28a")?,
    ];
    let five_root = hex::encode(rfc9162_mth(&five_leaves)?);
    if five_root
        != "3980352cf19c48cd803b6279e7737f3784d137550ff013f7d6e11bb2045cdd4d8f34ad4445e3a11e1a940e5114ed89eeb2f4de2e4cb0f6e70e1a3562701c7561"
    {
        return Err(format!("multi_patch_5 RFC 9162 membersRootSha512 mismatch: {five_root}"));
    }
    let path_4 = rfc9162_path(4, &five_leaves)?;
    if path_4.len() != 1
        || path_4[0].side != "left"
        || path_4[0].hash_sha512
            != "c18ab61c6f1c8e36a5b4c644d8599924f8b101d04f3fb40319b172995b5a2bd84837d9b5abda8facdd19127512f1f7f2bb17c1c3c80b6f12ab301a15af9186b7"
    {
        return Err("multi_patch_5 RFC 9162 leaf[4] inclusion proof mismatch".into());
    }

    Ok(true)
}

/// Verify selective revert of one member inside a retained change set, multi-actor causal excision
/// preserving original envelopes post-compaction, identical projected source output vs per-patch
/// signing, `#387` vector alignment, and fail-closed tamper rejection.
#[allow(clippy::too_many_arguments)]
pub(super) fn verify_selective_revert_and_excision(
    genesis: &SemanticGraph,
    registry: &KeyRegistry,
    per_patch_archive: &[u8],
    cs_archive: &[u8],
    cs_entries_original: &[ChangeSetLogEntry],
    actor_clean: &ActorKeyPair,
    actor_bad: &ActorKeyPair,
    actor_tainted: &ActorKeyPair,
    multi_actor_genesis: &SemanticGraph,
    multi_actor_clean_patches: &[CausalPatch],
    multi_actor_bad_patches: &[CausalPatch],
    multi_actor_tainted_patches: &[CausalPatch],
) -> Result<RevertAndExcisionReport, String> {
    let spec_v1_vectors_aligned_ok = verify_spec_v1_alignment_vectors()?;

    let (_, pp_decoded, _) = cold_verify_per_patch_archive(per_patch_archive, registry, genesis)?;
    let (_, cs_decoded, _) = cold_verify_change_set_archive(cs_archive, registry, genesis)?;

    let first_cs = cs_decoded
        .first()
        .ok_or("Missing change set for selective revert verification")?;
    let revert_member_idx = usize::from(first_cs.members.len() > 1);
    let reverted_patch_id = first_cs.members[revert_member_idx].patch_id.clone();

    let mut pp_surviving_after_revert = Vec::new();
    for entry in &pp_decoded {
        if entry.patch.id != reverted_patch_id {
            pp_surviving_after_revert.push(entry.patch.clone());
        }
    }
    let pp_reverted_graph = replay_patches_sequentially(genesis, &pp_surviving_after_revert)?;

    let mut cs_surviving_after_revert = Vec::new();
    let mut proofs_verified = 0usize;
    let mut compact_proof_bundle_bytes = 0u64;
    let mut json_proof_bundle_bytes = 0u64;
    let mut envelope_preserved_post_compact = true;
    for (idx, entry) in cs_decoded.iter().enumerate() {
        envelope_preserved_post_compact &= entry.envelope == cs_entries_original[idx].envelope
            && verify_change_set_envelope(&entry.envelope, registry).is_ok();
        let member_count = entry.envelope.header.member_count;
        for (m_idx, member) in entry.members.iter().enumerate() {
            if member.patch_id == reverted_patch_id {
                continue;
            }
            let proof = generate_inclusion_proof(entry, m_idx)?;
            let jcs_proof = proof.encode_jcs_json()?;
            let compact_proof = proof.encode_compact_binary(member_count)?;
            json_proof_bundle_bytes += jcs_proof.len() as u64;
            compact_proof_bundle_bytes += compact_proof.len() as u64;
            let (decoded_proof, decoded_count) = MemberInclusionProof::decode_compact_binary(
                &compact_proof,
                member.patch_id.clone(),
                proof.patch_digest_sha512,
            )?;
            if decoded_count != member_count
                || !decoded_proof.verify(member_count, &entry.envelope.header.members_root_sha512)?
            {
                return Err("Surviving member proof failed verification after selective revert".into());
            }
            proofs_verified += 1;
            cs_surviving_after_revert.push(member.to_causal_patch());
        }
    }
    let cs_reverted_graph = replay_patches_sequentially(genesis, &cs_surviving_after_revert)?;
    let selective_revert_ok = envelope_preserved_post_compact
        && pp_reverted_graph.merkle_root_hex() == cs_reverted_graph.merkle_root_hex()
        && project_rust_map(&pp_reverted_graph)? == project_rust_map(&cs_reverted_graph)?;

    let mut multi_reg = KeyRegistry::default();
    multi_reg.register_public_key(&actor_clean.actor_id, &actor_clean.public_key_b64);
    multi_reg.register_public_key(&actor_bad.actor_id, &actor_bad.public_key_b64);
    multi_reg.register_public_key(&actor_tainted.actor_id, &actor_tainted.public_key_b64);

    let mut pp_prev = PatchLogStore::genesis_hash();
    let mut pp_idx = 0usize;
    let (pp_a, _) =
        sign_per_patch_log(actor_clean, multi_actor_clean_patches, &mut pp_prev, &mut pp_idx)?;
    let (pp_b, _) =
        sign_per_patch_log(actor_bad, multi_actor_bad_patches, &mut pp_prev, &mut pp_idx)?;
    let (pp_c, _) = sign_per_patch_log(
        actor_tainted,
        multi_actor_tainted_patches,
        &mut pp_prev,
        &mut pp_idx,
    )?;
    let mut pp_all = Vec::new();
    pp_all.extend(pp_a);
    pp_all.extend(pp_b);
    pp_all.extend(pp_c);
    let pp_flat: Vec<CausalPatch> = pp_all.iter().map(|e| e.patch.clone()).collect();
    let pp_partition = partition_for_excision_with_base(
        Some(multi_actor_genesis),
        &pp_flat,
        &actor_bad.actor_id,
    );

    let multi_repo = RepositoryBinding::from_genesis_graph(multi_actor_genesis);
    let (env_a, mem_a, _) = sign_change_set(
        actor_clean,
        &multi_repo,
        "F0",
        vec![],
        "clean batch",
        "main",
        "immediate",
        multi_actor_clean_patches,
        None,
    )?;
    let (env_b, mem_b, _) = sign_change_set(
        actor_bad,
        &multi_repo,
        "F1",
        vec![],
        "compromised batch",
        "main",
        "immediate",
        multi_actor_bad_patches,
        None,
    )?;
    let (env_c, mem_c, _) = sign_change_set(
        actor_tainted,
        &multi_repo,
        "F2",
        vec![],
        "dependent batch",
        "main",
        "immediate",
        multi_actor_tainted_patches,
        None,
    )?;
    let mut cs_prev = PatchLogStore::genesis_hash();
    let mut cs_multi = Vec::new();
    for (idx, (env, mems)) in [(env_a, mem_a), (env_b, mem_b), (env_c, mem_c)]
        .into_iter()
        .enumerate()
    {
        let ehash = compute_log_entry_v2_hash(&cs_prev, idx, &env, &mems)?;
        cs_multi.push(ChangeSetLogEntry {
            schema_version: ARCHIVE_SCHEMA_VERSION_V2,
            index: idx,
            prev_hash: cs_prev,
            entry_hash: ehash.clone(),
            envelope: env,
            members: mems,
        });
        cs_prev = ehash;
    }
    let (cs_multi_archive, _, _) = encode_change_set_sealed_archive(&cs_multi)?;
    let (_, cs_multi_decoded, _) =
        cold_verify_change_set_archive(&cs_multi_archive, &multi_reg, multi_actor_genesis)?;

    let cs_flat: Vec<CausalPatch> = cs_multi_decoded
        .iter()
        .flat_map(|e| e.members.iter().map(MemberPatchPayload::to_causal_patch))
        .collect();
    let cs_partition = partition_for_excision_with_base(
        Some(multi_actor_genesis),
        &cs_flat,
        &actor_bad.actor_id,
    );

    let excised_ids: BTreeSet<String> = cs_partition
        .malicious
        .iter()
        .chain(cs_partition.tainted.iter())
        .cloned()
        .collect();
    let mut excision_envelope_preserved = true;
    let mut excision_compact_proof_bytes = 0u64;
    let mut excision_json_proof_bytes = 0u64;
    let mut cs_surviving_clean = Vec::new();
    for (idx, entry) in cs_multi_decoded.iter().enumerate() {
        excision_envelope_preserved &= entry.envelope == cs_multi[idx].envelope
            && verify_change_set_envelope(&entry.envelope, &multi_reg).is_ok();
        let member_count = entry.envelope.header.member_count;
        for (m_idx, member) in entry.members.iter().enumerate() {
            if excised_ids.contains(&member.patch_id) {
                continue;
            }
            let proof = generate_inclusion_proof(entry, m_idx)?;
            let jcs_proof = proof.encode_jcs_json()?;
            let compact_proof = proof.encode_compact_binary(member_count)?;
            excision_json_proof_bytes += jcs_proof.len() as u64;
            excision_compact_proof_bytes += compact_proof.len() as u64;
            let (decoded_proof, decoded_count) = MemberInclusionProof::decode_compact_binary(
                &compact_proof,
                member.patch_id.clone(),
                proof.patch_digest_sha512,
            )?;
            if decoded_count != member_count
                || !decoded_proof.verify(member_count, &entry.envelope.header.members_root_sha512)?
            {
                return Err("Clean member inclusion proof failed during actor excision".into());
            }
            cs_surviving_clean.push(member.to_causal_patch());
        }
    }

    let pp_clean_ids: BTreeSet<&str> = pp_partition.clean.iter().map(String::as_str).collect();
    let pp_surviving_clean: Vec<CausalPatch> = pp_flat
        .iter()
        .filter(|p| pp_clean_ids.contains(p.id.as_str()))
        .cloned()
        .collect();
    let pp_clean_graph = replay_patches_sequentially(multi_actor_genesis, &pp_surviving_clean)?;
    let cs_clean_graph = replay_patches_sequentially(multi_actor_genesis, &cs_surviving_clean)?;
    let actor_excision_ok = excision_envelope_preserved
        && pp_partition.malicious.len() == cs_partition.malicious.len()
        && pp_partition.tainted.len() == cs_partition.tainted.len()
        && pp_partition.clean.len() == cs_surviving_clean.len()
        && !cs_partition.malicious.is_empty()
        && !cs_partition.tainted.is_empty()
        && pp_clean_graph.merkle_root_hex() == cs_clean_graph.merkle_root_hex()
        && project_rust_map(&pp_clean_graph)? == project_rust_map(&cs_clean_graph)?;

    let mut tampered_archive = cs_archive.to_vec();
    let flip_pos = tampered_archive.len() / 2;
    tampered_archive[flip_pos] ^= 0x01;
    let archive_tamper_rejected =
        cold_verify_change_set_archive(&tampered_archive, registry, genesis).is_err();

    let mut tampered_env = first_cs.envelope.clone();
    tampered_env.header.intent.push_str(" [tampered]");
    let env_tamper_rejected = verify_change_set_envelope(&tampered_env, registry).is_err();

    let mut tampered_proof = generate_inclusion_proof(first_cs, 0)?;
    tampered_proof.patch_digest_sha512 = "0".repeat(128);
    let proof_tamper_rejected = !tampered_proof.verify(
        first_cs.envelope.header.member_count,
        &first_cs.envelope.header.members_root_sha512,
    )?;

    Ok(RevertAndExcisionReport {
        selective_revert_ok,
        selective_revert_envelope_preserved_post_compact: envelope_preserved_post_compact,
        selective_revert_proofs_verified: proofs_verified,
        selective_revert_compact_proof_bundle_bytes: compact_proof_bundle_bytes,
        selective_revert_json_proof_bundle_bytes: json_proof_bundle_bytes,
        actor_excision_ok,
        actor_excision_envelope_preserved_post_compact: excision_envelope_preserved,
        actor_excision_excised_patches: cs_partition.malicious.len(),
        actor_excision_tainted_patches: cs_partition.tainted.len(),
        actor_excision_surviving_patches: cs_surviving_clean.len(),
        actor_excision_compact_proof_bundle_bytes: excision_compact_proof_bytes,
        actor_excision_json_proof_bundle_bytes: excision_json_proof_bytes,
        tamper_fail_closed_ok: archive_tamper_rejected && env_tamper_rejected && proof_tamper_rejected,
        spec_v1_vectors_aligned_ok,
    })
}

#[test]
fn jcs_enforces_protocol_numeric_bounds_in_nested_fields() {
    for value in [9_007_199_254_740_992_i64, -9_007_199_254_740_992, i64::MIN] {
        assert!(to_jcs_bytes(&serde_json::json!({"items": [value]})).is_err());
    }
    assert!(to_jcs_bytes(&u64::MAX).is_err());
    assert!(to_jcs_bytes(&1.5).is_err());
    assert!(to_jcs_bytes(&[-9_007_199_254_740_991_i64, 9_007_199_254_740_991]).is_ok());
}
