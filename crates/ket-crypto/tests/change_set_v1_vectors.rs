//! Deterministic independent validation suite for `ket-change-set-v1` test vectors.
//!
//! Validates [`docs/change-sets/vectors/v1/vectors.json`] end-to-end against Ket's real
//! FIPS 204 `ML-DSA-87` implementation (`fips204::ml_dsa_87` and `ket_crypto::ActorKeyPair`),
//! canonical JCS encoding, domain-tag disjointness, RFC 9162 SHA-512 Merkle trees and
//! inclusion proofs, non-circular `changeSetId` derivation, separation of duties (including
//! public-key alias detection), downgrade protection, and per-patch excision non-causality
//! via `ket_crypto::partition_for_excision`.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen, SerDes, Signer};
use ket_core::CausalPatch;
use ket_crypto::{partition_for_excision, ActorKeyPair, KeyRegistry};
use serde_json::Value;
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

const KET_ML_DSA_CTX: &[u8] = b"ket-cnsa-2.0";
const MAX_CHANGE_SET_MEMBERS: usize = 1024;

#[derive(Debug, PartialEq, Eq)]
struct ValidationFailure {
    code: &'static str,
    detail: String,
}

impl ValidationFailure {
    fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

fn load_vectors_bundle() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/change-sets/vectors/v1/vectors.json");
    let raw = fs::read_to_string(&path).expect("read vectors.json");
    serde_json::from_str(&raw).expect("parse vectors.json")
}

fn validate_json_numbers(value: &Value) -> Result<(), ValidationFailure> {
    match value {
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(()),
        Value::Number(n) => {
            if n.as_i64().is_some_and(|i| i.unsigned_abs() < (1_u64 << 53)) {
                Ok(())
            } else {
                Err(ValidationFailure::new(
                    "NON_CANONICAL_ENCODING",
                    "Expected an integer in the safe JSON range",
                ))
            }
        }
        Value::Array(items) => {
            for item in items {
                validate_json_numbers(item)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for v in map.values() {
                validate_json_numbers(v)?;
            }
            Ok(())
        }
    }
}

fn jcs_bytes(value: &Value) -> Result<Vec<u8>, ValidationFailure> {
    validate_json_numbers(value)?;
    serde_json::to_vec(value)
        .map_err(|e| ValidationFailure::new("NON_CANONICAL_ENCODING", e.to_string()))
}

fn validate_raw_canonical_json(raw: &str) -> Result<Value, ValidationFailure> {
    let parsed: Value = serde_json::from_str(raw)
        .map_err(|e| ValidationFailure::new("NON_CANONICAL_ENCODING", e.to_string()))?;
    let reencoded = jcs_bytes(&parsed)?;
    if reencoded != raw.as_bytes() {
        return Err(ValidationFailure::new(
            "NON_CANONICAL_ENCODING",
            "Raw JSON does not match JCS-Ket-v1 canonical bytes",
        ));
    }
    Ok(parsed)
}

#[test]
fn enforces_safe_integer_boundaries() {
    for sign in [-1_i64, 1] {
        let bound = sign * ((1_i64 << 53) - 1);
        let valid = format!("[{bound}]");
        assert!(validate_raw_canonical_json(&valid).is_ok());
        let invalid = format!("[{}]", bound + sign);
        let error = validate_raw_canonical_json(&invalid).unwrap_err();
        assert_eq!(error.code, "NON_CANONICAL_ENCODING");
    }
}

fn domain_payload(tag: &[u8], value: &Value) -> Result<Vec<u8>, ValidationFailure> {
    if tag.is_empty() {
        return Err(ValidationFailure::new(
            "NON_CANONICAL_ENCODING",
            "Empty domain tag",
        ));
    }
    let body = jcs_bytes(value)?;
    let mut out = Vec::with_capacity(tag.len() + body.len());
    out.extend_from_slice(tag);
    out.extend_from_slice(&body);
    Ok(out)
}

fn sha512_hex(data: &[u8]) -> String {
    hex::encode(Sha512::digest(data))
}

fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn decode_canonical_b64(value: &str, expected_len: usize) -> Result<Vec<u8>, ValidationFailure> {
    if value.is_empty() {
        return Err(ValidationFailure::new(
            "MISSING_OR_INVALID_SIGNATURE",
            "Empty base64 payload",
        ));
    }
    let raw = B64
        .decode(value)
        .map_err(|e| ValidationFailure::new("MISSING_OR_INVALID_SIGNATURE", e.to_string()))?;
    if B64.encode(&raw) != value {
        return Err(ValidationFailure::new(
            "NON_CANONICAL_ENCODING",
            "Non-canonical base64 padding or alphabet",
        ));
    }
    if raw.len() != expected_len {
        return Err(ValidationFailure::new(
            "MISSING_OR_INVALID_SIGNATURE",
            format!("Decoded length {} != {expected_len}", raw.len()),
        ));
    }
    Ok(raw)
}

fn patch_digest_sha512(member: &Value) -> Result<String, ValidationFailure> {
    Ok(sha512_hex(&domain_payload(b"ket-cs-patch-v1:", member)?))
}

fn leaf_hash(
    index: u32,
    patch_id: &str,
    patch_digest_hex: &str,
) -> Result<[u8; 64], ValidationFailure> {
    if !is_lower_hex(patch_digest_hex, 128) {
        return Err(ValidationFailure::new(
            "PATCH_DIGEST_MISMATCH",
            "Invalid patchDigestSha512 hex",
        ));
    }
    let raw_digest = hex::decode(patch_digest_hex)
        .map_err(|e| ValidationFailure::new("PATCH_DIGEST_MISMATCH", e.to_string()))?;
    let mut h = Sha512::new();
    h.update(b"ket-cs-leaf-v1:");
    h.update(index.to_be_bytes());
    h.update((patch_id.len() as u32).to_be_bytes());
    h.update(patch_id.as_bytes());
    h.update(&raw_digest);
    Ok(h.finalize().into())
}

fn node_hash(left: &[u8; 64], right: &[u8; 64]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(b"ket-cs-node-v1:");
    h.update(left);
    h.update(right);
    h.finalize().into()
}

const fn largest_power_of_two_less_than(n: usize) -> usize {
    let mut k = 1usize;
    while (k << 1) < n {
        k <<= 1;
    }
    k
}

fn merkle_root(leaves: &[[u8; 64]]) -> Result<[u8; 64], ValidationFailure> {
    if leaves.is_empty() {
        return Err(ValidationFailure::new(
            "EMPTY_CHANGE_SET",
            "Cannot hash empty Merkle tree",
        ));
    }
    if leaves.len() == 1 {
        return Ok(leaves[0]);
    }
    let k = largest_power_of_two_less_than(leaves.len());
    let left = merkle_root(&leaves[..k])?;
    let right = merkle_root(&leaves[k..])?;
    Ok(node_hash(&left, &right))
}

fn expected_proof_sides(index: usize, member_count: usize) -> Result<Vec<&'static str>, ValidationFailure> {
    if member_count == 0 || index >= member_count {
        return Err(ValidationFailure::new(
            "INVALID_MERKLE_PROOF",
            "Proof index out of bounds",
        ));
    }
    if member_count == 1 {
        return Ok(Vec::new());
    }
    let k = largest_power_of_two_less_than(member_count);
    if index < k {
        let mut sides = expected_proof_sides(index, k)?;
        sides.push("right");
        Ok(sides)
    } else {
        let mut sides = expected_proof_sides(index - k, member_count - k)?;
        sides.push("left");
        Ok(sides)
    }
}

fn verify_inclusion_proof(
    member: &Value,
    proof: &Value,
    member_count: usize,
    expected_root_hex: &str,
) -> Result<(), ValidationFailure> {
    let index = proof["index"]
        .as_u64()
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| ValidationFailure::new("INVALID_MERKLE_PROOF", "Missing proof index"))?;
    if index >= member_count {
        return Err(ValidationFailure::new(
            "INVALID_MERKLE_PROOF",
            "Proof index out of bounds",
        ));
    }
    let patch_id = member["patchId"]
        .as_str()
        .ok_or_else(|| ValidationFailure::new("INVALID_MERKLE_PROOF", "Missing member patchId"))?;
    if proof["patchId"].as_str() != Some(patch_id) {
        return Err(ValidationFailure::new(
            "INVALID_MERKLE_PROOF",
            "Proof patchId disagrees with member",
        ));
    }
    let recomputed_digest = patch_digest_sha512(member)?;
    if proof["patchDigestSha512"].as_str() != Some(recomputed_digest.as_str()) {
        return Err(ValidationFailure::new(
            "PATCH_DIGEST_MISMATCH",
            "Proof patchDigestSha512 disagrees with member",
        ));
    }
    let siblings = proof["siblings"]
        .as_array()
        .ok_or_else(|| ValidationFailure::new("INVALID_MERKLE_PROOF", "Missing siblings"))?;
    let expected_sides = expected_proof_sides(index, member_count)?;
    if siblings.len() != expected_sides.len() {
        return Err(ValidationFailure::new(
            "INVALID_MERKLE_PROOF",
            "Sibling proof length mismatch",
        ));
    }
    let mut acc = leaf_hash(index as u32, patch_id, &recomputed_digest)?;
    for (step, expected_side) in siblings.iter().zip(expected_sides.iter()) {
        let side = step["side"].as_str().unwrap_or_default();
        let hash_hex = step["hashSha512"].as_str().unwrap_or_default();
        if side != *expected_side || !is_lower_hex(hash_hex, 128) {
            return Err(ValidationFailure::new(
                "INVALID_MERKLE_PROOF",
                format!("Invalid sibling side '{side}' (expected '{expected_side}')"),
            ));
        }
        let sib_vec = hex::decode(hash_hex)
            .map_err(|e| ValidationFailure::new("INVALID_MERKLE_PROOF", e.to_string()))?;
        let sib: [u8; 64] = sib_vec
            .try_into()
            .map_err(|_| ValidationFailure::new("INVALID_MERKLE_PROOF", "Bad sibling length"))?;
        acc = if side == "right" {
            node_hash(&acc, &sib)
        } else {
            node_hash(&sib, &acc)
        };
    }
    if hex::encode(acc) != expected_root_hex {
        return Err(ValidationFailure::new(
            "INVALID_MERKLE_PROOF",
            "Recomputed Merkle root mismatch",
        ));
    }
    Ok(())
}

fn derive_change_set_id(header: &Value) -> Result<String, ValidationFailure> {
    Ok(format!(
        "cs1_{}",
        sha512_hex(&domain_payload(b"ket-change-set-id-v1:", header)?)
    ))
}

fn build_key_registry(bundle: &Value) -> (KeyRegistry, BTreeMap<String, String>) {
    let mut registry = KeyRegistry::default();
    let mut pk_hashes = BTreeMap::new();
    let identities = bundle["identities"].as_object().expect("identities map");
    for (actor_id, ident) in identities {
        let pk_b64 = ident["publicKeyB64"].as_str().expect("publicKeyB64");
        let pk_sha512 = ident["publicKeySha512"].as_str().expect("publicKeySha512");
        registry.register_public_key(actor_id, pk_b64);
        pk_hashes.insert(actor_id.clone(), pk_sha512.to_owned());
    }
    (registry, pk_hashes)
}

fn verify_envelope<'a>(
    envelope: &'a Value,
    expected_repo: &Value,
    registry: &KeyRegistry,
    pk_hashes: &BTreeMap<String, String>,
) -> Result<(&'a Value, String, Vec<u8>), ValidationFailure> {
    if envelope["protocolVersion"].as_u64() != Some(1) {
        return Err(ValidationFailure::new(
            "UNSUPPORTED_PROTOCOL_VERSION",
            "Unsupported envelope protocolVersion",
        ));
    }
    let header = &envelope["header"];
    if !header.is_object() || header["protocolVersion"].as_u64() != Some(1) {
        return Err(ValidationFailure::new(
            "UNSUPPORTED_PROTOCOL_VERSION",
            "Unsupported header protocolVersion",
        ));
    }

    let member_count = header["memberCount"]
        .as_u64()
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| ValidationFailure::new("EMPTY_CHANGE_SET", "Missing memberCount"))?;
    if member_count == 0 {
        return Err(ValidationFailure::new(
            "EMPTY_CHANGE_SET",
            "memberCount must be >= 1",
        ));
    }
    if member_count > MAX_CHANGE_SET_MEMBERS {
        return Err(ValidationFailure::new(
            "MEMBER_COUNT_EXCEEDED",
            "memberCount exceeds MAX_CHANGE_SET_MEMBERS",
        ));
    }

    let repo = &header["repository"];
    let genesis = repo["genesisMerkleRootSha512"].as_str().unwrap_or_default();
    let workspace_id = repo["workspaceId"].as_str().unwrap_or_default();
    if !is_lower_hex(genesis, 128)
        || workspace_id != format!("ket-ws-v1:{genesis}")
        || repo != expected_repo
    {
        return Err(ValidationFailure::new(
            "REPOSITORY_MISMATCH",
            "Repository binding mismatch",
        ));
    }

    let expected_cs_id = derive_change_set_id(header)?;
    if envelope["changeSetId"].as_str() != Some(expected_cs_id.as_str()) {
        return Err(ValidationFailure::new(
            "CHANGE_SET_ID_MISMATCH",
            "changeSetId does not match header derivation",
        ));
    }

    let author = header["author"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ValidationFailure::new("MISSING_OR_INVALID_SIGNATURE", "Empty author"))?;
    let author_kp = registry
        .get(author)
        .ok_or_else(|| ValidationFailure::new("MISSING_OR_INVALID_SIGNATURE", "Unknown author"))?;
    let author_pk_sha512 = pk_hashes
        .get(author)
        .ok_or_else(|| ValidationFailure::new("MISSING_OR_INVALID_SIGNATURE", "Unknown author"))?;

    if let Some(principal) = header.get("principal") {
        if principal["actorId"].as_str() != Some(author) {
            return Err(ValidationFailure::new(
                "PRINCIPAL_MISMATCH",
                "Header principal.actorId != author",
            ));
        }
    }

    let auth_ctx = &header["authorizationContext"];
    let solve_mode = auth_ctx["solveMode"].as_str().unwrap_or_default();
    let target_track = auth_ctx["targetTrack"].as_str().unwrap_or_default();
    if !matches!(solve_mode, "immediate" | "queue") || target_track.is_empty() {
        return Err(ValidationFailure::new(
            "CONSTRAINT_VIOLATION",
            "Invalid authorizationContext",
        ));
    }

    let constraints = &header["applicationConstraints"];
    if constraints["landingMode"].as_str() != Some("atomic_all")
        || constraints["subsetApplication"].as_str() != Some("requires_explicit_authorization")
        || constraints["persistentGrouping"].as_str() != Some("none")
        || constraints["orderSemantics"].as_str() != Some("serialization_only_non_causal")
        || constraints["prePublicationVerified"].as_bool() != Some(true)
    {
        return Err(ValidationFailure::new(
            "CONSTRAINT_VIOLATION",
            "Invalid applicationConstraints",
        ));
    }

    let sig_block = &envelope["authorSignature"];
    if sig_block["algorithm"].as_str() != Some("ML-DSA-87")
        || sig_block["mlDsaContext"].as_str() != Some("ket-cnsa-2.0")
        || sig_block["signerPublicKeySha512"].as_str() != Some(author_pk_sha512.as_str())
    {
        return Err(ValidationFailure::new(
            "MISSING_OR_INVALID_SIGNATURE",
            "Invalid authorSignature metadata",
        ));
    }
    let sig_b64 = sig_block["signatureB64"].as_str().unwrap_or_default();
    let _ = decode_canonical_b64(sig_b64, ml_dsa_87::SIG_LEN)?;

    let signing_payload = domain_payload(b"ket-change-set-v1:", header)?;
    if !author_kp.verify_bytes(&signing_payload, sig_b64) {
        return Err(ValidationFailure::new(
            "INVALID_AUTHOR_SIGNATURE",
            "ML-DSA-87 author signature verification failed",
        ));
    }

    let requires_cosign = constraints["requiresIndependentCosign"]
        .as_bool()
        .unwrap_or(false);
    let cosigs = envelope
        .get("cosignatures")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    if requires_cosign && cosigs.is_empty() {
        return Err(ValidationFailure::new(
            "MISSING_OR_INVALID_SIGNATURE",
            "Missing required independent co-signature",
        ));
    }

    for cosig in cosigs {
        let payload = &cosig["payload"];
        let cosigner_id = payload["cosignerId"].as_str().unwrap_or_default();
        if cosigner_id == author {
            return Err(ValidationFailure::new(
                "SELF_COSIGN_FORBIDDEN",
                "Author cannot self-cosign change set",
            ));
        }
        let cosigner_kp = registry
            .get(cosigner_id)
            .ok_or_else(|| ValidationFailure::new("INVALID_COSIGNATURE", "Unknown co-signer"))?;
        let cosigner_pk_sha512 = pk_hashes
            .get(cosigner_id)
            .ok_or_else(|| ValidationFailure::new("INVALID_COSIGNATURE", "Unknown co-signer"))?;
        if cosigner_pk_sha512 == author_pk_sha512
            || cosigner_kp.public_key_b64 == author_kp.public_key_b64
        {
            return Err(ValidationFailure::new(
                "COSIGNER_KEY_ALIAS_FORBIDDEN",
                "Co-signer shares author's ML-DSA-87 public key",
            ));
        }
        if cosig["algorithm"].as_str() != Some("ML-DSA-87")
            || cosig["mlDsaContext"].as_str() != Some("ket-cnsa-2.0")
            || cosig["cosignerPublicKeySha512"].as_str() != Some(cosigner_pk_sha512.as_str())
        {
            return Err(ValidationFailure::new(
                "INVALID_COSIGNATURE",
                "Invalid co-signature metadata",
            ));
        }
        let cosig_b64 = cosig["signatureB64"].as_str().unwrap_or_default();
        let _ = decode_canonical_b64(cosig_b64, ml_dsa_87::SIG_LEN)?;
        if payload["protocolVersion"].as_u64() != Some(1)
            || payload["changeSetId"].as_str() != Some(expected_cs_id.as_str())
            || payload["membersRootSha512"] != header["membersRootSha512"]
            || payload["memberCount"] != header["memberCount"]
            || payload["repositoryWorkspaceId"] != repo["workspaceId"]
            || payload["targetTrack"].as_str() != Some(target_track)
            || payload["solveMode"].as_str() != Some(solve_mode)
            || payload["baseFrontier"] != header["baseFrontier"]
        {
            return Err(ValidationFailure::new(
                "INVALID_COSIGNATURE",
                "Co-signature payload field binding mismatch",
            ));
        }
        let cosign_bytes = domain_payload(b"ket-change-set-cosign-v1:", payload)?;
        if !cosigner_kp.verify_bytes(&cosign_bytes, cosig_b64) {
            return Err(ValidationFailure::new(
                "INVALID_COSIGNATURE",
                "ML-DSA-87 co-signature verification failed",
            ));
        }
    }

    Ok((header, expected_cs_id, signing_payload))
}

struct VerifiedAtomicLanding {
    change_set_id: String,
    canonical_header_sha512: String,
    author_signing_payload_sha512: String,
    member_digests: Vec<String>,
    member_leaves_hex: Vec<String>,
    members_root_hex: String,
}

fn verify_atomic_landing(
    envelope: &Value,
    members: &[Value],
    expected_repo: &Value,
    registry: &KeyRegistry,
    pk_hashes: &BTreeMap<String, String>,
) -> Result<VerifiedAtomicLanding, ValidationFailure> {
    let (header, change_set_id, signing_payload) =
        verify_envelope(envelope, expected_repo, registry, pk_hashes)?;
    let member_count = header["memberCount"].as_u64().unwrap_or(0) as usize;
    if members.len() != member_count {
        return Err(ValidationFailure::new(
            "ATOMIC_LANDING_INCOMPLETE",
            format!("Expected {member_count} members, got {}", members.len()),
        ));
    }

    let header_author = header["author"].as_str().unwrap_or_default();
    let header_principal = header.get("principal");
    let header_base_frontier = header["baseFrontier"].as_str().unwrap_or_default();
    let requires_cosign = header["applicationConstraints"]["requiresIndependentCosign"]
        .as_bool()
        .unwrap_or(false);

    let mut id_to_index: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, m) in members.iter().enumerate() {
        if m["protocolVersion"].as_u64() != Some(1) {
            return Err(ValidationFailure::new(
                "UNSUPPORTED_PROTOCOL_VERSION",
                "Unsupported member protocolVersion",
            ));
        }
        if m["author"].as_str() != Some(header_author) {
            return Err(ValidationFailure::new(
                "CROSS_AUTHOR_MEMBER",
                format!("Member {idx} author disagrees with header"),
            ));
        }
        if m.get("principal") != header_principal {
            return Err(ValidationFailure::new(
                "PRINCIPAL_MISMATCH",
                format!("Member {idx} principal disagrees with header"),
            ));
        }
        if m["baseFrontier"].as_str() != Some(header_base_frontier) {
            return Err(ValidationFailure::new(
                "MEMBER_BASE_FRONTIER_MISMATCH",
                format!("Member {idx} baseFrontier disagrees with header"),
            ));
        }
        let pid = m["patchId"].as_str().filter(|s| !s.is_empty()).ok_or_else(|| {
            ValidationFailure::new("DUPLICATE_PATCH_ID", "Empty member patchId")
        })?;
        if id_to_index.insert(pid.to_owned(), idx).is_some() {
            return Err(ValidationFailure::new(
                "DUPLICATE_PATCH_ID",
                format!("Duplicate patchId '{pid}'"),
            ));
        }
        if m["coSigned"].as_bool() == Some(true) && !requires_cosign {
            return Err(ValidationFailure::new(
                "CONSTRAINT_VIOLATION",
                "Member sets coSigned=true while header requiresIndependentCosign=false",
            ));
        }
    }

    if let Some(hp_list) = header["parents"].as_array() {
        for hp in hp_list {
            if let Some(s) = hp.as_str() {
                if id_to_index.contains_key(s) {
                    return Err(ValidationFailure::new(
                        "NON_TOPOLOGICAL_INTRA_PARENT",
                        "Header parents must not reference a member patchId",
                    ));
                }
            }
        }
    }

    for (idx, m) in members.iter().enumerate() {
        if let Some(parents) = m["parents"].as_array() {
            for p in parents {
                if let Some(pid) = p.as_str() {
                    if let Some(&target_idx) = id_to_index.get(pid) {
                        if target_idx >= idx {
                            return Err(ValidationFailure::new(
                                "NON_TOPOLOGICAL_INTRA_PARENT",
                                format!(
                                    "Member {idx} references sibling '{pid}' at index {target_idx} >= {idx}"
                                ),
                            ));
                        }
                    }
                }
            }
        }
    }

    let mut digests = Vec::with_capacity(members.len());
    let mut leaves = Vec::with_capacity(members.len());
    let mut leaves_hex = Vec::with_capacity(members.len());
    for (idx, m) in members.iter().enumerate() {
        let d = patch_digest_sha512(m)?;
        let pid = m["patchId"].as_str().unwrap_or_default();
        let l = leaf_hash(idx as u32, pid, &d)?;
        digests.push(d);
        leaves_hex.push(hex::encode(l));
        leaves.push(l);
    }

    let root_hex = hex::encode(merkle_root(&leaves)?);
    if header["membersRootSha512"].as_str() != Some(root_hex.as_str()) {
        return Err(ValidationFailure::new(
            "MEMBERS_ROOT_MISMATCH",
            "Recomputed membersRootSha512 disagrees with header",
        ));
    }

    Ok(VerifiedAtomicLanding {
        change_set_id,
        canonical_header_sha512: sha512_hex(&jcs_bytes(header)?),
        author_signing_payload_sha512: sha512_hex(&signing_payload),
        member_digests: digests,
        member_leaves_hex: leaves_hex,
        members_root_hex: root_hex,
    })
}

fn verify_downgrade_guard(
    activation_index: u64,
    min_write_version: u64,
    submitted_index: u64,
    submitted_version: u64,
) -> Result<(), ValidationFailure> {
    if submitted_index >= activation_index && submitted_version < min_write_version {
        return Err(ValidationFailure::new(
            "PROTOCOL_DOWNGRADE_FORBIDDEN",
            format!(
                "Entry at index {submitted_index} uses protocol v{submitted_version} < v{min_write_version}"
            ),
        ));
    }
    Ok(())
}

fn sign_deterministic_from_seed(seed_hex: &str, rnd_hex: &str, payload: &[u8]) -> String {
    let seed_vec = hex::decode(seed_hex).expect("decode seed hex");
    let seed: [u8; 32] = seed_vec.try_into().expect("32-byte keygen seed");
    let rnd_vec = hex::decode(rnd_hex).expect("decode rnd hex");
    let rnd: [u8; 32] = rnd_vec.try_into().expect("32-byte signing rnd");
    let (_pk, sk) = ml_dsa_87::KG::keygen_from_seed(&seed);
    let sig = sk
        .try_sign_with_seed(&rnd, payload, KET_ML_DSA_CTX)
        .expect("deterministic ML-DSA-87 sign");
    B64.encode(sig)
}

#[test]
fn verifies_deterministic_ml_dsa_87_identities_and_domain_tag_disjointness() {
    let bundle = load_vectors_bundle();
    assert_eq!(bundle["protocol"].as_str(), Some("ket-change-set-v1"));
    assert_eq!(bundle["protocolVersion"].as_u64(), Some(1));
    assert_eq!(bundle["mlDsaAlgorithm"].as_str(), Some("ML-DSA-87"));
    assert_eq!(bundle["mlDsaContext"].as_str(), Some("ket-cnsa-2.0"));

    let identities = bundle["identities"].as_object().expect("identities");
    for (actor_id, ident) in identities {
        let seed_vec = hex::decode(ident["testKeygenSeedHex"].as_str().expect("seed")).unwrap();
        let seed: [u8; 32] = seed_vec.try_into().expect("32-byte seed");
        let (pk, _sk) = ml_dsa_87::KG::keygen_from_seed(&seed);
        let pk_bytes = pk.into_bytes();
        let expected_b64 = B64.encode(pk_bytes);
        assert_eq!(ident["publicKeyB64"].as_str(), Some(expected_b64.as_str()));
        assert_eq!(
            ident["publicKeySha512"].as_str(),
            Some(sha512_hex(&pk_bytes).as_str())
        );
        let kp = ActorKeyPair {
            actor_id: actor_id.clone(),
            algorithm: "ML-DSA-87".to_owned(),
            public_key_b64: expected_b64,
            private_key_b64: None,
        };
        kp.validate_public()
            .expect("valid ML-DSA-87 public key in ket-crypto");
    }

    let mut all_tags: BTreeSet<String> = BTreeSet::new();
    for val in bundle["domainTags"]
        .as_object()
        .expect("domainTags")
        .values()
    {
        let tag = val.as_str().expect("tag str").to_owned();
        assert!(tag.ends_with(':'), "domain tag must end with ':' ({tag})");
        assert!(all_tags.insert(tag.clone()), "duplicate domain tag {tag}");
    }
    for val in bundle["existingV1DomainTags"]
        .as_array()
        .expect("existingV1DomainTags")
    {
        let tag = val.as_str().expect("v1 tag str").to_owned();
        assert!(tag.ends_with(':'), "v1 domain tag must end with ':' ({tag})");
        assert!(
            all_tags.insert(tag.clone()),
            "change-set domain tag collided with existing v1 tag {tag}"
        );
    }
    for a in &all_tags {
        for b in &all_tags {
            if a != b {
                assert!(
                    !a.starts_with(b.as_str()),
                    "domain tag prefix ambiguity: '{a}' starts with '{b}'"
                );
            }
        }
    }
}

#[test]
fn verifies_all_positive_vectors_and_deterministic_ml_dsa_87_signatures() {
    let bundle = load_vectors_bundle();
    let (registry, pk_hashes) = build_key_registry(&bundle);
    let identities = bundle["identities"].as_object().expect("identities");

    let positive = bundle["positiveVectors"]
        .as_array()
        .expect("positiveVectors");
    assert!(positive.len() >= 6);

    for vec in positive {
        let id = vec["id"].as_str().expect("vector id");
        let mode = vec["mode"].as_str().expect("vector mode");
        let expected = &vec["expected"];

        match mode {
            "atomic_landing" | "selective_revert" => {
                let members = vec["members"].as_array().expect("members array");
                let res = verify_atomic_landing(
                    &vec["envelope"],
                    members,
                    &vec["expectedRepository"],
                    &registry,
                    &pk_hashes,
                )
                .unwrap_or_else(|e| panic!("positive vector '{id}' failed: {e:?}"));

                assert_eq!(res.change_set_id, expected["changeSetId"].as_str().unwrap());
                assert_eq!(
                    res.members_root_hex,
                    expected["membersRootSha512"].as_str().unwrap()
                );
                assert_eq!(
                    res.canonical_header_sha512,
                    expected["canonicalHeaderSha512"].as_str().unwrap()
                );
                assert_eq!(
                    res.author_signing_payload_sha512,
                    expected["authorSigningPayloadSha512"].as_str().unwrap()
                );
                let exp_digests: Vec<String> = expected["memberPatchDigestsSha512"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_owned())
                    .collect();
                assert_eq!(res.member_digests, exp_digests);
                let exp_leaves: Vec<String> = expected["memberLeafHashesSha512"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_owned())
                    .collect();
                assert_eq!(res.member_leaves_hex, exp_leaves);

                let proofs = expected["inclusionProofs"].as_array().unwrap();
                assert_eq!(proofs.len(), members.len());
                for (member, proof) in members.iter().zip(proofs.iter()) {
                    verify_inclusion_proof(member, proof, members.len(), &res.members_root_hex)
                        .unwrap_or_else(|e| panic!("proof failed in '{id}': {e:?}"));
                }

                let author = vec["envelope"]["header"]["author"].as_str().unwrap();
                let author_ident = &identities[author];
                let signing_payload =
                    domain_payload(b"ket-change-set-v1:", &vec["envelope"]["header"]).unwrap();
                let repro_sig = sign_deterministic_from_seed(
                    author_ident["testKeygenSeedHex"].as_str().unwrap(),
                    author_ident["testSigningRndHex"].as_str().unwrap(),
                    &signing_payload,
                );
                assert_eq!(
                    vec["envelope"]["authorSignature"]["signatureB64"].as_str(),
                    Some(repro_sig.as_str()),
                    "author signature in '{id}' must match deterministic FIPS 204 ML-DSA-87 reproduction"
                );

                if let Some(cosigs) = vec["envelope"].get("cosignatures").and_then(Value::as_array) {
                    for cosig in cosigs {
                        let cid = cosig["payload"]["cosignerId"].as_str().unwrap();
                        let c_ident = &identities[cid];
                        let c_payload =
                            domain_payload(b"ket-change-set-cosign-v1:", &cosig["payload"])
                                .unwrap();
                        let c_repro = sign_deterministic_from_seed(
                            c_ident["testKeygenSeedHex"].as_str().unwrap(),
                            c_ident["testSigningRndHex"].as_str().unwrap(),
                            &c_payload,
                        );
                        assert_eq!(
                            cosig["signatureB64"].as_str(),
                            Some(c_repro.as_str()),
                            "cosignature in '{id}' must match deterministic FIPS 204 reproduction"
                        );
                    }
                }
            }
            "partial_retention" => {
                let (header, cs_id, _) = verify_envelope(
                    &vec["envelope"],
                    &vec["expectedRepository"],
                    &registry,
                    &pk_hashes,
                )
                .unwrap_or_else(|e| panic!("partial_retention '{id}' failed: {e:?}"));
                assert_eq!(cs_id, expected["changeSetId"].as_str().unwrap());
                let member_count = header["memberCount"].as_u64().unwrap() as usize;
                let root_hex = header["membersRootSha512"].as_str().unwrap();
                let mut leaves_by_idx: BTreeMap<usize, [u8; 64]> = BTreeMap::new();
                for item in vec["retainedMembers"].as_array().unwrap() {
                    let idx = item["index"].as_u64().unwrap() as usize;
                    verify_inclusion_proof(&item["member"], &item["inclusionProof"], member_count, root_hex)
                        .unwrap();
                    let d = patch_digest_sha512(&item["member"]).unwrap();
                    let pid = item["member"]["patchId"].as_str().unwrap();
                    leaves_by_idx.insert(idx, leaf_hash(idx as u32, pid, &d).unwrap());
                }
                for tomb in vec["excisedLeafTombstones"].as_array().unwrap() {
                    let idx = tomb["index"].as_u64().unwrap() as usize;
                    let raw: [u8; 64] = hex::decode(tomb["leafHashSha512"].as_str().unwrap())
                        .unwrap()
                        .try_into()
                        .unwrap();
                    leaves_by_idx.insert(idx, raw);
                }
                let ordered: Vec<[u8; 64]> = (0..member_count)
                    .map(|i| *leaves_by_idx.get(&i).expect("complete leaf coverage"))
                    .collect();
                assert_eq!(hex::encode(merkle_root(&ordered).unwrap()), root_hex);
            }
            "proposal_approval" => {
                let (header, cs_id, _) = verify_envelope(
                    &vec["envelope"],
                    &vec["expectedRepository"],
                    &registry,
                    &pk_hashes,
                )
                .unwrap();
                assert_eq!(cs_id, expected["changeSetId"].as_str().unwrap());
                let member_count = header["memberCount"].as_u64().unwrap() as usize;
                let root_hex = header["membersRootSha512"].as_str().unwrap();
                for item in vec["retainedMembers"].as_array().unwrap() {
                    verify_inclusion_proof(&item["member"], &item["inclusionProof"], member_count, root_hex)
                        .unwrap();
                }
                let sel_digest = sha512_hex(
                    &domain_payload(b"ket-proposal-selection-v1:", &vec["proposalSelection"])
                        .unwrap(),
                );
                assert_eq!(sel_digest, expected["selectionDigestSha512"].as_str().unwrap());
                let approval = &vec["proposalApproval"];
                let payload = &approval["payload"];
                assert_eq!(payload["protocolVersion"].as_u64(), Some(3));
                assert_eq!(payload["selectionDigestSha512"].as_str(), Some(sel_digest.as_str()));
                let approver_id = payload["approverId"].as_str().unwrap();
                assert_ne!(approver_id, header["author"].as_str().unwrap());
                let approver_kp = registry.get(approver_id).unwrap();
                let author_kp = registry.get(header["author"].as_str().unwrap()).unwrap();
                assert_ne!(approver_kp.public_key_b64, author_kp.public_key_b64);

                let approval_bytes = domain_payload(b"ket-proposal-approve-v3:", payload).unwrap();
                assert_eq!(
                    sha512_hex(&approval_bytes),
                    expected["approvalSigningPayloadSha512"].as_str().unwrap()
                );
                let sig_b64 = approval["signatureB64"].as_str().unwrap();
                assert!(
                    approver_kp.verify_bytes(&approval_bytes, sig_b64),
                    "proposal approval ML-DSA-87 signature must verify"
                );
                let a_ident = &identities[approver_id];
                let repro = sign_deterministic_from_seed(
                    a_ident["testKeygenSeedHex"].as_str().unwrap(),
                    a_ident["testSigningRndHex"].as_str().unwrap(),
                    &approval_bytes,
                );
                assert_eq!(sig_b64, repro);
            }
            other => panic!("Unexpected positive vector mode: {other}"),
        }
    }

    let act = &bundle["formatActivationVector"];
    let act_payload = &act["payload"];
    let act_sig = &act["signature"];
    let act_actor = act_payload["authorizedBy"].as_str().unwrap();
    let act_bytes = domain_payload(b"ket-format-activation-v1:", act_payload).unwrap();
    assert_eq!(
        sha512_hex(&act_bytes),
        act["expectedSigningPayloadSha512"].as_str().unwrap()
    );
    let act_kp = registry.get(act_actor).unwrap();
    assert!(act_kp.verify_bytes(&act_bytes, act_sig["signatureB64"].as_str().unwrap()));
    let act_ident = &identities[act_actor];
    assert_eq!(
        act_sig["signatureB64"].as_str().unwrap(),
        sign_deterministic_from_seed(
            act_ident["testKeygenSeedHex"].as_str().unwrap(),
            act_ident["testSigningRndHex"].as_str().unwrap(),
            &act_bytes,
        )
    );
}

#[test]
fn rejects_all_negative_vectors_with_expected_error_codes() {
    let bundle = load_vectors_bundle();
    let (registry, pk_hashes) = build_key_registry(&bundle);
    let negatives = bundle["negativeVectors"]
        .as_array()
        .expect("negativeVectors");
    assert!(negatives.len() >= 19);

    for vec in negatives {
        let id = vec["id"].as_str().expect("neg id");
        let kind = vec["kind"].as_str().expect("neg kind");
        let expected_code = vec["expectedErrorCode"].as_str().expect("expectedErrorCode");

        let err = match kind {
            "atomic_landing" => {
                let members = vec["members"].as_array().expect("members");
                verify_atomic_landing(
                    &vec["envelope"],
                    members,
                    &vec["expectedRepository"],
                    &registry,
                    &pk_hashes,
                )
                .err()
            }
            "partial_retention" => {
                let res = verify_envelope(
                    &vec["envelope"],
                    &vec["expectedRepository"],
                    &registry,
                    &pk_hashes,
                )
                .and_then(|(header, _, _)| {
                    let count = header["memberCount"].as_u64().unwrap() as usize;
                    let root = header["membersRootSha512"].as_str().unwrap();
                    for item in vec["retainedMembers"].as_array().unwrap() {
                        verify_inclusion_proof(&item["member"], &item["inclusionProof"], count, root)?;
                    }
                    Ok(())
                });
                res.err()
            }
            "downgrade_check" => verify_downgrade_guard(
                vec["activationLogIndex"].as_u64().unwrap(),
                vec["minWriteProtocolVersion"].as_u64().unwrap(),
                vec["submittedEntryLogIndex"].as_u64().unwrap(),
                vec["submittedEntryProtocolVersion"].as_u64().unwrap(),
            )
            .err(),
            "canonical_json_check" => {
                validate_raw_canonical_json(vec["rawJson"].as_str().unwrap()).err()
            }
            other => panic!("Unknown negative vector kind '{other}'"),
        };

        let failure = err.unwrap_or_else(|| {
            panic!("Negative vector '{id}' unexpectedly succeeded (expected {expected_code})")
        });
        assert_eq!(
            failure.code, expected_code,
            "Negative vector '{id}' returned wrong error code: {failure:?}"
        );
    }
}

fn member_json_to_causal_patch(member: &Value) -> CausalPatch {
    let mut obj = member.as_object().expect("member object").clone();
    let patch_id = obj.remove("patchId").expect("patchId");
    obj.insert("id".into(), patch_id);
    obj.remove("protocolVersion");
    serde_json::from_value(Value::Object(obj)).expect("convert MemberPatchPayload to CausalPatch")
}

#[test]
fn shared_change_set_membership_never_propagates_excision_taint() {
    let bundle = load_vectors_bundle();
    let fixture = &bundle["nonCausalityExcisionFixture"];
    let source_id = fixture["sourceVectorId"].as_str().unwrap();
    let src = bundle["positiveVectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"].as_str() == Some(source_id))
        .expect("source vector");

    let mut patches = vec![member_json_to_causal_patch(&fixture["precedingMaliciousPatch"])];
    for m in src["members"].as_array().unwrap() {
        patches.push(member_json_to_causal_patch(m));
    }

    let partition = partition_for_excision(&patches, fixture["compromisedActor"].as_str().unwrap());

    let to_vec = |v: &Value| -> Vec<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_owned())
            .collect()
    };

    assert_eq!(partition.malicious, to_vec(&fixture["expectedMalicious"]));
    assert_eq!(partition.tainted, to_vec(&fixture["expectedTainted"]));
    assert_eq!(partition.clean, to_vec(&fixture["expectedClean"]));
}
