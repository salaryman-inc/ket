//! RFC 9162 left-balanced `SHA-512` Merkle tree and on-demand inclusion proofs (`spec-v1.md` §5.2).

use super::canonical::{decode_sha512_hex, domain_jcs_payload, validate_lower_hex};
use super::types::{
    ExcisedLeafTombstone, MemberInclusionProof, MemberPatchPayload, MerkleSibling, MerkleSide,
    RetainedMember,
};
use super::{
    ChangeSetError, ChangeSetErrorCode, DOMAIN_CS_LEAF_V1, DOMAIN_CS_NODE_V1, DOMAIN_CS_PATCH_V1,
    MAX_CHANGE_SET_MEMBERS,
};
use crate::fast_sha512;
use sha2::{Digest, Sha512};
use std::collections::BTreeMap;

/// Layer 0 member patch digest: `SHA-512(b"ket-cs-patch-v1:" || JCS(MemberPatchPayload))`.
pub fn member_patch_digest(member: &MemberPatchPayload) -> Result<[u8; 64], ChangeSetError> {
    let payload = domain_jcs_payload(DOMAIN_CS_PATCH_V1, member)?;
    Ok(fast_sha512(&payload))
}

/// Layer 0 member patch digest as a 128-character lowercase hex string.
pub fn member_patch_digest_hex(member: &MemberPatchPayload) -> Result<String, ChangeSetError> {
    Ok(hex::encode(member_patch_digest(member)?))
}

/// Layer 1 position-bound Merkle leaf hash (`spec-v1.md` §5.2):
/// `SHA-512(b"ket-cs-leaf-v1:" || u32_be(index) || u32_be(len(patchId)) || utf8(patchId) || raw64(patchDigest))`.
pub fn merkle_leaf_hash(index: u32, patch_id: &str, patch_digest: &[u8; 64]) -> [u8; 64] {
    let id_bytes = patch_id.as_bytes();
    let mut h = Sha512::new();
    h.update(DOMAIN_CS_LEAF_V1);
    h.update(index.to_be_bytes());
    h.update((id_bytes.len() as u32).to_be_bytes());
    h.update(id_bytes);
    h.update(patch_digest);
    h.finalize().into()
}

/// Layer 1 Merkle internal node hash (`spec-v1.md` §5.2):
/// `SHA-512(b"ket-cs-node-v1:" || raw64(left) || raw64(right))`.
pub fn merkle_node_hash(left: &[u8; 64], right: &[u8; 64]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(DOMAIN_CS_NODE_V1);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

const fn largest_power_of_two_less_than(n: usize) -> usize {
    1usize << (n - 1).ilog2()
}

/// Compute the RFC 9162 left-balanced SHA-512 Merkle Tree Hash (`MTH`) over `leaves`.
pub fn merkle_root(leaves: &[[u8; 64]]) -> Result<[u8; 64], ChangeSetError> {
    match leaves.len() {
        0 => Err(ChangeSetError::new(
            ChangeSetErrorCode::EmptyChangeSet,
            "Cannot compute Merkle root for an empty change set",
        )),
        1 => Ok(leaves[0]),
        n if n > MAX_CHANGE_SET_MEMBERS => Err(ChangeSetError::new(
            ChangeSetErrorCode::MemberCountExceeded,
            format!("Member count {n} exceeds MAX_CHANGE_SET_MEMBERS ({MAX_CHANGE_SET_MEMBERS})"),
        )),
        n => {
            let k = largest_power_of_two_less_than(n);
            let left = merkle_root(&leaves[..k])?;
            let right = merkle_root(&leaves[k..])?;
            Ok(merkle_node_hash(&left, &right))
        }
    }
}

/// Compute the unique expected sibling side sequence for `index` in an `N`-leaf RFC 9162 tree.
pub fn expected_proof_sides(
    index: usize,
    member_count: usize,
) -> Result<Vec<MerkleSide>, ChangeSetError> {
    if member_count == 0 || member_count > MAX_CHANGE_SET_MEMBERS || index >= member_count {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::InvalidMerkleProof,
            format!("Proof index {index} out of bounds for memberCount {member_count}"),
        ));
    }
    if member_count == 1 {
        return Ok(Vec::new());
    }
    let k = largest_power_of_two_less_than(member_count);
    if index < k {
        let mut sides = expected_proof_sides(index, k)?;
        sides.push(MerkleSide::Right);
        Ok(sides)
    } else {
        let mut sides = expected_proof_sides(index - k, member_count - k)?;
        sides.push(MerkleSide::Left);
        Ok(sides)
    }
}

fn rfc9162_path(index: usize, leaves: &[[u8; 64]]) -> Result<Vec<MerkleSibling>, ChangeSetError> {
    let n = leaves.len();
    if n <= 1 {
        return Ok(Vec::new());
    }
    let k = largest_power_of_two_less_than(n);
    if index < k {
        let mut path = rfc9162_path(index, &leaves[..k])?;
        let right = merkle_root(&leaves[k..])?;
        path.push(MerkleSibling {
            hash_sha512: hex::encode(right),
            side: MerkleSide::Right,
        });
        Ok(path)
    } else {
        let mut path = rfc9162_path(index - k, &leaves[k..])?;
        let left = merkle_root(&leaves[..k])?;
        path.push(MerkleSibling {
            hash_sha512: hex::encode(left),
            side: MerkleSide::Left,
        });
        Ok(path)
    }
}

/// Generate a [`MemberInclusionProof`] from precomputed leaf hashes.
pub fn generate_inclusion_proof_from_leaves(
    leaves: &[[u8; 64]],
    index: usize,
    patch_id: &str,
    patch_digest_hex: &str,
) -> Result<MemberInclusionProof, ChangeSetError> {
    if leaves.is_empty() || leaves.len() > MAX_CHANGE_SET_MEMBERS || index >= leaves.len() {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::InvalidMerkleProof,
            format!(
                "Cannot generate inclusion proof for index {index} of {} leaves",
                leaves.len()
            ),
        ));
    }
    validate_lower_hex(
        patch_digest_hex,
        128,
        ChangeSetErrorCode::PatchDigestMismatch,
        "patchDigestSha512",
    )?;
    let siblings = rfc9162_path(index, leaves)?;
    let index_u32 = u32::try_from(index).map_err(|_| {
        ChangeSetError::new(ChangeSetErrorCode::InvalidMerkleProof, "Leaf index overflow")
    })?;
    Ok(MemberInclusionProof {
        index: index_u32,
        patch_digest_sha512: patch_digest_hex.to_owned(),
        patch_id: patch_id.to_owned(),
        siblings,
    })
}

/// Generate an on-demand RFC 9162 [`MemberInclusionProof`] for `members[index]`.
pub fn generate_inclusion_proof(
    members: &[MemberPatchPayload],
    index: usize,
) -> Result<MemberInclusionProof, ChangeSetError> {
    if members.is_empty() {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::EmptyChangeSet,
            "Cannot generate inclusion proof for empty change set",
        ));
    }
    if members.len() > MAX_CHANGE_SET_MEMBERS {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::MemberCountExceeded,
            format!(
                "Member count {} exceeds MAX_CHANGE_SET_MEMBERS ({MAX_CHANGE_SET_MEMBERS})",
                members.len()
            ),
        ));
    }
    if index >= members.len() {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::InvalidMerkleProof,
            format!(
                "Inclusion proof index {index} out of bounds for {} members",
                members.len()
            ),
        ));
    }
    let mut leaves = Vec::with_capacity(members.len());
    let mut target_digest_hex = String::new();
    for (i, member) in members.iter().enumerate() {
        let digest = member_patch_digest(member)?;
        leaves.push(merkle_leaf_hash(i as u32, &member.patch_id, &digest));
        if i == index {
            target_digest_hex = hex::encode(digest);
        }
    }
    generate_inclusion_proof_from_leaves(&leaves, index, &members[index].patch_id, &target_digest_hex)
}

type AssembledLeaves = (Vec<[u8; 64]>, BTreeMap<u32, (String, String)>);

/// Reconstruct the complete ordered leaf vector from surviving members and leaf tombstones.
fn assemble_leaves_with_tombstones(
    member_count: u32,
    retained: &[RetainedMember],
    tombstones: &[ExcisedLeafTombstone],
) -> Result<AssembledLeaves, ChangeSetError> {
    let count = member_count as usize;
    if count == 0 {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::EmptyChangeSet,
            "memberCount must be >= 1",
        ));
    }
    if count > MAX_CHANGE_SET_MEMBERS {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::MemberCountExceeded,
            format!("memberCount {count} exceeds MAX_CHANGE_SET_MEMBERS"),
        ));
    }
    let mut by_index: BTreeMap<u32, [u8; 64]> = BTreeMap::new();
    let mut retained_meta: BTreeMap<u32, (String, String)> = BTreeMap::new();
    for item in retained {
        if item.index >= member_count {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::InvalidMerkleProof,
                format!("Retained member index {} >= {member_count}", item.index),
            ));
        }
        let digest = member_patch_digest(&item.member)?;
        let leaf = merkle_leaf_hash(item.index, &item.member.patch_id, &digest);
        if by_index.insert(item.index, leaf).is_some() {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::InvalidMerkleProof,
                format!("Duplicate slot index {} in retained members", item.index),
            ));
        }
        retained_meta.insert(item.index, (item.member.patch_id.clone(), hex::encode(digest)));
    }
    for tomb in tombstones {
        if tomb.index >= member_count {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::InvalidMerkleProof,
                format!("Tombstone index {} >= {member_count}", tomb.index),
            ));
        }
        let leaf = decode_sha512_hex(&tomb.leaf_hash_sha512, ChangeSetErrorCode::InvalidMerkleProof)?;
        if by_index.insert(tomb.index, leaf).is_some() {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::InvalidMerkleProof,
                format!("Overlapping slot index {} between retained members and tombstones", tomb.index),
            ));
        }
    }
    if by_index.len() != count {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::InvalidMerkleProof,
            format!(
                "Incomplete leaf coverage: have {} slots out of {count}",
                by_index.len()
            ),
        ));
    }
    let ordered = (0..member_count)
        .map(|i| by_index[&i])
        .collect::<Vec<_>>();
    Ok((ordered, retained_meta))
}

/// Reconstruct `membersRootSha512` from surviving members and excised/crypto-shredded tombstones.
pub fn reconstruct_root_with_tombstones(
    member_count: u32,
    retained: &[RetainedMember],
    tombstones: &[ExcisedLeafTombstone],
) -> Result<String, ChangeSetError> {
    let (leaves, _) = assemble_leaves_with_tombstones(member_count, retained, tombstones)?;
    Ok(hex::encode(merkle_root(&leaves)?))
}

/// Regenerate an on-demand [`MemberInclusionProof`] for `target_index` after compaction/shredding
/// without duplicating stored proof paths per patch (`#390` & `#393` support).
pub fn generate_inclusion_proof_with_tombstones(
    member_count: u32,
    retained: &[RetainedMember],
    tombstones: &[ExcisedLeafTombstone],
    target_index: u32,
) -> Result<MemberInclusionProof, ChangeSetError> {
    let (leaves, retained_meta) =
        assemble_leaves_with_tombstones(member_count, retained, tombstones)?;
    let (patch_id, digest_hex) = retained_meta.get(&target_index).ok_or_else(|| {
        ChangeSetError::new(
            ChangeSetErrorCode::InvalidMerkleProof,
            format!("Slot {target_index} is not a retained member"),
        )
    })?;
    generate_inclusion_proof_from_leaves(&leaves, target_index as usize, patch_id, digest_hex)
}

/// Verify a [`MemberInclusionProof`] against `member`, `member_count`, and `expected_root_hex`.
///
/// Recomputes `patchDigestSha512` from `member` (never trusting a claimed digest) and validates
/// exact RFC 9162 sibling count, side order, and resulting root hash. Returns the recomputed
/// `patchDigestSha512` hex string on success.
pub fn verify_inclusion_proof(
    member: &MemberPatchPayload,
    proof: &MemberInclusionProof,
    member_count: u32,
    expected_root_hex: &str,
) -> Result<String, ChangeSetError> {
    let count = member_count as usize;
    if count == 0 || count > MAX_CHANGE_SET_MEMBERS || (proof.index as usize) >= count {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::InvalidMerkleProof,
            format!(
                "Proof index {} out of bounds for memberCount {member_count}",
                proof.index
            ),
        ));
    }
    validate_lower_hex(
        expected_root_hex,
        128,
        ChangeSetErrorCode::MembersRootMismatch,
        "membersRootSha512",
    )?;
    if proof.patch_id != member.patch_id {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::InvalidMerkleProof,
            format!(
                "Proof patchId '{}' disagrees with member patchId '{}'",
                proof.patch_id, member.patch_id
            ),
        ));
    }
    let recomputed_digest = member_patch_digest(member)?;
    let recomputed_digest_hex = hex::encode(recomputed_digest);
    if proof.patch_digest_sha512 != recomputed_digest_hex {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::PatchDigestMismatch,
            "Proof patchDigestSha512 disagrees with recomputed member digest",
        ));
    }
    let expected_sides = expected_proof_sides(proof.index as usize, count)?;
    if proof.siblings.len() != expected_sides.len() {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::InvalidMerkleProof,
            format!(
                "Expected {} Merkle siblings, got {}",
                expected_sides.len(),
                proof.siblings.len()
            ),
        ));
    }
    let mut acc = merkle_leaf_hash(proof.index, &member.patch_id, &recomputed_digest);
    for (step, expected_side) in proof.siblings.iter().zip(expected_sides.iter()) {
        if step.side != *expected_side {
            return Err(ChangeSetError::new(
                ChangeSetErrorCode::InvalidMerkleProof,
                format!(
                    "Invalid Merkle sibling side {:?} (expected {:?})",
                    step.side, expected_side
                ),
            ));
        }
        let sib = decode_sha512_hex(&step.hash_sha512, ChangeSetErrorCode::InvalidMerkleProof)?;
        acc = match step.side {
            MerkleSide::Right => merkle_node_hash(&acc, &sib),
            MerkleSide::Left => merkle_node_hash(&sib, &acc),
        };
    }
    if hex::encode(acc) != expected_root_hex {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::InvalidMerkleProof,
            "Recomputed Merkle root does not match header.membersRootSha512",
        ));
    }
    Ok(recomputed_digest_hex)
}
