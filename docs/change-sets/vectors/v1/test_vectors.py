"""Independent pure-Python reference validator for ket-change-set-v1 test vectors.

Uses only the Python standard library to independently validate canonical JCS encoding,
domain separation, SHA-512 member digests, RFC 9162 left-balanced Merkle trees and
inclusion proofs, non-circular changeSetId derivation, structural ML-DSA-87 constraints,
downgrade protection, and per-patch excision non-causality.
"""

from __future__ import annotations

import base64
import hashlib
import json
import struct
import unittest
from pathlib import Path
from typing import Any

VECTORS_DIR = Path(__file__).resolve().parent
VECTORS_PATH = VECTORS_DIR / "vectors.json"
SCHEMA_PATH = VECTORS_DIR / "schema.json"

ML_DSA_87_PK_LEN = 2592
ML_DSA_87_SIG_LEN = 4627
MAX_CHANGE_SET_MEMBERS = 1024
ALLOWED_SOLVE_MODES = {"immediate", "queue"}
ALLOWED_COSIGN_CAPS = {
    "actor_approval",
    "effects",
    "protected_witnesses",
    "track_landing",
}


class ValidationError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def reject_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValidationError("NON_CANONICAL_ENCODING", f"Duplicate JSON key: {k}")
        out[k] = v
    return out


def validate_json_numbers(value: Any) -> None:
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return
    if isinstance(value, float):
        raise ValidationError("NON_CANONICAL_ENCODING", "Floating-point numbers are forbidden")
    if isinstance(value, int):
        if abs(value) >= 2**53:
            raise ValidationError("NON_CANONICAL_ENCODING", "Integer outside the safe JSON range")
        return
    if isinstance(value, list):
        for item in value:
            validate_json_numbers(item)
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValidationError("NON_CANONICAL_ENCODING", "Object keys must be strings")
            validate_json_numbers(v)
        return
    raise ValidationError("NON_CANONICAL_ENCODING", f"Unsupported JSON type: {type(value)}")


def jcs_bytes(value: Any) -> bytes:
    validate_json_numbers(value)
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def validate_raw_canonical_json(raw_json: str) -> Any:
    try:
        parsed = json.loads(raw_json, object_pairs_hook=reject_duplicate_keys_hook)
    except ValidationError:
        raise
    except json.JSONDecodeError as exc:
        raise ValidationError("NON_CANONICAL_ENCODING", f"Invalid JSON: {exc}") from exc
    reencoded = jcs_bytes(parsed).decode("utf-8")
    if reencoded != raw_json:
        raise ValidationError("NON_CANONICAL_ENCODING", "Raw JSON is not JCS-Ket-v1 canonical")
    return parsed


def domain_payload(tag: bytes, value: Any) -> bytes:
    if not tag:
        raise ValidationError("NON_CANONICAL_ENCODING", "Empty domain tag")
    return tag + jcs_bytes(value)


def sha512_bytes(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def sha512_hex(data: bytes) -> str:
    return hashlib.sha512(data).hexdigest()


def is_lower_hex(value: Any, length: int) -> bool:
    return (
        isinstance(value, str)
        and len(value) == length
        and all(c in "0123456789abcdef" for c in value)
    )


def decode_canonical_b64(value: Any, expected_len: int) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValidationError("MISSING_OR_INVALID_SIGNATURE", "Empty base64 payload")
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except Exception as exc:
        raise ValidationError("MISSING_OR_INVALID_SIGNATURE", f"Invalid base64: {exc}") from exc
    if base64.b64encode(raw).decode("ascii") != value:
        raise ValidationError("NON_CANONICAL_ENCODING", "Non-canonical base64 encoding")
    if len(raw) != expected_len:
        raise ValidationError(
            "MISSING_OR_INVALID_SIGNATURE",
            f"Decoded length {len(raw)} != expected {expected_len}",
        )
    return raw


def patch_digest_sha512(member: dict[str, Any]) -> str:
    return sha512_hex(domain_payload(b"ket-cs-patch-v1:", member))


def leaf_hash(index: int, patch_id: str, patch_digest_hex: str) -> bytes:
    if not is_lower_hex(patch_digest_hex, 128):
        raise ValidationError("PATCH_DIGEST_MISMATCH", "Invalid patchDigestSha512 hex")
    patch_id_bytes = patch_id.encode("utf-8")
    raw_digest = bytes.fromhex(patch_digest_hex)
    buf = (
        b"ket-cs-leaf-v1:"
        + struct.pack(">II", index, len(patch_id_bytes))
        + patch_id_bytes
        + raw_digest
    )
    return sha512_bytes(buf)


def node_hash(left: bytes, right: bytes) -> bytes:
    return sha512_bytes(b"ket-cs-node-v1:" + left + right)


def largest_power_of_two_less_than(n: int) -> int:
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def merkle_root(leaves: list[bytes]) -> bytes:
    n = len(leaves)
    if n == 0:
        raise ValidationError("EMPTY_CHANGE_SET", "Cannot hash empty Merkle tree")
    if n == 1:
        return leaves[0]
    k = largest_power_of_two_less_than(n)
    return node_hash(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def expected_proof_sides(index: int, member_count: int) -> list[str]:
    if member_count < 1 or index < 0 or index >= member_count:
        raise ValidationError("INVALID_MERKLE_PROOF", "Index out of bounds")
    if member_count == 1:
        return []
    k = largest_power_of_two_less_than(member_count)
    if index < k:
        return expected_proof_sides(index, k) + ["right"]
    return expected_proof_sides(index - k, member_count - k) + ["left"]


def verify_inclusion_proof(
    member: dict[str, Any],
    proof: dict[str, Any],
    member_count: int,
    expected_root_hex: str,
) -> None:
    index = proof.get("index")
    if not isinstance(index, int) or isinstance(index, bool) or index < 0 or index >= member_count:
        raise ValidationError("INVALID_MERKLE_PROOF", "Invalid proof index")
    if proof.get("patchId") != member.get("patchId"):
        raise ValidationError("INVALID_MERKLE_PROOF", "Proof patchId mismatch")
    recomputed_digest = patch_digest_sha512(member)
    if proof.get("patchDigestSha512") != recomputed_digest:
        raise ValidationError("PATCH_DIGEST_MISMATCH", "Proof patchDigestSha512 mismatch")
    siblings = proof.get("siblings")
    if not isinstance(siblings, list):
        raise ValidationError("INVALID_MERKLE_PROOF", "Missing siblings list")
    sides = expected_proof_sides(index, member_count)
    if len(siblings) != len(sides):
        raise ValidationError("INVALID_MERKLE_PROOF", "Unexpected sibling count")
    acc = leaf_hash(index, member["patchId"], recomputed_digest)
    for step, expected_side in zip(siblings, sides):
        side = step.get("side")
        h_hex = step.get("hashSha512")
        if side != expected_side or not is_lower_hex(h_hex, 128):
            raise ValidationError("INVALID_MERKLE_PROOF", f"Invalid sibling side/hash: {side}")
        sib = bytes.fromhex(h_hex)
        acc = node_hash(acc, sib) if side == "right" else node_hash(sib, acc)
    if acc.hex() != expected_root_hex:
        raise ValidationError("INVALID_MERKLE_PROOF", "Merkle root mismatch")


def derive_change_set_id(header: dict[str, Any]) -> str:
    return "cs1_" + sha512_hex(domain_payload(b"ket-change-set-id-v1:", header))


def verify_envelope_structure_and_binding(
    envelope: dict[str, Any],
    expected_repo: dict[str, Any],
    identities: dict[str, dict[str, Any]],
) -> tuple[dict[str, Any], str]:
    if envelope.get("protocolVersion") != 1:
        raise ValidationError("UNSUPPORTED_PROTOCOL_VERSION", "Unsupported envelope version")
    header = envelope.get("header")
    if not isinstance(header, dict) or header.get("protocolVersion") != 1:
        raise ValidationError("UNSUPPORTED_PROTOCOL_VERSION", "Unsupported header version")

    member_count = header.get("memberCount")
    if not isinstance(member_count, int) or isinstance(member_count, bool) or member_count == 0:
        raise ValidationError("EMPTY_CHANGE_SET", "memberCount must be >= 1")
    if member_count > MAX_CHANGE_SET_MEMBERS:
        raise ValidationError("MEMBER_COUNT_EXCEEDED", "memberCount exceeds maximum")

    repo = header.get("repository")
    if not isinstance(repo, dict):
        raise ValidationError("REPOSITORY_MISMATCH", "Missing repository binding")
    genesis = repo.get("genesisMerkleRootSha512")
    ws_id = repo.get("workspaceId")
    if (
        not is_lower_hex(genesis, 128)
        or ws_id != f"ket-ws-v1:{genesis}"
        or repo != expected_repo
    ):
        raise ValidationError("REPOSITORY_MISMATCH", "Repository binding mismatch")

    expected_cs_id = derive_change_set_id(header)
    if envelope.get("changeSetId") != expected_cs_id:
        raise ValidationError("CHANGE_SET_ID_MISMATCH", "changeSetId mismatch")

    author = header.get("author")
    if not isinstance(author, str) or not author or author not in identities:
        raise ValidationError("MISSING_OR_INVALID_SIGNATURE", "Unknown or empty author")

    principal = header.get("principal")
    if principal is not None and principal.get("actorId") != author:
        raise ValidationError("PRINCIPAL_MISMATCH", "Header principal.actorId != author")

    auth_ctx = header.get("authorizationContext", {})
    if auth_ctx.get("solveMode") not in ALLOWED_SOLVE_MODES or not auth_ctx.get("targetTrack"):
        raise ValidationError("CONSTRAINT_VIOLATION", "Invalid authorizationContext")

    constraints = header.get("applicationConstraints", {})
    if (
        constraints.get("landingMode") != "atomic_all"
        or constraints.get("subsetApplication") != "requires_explicit_authorization"
        or constraints.get("persistentGrouping") != "none"
        or constraints.get("orderSemantics") != "serialization_only_non_causal"
        or constraints.get("prePublicationVerified") is not True
    ):
        raise ValidationError("CONSTRAINT_VIOLATION", "Invalid applicationConstraints")

    sig_block = envelope.get("authorSignature")
    if not isinstance(sig_block, dict):
        raise ValidationError("MISSING_OR_INVALID_SIGNATURE", "Missing authorSignature")
    if (
        sig_block.get("algorithm") != "ML-DSA-87"
        or sig_block.get("mlDsaContext") != "ket-cnsa-2.0"
    ):
        raise ValidationError("MISSING_OR_INVALID_SIGNATURE", "Invalid ML-DSA-87 metadata")
    author_identity = identities[author]
    if sig_block.get("signerPublicKeySha512") != author_identity["publicKeySha512"]:
        raise ValidationError("MISSING_OR_INVALID_SIGNATURE", "Signer public key hash mismatch")
    decode_canonical_b64(sig_block.get("signatureB64"), ML_DSA_87_SIG_LEN)

    cosigs = envelope.get("cosignatures", [])
    if constraints.get("requiresIndependentCosign") and not cosigs:
        raise ValidationError("MISSING_OR_INVALID_SIGNATURE", "Missing required co-signature")
    for cosig in cosigs:
        payload = cosig.get("payload", {})
        cosigner_id = payload.get("cosignerId")
        if cosigner_id == author:
            raise ValidationError("SELF_COSIGN_FORBIDDEN", "Author cannot self-cosign")
        if cosigner_id not in identities:
            raise ValidationError("INVALID_COSIGNATURE", "Unknown co-signer")
        cosigner_ident = identities[cosigner_id]
        if (
            cosigner_ident["publicKeySha512"] == author_identity["publicKeySha512"]
            or cosigner_ident["publicKeyB64"] == author_identity["publicKeyB64"]
        ):
            raise ValidationError("COSIGNER_KEY_ALIAS_FORBIDDEN", "Co-signer shares author key")
        if (
            cosig.get("algorithm") != "ML-DSA-87"
            or cosig.get("mlDsaContext") != "ket-cnsa-2.0"
            or cosig.get("cosignerPublicKeySha512") != cosigner_ident["publicKeySha512"]
        ):
            raise ValidationError("INVALID_COSIGNATURE", "Invalid co-signature metadata")
        decode_canonical_b64(cosig.get("signatureB64"), ML_DSA_87_SIG_LEN)
        if (
            payload.get("protocolVersion") != 1
            or payload.get("changeSetId") != expected_cs_id
            or payload.get("membersRootSha512") != header["membersRootSha512"]
            or payload.get("memberCount") != member_count
            or payload.get("repositoryWorkspaceId") != repo["workspaceId"]
            or payload.get("targetTrack") != auth_ctx["targetTrack"]
            or payload.get("solveMode") != auth_ctx["solveMode"]
            or payload.get("baseFrontier") != header["baseFrontier"]
        ):
            raise ValidationError("INVALID_COSIGNATURE", "Co-signature binding mismatch")
        caps = payload.get("approvedCapabilities", [])
        if not caps or caps != sorted(set(caps)) or not set(caps).issubset(ALLOWED_COSIGN_CAPS):
            raise ValidationError("INVALID_COSIGNATURE", "Invalid approvedCapabilities")

    return header, expected_cs_id


def verify_atomic_landing(
    envelope: dict[str, Any],
    members: list[dict[str, Any]],
    expected_repo: dict[str, Any],
    identities: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    header, cs_id = verify_envelope_structure_and_binding(envelope, expected_repo, identities)
    member_count = header["memberCount"]
    if len(members) != member_count:
        raise ValidationError(
            "ATOMIC_LANDING_INCOMPLETE",
            f"Expected {member_count} members for atomic_all landing, got {len(members)}",
        )

    seen_ids: set[str] = set()
    id_to_index: dict[str, int] = {}
    for idx, m in enumerate(members):
        if m.get("protocolVersion") != 1:
            raise ValidationError("UNSUPPORTED_PROTOCOL_VERSION", "Unsupported member version")
        if m.get("author") != header["author"]:
            raise ValidationError("CROSS_AUTHOR_MEMBER", f"Member {idx} author mismatch")
        if m.get("principal") != header.get("principal"):
            raise ValidationError("PRINCIPAL_MISMATCH", f"Member {idx} principal mismatch")
        if m.get("baseFrontier") != header["baseFrontier"]:
            raise ValidationError(
                "MEMBER_BASE_FRONTIER_MISMATCH", f"Member {idx} baseFrontier mismatch"
            )
        pid = m.get("patchId")
        if not isinstance(pid, str) or not pid or pid in seen_ids:
            raise ValidationError("DUPLICATE_PATCH_ID", f"Duplicate or empty patchId {pid!r}")
        seen_ids.add(pid)
        id_to_index[pid] = idx
        if m.get("coSigned") is True and not header["applicationConstraints"][
            "requiresIndependentCosign"
        ]:
            raise ValidationError(
                "CONSTRAINT_VIOLATION",
                "Member requires co-sign but header requiresIndependentCosign is false",
            )

    for hp in header.get("parents", []):
        if hp in id_to_index:
            raise ValidationError(
                "NON_TOPOLOGICAL_INTRA_PARENT",
                "Header parents must not reference a member patchId",
            )

    for idx, m in enumerate(members):
        for p in m.get("parents", []):
            if p in id_to_index and id_to_index[p] >= idx:
                raise ValidationError(
                    "NON_TOPOLOGICAL_INTRA_PARENT",
                    f"Member {idx} references sibling {p} at index {id_to_index[p]} >= {idx}",
                )

    digests: list[str] = []
    leaves: list[bytes] = []
    for idx, m in enumerate(members):
        d = patch_digest_sha512(m)
        digests.append(d)
        leaves.append(leaf_hash(idx, m["patchId"], d))

    root_hex = merkle_root(leaves).hex()
    if root_hex != header["membersRootSha512"]:
        raise ValidationError("MEMBERS_ROOT_MISMATCH", "Recomputed Merkle root mismatch")

    return {
        "changeSetId": cs_id,
        "memberPatchDigestsSha512": digests,
        "memberLeafHashesSha512": [leaf.hex() for leaf in leaves],
        "membersRootSha512": root_hex,
        "canonicalHeaderSha512": sha512_hex(jcs_bytes(header)),
        "authorSigningPayloadSha512": sha512_hex(domain_payload(b"ket-change-set-v1:", header)),
    }


def verify_downgrade_guard(
    activation_index: int,
    min_write_version: int,
    submitted_index: int,
    submitted_version: int,
) -> None:
    if submitted_index >= activation_index and submitted_version < min_write_version:
        raise ValidationError(
            "PROTOCOL_DOWNGRADE_FORBIDDEN",
            f"Entry at index {submitted_index} uses protocol v{submitted_version} < v{min_write_version}",
        )


def partition_excision_independent(
    patches: list[dict[str, Any]],
    bad_actor: str,
) -> tuple[list[str], list[str], list[str]]:
    malicious_set = {p["patchId"] for p in patches if p["author"] == bad_actor}
    tainted_nodes: set[str] = set()
    tainted_patches: set[str] = set(malicious_set)

    changed = True
    while changed:
        changed = False
        for p in patches:
            pid = p["patchId"]
            if pid in tainted_patches:
                for op in p.get("mutates", []):
                    nid = op.get("nodeId") or op.get("node", {}).get("id")
                    if nid and nid not in tainted_nodes:
                        tainted_nodes.add(nid)
                        changed = True
                continue
            deps_hit = any(par in tainted_patches for par in p.get("parents", [])) or any(
                rd in tainted_nodes for rd in p.get("readDeps", [])
            )
            if not deps_hit:
                for op in p.get("mutates", []):
                    nid = op.get("nodeId") or op.get("node", {}).get("id")
                    if nid in tainted_nodes:
                        deps_hit = True
                        break
            if deps_hit:
                tainted_patches.add(pid)
                changed = True

    malicious = [p["patchId"] for p in patches if p["patchId"] in malicious_set]
    tainted = [
        p["patchId"]
        for p in patches
        if p["patchId"] in tainted_patches and p["patchId"] not in malicious_set
    ]
    clean = [p["patchId"] for p in patches if p["patchId"] not in tainted_patches]
    return malicious, tainted, clean


class ChangeSetV1VectorsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        cls.bundle = json.loads(
            VECTORS_PATH.read_text(encoding="utf-8"),
            object_pairs_hook=reject_duplicate_keys_hook,
        )

    def test_safe_integer_boundaries(self) -> None:
        for sign in (-1, 1):
            bound = sign * (2**53 - 1)
            self.assertEqual(validate_raw_canonical_json(f"[{bound}]"), [bound])
            with self.assertRaises(ValidationError) as error:
                validate_raw_canonical_json(f"[{bound + sign}]")
            self.assertEqual(error.exception.code, "NON_CANONICAL_ENCODING")

    def test_schema_and_metadata(self) -> None:
        self.assertEqual(self.schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertEqual(self.bundle["schemaVersion"], 1)
        self.assertEqual(self.bundle["protocol"], "ket-change-set-v1")
        self.assertEqual(self.bundle["protocolVersion"], 1)
        self.assertEqual(self.bundle["mlDsaAlgorithm"], "ML-DSA-87")
        self.assertEqual(self.bundle["mlDsaContext"], "ket-cnsa-2.0")
        self.assertEqual(self.bundle["hashAlgorithm"], "SHA-512")

    def test_domain_tags_disjoint(self) -> None:
        new_tags = list(self.bundle["domainTags"].values())
        old_tags = list(self.bundle["existingV1DomainTags"])
        all_tags = new_tags + old_tags
        self.assertEqual(len(all_tags), len(set(all_tags)), "Duplicate domain tag detected")
        for tag in all_tags:
            self.assertTrue(tag.endswith(":"), f"Domain tag must end with ':': {tag}")
            self.assertGreater(len(tag), 1)
        for a in all_tags:
            for b in all_tags:
                if a != b:
                    self.assertFalse(a.startswith(b), f"Prefix collision: {a} starts with {b}")

    def test_identities_structural_ml_dsa_87(self) -> None:
        identities = self.bundle["identities"]
        for actor_id, ident in identities.items():
            self.assertEqual(ident["actorId"], actor_id)
            self.assertEqual(ident["algorithm"], "ML-DSA-87")
            self.assertEqual(ident["mlDsaContext"], "ket-cnsa-2.0")
            self.assertTrue(is_lower_hex(ident["testKeygenSeedHex"], 64))
            self.assertTrue(is_lower_hex(ident["testSigningRndHex"], 64))
            pk_raw = decode_canonical_b64(ident["publicKeyB64"], ML_DSA_87_PK_LEN)
            self.assertEqual(sha512_hex(pk_raw), ident["publicKeySha512"])
        self.assertEqual(
            identities["alice"]["publicKeyB64"],
            identities["alice-alias"]["publicKeyB64"],
        )

    def test_positive_vectors(self) -> None:
        identities = self.bundle["identities"]
        for vec in self.bundle["positiveVectors"]:
            mode = vec["mode"]
            expected = vec["expected"]
            with self.subTest(vector=vec["id"], mode=mode):
                if mode in ("atomic_landing", "selective_revert"):
                    res = verify_atomic_landing(
                        vec["envelope"],
                        vec["members"],
                        vec["expectedRepository"],
                        identities,
                    )
                    self.assertEqual(res["changeSetId"], expected["changeSetId"])
                    self.assertEqual(res["membersRootSha512"], expected["membersRootSha512"])
                    self.assertEqual(
                        res["memberPatchDigestsSha512"], expected["memberPatchDigestsSha512"]
                    )
                    self.assertEqual(
                        res["memberLeafHashesSha512"], expected["memberLeafHashesSha512"]
                    )
                    self.assertEqual(
                        res["canonicalHeaderSha512"], expected["canonicalHeaderSha512"]
                    )
                    self.assertEqual(
                        res["authorSigningPayloadSha512"], expected["authorSigningPayloadSha512"]
                    )
                    member_count = vec["envelope"]["header"]["memberCount"]
                    for member, proof in zip(vec["members"], expected["inclusionProofs"]):
                        verify_inclusion_proof(
                            member, proof, member_count, expected["membersRootSha512"]
                        )
                elif mode == "partial_retention":
                    header, cs_id = verify_envelope_structure_and_binding(
                        vec["envelope"], vec["expectedRepository"], identities
                    )
                    self.assertEqual(cs_id, expected["changeSetId"])
                    leaves_by_idx: dict[int, bytes] = {}
                    for item in vec["retainedMembers"]:
                        verify_inclusion_proof(
                            item["member"],
                            item["inclusionProof"],
                            header["memberCount"],
                            header["membersRootSha512"],
                        )
                        d = patch_digest_sha512(item["member"])
                        leaves_by_idx[item["index"]] = leaf_hash(
                            item["index"], item["member"]["patchId"], d
                        )
                    for tomb in vec.get("excisedLeafTombstones", []):
                        leaves_by_idx[tomb["index"]] = bytes.fromhex(tomb["leafHashSha512"])
                    ordered = [leaves_by_idx[i] for i in range(header["memberCount"])]
                    self.assertEqual(merkle_root(ordered).hex(), expected["membersRootSha512"])
                elif mode == "proposal_approval":
                    header, cs_id = verify_envelope_structure_and_binding(
                        vec["envelope"], vec["expectedRepository"], identities
                    )
                    self.assertEqual(cs_id, expected["changeSetId"])
                    for item in vec["retainedMembers"]:
                        verify_inclusion_proof(
                            item["member"],
                            item["inclusionProof"],
                            header["memberCount"],
                            header["membersRootSha512"],
                        )
                    sel_digest = sha512_hex(
                        domain_payload(b"ket-proposal-selection-v1:", vec["proposalSelection"])
                    )
                    self.assertEqual(sel_digest, expected["selectionDigestSha512"])
                    approval = vec["proposalApproval"]
                    payload = approval["payload"]
                    self.assertEqual(payload["protocolVersion"], 3)
                    self.assertEqual(payload["selectionDigestSha512"], sel_digest)
                    self.assertNotEqual(payload["approverId"], header["author"])
                    self.assertNotEqual(
                        approval["approverPublicKeySha512"],
                        vec["envelope"]["authorSignature"]["signerPublicKeySha512"],
                    )
                    decode_canonical_b64(approval["signatureB64"], ML_DSA_87_SIG_LEN)
                    signing_bytes = domain_payload(b"ket-proposal-approve-v3:", payload)
                    self.assertEqual(
                        sha512_hex(signing_bytes),
                        expected["approvalSigningPayloadSha512"],
                    )
                else:
                    self.fail(f"Unknown positive vector mode: {mode}")

    def test_format_activation_vector(self) -> None:
        vec = self.bundle["formatActivationVector"]
        payload = vec["payload"]
        sig = vec["signature"]
        self.assertEqual(payload["protocolVersion"], 1)
        self.assertEqual(payload["minWriteProtocolVersion"], 2)
        self.assertEqual(sig["algorithm"], "ML-DSA-87")
        self.assertEqual(sig["mlDsaContext"], "ket-cnsa-2.0")
        decode_canonical_b64(sig["signatureB64"], ML_DSA_87_SIG_LEN)
        signing_bytes = domain_payload(b"ket-format-activation-v1:", payload)
        self.assertEqual(sha512_hex(signing_bytes), vec["expectedSigningPayloadSha512"])

    def test_negative_vectors(self) -> None:
        identities = self.bundle["identities"]
        crypto_only_codes = {"INVALID_AUTHOR_SIGNATURE"}
        for vec in self.bundle["negativeVectors"]:
            kind = vec["kind"]
            expected_code = vec["expectedErrorCode"]
            with self.subTest(vector=vec["id"], expected=expected_code):
                if expected_code in crypto_only_codes:
                    header = vec["envelope"]["header"]
                    signing_payload = domain_payload(b"ket-change-set-v1:", header)
                    self.assertTrue(signing_payload.startswith(b"ket-change-set-v1:"))
                    decode_canonical_b64(
                        vec["envelope"]["authorSignature"]["signatureB64"], ML_DSA_87_SIG_LEN
                    )
                    continue
                with self.assertRaises(ValidationError) as ctx:
                    if kind == "atomic_landing":
                        verify_atomic_landing(
                            vec["envelope"],
                            vec["members"],
                            vec["expectedRepository"],
                            identities,
                        )
                    elif kind == "partial_retention":
                        header, _ = verify_envelope_structure_and_binding(
                            vec["envelope"], vec["expectedRepository"], identities
                        )
                        for item in vec["retainedMembers"]:
                            verify_inclusion_proof(
                                item["member"],
                                item["inclusionProof"],
                                header["memberCount"],
                                header["membersRootSha512"],
                            )
                    elif kind == "downgrade_check":
                        verify_downgrade_guard(
                            vec["activationLogIndex"],
                            vec["minWriteProtocolVersion"],
                            vec["submittedEntryLogIndex"],
                            vec["submittedEntryProtocolVersion"],
                        )
                    elif kind == "canonical_json_check":
                        validate_raw_canonical_json(vec["rawJson"])
                    else:
                        self.fail(f"Unknown negative vector kind: {kind}")
                self.assertEqual(ctx.exception.code, expected_code)

    def test_non_causality_excision_invariance(self) -> None:
        fixture = self.bundle["nonCausalityExcisionFixture"]
        src = next(
            v
            for v in self.bundle["positiveVectors"]
            if v["id"] == fixture["sourceVectorId"]
        )
        patches = [fixture["precedingMaliciousPatch"], *src["members"]]
        malicious, tainted, clean = partition_excision_independent(
            patches, fixture["compromisedActor"]
        )
        self.assertEqual(malicious, fixture["expectedMalicious"])
        self.assertEqual(tainted, fixture["expectedTainted"])
        self.assertEqual(clean, fixture["expectedClean"])


if __name__ == "__main__":
    unittest.main()
