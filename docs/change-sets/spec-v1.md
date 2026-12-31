# Ket Signed Change-Set Protocol Specification (`ket-change-set-v1`)

| Field | Value |
| --- | --- |
| Protocol Identifier | `ket-change-set-v1` |
| Protocol Version | `1` (specification revision `1.0.0`) |
| Tracking Issue | `salaryman-inc/ket#387` |
| Related Issues | `#346`, `#377`, `#388` (measurements/budgets), `#389`–`#395` (implementation), `#401` & `#403` (execution model) |
| Cryptographic Suite | FIPS 204 `ML-DSA-87` (`ctx = "ket-cnsa-2.0"`), FIPS 180-4 `SHA-512` (commitments/audit), `SHA-384` (object addressing), `SHA-256` (certificate digest binding) |
| Default Write Status | **Disabled** until all gates in [rollout-checklist.md](rollout-checklist.md) pass |

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in RFC 2119 and RFC 8179.

---

## 1. Scope, Goals & Non-Negotiable Invariants

### 1.1 Purpose

`ket-change-set-v1` defines the versioned wire, signing, commitment, authorization, lifecycle, and migration protocol for **mandatory signed change sets with independently addressable causal patches**.

Once activated on a repository (after all rollout gates in [rollout-checklist.md](rollout-checklist.md) pass), every newly accepted patch MUST belong to exactly one authenticated single-author change set, **including singleton submissions** (`memberCount = 1`). This unifies single-patch and multi-patch verification under one cryptographic envelope while preserving Ket's algebraic patch commutativity, per-patch identity, selective revert, surgical post-compromise excision, and full offline verifiability.

### 1.2 Hard Prohibitions (Fail-Closed Invariants)

Every implementation conforming to `ket-change-set-v1` MUST enforce the following invariants without exception:

1. **Mandatory ML-DSA-87:** Every accepted change set MUST carry a valid FIPS 204 `ML-DSA-87` author signature verified via Ket's existing `fips204` cryptographic library (`crates/ket-crypto`) with context `b"ket-cnsa-2.0"`. There MUST NOT be any unsigned mode, debug bypass, environment variable, or fallback that accepts unsigned patches or envelopes.
2. **No Cross-Author Batching:** Every member patch in a change set MUST share the exact single `author` (and matching `principal`) declared in the `ChangeSetHeader`. Multi-author contributions MUST be represented as distinct single-author change sets (referenced jointly only at the Proposal or Track level without consolidating author signatures).
3. **No Server Impersonation:** `ket-server`, `ket daemon`, proxies, and sync relays MUST NEVER hold client private keys and MUST NEVER construct, modify, re-batch, drop members from, or re-sign a change set on behalf of another actor. Upstream admission of external offers creates a distinct upstream change set authored by the admitting upstream principal while preserving original contributor envelopes verbatim as provenance evidence.
4. **No Current-Format Write Changes in #387:** All repositories remain on Ket's current signed per-patch format (`ket-patch-v1:`) until all rollout gates (including `#388` measured storage benefit, `#392` selective revert, `#393` surgical excision, `#390` verified historical checkout/compaction, and `#401`/`#403` execution semantics) are satisfied.
5. **Measurements & Budgets Belong to #388:** This specification defines exact canonical formats and accounting boundaries, but makes no empirical storage claims and leaves the frozen `#377` budget contract (`benchmarks/resources/v1.json`) unchanged until explicitly validated and updated in `#388`.

---

## 2. Identity Layers & Non-Circular Commitment DAG

A fundamental requirement of `ket-change-set-v1` is **strict non-circularity of identifiers**. Neither `patchId`, `patchDigestSha512`, `membersRootSha512`, nor `changeSetId` may depend directly or indirectly on `authorSignature`, `cosignatures`, or any identifier derived from a higher layer. Because production FIPS 204 `ML-DSA-87` signing is hedged (non-deterministic across calls via `OsRng`), keeping `changeSetId` strictly independent of `authorSignature` eliminates signature-malleability ID drift and enables non-circular independent approvals.

### 2.1 Layered Derivation Order

```mermaid
flowchart TD
    L0["Layer 0: MemberPatchPayload[i]<br/>(stable patchId, author, principal, baseFrontier, parents, intent, mutates, assumes, witnesses, ...)"]
    D0["patchDigestSha512[i] = SHA-512('ket-cs-patch-v1:' || JCS(MemberPatchPayload[i]))"]
    L1["Layer 1: MemberLeaf[i] = SHA-512('ket-cs-leaf-v1:' || u32_be(i) || u32_be(len(patchId)) || utf8(patchId) || raw64(patchDigestSha512[i]))"]
    R1["membersRootSha512 = RFC9162_MTH(MemberLeaf[0..N-1]) using 'ket-cs-node-v1:'"]
    L2["Layer 2: ChangeSetHeader<br/>(protocolVersion, repository, author, principal, baseFrontier, parents, intent, goalId, metadata, memberCount, membersRootSha512, authorizationContext, applicationConstraints)"]
    ID["Layer 3a: changeSetId = 'cs1_' || hex(SHA-512('ket-change-set-id-v1:' || JCS(ChangeSetHeader)))"]
    SIG["Layer 3b: authorSignature = ML-DSA-87.Sign(sk_author, 'ket-change-set-v1:' || JCS(ChangeSetHeader), ctx='ket-cnsa-2.0')"]
    CO["Layer 4: cosignatures[j] = ML-DSA-87.Sign(sk_cosigner, 'ket-change-set-cosign-v1:' || JCS(CosignPayload(changeSetId, ...)), ctx='ket-cnsa-2.0')"]
    ENV["ChangeSetEnvelope = { protocolVersion, changeSetId, header, authorSignature, cosignatures }"]

    L0 --> D0 --> L1 --> R1 --> L2
    L2 --> ID
    L2 --> SIG
    ID --> CO
    ID --> ENV
    L2 --> ENV
    SIG --> ENV
    CO --> ENV
```

### 2.2 Acyclicity Properties

1. **`patchId` (Stable DAG Identity):** Allocated externally prior to hashing (e.g., `p_42_alice`). `patchId` MUST be non-empty (`1..=128` visible ASCII characters matching `[A-Za-z0-9_.:-]+`), unique across the repository's audit log, and unique within its containing change set. `patchId` MUST NOT be computed from `changeSetId`, `authorSignature`, or `memberIndex`.
2. **`patchDigestSha512` (Member Content Identity):** Computed solely from `MemberPatchPayload`. Excludes `changeSetId`, `memberIndex`, `authorSignature`, `cosignatures`, and Merkle inclusion proofs. Two independent implementations given the same `MemberPatchPayload` produce the exact same 128-character lowercase hex digest.
3. **`memberLeafSha512` (Position-Bound Commitment):** Binds the member's zero-based slot `index`, `patchId`, and `patchDigestSha512`. Changing slot order, renaming `patchId`, or mutating any byte of `MemberPatchPayload` changes `memberLeafSha512` and `membersRootSha512`.
4. **`changeSetId` (Envelope Commitment Identity):** Formatted as `cs1_<128 lowercase hex chars>`, where the 128 hex characters are the full 512-bit CNSA 2.0 `SHA-512` digest of `b"ket-change-set-id-v1:" || JCS(ChangeSetHeader)`. Because `ChangeSetHeader` contains neither `changeSetId`, `authorSignature`, nor `cosignatures`, the derivation is strictly acyclic.
5. **Re-derivation on Verification:** Verifiers MUST NEVER trust a transmitted `changeSetId`, `patchDigestSha512`, or `membersRootSha512` string without recomputing it from the underlying canonical structure and checking exact byte equality.

---

## 3. Canonical Encoding & Parsing Rules

All signed and content-hashed JSON structures in `ket-change-set-v1` MUST be serialized using the **Ket Canonical JSON v1 (`JCS-Ket-v1`)** profile, a strict subset of RFC 8785 (JSON Canonicalization Scheme):

### 3.1 `JCS-Ket-v1` Serialization Rules

1. **Character Encoding:** Valid UTF-8 without a Byte Order Mark (`0xEF 0xBB 0xBF`).
2. **No Insignificant Whitespace:** Zero spaces, tabs, carriage returns, or newlines outside JSON string literals. Separators are strictly `,` and `:`.
3. **Object Key Ordering:** Object keys MUST be sorted in strictly ascending lexicographic order. All protocol-defined field names are ASCII (`camelCase` or `snake_case` enum tags), where UTF-8 byte order and RFC 8785 UTF-16 code unit order are identical. For user-supplied `metadata` maps, keys are restricted by `ket_core::validate_metadata` to 1–64 visible ASCII characters (`0x21..=0x7E`), preserving identical ordering across UTF-8 and UTF-16 comparators.
4. **No Duplicate Keys:** Parsers MUST reject any JSON object containing duplicate keys (`NON_CANONICAL_ENCODING`).
5. **No Unknown Fields:** All protocol structs MUST enforce `deny_unknown_fields` on deserialization. Unknown protocol versions (`protocolVersion != 1`) MUST fail closed (`UNSUPPORTED_PROTOCOL_VERSION`).
6. **Integer-Only Numbers:** Signed and hashed protocol payloads MUST NOT contain floating-point numbers, exponents, `-0`, or leading zeros. Integers MUST fit both the inclusive range `[-9007199254740991, 9007199254740991]` and the declared field type. A narrower field bound takes precedence.
7. **Minimal String Escaping:** Strings MUST use standard minimal JSON escaping (`\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, and lowercase `\u00xx` for other control characters `0x00..=0x1F`). Printable non-ASCII UTF-8 characters MUST be emitted directly as UTF-8 bytes (never `\uXXXX`-escaped), and `/` MUST NOT be escaped as `\/`.
8. **Deterministic Optional/Default Field Omission:** Every optional or default-empty field has a single normative serialization rule specified in Section 5 (`omit when null/empty` vs. `always present`). Null placeholders for omitted optional fields MUST be rejected when checking canonical wire bytes.
9. **Canonical Encoded Primitives:**
   - **Hex digests (`*Sha512`, `*Sha256`, `*Sha384`):** Strictly lowercase ASCII hexadecimal (`[0-9a-f]`) of exact length (`128` for SHA-512, `96` for SHA-384, `64` for SHA-256). Uppercase hex or wrong length MUST fail closed.
   - **Base64 payloads (`publicKeyB64`, `signatureB64`):** Strictly canonical RFC 4648 standard Base64 with `=` padding (`base64::engine::general_purpose::STANDARD`). Non-canonical padding bits, whitespace, or URL-safe alphabets MUST fail closed (`decode(s)` succeeds AND `encode(decode(s)) == s`).
10. **Metadata Bounds:** `metadata` maps on both `ChangeSetHeader` and `MemberPatchPayload` MUST satisfy `ket_core::validate_metadata`: at most 16 entries, keys of 1–64 visible ASCII bytes, values of at most 256 Unicode scalar values with zero control characters.
11. **Canonical Wire Verification:** When verifying raw wire bytes of a canonical object, verifiers MUST parse and re-encode with `JCS-Ket-v1` and reject if `reencoded_bytes != original_bytes` (`NON_CANONICAL_ENCODING`).

### 3.2 Binary Framing Rules (Merkle Leaves & Internal Nodes)

Binary hash inputs avoid JSON overhead inside Merkle trees and use unambiguous fixed-width big-endian framing:

- `u32_be(x)`: 4-byte unsigned big-endian integer (`0..=2^32-1`).
- `utf8(s)`: exact UTF-8 byte sequence of string `s`.
- `raw64(hex128)`: exact 64 raw bytes decoded from a validated 128-char lowercase hex SHA-512 digest.

---

## 4. Domain Separation Registry

Every cryptographic hash and ML-DSA-87 signing input MUST begin with a unique ASCII domain-separation prefix ending in `:`. Empty domain prefixes are forbidden.

### 4.1 ML-DSA-87 Signature Context

All ML-DSA-87 signing and verification operations in `ket-change-set-v1` MUST use Ket's existing FIPS 204 context string:

```text
KET_ML_DSA_CTX = b"ket-cnsa-2.0"   (12 bytes: 6b 65 74 2d 63 6e 73 61 2d 32 2e 30)
```

Keys MUST satisfy `algorithm == "ML-DSA-87"`, decoded `publicKey` length `2592` bytes (`fips204::ml_dsa_87::PK_LEN`), and decoded `signature` length `4627` bytes (`fips204::ml_dsa_87::SIG_LEN`).

### 4.2 New `ket-change-set-v1` Domain Tags

| Domain Prefix | Operation | Payload Format |
| --- | --- | --- |
| `ket-cs-patch-v1:` | `SHA-512` member patch digest | `b"ket-cs-patch-v1:" \|\| JCS(MemberPatchPayload)` |
| `ket-cs-leaf-v1:` | `SHA-512` Merkle leaf hash | `b"ket-cs-leaf-v1:" \|\| u32_be(index) \|\| u32_be(len(patchId)) \|\| utf8(patchId) \|\| raw64(patchDigestSha512)` |
| `ket-cs-node-v1:` | `SHA-512` Merkle internal node hash | `b"ket-cs-node-v1:" \|\| raw64(left) \|\| raw64(right)` |
| `ket-change-set-id-v1:` | `SHA-512` change-set ID derivation | `b"ket-change-set-id-v1:" \|\| JCS(ChangeSetHeader)` |
| `ket-change-set-v1:` | `ML-DSA-87` author signature | `b"ket-change-set-v1:" \|\| JCS(ChangeSetHeader)` |
| `ket-change-set-cosign-v1:` | `ML-DSA-87` independent co-signature | `b"ket-change-set-cosign-v1:" \|\| JCS(ChangeSetCosignPayload)` |
| `ket-proposal-selection-v1:` | `SHA-512` ordered proposal selection digest | `b"ket-proposal-selection-v1:" \|\| JCS(ProposalSelection)` |
| `ket-proposal-approve-v3:` | `ML-DSA-87` independent proposal approval | `b"ket-proposal-approve-v3:" \|\| JCS(ProposalApprovalV3Payload)` |
| `ket-log-entry-v2:` | `SHA-512` audit log hash-chain link | `b"ket-log-entry-v2:" \|\| utf8(prevHash) \|\| b"\|" \|\| JCS(LogEntryV2Body)` |
| `ket-format-activation-v1:` | `ML-DSA-87` repository format-activation record | `b"ket-format-activation-v1:" \|\| JCS(FormatActivationPayload)` |
| `ket-sync-v2:` | `ML-DSA-87` remote sync HEAD over v2 inventory | `b"ket-sync-v2:" \|\| utf8(inventorySha384)` |

### 4.3 Pairwise Disjointness from Existing Ket v1 Domain Tags

No prefix in Section 4.2 collides with or is a prefix of any existing Ket v1 domain tag:

- `ket-patch-v1:`, `ket-patch-digest-v1:`, `ket-landing-approval-v1:`, `ket-proposal-approve-v2:`, `ket-log-entry-v1:`, `ket-log-tip-v1:`, `ket-sync-v1:`, `ket-rpc-action-v1:`, `ket-cert-v1:`, `ket-crl-v1:`, `ket-read-v1:`, `ket-http-pop-v1:`, `ket-proposal-bundle-v1:`, `ket-keyring-manifest-v1:`, `ket-ml-kem-1024-binding-v1:`, `ket-dek-wrap-aad-v1:`, `ket-dek-wrap-key-v1:`, `ket-ml-kem-1024-dek-salt-v1:`, `ket-merkle-leaf-v2:`, `ket-merkle-branch-v2:`, `ket-key-v2:`, `ket-slsa-statement-v1:`, `ket.verifier/v1:`, `ket-private-v1:`.

Because every tag is terminated by `:` and the sets are strictly disjoint, a signature produced for any Ket v1 object (or any other `ket-change-set-v1` object type) MUST NEVER verify as a valid signature for a different object type.

---

## 5. Wire Data Structures & Merkle Commitment Specification

### 5.1 `MemberPatchPayload` (Layer 0)

Represents the unsigned, non-circular causal patch content of a single member inside a change set.

| Field (JSON key) | Type | Presence | Normative Constraints |
| --- | --- | --- | --- |
| `assumes` | `Assumption[]` | Required (may be `[]`) | Exact Ket `Assumption` schema (`contract`, `behavior_tag`, `query`). |
| `author` | `string` (`ActorId`) | Required | Non-empty; MUST equal `header.author`. |
| `baseFrontier` | `string` (`FrontierId`) | Required | Non-empty; MUST equal `header.baseFrontier`. |
| `coSigned` | `boolean` | Required | `true` iff this member triggers an escalation requiring independent co-signature (`EffectNet`, `EffectDb`, `EffectFs`, protected witness edit, or policy-mandated co-sign). |
| `goalId` | `string` | Omit if `None` | If present, non-empty. When `header.goalId` is set, member `goalId` MUST equal `header.goalId`. |
| `intent` | `string` | Required | Non-empty human/agent-readable description of this patch's semantic intent. |
| `metadata` | `map<string, string>` | Omit if empty | Validated by `ket_core::validate_metadata`. Keys sorted lexicographically. |
| `mutates` | `GraphOp[]` | Required (may be `[]`) | Exact Ket `GraphOp` schema (`AddNode`, `RemoveNode`, `MutateBody`, `ChangeContract`, `RenameSymbol`, `MoveNode`, `SetProjection`, `ResolveSuperposition`). |
| `parents` | `string[]` (`PatchId[]`) | Required (may be `[]`) | Explicit causal parent `PatchId`s ONLY. Must not contain duplicates or self (`patchId`). If referencing a sibling `m_i.patchId` in the same change set, `i < j` MUST hold (strict topological order). |
| `patchId` | `string` (`PatchId`) | Required | Non-empty stable DAG identifier (`1..=128` chars `[A-Za-z0-9_.:-]+`), unique in the change set and repository. |
| `principal` | `Principal` | Omit if `None` | If present, `principal.actorId == author`. MUST equal `header.principal` exactly. |
| `protocolVersion` | `u32` | Required | MUST be `1`. |
| `readDeps` | `string[]` (`NodeId[]`) | Required (may be `[]`) | Nodes read when authoring this patch (used for causal taint tracing and excision). |
| `removedWitnesses` | `string[]` | Required (may be `[]`) | Witness IDs removed by this patch. |
| `witnesses` | `Witness[]` | Required (may be `[]`) | Inline witnesses added or updated by this patch. |

**Member Digest Formula:**

```text
patchDigestSha512 = hex_lower(SHA-512(b"ket-cs-patch-v1:" || JCS(MemberPatchPayload)))
```

### 5.2 Ordered Membership & RFC 9162 Left-Balanced SHA-512 Merkle Tree (Layer 1)

A change set contains `N = memberCount` ordered members indexed `0, 1, ..., N - 1`, where:

- `1 <= N <= MAX_CHANGE_SET_MEMBERS` (`MAX_CHANGE_SET_MEMBERS = 1024`).
- `N == 0` is strictly forbidden (`EMPTY_CHANGE_SET`).
- Singleton submissions MUST use `N == 1`.
- All `patchId` values across indices `0..N-1` MUST be pairwise distinct (`DUPLICATE_PATCH_ID`).

#### Leaf Hash (`L_i`)

For each member `i` (`0 <= i < N`) with `patchId` and `patchDigestSha512`:

```text
L_i = SHA-512(
    b"ket-cs-leaf-v1:"
    || u32_be(i)
    || u32_be(len(utf8(patchId)))
    || utf8(patchId)
    || raw64(patchDigestSha512)
)
```

#### Internal Node Hash (`Node(left, right)`)

```text
Node(left, right) = SHA-512(b"ket-cs-node-v1:" || raw64(left) || raw64(right))
```

#### Merkle Tree Hash (`MTH`)

Using the canonical RFC 9162 / RFC 6962 left-balanced split rule (avoiding odd-leaf duplication second-preimage vulnerabilities):

- For `N == 1`: `MTH([L_0]) = L_0`.
- For `N > 1`: let `k` be the largest power of two strictly less than `N` (`k = 2^floor(log2(N - 1))`).
  ```text
  MTH(L[0..N]) = Node(MTH(L[0..k]), MTH(L[k..N]))
  ```
- `membersRootSha512 = hex_lower(MTH(L[0..N]))`.

Examples:
- `N = 1`: `MTH = L_0` (proof for `i=0` is `[]`).
- `N = 2`: `k = 1`, `MTH = Node(L_0, L_1)`.
- `N = 3`: `k = 2`, `MTH = Node(Node(L_0, L_1), L_2)`.
- `N = 5`: `k = 4`, `MTH = Node(Node(Node(L_0, L_1), Node(L_2, L_3)), L_4)`.

#### Merkle Inclusion Proof (`MemberInclusionProof`)

When verifying a subset of members (e.g., partial sync `#395`, proposal subset review `#394`, post-excision/post-shredding audit `#393`), each presented member carries:

```json
{
  "index": 0,
  "patchId": "p_10_alice",
  "patchDigestSha512": "<128 lowercase hex>",
  "siblings": [
    { "side": "right", "hashSha512": "<128 lowercase hex>" },
    { "side": "right", "hashSha512": "<128 lowercase hex>" }
  ]
}
```

**Deterministic Proof Generation (`PATH(index, L[0..N])`):**
- If `N == 1`: return `[]`.
- Else let `k = largest_power_of_two_less_than(N)`:
  - If `index < k`: return `PATH(index, L[0..k]) ++ [{ side: "right", hashSha512: hex(MTH(L[k..N])) }]`.
  - If `index >= k`: return `PATH(index - k, L[k..N]) ++ [{ side: "left", hashSha512: hex(MTH(L[0..k])) }]`.

**Deterministic Proof Verification:**
1. Verify `memberCount >= 1` and `index < memberCount`.
2. Compute the unique expected sibling side list `expectedSides(index, memberCount)` using the same split recursion.
3. Reject (`INVALID_MERKLE_PROOF`) if `siblings.len() != expectedSides.len()` or if any `siblings[s].side != expectedSides[s]`.
4. Recompute `patchDigestSha512` from `MemberPatchPayload`, verify it equals the claimed `patchDigestSha512`, and compute `acc = L_index`.
5. For each step `(side, hashSha512)` in `siblings`:
   - If `side == "right"`: `acc = Node(acc, raw64(hashSha512))`.
   - If `side == "left"`: `acc = Node(raw64(hashSha512), acc)`.
6. Accept iff `hex_lower(acc) == header.membersRootSha512`.

Note: Full-archive storage (`log.klog`) does NOT duplicate Merkle proofs per member; it stores the ordered members and recomputes `MTH` or generates proofs on demand.

### 5.3 `ChangeSetHeader` (Layer 2)

Every security-relevant property of the change set is bound inside `ChangeSetHeader`:

| Field (JSON key) | Type | Presence | Normative Constraints |
| --- | --- | --- | --- |
| `applicationConstraints` | `ApplicationConstraints` | Required | Explicit landing, subset, grouping, ordering, co-sign, verification, and persistent-invariant constraints (see below). |
| `author` | `string` (`ActorId`) | Required | Non-empty single signing author. Every member `m.author` MUST equal `header.author`. |
| `authorizationContext` | `AuthorizationContext` | Required | Target track, solve mode, optional certificate binding, optional policy context digest (see below). |
| `baseFrontier` | `string` (`FrontierId`) | Required | Non-empty Frontier ID against which the change set was prepared and verified. |
| `goalId` | `string` | Omit if `None` | Optional Goal identifier correlated across all members. |
| `intent` | `string` | Required | Non-empty change-set summary intent. MUST NOT contain secrets or restricted sibling file/symbol names (see Section 8.3 & [threat-model.md](threat-model.md#unavoidable-disclosures)). |
| `memberCount` | `u32` | Required | Exact count of members (`1..=1024`). |
| `membersRootSha512` | `string` | Required | 128-char lowercase hex RFC 9162 SHA-512 Merkle root over `L_0..L_{memberCount-1}`. |
| `metadata` | `map<string, string>` | Omit if empty | Validated by `ket_core::validate_metadata` (e.g., `ket.operationId` for idempotency). MUST NOT embed restricted sibling metadata. |
| `parents` | `string[]` (`PatchId[]`) | Required (may be `[]`) | External causal parent tips observed at `baseFrontier` (deduplicated, sorted or canonical order; MUST NOT include any member `patchId` of this change set and MUST NOT synthesize intra-set causal edges). |
| `principal` | `Principal` | Omit if `None` | If present, `principal.actorId == author`. Every member's `principal` MUST match exactly. |
| `protocolVersion` | `u32` | Required | MUST be `1`. |
| `repository` | `RepositoryBinding` | Required | `{ "genesisMerkleRootSha512": "<128-hex>", "workspaceId": "ket-ws-v1:<128-hex>" }`. `workspaceId` MUST equal `"ket-ws-v1:" + genesisMerkleRootSha512`. |

#### `AuthorizationContext`

| Field | Type | Presence | Normative Constraints |
| --- | --- | --- | --- |
| `certDigestSha256` | `string` | Omit if `None` | Required iff `certId` is present; 64-char lowercase hex SHA-256 of the signing `ShortLivedCert` (`ket_crypto::cert_digest_sha256`). |
| `certId` | `string` | Omit if `None` | Non-empty `ShortLivedCert.cert_id` when authenticated via a short-lived certificate. |
| `policyContextDigestSha512` | `string` | Omit if `None` | Optional 128-char lowercase hex digest of policy/org context snapshot. |
| `solveMode` | `string` | Required | Strictly `"immediate"` or `"queue"`. |
| `targetTrack` | `string` | Required | Non-empty destination Track name (e.g., `"main"`, `"dev"`, `"prod"`). |

#### `ApplicationConstraints`

| Field | Type | Presence | Normative Constraints |
| --- | --- | --- | --- |
| `landingMode` | `string` | Required | MUST be `"atomic_all"` in protocol v1 (default and sole initial landing mode: all `memberCount` members land atomically or none land). |
| `orderSemantics` | `string` | Required | MUST be `"serialization_only_non_causal"` in protocol v1 (member index `0..N-1` is canonical commitment order only and NEVER implies causal dependence). |
| `persistentGrouping` | `string` | Required | MUST be `"none"` in protocol v1 (shared membership creates no persistent post-landing lockstep grouping). |
| `persistentInvariants` | `PersistentInvariant[]` | Omit if empty | Optional list of named persistent invariants (`kind`: `"witness" \| "contract" \| "schema" \| "api_migration"`, `id`, optional `targetNodes`, optional `description`) evaluated independently of membership during selective revert (`#392`) and excision (`#393`). |
| `prePublicationVerified` | `boolean` | Required | MUST be `true` for local publication under `#403` (binds that local publication requires passing all required checks prior to advancing the authoritative Frontier). |
| `requiresIndependentCosign` | `boolean` | Required | MUST be `true` if any member has `coSigned == true` or if actor/track policy mandates an independent co-signer. |
| `subsetApplication` | `string` | Required | MUST be `"requires_explicit_authorization"` in protocol v1 (membership in the change set NEVER authorizes applying a strict subset on its own). |

### 5.4 `ChangeSetEnvelope` (Layer 3 & Layer 4)

```json
{
  "authorSignature": {
    "algorithm": "ML-DSA-87",
    "mlDsaContext": "ket-cnsa-2.0",
    "signatureB64": "<standard padded base64 of 4627 raw bytes>",
    "signerPublicKeySha512": "<128 lowercase hex SHA-512 of 2592 raw public key bytes>"
  },
  "changeSetId": "cs1_<128 lowercase hex>",
  "cosignatures": [],
  "header": { "...": "ChangeSetHeader" },
  "protocolVersion": 1
}
```

Omission rule: `cosignatures` is omitted when empty (`[]`) in canonical envelope encoding (or explicitly empty when absent; the canonical wire rule in v1 is **omit `cosignatures` when empty**).

**Identity & Author Signature Formulas:**

```text
changeSetId = "cs1_" || hex_lower(SHA-512(b"ket-change-set-id-v1:" || JCS(header)))
authorSigningPayload = b"ket-change-set-v1:" || JCS(header)
authorSignature.signatureB64 = Base64Std(ML-DSA-87.Sign(sk_author, authorSigningPayload, ctx=b"ket-cnsa-2.0"))
authorSignature.signerPublicKeySha512 = hex_lower(SHA-512(raw2592(pk_author)))
```

Verifiers MUST check:
1. `envelope.protocolVersion == 1` and `header.protocolVersion == 1`.
2. `envelope.changeSetId == derive_change_set_id(header)` (`CHANGE_SET_ID_MISMATCH`).
3. `authorSignature.algorithm == "ML-DSA-87"` and `authorSignature.mlDsaContext == "ket-cnsa-2.0"`.
4. `authorSignature.signerPublicKeySha512 == hex_lower(SHA-512(raw2592(pk_author)))` for the resolved registered/cert-bound public key of `header.author`.
5. `ML-DSA-87.Verify(pk_author, b"ket-change-set-v1:" || JCS(header), sig_bytes, b"ket-cnsa-2.0") == true` (`INVALID_AUTHOR_SIGNATURE`).
6. If `header.applicationConstraints.requiresIndependentCosign == true`, at least one valid, capability-matched independent `cosignatures` entry MUST be present (`MISSING_OR_INVALID_SIGNATURE`).

---

## 6. Membership, Initial Atomic Landing, Persistent Invariants & Non-Causality

`ket-change-set-v1` strictly separates three concepts that are frequently conflated in traditional commit-based VCSs:

| Concept | Lifetime | Enforced By | What It Does | What It MUST NOT Do |
| --- | --- | --- | --- | --- |
| **Membership** (`changeSetId`, `index`, `membersRootSha512`) | Immutable historical provenance | Cryptographic Merkle commitment + author `ML-DSA-87` signature | Proves author `A` jointly signed `{m_0..m_{N-1}}` at `baseFrontier` for `targetTrack`. | MUST NOT introduce causal edges; MUST NOT authorize applying a subset `S ⊂ {m_0..m_{N-1}}`; MUST NOT be forged or rewritten after excision/revert. |
| **Initial Atomic Landing** (`landingMode: "atomic_all"`) | Initial publication transaction only | Local pre-publication verifier (`#401`/`#403`), commit critical section, and remote intake | Requires all `N` members to pass policy, capability, conflict, typecheck, witness, suite, and behavioral-probe checks and commit together — or zero members commit. | MUST NOT lock independent members together after landing; MUST NOT permit partial silent drops by a daemon, relay, or server. |
| **Persistent Invariants** (semantic assumptions, witnesses, contracts, optional `persistentInvariants`) | Ongoing across active history | Solver, typechecker, witnesses, behavioral probes, `#392` revert preview, `#393` excision verification | Prevents incompatible partial removals (e.g., reverting a contract change while leaving callers broken) by evaluating actual semantic validity and declared invariants. | MUST NOT falsely block reverting or excising an unrelated sibling whose removal preserves all assumptions, witnesses, typechecks, and declared invariants. |

### 6.1 Formal Non-Causality Invariant

Let `CS` be an accepted change set with ordered members `[m_0, m_1, ..., m_{N-1}]`. Define the causal dependence relation `Depends(p_b, p_a)` strictly by Ket's existing per-patch algebraic and taint relations (`crates/ket-crypto/src/lib.rs::partition_patch_refs` and `spec/KetSpec/Security.lean`):

- Explicit `p_a.patchId ∈ p_b.parents`, OR
- Explicit `p_a.patchId ∈ p_b.supersedes` (in `ResolveSuperposition`), OR
- Data/contract/module/edge/witness dependency: `p_b` reads, assumes, references, or mutates a node, module, implementor set, caller set, or witness target written by `p_a`.

**Normative Non-Causality Rule:**

```text
∀ CS, ∀ i, j ∈ [0, CS.memberCount):
    (i < j ∧ m_i ∈ CS ∧ m_j ∈ CS)  ⇏  Depends(m_j, m_i)
```

Consequences:
1. **Excision (`#393`):** Taint propagation starts from the compromised actor's patches or explicitly selected patches and follows `Depends` ONLY. If `m_1 ∈ CS` is tainted by an earlier compromised patch while `m_0, m_2 ∈ CS` have no `Depends` path from `m_1`, then `m_0` and `m_2` MUST remain in `Clean` (`C`).
2. **Selective Revert (`#392`):** Reverting `m_1` via a new signed inverse change set leaves `m_0` and `m_2` active whenever no `Depends` edge or persistent invariant is violated.
3. **Intra-Set Explicit Parents:** If `m_j` genuinely depends on `m_i` within the same change set (e.g., `m_i` defines a type and `m_j` calls/uses it), `m_j.parents` MUST explicitly list `m_i.patchId`, and the canonical ordering MUST place `i < j`. Any `m_i.parents` referencing `m_j.patchId` with `j >= i` MUST be rejected (`NON_TOPOLOGICAL_INTRA_PARENT`).

---

## 7. What Independent Approvals Sign

Separation of duties (`approver != author` AND `pk_approver != pk_author` to defeat key-alias self-approval) is enforced across every independent approval surface. Every approval binds its exact domain tag, repository, target context, and cryptographic subject commitment without creating ID cycles.

### 7.1 Change-Set Co-Signature (`ket-change-set-cosign-v1:`)

Required when any member has `coSigned == true`, when `header.applicationConstraints.requiresIndependentCosign == true`, or when actor/track policy mandates an independent co-signer for initial atomic landing.

**Canonical Signed Payload (`ChangeSetCosignPayload`):**

```json
{
  "approvedCapabilities": ["effects", "protected_witnesses", "track_landing"],
  "baseFrontier": "F12",
  "changeSetId": "cs1_<128-hex>",
  "cosignerCertDigestSha256": "<optional 64-hex, omit if None>",
  "cosignerCertId": "<optional certId, omit if None>",
  "cosignerId": "reviewer-bob",
  "memberCount": 5,
  "membersRootSha512": "<128-hex>",
  "protocolVersion": 1,
  "repositoryWorkspaceId": "ket-ws-v1:<128-hex>",
  "solveMode": "immediate",
  "targetTrack": "dev"
}
```

- `approvedCapabilities`: non-empty, deduplicated, lexicographically sorted subset of `["actor_approval", "effects", "protected_witnesses", "track_landing"]`.
- Signing input: `b"ket-change-set-cosign-v1:" || JCS(ChangeSetCosignPayload)` with `ML-DSA-87` (`ctx = b"ket-cnsa-2.0"`).
- Wire record (`ChangeSetCosignature` inside `envelope.cosignatures`): carries `{ payload, algorithm: "ML-DSA-87", mlDsaContext: "ket-cnsa-2.0", cosignerPublicKeySha512, signatureB64 }`.
- Verification MUST check:
  1. `cosignerId != header.author` (`SELF_COSIGN_FORBIDDEN`).
  2. `cosignerPublicKeySha512 != authorSignature.signerPublicKeySha512` AND decoded public keys differ (`COSIGNER_KEY_ALIAS_FORBIDDEN`).
  3. All bound fields (`changeSetId`, `membersRootSha512`, `memberCount`, `repositoryWorkspaceId`, `targetTrack`, `solveMode`, `baseFrontier`) match `header` and `envelope.changeSetId` exactly.
  4. `cosignerId` holds every required capability in `CapabilityPolicy` / `CertScope` across EVERY member patch in the change set (no capability smuggling across members).
  5. `ML-DSA-87.Verify(pk_cosigner, b"ket-change-set-cosign-v1:" || JCS(payload), sig, b"ket-cnsa-2.0") == true`.

### 7.2 Independent Proposal Approval (`ket-proposal-approve-v3:`)

Proposals may reference complete change sets from multiple independent authors (without consolidating author signatures) OR an authorized strict subset (e.g., selective backport or proposal revision after replacing/excising one member).

First, compute the exact ordered selection commitment:

```json
{
  "members": [
    {
      "changeSetId": "cs1_<128-hex>",
      "memberIndex": 0,
      "patchDigestSha512": "<128-hex>",
      "patchId": "p_10_alice"
    },
    {
      "changeSetId": "cs1_<128-hex>",
      "memberIndex": 2,
      "patchDigestSha512": "<128-hex>",
      "patchId": "p_12_alice"
    }
  ],
  "protocolVersion": 1
}
```

```text
selectionDigestSha512 = hex_lower(SHA-512(b"ket-proposal-selection-v1:" || JCS(ProposalSelection)))
```

Then the independent reviewer signs `ProposalApprovalV3Payload`:

```json
{
  "approverCertDigestSha256": "<optional 64-hex, omit if None>",
  "approverCertId": "<optional certId, omit if None>",
  "approverId": "reviewer-bob",
  "baseFrontier": "F12",
  "genesisMerkleRootSha512": "<128-hex>",
  "nonce": "<single-use replay-protection nonce>",
  "protocolVersion": 3,
  "revision": 1,
  "selectionDigestSha512": "<128-hex>",
  "slug": "backport-auth-ui",
  "targetTrack": "prod",
  "timestamp": 1767225600,
  "workspaceId": "ket-ws-v1:<128-hex>"
}
```

- Signing input: `b"ket-proposal-approve-v3:" || JCS(ProposalApprovalV3Payload)` with `ML-DSA-87` (`ctx = b"ket-cnsa-2.0"`).
- `approverId` MUST be distinct (both by actor ID and by ML-DSA-87 public key) from EVERY selected patch's author and the proposal owner/source signer.
- Approving a strict subset `[m_0, m_2]` explicitly authorizes applying ONLY `[m_0, m_2]` to `targetTrack` (subject to dependency closure, persistent invariants, and passing destination checks); it NEVER widens approval to `m_1` and NEVER alters the original `ChangeSetEnvelope`.

### 7.3 Active-State Mutation Authorizations (Revert & Excision)

Every change to active repository state MUST carry both explicit cryptographic authorization and verification:

- **Selective Revert (`#392`):** Authorized by a **new** signed `ChangeSetEnvelope` authored by the reverting principal (plus independent co-sign if target track/policy requires), containing compensating inverse `GraphOp`s, causal parent reference(s) to the reverted `patchId`(s), and explicit correlation metadata (`ket.revertOf` binding target `patchId`, `patchDigestSha512`, and `originChangeSetId`). Must pass full `#401`/`#403` pre-publication verification before advancing the Frontier.
- **Surgical Excision (`#393`):** Authorized by a signed `ExcisionSyncRecord` from an independent principal holding `canExciseActors` (`signerId != excisedActor`, `pk_signer != pk_excised`), binding `workspaceId`, `epoch`, `preExcisionFrontier`, scope (`excisedActor`, optional `goalId`, selected `excisedPatchIds` + digests), `auditEntryCount`, `auditTipHash`, `nonce`, and `timestamp`. Replayed surviving state (`C`) MUST be reverified before advancing the Frontier.

### 7.4 Independent Runner Verification Attestations (`ket.verifier/v1:`)

External enrolled verifiers (`verifier != author`, `pk_verifier != pk_author`, holding `canAttestVerification`, operating in `os_network_denied` or `microvm_network_denied` sandbox mode) sign `ket.verifier/v1:` statements binding `repository`, `frontierId`, `merkleRootHex`, `authors`, `stateSha512`, and (for change-set candidates) the candidate `changeSetId` / `selectionDigestSha512`.

---

## 8. Lifecycle Semantics & Envelope Preservation

### 8.1 Verification (Online & Offline `ket fsck`)

1. **Full Change-Set Verification (Initial Landing & Full History):**
   - Enforce `members.len() == header.memberCount` (reject partial sets during initial atomic landing: `ATOMIC_LANDING_INCOMPLETE`).
   - Verify canonicality, `protocolVersion == 1`, repository binding, `changeSetId`, `authorSignature`, and required `cosignatures`.
   - For every member `i in 0..N`: verify `m_i.author == header.author`, `m_i.principal == header.principal`, `m_i.baseFrontier == header.baseFrontier`, unique `m_i.patchId`, strict topological order of any intra-set explicit `m_i.parents`, and recompute `patchDigestSha512` and `L_i`.
   - Recompute `MTH(L_0..L_{N-1})` and assert equality with `header.membersRootSha512`.
   - Check per-member AND aggregate change-set capability policy, certificate validity, CRL revocation, info-flow/confidentiality rules, and read-scope constraints. A capability violation on ANY single member rejects the ENTIRE atomic landing (preventing capability smuggling).
2. **Partial / Subset Verification (Partial Sync, Proposal Subsets, Post-Excision / Post-Shredding):**
   - Verify the unmodified `ChangeSetEnvelope` (`changeSetId`, `authorSignature`, `cosignatures`).
   - For each presented member `(m, proof)`: verify `m.author == header.author`, `m.principal == header.principal`, `m.baseFrontier == header.baseFrontier`, recompute `patchDigestSha512` and `L_index`, and verify `MemberInclusionProof` against `(index, header.memberCount, header.membersRootSha512)`.
   - Verify the separate explicit authorization governing why this subset is active or proposed (e.g., `ProposalApprovalV3` or `ExcisionSyncRecord`). Membership alone NEVER grants permission to apply a subset.

### 8.2 Audit Log Chaining & Compaction (`ket-log-entry-v2:` & `KETL2`)

1. **Append-Only Audit Log Entry (`LogEntryV2`):**
   - Each committed change set appends one `LogEntryV2` record linking `prevHash` -> `entryHash = hex_lower(SHA-512(b"ket-log-entry-v2:" || utf8(prevHash) || b"|" || JCS(LogEntryV2Body)))`, where `LogEntryV2Body` carries `{ index, envelope, members }` (and `schemaVersion: 2` as an external disk framing header, keeping disk headers outside canonical signed payloads just as in `crates/ket-crypto/src/schema.rs`).
   - Legacy v1 entries (`index < activationLogIndex`) continue to chain via `ket-log-entry-v1:`; the first v2 entry chains seamlessly onto the final v1 `entryHash` as its `prevHash`.
2. **Compaction (`ket gc --compact`, `.ket/log.klog` `KETL2` — implemented in `#390`):**
   - Seals each `ChangeSetEnvelope` **once** per change set, storing raw decoded 4,627-byte ML-DSA-87 author signature and any raw co-signatures uncompressed outside zstd blocks (eliminating Base64 inflation) while zstd-compressing the canonical `ChangeSetHeader` and member patch JSON payloads.
   - Reconstructs exact canonical `ChangeSetEnvelope` and `MemberPatchPayload` objects losslessly on read so `ket fsck`, `log-tip.json`, historical checkout, native sync, and SLSA v1.0 provenance verification remain 100% intact after compaction.
   - **Crypto-shredding of a confidential sibling:** When a confidential member patch `m_k` is crypto-shredded via `ket gc --shred-scope`, compaction replaces `m_k`'s payload with a 64-byte leaf-hash tombstone `(index=k, leafHashSha512=L_k, shreddedScopeId)` while retaining the unmodified `ChangeSetEnvelope` and all non-shredded siblings. Verifiers reconstruct `MTH` using `L_k` directly for slot `k` and generate valid `MemberInclusionProof`s for all surviving siblings with zero decryption keys and zero signature breakage!

### 8.3 Sync & Partial Sync Privacy Hygiene (`#395`)

1. **Immutable Envelope Transfer:** Native filesystem sync (`ket push` / `ket pull`) and hosted HTTP sync (`ket-server`) content-address immutable `ChangeSetEnvelope` and `MemberPatchPayload` objects by `SHA-384`. Servers and relays transfer original envelopes verbatim and MUST NOT re-sign or strip them.
2. **Partial Sync & Scoped Read ACLs:** When transferring an authorized subset of members to a reader with restricted `allowedReadModules` or `allowedSecretScopes`, the sender supplies the original `ChangeSetEnvelope`, ONLY the authorized `MemberPatchPayload`s, and their `MemberInclusionProof`s. Restricted sibling `patchId`s, module names, symbol names, payloads, and metadata are hidden behind 64-byte `SHA-512` Merkle sibling hashes.
3. **Unavoidable Disclosures & Header Hygiene:** Because `ChangeSetHeader` is shared across all members, partial-sync recipients unavoidably observe `header.memberCount`, `header.author`, `header.principal`, `header.repository`, `header.baseFrontier`, `header.parents`, `header.intent`, `header.goalId`, `header.metadata`, `header.authorizationContext`, `header.applicationConstraints`, `header.membersRootSha512`, and the indices of the members they are authorized to read. Therefore:
   - Clients producing mixed-sensitivity change sets MUST keep `header.intent` and `header.metadata` free of restricted module names, secret keys, or confidential symbol names (or separate restricted edits into a dedicated change set).
   - If policy forbids disclosing even `header.memberCount` or shared `header.intent` to a restricted reader, the server MUST fail closed and reject the partial sync request rather than stripping or forging the header.

### 8.4 Proposal Revision (`#394`)

- Proposals reference ordered `(changeSetId, patchId, patchDigestSha512)` selections across one or more single-author change sets.
- Revising a proposal (e.g., adding a fix patch `p_fix` in a new change set `CS_2`, or dropping a superseded patch) creates a new signed proposal revision referencing the updated selection; it NEVER modifies or re-signs `CS_1`.
- Offline proposal bundles (`ket proposal export`) and hosted intake carry the original unmodified `ChangeSetEnvelope`s for all referenced `changeSetId`s plus minimal `MemberInclusionProof`s whenever a bundle selects a strict subset of a change set.
- Any proposal revision, conflict resolution, excision, or revert affecting the selection invalidates prior approvals and verification evidence (no stale approvals).

### 8.5 Selective Revert (`#392`)

- Reverting a subset `{p_k}` of `CS_1` previews affected nodes, independent siblings, downstream dependents, persistent invariants, and verification scope pinned to the current Frontier.
- Execution publishes a **new** signed `ChangeSetEnvelope` `CS_rev` authored by the reverting principal containing compensating inverse operations and `ket.revertOf` metadata, leaving `CS_1` completely immutable in history and leaving independent siblings active.
- If removing `{p_k}` violates a semantic assumption, typecheck, witness, behavioral probe, or declared `persistentInvariant`, publication is blocked under `#401`/`#403` with diagnostics and zero partial writes.

### 8.6 Post-Compromise Surgical Excision (`#393`)

- `partition_for_excision` computes `M / T / C` strictly on per-patch `Depends` edges (never propagating taint through shared `changeSetId` or member index order).
- `ExcisionSyncRecord` explicitly records the excised patch IDs and authorizes rebuilding active Frontier state by replaying `C` only, followed by full reverification of surviving active state.
- **Provenance Non-Misrepresentation Rule:** Original `ChangeSetEnvelope`s are preserved verbatim in the audit log (and across compaction/sync). Surviving clean siblings in `C` verify via `MemberInclusionProof` against the original `ChangeSetEnvelope`, paired with the signed `ExcisionSyncRecord` explaining the missing tainted sibling(s). Tooling, UIs, provenance bundles, and replicas MUST NEVER represent the surviving subset as having been independently authored or authorized without the excised sibling(s) by the original author.

---

## 9. Execution Model Requirements (`#401` & `#403`)

`ket-change-set-v1` adopts `#401` and `#403` as mandatory rollout prerequisites across standalone CLI, foreground MCP, and daemon service modes:

1. **Unified Dry-Run & Candidate Preparation (`#401`):**
   - `ket check` is the sole dry-run command (no `ket land --dry-run` alias).
   - `ket check` and `ket land` MUST construct and verify the exact same reconciled change-set candidate (same ordered members, same `baseFrontier`, same actor/options, same conflict & policy preflight, same required checks).
   - Signing and publication remain strictly exclusive to `ket land` / `ket_land`. `ket check` MUST leave history, Frontier, and working files untouched.
2. **Pre-Publication Isolated Verification (`#403`):**
   - Every required check — structural validity, capability/policy authorization, info-flow, typechecking, affected inline witnesses, affected test suites (including red-to-green if configured), secret/resource witnesses, and ALL configured local-landing raw `probes` and structured `behavioralProbes` — MUST execute and pass in an isolated scratch workspace outside `.ket/lock` BEFORE local publication advances the authoritative Frontier or appends to the audit log.
   - Any failure, timeout, cancellation, untrusted runner configuration, or missing runner executable MUST block publication immediately, preserve local working edits (and redacted non-confidential recovery data in `.ket/recovery/blocked-landings.json`), and expose zero speculative state to concurrent readers.
   - At commit time under `.ket/lock`, Ket MUST revalidate the exact candidate fingerprint/frontier AND live authority (actor revocations, CRLs, certificate expiry, policy changes) before signing/committing as `FinalityState::Settled`.
3. **Speculative Candidate Isolation:**
   - Concurrent readers on another CLI process, MCP session, or daemon connection MUST NEVER observe an unverified or partially verified change set.
   - Interrupted local commits recover atomically via `.ket/transaction.json` without exposing a partial change set as settled.
4. **Legacy Replay Preservation:**
   - Workspaces containing historical `ket-patch-v1:` entries or legacy `FinalityState::Tentative` records from pre-`#403` stores MUST continue to replay and resolve safely on upgrade (settling/rolling back deterministically per Theorem 11 without silently settling untrusted records).
5. **Local Acceptance vs. Hosted Integration Boundary:**
   - **Local acceptance** (`ket land` / `ket_land` succeeding with `FinalityState::Settled` on a local landing Track) proves that the author's local checks passed (`SelfAttested`) and the change set is committed to the local store.
   - **Hosted integration** (`ket-server` / KetKeep promotion onto a review or release Track) is strictly distinct: it requires independent review approval (`ket-proposal-approve-v3:`, `approver != author`), independent enrolled runner verification (`RunnerAttested` via `ket.verifier/v1:`), and Track lineage/secret-scope gates. Local `.ket/cache/` hits or local `SelfAttested` results MUST NEVER satisfy hosted `RunnerAttested` or approval gates.

---

## 10. Migration, Downgrade Protection & Exclusions

### 10.1 Migration of Existing Signed Repositories (Zero-Rewrite Coexistence)

1. **Historical Immutability:** Upgrading a repository to `ket-change-set-v1` MUST NOT rewrite, re-serialize, or re-sign any existing `ket-patch-v1:` entries in `.ket/log.jsonl` or `.ket/log.klog`. All pre-activation entries (`index < activationLogIndex`) continue to verify offline using legacy `verify_patch_signature` and `ket-log-entry-v1:`.
2. **Explicit Signed Activation Milestone:** After rollout criteria pass, a repository opts into v2 writes by publishing a signed `FormatActivationRecord`:
   ```json
   {
     "activationLogIndex": 42,
     "authorizedBy": "operator-alice",
     "minWriteProtocolVersion": 2,
     "prevTipHashSha512": "<128-hex entry_hash at index 41 or genesis>",
     "protocolVersion": 1,
     "repositoryWorkspaceId": "ket-ws-v1:<128-hex>",
     "timestamp": 1767225600
   }
   ```
   - Signed over `b"ket-format-activation-v1:" || JCS(FormatActivationPayload)` by an active enrolled principal holding `canManagePolicy`.
   - Recorded in `.ket/config.json`, `.ket/state.json` (protected by host `trust-anchor.key`), `SyncInventory`, and the audit chain boundary.

### 10.2 Monotonic Downgrade Protection

Once `activationLogIndex = K_act` with `minWriteProtocolVersion = 2` is active on a repository or synced remote:

1. **Post-Activation Rejection of v1 Writes:** Any log entry at `index >= K_act` encoded as a legacy v1 per-patch record (`ket-patch-v1:`) MUST be rejected fail-closed with `PROTOCOL_DOWNGRADE_FORBIDDEN` across local commits, `ket fsck`, `ket restore`, native sync (`ket push` / `ket pull`), and `ket-server` intake.
2. **Monotonic Client & Replica Watermark:** Local stores and replicas remember the highest verified `(minWriteProtocolVersion, activationLogIndex)` seen for a repository and MUST reject any remote inventory, backup, or sync update that omits the activation record, lowers `minWriteProtocolVersion`, or increases `activationLogIndex` retroactively (`PROTOCOL_DOWNGRADE_FORBIDDEN`).
3. **Fail-Closed Unknown Formats:** Older Ket binaries encountering `schemaVersion: 2` or `ket-change-set-v1` records fail closed via existing `crates/ket-crypto/src/schema.rs` version validation and instruct the user to upgrade Ket.
4. **No Unsigned Fallback:** Neither pre-activation (`index < K_act`) nor post-activation (`index >= K_act`) permits unsigned records.

### 10.3 Exclusions for Private, Unpublished Drafts

Mandatory `ket-change-set-v1` signing applies exclusively to **accepted repository patches** entering authoritative history. The following private, unpublished, or non-authoritative artifacts are explicitly excluded:

| Artifact | Location / Mechanism | Why Excluded | Transition to Authoritative History |
| --- | --- | --- | --- |
| **Dirty working-tree lens files** | `<lens>/**`, `.ket-lens/` | Speculative local edits in progress; not accepted history and not visible to other actors. | Signed as a `ChangeSetEnvelope` only on explicit `ket land` after `#401`/`#403` verification passes. |
| **Private lenses / opaque hosted drafts** | `PrivateLens` / `PrivateDraft` (`ket-private-v1:`, `.ket-private-lens/`, `crates/ket-workspace/src/workspace/private_lens.rs`) | Encrypted (`ML-KEM-1024` + `AES-256-GCM`) private scratch revisions with expiring per-lens grants; intentionally excluded from public history to preserve confidentiality of unpublished iterations. | On explicit authorized declassification (`canDeclassify`), the released changes enter public history as mandatory `ket-change-set-v1` change set(s), recording only the terminal private envelope digest in public metadata. |
| **Speculative dry-run candidates** | `ket check` (`#401`) | Read-only verification preview; never signed or persisted to authoritative state. | Must be explicitly landed via `ket land`. |
| **Blocked local landing recovery** | `.ket/recovery/blocked-landings.json` (`#403`) | Non-authoritative local recovery & counterexample store for failed/cancelled landings; never enters `log.jsonl` or consensus. | User repairs and submits a fresh verified `ket land`. |
| **Derived rebuildable caches & indexes** | `.ket/cache/`, `.ket/graph/`, `.ket/search/`, `.ket/witness-index.bin`, `.ket/verification/` | Non-authoritative local acceleration data; safely deleted and rebuilt from signed history. | Never authoritative; never accepted as hosted verification evidence. |

---

## 11. Deterministic Error Code Registry

Conforming verifiers and interoperable test suites MUST classify failures using these exact canonical error codes:

| Error Code | Trigger Condition |
| --- | --- |
| `UNSUPPORTED_PROTOCOL_VERSION` | `protocolVersion != 1` (or `!= 3` for `ProposalApprovalV3Payload`). |
| `NON_CANONICAL_ENCODING` | Non-JCS JSON (whitespace, unsorted keys, duplicate keys, floats, unknown fields, non-canonical Base64 or uppercase/malformed hex). |
| `EMPTY_CHANGE_SET` | `header.memberCount == 0` or empty member list. |
| `MEMBER_COUNT_EXCEEDED` | `header.memberCount > 1024`. |
| `ATOMIC_LANDING_INCOMPLETE` | Initial atomic landing supplies `members.len() != header.memberCount` or omits a required slot. |
| `CROSS_AUTHOR_MEMBER` | Any member has `member.author != header.author`. |
| `PRINCIPAL_MISMATCH` | `header.principal.actorId != header.author` or any `member.principal != header.principal`. |
| `MEMBER_BASE_FRONTIER_MISMATCH` | Any member has `member.baseFrontier != header.baseFrontier`. |
| `DUPLICATE_PATCH_ID` | Two members in the same change set share a `patchId`, or a `patchId` collides with an already-committed patch. |
| `NON_TOPOLOGICAL_INTRA_PARENT` | Member `i` declares an explicit `parent` equal to member `j.patchId` with `j >= i` (self-parent or backward/cyclic intra-set edge), or `header.parents` references a member of the same change set. |
| `PATCH_DIGEST_MISMATCH` | Recomputed `patchDigestSha512` disagrees with claimed digest. |
| `MEMBERS_ROOT_MISMATCH` | Recomputed RFC 9162 `membersRootSha512` disagrees with `header.membersRootSha512`. |
| `INVALID_MERKLE_PROOF` | Inclusion proof length, sibling `side`, index bounds, or recomputed root fails verification. |
| `CHANGE_SET_ID_MISMATCH` | `envelope.changeSetId != derive_change_set_id(header)`. |
| `REPOSITORY_MISMATCH` | `header.repository` disagrees with expected repository `workspaceId` / `genesisMerkleRootSha512`, or `workspaceId != "ket-ws-v1:" + genesisMerkleRootSha512`. |
| `CONSTRAINT_VIOLATION` | Invalid `applicationConstraints` enum values, missing `prePublicationVerified: true` on local landing, or `requiresIndependentCosign == false` when a member has `coSigned == true`. |
| `MISSING_OR_INVALID_SIGNATURE` | Missing/empty/malformed ML-DSA-87 signature, wrong algorithm/context, missing required co-signature, or public key fingerprint mismatch. |
| `INVALID_AUTHOR_SIGNATURE` | `ML-DSA-87.Verify` fails for `authorSignature` over `b"ket-change-set-v1:" || JCS(header)`. |
| `SELF_COSIGN_FORBIDDEN` | Co-signer or proposal approver `actorId` equals `header.author` (or any selected patch's author). |
| `COSIGNER_KEY_ALIAS_FORBIDDEN` | Co-signer or proposal approver shares the exact ML-DSA-87 public key of `header.author` under a different actor ID. |
| `INVALID_COSIGNATURE` | Co-signature fails field binding, capability check, or `ML-DSA-87.Verify` over `b"ket-change-set-cosign-v1:" || JCS(payload)`. |
| `INVALID_PROPOSAL_APPROVAL` | Proposal approval fails selection digest, field binding, separation of duties, or `ML-DSA-87.Verify` over `b"ket-proposal-approve-v3:" || JCS(payload)`. |
| `PROTOCOL_DOWNGRADE_FORBIDDEN` | Legacy v1 per-patch write at `index >= activationLogIndex`, missing activation record, or lowered `minWriteProtocolVersion`. |
