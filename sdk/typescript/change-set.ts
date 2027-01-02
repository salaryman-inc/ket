import crypto from "node:crypto";

export const CHANGE_SET_PROTOCOL = "ket-change-set-v1";
export const CHANGE_SET_PROTOCOL_VERSION = 1;
export const PROPOSAL_APPROVAL_V3_VERSION = 3;
export const MIN_WRITE_PROTOCOL_VERSION_V2 = 2;
export const ML_DSA_87_ALGORITHM = "ML-DSA-87";
export const ML_DSA_87_CONTEXT = "ket-cnsa-2.0";
export const ML_DSA_87_PK_LEN = 2592;
export const ML_DSA_87_SIG_LEN = 4627;
export const MAX_CHANGE_SET_MEMBERS = 1024;
export const MAX_SAFE_JSON_INT = Number.MAX_SAFE_INTEGER;

/** DER SubjectPublicKeyInfo prefix for NIST FIPS 204 ML-DSA-87 (OID 2.16.840.1.101.3.4.3.19). */
const ML_DSA_87_SPKI_PREFIX = Buffer.from(
  "30820a32300b060960864801650304031303820a2100",
  "hex",
);

const ALLOWED_SOLVE_MODES = new Set(["immediate", "queue"]);
const ALLOWED_COSIGN_CAPS = new Set([
  "actor_approval",
  "effects",
  "protected_witnesses",
  "track_landing",
]);

export type ChangeSetErrorCode =
  | "UNSUPPORTED_PROTOCOL_VERSION"
  | "NON_CANONICAL_ENCODING"
  | "EMPTY_CHANGE_SET"
  | "MEMBER_COUNT_EXCEEDED"
  | "ATOMIC_LANDING_INCOMPLETE"
  | "CROSS_AUTHOR_MEMBER"
  | "PRINCIPAL_MISMATCH"
  | "MEMBER_BASE_FRONTIER_MISMATCH"
  | "DUPLICATE_PATCH_ID"
  | "NON_TOPOLOGICAL_INTRA_PARENT"
  | "PATCH_DIGEST_MISMATCH"
  | "MEMBERS_ROOT_MISMATCH"
  | "INVALID_MERKLE_PROOF"
  | "CHANGE_SET_ID_MISMATCH"
  | "REPOSITORY_MISMATCH"
  | "CONSTRAINT_VIOLATION"
  | "MISSING_OR_INVALID_SIGNATURE"
  | "INVALID_AUTHOR_SIGNATURE"
  | "SELF_COSIGN_FORBIDDEN"
  | "COSIGNER_KEY_ALIAS_FORBIDDEN"
  | "INVALID_COSIGNATURE"
  | "INVALID_PROPOSAL_APPROVAL"
  | "PROTOCOL_DOWNGRADE_FORBIDDEN";

export class ChangeSetValidationError extends Error {
  readonly code: ChangeSetErrorCode;

  constructor(code: ChangeSetErrorCode, message: string) {
    super(`${code}: ${message}`);
    this.name = "ChangeSetValidationError";
    this.code = code;
  }
}

export interface ChangeSetIdentity {
  actorId: string;
  algorithm: string;
  mlDsaContext: string;
  publicKeyB64: string;
  publicKeySha512: string;
}

export interface RepositoryBinding {
  genesisMerkleRootSha512: string;
  workspaceId: string;
}

export interface PrincipalRecord {
  actorId: string;
  actorType?: string;
  delegatedBy?: string;
  sessionId?: string;
  [key: string]: unknown;
}

export interface AuthorizationContext {
  certDigestSha256?: string;
  certId?: string;
  policyContextDigestSha512?: string;
  solveMode: string;
  targetTrack: string;
}

export interface ApplicationConstraints {
  landingMode: string;
  orderSemantics: string;
  persistentGrouping: string;
  persistentInvariants?: Array<Record<string, unknown>>;
  prePublicationVerified: boolean;
  requiresIndependentCosign: boolean;
  subsetApplication: string;
}

export interface ChangeSetHeader {
  applicationConstraints: ApplicationConstraints;
  author: string;
  authorizationContext: AuthorizationContext;
  baseFrontier: string;
  goalId?: string;
  intent: string;
  memberCount: number;
  membersRootSha512: string;
  metadata?: Record<string, string>;
  parents: string[];
  principal?: PrincipalRecord;
  protocolVersion: number;
  repository: RepositoryBinding;
}

export interface SignatureBlock {
  algorithm: string;
  mlDsaContext: string;
  signatureB64: string;
  signerPublicKeySha512: string;
}

export interface ChangeSetCosignPayload {
  approvedCapabilities: string[];
  baseFrontier: string;
  changeSetId: string;
  cosignerCertDigestSha256?: string;
  cosignerCertId?: string;
  cosignerId: string;
  memberCount: number;
  membersRootSha512: string;
  protocolVersion: number;
  repositoryWorkspaceId: string;
  solveMode: string;
  targetTrack: string;
}

export interface ChangeSetCosignature {
  algorithm: string;
  cosignerPublicKeySha512: string;
  mlDsaContext: string;
  payload: ChangeSetCosignPayload;
  signatureB64: string;
}

export interface ChangeSetEnvelope {
  authorSignature: SignatureBlock;
  changeSetId: string;
  cosignatures?: ChangeSetCosignature[];
  header: ChangeSetHeader;
  protocolVersion: number;
}

export interface MemberPatchPayload {
  assumes: unknown[];
  author: string;
  baseFrontier: string;
  coSigned: boolean;
  goalId?: string;
  intent: string;
  metadata?: Record<string, string>;
  mutates: Array<Record<string, unknown>>;
  parents: string[];
  patchId: string;
  principal?: PrincipalRecord;
  protocolVersion: number;
  readDeps: string[];
  removedWitnesses: string[];
  witnesses: unknown[];
}

export type MerkleSide = "left" | "right";

export interface MerkleSibling {
  hashSha512: string;
  side: MerkleSide;
}

export interface MemberInclusionProof {
  index: number;
  patchDigestSha512: string;
  patchId: string;
  siblings: MerkleSibling[];
}

export interface RetainedMember {
  inclusionProof: MemberInclusionProof;
  index: number;
  member: MemberPatchPayload;
}

export interface ExcisedLeafTombstone {
  index: number;
  leafHashSha512: string;
  reason?: string;
  shreddedScopeId?: string;
}

export interface ProposalSelectionMember {
  changeSetId: string;
  memberIndex: number;
  patchDigestSha512: string;
  patchId: string;
}

export interface ProposalSelection {
  members: ProposalSelectionMember[];
  protocolVersion: number;
}

export interface ProposalApprovalV3Payload {
  approverCertDigestSha256?: string;
  approverCertId?: string;
  approverId: string;
  baseFrontier: string;
  genesisMerkleRootSha512: string;
  nonce: string;
  protocolVersion: number;
  revision: number;
  selectionDigestSha512: string;
  slug: string;
  targetTrack: string;
  timestamp: number;
  workspaceId: string;
}

export interface ProposalApprovalV3 {
  algorithm: string;
  approverPublicKeySha512: string;
  mlDsaContext: string;
  payload: ProposalApprovalV3Payload;
  signatureB64: string;
}

export interface FormatActivationPayload {
  activationLogIndex: number;
  authorizedBy: string;
  minWriteProtocolVersion: number;
  prevTipHashSha512: string;
  protocolVersion: number;
  repositoryWorkspaceId: string;
  timestamp: number;
}

export interface FormatActivationRecord {
  payload: FormatActivationPayload;
  signature: SignatureBlock;
}

export interface VerifiedAtomicChangeSet {
  changeSetId: string;
  memberPatchDigestsSha512: string[];
  memberLeafHashesSha512: string[];
  membersRootSha512: string;
  canonicalHeaderSha512: string;
  authorSigningPayloadSha512: string;
}

export interface VerifiedPartialRetention {
  changeSetId: string;
  membersRootSha512: string;
  verifiedIndices: number[];
}

export interface VerifiedProposalApproval {
  changeSetId: string;
  selectionDigestSha512: string;
  approvalSigningPayloadSha512: string;
}

export interface ExcisionPartition {
  malicious: string[];
  tainted: string[];
  clean: string[];
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isLowerHex(value: unknown, length: number): value is string {
  if (typeof value !== "string" || value.length !== length) return false;
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    const isDigit = code >= 0x30 && code <= 0x39;
    const isLowerAlpha = code >= 0x61 && code <= 0x66;
    if (!isDigit && !isLowerAlpha) return false;
  }
  return true;
}

export function sha512Bytes(data: Uint8Array): Buffer {
  return crypto.createHash("sha512").update(data).digest();
}

export function sha512Hex(data: Uint8Array): string {
  return crypto.createHash("sha512").update(data).digest("hex");
}

function validateJsonNumbers(value: unknown): void {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value) || !Number.isInteger(value) || Object.is(value, -0)) {
      throw new ChangeSetValidationError(
        "NON_CANONICAL_ENCODING",
        "Floating-point numbers and -0 are forbidden in JCS-Ket-v1",
      );
    }
    if (!Number.isSafeInteger(value)) {
      throw new ChangeSetValidationError(
        "NON_CANONICAL_ENCODING",
        "Integer outside safe JSON range [-9007199254740991, 9007199254740991]",
      );
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      validateJsonNumbers(item);
    }
    return;
  }
  if (isPlainObject(value)) {
    for (const val of Object.values(value)) {
      if (val === undefined) continue;
      validateJsonNumbers(val);
    }
    return;
  }
  throw new ChangeSetValidationError(
    "NON_CANONICAL_ENCODING",
    `Unsupported JSON value type: ${typeof value}`,
  );
}

function jcsStringifyInner(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || Object.is(value, -0)) {
      throw new ChangeSetValidationError(
        "NON_CANONICAL_ENCODING",
        "Number is not a canonical safe integer",
      );
    }
    return String(value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(jcsStringifyInner).join(",")}]`;
  }
  if (isPlainObject(value)) {
    const keys = Object.keys(value)
      .filter(k => value[k] !== undefined)
      .sort();
    return `{${keys.map(k => `${JSON.stringify(k)}:${jcsStringifyInner(value[k])}`).join(",")}}`;
  }
  throw new ChangeSetValidationError(
    "NON_CANONICAL_ENCODING",
    `Unsupported JSON value type: ${typeof value}`,
  );
}

/** Serialize any JSON-compatible value into strict `JCS-Ket-v1` UTF-8 bytes. */
export function jcsEncode(value: unknown): Buffer {
  validateJsonNumbers(value);
  return Buffer.from(jcsStringifyInner(value), "utf8");
}

/** Build a domain-separated canonical hashing/signing input (`domainTag || JCS(value)`). */
export function domainJcsPayload(domainTag: string, value: unknown): Buffer {
  if (!domainTag || !domainTag.endsWith(":")) {
    throw new ChangeSetValidationError(
      "NON_CANONICAL_ENCODING",
      "Domain-separation tag must be non-empty and end with ':'",
    );
  }
  return Buffer.concat([Buffer.from(domainTag, "utf8"), jcsEncode(value)]);
}

/**
 * Strict recursive-descent JSON parser rejecting duplicate keys, floats/exponents/-0,
 * unsafe integers, BOM, insignificant whitespace, unsorted keys, and non-minimal escapes.
 */
export function parseCanonicalJson(raw: string): unknown {
  if (typeof raw !== "string" || raw.length === 0) {
    throw new ChangeSetValidationError("NON_CANONICAL_ENCODING", "Empty JSON input");
  }
  if (raw.charCodeAt(0) === 0xfeff) {
    throw new ChangeSetValidationError("NON_CANONICAL_ENCODING", "UTF-8 BOM is forbidden");
  }

  let pos = 0;

  function parseValue(): unknown {
    if (pos >= raw.length) {
      throw new ChangeSetValidationError("NON_CANONICAL_ENCODING", "Unexpected end of JSON");
    }
    const ch = raw[pos];
    if (ch === "{") return parseObject();
    if (ch === "[") return parseArray();
    if (ch === '"') return parseString();
    if (ch === "t") {
      if (raw.startsWith("true", pos)) {
        pos += 4;
        return true;
      }
      throw new ChangeSetValidationError("NON_CANONICAL_ENCODING", "Invalid literal");
    }
    if (ch === "f") {
      if (raw.startsWith("false", pos)) {
        pos += 5;
        return false;
      }
      throw new ChangeSetValidationError("NON_CANONICAL_ENCODING", "Invalid literal");
    }
    if (ch === "n") {
      if (raw.startsWith("null", pos)) {
        pos += 4;
        return null;
      }
      throw new ChangeSetValidationError("NON_CANONICAL_ENCODING", "Invalid literal");
    }
    if (ch === "-" || (ch >= "0" && ch <= "9")) {
      return parseInteger();
    }
    throw new ChangeSetValidationError(
      "NON_CANONICAL_ENCODING",
      `Unexpected character '${ch}' at position ${pos}`,
    );
  }

  function parseString(): string {
    const start = pos;
    pos += 1; // skip opening '"'
    while (pos < raw.length) {
      const code = raw.charCodeAt(pos);
      if (code === 0x22) {
        pos += 1;
        try {
          return JSON.parse(raw.slice(start, pos)) as string;
        } catch (err) {
          throw new ChangeSetValidationError(
            "NON_CANONICAL_ENCODING",
            `Invalid JSON string: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
      }
      if (code === 0x5c) {
        pos += 2;
        continue;
      }
      if (code < 0x20) {
        throw new ChangeSetValidationError(
          "NON_CANONICAL_ENCODING",
          "Unescaped control character in JSON string",
        );
      }
      pos += 1;
    }
    throw new ChangeSetValidationError("NON_CANONICAL_ENCODING", "Unterminated JSON string");
  }

  function parseInteger(): number {
    const start = pos;
    if (raw[pos] === "-") pos += 1;
    if (pos >= raw.length || raw[pos] < "0" || raw[pos] > "9") {
      throw new ChangeSetValidationError("NON_CANONICAL_ENCODING", "Invalid JSON number");
    }
    if (raw[pos] === "0") {
      pos += 1;
      if (pos < raw.length && raw[pos] >= "0" && raw[pos] <= "9") {
        throw new ChangeSetValidationError("NON_CANONICAL_ENCODING", "Leading zero forbidden");
      }
    } else {
      while (pos < raw.length && raw[pos] >= "0" && raw[pos] <= "9") {
        pos += 1;
      }
    }
    if (pos < raw.length && (raw[pos] === "." || raw[pos] === "e" || raw[pos] === "E")) {
      throw new ChangeSetValidationError(
        "NON_CANONICAL_ENCODING",
        "Floating-point numbers and exponents are forbidden",
      );
    }
    const token = raw.slice(start, pos);
    if (token === "-0") {
      throw new ChangeSetValidationError("NON_CANONICAL_ENCODING", "-0 is forbidden");
    }
    const big = BigInt(token);
    if (big > BigInt(MAX_SAFE_JSON_INT) || big < BigInt(-MAX_SAFE_JSON_INT)) {
      throw new ChangeSetValidationError(
        "NON_CANONICAL_ENCODING",
        "Integer outside safe JSON range [-9007199254740991, 9007199254740991]",
      );
    }
    return Number(big);
  }

  function parseArray(): unknown[] {
    pos += 1; // '['
    const items: unknown[] = [];
    if (pos < raw.length && raw[pos] === "]") {
      pos += 1;
      return items;
    }
    while (true) {
      items.push(parseValue());
      if (pos >= raw.length) {
        throw new ChangeSetValidationError("NON_CANONICAL_ENCODING", "Unterminated JSON array");
      }
      if (raw[pos] === "]") {
        pos += 1;
        return items;
      }
      if (raw[pos] !== ",") {
        throw new ChangeSetValidationError(
          "NON_CANONICAL_ENCODING",
          `Expected ',' or ']' at position ${pos}`,
        );
      }
      pos += 1;
    }
  }

  function parseObject(): Record<string, unknown> {
    pos += 1; // '{'
    const out: Record<string, unknown> = {};
    const seen = new Set<string>();
    if (pos < raw.length && raw[pos] === "}") {
      pos += 1;
      return out;
    }
    while (true) {
      if (pos >= raw.length || raw[pos] !== '"') {
        throw new ChangeSetValidationError(
          "NON_CANONICAL_ENCODING",
          `Expected object key string at position ${pos}`,
        );
      }
      const key = parseString();
      if (seen.has(key)) {
        throw new ChangeSetValidationError(
          "NON_CANONICAL_ENCODING",
          `Duplicate JSON key '${key}'`,
        );
      }
      seen.add(key);
      if (pos >= raw.length || raw[pos] !== ":") {
        throw new ChangeSetValidationError(
          "NON_CANONICAL_ENCODING",
          `Expected ':' after key '${key}'`,
        );
      }
      pos += 1;
      Object.defineProperty(out, key, {
        value: parseValue(),
        enumerable: true,
        writable: true,
        configurable: true,
      });
      if (pos >= raw.length) {
        throw new ChangeSetValidationError("NON_CANONICAL_ENCODING", "Unterminated JSON object");
      }
      if (raw[pos] === "}") {
        pos += 1;
        return out;
      }
      if (raw[pos] !== ",") {
        throw new ChangeSetValidationError(
          "NON_CANONICAL_ENCODING",
          `Expected ',' or '}' at position ${pos}`,
        );
      }
      pos += 1;
    }
  }

  const parsed = parseValue();
  if (pos !== raw.length) {
    throw new ChangeSetValidationError("NON_CANONICAL_ENCODING", "Trailing bytes after JSON value");
  }
  const reencoded = jcsEncode(parsed).toString("utf8");
  if (reencoded !== raw) {
    throw new ChangeSetValidationError(
      "NON_CANONICAL_ENCODING",
      "Raw JSON does not match JCS-Ket-v1 canonical bytes",
    );
  }
  return parsed;
}

export function decodeCanonicalBase64(value: unknown, expectedLen: number): Buffer {
  if (typeof value !== "string" || value.length === 0) {
    throw new ChangeSetValidationError("MISSING_OR_INVALID_SIGNATURE", "Empty base64 payload");
  }
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(value) || value.length % 4 !== 0) {
    throw new ChangeSetValidationError(
      "NON_CANONICAL_ENCODING",
      "Non-canonical base64 alphabet or padding",
    );
  }
  const raw = Buffer.from(value, "base64");
  if (raw.toString("base64") !== value) {
    throw new ChangeSetValidationError(
      "NON_CANONICAL_ENCODING",
      "Non-canonical base64 encoding",
    );
  }
  if (raw.length !== expectedLen) {
    throw new ChangeSetValidationError(
      "MISSING_OR_INVALID_SIGNATURE",
      `Decoded base64 length ${raw.length} != expected ${expectedLen}`,
    );
  }
  return raw;
}

/** Verify a FIPS 204 ML-DSA-87 signature using Node.js OpenSSL 3.5+ native crypto (`node:crypto`). */
export function verifyMlDsa87Signature(
  publicKeyB64: string,
  payload: Uint8Array,
  signatureB64: string,
  context: string = ML_DSA_87_CONTEXT,
): boolean {
  const pkRaw = decodeCanonicalBase64(publicKeyB64, ML_DSA_87_PK_LEN);
  const sigRaw = decodeCanonicalBase64(signatureB64, ML_DSA_87_SIG_LEN);
  const pubKey = crypto.createPublicKey({
    key: Buffer.concat([ML_DSA_87_SPKI_PREFIX, pkRaw]),
    format: "der",
    type: "spki",
  });
  const verifyKey = {
    key: pubKey,
    context: Buffer.from(context, "utf8"),
  } as crypto.VerifyKeyObjectInput;
  return crypto.verify(null, payload, verifyKey, sigRaw);
}

export function memberPatchDigestSha512(member: MemberPatchPayload): string {
  return sha512Hex(domainJcsPayload("ket-cs-patch-v1:", member));
}

export function merkleLeafHash(index: number, patchId: string, patchDigestHex: string): Buffer {
  if (!isLowerHex(patchDigestHex, 128)) {
    throw new ChangeSetValidationError("PATCH_DIGEST_MISMATCH", "Invalid patchDigestSha512 hex");
  }
  const patchIdBytes = Buffer.from(patchId, "utf8");
  const header = Buffer.alloc(8);
  header.writeUInt32BE(index, 0);
  header.writeUInt32BE(patchIdBytes.length, 4);
  const rawDigest = Buffer.from(patchDigestHex, "hex");
  return sha512Bytes(
    Buffer.concat([Buffer.from("ket-cs-leaf-v1:", "utf8"), header, patchIdBytes, rawDigest]),
  );
}

export function merkleNodeHash(left: Uint8Array, right: Uint8Array): Buffer {
  return sha512Bytes(Buffer.concat([Buffer.from("ket-cs-node-v1:", "utf8"), left, right]));
}

export function largestPowerOfTwoLessThan(n: number): number {
  let k = 1;
  while (k * 2 < n) {
    k *= 2;
  }
  return k;
}

export function merkleRoot(leaves: Buffer[]): Buffer {
  const n = leaves.length;
  if (n === 0) {
    throw new ChangeSetValidationError("EMPTY_CHANGE_SET", "Cannot hash empty Merkle tree");
  }
  if (n === 1) return leaves[0];
  const k = largestPowerOfTwoLessThan(n);
  return merkleNodeHash(merkleRoot(leaves.slice(0, k)), merkleRoot(leaves.slice(k)));
}

export function expectedProofSides(index: number, memberCount: number): MerkleSide[] {
  if (!Number.isInteger(memberCount) || memberCount < 1 || !Number.isInteger(index) || index < 0 || index >= memberCount) {
    throw new ChangeSetValidationError("INVALID_MERKLE_PROOF", "Proof index out of bounds");
  }
  if (memberCount === 1) return [];
  const k = largestPowerOfTwoLessThan(memberCount);
  if (index < k) {
    return [...expectedProofSides(index, k), "right"];
  }
  return [...expectedProofSides(index - k, memberCount - k), "left"];
}

function generateProofSiblings(leaves: Buffer[], index: number): MerkleSibling[] {
  const n = leaves.length;
  if (n === 1) return [];
  const k = largestPowerOfTwoLessThan(n);
  if (index < k) {
    return [
      ...generateProofSiblings(leaves.slice(0, k), index),
      { side: "right", hashSha512: merkleRoot(leaves.slice(k)).toString("hex") },
    ];
  }
  return [
    ...generateProofSiblings(leaves.slice(k), index - k),
    { side: "left", hashSha512: merkleRoot(leaves.slice(0, k)).toString("hex") },
  ];
}

export function generateInclusionProof(
  members: MemberPatchPayload[],
  index: number,
): MemberInclusionProof {
  if (members.length === 0) {
    throw new ChangeSetValidationError("EMPTY_CHANGE_SET", "Cannot build proof for empty change set");
  }
  if (!Number.isInteger(index) || index < 0 || index >= members.length) {
    throw new ChangeSetValidationError("INVALID_MERKLE_PROOF", "Proof index out of bounds");
  }
  const digests = members.map(memberPatchDigestSha512);
  const leaves = members.map((m, idx) => merkleLeafHash(idx, m.patchId, digests[idx]));
  return {
    index,
    patchId: members[index].patchId,
    patchDigestSha512: digests[index],
    siblings: generateProofSiblings(leaves, index),
  };
}

export function verifyInclusionProof(
  member: MemberPatchPayload,
  proof: MemberInclusionProof,
  memberCount: number,
  expectedRootHex: string,
): string {
  if (
    !Number.isInteger(proof.index) ||
    proof.index < 0 ||
    proof.index >= memberCount
  ) {
    throw new ChangeSetValidationError("INVALID_MERKLE_PROOF", "Invalid proof index");
  }
  if (proof.patchId !== member.patchId) {
    throw new ChangeSetValidationError("INVALID_MERKLE_PROOF", "Proof patchId mismatch");
  }
  const recomputedDigest = memberPatchDigestSha512(member);
  if (proof.patchDigestSha512 !== recomputedDigest) {
    throw new ChangeSetValidationError("PATCH_DIGEST_MISMATCH", "Proof patchDigestSha512 mismatch");
  }
  if (!Array.isArray(proof.siblings)) {
    throw new ChangeSetValidationError("INVALID_MERKLE_PROOF", "Missing siblings array");
  }
  const sides = expectedProofSides(proof.index, memberCount);
  if (proof.siblings.length !== sides.length) {
    throw new ChangeSetValidationError("INVALID_MERKLE_PROOF", "Unexpected sibling count");
  }
  let acc = merkleLeafHash(proof.index, member.patchId, recomputedDigest);
  for (let i = 0; i < sides.length; i++) {
    const step = proof.siblings[i];
    if (step.side !== sides[i] || !isLowerHex(step.hashSha512, 128)) {
      throw new ChangeSetValidationError(
        "INVALID_MERKLE_PROOF",
        `Invalid sibling side '${step.side}' (expected '${sides[i]}')`,
      );
    }
    const sib = Buffer.from(step.hashSha512, "hex");
    acc = step.side === "right" ? merkleNodeHash(acc, sib) : merkleNodeHash(sib, acc);
  }
  if (acc.toString("hex") !== expectedRootHex) {
    throw new ChangeSetValidationError("INVALID_MERKLE_PROOF", "Merkle root mismatch");
  }
  return recomputedDigest;
}

export function deriveChangeSetId(header: ChangeSetHeader): string {
  return `cs1_${sha512Hex(domainJcsPayload("ket-change-set-id-v1:", header))}`;
}

function deepEqualJson(a: unknown, b: unknown): boolean {
  if (a === undefined && b === undefined) return true;
  if (a === undefined || b === undefined) return false;
  return jcsEncode(a).equals(jcsEncode(b));
}

export function verifyChangeSetEnvelope(
  envelope: ChangeSetEnvelope,
  expectedRepo: RepositoryBinding,
  identities: Record<string, ChangeSetIdentity>,
): { header: ChangeSetHeader; changeSetId: string; authorSigningPayload: Buffer } {
  if (envelope.protocolVersion !== CHANGE_SET_PROTOCOL_VERSION) {
    throw new ChangeSetValidationError(
      "UNSUPPORTED_PROTOCOL_VERSION",
      "Unsupported envelope protocolVersion",
    );
  }
  const header = envelope.header;
  if (!isPlainObject(header) || header.protocolVersion !== CHANGE_SET_PROTOCOL_VERSION) {
    throw new ChangeSetValidationError(
      "UNSUPPORTED_PROTOCOL_VERSION",
      "Unsupported header protocolVersion",
    );
  }
  if (!Number.isInteger(header.memberCount) || header.memberCount <= 0) {
    throw new ChangeSetValidationError("EMPTY_CHANGE_SET", "memberCount must be >= 1");
  }
  if (header.memberCount > MAX_CHANGE_SET_MEMBERS) {
    throw new ChangeSetValidationError("MEMBER_COUNT_EXCEEDED", "memberCount exceeds maximum");
  }
  const repo = header.repository;
  if (
    !isPlainObject(repo) ||
    !isLowerHex(repo.genesisMerkleRootSha512, 128) ||
    repo.workspaceId !== `ket-ws-v1:${repo.genesisMerkleRootSha512}` ||
    repo.genesisMerkleRootSha512 !== expectedRepo.genesisMerkleRootSha512 ||
    repo.workspaceId !== expectedRepo.workspaceId
  ) {
    throw new ChangeSetValidationError("REPOSITORY_MISMATCH", "Repository binding mismatch");
  }

  const expectedCsId = deriveChangeSetId(header);
  if (envelope.changeSetId !== expectedCsId) {
    throw new ChangeSetValidationError("CHANGE_SET_ID_MISMATCH", "changeSetId mismatch");
  }

  const author = header.author;
  const authorIdentity = typeof author === "string" ? identities[author] : undefined;
  if (!author || !authorIdentity) {
    throw new ChangeSetValidationError("MISSING_OR_INVALID_SIGNATURE", "Unknown or empty author");
  }

  if (header.principal !== undefined && header.principal.actorId !== author) {
    throw new ChangeSetValidationError("PRINCIPAL_MISMATCH", "Header principal.actorId != author");
  }

  const authCtx = header.authorizationContext;
  if (
    !isPlainObject(authCtx) ||
    !ALLOWED_SOLVE_MODES.has(authCtx.solveMode) ||
    typeof authCtx.targetTrack !== "string" ||
    authCtx.targetTrack.length === 0
  ) {
    throw new ChangeSetValidationError("CONSTRAINT_VIOLATION", "Invalid authorizationContext");
  }

  const constraints = header.applicationConstraints;
  if (
    !isPlainObject(constraints) ||
    constraints.landingMode !== "atomic_all" ||
    constraints.subsetApplication !== "requires_explicit_authorization" ||
    constraints.persistentGrouping !== "none" ||
    constraints.orderSemantics !== "serialization_only_non_causal" ||
    constraints.prePublicationVerified !== true
  ) {
    throw new ChangeSetValidationError("CONSTRAINT_VIOLATION", "Invalid applicationConstraints");
  }

  const sigBlock = envelope.authorSignature;
  if (
    !isPlainObject(sigBlock) ||
    sigBlock.algorithm !== ML_DSA_87_ALGORITHM ||
    sigBlock.mlDsaContext !== ML_DSA_87_CONTEXT ||
    sigBlock.signerPublicKeySha512 !== authorIdentity.publicKeySha512
  ) {
    throw new ChangeSetValidationError(
      "MISSING_OR_INVALID_SIGNATURE",
      "Invalid authorSignature metadata",
    );
  }
  decodeCanonicalBase64(sigBlock.signatureB64, ML_DSA_87_SIG_LEN);

  const authorSigningPayload = domainJcsPayload("ket-change-set-v1:", header);
  if (!verifyMlDsa87Signature(authorIdentity.publicKeyB64, authorSigningPayload, sigBlock.signatureB64, ML_DSA_87_CONTEXT)) {
    throw new ChangeSetValidationError(
      "INVALID_AUTHOR_SIGNATURE",
      "ML-DSA-87 author signature verification failed",
    );
  }

  const cosigs = envelope.cosignatures ?? [];
  if (constraints.requiresIndependentCosign && cosigs.length === 0) {
    throw new ChangeSetValidationError(
      "MISSING_OR_INVALID_SIGNATURE",
      "Missing required independent co-signature",
    );
  }
  const seenCosigners = new Set<string>();
  const seenCosignerPks = new Set<string>();
  for (const cosig of cosigs) {
    const payload = cosig.payload;
    const cosignerId = payload.cosignerId;
    if (cosignerId === author) {
      throw new ChangeSetValidationError("SELF_COSIGN_FORBIDDEN", "Author cannot self-cosign");
    }
    if (seenCosigners.has(cosignerId)) {
      throw new ChangeSetValidationError("INVALID_COSIGNATURE", `Duplicate co-signer '${cosignerId}'`);
    }
    seenCosigners.add(cosignerId);
    const cosignerIdent = identities[cosignerId];
    if (!cosignerIdent) {
      throw new ChangeSetValidationError("INVALID_COSIGNATURE", "Unknown co-signer");
    }
    if (
      cosignerIdent.publicKeySha512 === authorIdentity.publicKeySha512 ||
      cosignerIdent.publicKeyB64 === authorIdentity.publicKeyB64
    ) {
      throw new ChangeSetValidationError(
        "COSIGNER_KEY_ALIAS_FORBIDDEN",
        "Co-signer shares author's ML-DSA-87 public key",
      );
    }
    if (seenCosignerPks.has(cosignerIdent.publicKeySha512)) {
      throw new ChangeSetValidationError(
        "INVALID_COSIGNATURE",
        "Duplicate co-signer public key across co-signatures",
      );
    }
    seenCosignerPks.add(cosignerIdent.publicKeySha512);
    if (
      cosig.algorithm !== ML_DSA_87_ALGORITHM ||
      cosig.mlDsaContext !== ML_DSA_87_CONTEXT ||
      cosig.cosignerPublicKeySha512 !== cosignerIdent.publicKeySha512
    ) {
      throw new ChangeSetValidationError("INVALID_COSIGNATURE", "Invalid co-signature metadata");
    }
    decodeCanonicalBase64(cosig.signatureB64, ML_DSA_87_SIG_LEN);
    if (
      payload.protocolVersion !== CHANGE_SET_PROTOCOL_VERSION ||
      payload.changeSetId !== expectedCsId ||
      payload.membersRootSha512 !== header.membersRootSha512 ||
      payload.memberCount !== header.memberCount ||
      payload.repositoryWorkspaceId !== repo.workspaceId ||
      payload.targetTrack !== authCtx.targetTrack ||
      payload.solveMode !== authCtx.solveMode ||
      payload.baseFrontier !== header.baseFrontier
    ) {
      throw new ChangeSetValidationError("INVALID_COSIGNATURE", "Co-signature binding mismatch");
    }
    const caps = payload.approvedCapabilities;
    const sortedUnique = Array.from(new Set(caps)).sort();
    if (
      !Array.isArray(caps) ||
      caps.length === 0 ||
      caps.length !== sortedUnique.length ||
      caps.some((c, i) => c !== sortedUnique[i] || !ALLOWED_COSIGN_CAPS.has(c))
    ) {
      throw new ChangeSetValidationError("INVALID_COSIGNATURE", "Invalid approvedCapabilities");
    }
    const cosignPayload = domainJcsPayload("ket-change-set-cosign-v1:", payload);
    if (!verifyMlDsa87Signature(cosignerIdent.publicKeyB64, cosignPayload, cosig.signatureB64, ML_DSA_87_CONTEXT)) {
      throw new ChangeSetValidationError(
        "INVALID_COSIGNATURE",
        "ML-DSA-87 co-signature verification failed",
      );
    }
  }

  return { header, changeSetId: expectedCsId, authorSigningPayload };
}

/** Verify a complete `ket-change-set-v1` atomic landing (`atomic_all`). */
export function verifyAtomicChangeSet(
  envelope: ChangeSetEnvelope,
  members: MemberPatchPayload[],
  expectedRepo: RepositoryBinding,
  identities: Record<string, ChangeSetIdentity>,
): VerifiedAtomicChangeSet {
  const { header, changeSetId, authorSigningPayload } = verifyChangeSetEnvelope(
    envelope,
    expectedRepo,
    identities,
  );
  if (members.length !== header.memberCount) {
    throw new ChangeSetValidationError(
      "ATOMIC_LANDING_INCOMPLETE",
      `Expected ${header.memberCount} members for atomic_all landing, got ${members.length}`,
    );
  }

  const idToIndex = new Map<string, number>();
  for (let idx = 0; idx < members.length; idx++) {
    const m = members[idx];
    if (m.protocolVersion !== CHANGE_SET_PROTOCOL_VERSION) {
      throw new ChangeSetValidationError(
        "UNSUPPORTED_PROTOCOL_VERSION",
        "Unsupported member protocolVersion",
      );
    }
    if (m.author !== header.author) {
      throw new ChangeSetValidationError("CROSS_AUTHOR_MEMBER", `Member ${idx} author mismatch`);
    }
    if (!deepEqualJson(m.principal, header.principal)) {
      throw new ChangeSetValidationError("PRINCIPAL_MISMATCH", `Member ${idx} principal mismatch`);
    }
    if (m.baseFrontier !== header.baseFrontier) {
      throw new ChangeSetValidationError(
        "MEMBER_BASE_FRONTIER_MISMATCH",
        `Member ${idx} baseFrontier mismatch`,
      );
    }
    if (typeof m.patchId !== "string" || m.patchId.length === 0 || idToIndex.has(m.patchId)) {
      throw new ChangeSetValidationError("DUPLICATE_PATCH_ID", `Duplicate or empty patchId`);
    }
    idToIndex.set(m.patchId, idx);
    if (m.coSigned === true && !header.applicationConstraints.requiresIndependentCosign) {
      throw new ChangeSetValidationError(
        "CONSTRAINT_VIOLATION",
        "Member requires co-sign while header requiresIndependentCosign is false",
      );
    }
  }

  for (const hp of header.parents) {
    if (idToIndex.has(hp)) {
      throw new ChangeSetValidationError(
        "NON_TOPOLOGICAL_INTRA_PARENT",
        "Header parents must not reference a member patchId",
      );
    }
  }

  for (let idx = 0; idx < members.length; idx++) {
    for (const par of members[idx].parents) {
      const targetIdx = idToIndex.get(par);
      if (targetIdx !== undefined && targetIdx >= idx) {
        throw new ChangeSetValidationError(
          "NON_TOPOLOGICAL_INTRA_PARENT",
          `Member ${idx} references sibling '${par}' at index ${targetIdx} >= ${idx}`,
        );
      }
    }
  }

  const digests: string[] = [];
  const leaves: Buffer[] = [];
  for (let idx = 0; idx < members.length; idx++) {
    const d = memberPatchDigestSha512(members[idx]);
    digests.push(d);
    leaves.push(merkleLeafHash(idx, members[idx].patchId, d));
  }

  const rootHex = merkleRoot(leaves).toString("hex");
  if (rootHex !== header.membersRootSha512) {
    throw new ChangeSetValidationError("MEMBERS_ROOT_MISMATCH", "Recomputed Merkle root mismatch");
  }

  return {
    changeSetId,
    memberPatchDigestsSha512: digests,
    memberLeafHashesSha512: leaves.map(l => l.toString("hex")),
    membersRootSha512: rootHex,
    canonicalHeaderSha512: sha512Hex(jcsEncode(header)),
    authorSigningPayloadSha512: sha512Hex(authorSigningPayload),
  };
}

function validateRetainedMembers(
  header: ChangeSetHeader,
  retainedMembers: RetainedMember[],
): Array<{ index: number; patchId: string; digest: string }> {
  if (!Array.isArray(retainedMembers) || retainedMembers.length === 0) {
    throw new ChangeSetValidationError(
      "EMPTY_CHANGE_SET",
      "Partial change set must include at least one retained member",
    );
  }
  const seenIndices = new Set<number>();
  const seenPatchIds = new Set<string>();
  const verified: Array<{ index: number; patchId: string; digest: string }> = [];
  for (const item of retainedMembers) {
    if (item.index !== item.inclusionProof.index) {
      throw new ChangeSetValidationError("INVALID_MERKLE_PROOF", "Retained index mismatch");
    }
    if (seenIndices.has(item.index)) {
      throw new ChangeSetValidationError("INVALID_MERKLE_PROOF", "Duplicate retained slot index");
    }
    seenIndices.add(item.index);
    if (item.member.protocolVersion !== CHANGE_SET_PROTOCOL_VERSION) {
      throw new ChangeSetValidationError(
        "UNSUPPORTED_PROTOCOL_VERSION",
        "Unsupported retained member protocolVersion",
      );
    }
    if (item.member.author !== header.author) {
      throw new ChangeSetValidationError(
        "CROSS_AUTHOR_MEMBER",
        `Retained member ${item.index} author mismatch`,
      );
    }
    if (!deepEqualJson(item.member.principal, header.principal)) {
      throw new ChangeSetValidationError(
        "PRINCIPAL_MISMATCH",
        `Retained member ${item.index} principal mismatch`,
      );
    }
    if (item.member.baseFrontier !== header.baseFrontier) {
      throw new ChangeSetValidationError(
        "MEMBER_BASE_FRONTIER_MISMATCH",
        `Retained member ${item.index} baseFrontier mismatch`,
      );
    }
    if (seenPatchIds.has(item.member.patchId)) {
      throw new ChangeSetValidationError(
        "DUPLICATE_PATCH_ID",
        `Duplicate retained patchId '${item.member.patchId}'`,
      );
    }
    seenPatchIds.add(item.member.patchId);
    const digest = verifyInclusionProof(
      item.member,
      item.inclusionProof,
      header.memberCount,
      header.membersRootSha512,
    );
    verified.push({ index: item.index, patchId: item.member.patchId, digest });
  }
  return verified;
}

/** Verify surviving retained members + excised/shredded leaf tombstones against an unmodified envelope. */
export function verifyPartialRetentionChangeSet(
  envelope: ChangeSetEnvelope,
  retainedMembers: RetainedMember[],
  tombstones: ExcisedLeafTombstone[],
  expectedRepo: RepositoryBinding,
  identities: Record<string, ChangeSetIdentity>,
): VerifiedPartialRetention {
  const { header, changeSetId } = verifyChangeSetEnvelope(envelope, expectedRepo, identities);
  const verified = validateRetainedMembers(header, retainedMembers);
  const leavesByIndex = new Map<number, Buffer>();
  const verifiedIndices: number[] = [];

  for (const item of verified) {
    leavesByIndex.set(item.index, merkleLeafHash(item.index, item.patchId, item.digest));
    verifiedIndices.push(item.index);
  }

  for (const tomb of tombstones) {
    if (!isLowerHex(tomb.leafHashSha512, 128)) {
      throw new ChangeSetValidationError("INVALID_MERKLE_PROOF", "Invalid tombstone leaf hash");
    }
    if (leavesByIndex.has(tomb.index)) {
      throw new ChangeSetValidationError("INVALID_MERKLE_PROOF", "Duplicate slot index");
    }
    leavesByIndex.set(tomb.index, Buffer.from(tomb.leafHashSha512, "hex"));
  }

  if (tombstones.length > 0) {
    const ordered: Buffer[] = [];
    for (let i = 0; i < header.memberCount; i++) {
      const leaf = leavesByIndex.get(i);
      if (!leaf) {
        throw new ChangeSetValidationError("INVALID_MERKLE_PROOF", `Missing leaf at slot ${i}`);
      }
      ordered.push(leaf);
    }
    if (merkleRoot(ordered).toString("hex") !== header.membersRootSha512) {
      throw new ChangeSetValidationError("MEMBERS_ROOT_MISMATCH", "Reconstructed root mismatch");
    }
  }

  return {
    changeSetId,
    membersRootSha512: header.membersRootSha512,
    verifiedIndices,
  };
}

/** Verify an independent `ket-proposal-approve-v3:` subset authorization over an unmodified envelope. */
export function verifyProposalApprovalV3(
  envelope: ChangeSetEnvelope,
  retainedMembers: RetainedMember[],
  proposalSelection: ProposalSelection,
  proposalApproval: ProposalApprovalV3,
  expectedRepo: RepositoryBinding,
  identities: Record<string, ChangeSetIdentity>,
): VerifiedProposalApproval {
  const { header, changeSetId } = verifyChangeSetEnvelope(envelope, expectedRepo, identities);
  const verified = validateRetainedMembers(header, retainedMembers);
  const verifiedDigests = new Map<number, { patchId: string; digest: string }>();
  for (const item of verified) {
    verifiedDigests.set(item.index, { patchId: item.patchId, digest: item.digest });
  }

  const selectionDigestSha512 = sha512Hex(
    domainJcsPayload("ket-proposal-selection-v1:", proposalSelection),
  );
  const payload = proposalApproval.payload;
  if (payload.protocolVersion !== PROPOSAL_APPROVAL_V3_VERSION) {
    throw new ChangeSetValidationError(
      "UNSUPPORTED_PROTOCOL_VERSION",
      "Unsupported ProposalApprovalV3 version",
    );
  }
  if (
    payload.workspaceId !== expectedRepo.workspaceId ||
    payload.genesisMerkleRootSha512 !== expectedRepo.genesisMerkleRootSha512
  ) {
    throw new ChangeSetValidationError("REPOSITORY_MISMATCH", "Proposal repository mismatch");
  }
  if (payload.selectionDigestSha512 !== selectionDigestSha512) {
    throw new ChangeSetValidationError(
      "INVALID_PROPOSAL_APPROVAL",
      "Proposal selectionDigestSha512 mismatch",
    );
  }
  if (payload.approverId === header.author) {
    throw new ChangeSetValidationError(
      "SELF_COSIGN_FORBIDDEN",
      "Author cannot approve their own proposal",
    );
  }
  const approverIdent = identities[payload.approverId];
  if (!approverIdent) {
    throw new ChangeSetValidationError("INVALID_PROPOSAL_APPROVAL", "Unknown proposal approver");
  }
  if (
    approverIdent.publicKeySha512 === envelope.authorSignature.signerPublicKeySha512 ||
    approverIdent.publicKeyB64 === identities[header.author]?.publicKeyB64
  ) {
    throw new ChangeSetValidationError(
      "COSIGNER_KEY_ALIAS_FORBIDDEN",
      "Approver shares author's ML-DSA-87 public key",
    );
  }
  if (
    proposalApproval.algorithm !== ML_DSA_87_ALGORITHM ||
    proposalApproval.mlDsaContext !== ML_DSA_87_CONTEXT ||
    proposalApproval.approverPublicKeySha512 !== approverIdent.publicKeySha512
  ) {
    throw new ChangeSetValidationError(
      "INVALID_PROPOSAL_APPROVAL",
      "Invalid proposal approval metadata",
    );
  }
  for (const [idx, info] of verifiedDigests.entries()) {
    const matched = proposalSelection.members.some(
      sel =>
        sel.changeSetId === changeSetId &&
        sel.memberIndex === idx &&
        sel.patchId === info.patchId &&
        sel.patchDigestSha512 === info.digest,
    );
    if (!matched) {
      throw new ChangeSetValidationError(
        "INVALID_PROPOSAL_APPROVAL",
        `Retained member '${info.patchId}' at index ${idx} not covered by ProposalSelection`,
      );
    }
  }
  const signingBytes = domainJcsPayload("ket-proposal-approve-v3:", payload);
  if (
    !verifyMlDsa87Signature(
      approverIdent.publicKeyB64,
      signingBytes,
      proposalApproval.signatureB64,
      ML_DSA_87_CONTEXT,
    )
  ) {
    throw new ChangeSetValidationError(
      "INVALID_PROPOSAL_APPROVAL",
      "ML-DSA-87 proposal approval signature verification failed",
    );
  }

  return {
    changeSetId,
    selectionDigestSha512,
    approvalSigningPayloadSha512: sha512Hex(signingBytes),
  };
}

/** Verify a signed `FormatActivationRecord` (`ket-format-activation-v1:`). */
export function verifyFormatActivationRecord(
  record: FormatActivationRecord,
  expectedRepo: RepositoryBinding,
  identities: Record<string, ChangeSetIdentity>,
): string {
  const payload = record.payload;
  if (payload.protocolVersion !== CHANGE_SET_PROTOCOL_VERSION) {
    throw new ChangeSetValidationError(
      "UNSUPPORTED_PROTOCOL_VERSION",
      "Unsupported FormatActivationRecord protocolVersion",
    );
  }
  if (payload.minWriteProtocolVersion < MIN_WRITE_PROTOCOL_VERSION_V2) {
    throw new ChangeSetValidationError(
      "PROTOCOL_DOWNGRADE_FORBIDDEN",
      "FormatActivationRecord minWriteProtocolVersion must be >= 2",
    );
  }
  if (payload.repositoryWorkspaceId !== expectedRepo.workspaceId) {
    throw new ChangeSetValidationError(
      "REPOSITORY_MISMATCH",
      "FormatActivationRecord repositoryWorkspaceId mismatch",
    );
  }
  const signer = identities[payload.authorizedBy];
  if (!signer) {
    throw new ChangeSetValidationError(
      "MISSING_OR_INVALID_SIGNATURE",
      "Unknown FormatActivationRecord signer",
    );
  }
  const sig = record.signature;
  if (
    sig.algorithm !== ML_DSA_87_ALGORITHM ||
    sig.mlDsaContext !== ML_DSA_87_CONTEXT ||
    sig.signerPublicKeySha512 !== signer.publicKeySha512
  ) {
    throw new ChangeSetValidationError(
      "MISSING_OR_INVALID_SIGNATURE",
      "Invalid FormatActivationRecord signature metadata",
    );
  }
  const signingBytes = domainJcsPayload("ket-format-activation-v1:", payload);
  if (!verifyMlDsa87Signature(signer.publicKeyB64, signingBytes, sig.signatureB64, ML_DSA_87_CONTEXT)) {
    throw new ChangeSetValidationError(
      "INVALID_AUTHOR_SIGNATURE",
      "ML-DSA-87 signature verification failed on FormatActivationRecord",
    );
  }
  return sha512Hex(signingBytes);
}

/** Enforce monotonic post-activation protocol downgrade protection (`spec-v1.md` §10.2). */
export function verifyDowngradeGuard(
  activationLogIndex: number,
  minWriteProtocolVersion: number,
  submittedEntryLogIndex: number,
  submittedEntryProtocolVersion: number,
): void {
  if (
    submittedEntryLogIndex >= activationLogIndex &&
    submittedEntryProtocolVersion < minWriteProtocolVersion
  ) {
    throw new ChangeSetValidationError(
      "PROTOCOL_DOWNGRADE_FORBIDDEN",
      `Entry at index ${submittedEntryLogIndex} uses protocol v${submittedEntryProtocolVersion} < v${minWriteProtocolVersion}`,
    );
  }
}

/** Order-sensitive causal excision partition (`M / T / C`) strictly along per-patch `Depends` edges. */
export function partitionExcisionNonCausal(
  patches: MemberPatchPayload[],
  compromisedActor: string,
): ExcisionPartition {
  const maliciousSet = new Set(
    patches.filter(p => p.author === compromisedActor).map(p => p.patchId),
  );
  const taintedNodes = new Set<string>();
  const taintedPatches = new Set<string>(maliciousSet);

  let changed = true;
  while (changed) {
    changed = false;
    for (const p of patches) {
      if (taintedPatches.has(p.patchId)) {
        for (const op of p.mutates) {
          const nid =
            (typeof op.nodeId === "string" ? op.nodeId : undefined) ??
            (isPlainObject(op.node) && typeof op.node.id === "string" ? op.node.id : undefined);
          if (nid && !taintedNodes.has(nid)) {
            taintedNodes.add(nid);
            changed = true;
          }
        }
        continue;
      }
      let depsHit =
        p.parents.some(par => taintedPatches.has(par)) ||
        p.readDeps.some(rd => taintedNodes.has(rd));
      if (!depsHit) {
        for (const op of p.mutates) {
          const nid =
            (typeof op.nodeId === "string" ? op.nodeId : undefined) ??
            (isPlainObject(op.node) && typeof op.node.id === "string" ? op.node.id : undefined);
          if (nid && taintedNodes.has(nid)) {
            depsHit = true;
            break;
          }
        }
      }
      if (depsHit) {
        taintedPatches.add(p.patchId);
        changed = true;
      }
    }
  }

  return {
    malicious: patches.filter(p => maliciousSet.has(p.patchId)).map(p => p.patchId),
    tainted: patches
      .filter(p => taintedPatches.has(p.patchId) && !maliciousSet.has(p.patchId))
      .map(p => p.patchId),
    clean: patches.filter(p => !taintedPatches.has(p.patchId)).map(p => p.patchId),
  };
}
