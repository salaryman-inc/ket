import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  CHANGE_SET_PROTOCOL,
  CHANGE_SET_PROTOCOL_VERSION,
  ChangeSetValidationError,
  ML_DSA_87_ALGORITHM,
  ML_DSA_87_CONTEXT,
  ML_DSA_87_PK_LEN,
  decodeCanonicalBase64,
  generateInclusionProof,
  isLowerHex,
  jcsEncode,
  parseCanonicalJson,
  partitionExcisionNonCausal,
  sha512Hex,
  verifyAtomicChangeSet,
  verifyDowngradeGuard,
  verifyFormatActivationRecord,
  verifyInclusionProof,
  verifyPartialRetentionChangeSet,
  verifyProposalApprovalV3,
} from "./dist/index.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const VECTORS_PATH = resolve(HERE, "../../docs/change-sets/vectors/v1/vectors.json");
const SCHEMA_PATH = resolve(HERE, "../../docs/change-sets/vectors/v1/schema.json");

const bundle = JSON.parse(readFileSync(VECTORS_PATH, "utf8"));
const schema = JSON.parse(readFileSync(SCHEMA_PATH, "utf8"));

test("ket-change-set-v1 bundle metadata, schema, and domain tag disjointness", () => {
  assert.equal(schema.$schema, "https://json-schema.org/draft/2020-12/schema");
  assert.equal(bundle.schemaVersion, 1);
  assert.equal(bundle.protocol, CHANGE_SET_PROTOCOL);
  assert.equal(bundle.protocolVersion, CHANGE_SET_PROTOCOL_VERSION);
  assert.equal(bundle.mlDsaAlgorithm, ML_DSA_87_ALGORITHM);
  assert.equal(bundle.mlDsaContext, ML_DSA_87_CONTEXT);
  assert.equal(bundle.hashAlgorithm, "SHA-512");

  const allTags = [...Object.values(bundle.domainTags), ...bundle.existingV1DomainTags];
  assert.equal(new Set(allTags).size, allTags.length, "Duplicate domain tag detected");
  for (const tag of allTags) {
    assert.ok(tag.endsWith(":") && tag.length > 1, `Invalid domain tag: ${tag}`);
  }
  for (const a of allTags) {
    for (const b of allTags) {
      if (a !== b) {
        assert.ok(!a.startsWith(b), `Domain tag prefix collision: '${a}' starts with '${b}'`);
      }
    }
  }
});

test("JCS-Ket-v1 enforces safe integer boundaries, duplicate-key rejection, and canonicality", () => {
  for (const sign of [-1, 1]) {
    const bound = sign * Number.MAX_SAFE_INTEGER;
    assert.deepEqual(parseCanonicalJson(`[${bound}]`), [bound]);
    assert.throws(
      () => parseCanonicalJson(`[${BigInt(bound) + BigInt(sign)}]`),
      err => err instanceof ChangeSetValidationError && err.code === "NON_CANONICAL_ENCODING",
    );
  }
  for (const invalid of [
    '{"a":1,"a":2}',
    '{"b":1,"a":2}',
    '{ "a": 1 }',
    "[1.5]",
    "[1e2]",
    "[-0]",
    "\ufeff{}",
  ]) {
    assert.throws(
      () => parseCanonicalJson(invalid),
      err => err instanceof ChangeSetValidationError && err.code === "NON_CANONICAL_ENCODING",
      `Expected NON_CANONICAL_ENCODING for ${invalid}`,
    );
  }
});

test("ML-DSA-87 vector identities decode canonically and match SHA-512 fingerprints", () => {
  for (const [actorId, ident] of Object.entries(bundle.identities)) {
    assert.equal(ident.actorId, actorId);
    assert.equal(ident.algorithm, ML_DSA_87_ALGORITHM);
    assert.equal(ident.mlDsaContext, ML_DSA_87_CONTEXT);
    assert.ok(isLowerHex(ident.testKeygenSeedHex, 64));
    assert.ok(isLowerHex(ident.testSigningRndHex, 64));
    const pkRaw = decodeCanonicalBase64(ident.publicKeyB64, ML_DSA_87_PK_LEN);
    assert.equal(sha512Hex(pkRaw), ident.publicKeySha512);
  }
  assert.equal(
    bundle.identities.alice.publicKeyB64,
    bundle.identities["alice-alias"].publicKeyB64,
  );
});

test("verifies all positive ket-change-set-v1 vectors with real ML-DSA-87 signatures", () => {
  assert.ok(bundle.positiveVectors.length >= 6);
  for (const vec of bundle.positiveVectors) {
    const expected = vec.expected;
    if (vec.mode === "atomic_landing" || vec.mode === "selective_revert") {
      const res = verifyAtomicChangeSet(
        vec.envelope,
        vec.members,
        vec.expectedRepository,
        bundle.identities,
      );
      assert.equal(res.changeSetId, expected.changeSetId, vec.id);
      assert.equal(res.membersRootSha512, expected.membersRootSha512, vec.id);
      assert.deepEqual(res.memberPatchDigestsSha512, expected.memberPatchDigestsSha512, vec.id);
      assert.deepEqual(res.memberLeafHashesSha512, expected.memberLeafHashesSha512, vec.id);
      assert.equal(res.canonicalHeaderSha512, expected.canonicalHeaderSha512, vec.id);
      assert.equal(res.authorSigningPayloadSha512, expected.authorSigningPayloadSha512, vec.id);

      assert.equal(expected.inclusionProofs.length, vec.members.length, vec.id);
      for (let i = 0; i < vec.members.length; i++) {
        const generated = generateInclusionProof(vec.members, i);
        assert.deepEqual(generated, expected.inclusionProofs[i], `${vec.id}[${i}]`);
        verifyInclusionProof(
          vec.members[i],
          generated,
          vec.envelope.header.memberCount,
          expected.membersRootSha512,
        );
      }

      const canonicalEnv = jcsEncode(vec.envelope).toString("utf8");
      assert.deepEqual(parseCanonicalJson(canonicalEnv), vec.envelope, `${vec.id} canonical round-trip`);
    } else if (vec.mode === "partial_retention") {
      const res = verifyPartialRetentionChangeSet(
        vec.envelope,
        vec.retainedMembers,
        vec.excisedLeafTombstones ?? [],
        vec.expectedRepository,
        bundle.identities,
      );
      assert.equal(res.changeSetId, expected.changeSetId, vec.id);
      assert.equal(res.membersRootSha512, expected.membersRootSha512, vec.id);
    } else if (vec.mode === "proposal_approval") {
      const res = verifyProposalApprovalV3(
        vec.envelope,
        vec.retainedMembers,
        vec.proposalSelection,
        vec.proposalApproval,
        vec.expectedRepository,
        bundle.identities,
      );
      assert.equal(res.changeSetId, expected.changeSetId, vec.id);
      assert.equal(res.selectionDigestSha512, expected.selectionDigestSha512, vec.id);
      assert.equal(
        res.approvalSigningPayloadSha512,
        expected.approvalSigningPayloadSha512,
        vec.id,
      );
    } else {
      assert.fail(`Unexpected positive vector mode: ${vec.mode}`);
    }
  }
});

test("verifies FormatActivationRecord vector with real ML-DSA-87 signature", () => {
  const vec = bundle.formatActivationVector;
  const signingPayloadSha512 = verifyFormatActivationRecord(
    { payload: vec.payload, signature: vec.signature },
    bundle.repository,
    bundle.identities,
  );
  assert.equal(signingPayloadSha512, vec.expectedSigningPayloadSha512);
});

test("rejects every negative ket-change-set-v1 vector with exact canonical error code", () => {
  assert.ok(bundle.negativeVectors.length >= 21);
  for (const vec of bundle.negativeVectors) {
    assert.throws(
      () => {
        if (vec.kind === "atomic_landing") {
          verifyAtomicChangeSet(
            vec.envelope,
            vec.members,
            vec.expectedRepository,
            bundle.identities,
          );
        } else if (vec.kind === "partial_retention") {
          verifyPartialRetentionChangeSet(
            vec.envelope,
            vec.retainedMembers,
            vec.excisedLeafTombstones ?? [],
            vec.expectedRepository,
            bundle.identities,
          );
        } else if (vec.kind === "downgrade_check") {
          verifyDowngradeGuard(
            vec.activationLogIndex,
            vec.minWriteProtocolVersion,
            vec.submittedEntryLogIndex,
            vec.submittedEntryProtocolVersion,
          );
        } else if (vec.kind === "canonical_json_check") {
          parseCanonicalJson(vec.rawJson);
        } else {
          assert.fail(`Unknown negative vector kind: ${vec.kind}`);
        }
      },
      err => {
        assert.ok(
          err instanceof ChangeSetValidationError,
          `${vec.id}: expected ChangeSetValidationError, got ${err}`,
        );
        assert.equal(
          err.code,
          vec.expectedErrorCode,
          `${vec.id}: expected ${vec.expectedErrorCode}, got ${err.code} (${err.message})`,
        );
        return true;
      },
      `Negative vector ${vec.id} unexpectedly passed`,
    );
  }
});

test("non-causality excision invariance matches Rust and Python across member reorderings", () => {
  const fixture = bundle.nonCausalityExcisionFixture;
  const src = bundle.positiveVectors.find(v => v.id === fixture.sourceVectorId);
  assert.ok(src, "missing source vector for nonCausalityExcisionFixture");

  const origPart = partitionExcisionNonCausal(
    [fixture.precedingMaliciousPatch, ...src.members],
    fixture.compromisedActor,
  );
  assert.deepEqual(origPart.malicious, fixture.expectedMalicious);
  assert.deepEqual(origPart.tainted, fixture.expectedTainted);
  assert.deepEqual(origPart.clean, fixture.expectedClean);

  // Reordering independent clean siblings [m2, m1, m0] yields identical M / T / C sets
  const reorderedPart = partitionExcisionNonCausal(
    [fixture.precedingMaliciousPatch, src.members[2], src.members[1], src.members[0]],
    fixture.compromisedActor,
  );
  assert.deepEqual(reorderedPart.malicious, fixture.expectedMalicious);
  assert.deepEqual(reorderedPart.tainted, fixture.expectedTainted);
  assert.deepEqual([...reorderedPart.clean].sort(), [...fixture.expectedClean].sort());
});

test("rejects subset widening, self/alias proposal approval, tampered activation, and post-activation v1 downgrades", () => {
  const propVec = bundle.positiveVectors.find(v => v.id === "proposal_subset_approval");
  assert.ok(propVec);

  // Widening a proposal selection (presenting an unselected sibling) fails closed
  const narrowedSelection = structuredClone(propVec.proposalSelection);
  narrowedSelection.members.pop();
  assert.throws(
    () =>
      verifyProposalApprovalV3(
        propVec.envelope,
        propVec.retainedMembers,
        narrowedSelection,
        propVec.proposalApproval,
        propVec.expectedRepository,
        bundle.identities,
      ),
    err => err instanceof ChangeSetValidationError && err.code === "INVALID_PROPOSAL_APPROVAL",
  );

  // Author self-approval and public-key alias approval fail closed
  const selfApproval = structuredClone(propVec.proposalApproval);
  selfApproval.payload.approverId = propVec.envelope.header.author;
  assert.throws(
    () =>
      verifyProposalApprovalV3(
        propVec.envelope,
        propVec.retainedMembers,
        propVec.proposalSelection,
        selfApproval,
        propVec.expectedRepository,
        bundle.identities,
      ),
    err => err instanceof ChangeSetValidationError && err.code === "SELF_COSIGN_FORBIDDEN",
  );

  const aliasApproval = structuredClone(propVec.proposalApproval);
  aliasApproval.payload.approverId = "alice-alias";
  aliasApproval.approverPublicKeySha512 = bundle.identities["alice-alias"].publicKeySha512;
  assert.throws(
    () =>
      verifyProposalApprovalV3(
        propVec.envelope,
        propVec.retainedMembers,
        propVec.proposalSelection,
        aliasApproval,
        propVec.expectedRepository,
        bundle.identities,
      ),
    err => err instanceof ChangeSetValidationError && err.code === "COSIGNER_KEY_ALIAS_FORBIDDEN",
  );

  // FormatActivationRecord rejects minWriteProtocolVersion < 2 and tampered payload
  const actVec = bundle.formatActivationVector;
  const badMinVer = {
    payload: { ...actVec.payload, minWriteProtocolVersion: 1 },
    signature: actVec.signature,
  };
  assert.throws(
    () => verifyFormatActivationRecord(badMinVer, bundle.repository, bundle.identities),
    err => err instanceof ChangeSetValidationError && err.code === "PROTOCOL_DOWNGRADE_FORBIDDEN",
  );
  const tamperedAct = {
    payload: { ...actVec.payload, activationLogIndex: actVec.payload.activationLogIndex + 1 },
    signature: actVec.signature,
  };
  assert.throws(
    () => verifyFormatActivationRecord(tamperedAct, bundle.repository, bundle.identities),
    err => err instanceof ChangeSetValidationError && err.code === "INVALID_AUTHOR_SIGNATURE",
  );

  // Downgrade guard allows pre-activation v1 and post-activation v2, rejects post-activation v1
  assert.doesNotThrow(() => verifyDowngradeGuard(10, 2, 9, 1));
  assert.doesNotThrow(() => verifyDowngradeGuard(10, 2, 10, 2));
  assert.throws(
    () => verifyDowngradeGuard(10, 2, 10, 1),
    err => err instanceof ChangeSetValidationError && err.code === "PROTOCOL_DOWNGRADE_FORBIDDEN",
  );
  assert.throws(
    () => verifyDowngradeGuard(10, 2, 42, 1),
    err => err instanceof ChangeSetValidationError && err.code === "PROTOCOL_DOWNGRADE_FORBIDDEN",
  );
});
