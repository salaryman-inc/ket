import KetSpec.Security

namespace KetSpec

-- ============================================================================
-- Issue #503 / Gate 6: Formal Specification of `ket-change-set-v1`
-- Models actual protocol semantics from `docs/change-sets/spec-v1.md` and
-- `crates/ket-crypto/src/change_set/` + `crates/ket-workspace/src/remote.rs`:
--   1. Membership & serialization-order non-causality (no implicit Depends)
--   2. Atomic landing (`atomic_all`) vs. explicit subset authorization
--   3. Surgical excision (`M / T / C`) preserving clean siblings & envelopes
--   4. Monotonic format activation (`minWriteProtocolVersion = 2`) & downgrade guard
-- ============================================================================

def changeSetProtocolVersion : Nat := 1
def proposalApprovalV3Version : Nat := 3
def minWriteProtocolVersionV2 : Nat := 2
def maxChangeSetMembers : Nat := 1024

inductive LandingMode where
  | atomicAll
  | other (name : String)
  deriving DecidableEq, Repr, BEq

inductive SubsetApplicationMode where
  | requiresExplicitAuthorization
  | other (name : String)
  deriving DecidableEq, Repr, BEq

inductive PersistentGroupingMode where
  | none
  | other (name : String)
  deriving DecidableEq, Repr, BEq

inductive OrderSemanticsMode where
  | serializationOnlyNonCausal
  | other (name : String)
  deriving DecidableEq, Repr, BEq

structure ApplicationConstraints where
  landingMode : LandingMode
  orderSemantics : OrderSemanticsMode
  persistentGrouping : PersistentGroupingMode
  prePublicationVerified : Bool
  requiresIndependentCosign : Bool
  subsetApplication : SubsetApplicationMode
  deriving DecidableEq, Repr, BEq

def ApplicationConstraints.atomicDefault (requiresCosign : Bool) : ApplicationConstraints :=
  {
    landingMode := .atomicAll
    orderSemantics := .serializationOnlyNonCausal
    persistentGrouping := .none
    prePublicationVerified := true
    requiresIndependentCosign := requiresCosign
    subsetApplication := .requiresExplicitAuthorization
  }

def ApplicationConstraints.isValid (c : ApplicationConstraints) (requirePrePub : Bool) : Bool :=
  (c.landingMode == .atomicAll) &&
  (c.orderSemantics == .serializationOnlyNonCausal) &&
  (c.persistentGrouping == .none) &&
  (c.subsetApplication == .requiresExplicitAuthorization) &&
  (!requirePrePub || c.prePublicationVerified)

structure ChangeSetHeader where
  protocolVersion : Nat
  repositoryWorkspaceId : String
  author : ActorID
  baseFrontier : String
  memberCount : Nat
  membersRoot : String
  applicationConstraints : ApplicationConstraints
  deriving DecidableEq, Repr, BEq

structure ChangeSetCosignature where
  cosignerId : ActorID
  cosignerPublicKey : String
  protocolVersion : Nat
  changeSetId : String
  membersRoot : String
  memberCount : Nat
  repositoryWorkspaceId : String
  baseFrontier : String
  signatureValid : Bool
  deriving DecidableEq, Repr, BEq

structure ChangeSetEnvelope where
  protocolVersion : Nat
  changeSetId : String
  header : ChangeSetHeader
  authorPublicKey : String
  authorSignatureValid : Bool
  cosignatures : List ChangeSetCosignature := []
  deriving DecidableEq, Repr, BEq

inductive ChangeSetErrorCode where
  | unsupportedProtocolVersion
  | emptyChangeSet
  | memberCountExceeded
  | atomicLandingIncomplete
  | crossAuthorMember
  | memberBaseFrontierMismatch
  | duplicatePatchId
  | nonTopologicalIntraParent
  | membersRootMismatch
  | invalidMerkleProof
  | changeSetIdMismatch
  | repositoryMismatch
  | constraintViolation
  | missingOrInvalidSignature
  | invalidAuthorSignature
  | selfCosignForbidden
  | cosignerKeyAliasForbidden
  | invalidCosignature
  | invalidProposalApproval
  | protocolDowngradeForbidden
  | subsetAuthorizationRequired
  | policyViolation
  deriving DecidableEq, Repr, BEq

def ChangeSetErrorCode.asCode : ChangeSetErrorCode → String
  | .unsupportedProtocolVersion => "UNSUPPORTED_PROTOCOL_VERSION"
  | .emptyChangeSet => "EMPTY_CHANGE_SET"
  | .memberCountExceeded => "MEMBER_COUNT_EXCEEDED"
  | .atomicLandingIncomplete => "ATOMIC_LANDING_INCOMPLETE"
  | .crossAuthorMember => "CROSS_AUTHOR_MEMBER"
  | .memberBaseFrontierMismatch => "MEMBER_BASE_FRONTIER_MISMATCH"
  | .duplicatePatchId => "DUPLICATE_PATCH_ID"
  | .nonTopologicalIntraParent => "NON_TOPOLOGICAL_INTRA_PARENT"
  | .membersRootMismatch => "MEMBERS_ROOT_MISMATCH"
  | .invalidMerkleProof => "INVALID_MERKLE_PROOF"
  | .changeSetIdMismatch => "CHANGE_SET_ID_MISMATCH"
  | .repositoryMismatch => "REPOSITORY_MISMATCH"
  | .constraintViolation => "CONSTRAINT_VIOLATION"
  | .missingOrInvalidSignature => "MISSING_OR_INVALID_SIGNATURE"
  | .invalidAuthorSignature => "INVALID_AUTHOR_SIGNATURE"
  | .selfCosignForbidden => "SELF_COSIGN_FORBIDDEN"
  | .cosignerKeyAliasForbidden => "COSIGNER_KEY_ALIAS_FORBIDDEN"
  | .invalidCosignature => "INVALID_COSIGNATURE"
  | .invalidProposalApproval => "INVALID_PROPOSAL_APPROVAL"
  | .protocolDowngradeForbidden => "PROTOCOL_DOWNGRADE_FORBIDDEN"
  | .subsetAuthorizationRequired => "SUBSET_AUTHORIZATION_REQUIRED"
  | .policyViolation => "POLICY_VIOLATION"

-- ============================================================================
-- Section 1: RFC 9162 Left-Balanced Merkle Tree & Inclusion Proof Soundness
-- ============================================================================

inductive MerkleSide where
  | left
  | right
  deriving DecidableEq, Repr

structure MerkleSibling (H : Type) where
  side : MerkleSide
  hash : H
  deriving DecidableEq, Repr, BEq

private def pow2Loop (n k fuel : Nat) : Nat :=
  match fuel with
  | 0 => k
  | fuel' + 1 => if 2 * k < n then pow2Loop n (2 * k) fuel' else k

def largestPowerOfTwoLessThan (n : Nat) : Nat :=
  pow2Loop n 1 n

private theorem pow2Loop_bounds (n : Nat) :
    ∀ fuel k, 1 ≤ k → k < n → 1 ≤ pow2Loop n k fuel ∧ pow2Loop n k fuel < n
  | 0, k, h1, hlt => ⟨h1, hlt⟩
  | fuel' + 1, k, h1, hlt => by
    unfold pow2Loop
    split
    · rename_i h2
      exact pow2Loop_bounds n fuel' (2 * k) (by omega) h2
    · exact ⟨h1, hlt⟩

theorem largestPowerOfTwoLessThan_bounds (n : Nat) (hn : 1 < n) :
    1 ≤ largestPowerOfTwoLessThan n ∧ largestPowerOfTwoLessThan n < n :=
  pow2Loop_bounds n n 1 (Nat.le_refl 1) hn

/-- RFC 9162 left-balanced Merkle tree root parameterized over any internal node combiner. -/
def merkleRoot {H : Type} (nodeHash : H → H → H) (defaultH : H) (leaves : List H) : H :=
  if h0 : leaves.length = 0 then
    defaultH
  else if h1 : leaves.length = 1 then
    leaves[0]'(by omega)
  else
    let k := largestPowerOfTwoLessThan leaves.length
    have hBounds : 1 ≤ k ∧ k < leaves.length :=
      largestPowerOfTwoLessThan_bounds leaves.length (by omega)
    have hLeftLt : (leaves.take k).length < leaves.length := by
      simp [List.length_take]
      omega
    have hRightLt : (leaves.drop k).length < leaves.length := by
      simp [List.length_drop]
      omega
    nodeHash
      (merkleRoot nodeHash defaultH (leaves.take k))
      (merkleRoot nodeHash defaultH (leaves.drop k))
termination_by leaves.length

/-- Deterministic RFC 9162 sibling side sequence for `index` in a tree of `memberCount` leaves.
    Matches `ket_crypto::change_set::expected_proof_sides`. -/
def expectedProofSides (index memberCount : Nat) : Option (List MerkleSide) :=
  if hZero : memberCount = 0 then
    none
  else if hOob : index ≥ memberCount then
    none
  else if hOne : memberCount = 1 then
    some []
  else
    let k := largestPowerOfTwoLessThan memberCount
    have hBounds : 1 ≤ k ∧ k < memberCount :=
      largestPowerOfTwoLessThan_bounds memberCount (by omega)
    if index < k then
      (expectedProofSides index k).map (· ++ [.right])
    else
      (expectedProofSides (index - k) (memberCount - k)).map (· ++ [.left])
termination_by memberCount
decreasing_by
  · exact hBounds.2
  · omega

/-- Generate RFC 9162 sibling steps for `index` in `leaves`. -/
def generateProofSteps {H : Type} (nodeHash : H → H → H) (defaultH : H)
    (leaves : List H) (index : Nat) : List (MerkleSibling H) :=
  if h0 : leaves.length = 0 then
    []
  else if h1 : leaves.length = 1 then
    []
  else
    let k := largestPowerOfTwoLessThan leaves.length
    have hBounds : 1 ≤ k ∧ k < leaves.length :=
      largestPowerOfTwoLessThan_bounds leaves.length (by omega)
    have hLeftLt : (leaves.take k).length < leaves.length := by
      simp [List.length_take]
      omega
    have hRightLt : (leaves.drop k).length < leaves.length := by
      simp [List.length_drop]
      omega
    if index < k then
      generateProofSteps nodeHash defaultH (leaves.take k) index ++
        [{ side := .right, hash := merkleRoot nodeHash defaultH (leaves.drop k) }]
    else
      generateProofSteps nodeHash defaultH (leaves.drop k) (index - k) ++
        [{ side := .left, hash := merkleRoot nodeHash defaultH (leaves.take k) }]
termination_by leaves.length

/-- Fold a leaf with its RFC 9162 sibling steps to reconstruct the Merkle root. -/
def foldProofSteps {H : Type} (nodeHash : H → H → H) (leaf : H)
    (siblings : List (MerkleSibling H)) : H :=
  siblings.foldl (fun acc step =>
    match step.side with
    | .right => nodeHash acc step.hash
    | .left => nodeHash step.hash acc) leaf

/-- Verify an RFC 9162 Merkle inclusion proof against `(memberCount, index, expectedRoot)`. -/
def verifyInclusionProof {H : Type} [BEq H] (nodeHash : H → H → H)
    (memberCount index : Nat) (leaf expectedRoot : H)
    (siblings : List (MerkleSibling H)) : Bool :=
  match expectedProofSides index memberCount with
  | none => false
  | some sides =>
    (siblings.map (·.side) == sides) &&
    (foldProofSteps nodeHash leaf siblings == expectedRoot)

private theorem foldProofSteps_append {H : Type} (nodeHash : H → H → H) (leaf : H)
    (s1 s2 : List (MerkleSibling H)) :
    foldProofSteps nodeHash leaf (s1 ++ s2) =
    foldProofSteps nodeHash (foldProofSteps nodeHash leaf s1) s2 := by
  simp [foldProofSteps, List.foldl_append]

private theorem generated_proof_sides_and_root_aux {H : Type}
    (nodeHash : H → H → H) (defaultH : H) :
    ∀ (m : Nat) (leaves : List H) (index : Nat)
      (_hLen : leaves.length = m) (hIdx : index < leaves.length),
      expectedProofSides index leaves.length =
        some ((generateProofSteps nodeHash defaultH leaves index).map (·.side)) ∧
      foldProofSteps nodeHash (leaves[index]'hIdx)
        (generateProofSteps nodeHash defaultH leaves index) =
        merkleRoot nodeHash defaultH leaves := by
  intro m
  induction m using Nat.strongRecOn with
  | ind m ih =>
    intro leaves index hLen hIdx
    match m with
    | 0 => omega
    | 1 =>
      have hIdx0 : index = 0 := by omega
      subst hIdx0
      constructor
      · rw [expectedProofSides, generateProofSteps]
        simp [hLen]
      · rw [generateProofSteps, merkleRoot]
        simp [foldProofSteps, hLen]
    | n + 2 =>
      let k := largestPowerOfTwoLessThan (n + 2)
      have hBounds : 1 ≤ k ∧ k < n + 2 := largestPowerOfTwoLessThan_bounds (n + 2) (by omega)
      have hNot0 : leaves.length ≠ 0 := by omega
      have hNot1 : leaves.length ≠ 1 := by omega
      have hNotOob : ¬ (index ≥ leaves.length) := by omega
      have hTakeLen : (leaves.take k).length = k := by
        simp [List.length_take, hLen]
        omega
      have hDropLen : (leaves.drop k).length = n + 2 - k := by
        simp [List.length_drop, hLen]
      have hKeq : largestPowerOfTwoLessThan leaves.length = k := by rw [hLen]
      have hSidesUnfold :
          expectedProofSides index leaves.length =
            if index < k then
              (expectedProofSides index k).map (· ++ [.right])
            else
              (expectedProofSides (index - k) (leaves.length - k)).map (· ++ [.left]) := by
        rw [expectedProofSides]
        simp [hNot0, hNot1, hNotOob, hKeq]
      have hGenUnfold :
          generateProofSteps nodeHash defaultH leaves index =
            if index < k then
              generateProofSteps nodeHash defaultH (leaves.take k) index ++
                [{ side := .right, hash := merkleRoot nodeHash defaultH (leaves.drop k) }]
            else
              generateProofSteps nodeHash defaultH (leaves.drop k) (index - k) ++
                [{ side := .left, hash := merkleRoot nodeHash defaultH (leaves.take k) }] := by
        rw [generateProofSteps]
        simp [hNot0, hNot1, hKeq]
      have hRootUnfold :
          merkleRoot nodeHash defaultH leaves =
            nodeHash
              (merkleRoot nodeHash defaultH (leaves.take k))
              (merkleRoot nodeHash defaultH (leaves.drop k)) := by
        rw [merkleRoot]
        simp [hNot0, hNot1, hKeq]
      by_cases hLt : index < k
      · have hIdxTake : index < (leaves.take k).length := by omega
        have ⟨hRecSides, hRecFold⟩ :=
          ih k hBounds.2 (leaves.take k) index hTakeLen hIdxTake
        constructor
        · rw [hSidesUnfold, hGenUnfold]
          simp only [hLt, ↓reduceIte, List.map_append, List.map_cons, List.map_nil]
          rw [hTakeLen] at hRecSides
          rw [hRecSides]
          rfl
        · rw [hGenUnfold, hRootUnfold]
          simp only [hLt, ↓reduceIte, foldProofSteps_append]
          have hElem : leaves[index]'hIdx = (leaves.take k)[index]'hIdxTake := by
            simp [List.getElem_take]
          rw [hElem, hRecFold]
          rfl
      · have hDropLt : n + 2 - k < n + 2 := by omega
        have hIdxDrop : index - k < (leaves.drop k).length := by omega
        have ⟨hRecSides, hRecFold⟩ :=
          ih (n + 2 - k) hDropLt (leaves.drop k) (index - k) hDropLen hIdxDrop
        constructor
        · rw [hSidesUnfold, hGenUnfold]
          simp only [hLt, ↓reduceIte, List.map_append, List.map_cons, List.map_nil, hLen]
          rw [hDropLen] at hRecSides
          rw [hRecSides]
          rfl
        · rw [hGenUnfold, hRootUnfold]
          simp only [hLt, ↓reduceIte, foldProofSteps_append]
          have hElem : leaves[index]'hIdx = (leaves.drop k)[index - k]'hIdxDrop := by
            have hAdd : k + (index - k) = index := by omega
            simp [List.getElem_drop, hAdd]
          rw [hElem, hRecFold]
          rfl

/-- Theorem 30 (RFC 9162 Inclusion Proof Completeness): Every proof generated for any member
    slot `index < leaves.length` matches `expectedProofSides` and folds to `merkleRoot`. -/
theorem generated_inclusion_proof_verifies {H : Type} [DecidableEq H]
    (nodeHash : H → H → H) (defaultH : H)
    (leaves : List H) (index : Nat) (hIdx : index < leaves.length) :
    verifyInclusionProof nodeHash leaves.length index (leaves[index]'hIdx)
      (merkleRoot nodeHash defaultH leaves)
      (generateProofSteps nodeHash defaultH leaves index) = true := by
  have ⟨hSides, hFold⟩ :=
    generated_proof_sides_and_root_aux nodeHash defaultH leaves.length leaves index rfl hIdx
  unfold verifyInclusionProof
  rw [hSides, hFold]
  simp

-- ============================================================================
-- Section 2: Atomic Landing (`atomic_all`) vs. Explicit Subset Authorization
-- ============================================================================

def hasDuplicatePatchIds (members : List SignedPatch) : Bool :=
  let ids := members.map (·.id)
  ids.eraseDups.length != ids.length

/-- Strict topological intra-set parent check (`spec-v1.md` §6.1 / `NON_TOPOLOGICAL_INTRA_PARENT`):
    if member `idx` explicitly lists sibling `m_j.id` in `parents`, then `j < idx` must hold. -/
def validateIntraSetParents (members : List SignedPatch) : Bool :=
  let indexed := members.zipIdx
  indexed.all (fun (m, idx) =>
    m.parents.all (fun par =>
      match indexed.find? (fun (sib, _) => sib.id == par) with
      | none => true
      | some (_, targetIdx) => targetIdx < idx))

def validateCosignature (env : ChangeSetEnvelope) (c : ChangeSetCosignature) :
    Except ChangeSetErrorCode Unit :=
  if c.cosignerId == env.header.author then
    .error .selfCosignForbidden
  else if c.cosignerPublicKey == env.authorPublicKey then
    .error .cosignerKeyAliasForbidden
  else if c.protocolVersion != changeSetProtocolVersion ||
      c.changeSetId != env.changeSetId ||
      c.membersRoot != env.header.membersRoot ||
      c.memberCount != env.header.memberCount ||
      c.repositoryWorkspaceId != env.header.repositoryWorkspaceId ||
      c.baseFrontier != env.header.baseFrontier ||
      !c.signatureValid then
    .error .invalidCosignature
  else
    .ok ()

def validateCosignatures (env : ChangeSetEnvelope) :
    List ChangeSetCosignature → Except ChangeSetErrorCode Unit
  | [] => .ok ()
  | c :: rest =>
    match validateCosignature env c with
    | .error e => .error e
    | .ok () => validateCosignatures env rest

def validateEnvelope
    (expectedRepo expectedChangeSetId : String)
    (requirePrePub : Bool)
    (env : ChangeSetEnvelope) : Except ChangeSetErrorCode Unit :=
  if env.protocolVersion != changeSetProtocolVersion ||
      env.header.protocolVersion != changeSetProtocolVersion then
    .error .unsupportedProtocolVersion
  else if env.header.memberCount == 0 then
    .error .emptyChangeSet
  else if env.header.memberCount > maxChangeSetMembers then
    .error .memberCountExceeded
  else if env.header.repositoryWorkspaceId != expectedRepo then
    .error .repositoryMismatch
  else if !env.header.applicationConstraints.isValid requirePrePub then
    .error .constraintViolation
  else if env.changeSetId != expectedChangeSetId then
    .error .changeSetIdMismatch
  else if !env.authorSignatureValid then
    .error .invalidAuthorSignature
  else if env.header.applicationConstraints.requiresIndependentCosign &&
      env.cosignatures.isEmpty then
    .error .missingOrInvalidSignature
  else
    validateCosignatures env env.cosignatures

/--
  Initial atomic landing admission (`spec-v1.md` §5, §6, §8.1; `verify_atomic_change_set_crypto`):
  Enforces complete member count (`members.length == header.memberCount`), single-author
  consistency, unique patch IDs, co-sign constraint alignment, strict topological intra-set
  parents, and Merkle root agreement.
-/
def admitAtomicLanding
    (expectedRepo expectedChangeSetId : String)
    (requirePrePub : Bool)
    (env : ChangeSetEnvelope)
    (members : List SignedPatch)
    (computedRoot : String) : Except ChangeSetErrorCode (List SignedPatch) :=
  match validateEnvelope expectedRepo expectedChangeSetId requirePrePub env with
  | .error e => .error e
  | .ok () =>
    if members.length != env.header.memberCount then
      .error .atomicLandingIncomplete
    else if members.any (fun m => m.principal.actorId != env.header.author) then
      .error .crossAuthorMember
    else if hasDuplicatePatchIds members then
      .error .duplicatePatchId
    else if members.any (fun m => m.coSigned) &&
        !env.header.applicationConstraints.requiresIndependentCosign then
      .error .constraintViolation
    else if !validateIntraSetParents members then
      .error .nonTopologicalIntraParent
    else if computedRoot != env.header.membersRoot then
      .error .membersRootMismatch
    else
      .ok members

structure ProposalSelectionMember where
  changeSetId : String
  memberIndex : Nat
  patchId : PatchID
  deriving DecidableEq, Repr

structure ProposalApprovalRecord where
  protocolVersion : Nat
  repositoryWorkspaceId : String
  slug : String
  revision : Nat
  targetTrack : String
  baseFrontier : String
  approverId : ActorID
  approverPublicKey : String
  signatureValid : Bool
  selectedMembers : List ProposalSelectionMember
  deriving DecidableEq, Repr, BEq

structure ExcisionAuthRecord where
  excisedActor : ActorID
  excisedActorPublicKey : String
  authorizedBy : ActorID
  authorizerPublicKey : String
  canExciseActors : Bool
  signatureValid : Bool
  tombstoneIndices : List Nat
  reconstructedRoot : String
  deriving DecidableEq, Repr, BEq

inductive SubsetAuthorization where
  /-- No separate authorization record: change-set membership alone. -/
  | none
  /-- Independent reviewer signed `ket-proposal-approve-v3:` binding exact selection. -/
  | proposalApproval
      (expectedSlug targetTrack baseFrontier : String)
      (expectedRevision : Nat)
      (approval : ProposalApprovalRecord)
  /-- Independent operator signed `ExcisionSyncRecord` with leaf-hash tombstones. -/
  | excisionRetention (record : ExcisionAuthRecord)
  deriving DecidableEq, Repr, BEq

structure RetainedMemberEntry where
  index : Nat
  patch : SignedPatch
  proofValid : Bool
  deriving DecidableEq, Repr, BEq

def slotsCoverExactRange (memberCount : Nat) (retainedIdx tombstoneIdx : List Nat) : Bool :=
  let allIdx := retainedIdx ++ tombstoneIdx
  (retainedIdx.all (fun i => !tombstoneIdx.contains i)) &&
  (allIdx.eraseDups.length == allIdx.length) &&
  (allIdx.length == memberCount) &&
  (allIdx.all (fun i => i < memberCount))

def admitSubsetAuthorization
    (expectedRepo : String)
    (env : ChangeSetEnvelope)
    (retained : List RetainedMemberEntry)
    (auth : SubsetAuthorization) : Except ChangeSetErrorCode (List SignedPatch) :=
  let indices := retained.map (·.index)
  match auth with
  | .none =>
    .error .subsetAuthorizationRequired
  | .proposalApproval expectedSlug targetTrack baseFrontier expectedRevision appr =>
    if appr.protocolVersion != proposalApprovalV3Version then
      .error .unsupportedProtocolVersion
    else if appr.repositoryWorkspaceId != expectedRepo then
      .error .repositoryMismatch
    else if appr.slug != expectedSlug ||
        appr.revision != expectedRevision ||
        appr.targetTrack != targetTrack ||
        appr.baseFrontier != baseFrontier then
      .error .invalidProposalApproval
    else if appr.approverId == env.header.author then
      .error .selfCosignForbidden
    else if appr.approverPublicKey == env.authorPublicKey then
      .error .cosignerKeyAliasForbidden
    else if !appr.signatureValid then
      .error .invalidProposalApproval
    else if !(retained.all (fun r =>
      appr.selectedMembers.contains {
        changeSetId := env.changeSetId
        memberIndex := r.index
        patchId := r.patch.id
      })) then
      .error .invalidProposalApproval
    else
      .ok (retained.map (·.patch))
  | .excisionRetention rec =>
    if rec.authorizedBy == rec.excisedActor then
      .error .selfCosignForbidden
    else if rec.authorizerPublicKey == rec.excisedActorPublicKey then
      .error .cosignerKeyAliasForbidden
    else if !rec.canExciseActors then
      .error .policyViolation
    else if !rec.signatureValid then
      .error .invalidAuthorSignature
    else if !slotsCoverExactRange env.header.memberCount indices rec.tombstoneIndices then
      .error .invalidMerkleProof
    else if rec.reconstructedRoot != env.header.membersRoot then
      .error .membersRootMismatch
    else
      .ok (retained.map (·.patch))

/--
  Partial / subset application admission (`spec-v1.md` §6, §7.2, §8.1; `verify_partial_change_set`):
  Verifies the unmodified envelope and per-member inclusion proofs, then REQUIRES an explicit
  independent authorization record (`proposalApproval` or `excisionRetention`). Change-set
  membership alone (`SubsetAuthorization.none`) is ALWAYS rejected fail-closed.
-/
def admitSubsetApplication
    (expectedRepo expectedChangeSetId : String)
    (env : ChangeSetEnvelope)
    (retained : List RetainedMemberEntry)
    (auth : SubsetAuthorization) : Except ChangeSetErrorCode (List SignedPatch) :=
  match validateEnvelope expectedRepo expectedChangeSetId true env with
  | .error e => .error e
  | .ok () =>
    let indices := retained.map (·.index)
    if retained.isEmpty then
      .error .emptyChangeSet
    else if indices.eraseDups.length != indices.length then
      .error .invalidMerkleProof
    else if retained.any (fun r => r.index ≥ env.header.memberCount || !r.proofValid) then
      .error .invalidMerkleProof
    else if retained.any (fun r => r.patch.principal.actorId != env.header.author) then
      .error .crossAuthorMember
    else if hasDuplicatePatchIds (retained.map (·.patch)) then
      .error .duplicatePatchId
    else
      admitSubsetAuthorization expectedRepo env retained auth

/-- Theorem 31 (Invariant 2a — Atomic Landing Rejects Partial Member Lists):
    Under `atomic_all`, presenting any member list whose length differs from
    `header.memberCount` (including any strict subset `members.length < header.memberCount`)
    is NEVER admitted. -/
theorem atomic_landing_rejects_partial_members
    (expectedRepo expectedChangeSetId : String)
    (requirePrePub : Bool)
    (env : ChangeSetEnvelope)
    (members : List SignedPatch)
    (computedRoot : String)
    (hPartial : members.length ≠ env.header.memberCount)
    (out : List SignedPatch) :
    admitAtomicLanding expectedRepo expectedChangeSetId requirePrePub env members computedRoot ≠
      .ok out := by
  unfold admitAtomicLanding
  cases hEnv : validateEnvelope expectedRepo expectedChangeSetId requirePrePub env with
  | error e => simp
  | ok u =>
    have hNe : (members.length != env.header.memberCount) = true := by
      simp [bne, beq_false_of_ne hPartial]
    simp [hNe]

/-- When the envelope itself is valid, a partial member list fails specifically with
    `atomicLandingIncomplete`. -/
theorem atomic_landing_partial_exact_error
    (expectedRepo expectedChangeSetId : String)
    (requirePrePub : Bool)
    (env : ChangeSetEnvelope)
    (members : List SignedPatch)
    (computedRoot : String)
    (hEnv : validateEnvelope expectedRepo expectedChangeSetId requirePrePub env = .ok ())
    (hPartial : members.length ≠ env.header.memberCount) :
    admitAtomicLanding expectedRepo expectedChangeSetId requirePrePub env members computedRoot =
      .error .atomicLandingIncomplete := by
  unfold admitAtomicLanding
  have hNe : (members.length != env.header.memberCount) = true := by
    simp [bne, beq_false_of_ne hPartial]
  simp [hEnv, hNe]

/-- Empty change sets (`memberCount = 0` or empty `members`) are always rejected. -/
theorem atomic_landing_rejects_empty
    (expectedRepo expectedChangeSetId : String)
    (requirePrePub : Bool)
    (env : ChangeSetEnvelope)
    (members : List SignedPatch)
    (computedRoot : String)
    (hEmpty : env.header.memberCount = 0 ∨ members = [])
    (out : List SignedPatch) :
    admitAtomicLanding expectedRepo expectedChangeSetId requirePrePub env members computedRoot ≠
      .ok out := by
  rcases hEmpty with hZero | hNil
  · unfold admitAtomicLanding validateEnvelope
    by_cases hVer : (env.protocolVersion != changeSetProtocolVersion ||
        env.header.protocolVersion != changeSetProtocolVersion) = true
    · simp [hVer]
    · have hVerF : (env.protocolVersion != changeSetProtocolVersion ||
          env.header.protocolVersion != changeSetProtocolVersion) = false :=
        Bool.eq_false_iff.mpr hVer
      simp [hVerF, hZero]
  · subst hNil
    by_cases hZero : env.header.memberCount = 0
    · unfold admitAtomicLanding validateEnvelope
      by_cases hVer : (env.protocolVersion != changeSetProtocolVersion ||
          env.header.protocolVersion != changeSetProtocolVersion) = true
      · simp [hVer]
      · have hVerF : (env.protocolVersion != changeSetProtocolVersion ||
            env.header.protocolVersion != changeSetProtocolVersion) = false :=
          Bool.eq_false_iff.mpr hVer
        simp [hVerF, hZero]
    · exact atomic_landing_rejects_partial_members expectedRepo expectedChangeSetId
        requirePrePub env [] computedRoot (by simpa using fun h => hZero h.symm) out

/-- Cross-author batching is always rejected by atomic landing. -/
theorem atomic_landing_rejects_cross_author
    (expectedRepo expectedChangeSetId : String)
    (requirePrePub : Bool)
    (env : ChangeSetEnvelope)
    (members : List SignedPatch)
    (computedRoot : String)
    (m : SignedPatch) (hm : m ∈ members)
    (hCross : m.principal.actorId ≠ env.header.author)
    (out : List SignedPatch) :
    admitAtomicLanding expectedRepo expectedChangeSetId requirePrePub env members computedRoot ≠
      .ok out := by
  unfold admitAtomicLanding
  cases hEnv : validateEnvelope expectedRepo expectedChangeSetId requirePrePub env with
  | error e => simp
  | ok u =>
    have hAny : members.any (fun p => p.principal.actorId != env.header.author) = true := by
      rw [List.any_eq_true]
      exact ⟨m, hm, by simp [bne, beq_false_of_ne hCross]⟩
    cases hLen : (members.length != env.header.memberCount) <;> simp [hAny]

/-- Non-topological intra-set parents (`j ≥ i`) are always rejected. -/
theorem atomic_landing_rejects_non_topological_intra_parent
    (expectedRepo expectedChangeSetId : String)
    (requirePrePub : Bool)
    (env : ChangeSetEnvelope)
    (members : List SignedPatch)
    (computedRoot : String)
    (hBadOrder : validateIntraSetParents members = false)
    (out : List SignedPatch) :
    admitAtomicLanding expectedRepo expectedChangeSetId requirePrePub env members computedRoot ≠
      .ok out := by
  unfold admitAtomicLanding
  cases hEnv : validateEnvelope expectedRepo expectedChangeSetId requirePrePub env with
  | error e => simp
  | ok u =>
    simp only [hBadOrder, Bool.not_false, ↓reduceIte]
    split <;> try simp
    split <;> try simp
    split <;> try simp
    split <;> simp

/-- Self-cosigning and key-alias co-signing are always rejected by envelope validation. -/
private theorem validateCosignatures_mem_error (env : ChangeSetEnvelope)
    (cs : List ChangeSetCosignature) (c : ChangeSetCosignature)
    (hc : c ∈ cs) (hErr : ∃ e, validateCosignature env c = .error e) :
    validateCosignatures env cs ≠ .ok () := by
  induction cs with
  | nil => cases hc
  | cons hd tl ih =>
    unfold validateCosignatures
    cases hc with
    | head =>
      rcases hErr with ⟨e, he⟩
      simp [he]
    | tail _ htl =>
      cases hHd : validateCosignature env hd with
      | error e => simp
      | ok u => exact ih htl

theorem envelope_rejects_self_or_alias_cosign
    (expectedRepo expectedChangeSetId : String) (requirePrePub : Bool)
    (env : ChangeSetEnvelope) (c : ChangeSetCosignature) (hc : c ∈ env.cosignatures)
    (hBad : c.cosignerId = env.header.author ∨ c.cosignerPublicKey = env.authorPublicKey) :
    validateEnvelope expectedRepo expectedChangeSetId requirePrePub env ≠ .ok () := by
  have hCosigErr : ∃ e, validateCosignature env c = .error e := by
    unfold validateCosignature
    rcases hBad with hSelf | hAlias
    · exact ⟨.selfCosignForbidden, by simp [hSelf]⟩
    · by_cases hSelf : (c.cosignerId == env.header.author) = true
      · exact ⟨.selfCosignForbidden, by simp [hSelf]⟩
      · have hSelfF : (c.cosignerId == env.header.author) = false := Bool.eq_false_iff.mpr hSelf
        exact ⟨.cosignerKeyAliasForbidden, by simp [hSelfF, hAlias]⟩
  have hListErr := validateCosignatures_mem_error env env.cosignatures c hc hCosigErr
  unfold validateEnvelope
  repeat (first | split | exact hListErr | simp)

private theorem admitSubsetApplication_ok_imp_auth
    (expectedRepo expectedChangeSetId : String)
    (env : ChangeSetEnvelope)
    (retained : List RetainedMemberEntry)
    (auth : SubsetAuthorization)
    (out : List SignedPatch)
    (hOk : admitSubsetApplication expectedRepo expectedChangeSetId env retained auth = .ok out) :
    admitSubsetAuthorization expectedRepo env retained auth = .ok out := by
  unfold admitSubsetApplication at hOk
  cases hEnv : validateEnvelope expectedRepo expectedChangeSetId true env with
  | error e => simp [hEnv] at hOk
  | ok u =>
    cases u
    rw [hEnv] at hOk
    dsimp only at hOk
    split at hOk; · cases hOk
    split at hOk; · cases hOk
    split at hOk; · cases hOk
    split at hOk; · cases hOk
    split at hOk; · cases hOk
    exact hOk

/-- Theorem 32 (Invariant 2b — Membership Alone Never Authorizes Subset Application):
    Even with a cryptographically valid envelope and valid Merkle inclusion proofs,
    presenting a subset with `SubsetAuthorization.none` is NEVER admitted. -/
theorem membership_alone_never_authorizes_subset
    (expectedRepo expectedChangeSetId : String)
    (env : ChangeSetEnvelope)
    (retained : List RetainedMemberEntry)
    (out : List SignedPatch) :
    admitSubsetApplication expectedRepo expectedChangeSetId env retained .none ≠ .ok out := by
  intro hOk
  have hAuth := admitSubsetApplication_ok_imp_auth expectedRepo expectedChangeSetId env retained .none out hOk
  simp [admitSubsetAuthorization] at hAuth

/-- Theorem 33 (Explicit Proposal Subset Authorization Binding):
    Admitting a subset via `proposalApproval` guarantees an independent signed approval
    (`approverId ≠ author`, distinct public key, valid signature) explicitly naming every
    retained `(changeSetId, index, patchId)` member (no widening to unselected siblings). -/
theorem proposal_subset_requires_explicit_independent_authorization
    (expectedRepo expectedChangeSetId expectedSlug targetTrack baseFrontier : String)
    (expectedRevision : Nat)
    (env : ChangeSetEnvelope)
    (retained : List RetainedMemberEntry)
    (appr : ProposalApprovalRecord)
    (out : List SignedPatch)
    (hOk : admitSubsetApplication expectedRepo expectedChangeSetId env retained
      (.proposalApproval expectedSlug targetTrack baseFrontier expectedRevision appr) = .ok out) :
    appr.protocolVersion = proposalApprovalV3Version ∧
    appr.repositoryWorkspaceId = expectedRepo ∧
    appr.approverId ≠ env.header.author ∧
    appr.approverPublicKey ≠ env.authorPublicKey ∧
    appr.signatureValid = true ∧
    (∀ r ∈ retained,
      { changeSetId := env.changeSetId, memberIndex := r.index, patchId := r.patch.id :
          ProposalSelectionMember } ∈ appr.selectedMembers) := by
  have hAuth := admitSubsetApplication_ok_imp_auth expectedRepo expectedChangeSetId env retained _ out hOk
  unfold admitSubsetAuthorization at hAuth
  dsimp only at hAuth
  split at hAuth; · cases hAuth
  rename_i hVer
  split at hAuth; · cases hAuth
  rename_i hRepo
  split at hAuth; · cases hAuth
  split at hAuth; · cases hAuth
  rename_i hSelf
  split at hAuth; · cases hAuth
  rename_i hAlias
  split at hAuth; · cases hAuth
  rename_i hSig
  split at hAuth; · cases hAuth
  rename_i hSel
  have hVerEq : appr.protocolVersion = proposalApprovalV3Version := by
    simpa [bne] using hVer
  have hRepoEq : appr.repositoryWorkspaceId = expectedRepo := by
    simpa [bne] using hRepo
  have hSelfNe : appr.approverId ≠ env.header.author := by
    intro hEq; exact hSelf (by simp [hEq])
  have hAliasNe : appr.approverPublicKey ≠ env.authorPublicKey := by
    intro hEq; exact hAlias (by simp [hEq])
  have hSigTrue : appr.signatureValid = true := by
    cases hs : appr.signatureValid
    · exfalso; exact hSig (by simp [hs])
    · rfl
  have hAllSel :
      (retained.all (fun r =>
        appr.selectedMembers.contains {
          changeSetId := env.changeSetId
          memberIndex := r.index
          patchId := r.patch.id
        })) = true := by
    cases h : retained.all (fun r =>
      appr.selectedMembers.contains {
        changeSetId := env.changeSetId
        memberIndex := r.index
        patchId := r.patch.id
      })
    · exfalso; exact hSel (by rw [h]; rfl)
    · rfl
  refine ⟨hVerEq, hRepoEq, hSelfNe, hAliasNe, hSigTrue, ?_⟩
  intro r hr
  have hMem := (List.all_eq_true.mp hAllSel) r hr
  exact List.mem_of_elem_eq_true hMem

/-- Theorem 34 (Explicit Excision Retention Authorization Binding):
    Admitting a post-excision surviving subset requires an independent authorized operator
    with `canExciseActors = true`, valid signature, exact slot coverage, and matching Merkle root. -/
theorem excision_subset_requires_independent_authorization
    (expectedRepo expectedChangeSetId : String)
    (env : ChangeSetEnvelope)
    (retained : List RetainedMemberEntry)
    (rec : ExcisionAuthRecord)
    (out : List SignedPatch)
    (hOk : admitSubsetApplication expectedRepo expectedChangeSetId env retained
      (.excisionRetention rec) = .ok out) :
    rec.authorizedBy ≠ rec.excisedActor ∧
    rec.authorizerPublicKey ≠ rec.excisedActorPublicKey ∧
    rec.canExciseActors = true ∧
    rec.signatureValid = true ∧
    rec.reconstructedRoot = env.header.membersRoot := by
  have hAuth := admitSubsetApplication_ok_imp_auth expectedRepo expectedChangeSetId env retained _ out hOk
  unfold admitSubsetAuthorization at hAuth
  dsimp only at hAuth
  split at hAuth; · cases hAuth
  rename_i hSelf
  split at hAuth; · cases hAuth
  rename_i hAlias
  split at hAuth; · cases hAuth
  rename_i hCap
  split at hAuth; · cases hAuth
  rename_i hSig
  split at hAuth; · cases hAuth
  split at hAuth; · cases hAuth
  rename_i hRoot
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro hEq; exact hSelf (by simp [hEq])
  · intro hEq; exact hAlias (by simp [hEq])
  · cases hc : rec.canExciseActors
    · exfalso; exact hCap (by simp [hc])
    · rfl
  · cases hs : rec.signatureValid
    · exfalso; exact hSig (by simp [hs])
    · rfl
  · simpa [bne] using hRoot

-- ============================================================================
-- Section 3: Mixed Audit Log, Membership/Serialization Non-Causality, &
--            Surgical Excision (`M / T / C` + Unmodified Envelopes)
-- ============================================================================

inductive MixedAuditEntry where
  | v1 (index : Nat) (patch : SignedPatch)
  | v2 (index : Nat) (envelope : ChangeSetEnvelope) (members : List SignedPatch)
  deriving DecidableEq, Repr, BEq

def MixedAuditEntry.logIndex : MixedAuditEntry → Nat
  | .v1 idx _ => idx
  | .v2 idx _ _ => idx

def MixedAuditEntry.protocolVersion : MixedAuditEntry → Nat
  | .v1 _ _ => 1
  | .v2 _ _ _ => 2

def MixedAuditEntry.patches : MixedAuditEntry → List SignedPatch
  | .v1 _ p => [p]
  | .v2 _ _ ms => ms

def flattenMixedAuditLog (entries : List MixedAuditEntry) : List SignedPatch :=
  entries.flatMap MixedAuditEntry.patches

def extractV2Envelopes (entries : List MixedAuditEntry) : List ChangeSetEnvelope :=
  entries.filterMap (fun e =>
    match e with
    | .v1 _ _ => none
    | .v2 _ env _ => some env)

/-- Selected-patch causal taint closure (`ket_crypto::partition_selected`, `#393`):
    propagates strictly along causal `Depends` edges starting from explicit `seedIds`. -/
def taintClosureSelected (log : List SignedPatch) (seedIds : List PatchID) : List PatchID :=
  let seeds := (log.filter (fun p => seedIds.contains p.id)).map (·.id)
  iterateTaint log log.length seeds

def partitionSelected (log : List SignedPatch) (seedIds : List PatchID) : ExcisionPartition :=
  let closure := taintClosureSelected log seedIds
  {
    malicious := log.filter (fun p => seedIds.contains p.id)
    tainted := log.filter (fun p => !seedIds.contains p.id && closure.contains p.id)
    clean := log.filter (fun p => !seedIds.contains p.id && !closure.contains p.id)
  }

/-- Surviving view of a v2 change set after surgical excision: retains the exact unmodified
    original `ChangeSetEnvelope` alongside clean surviving member slots and excised tombstones. -/
structure SurvivingChangeSetView where
  logIndex : Nat
  envelope : ChangeSetEnvelope
  survivingMembers : List (Nat × SignedPatch)
  excisedTombstones : List (Nat × PatchID)
  deriving DecidableEq, Repr, BEq

structure MixedExcisionResult where
  partition : ExcisionPartition
  preservedAuditEntries : List MixedAuditEntry
  survivingViews : List SurvivingChangeSetView
  deriving DecidableEq, Repr, BEq

def buildSurvivingView (closure : List PatchID) (idx : Nat)
    (env : ChangeSetEnvelope) (members : List SignedPatch) : SurvivingChangeSetView :=
  let indexed := members.zipIdx
  {
    logIndex := idx
    envelope := env
    survivingMembers := indexed.filterMap (fun (p, slot) =>
      if !closure.contains p.id then some (slot, p) else none)
    excisedTombstones := indexed.filterMap (fun (p, slot) =>
      if closure.contains p.id then some (slot, p.id) else none)
  }

def buildSurvivingViews (closure : List PatchID)
    (entries : List MixedAuditEntry) : List SurvivingChangeSetView :=
  entries.filterMap (fun e =>
    match e with
    | .v1 _ _ => none
    | .v2 idx env ms => some (buildSurvivingView closure idx env ms))

def exciseActorFromMixedLog (entries : List MixedAuditEntry)
    (badActor : ActorID) : MixedExcisionResult :=
  let flat := flattenMixedAuditLog entries
  let closure := taintClosure flat badActor
  {
    partition := partitionForExcision flat badActor
    preservedAuditEntries := entries
    survivingViews := buildSurvivingViews closure entries
  }

def exciseSelectedFromMixedLog (entries : List MixedAuditEntry)
    (seedIds : List PatchID) : MixedExcisionResult :=
  let flat := flattenMixedAuditLog entries
  let closure := taintClosureSelected flat seedIds
  {
    partition := partitionSelected flat seedIds
    preservedAuditEntries := entries
    survivingViews := buildSurvivingViews closure entries
  }

private theorem mem_taintStep_of_mem' (log : List SignedPatch) (acc : List PatchID) (x : PatchID)
    (hx : x ∈ acc) : x ∈ taintStep log acc := by
  unfold taintStep
  exact List.mem_append_left _ hx

private theorem mem_iterateTaint_of_mem' (log : List SignedPatch) :
    ∀ n acc x, x ∈ acc → x ∈ iterateTaint log n acc
  | 0, _, _, hx => hx
  | n + 1, acc, x, hx =>
    mem_iterateTaint_of_mem' log n (taintStep log acc) x (mem_taintStep_of_mem' log acc x hx)

private theorem taintStep_monotone (log : List SignedPatch) (acc1 acc2 : List PatchID)
    (hSub : ∀ x, x ∈ acc1 → x ∈ acc2) (idx : Nat) (p : SignedPatch)
    (hDep : patchDependsOnTaintAt log acc1 idx p = true) :
    patchDependsOnTaintAt log acc2 idx p = true := by
  unfold patchDependsOnTaintAt at hDep ⊢
  simp only [Bool.or_eq_true, List.any_eq_true, List.contains_eq_mem, decide_eq_true_eq] at hDep ⊢
  rcases hDep with (⟨pid, hPar, hIn⟩ | ⟨sid, hSup, hIn⟩) | ⟨nid, hRef, hPrior⟩
  · exact Or.inl (Or.inl ⟨pid, hPar, hSub pid hIn⟩)
  · exact Or.inl (Or.inr ⟨sid, hSup, hSub sid hIn⟩)
  · right
    refine ⟨nid, hRef, ?_⟩
    unfold priorTaintedNodes at hPrior ⊢
    rw [List.mem_flatMap] at hPrior ⊢
    rcases hPrior with ⟨q, hqFilt, hqW⟩
    rw [List.mem_filter] at hqFilt
    refine ⟨q, List.mem_filter.mpr ⟨hqFilt.1, ?_⟩, hqW⟩
    have hqMem : q.id ∈ acc1 := List.mem_of_elem_eq_true hqFilt.2
    exact List.elem_eq_true_of_mem (hSub q.id hqMem)

/-- Pairwise distinct patch IDs across a flattened log (enforced at admission). -/
def UniquePatchIds (log : List SignedPatch) : Prop :=
  ∀ p1 p2 i1 i2, (p1, i1) ∈ log.zipIdx → (p2, i2) ∈ log.zipIdx → p1.id = p2.id → p1 = p2 ∧ i1 = i2

private theorem mem_zipIdx_of_mem_aux {α : Type} :
    ∀ (xs : List α) (n : Nat) (x : α), x ∈ xs → ∃ i, (x, i) ∈ xs.zipIdx n
  | [], _, _, h => by cases h
  | hd :: tl, n, x, h => by
    cases h with
    | head => exact ⟨n, by simp [List.zipIdx]⟩
    | tail _ htl =>
      rcases mem_zipIdx_of_mem_aux tl (n + 1) x htl with ⟨i, hi⟩
      exact ⟨i, by simp [List.zipIdx, hi]⟩

private theorem mem_zipIdx_of_mem {α : Type} (xs : List α) (x : α) (hx : x ∈ xs) :
    ∃ i, (x, i) ∈ xs.zipIdx :=
  mem_zipIdx_of_mem_aux xs 0 x hx

private theorem mem_of_mem_zipIdx_fst' {α : Type} :
    ∀ (xs : List α) (n : Nat) (x : α) (i : Nat), (x, i) ∈ xs.zipIdx n → x ∈ xs
  | [], _, _, _, h => by cases h
  | hd :: tl, n, x, i, h => by
    simp only [List.zipIdx] at h
    cases h with
    | head => exact List.mem_cons_self
    | tail _ htl => exact List.mem_cons_of_mem hd (mem_of_mem_zipIdx_fst' tl (n + 1) x i htl)

private theorem not_mem_iterateTaint_of_no_dep
    (log : List SignedPatch) (hUniq : UniquePatchIds log)
    (finalClosure : List PatchID)
    (p : SignedPatch) (idx : Nat) (hIn : (p, idx) ∈ log.zipIdx)
    (hNoDep : patchDependsOnTaintAt log finalClosure idx p = false) :
    ∀ n acc,
      (∀ x, x ∈ iterateTaint log n acc → x ∈ finalClosure) →
      p.id ∉ acc →
      p.id ∉ iterateTaint log n acc := by
  intro n
  induction n with
  | zero =>
    intro acc _ hNot
    exact hNot
  | succ n ih =>
    intro acc hSub hNot
    simp only [iterateTaint] at hSub ⊢
    apply ih (taintStep log acc) hSub
    intro hInStep
    unfold taintStep at hInStep
    rw [List.mem_append] at hInStep
    rcases hInStep with hInAcc | hInNew
    · exact hNot hInAcc
    · rw [List.mem_map] at hInNew
      rcases hInNew with ⟨⟨q, qIdx⟩, hqFilt, hqId⟩
      rw [List.mem_filter] at hqFilt
      have ⟨hqEq, hIdxEq⟩ := hUniq q p qIdx idx hqFilt.1 hIn hqId
      subst hqEq; subst hIdxEq
      have hDepAcc : patchDependsOnTaintAt log acc qIdx q = true :=
        (Bool.and_eq_true _ _ |>.mp hqFilt.2).2
      have hAccSubFinal : ∀ x, x ∈ acc → x ∈ finalClosure := fun x hx =>
        hSub x (mem_iterateTaint_of_mem' log n (taintStep log acc) x (mem_taintStep_of_mem' log acc x hx))
      have hDepFinal := taintStep_monotone log acc finalClosure hAccSubFinal qIdx q hDepAcc
      rw [hNoDep] at hDepFinal
      cases hDepFinal

/-- Theorem 35 (Invariant 1a — Change-Set Membership Never Introduces a Causal Edge):
    Any two mixed audit logs flattening to the same causal patch sequence — regardless of
    how patches are grouped into v1 vs. v2 envelopes or what `changeSetId` they share —
    yield the exact same `M / T / C` excision partition (both actor-based and selected-patch). -/
theorem change_set_membership_does_not_alter_excision
    (entries1 entries2 : List MixedAuditEntry) (badActor : ActorID) (seedIds : List PatchID)
    (hSameFlat : flattenMixedAuditLog entries1 = flattenMixedAuditLog entries2) :
    (exciseActorFromMixedLog entries1 badActor).partition =
      (exciseActorFromMixedLog entries2 badActor).partition ∧
    (exciseSelectedFromMixedLog entries1 seedIds).partition =
      (exciseSelectedFromMixedLog entries2 seedIds).partition := by
  simp [exciseActorFromMixedLog, exciseSelectedFromMixedLog, hSameFlat]

/-- Theorem 36 (Invariant 1b — Soundness of Causal Taint / Shared Membership Non-Tainting):
    If a patch `p` in a log with unique patch IDs is not authored by `badActor` and has NO
    causal `Depends` edge from `taintClosure`, then `p` is GUARANTEED to remain strictly in
    `clean` (`C`) — even when `p` belongs to the exact same `ChangeSetEnvelope` as tainted
    or malicious siblings. -/
theorem non_causal_patch_stays_clean
    (log : List SignedPatch) (badActor : ActorID)
    (hUniq : UniquePatchIds log)
    (p : SignedPatch) (idx : Nat)
    (hIn : (p, idx) ∈ log.zipIdx)
    (hNotBad : p.principal.actorId ≠ badActor)
    (hNoDep : patchDependsOnTaintAt log (taintClosure log badActor) idx p = false) :
    p ∈ (partitionForExcision log badActor).clean := by
  have hNotSeed : p.id ∉ (log.filter (fun q => q.principal.actorId == badActor)).map (·.id) := by
    intro hMem
    rw [List.mem_map] at hMem
    rcases hMem with ⟨q, hqFilt, hqId⟩
    rw [List.mem_filter] at hqFilt
    rcases mem_zipIdx_of_mem log q hqFilt.1 with ⟨qIdx, hqZip⟩
    have ⟨hqEq, _⟩ := hUniq q p qIdx idx hqZip hIn hqId
    subst hqEq
    have hEqBad : q.principal.actorId = badActor := eq_of_beq hqFilt.2
    exact hNotBad hEqBad
  have hNotTaint : p.id ∉ taintClosure log badActor :=
    not_mem_iterateTaint_of_no_dep log hUniq (taintClosure log badActor) p idx hIn hNoDep
      log.length ((log.filter (fun (q : SignedPatch) => q.principal.actorId == badActor)).map (fun (q : SignedPatch) => q.id))
      (fun _ hx => hx) hNotSeed
  have hpMemLog : p ∈ log := mem_of_mem_zipIdx_fst' log 0 p idx hIn
  unfold partitionForExcision
  rw [List.mem_filter]
  refine ⟨hpMemLog, ?_⟩
  have hBne : (p.principal.actorId != badActor) = true := by
    simp [bne, beq_false_of_ne hNotBad]
  simp [hBne, hNotTaint]

/-- Selected-patch soundness: a non-seed patch with no causal `Depends` edge from
    `taintClosureSelected` stays strictly in `clean` (`C`). -/
theorem non_causal_patch_stays_clean_selected
    (log : List SignedPatch) (seedIds : List PatchID)
    (hUniq : UniquePatchIds log)
    (p : SignedPatch) (idx : Nat)
    (hIn : (p, idx) ∈ log.zipIdx)
    (hNotSeedId : p.id ∉ seedIds)
    (hNoDep : patchDependsOnTaintAt log (taintClosureSelected log seedIds) idx p = false) :
    p ∈ (partitionSelected log seedIds).clean := by
  have hNotSeed : p.id ∉ (log.filter (fun q => seedIds.contains q.id)).map (·.id) := by
    intro hMem
    rw [List.mem_map] at hMem
    rcases hMem with ⟨q, hqFilt, hqId⟩
    rw [List.mem_filter] at hqFilt
    have hInSeeds : q.id ∈ seedIds := List.mem_of_elem_eq_true hqFilt.2
    rw [hqId] at hInSeeds
    exact hNotSeedId hInSeeds
  have hNotTaint : p.id ∉ taintClosureSelected log seedIds :=
    not_mem_iterateTaint_of_no_dep log hUniq (taintClosureSelected log seedIds) p idx hIn
      hNoDep log.length ((log.filter (fun (q : SignedPatch) => seedIds.contains q.id)).map (fun (q : SignedPatch) => q.id))
      (fun _ hx => hx) hNotSeed
  have hpMemLog : p ∈ log := mem_of_mem_zipIdx_fst' log 0 p idx hIn
  unfold partitionSelected
  rw [List.mem_filter]
  refine ⟨hpMemLog, ?_⟩
  simp [hNotSeedId, hNotTaint]

-- ============================================================================
-- Serialization Order Independence (Swapping Causally Independent Siblings)
-- ============================================================================

/-- Two patches are mutually node-independent when neither references (reads, assumes,
    mutates, or targets via edges) any node written by the other. -/
def CausallyIndependentPair (a b : SignedPatch) : Prop :=
  a.id ≠ b.id ∧
  (∀ n ∈ patchReferencedNodes a, n ∉ patchWrittenNodes b) ∧
  (∀ n ∈ patchReferencedNodes b, n ∉ patchWrittenNodes a)

private theorem take_swap_lt {α : Type} (pre post : List α) (a b : α) (idx : Nat)
    (hlt : idx ≤ pre.length) :
    (pre ++ a :: b :: post).take idx = (pre ++ b :: a :: post).take idx := by
  rw [List.take_append_of_le_length hlt, List.take_append_of_le_length hlt]

private theorem mem_swap_cons_iff {α : Type} (pre post : List α) (a b x : α) :
    x ∈ pre ++ a :: b :: post ↔ x ∈ pre ++ b :: a :: post := by
  simp only [List.mem_append, List.mem_cons]
  constructor
  · rintro (hPre | rfl | rfl | hPost)
    · exact Or.inl hPre
    · exact Or.inr (Or.inr (Or.inl rfl))
    · exact Or.inr (Or.inl rfl)
    · exact Or.inr (Or.inr (Or.inr hPost))
  · rintro (hPre | rfl | rfl | hPost)
    · exact Or.inl hPre
    · exact Or.inr (Or.inr (Or.inl rfl))
    · exact Or.inr (Or.inl rfl)
    · exact Or.inr (Or.inr (Or.inr hPost))

private theorem mem_take_swap_ge {α : Type} (pre post : List α) (a b : α) (idx : Nat)
    (hge : pre.length + 2 ≤ idx) (x : α) :
    x ∈ (pre ++ a :: b :: post).take idx ↔ x ∈ (pre ++ b :: a :: post).take idx := by
  have h1 : (pre ++ a :: b :: post).take idx =
      pre ++ a :: b :: post.take (idx - pre.length - 2) := by
    rw [List.take_append]
    have hPre : pre.take idx = pre := List.take_of_length_le (by omega)
    rw [hPre]
    have hSub : idx - pre.length = (idx - pre.length - 2) + 2 := by omega
    rw [hSub]
    simp [List.take_succ_cons]
  have h2 : (pre ++ b :: a :: post).take idx =
      pre ++ b :: a :: post.take (idx - pre.length - 2) := by
    rw [List.take_append]
    have hPre : pre.take idx = pre := List.take_of_length_le (by omega)
    rw [hPre]
    have hSub : idx - pre.length = (idx - pre.length - 2) + 2 := by omega
    rw [hSub]
    simp [List.take_succ_cons]
  rw [h1, h2]
  exact mem_swap_cons_iff pre (post.take (idx - pre.length - 2)) a b x

private theorem priorTaintedNodes_eq_of_mem_iff
    (log1 log2 : List SignedPatch) (acc1 acc2 : List PatchID) (idx1 idx2 : Nat)
    (hAcc : ∀ id, id ∈ acc1 ↔ id ∈ acc2)
    (hTake : ∀ q, q ∈ log1.take idx1 ↔ q ∈ log2.take idx2)
    (n : NodeID) :
    n ∈ priorTaintedNodes log1 acc1 idx1 ↔ n ∈ priorTaintedNodes log2 acc2 idx2 := by
  unfold priorTaintedNodes
  simp only [List.mem_flatMap, List.mem_filter, List.contains_eq_mem, decide_eq_true_eq]
  constructor
  · rintro ⟨q, ⟨hq1, hqAcc1⟩, hnw⟩
    exact ⟨q, ⟨(hTake q).mp hq1, (hAcc q.id).mp hqAcc1⟩, hnw⟩
  · rintro ⟨q, ⟨hq2, hqAcc2⟩, hnw⟩
    exact ⟨q, ⟨(hTake q).mpr hq2, (hAcc q.id).mpr hqAcc2⟩, hnw⟩

private theorem patchDepends_eq_of_prior_iff
    (log1 log2 : List SignedPatch) (acc1 acc2 : List PatchID) (idx1 idx2 : Nat) (p : SignedPatch)
    (hAcc : ∀ id, id ∈ acc1 ↔ id ∈ acc2)
    (hPrior : ∀ n ∈ patchReferencedNodes p,
      n ∈ priorTaintedNodes log1 acc1 idx1 ↔ n ∈ priorTaintedNodes log2 acc2 idx2) :
    patchDependsOnTaintAt log1 acc1 idx1 p = patchDependsOnTaintAt log2 acc2 idx2 p := by
  apply Bool.eq_iff_iff.mpr
  unfold patchDependsOnTaintAt
  simp only [Bool.or_eq_true, List.any_eq_true, List.contains_eq_mem, decide_eq_true_eq]
  constructor
  · rintro ((⟨pid, h1, h2⟩ | ⟨sid, h1, h2⟩) | ⟨nid, h1, h2⟩)
    · exact Or.inl (Or.inl ⟨pid, h1, (hAcc pid).mp h2⟩)
    · exact Or.inl (Or.inr ⟨sid, h1, (hAcc sid).mp h2⟩)
    · exact Or.inr ⟨nid, h1, (hPrior nid h1).mp h2⟩
  · rintro ((⟨pid, h1, h2⟩ | ⟨sid, h1, h2⟩) | ⟨nid, h1, h2⟩)
    · exact Or.inl (Or.inl ⟨pid, h1, (hAcc pid).mpr h2⟩)
    · exact Or.inl (Or.inr ⟨sid, h1, (hAcc sid).mpr h2⟩)
    · exact Or.inr ⟨nid, h1, (hPrior nid h1).mpr h2⟩

private theorem priorTaintedNodes_append_disjoint
    (pre : List SignedPatch) (other : SignedPatch) (acc : List PatchID) (p : SignedPatch)
    (hDisj : ∀ n ∈ patchReferencedNodes p, n ∉ patchWrittenNodes other)
    (n : NodeID) (hn : n ∈ patchReferencedNodes p) :
    n ∈ priorTaintedNodes (pre ++ [other]) acc (pre.length + 1) ↔
    n ∈ priorTaintedNodes pre acc pre.length := by
  unfold priorTaintedNodes
  have hTake1 : (pre ++ [other]).take (pre.length + 1) = pre ++ [other] := by
    apply List.take_of_length_le
    simp
  have hTake2 : pre.take pre.length = pre := List.take_of_length_le (Nat.le_refl _)
  rw [hTake1, hTake2]
  simp only [List.mem_flatMap, List.mem_filter, List.mem_append, List.mem_singleton]
  constructor
  · rintro ⟨q, ⟨hqPre | rfl, hqAcc⟩, hnw⟩
    · exact ⟨q, ⟨hqPre, hqAcc⟩, hnw⟩
    · exact absurd hnw (hDisj n hn)
  · rintro ⟨q, ⟨hqPre, hqAcc⟩, hnw⟩
    exact ⟨q, ⟨Or.inl hqPre, hqAcc⟩, hnw⟩

private theorem mem_zipIdx_iff_getElem {α : Type} :
    ∀ (xs : List α) (base : Nat) (x : α) (i : Nat),
      (x, i) ∈ xs.zipIdx base ↔
      ∃ (j : Nat) (hj : j < xs.length), i = base + j ∧ xs[j]'hj = x
  | [], base, x, i => by simp [List.zipIdx]
  | hd :: tl, base, x, i => by
    simp only [List.zipIdx, List.mem_cons, Prod.mk.injEq]
    constructor
    · rintro (⟨rfl, rfl⟩ | htl)
      · exact ⟨0, by simp, by omega, rfl⟩
      · rcases (mem_zipIdx_iff_getElem tl (base + 1) x i).mp htl with ⟨j, hj, hi, hget⟩
        exact ⟨j + 1, by simp; omega, by omega, by simpa using hget⟩
    · rintro ⟨j, hj, hi, hget⟩
      cases j with
      | zero =>
        left
        exact ⟨hget.symm, by omega⟩
      | succ j' =>
        right
        apply (mem_zipIdx_iff_getElem tl (base + 1) x i).mpr
        exact ⟨j', by simp at hj; omega, by omega, by simpa using hget⟩

private theorem getElem_cons_cons_ge2 {α : Type} (x y : α) (xs : List α) (k : Nat)
    (hge : 2 ≤ k) (hk : k < (x :: y :: xs).length) :
    (x :: y :: xs)[k]'hk = xs[k - 2]'(by simp at hk; omega) := by
  match k with
  | 0 => omega
  | 1 => omega
  | _ + 2 => rfl

private theorem zipIdx_swap_correspondence
    (pre post : List SignedPatch) (a b : SignedPatch)
    (hIndep : CausallyIndependentPair a b)
    (acc1 acc2 : List PatchID) (hAcc : ∀ id, id ∈ acc1 ↔ id ∈ acc2) :
    ∀ (q : SignedPatch) (idx1 : Nat),
      (q, idx1) ∈ (pre ++ a :: b :: post).zipIdx →
      ∃ idx2, (q, idx2) ∈ (pre ++ b :: a :: post).zipIdx ∧
        patchDependsOnTaintAt (pre ++ a :: b :: post) acc1 idx1 q =
        patchDependsOnTaintAt (pre ++ b :: a :: post) acc2 idx2 q := by
  intro q idx1 hMem1
  rcases (mem_zipIdx_iff_getElem (pre ++ a :: b :: post) 0 q idx1).mp hMem1 with ⟨j, hj, hIdxEq, hGet⟩
  simp only [Nat.zero_add] at hIdxEq
  subst idx1
  by_cases hLt : j < pre.length
  · refine ⟨j, ?_, ?_⟩
    · apply (mem_zipIdx_iff_getElem (pre ++ b :: a :: post) 0 q j).mpr
      refine ⟨j, by simp at hj ⊢; omega, by omega, ?_⟩
      rw [List.getElem_append_left hLt] at hGet ⊢
      exact hGet
    · apply patchDepends_eq_of_prior_iff _ _ acc1 acc2 j j q hAcc
      intro n _
      apply priorTaintedNodes_eq_of_mem_iff _ _ acc1 acc2 j j hAcc
      intro r
      rw [take_swap_lt pre post a b j (Nat.le_of_lt hLt)]
  · by_cases hEqA : j = pre.length
    · subst hEqA
      have hqA : q = a := by
        rw [List.getElem_append_right (Nat.le_refl _)] at hGet
        simpa using hGet.symm
      rw [hqA]
      refine ⟨pre.length + 1, ?_, ?_⟩
      · apply (mem_zipIdx_iff_getElem (pre ++ b :: a :: post) 0 a (pre.length + 1)).mpr
        refine ⟨pre.length + 1, by simp, by omega, ?_⟩
        rw [List.getElem_append_right (by omega)]
        simp
      · apply patchDepends_eq_of_prior_iff _ _ acc1 acc2 pre.length (pre.length + 1) a hAcc
        intro n hn
        have hTake1 : (pre ++ a :: b :: post).take pre.length = pre := by
          simp
        have hTake2 : (pre ++ b :: a :: post).take (pre.length + 1) = pre ++ [b] := by
          rw [List.take_append]
          simp [List.take_of_length_le (Nat.le_succ pre.length)]
        have hEq1 : priorTaintedNodes (pre ++ a :: b :: post) acc1 pre.length =
            priorTaintedNodes pre acc1 pre.length := by
          unfold priorTaintedNodes
          rw [hTake1]
          simp
        have hEq2 : priorTaintedNodes (pre ++ b :: a :: post) acc2 (pre.length + 1) =
            priorTaintedNodes (pre ++ [b]) acc2 (pre.length + 1) := by
          unfold priorTaintedNodes
          rw [hTake2]
          have hT : (pre ++ [b]).take (pre.length + 1) = pre ++ [b] :=
            List.take_of_length_le (by simp)
          rw [hT]
        rw [hEq1, hEq2, priorTaintedNodes_append_disjoint pre b acc2 a hIndep.2.1 n hn]
        exact priorTaintedNodes_eq_of_mem_iff pre pre acc1 acc2 pre.length pre.length hAcc
          (fun _ => Iff.rfl) n
    · by_cases hEqB : j = pre.length + 1
      · subst hEqB
        have hqB : q = b := by
          rw [List.getElem_append_right (by omega)] at hGet
          simpa using hGet.symm
        rw [hqB]
        refine ⟨pre.length, ?_, ?_⟩
        · apply (mem_zipIdx_iff_getElem (pre ++ b :: a :: post) 0 b pre.length).mpr
          refine ⟨pre.length, by simp, by omega, ?_⟩
          rw [List.getElem_append_right (Nat.le_refl _)]
          simp
        · apply patchDepends_eq_of_prior_iff _ _ acc1 acc2 (pre.length + 1) pre.length b hAcc
          intro n hn
          have hTake1 : (pre ++ a :: b :: post).take (pre.length + 1) = pre ++ [a] := by
            rw [List.take_append]
            simp [List.take_of_length_le (Nat.le_succ pre.length)]
          have hTake2 : (pre ++ b :: a :: post).take pre.length = pre := by
            simp
          have hEq1 : priorTaintedNodes (pre ++ a :: b :: post) acc1 (pre.length + 1) =
              priorTaintedNodes (pre ++ [a]) acc1 (pre.length + 1) := by
            unfold priorTaintedNodes
            rw [hTake1]
            have hT : (pre ++ [a]).take (pre.length + 1) = pre ++ [a] :=
              List.take_of_length_le (by simp)
            rw [hT]
          have hEq2 : priorTaintedNodes (pre ++ b :: a :: post) acc2 pre.length =
              priorTaintedNodes pre acc2 pre.length := by
            unfold priorTaintedNodes
            rw [hTake2]
            simp
          rw [hEq1, hEq2, priorTaintedNodes_append_disjoint pre a acc1 b hIndep.2.2 n hn]
          exact priorTaintedNodes_eq_of_mem_iff pre pre acc1 acc2 pre.length pre.length hAcc
            (fun _ => Iff.rfl) n
      · have hGe2 : pre.length + 2 ≤ j := by omega
        refine ⟨j, ?_, ?_⟩
        · apply (mem_zipIdx_iff_getElem (pre ++ b :: a :: post) 0 q j).mpr
          refine ⟨j, by simp at hj ⊢; omega, by omega, ?_⟩
          rw [List.getElem_append_right (by omega)] at hGet ⊢
          rw [getElem_cons_cons_ge2 b a post (j - pre.length) (by omega)]
          rw [getElem_cons_cons_ge2 a b post (j - pre.length) (by omega)] at hGet
          exact hGet
        · apply patchDepends_eq_of_prior_iff _ _ acc1 acc2 j j q hAcc
          intro n _
          apply priorTaintedNodes_eq_of_mem_iff _ _ acc1 acc2 j j hAcc
          intro r
          exact mem_take_swap_ge pre post a b j hGe2 r

private theorem taintStep_swap_iff
    (pre post : List SignedPatch) (a b : SignedPatch)
    (hIndep : CausallyIndependentPair a b)
    (acc1 acc2 : List PatchID) (hAcc : ∀ id, id ∈ acc1 ↔ id ∈ acc2) (id : PatchID) :
    id ∈ taintStep (pre ++ a :: b :: post) acc1 ↔
    id ∈ taintStep (pre ++ b :: a :: post) acc2 := by
  have hIndepSym : CausallyIndependentPair b a :=
    ⟨Ne.symm hIndep.1, hIndep.2.2, hIndep.2.1⟩
  have hAccSym : ∀ x, x ∈ acc2 ↔ x ∈ acc1 := fun x => (hAcc x).symm
  unfold taintStep
  simp only [List.mem_append, List.mem_map, List.mem_filter, Bool.and_eq_true,
    Bool.not_eq_true', List.contains_eq_mem, decide_eq_false_iff_not]
  constructor
  · rintro (hIn | ⟨⟨q, idx1⟩, ⟨hZip1, hNot1, hDep1⟩, rfl⟩)
    · exact Or.inl ((hAcc id).mp hIn)
    · right
      rcases zipIdx_swap_correspondence pre post a b hIndep acc1 acc2 hAcc q idx1 hZip1
        with ⟨idx2, hZip2, hDepEq⟩
      refine ⟨(q, idx2), ⟨hZip2, ?_, ?_⟩, rfl⟩
      · intro hIn2; exact hNot1 ((hAcc q.id).mpr hIn2)
      · rw [← hDepEq]; exact hDep1
  · rintro (hIn | ⟨⟨q, idx2⟩, ⟨hZip2, hNot2, hDep2⟩, rfl⟩)
    · exact Or.inl ((hAcc id).mpr hIn)
    · right
      rcases zipIdx_swap_correspondence pre post b a hIndepSym acc2 acc1 hAccSym q idx2 hZip2
        with ⟨idx1, hZip1, hDepEq⟩
      refine ⟨(q, idx1), ⟨hZip1, ?_, ?_⟩, rfl⟩
      · intro hIn1; exact hNot2 ((hAcc q.id).mp hIn1)
      · rw [← hDepEq]; exact hDep2

private theorem iterateTaint_swap_iff
    (pre post : List SignedPatch) (a b : SignedPatch)
    (hIndep : CausallyIndependentPair a b) :
    ∀ n acc1 acc2,
      (∀ id, id ∈ acc1 ↔ id ∈ acc2) →
      ∀ id, id ∈ iterateTaint (pre ++ a :: b :: post) n acc1 ↔
            id ∈ iterateTaint (pre ++ b :: a :: post) n acc2
  | 0, _, _, hAcc, id => hAcc id
  | n + 1, acc1, acc2, hAcc, id =>
    iterateTaint_swap_iff pre post a b hIndep n
      (taintStep (pre ++ a :: b :: post) acc1)
      (taintStep (pre ++ b :: a :: post) acc2)
      (taintStep_swap_iff pre post a b hIndep acc1 acc2 hAcc)
      id

/-- Theorem 37 (Invariant 1c — Serialization-Order Independence for Independent Siblings):
    Swapping any two causally independent adjacent sibling patches `[a, b]` ↔ `[b, a]`
    (for instance inside a `ket-change-set-v1` member list) leaves the causal taint closure
    and every patch's `M / T / C` classification completely invariant! -/
theorem serialization_order_swap_preserves_excision
    (pre post : List SignedPatch) (a b : SignedPatch)
    (badActor : ActorID)
    (hIndep : CausallyIndependentPair a b) :
    let log1 := pre ++ a :: b :: post
    let log2 := pre ++ b :: a :: post
    (∀ id, id ∈ taintClosure log1 badActor ↔ id ∈ taintClosure log2 badActor) ∧
    (∀ p, p ∈ (partitionForExcision log1 badActor).clean ↔
          p ∈ (partitionForExcision log2 badActor).clean) ∧
    (∀ p, p ∈ (partitionForExcision log1 badActor).tainted ↔
          p ∈ (partitionForExcision log2 badActor).tainted) ∧
    (∀ p, p ∈ (partitionForExcision log1 badActor).malicious ↔
          p ∈ (partitionForExcision log2 badActor).malicious) := by
  intro log1 log2
  have hLenEq : log1.length = log2.length := by simp [log1, log2]
  have hMemLog : ∀ p, p ∈ log1 ↔ p ∈ log2 := fun p => mem_swap_cons_iff pre post a b p
  have hSeedsIff : ∀ id,
      id ∈ (log1.filter (fun p => p.principal.actorId == badActor)).map (·.id) ↔
      id ∈ (log2.filter (fun p => p.principal.actorId == badActor)).map (·.id) := by
    intro id
    simp only [List.mem_map, List.mem_filter]
    constructor
    · rintro ⟨p, ⟨hp1, hBad⟩, rfl⟩; exact ⟨p, ⟨(hMemLog p).mp hp1, hBad⟩, rfl⟩
    · rintro ⟨p, ⟨hp2, hBad⟩, rfl⟩; exact ⟨p, ⟨(hMemLog p).mpr hp2, hBad⟩, rfl⟩
  have hClosureIff : ∀ id, id ∈ taintClosure log1 badActor ↔ id ∈ taintClosure log2 badActor := by
    intro id
    unfold taintClosure
    rw [hLenEq]
    exact iterateTaint_swap_iff pre post a b hIndep log2.length _ _ hSeedsIff id
  refine ⟨hClosureIff, ?_, ?_, ?_⟩
  · intro p
    unfold partitionForExcision
    simp only [List.mem_filter, Bool.and_eq_true, Bool.not_eq_true',
      List.contains_eq_mem, decide_eq_false_iff_not]
    constructor
    · rintro ⟨hp, hNe, hNot⟩
      exact ⟨(hMemLog p).mp hp, hNe, fun h => hNot ((hClosureIff p.id).mpr h)⟩
    · rintro ⟨hp, hNe, hNot⟩
      exact ⟨(hMemLog p).mpr hp, hNe, fun h => hNot ((hClosureIff p.id).mp h)⟩
  · intro p
    unfold partitionForExcision
    simp only [List.mem_filter, Bool.and_eq_true, List.contains_eq_mem, decide_eq_true_eq]
    constructor
    · rintro ⟨hp, hNe, hIn⟩; exact ⟨(hMemLog p).mp hp, hNe, (hClosureIff p.id).mp hIn⟩
    · rintro ⟨hp, hNe, hIn⟩; exact ⟨(hMemLog p).mpr hp, hNe, (hClosureIff p.id).mpr hIn⟩
  · intro p
    unfold partitionForExcision
    simp only [List.mem_filter]
    constructor
    · rintro ⟨hp, hBad⟩; exact ⟨(hMemLog p).mp hp, hBad⟩
    · rintro ⟨hp, hBad⟩; exact ⟨(hMemLog p).mpr hp, hBad⟩

/-- Corollary (Invariant 1d — Reordering Independent Siblings Inside a Change-Set Entry):
    Swapping two causally independent adjacent members `[a, b]` ↔ `[b, a]` inside any v2
    change-set entry leaves `taintClosure` and `M / T / C` membership unchanged across the
    entire mixed audit log. -/
theorem change_set_member_reorder_preserves_excision
    (entriesBefore entriesAfter : List MixedAuditEntry)
    (entryIdx : Nat) (env1 env2 : ChangeSetEnvelope)
    (mPre mPost : List SignedPatch) (a b : SignedPatch)
    (badActor : ActorID)
    (hIndep : CausallyIndependentPair a b) :
    let log1 := entriesBefore ++ [.v2 entryIdx env1 (mPre ++ a :: b :: mPost)] ++ entriesAfter
    let log2 := entriesBefore ++ [.v2 entryIdx env2 (mPre ++ b :: a :: mPost)] ++ entriesAfter
    (∀ p, p ∈ (exciseActorFromMixedLog log1 badActor).partition.clean ↔
          p ∈ (exciseActorFromMixedLog log2 badActor).partition.clean) ∧
    (∀ p, p ∈ (exciseActorFromMixedLog log1 badActor).partition.tainted ↔
          p ∈ (exciseActorFromMixedLog log2 badActor).partition.tainted) ∧
    (∀ p, p ∈ (exciseActorFromMixedLog log1 badActor).partition.malicious ↔
          p ∈ (exciseActorFromMixedLog log2 badActor).partition.malicious) := by
  intro log1 log2
  let pre := flattenMixedAuditLog entriesBefore ++ mPre
  let post := mPost ++ flattenMixedAuditLog entriesAfter
  have hFlat1 : flattenMixedAuditLog log1 = pre ++ a :: b :: post := by
    simp [log1, pre, post, flattenMixedAuditLog, MixedAuditEntry.patches, List.append_assoc]
  have hFlat2 : flattenMixedAuditLog log2 = pre ++ b :: a :: post := by
    simp [log2, pre, post, flattenMixedAuditLog, MixedAuditEntry.patches, List.append_assoc]
  have hSwap := serialization_order_swap_preserves_excision pre post a b badActor hIndep
  simp only [exciseActorFromMixedLog, hFlat1, hFlat2]
  exact ⟨hSwap.2.1, hSwap.2.2.1, hSwap.2.2.2⟩

-- ============================================================================
-- Section 4: Surgical Excision (`M / T / C`) & Unmodified Envelope Preservation
-- ============================================================================

/-- Selected-patch excision: every seed patch in `log` is guaranteed in `taintClosureSelected`. -/
theorem selected_taint_contains_all_seeds (log : List SignedPatch) (seedIds : List PatchID)
    (p : SignedPatch) (hIn : p ∈ log) (hSeed : p.id ∈ seedIds) :
    p.id ∈ taintClosureSelected log seedIds := by
  unfold taintClosureSelected
  apply mem_iterateTaint_of_mem'
  rw [List.mem_map]
  refine ⟨p, ?_, rfl⟩
  rw [List.mem_filter]
  exact ⟨hIn, List.elem_eq_true_of_mem hSeed⟩

/-- Selected-patch excision: `clean` is strictly disjoint from `taintClosureSelected`. -/
theorem selected_excision_clean_disjoint (log : List SignedPatch) (seedIds : List PatchID)
    (p : SignedPatch) (hClean : p ∈ (partitionSelected log seedIds).clean) :
    p.id ∉ taintClosureSelected log seedIds := by
  unfold partitionSelected at hClean
  rw [List.mem_filter] at hClean
  have hAnd := Bool.and_eq_true _ _ |>.mp hClean.2
  have hNotCont : (taintClosureSelected log seedIds).contains p.id = false := by
    cases hc : (taintClosureSelected log seedIds).contains p.id <;> simp_all
  intro hMem
  have hTrue : (taintClosureSelected log seedIds).contains p.id = true := by
    rw [List.contains_eq_mem]
    exact decide_eq_true hMem
  rw [hNotCont] at hTrue
  cases hTrue

/-- Selected-patch excision: every patch in `log` is partitioned into `M`, `T`, or `C`. -/
theorem selected_excision_complete_partition (log : List SignedPatch) (seedIds : List PatchID)
    (p : SignedPatch) (hIn : p ∈ log) :
    p ∈ (partitionSelected log seedIds).malicious ∨
    p ∈ (partitionSelected log seedIds).tainted ∨
    p ∈ (partitionSelected log seedIds).clean := by
  unfold partitionSelected
  by_cases hSeed : p.id ∈ seedIds
  · left
    exact List.mem_filter.mpr ⟨hIn, by simp [hSeed]⟩
  · by_cases hTaint : p.id ∈ taintClosureSelected log seedIds
    · right; left
      exact List.mem_filter.mpr ⟨hIn, by simp [hSeed, hTaint]⟩
    · right; right
      exact List.mem_filter.mpr ⟨hIn, by simp [hSeed, hTaint]⟩

private theorem buildSurvivingViews_envelopes (closure : List PatchID)
    (entries : List MixedAuditEntry) :
    (buildSurvivingViews closure entries).map (·.envelope) = extractV2Envelopes entries := by
  induction entries with
  | nil => rfl
  | cons hd tl ih =>
    cases hd with
    | v1 idx p =>
      unfold buildSurvivingViews extractV2Envelopes at ih ⊢
      simp only [List.filterMap_cons]
      exact ih
    | v2 idx env ms =>
      unfold buildSurvivingViews extractV2Envelopes at ih ⊢
      simp only [List.filterMap_cons, List.map_cons, buildSurvivingView]
      exact congrArg (env :: ·) ih

/-- Theorem 38 (Invariant 3a — Surgical Excision Preserves Original Envelopes Unmodified):
    Both actor-based excision and selected-patch excision preserve the audit log and every
    v2 `ChangeSetEnvelope` byte-for-byte / structurally unchanged (`changeSetId`, `header`,
    `membersRoot`, `memberCount`, `authorSignature`, and `cosignatures`). -/
theorem surgical_excision_preserves_envelopes_unmodified
    (entries : List MixedAuditEntry) (badActor : ActorID) (seedIds : List PatchID) :
    (exciseActorFromMixedLog entries badActor).preservedAuditEntries = entries ∧
    (exciseActorFromMixedLog entries badActor).survivingViews.map (·.envelope) =
      extractV2Envelopes entries ∧
    (exciseSelectedFromMixedLog entries seedIds).preservedAuditEntries = entries ∧
    (exciseSelectedFromMixedLog entries seedIds).survivingViews.map (·.envelope) =
      extractV2Envelopes entries := by
  exact ⟨
    rfl,
    buildSurvivingViews_envelopes _ entries,
    rfl,
    buildSurvivingViews_envelopes _ entries
  ⟩

/-- Theorem 39 (Invariant 3b — Surgical Excision Preserves Clean Independent Siblings
    Inside Their Original Change-Set View):
    For any v2 entry `.v2 idx env ms ∈ entries`, every member `(m, slot) ∈ ms.zipIdx` whose
    `patchId` is outside the causal taint closure survives in `view.survivingMembers` under
    the exact original `env`, while every tainted/excised member is recorded as a tombstone. -/
theorem surgical_excision_preserves_clean_siblings_in_view
    (closure : List PatchID) (idx : Nat) (env : ChangeSetEnvelope) (ms : List SignedPatch)
    (m : SignedPatch) (slot : Nat) (hSlot : (m, slot) ∈ ms.zipIdx) :
    let view := buildSurvivingView closure idx env ms
    view.envelope = env ∧
    (m.id ∉ closure → (slot, m) ∈ view.survivingMembers) ∧
    (m.id ∈ closure → (slot, m.id) ∈ view.excisedTombstones) := by
  intro view
  refine ⟨rfl, ?_, ?_⟩
  · intro hNotIn
    unfold view buildSurvivingView
    simp only [List.mem_filterMap]
    exact ⟨(m, slot), hSlot, by simp [hNotIn]⟩
  · intro hIn
    unfold view buildSurvivingView
    simp only [List.mem_filterMap]
    exact ⟨(m, slot), hSlot, by simp [hIn]⟩

/-- Reconstructing leaf hashes for all slots using surviving members + excised leaf tombstones
    yields the exact original leaf list and therefore the exact original `merkleRoot`. -/
def reconstructLeafAt {H : Type} (leafHash : Nat → SignedPatch → H)
    (tombstoneLeaf : Nat → PatchID → H)
    (closure : List PatchID) (slot : Nat) (m : SignedPatch) : H :=
  if closure.contains m.id then tombstoneLeaf slot m.id else leafHash slot m

/-- Theorem 40 (Invariant 3c — Post-Excision Tombstone Merkle Root Preservation):
    When excised members are replaced by their original leaf hashes (`tombstoneLeaf slot m.id = leafHash slot m`),
    reconstructing the RFC 9162 Merkle root over surviving clean siblings + excised tombstones
    produces the EXACT original `merkleRoot` committed in the unmodified `ChangeSetEnvelope`! -/
theorem excision_tombstones_preserve_merkle_root {H : Type}
    (nodeHash : H → H → H) (defaultH : H)
    (leafHash : Nat → SignedPatch → H)
    (tombstoneLeaf : Nat → PatchID → H)
    (closure : List PatchID) (ms : List SignedPatch)
    (hTombEq : ∀ m slot, (m, slot) ∈ ms.zipIdx → tombstoneLeaf slot m.id = leafHash slot m) :
    let origLeaves := ms.zipIdx.map (fun (m, slot) => leafHash slot m)
    let reconLeaves := ms.zipIdx.map (fun (m, slot) =>
      reconstructLeafAt leafHash tombstoneLeaf closure slot m)
    merkleRoot nodeHash defaultH reconLeaves = merkleRoot nodeHash defaultH origLeaves := by
  intro origLeaves reconLeaves
  have hLeavesEq : reconLeaves = origLeaves := by
    apply List.map_congr_left
    intro entry hMem
    rcases entry with ⟨m, slot⟩
    simp only [reconstructLeafAt]
    split
    · exact hTombEq m slot hMem
    · rfl
  rw [hLeavesEq]

/-- Theorem 41 (Invariant 3d — Excision Slot Partition & Non-Misrepresentation):
    For any v2 entry, the surviving member count plus excised tombstone count equals
    `ms.length`. Whenever at least one member is excised from a valid change set
    (`env.header.memberCount = ms.length` and `excisedTombstones ≠ []`), the surviving
    members alone are STRICTLY rejected by `admitAtomicLanding` and by
    `admitSubsetApplication ... .none` — never misrepresented as independently authorized
    by the original author. -/
private theorem filterMap_partition_length {α β γ : Type} (xs : List α) (pred : α → Bool)
    (f : α → β) (g : α → γ) :
    (xs.filterMap (fun x => if !pred x then some (f x) else none)).length +
    (xs.filterMap (fun x => if pred x then some (g x) else none)).length = xs.length := by
  induction xs with
  | nil => rfl
  | cons hd tl ih =>
    cases hp : pred hd
    · simp only [List.filterMap_cons, hp, Bool.not_false, ↓reduceIte, Bool.false_eq_true,
        List.length_cons]
      omega
    · simp only [List.filterMap_cons, hp, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
        List.length_cons]
      omega

theorem excision_slot_count_and_non_misrepresentation
    (expectedRepo expectedChangeSetId : String)
    (closure : List PatchID) (idx : Nat) (env : ChangeSetEnvelope) (ms : List SignedPatch)
    (hCount : env.header.memberCount = ms.length)
    (hSomeExcised : (buildSurvivingView closure idx env ms).excisedTombstones ≠ [])
    (computedRoot : String) (out : List SignedPatch) :
    let view := buildSurvivingView closure idx env ms
    view.survivingMembers.length + view.excisedTombstones.length = ms.length ∧
    admitAtomicLanding expectedRepo expectedChangeSetId true env
      (view.survivingMembers.map Prod.snd) computedRoot ≠ .ok out := by
  intro view
  have hSum : view.survivingMembers.length + view.excisedTombstones.length = ms.length := by
    unfold view buildSurvivingView
    have hPart := filterMap_partition_length ms.zipIdx
      (fun entry => closure.contains entry.1.id)
      (fun entry => (entry.2, entry.1))
      (fun entry => (entry.2, entry.1.id))
    simpa [List.length_zipIdx] using hPart
  refine ⟨hSum, ?_⟩
  have hPos : 0 < view.excisedTombstones.length := by
    cases h : view.excisedTombstones with
    | nil => exact absurd h hSomeExcised
    | cons _ _ => simp
  have hLt : (view.survivingMembers.map Prod.snd).length ≠ env.header.memberCount := by
    simp only [List.length_map]
    omega
  exact atomic_landing_rejects_partial_members expectedRepo expectedChangeSetId true env
    (view.survivingMembers.map Prod.snd) computedRoot hLt out

-- ============================================================================
-- Section 5: Monotonic Format Activation & Post-Activation v1 Downgrade Guard
-- Matches `verify_format_activation_record`, `verify_downgrade_guard`,
-- `verify_mixed_audit_log_integrity`, and `verify_format_activation_ratchet`.
-- ============================================================================

structure FormatActivationRecord where
  protocolVersion : Nat
  repositoryWorkspaceId : String
  activationLogIndex : Nat
  minWriteProtocolVersion : Nat
  prevTipHash : String
  authorizedBy : ActorID
  signerCanManagePolicy : Bool
  signatureValid : Bool
  deriving DecidableEq, Repr, BEq

def verifyFormatActivationRecord (expectedRepo : String)
    (rec : FormatActivationRecord) : Except ChangeSetErrorCode Unit :=
  if rec.protocolVersion != changeSetProtocolVersion then
    .error .unsupportedProtocolVersion
  else if rec.minWriteProtocolVersion < minWriteProtocolVersionV2 then
    .error .protocolDowngradeForbidden
  else if rec.repositoryWorkspaceId != expectedRepo then
    .error .repositoryMismatch
  else if !rec.signatureValid then
    .error .invalidAuthorSignature
  else if !rec.signerCanManagePolicy then
    .error .policyViolation
  else
    .ok ()

/-- Matches `ket_crypto::change_set::verify_downgrade_guard` (`spec-v1.md` §10.2). -/
def verifyDowngradeGuard
    (activationLogIndex minWriteProtocolVersion submittedEntryLogIndex submittedEntryProtocolVersion : Nat) :
    Except ChangeSetErrorCode Unit :=
  if submittedEntryLogIndex ≥ activationLogIndex &&
      submittedEntryProtocolVersion < minWriteProtocolVersion then
    .error .protocolDowngradeForbidden
  else
    .ok ()

/-- Matches `ket_workspace::remote::verify_format_activation_ratchet` (`spec-v1.md` §10.2). -/
def verifyFormatActivationRatchet
    (prevVersion : Option Nat)
    (prevActivation : Option FormatActivationRecord)
    (newVersion : Nat)
    (newActivation : Option FormatActivationRecord) : Except ChangeSetErrorCode Unit :=
  if newVersion != 1 && newVersion != 2 then
    .error .unsupportedProtocolVersion
  else if newVersion == 1 && newActivation.isSome then
    .error .protocolDowngradeForbidden
  else if (match prevVersion with | some prevV => decide (newVersion < prevV) | none => false) then
    .error .protocolDowngradeForbidden
  else
    match prevActivation with
    | none => .ok ()
    | some prevAct =>
      match newActivation with
      | none => .error .protocolDowngradeForbidden
      | some newAct =>
        if newAct.minWriteProtocolVersion < prevAct.minWriteProtocolVersion ||
            newAct.activationLogIndex > prevAct.activationLogIndex then
          .error .protocolDowngradeForbidden
        else
          .ok ()

/-- Monotonic client/replica protocol watermark persisted across syncs. -/
structure ReplicaProtocolWatermark where
  protocolVersion : Option Nat
  activation : Option FormatActivationRecord
  deriving DecidableEq, Repr, BEq

def advanceWatermark (w : ReplicaProtocolWatermark)
    (newVersion : Nat) (newActivation : Option FormatActivationRecord) :
    Except ChangeSetErrorCode ReplicaProtocolWatermark :=
  match verifyFormatActivationRatchet w.protocolVersion w.activation newVersion newActivation with
  | .error e => .error e
  | .ok () => .ok { protocolVersion := some newVersion, activation := newActivation }

def advanceWatermarkChain (w : ReplicaProtocolWatermark) :
    List (Nat × Option FormatActivationRecord) → Except ChangeSetErrorCode ReplicaProtocolWatermark
  | [] => .ok w
  | (ver, act) :: rest =>
    match advanceWatermark w ver act with
    | .error e => .error e
    | .ok w' => advanceWatermarkChain w' rest

/-- Verify mixed v1/v2 audit log against an optional `FormatActivationRecord`. -/
def verifyMixedAuditLogEntries (act : FormatActivationRecord) :
    List (MixedAuditEntry × Nat) → Except ChangeSetErrorCode Unit
  | [] => .ok ()
  | (entry, idx) :: rest =>
    match verifyDowngradeGuard act.activationLogIndex act.minWriteProtocolVersion
        idx entry.protocolVersion with
    | .error e => .error e
    | .ok () => verifyMixedAuditLogEntries act rest

def verifyMixedAuditLogActivation (expectedRepo : String)
    (activation : Option FormatActivationRecord)
    (entries : List MixedAuditEntry) : Except ChangeSetErrorCode Unit :=
  match activation with
  | none => .ok ()
  | some act =>
    match verifyFormatActivationRecord expectedRepo act with
    | .error e => .error e
    | .ok () => verifyMixedAuditLogEntries act entries.zipIdx

/-- Theorem 42 (Invariant 4a — Valid Format Activation Enforces `minWriteProtocolVersion ≥ 2`): -/
theorem valid_format_activation_enforces_v2
    (expectedRepo : String) (rec : FormatActivationRecord)
    (hOk : verifyFormatActivationRecord expectedRepo rec = .ok ()) :
    rec.protocolVersion = changeSetProtocolVersion ∧
    rec.minWriteProtocolVersion ≥ minWriteProtocolVersionV2 ∧
    rec.repositoryWorkspaceId = expectedRepo ∧
    rec.signatureValid = true ∧
    rec.signerCanManagePolicy = true := by
  unfold verifyFormatActivationRecord at hOk
  split at hOk; · cases hOk
  rename_i hVer
  split at hOk; · cases hOk
  rename_i hMin
  split at hOk; · cases hOk
  rename_i hRepo
  split at hOk; · cases hOk
  rename_i hSig
  split at hOk; · cases hOk
  rename_i hPol
  refine ⟨by simpa [bne] using hVer, by omega, by simpa [bne] using hRepo, ?_, ?_⟩
  · cases hs : rec.signatureValid <;> simp_all
  · cases hp : rec.signerCanManagePolicy <;> simp_all

/-- Theorem 43 (Invariant 4b — Post-Activation v1 Downgrade Rejection):
    Once a valid `FormatActivationRecord` (`minWriteProtocolVersion ≥ 2`) is active at
    `activationLogIndex`, EVERY legacy v1 write (`protocolVersion = 1`) at any log index
    `idx ≥ activationLogIndex` is rejected with `protocolDowngradeForbidden`. -/
theorem post_activation_v1_downgrade_rejected
    (expectedRepo : String) (rec : FormatActivationRecord) (entryIndex : Nat)
    (hValid : verifyFormatActivationRecord expectedRepo rec = .ok ())
    (hPost : entryIndex ≥ rec.activationLogIndex) :
    verifyDowngradeGuard rec.activationLogIndex rec.minWriteProtocolVersion entryIndex 1 =
      .error .protocolDowngradeForbidden := by
  have ⟨_, hMin, _, _, _⟩ := valid_format_activation_enforces_v2 expectedRepo rec hValid
  unfold verifyDowngradeGuard
  have hLt : 1 < rec.minWriteProtocolVersion := by unfold minWriteProtocolVersionV2 at hMin; omega
  simp [hPost, hLt]

/-- Pre-activation legacy v1 entries (`idx < activationLogIndex`) remain valid (zero-rewrite coexistence). -/
theorem pre_activation_v1_coexistence_allowed
    (activationIndex minWriteVersion entryIndex : Nat)
    (hPre : entryIndex < activationIndex) :
    verifyDowngradeGuard activationIndex minWriteVersion entryIndex 1 = .ok () := by
  unfold verifyDowngradeGuard
  have hNotGe : ¬ (entryIndex ≥ activationIndex) := by omega
  simp [hNotGe]

/-- Theorem 44 (Invariant 4c — Monotonic Ratchet Rejects Omission, Lowered Min-Version,
    Retroactive Activation-Index Shift, and Protocol Version Downgrade): -/
theorem ratchet_rejects_omitted_activation
    (prevVersion : Option Nat) (prevAct : FormatActivationRecord) (newVersion : Nat)
    (hSupported : newVersion = 1 ∨ newVersion = 2)
    (hNoVerDown : ∀ pv, prevVersion = some pv → newVersion ≥ pv) :
    verifyFormatActivationRatchet prevVersion (some prevAct) newVersion none =
      .error .protocolDowngradeForbidden := by
  unfold verifyFormatActivationRatchet
  rcases hSupported with rfl | rfl
  · cases prevVersion with
    | none => simp
    | some pv =>
      have hGe := hNoVerDown pv rfl
      have hNotLt : ¬ (1 < pv) := by omega
      simp [hNotLt]
  · cases prevVersion with
    | none => simp
    | some pv =>
      have hGe := hNoVerDown pv rfl
      have hNotLt : ¬ (2 < pv) := by omega
      simp [hNotLt]

theorem ratchet_rejects_weakened_activation
    (prevVersion : Option Nat) (prevAct newAct : FormatActivationRecord)
    (hNoVerDown : ∀ pv, prevVersion = some pv → 2 ≥ pv)
    (hWeak :
      newAct.minWriteProtocolVersion < prevAct.minWriteProtocolVersion ∨
      newAct.activationLogIndex > prevAct.activationLogIndex) :
    verifyFormatActivationRatchet prevVersion (some prevAct) 2 (some newAct) =
      .error .protocolDowngradeForbidden := by
  unfold verifyFormatActivationRatchet
  cases prevVersion with
  | none =>
    rcases hWeak with hMin | hIdx
    · simp [hMin]
    · simp [hIdx]
  | some pv =>
    have hGe := hNoVerDown pv rfl
    have hNotLt : ¬ (2 < pv) := by omega
    rcases hWeak with hMin | hIdx
    · simp [hNotLt, hMin]
    · simp [hNotLt, hIdx]

theorem ratchet_rejects_protocol_v2_to_v1_downgrade
    (prevAct newAct : Option FormatActivationRecord) :
    verifyFormatActivationRatchet (some 2) prevAct 1 newAct =
      .error .protocolDowngradeForbidden := by
  unfold verifyFormatActivationRatchet
  cases newAct <;> simp

/-- Theorem 45 (Invariant 4d — Transitive Monotonicity Across Arbitrary Watermark Update Chains):
    Once a replica/client watermark observes an active `FormatActivationRecord` `act0` with
    `act0.minWriteProtocolVersion ≥ 2`, ANY arbitrarily long sequence of accepted sync updates
    preserves an active `FormatActivationRecord` `actFinal` with
    `actFinal.minWriteProtocolVersion ≥ act0.minWriteProtocolVersion` and
    `actFinal.activationLogIndex ≤ act0.activationLogIndex`, so EVERY post-activation v1 write
    at `idx ≥ act0.activationLogIndex` remains permanently rejected! -/
theorem watermark_step_monotonic
    (w w' : ReplicaProtocolWatermark) (act0 : FormatActivationRecord)
    (newVer : Nat) (newAct : Option FormatActivationRecord)
    (hAct0 : w.activation = some act0)
    (hStep : advanceWatermark w newVer newAct = .ok w') :
    ∃ act', w'.activation = some act' ∧
      act'.minWriteProtocolVersion ≥ act0.minWriteProtocolVersion ∧
      act'.activationLogIndex ≤ act0.activationLogIndex := by
  unfold advanceWatermark at hStep
  cases hR : verifyFormatActivationRatchet w.protocolVersion w.activation newVer newAct with
  | error e => simp [hR] at hStep
  | ok u =>
    simp only [hR, Except.ok.injEq] at hStep
    subst hStep
    unfold verifyFormatActivationRatchet at hR
    rw [hAct0] at hR
    split at hR; · cases hR
    split at hR; · cases hR
    cases hPrevV : w.protocolVersion with
    | none =>
      simp only [hPrevV, Bool.false_eq_true, ↓reduceIte] at hR
      cases newAct with
      | none => cases hR
      | some na =>
        dsimp only at hR
        split at hR
        · cases hR
        · rename_i hNotWeak
          have h1 : ¬ (na.minWriteProtocolVersion < act0.minWriteProtocolVersion) := by
            intro hLt; exact hNotWeak (by simp [hLt])
          have h2 : ¬ (na.activationLogIndex > act0.activationLogIndex) := by
            intro hGt; exact hNotWeak (by simp [hGt])
          exact ⟨na, rfl, by omega, by omega⟩
    | some pv =>
      simp only [hPrevV] at hR
      split at hR; · cases hR
      cases newAct with
      | none => cases hR
      | some na =>
        dsimp only at hR
        split at hR
        · cases hR
        · rename_i hNotWeak
          have h1 : ¬ (na.minWriteProtocolVersion < act0.minWriteProtocolVersion) := by
            intro hLt; exact hNotWeak (by simp [hLt])
          have h2 : ¬ (na.activationLogIndex > act0.activationLogIndex) := by
            intro hGt; exact hNotWeak (by simp [hGt])
          exact ⟨na, rfl, by omega, by omega⟩

theorem watermark_chain_monotonic_activation
    (updates : List (Nat × Option FormatActivationRecord))
    (w0 wFinal : ReplicaProtocolWatermark) (act0 : FormatActivationRecord)
    (hAct0 : w0.activation = some act0)
    (hChain : advanceWatermarkChain w0 updates = .ok wFinal) :
    ∃ actFinal, wFinal.activation = some actFinal ∧
      actFinal.minWriteProtocolVersion ≥ act0.minWriteProtocolVersion ∧
      actFinal.activationLogIndex ≤ act0.activationLogIndex ∧
      (act0.minWriteProtocolVersion ≥ minWriteProtocolVersionV2 →
        ∀ idx, idx ≥ act0.activationLogIndex →
          verifyDowngradeGuard actFinal.activationLogIndex actFinal.minWriteProtocolVersion idx 1 =
            .error .protocolDowngradeForbidden) := by
  induction updates generalizing w0 act0 with
  | nil =>
    simp only [advanceWatermarkChain, Except.ok.injEq] at hChain
    subst hChain
    refine ⟨act0, hAct0, Nat.le_refl _, Nat.le_refl _, ?_⟩
    intro hMin idx hIdx
    unfold verifyDowngradeGuard
    have hLt : 1 < act0.minWriteProtocolVersion := by
      unfold minWriteProtocolVersionV2 at hMin; omega
    simp [hIdx, hLt]
  | cons hd tl ih =>
    rcases hd with ⟨ver, act⟩
    unfold advanceWatermarkChain at hChain
    cases hStep : advanceWatermark w0 ver act with
    | error e => simp [hStep] at hChain
    | ok w1 =>
      simp only [hStep] at hChain
      rcases watermark_step_monotonic w0 w1 act0 ver act hAct0 hStep with ⟨act1, hAct1, hMin1, hIdx1⟩
      rcases ih w1 act1 hAct1 hChain with ⟨actF, hActF, hMinF, hIdxF, _⟩
      refine ⟨actF, hActF, by omega, by omega, ?_⟩
      intro hMin idx hIdx
      unfold verifyDowngradeGuard
      have hGeF : idx ≥ actF.activationLogIndex := by omega
      have hLtF : 1 < actF.minWriteProtocolVersion := by
        unfold minWriteProtocolVersionV2 at hMin; omega
      simp [hGeF, hLtF]

/-- Theorem 46 (Invariant 4e — Verified Mixed Audit Log Has Zero Post-Activation v1 Entries): -/
private theorem verifyMixedAuditLogEntries_mem (act : FormatActivationRecord)
    (xs : List (MixedAuditEntry × Nat))
    (hOk : verifyMixedAuditLogEntries act xs = .ok ())
    (e : MixedAuditEntry) (idx : Nat) (hMem : (e, idx) ∈ xs) :
    verifyDowngradeGuard act.activationLogIndex act.minWriteProtocolVersion
      idx e.protocolVersion = .ok () := by
  induction xs with
  | nil => cases hMem
  | cons hd tl ih =>
    rcases hd with ⟨hdE, hdIdx⟩
    unfold verifyMixedAuditLogEntries at hOk
    cases hG : verifyDowngradeGuard act.activationLogIndex act.minWriteProtocolVersion
        hdIdx hdE.protocolVersion with
    | error err => simp [hG] at hOk
    | ok u =>
      simp only [hG] at hOk
      cases hMem with
      | head => exact hG
      | tail _ htl => exact ih hOk htl

theorem verified_mixed_log_forbids_post_activation_v1
    (expectedRepo : String) (act : FormatActivationRecord) (entries : List MixedAuditEntry)
    (hOk : verifyMixedAuditLogActivation expectedRepo (some act) entries = .ok ())
    (e : MixedAuditEntry) (idx : Nat) (hIn : (e, idx) ∈ entries.zipIdx)
    (hPost : idx ≥ act.activationLogIndex) :
    e.protocolVersion ≥ 2 ∧ ∀ i p, e ≠ .v1 i p := by
  unfold verifyMixedAuditLogActivation at hOk
  cases hAct : verifyFormatActivationRecord expectedRepo act with
  | error err => simp [hAct] at hOk
  | ok u =>
    simp only [hAct] at hOk
    have ⟨_, hMin, _, _, _⟩ := valid_format_activation_enforces_v2 expectedRepo act hAct
    have hGuard := verifyMixedAuditLogEntries_mem act entries.zipIdx hOk e idx hIn
    unfold verifyDowngradeGuard at hGuard
    have hGe : e.protocolVersion ≥ 2 := by
      by_cases hLt : e.protocolVersion < 2
      · have hLtMin : e.protocolVersion < act.minWriteProtocolVersion := by
          unfold minWriteProtocolVersionV2 at hMin; omega
        simp [hPost, hLtMin] at hGuard
      · omega
    refine ⟨hGe, ?_⟩
    intro i p hEq
    subst hEq
    simp [MixedAuditEntry.protocolVersion] at hGe

-- ============================================================================
-- Section 6: Constructive Realizability Witnesses (Non-Vacuity Checks)
-- Proves our admission and activation gates admit real valid protocol objects!
-- ============================================================================

private def sampleCleanPatch (pid actor nodeId : String) : SignedPatch :=
  {
    id := pid
    principal := { actorId := actor, actorType := .agent, delegatedBy := "op" }
    parents := []
    supersedes := []
    readDeps := []
    mutates := [.mutateBody nodeId "body" []]
    removedWitnesses := []
    coSigned := false
  }

private def sampleValidEnvelope : ChangeSetEnvelope :=
  {
    protocolVersion := 1
    changeSetId := "cs1_demo"
    header := {
      protocolVersion := 1
      repositoryWorkspaceId := "ket-ws-v1:repo"
      author := "alice"
      baseFrontier := "F0"
      memberCount := 2
      membersRoot := "root_demo"
      applicationConstraints := ApplicationConstraints.atomicDefault false
    }
    authorPublicKey := "pk_alice"
    authorSignatureValid := true
    cosignatures := []
  }

theorem atomic_landing_gate_is_satisfiable :
    admitAtomicLanding "ket-ws-v1:repo" "cs1_demo" true sampleValidEnvelope
      [sampleCleanPatch "p0" "alice" "fn_a", sampleCleanPatch "p1" "alice" "fn_b"]
      "root_demo" =
    .ok [sampleCleanPatch "p0" "alice" "fn_a", sampleCleanPatch "p1" "alice" "fn_b"] := rfl

theorem proposal_subset_gate_is_satisfiable :
    admitSubsetApplication "ket-ws-v1:repo" "cs1_demo" sampleValidEnvelope
      [{ index := 0, patch := sampleCleanPatch "p0" "alice" "fn_a", proofValid := true }]
      (.proposalApproval "prop-1" "prod" "F0" 1 {
        protocolVersion := 3
        repositoryWorkspaceId := "ket-ws-v1:repo"
        slug := "prop-1"
        revision := 1
        targetTrack := "prod"
        baseFrontier := "F0"
        approverId := "bob"
        approverPublicKey := "pk_bob"
        signatureValid := true
        selectedMembers := [{ changeSetId := "cs1_demo", memberIndex := 0, patchId := "p0" }]
      }) =
    .ok [sampleCleanPatch "p0" "alice" "fn_a"] := rfl

theorem format_activation_gate_is_satisfiable :
    verifyFormatActivationRecord "ket-ws-v1:repo" {
      protocolVersion := 1
      repositoryWorkspaceId := "ket-ws-v1:repo"
      activationLogIndex := 10
      minWriteProtocolVersion := 2
      prevTipHash := "tip_9"
      authorizedBy := "bob"
      signerCanManagePolicy := true
      signatureValid := true
    } = .ok () := rfl

end KetSpec
