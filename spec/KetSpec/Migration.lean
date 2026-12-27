import KetSpec.Model

namespace KetSpec

inductive Language where
  | ts
  | py
  | go
  | rust
  deriving DecidableEq, Repr, BEq

inductive CanonicalType where
  | tInt
  | tFloat
  | tString
  | tBool
  | tNull
  | tList (elem : CanonicalType)
  deriving DecidableEq, Repr, BEq

structure CanonicalContract where
  params : List (String × CanonicalType)
  returns : CanonicalType
  deriving DecidableEq, Repr, BEq

/-- Language-agnostic input/output witness executable against ANY language adapter. -/
structure DataWitness where
  id : WitnessID
  inputJson : String
  expectedOutputJson : String
  deriving DecidableEq, Repr, BEq

/-- Contract digests for both sides of a bilingual migration pair. -/
structure ContractHashes where
  sourceContractHash : String
  targetContractHash : String
  deriving DecidableEq, Repr, BEq

/--
  Cryptographic freshness evidence binding a verified bilingual migration to the exact
  source body, target body, both contracts, and the executed DataWitness identifiers.
-/
structure EquivalenceEvidence where
  sourceHash : String
  targetHash : String
  contractHashes : ContractHashes
  executedDataWitnesses : List WitnessID
  deriving DecidableEq, Repr, BEq

/-- Live semantic graph snapshot for a migrating source/target pair. -/
structure LivePairState where
  sourceExists : Bool
  targetExists : Bool
  liveSourceBodyHash : String
  liveTargetBodyHash : String
  liveSourceContractHash : String
  liveTargetContractHash : String
  deriving DecidableEq, Repr, BEq

inductive MigrationStatus where
  | unmigrated
  | draft
  | equivalent (evidence : EquivalenceEvidence)
  | stale (oldHash : String) (newHash : String)
  | cutover
  deriving DecidableEq, Repr, BEq

structure BilingualNode where
  nodeId : NodeID
  targetNodeId : Option NodeID
  sourceLang : Language
  targetLang : Language
  sourceBodyHash : String
  targetBodyHash : Option String
  sourceContractHash : String
  targetContractHash : Option String
  contract : CanonicalContract
  status : MigrationStatus
  dataWitnesses : List DataWitness
  deriving DecidableEq, Repr, BEq

/-- Every stored DataWitness must appear in the executed witness set. -/
def allDataWitnessesExecuted (witnesses : List DataWitness) (executed : List WitnessID) : Bool :=
  witnesses.all (fun w => executed.contains w.id)

/-- Freshness predicate for equivalence evidence against the live source and target graph nodes. -/
def evidenceFreshFor (n : BilingualNode) (live : LivePairState) (ev : EquivalenceEvidence) : Bool :=
  live.sourceExists &&
  live.targetExists &&
  n.targetNodeId.isSome &&
  (ev.sourceHash == live.liveSourceBodyHash) &&
  (ev.targetHash == live.liveTargetBodyHash) &&
  (ev.contractHashes.sourceContractHash == live.liveSourceContractHash) &&
  (ev.contractHashes.targetContractHash == live.liveTargetContractHash) &&
  allDataWitnessesExecuted n.dataWitnesses ev.executedDataWitnesses

/--
  Record the result of cross-language differential verification + DataWitness execution.
  Marks the target twin `equivalent` with bound `(sourceHash, targetHash, contractHashes, executedDataWitnesses)`
  ONLY if every check passed, both live source and live target exist, and every stored DataWitness was executed.
-/
def verifyEquivalence
    (n : BilingualNode)
    (live : LivePairState)
    (executedWitnesses : List WitnessID)
    (allChecksPassed : Bool) : BilingualNode :=
  let updated := {
    n with
    sourceBodyHash := if live.sourceExists then live.liveSourceBodyHash else n.sourceBodyHash
    targetBodyHash := if live.targetExists then some live.liveTargetBodyHash else none
    sourceContractHash := if live.sourceExists then live.liveSourceContractHash else n.sourceContractHash
    targetContractHash := if live.targetExists then some live.liveTargetContractHash else none
  }
  if allChecksPassed &&
      live.sourceExists &&
      live.targetExists &&
      n.targetNodeId.isSome &&
      allDataWitnessesExecuted n.dataWitnesses executedWitnesses then
    let ev : EquivalenceEvidence := {
      sourceHash := live.liveSourceBodyHash
      targetHash := live.liveTargetBodyHash
      contractHashes := {
        sourceContractHash := live.liveSourceContractHash
        targetContractHash := live.liveTargetContractHash
      }
      executedDataWitnesses := executedWitnesses
    }
    { updated with status := .equivalent ev }
  else
    { updated with status := .draft }

/--
  Moving-target detector: when an agent mutates the source-language implementation
  (`newHash ≠ n.sourceBodyHash`), any previously verified twin immediately becomes `stale`!
-/
def onSourceMutated (n : BilingualNode) (newHash : String) : BilingualNode :=
  if newHash == n.sourceBodyHash then
    n
  else
    match n.status with
    | .equivalent ev =>
      { n with sourceBodyHash := newHash, status := .stale ev.sourceHash newHash }
    | .stale oldHash _ =>
      { n with sourceBodyHash := newHash, status := .stale oldHash newHash }
    | _ =>
      { n with sourceBodyHash := newHash }

/--
  Target-drift detector: when an agent mutates the target-language implementation
  (`some newTargetHash ≠ n.targetBodyHash`), any previously verified twin immediately becomes `stale`!
-/
def onTargetMutated (n : BilingualNode) (newTargetHash : String) : BilingualNode :=
  if n.targetBodyHash == some newTargetHash then
    n
  else
    match n.status with
    | .equivalent ev =>
      { n with targetBodyHash := some newTargetHash, status := .stale ev.targetHash newTargetHash }
    | .stale oldHash _ =>
      { n with targetBodyHash := some newTargetHash, status := .stale oldHash newTargetHash }
    | _ =>
      { n with targetBodyHash := some newTargetHash }

/--
  Bottom-up leaf-to-root cutover transition:
  Permitted ONLY when BOTH live source and live target exist, all dependencies have cut over,
  and the stored equivalence evidence is freshly valid for the current live source/target hashes,
  both contract hashes, and all stored DataWitnesses.
-/
def cutoverNode (n : BilingualNode) (live : LivePairState) (depsCutover : Bool) : BilingualNode :=
  match n.status with
  | .equivalent ev =>
    if depsCutover && evidenceFreshFor n live ev then
      { n with status := .cutover }
    else
      n
  | _ => n

/--
  Theorem 20 (Fresh Bottom-Up Cutover Safety):
  No non-cutover node can transition to `.cutover` unless it holds `.equivalent ev`,
  all dependencies are cut over, and `evidenceFreshFor n live ev = true`.
-/
theorem cutover_requires_fresh_equivalence (n : BilingualNode) (live : LivePairState) (depsOk : Bool)
    (hNotYet : n.status ≠ .cutover)
    (hCut : (cutoverNode n live depsOk).status = .cutover) :
    ∃ ev, n.status = .equivalent ev ∧ depsOk = true ∧ evidenceFreshFor n live ev = true := by
  unfold cutoverNode at hCut
  cases hSt : n.status with
  | unmigrated =>
    simp [hSt] at hCut
  | draft =>
    simp [hSt] at hCut
  | stale h1 h2 =>
    simp [hSt] at hCut
  | cutover =>
    exact absurd hSt hNotYet
  | equivalent ev =>
    cases hD : depsOk <;> cases hF : evidenceFreshFor n live ev
    · simp [hSt, hD, hF] at hCut
    · simp [hSt, hD, hF] at hCut
    · simp [hSt, hD, hF] at hCut
    · exact ⟨ev, rfl, rfl, hF⟩

/--
  Theorem 21 (Moving-Target Source Invalidation):
  If a node's target twin was `.equivalent ev` and the source implementation changes
  (`newHash ≠ n.sourceBodyHash`), the twin IMMEDIATELY transitions to `.stale`.
-/
theorem source_mutation_invalidates_equivalence (n : BilingualNode) (ev : EquivalenceEvidence) (newHash : String)
    (hEq : n.status = .equivalent ev)
    (hDiff : newHash ≠ n.sourceBodyHash) :
    (onSourceMutated n newHash).status = .stale ev.sourceHash newHash := by
  unfold onSourceMutated
  have hBeqFalse : (newHash == n.sourceBodyHash) = false := beq_false_of_ne hDiff
  simp [hBeqFalse, hEq]

/-- Theorem 22 (Stale Cutover Prevention): A stale target twin can NEVER cut over until re-verified. -/
theorem stale_node_cannot_cutover (n : BilingualNode) (live : LivePairState) (depsOk : Bool) (h1 h2 : String)
    (hStale : n.status = .stale h1 h2) :
    (cutoverNode n live depsOk).status ≠ .cutover := by
  unfold cutoverNode
  simp [hStale]

/-- Theorem 23 (Differential Gate Soundness): Any failing verification blocks equivalence sign-off. -/
theorem failed_witness_blocks_equivalence
    (n : BilingualNode) (live : LivePairState) (executed : List WitnessID) (ev : EquivalenceEvidence) :
    (verifyEquivalence n live executed false).status ≠ .equivalent ev := by
  simp [verifyEquivalence]

/--
  Theorem 24 (Target-Drift Invalidation):
  If a node's target twin was `.equivalent ev` and the target implementation mutates
  (`n.targetBodyHash ≠ some newTargetHash`), the twin IMMEDIATELY transitions to `.stale`.
-/
theorem target_mutation_invalidates_equivalence
    (n : BilingualNode) (ev : EquivalenceEvidence) (newTargetHash : String)
    (hEq : n.status = .equivalent ev)
    (hDiff : n.targetBodyHash ≠ some newTargetHash) :
    (onTargetMutated n newTargetHash).status = .stale ev.targetHash newTargetHash := by
  unfold onTargetMutated
  have hBeqFalse : (n.targetBodyHash == some newTargetHash) = false := beq_false_of_ne hDiff
  simp [hBeqFalse, hEq]

/--
  Theorem 25 (Target Drift Blocks Cutover):
  If the live target implementation hash differs from `ev.targetHash`, cutover MUST fail.
-/
theorem target_drift_blocks_cutover
    (n : BilingualNode) (live : LivePairState) (depsOk : Bool) (ev : EquivalenceEvidence)
    (hEq : n.status = .equivalent ev)
    (hDrift : ev.targetHash ≠ live.liveTargetBodyHash) :
    (cutoverNode n live depsOk).status ≠ .cutover := by
  unfold cutoverNode
  have hBeqFalse : (ev.targetHash == live.liveTargetBodyHash) = false := beq_false_of_ne hDrift
  simp [hEq, evidenceFreshFor, hBeqFalse]

/--
  Theorem 26 (Missing Source or Target Blocks Cutover):
  A non-cutover node can NEVER cut over if either the live source node or live target node is missing.
-/
theorem missing_source_or_target_blocks_cutover
    (n : BilingualNode) (live : LivePairState) (depsOk : Bool)
    (hNotYet : n.status ≠ .cutover)
    (hMissing : live.sourceExists = false ∨ live.targetExists = false) :
    (cutoverNode n live depsOk).status ≠ .cutover := by
  unfold cutoverNode
  cases hSt : n.status with
  | unmigrated =>
    simp [hSt]
  | draft =>
    simp [hSt]
  | stale h1 h2 =>
    simp [hSt]
  | cutover =>
    exact absurd hSt hNotYet
  | equivalent ev =>
    rcases hMissing with hSrc | hTgt
    · simp [hSt, evidenceFreshFor, hSrc]
    · simp [hSt, evidenceFreshFor, hTgt]

/--
  Theorem 27 (Unexecuted DataWitness Blocks Cutover):
  If any stored DataWitness was not executed in `ev.executedDataWitnesses`, cutover MUST fail.
-/
theorem unexecuted_data_witness_blocks_cutover
    (n : BilingualNode) (live : LivePairState) (depsOk : Bool) (ev : EquivalenceEvidence)
    (hEq : n.status = .equivalent ev)
    (hMissingWit : allDataWitnessesExecuted n.dataWitnesses ev.executedDataWitnesses = false) :
    (cutoverNode n live depsOk).status ≠ .cutover := by
  unfold cutoverNode
  simp [hEq, evidenceFreshFor, hMissingWit]

/--
  Theorem 28 (Contract Drift Blocks Cutover):
  If either the live source contract hash or live target contract hash drifted from `ev.contractHashes`,
  cutover MUST fail.
-/
theorem contract_drift_blocks_cutover
    (n : BilingualNode) (live : LivePairState) (depsOk : Bool) (ev : EquivalenceEvidence)
    (hEq : n.status = .equivalent ev)
    (hDrift :
      ev.contractHashes.sourceContractHash ≠ live.liveSourceContractHash ∨
      ev.contractHashes.targetContractHash ≠ live.liveTargetContractHash) :
    (cutoverNode n live depsOk).status ≠ .cutover := by
  unfold cutoverNode
  rcases hDrift with hSrcC | hTgtC
  · have hBeqFalse : (ev.contractHashes.sourceContractHash == live.liveSourceContractHash) = false :=
      beq_false_of_ne hSrcC
    simp [hEq, evidenceFreshFor, hBeqFalse]
  · have hBeqFalse : (ev.contractHashes.targetContractHash == live.liveTargetContractHash) = false :=
      beq_false_of_ne hTgtC
    simp [hEq, evidenceFreshFor, hBeqFalse]

/--
  Theorem 29 (Verification Soundness):
  `verifyEquivalence` produces `.equivalent ev` ONLY when checks passed, both live source
  and live target exist, the target is paired, and every stored DataWitness was executed.
-/
theorem verify_requires_live_pair_and_executed_witnesses
    (n : BilingualNode) (live : LivePairState) (executed : List WitnessID) (passed : Bool)
    (ev : EquivalenceEvidence)
    (hEq : (verifyEquivalence n live executed passed).status = .equivalent ev) :
    passed = true ∧
    live.sourceExists = true ∧
    live.targetExists = true ∧
    n.targetNodeId.isSome = true ∧
    allDataWitnessesExecuted n.dataWitnesses executed = true := by
  unfold verifyEquivalence at hEq
  by_cases hCond :
      (passed &&
        live.sourceExists &&
        live.targetExists &&
        n.targetNodeId.isSome &&
        allDataWitnessesExecuted n.dataWitnesses executed) = true
  · simp only [Bool.and_eq_true] at hCond
    exact ⟨hCond.1.1.1.1, hCond.1.1.1.2, hCond.1.1.2, hCond.1.2, hCond.2⟩
  · simp [hCond] at hEq

end KetSpec
