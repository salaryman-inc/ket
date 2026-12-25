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

inductive MigrationStatus where
  | unmigrated
  | draft
  | equivalent (verifiedSourceHash : String)
  | stale (verifiedSourceHash : String) (currentSourceHash : String)
  | cutover
  deriving DecidableEq, Repr, BEq

structure BilingualNode where
  nodeId : NodeID
  sourceLang : Language
  targetLang : Language
  sourceBodyHash : String
  contract : CanonicalContract
  status : MigrationStatus
  dataWitnesses : List DataWitness
  deriving DecidableEq, Repr, BEq

/--
  Record the result of cross-language differential fuzzing + DataWitness execution.
  Marks the target twin `equivalent` to `n.sourceBodyHash` ONLY if every check passed.
-/
def verifyEquivalence (n : BilingualNode) (allWitnessesPassed : Bool) : BilingualNode :=
  if allWitnessesPassed then
    { n with status := .equivalent n.sourceBodyHash }
  else
    { n with status := .draft }

/--
  Moving-target detector: when an agent mutates the source-language implementation
  (`newHash ≠ n.sourceBodyHash`), any previously verified twin immediately becomes `stale`!
-/
def onSourceMutated (n : BilingualNode) (newHash : String) : BilingualNode :=
  if newHash == n.sourceBodyHash then
    n
  else
    match n.status with
    | .equivalent verifiedHash =>
      { n with sourceBodyHash := newHash, status := .stale verifiedHash newHash }
    | .stale verifiedHash _ =>
      { n with sourceBodyHash := newHash, status := .stale verifiedHash newHash }
    | _ =>
      { n with sourceBodyHash := newHash }

/--
  Bottom-up leaf-to-root cutover transition:
  Permitted ONLY when the target twin is freshly `equivalent` to the CURRENT `sourceBodyHash`
  AND all dependency nodes have already cut over (`depsCutover = true`).
-/
def cutoverNode (n : BilingualNode) (depsCutover : Bool) : BilingualNode :=
  if depsCutover = true ∧ n.status = .equivalent n.sourceBodyHash then
    { n with status := .cutover }
  else
    n

/--
  Theorem 20 (Fresh Bottom-Up Cutover Safety):
  No non-cutover node can transition to `.cutover` unless its target twin is freshly
  `.equivalent` to the current `sourceBodyHash` AND all dependencies are already cut over.
-/
theorem cutover_requires_fresh_equivalence (n : BilingualNode) (depsOk : Bool)
    (hNotYet : n.status ≠ .cutover)
    (hCut : (cutoverNode n depsOk).status = .cutover) :
    n.status = .equivalent n.sourceBodyHash ∧ depsOk = true := by
  unfold cutoverNode at hCut
  by_cases hCond : depsOk = true ∧ n.status = .equivalent n.sourceBodyHash
  · exact ⟨hCond.2, hCond.1⟩
  · simp [hCond] at hCut
    exact absurd hCut hNotYet

/--
  Theorem 21 (Moving-Target Invalidation):
  If a node's target twin was `.equivalent` to `sourceBodyHash` and the source language
  changes (`newHash ≠ sourceBodyHash`), the twin IMMEDIATELY transitions to `.stale`.
-/
theorem source_mutation_invalidates_equivalence (n : BilingualNode) (newHash : String)
    (hEq : n.status = .equivalent n.sourceBodyHash)
    (hDiff : newHash ≠ n.sourceBodyHash) :
    (onSourceMutated n newHash).status = .stale n.sourceBodyHash newHash := by
  unfold onSourceMutated
  have hBeqFalse : (newHash == n.sourceBodyHash) = false := beq_false_of_ne hDiff
  simp [hBeqFalse, hEq]

/-- Theorem 22 (Stale Cutover Prevention): A stale target twin can NEVER cut over until re-verified. -/
theorem stale_node_cannot_cutover (n : BilingualNode) (depsOk : Bool) (h1 h2 : String)
    (hStale : n.status = .stale h1 h2) :
    (cutoverNode n depsOk).status ≠ .cutover := by
  unfold cutoverNode
  simp [hStale]

/-- Theorem 23 (Differential Gate Soundness): Any failing cross-language witness blocks equivalence sign-off. -/
theorem failed_witness_blocks_equivalence (n : BilingualNode) :
    (verifyEquivalence n false).status ≠ .equivalent n.sourceBodyHash := by
  simp [verifyEquivalence]

end KetSpec
