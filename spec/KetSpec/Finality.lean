import KetSpec.Model

namespace KetSpec

inductive LensMode where
  | settled
  | tentative
  deriving DecidableEq, Repr, BEq

structure LensRecord where
  id : String
  mode : LensMode
  pinnedTentative : List PatchID
  deriving DecidableEq, Repr, BEq

structure FinalityState where
  settled : List SignedPatch
  tentative : List SignedPatch
  crystallizedWitnesses : List WitnessID
  deriving DecidableEq, Repr, BEq

/-- Algebraically excise a failing tentative patch and crystallize its counterexample witness. -/
def exciseTentative (st : FinalityState) (badId : PatchID) (reproWitness : WitnessID) :
    FinalityState :=
  {
    settled := st.settled
    tentative := st.tentative.filter (fun p => p.id != badId)
    crystallizedWitnesses := reproWitness :: st.crystallizedWitnesses
  }

/-- Promote all surviving tentative patches to the finalized `settled` frontier. -/
def settleTentative (st : FinalityState) : FinalityState :=
  {
    settled := st.settled ++ st.tentative
    tentative := []
    crystallizedWitnesses := st.crystallizedWitnesses
  }

/-- Whether an active Lens must receive a live `DecoherenceEvent` when `badId` is excised. -/
def needsDecoherenceAlert (lens : LensRecord) (badId : PatchID) : Bool :=
  match lens.mode with
  | .settled => false
  | .tentative => lens.pinnedTentative.contains badId

/-- Theorem 11: Excising a buggy tentative patch NEVER mutates the settled frontier `F_settled`. -/
theorem excision_preserves_settled_frontier (st : FinalityState) (badId : PatchID)
    (reproWitness : WitnessID) :
    (exciseTentative st badId reproWitness).settled = st.settled := rfl

/-- Theorem 12: Default Lenses opened on `F_settled` are mathematically immune to tentative excision. -/
theorem settled_lens_immune_to_excision (lens : LensRecord) (badId : PatchID)
    (hSettled : lens.mode = .settled) :
    needsDecoherenceAlert lens badId = false := by
  simp [needsDecoherenceAlert, hSettled]

/-- Theorem 13: Every opt-in tentative Lens pinned to an excised patch is guaranteed a live alert. -/
theorem tentative_lens_always_alerted (lens : LensRecord) (badId : PatchID)
    (hTent : lens.mode = .tentative) (hPinned : badId ∈ lens.pinnedTentative) :
    needsDecoherenceAlert lens badId = true := by
  simp only [needsDecoherenceAlert, hTent]
  exact List.elem_eq_true_of_mem hPinned

/-- Theorem 14: After excision, the bad patch is strictly absent from `F_tentative` and its witness is crystallized. -/
theorem excised_patch_removed_and_witness_recorded (st : FinalityState) (badId : PatchID)
    (reproWitness : WitnessID) :
    (∀ p ∈ (exciseTentative st badId reproWitness).tentative, p.id ≠ badId) ∧
    reproWitness ∈ (exciseTentative st badId reproWitness).crystallizedWitnesses := by
  constructor
  · intro p hp
    unfold exciseTentative at hp
    rw [List.mem_filter] at hp
    intro heq
    have hne := hp.2
    simp [heq] at hne
  · simp [exciseTentative]

/-- A worker may only complete the tentative patch it observed. Stale or
    duplicate completions leave the entire state alone. -/
def finishProbe (st : FinalityState) (id : PatchID) (failure : Option WitnessID) :
    FinalityState :=
  if st.tentative.any (fun p => p.id == id) then
    match failure with
    | some w => exciseTentative st id w
    | none =>
      { st with
        settled := st.settled ++ st.tentative.filter (fun p => p.id == id)
        tentative := st.tentative.filter (fun p => p.id != id) }
  else st

theorem stale_probe_ignored (st : FinalityState) (id : PatchID) (failure : Option WitnessID)
    (absent : st.tentative.any (fun p => p.id == id) = false) :
    finishProbe st id failure = st := by
  simp [finishProbe, absent]

theorem passing_probe_settles_target (st : FinalityState) (p : SignedPatch)
    (pending : p ∈ st.tentative) :
    p ∈ (finishProbe st p.id none).settled ∧
    p ∉ (finishProbe st p.id none).tentative := by
  have present : st.tentative.any (fun q => q.id == p.id) = true :=
    List.any_eq_true.mpr ⟨p, pending, by simp⟩
  simp [finishProbe, present, pending]

theorem failing_probe_preserves_settled (st : FinalityState) (id : PatchID) (w : WitnessID) :
    (finishProbe st id (some w)).settled = st.settled := by
  unfold finishProbe
  split <;> rfl

theorem probe_preserves_other_tentative (st : FinalityState) (id : PatchID)
    (failure : Option WitnessID) (p : SignedPatch) (other : p.id ≠ id) :
    p ∈ (finishProbe st id failure).tentative ↔ p ∈ st.tentative := by
  unfold finishProbe
  split
  · cases failure <;> simp [exciseTentative, other]
  · rfl

end KetSpec
