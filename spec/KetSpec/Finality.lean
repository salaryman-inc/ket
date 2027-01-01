import KetSpec.Security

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

/-- Replay remaining tentative patches in log order after dropping `badId`, cascadingly
    rolling back any subsequent tentative patch that cannot replay onto the surviving prefix.
    Matches `KetWorkspaceServer::rollback_probe` in `crates/ket-daemon/src/workspace/probes.rs`. -/
def rollbackTentativeList
    (canReplay : List SignedPatch → SignedPatch → Bool)
    (kept : List SignedPatch)
    (badId : PatchID) :
    List SignedPatch → List SignedPatch
  | [] => []
  | p :: rest =>
    if p.id == badId then
      rollbackTentativeList canReplay kept badId rest
    else if canReplay kept p then
      p :: rollbackTentativeList canReplay (kept ++ [p]) badId rest
    else
      rollbackTentativeList canReplay kept badId rest

/-- Loop-2 cascading tentative rollback / excision: drops `badId` and any dependent
    unreplayable tentative patches, crystallizes the counterexample witness, and
    NEVER alters the settled frontier `F_settled`. -/
def rollbackTentativeCascade
    (canReplay : List SignedPatch → SignedPatch → Bool)
    (st : FinalityState)
    (badId : PatchID)
    (reproWitness : WitnessID) :
    FinalityState :=
  {
    settled := st.settled
    tentative := rollbackTentativeList canReplay st.settled badId st.tentative
    crystallizedWitnesses := reproWitness :: st.crystallizedWitnesses
  }

/-- Single-patch tentative excision (special case of `rollbackTentativeCascade` when all
    other tentative patches are independent and replayable). -/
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

/-- Whether an active Lens must receive a live `DecoherenceEvent` when Loop-2 tentative
    rollback excises `badId`. -/
def needsDecoherenceAlert (lens : LensRecord) (badId : PatchID) : Bool :=
  match lens.mode with
  | .settled => false
  | .tentative => lens.pinnedTentative.contains badId

/-- Post-compromise security actor excision (`ket_excise_actor`):
    unlike Loop-2 tentative rollback, authorized security excision removes `M ∪ T`
    (the full order-sensitive causal taint closure of `badActor`) across BOTH
    `settled` and `tentative`, while preserving every clean settled and clean
    tentative patch. -/
def exciseActorFromFinality (st : FinalityState) (badActor : ActorID) : FinalityState :=
  let closure := taintClosure (st.settled ++ st.tentative) badActor
  {
    settled := st.settled.filter (fun p => !closure.contains p.id)
    tentative := st.tentative.filter (fun p => !closure.contains p.id)
    crystallizedWitnesses := st.crystallizedWitnesses
  }

private theorem rollbackTentativeList_all_replayable
    (kept : List SignedPatch) (badId : PatchID) (ts : List SignedPatch) :
    rollbackTentativeList (fun _ _ => true) kept badId ts =
    ts.filter (fun p => p.id != badId) := by
  induction ts generalizing kept with
  | nil => rfl
  | cons p rest ih =>
    unfold rollbackTentativeList
    cases hEq : (p.id == badId) <;> simp [hEq, bne, ih]

theorem rollback_cascade_all_replayable_eq_exciseTentative
    (st : FinalityState) (badId : PatchID) (reproWitness : WitnessID) :
    rollbackTentativeCascade (fun _ _ => true) st badId reproWitness =
    exciseTentative st badId reproWitness := by
  unfold rollbackTentativeCascade exciseTentative
  simp [rollbackTentativeList_all_replayable]

private theorem mem_rollbackTentativeList_imp
    (canReplay : List SignedPatch → SignedPatch → Bool)
    (kept : List SignedPatch) (badId : PatchID) (ts : List SignedPatch)
    (p : SignedPatch) (hMem : p ∈ rollbackTentativeList canReplay kept badId ts) :
    p ∈ ts ∧ p.id ≠ badId := by
  induction ts generalizing kept with
  | nil => cases hMem
  | cons hd tl ih =>
    unfold rollbackTentativeList at hMem
    split at hMem
    · have ⟨hIn, hNe⟩ := ih kept hMem
      exact ⟨List.mem_cons_of_mem hd hIn, hNe⟩
    · rename_i hNotBad
      split at hMem
      · cases hMem with
        | head =>
          refine ⟨List.mem_cons_self, ?_⟩
          intro hEq
          exact hNotBad (by simp [hEq])
        | tail _ htl =>
          have ⟨hIn, hNe⟩ := ih (kept ++ [hd]) htl
          exact ⟨List.mem_cons_of_mem hd hIn, hNe⟩
      · have ⟨hIn, hNe⟩ := ih kept hMem
        exact ⟨List.mem_cons_of_mem hd hIn, hNe⟩

private theorem mem_rollbackTentativeList_of_independent
    (canReplay : List SignedPatch → SignedPatch → Bool)
    (kept : List SignedPatch) (badId : PatchID) (ts : List SignedPatch)
    (p : SignedPatch) (hIn : p ∈ ts) (hNe : p.id ≠ badId)
    (hIndep : ∀ k, canReplay k p = true) :
    p ∈ rollbackTentativeList canReplay kept badId ts := by
  induction ts generalizing kept with
  | nil => cases hIn
  | cons hd tl ih =>
    unfold rollbackTentativeList
    cases hIn with
    | head =>
      have hNotEq : (p.id == badId) = false := by
        cases h : (p.id == badId)
        · rfl
        · exact absurd (eq_of_beq h) hNe
      simp [hNotEq, hIndep kept]
    | tail _ htl =>
      split
      · exact ih kept htl
      · split
        · exact List.mem_cons_of_mem hd (ih (kept ++ [hd]) htl)
        · exact ih kept htl

private theorem not_mem_rollbackTentativeList_of_unreplayable
    (canReplay : List SignedPatch → SignedPatch → Bool)
    (kept : List SignedPatch) (badId : PatchID) (ts : List SignedPatch)
    (p : SignedPatch)
    (hKeptClean : ∀ q ∈ kept, q.id ≠ badId)
    (hUnrep : ∀ k, (∀ q ∈ k, q.id ≠ badId) → canReplay k p = false) :
    p ∉ rollbackTentativeList canReplay kept badId ts := by
  induction ts generalizing kept with
  | nil => simp [rollbackTentativeList]
  | cons hd tl ih =>
    unfold rollbackTentativeList
    split
    · exact ih kept hKeptClean
    · rename_i hNotBad
      have hHdNe : hd.id ≠ badId := fun hEq => hNotBad (by simp [hEq])
      split
      · rename_i hCan
        intro hMem
        cases hMem with
        | head =>
          have hFalse := hUnrep kept hKeptClean
          rw [hFalse] at hCan
          cases hCan
        | tail _ htl =>
          have hNextClean : ∀ q ∈ kept ++ [hd], q.id ≠ badId := by
            intro q hq
            rw [List.mem_append] at hq
            rcases hq with hq | hq
            · exact hKeptClean q hq
            · simp only [List.mem_singleton] at hq
              subst hq
              exact hHdNe
          exact ih (kept ++ [hd]) hNextClean htl
      · exact ih kept hKeptClean

/-- Theorem 11 (Loop-2 Tentative Excision): Excising or cascadingly rolling back a failing
    tentative patch NEVER mutates the settled frontier `F_settled`. -/
theorem excision_preserves_settled_frontier (st : FinalityState) (badId : PatchID)
    (reproWitness : WitnessID) :
    (exciseTentative st badId reproWitness).settled = st.settled := rfl

theorem rollback_cascade_preserves_settled_frontier
    (canReplay : List SignedPatch → SignedPatch → Bool)
    (st : FinalityState) (badId : PatchID) (reproWitness : WitnessID) :
    (rollbackTentativeCascade canReplay st badId reproWitness).settled = st.settled := rfl

/-- Theorem 12: Default Lenses opened on `F_settled` are mathematically immune to Loop-2 tentative rollback. -/
theorem settled_lens_immune_to_excision (lens : LensRecord) (badId : PatchID)
    (hSettled : lens.mode = .settled) :
    needsDecoherenceAlert lens badId = false := by
  simp [needsDecoherenceAlert, hSettled]

/-- Theorem 13: Every opt-in tentative Lens pinned to an excised/rolled-back patch is guaranteed a live alert. -/
theorem tentative_lens_always_alerted (lens : LensRecord) (badId : PatchID)
    (hTent : lens.mode = .tentative) (hPinned : badId ∈ lens.pinnedTentative) :
    needsDecoherenceAlert lens badId = true := by
  simp only [needsDecoherenceAlert, hTent]
  exact List.elem_eq_true_of_mem hPinned

/-- Theorem 14: After cascading rollback, `badId` is strictly absent from `F_tentative`
    and its counterexample witness is crystallized. -/
theorem rollback_cascade_removes_target_and_records_witness
    (canReplay : List SignedPatch → SignedPatch → Bool)
    (st : FinalityState) (badId : PatchID) (reproWitness : WitnessID) :
    (∀ p ∈ (rollbackTentativeCascade canReplay st badId reproWitness).tentative, p.id ≠ badId) ∧
    reproWitness ∈ (rollbackTentativeCascade canReplay st badId reproWitness).crystallizedWitnesses := by
  constructor
  · intro p hp
    exact (mem_rollbackTentativeList_imp canReplay st.settled badId st.tentative p hp).2
  · simp [rollbackTentativeCascade]

theorem excised_patch_removed_and_witness_recorded (st : FinalityState) (badId : PatchID)
    (reproWitness : WitnessID) :
    (∀ p ∈ (exciseTentative st badId reproWitness).tentative, p.id ≠ badId) ∧
    reproWitness ∈ (exciseTentative st badId reproWitness).crystallizedWitnesses := by
  rw [← rollback_cascade_all_replayable_eq_exciseTentative]
  exact rollback_cascade_removes_target_and_records_witness (fun _ _ => true) st badId reproWitness

/-- Independent tentative patches (replayable without `badId`) always survive cascading rollback. -/
theorem rollback_cascade_preserves_independent_tentative
    (canReplay : List SignedPatch → SignedPatch → Bool)
    (st : FinalityState) (badId : PatchID) (reproWitness : WitnessID)
    (p : SignedPatch) (hIn : p ∈ st.tentative) (hNe : p.id ≠ badId)
    (hIndep : ∀ k, canReplay k p = true) :
    p ∈ (rollbackTentativeCascade canReplay st badId reproWitness).tentative :=
  mem_rollbackTentativeList_of_independent canReplay st.settled badId st.tentative p hIn hNe hIndep

/-- Dependent tentative patches that cannot replay without `badId` are cascadingly removed. -/
theorem rollback_cascade_removes_unreplayable_dependent
    (canReplay : List SignedPatch → SignedPatch → Bool)
    (st : FinalityState) (badId : PatchID) (reproWitness : WitnessID)
    (p : SignedPatch)
    (hSettledClean : ∀ q ∈ st.settled, q.id ≠ badId)
    (hUnrep : ∀ k, (∀ q ∈ k, q.id ≠ badId) → canReplay k p = false) :
    p ∉ (rollbackTentativeCascade canReplay st badId reproWitness).tentative :=
  not_mem_rollbackTentativeList_of_unreplayable
    canReplay st.settled badId st.tentative p hSettledClean hUnrep

/-- A worker may only complete the tentative patch it observed. Stale or
    duplicate completions leave the entire state alone. On failure, Loop-2
    cascades rollback over dependent unreplayable tentative patches while
    preserving `F_settled` and independent tentative patches. -/
def finishProbeCascade
    (canReplay : List SignedPatch → SignedPatch → Bool)
    (st : FinalityState) (id : PatchID) (failure : Option WitnessID) :
    FinalityState :=
  if st.tentative.any (fun p => p.id == id) then
    match failure with
    | some w => rollbackTentativeCascade canReplay st id w
    | none =>
      { st with
        settled := st.settled ++ st.tentative.filter (fun p => p.id == id)
        tentative := st.tentative.filter (fun p => p.id != id) }
  else st

def finishProbe (st : FinalityState) (id : PatchID) (failure : Option WitnessID) :
    FinalityState :=
  finishProbeCascade (fun _ _ => true) st id failure

theorem stale_probe_ignored
    (canReplay : List SignedPatch → SignedPatch → Bool)
    (st : FinalityState) (id : PatchID) (failure : Option WitnessID)
    (absent : st.tentative.any (fun p => p.id == id) = false) :
    finishProbeCascade canReplay st id failure = st := by
  simp [finishProbeCascade, absent]

theorem passing_probe_settles_target
    (canReplay : List SignedPatch → SignedPatch → Bool)
    (st : FinalityState) (p : SignedPatch)
    (pending : p ∈ st.tentative) :
    p ∈ (finishProbeCascade canReplay st p.id none).settled ∧
    p ∉ (finishProbeCascade canReplay st p.id none).tentative := by
  have present : st.tentative.any (fun q => q.id == p.id) = true :=
    List.any_eq_true.mpr ⟨p, pending, by simp⟩
  simp [finishProbeCascade, present, pending]

theorem failing_probe_preserves_settled
    (canReplay : List SignedPatch → SignedPatch → Bool)
    (st : FinalityState) (id : PatchID) (w : WitnessID) :
    (finishProbeCascade canReplay st id (some w)).settled = st.settled := by
  unfold finishProbeCascade
  split <;> rfl

/-- On probe completion, any other tentative patch that is independent of `id`
    (replayable without `id`) is preserved in `tentative`; dependent unreplayable
    tentative patches may be cascadingly rolled back when `failure = some w`. -/
theorem probe_preserves_independent_tentative
    (canReplay : List SignedPatch → SignedPatch → Bool)
    (st : FinalityState) (id : PatchID) (failure : Option WitnessID)
    (p : SignedPatch) (other : p.id ≠ id)
    (hIndep : ∀ k, canReplay k p = true) :
    p ∈ (finishProbeCascade canReplay st id failure).tentative ↔ p ∈ st.tentative := by
  unfold finishProbeCascade
  split
  · cases failure with
    | none =>
      simp [other]
    | some w =>
      constructor
      · intro hMem
        exact (mem_rollbackTentativeList_imp canReplay st.settled id st.tentative p hMem).1
      · intro hIn
        exact rollback_cascade_preserves_independent_tentative canReplay st id w p hIn other hIndep
  · rfl

-- ============================================================================
-- Post-Compromise Security Actor Excision Theorems (`ket_excise_actor`)
-- ============================================================================

/-- Security actor excision removes every patch in the compromised actor's taint closure
    from BOTH `settled` and `tentative`. -/
theorem actor_excision_removes_tainted (st : FinalityState) (badActor : ActorID)
    (p : SignedPatch)
    (hTainted : p.id ∈ taintClosure (st.settled ++ st.tentative) badActor) :
    p ∉ (exciseActorFromFinality st badActor).settled ∧
    p ∉ (exciseActorFromFinality st badActor).tentative := by
  simp [exciseActorFromFinality, hTainted]

/-- Every patch authored by the compromised actor (settled or tentative) is strictly removed. -/
theorem actor_excision_removes_bad_actor (st : FinalityState) (badActor : ActorID)
    (p : SignedPatch)
    (hIn : p ∈ st.settled ∨ p ∈ st.tentative)
    (hBad : p.principal.actorId = badActor) :
    p ∉ (exciseActorFromFinality st badActor).settled ∧
    p ∉ (exciseActorFromFinality st badActor).tentative := by
  have hLog : p ∈ st.settled ++ st.tentative := List.mem_append.mpr hIn
  have hTainted := taint_contains_all_malicious (st.settled ++ st.tentative) badActor p hLog hBad
  exact actor_excision_removes_tainted st badActor p hTainted

/-- Security actor excision preserves every clean settled patch in `settled`. -/
theorem actor_excision_preserves_clean_settled (st : FinalityState) (badActor : ActorID)
    (p : SignedPatch) (hSettled : p ∈ st.settled)
    (hClean : p.id ∉ taintClosure (st.settled ++ st.tentative) badActor) :
    p ∈ (exciseActorFromFinality st badActor).settled := by
  unfold exciseActorFromFinality
  rw [List.mem_filter]
  refine ⟨hSettled, ?_⟩
  cases hc : (taintClosure (st.settled ++ st.tentative) badActor).contains p.id
  · rfl
  · exact absurd (List.mem_of_elem_eq_true hc) hClean

/-- Security actor excision preserves every clean tentative patch in `tentative`. -/
theorem actor_excision_preserves_clean_tentative (st : FinalityState) (badActor : ActorID)
    (p : SignedPatch) (hTent : p ∈ st.tentative)
    (hClean : p.id ∉ taintClosure (st.settled ++ st.tentative) badActor) :
    p ∈ (exciseActorFromFinality st badActor).tentative := by
  unfold exciseActorFromFinality
  rw [List.mem_filter]
  refine ⟨hTent, ?_⟩
  cases hc : (taintClosure (st.settled ++ st.tentative) badActor).contains p.id
  · rfl
  · exact absurd (List.mem_of_elem_eq_true hc) hClean

/-- Security actor excision never promotes a tentative patch into `settled`. -/
theorem actor_excision_never_promotes_tentative_to_settled
    (st : FinalityState) (badActor : ActorID) (p : SignedPatch)
    (hRes : p ∈ (exciseActorFromFinality st badActor).settled) :
    p ∈ st.settled := by
  unfold exciseActorFromFinality at hRes
  exact (List.mem_filter.mp hRes).1

-- ============================================================================
-- Verified-Before-Publish Local Landing Finality Theorems (#403)
-- ============================================================================

/-- Outcome of isolated pre-publication verification (including configured behavioral probes). -/
inductive LocalVerificationOutcome where
  | passed
  | failed (reproWitness : WitnessID)
  | timedOut
  | cancelled
  | missingRunner
  deriving DecidableEq, Repr, BEq

/-- Commit-time revalidation gate checked under the workspace commit lock. -/
structure CommitRevalidation where
  candidateMatches : Bool
  authorityValid : Bool
  deriving DecidableEq, Repr, BEq

/-- Verified-before-publish local landing transition shared identically by standalone CLI,
    foreground MCP, and daemon/service modes.
    Blocks publication on any non-passing outcome (failure, timeout, cancellation, missing
    runner), stale candidate, revoked/expired authority, or unresolved legacy tentative
    records, and publishes passing patches directly into `settled` without ever creating
    a `tentative` record. -/
def publishVerifiedLocalLanding
    (st : FinalityState)
    (p : SignedPatch)
    (outcome : LocalVerificationOutcome)
    (reval : CommitRevalidation) :
    FinalityState :=
  if st.tentative.isEmpty && reval.candidateMatches && reval.authorityValid then
    match outcome with
    | .passed =>
      {
        settled := st.settled ++ [p]
        tentative := st.tentative
        crystallizedWitnesses := st.crystallizedWitnesses
      }
    | .failed _ => st
    | .timedOut => st
    | .cancelled => st
    | .missingRunner => st
  else
    st

/-- Theorem 15: New local landings NEVER introduce a `tentative` record. -/
theorem local_landing_never_creates_tentative
    (st : FinalityState) (p : SignedPatch)
    (outcome : LocalVerificationOutcome) (reval : CommitRevalidation) :
    (publishVerifiedLocalLanding st p outcome reval).tentative = st.tentative := by
  unfold publishVerifiedLocalLanding
  split
  · cases outcome <;> rfl
  · rfl

/-- Theorem 16: Any non-passing verification outcome (probe/test failure, timeout,
    cancellation, or missing runner) leaves the authoritative frontier completely unchanged. -/
theorem local_landing_blocks_unverified
    (st : FinalityState) (p : SignedPatch)
    (outcome : LocalVerificationOutcome) (reval : CommitRevalidation)
    (hNotPassed : outcome ≠ .passed) :
    publishVerifiedLocalLanding st p outcome reval = st := by
  unfold publishVerifiedLocalLanding
  split
  · cases outcome with
    | passed => exact absurd rfl hNotPassed
    | failed _ => rfl
    | timedOut => rfl
    | cancelled => rfl
    | missingRunner => rfl
  · rfl

/-- Theorem 17: Commit-time candidate mismatch (e.g. concurrent frontier advance)
    blocks publication without mutating the authoritative frontier. -/
theorem local_landing_requires_candidate_revalidation
    (st : FinalityState) (p : SignedPatch)
    (outcome : LocalVerificationOutcome) (reval : CommitRevalidation)
    (hStale : reval.candidateMatches = false) :
    publishVerifiedLocalLanding st p outcome reval = st := by
  simp [publishVerifiedLocalLanding, hStale]

/-- Theorem 18: Commit-time authority failure (e.g. actor revocation or certificate expiry)
    blocks publication without mutating the authoritative frontier. -/
theorem local_landing_requires_authority_revalidation
    (st : FinalityState) (p : SignedPatch)
    (outcome : LocalVerificationOutcome) (reval : CommitRevalidation)
    (hUnauth : reval.authorityValid = false) :
    publishVerifiedLocalLanding st p outcome reval = st := by
  simp [publishVerifiedLocalLanding, hUnauth]

/-- Theorem 19: Unresolved legacy tentative records block new local landings until
    safely resolved on upgrade. -/
theorem local_landing_blocks_unresolved_legacy_tentative
    (st : FinalityState) (p : SignedPatch)
    (outcome : LocalVerificationOutcome) (reval : CommitRevalidation)
    (hLegacy : st.tentative.isEmpty = false) :
    publishVerifiedLocalLanding st p outcome reval = st := by
  simp [publishVerifiedLocalLanding, hLegacy]

/-- Theorem 20: A verified local landing with valid commit revalidation and no unresolved
    legacy tentative records advances directly into `settled` with an empty `tentative` set. -/
theorem local_landing_publishes_directly_settled
    (st : FinalityState) (p : SignedPatch)
    (hNoLegacy : st.tentative = []) :
    let next := publishVerifiedLocalLanding st p .passed { candidateMatches := true, authorityValid := true }
    p ∈ next.settled ∧ next.tentative = [] := by
  simp [publishVerifiedLocalLanding, hNoLegacy]

/-- Theorem 21: Verified local landings never remove previously settled patches. -/
theorem local_landing_preserves_existing_settled
    (st : FinalityState) (p q : SignedPatch)
    (outcome : LocalVerificationOutcome) (reval : CommitRevalidation)
    (hIn : q ∈ st.settled) :
    q ∈ (publishVerifiedLocalLanding st p outcome reval).settled := by
  unfold publishVerifiedLocalLanding
  split
  · cases outcome with
    | passed => simp [hIn]
    | failed _ => exact hIn
    | timedOut => exact hIn
    | cancelled => exact hIn
    | missingRunner => exact hIn
  · exact hIn

end KetSpec
