import KetSpec.Security

namespace KetSpec

/-- Each attempt compares the daemon's proposal with the locally rebound intent.
    A rejected signature can trigger another preparation against a newer Frontier. -/
def submitAgentAttempts (verify : SignedPatch → Bool) (pol : CapabilityPolicy)
    (pending : List SignedPatch) : List (SignedPatch × SignedPatch) → List SignedPatch
  | [] => pending
  | (expected, proposal) :: rest =>
    if expected = proposal then
      if verify proposal then submitClientPatch verify pol false pending proposal
      else submitAgentAttempts verify pol pending rest
    else pending

/-- A retry cannot append an operation from an earlier failed preparation.
    At most one locally matched, authorized and verified patch can enter the queue. -/
theorem agent_attempts_preserve_intent (verify : SignedPatch → Bool) (pol : CapabilityPolicy)
    (pending : List SignedPatch) (attempts : List (SignedPatch × SignedPatch)) :
    submitAgentAttempts verify pol pending attempts = pending ∨
      ∃ p, (p, p) ∈ attempts ∧ verify p = true ∧ authorizePatch pol p = .allowed ∧
        submitAgentAttempts verify pol pending attempts = pending ++ [p] := by
  induction attempts with
  | nil => exact Or.inl rfl
  | cons attempt rest ih =>
    obtain ⟨expected, proposal⟩ := attempt
    simp only [submitAgentAttempts]
    by_cases matched : expected = proposal
    · subst expected
      by_cases valid : verify proposal = true
      · by_cases allowed : authorizePatch pol proposal = .allowed
        · exact Or.inr ⟨proposal, by simp, valid, allowed, by simp [submitClientPatch, valid, allowed]⟩
        · exact Or.inl (by simp [submitClientPatch, valid, allowed])
      · simp only [ite_eq_right valid]
        rcases ih with h | ⟨p, mem, sig, auth, result⟩
        · exact Or.inl h
        · exact Or.inr ⟨p, List.mem_cons_of_mem _ mem, sig, auth, result⟩
    · exact Or.inl (by simp [matched])

end KetSpec
