import KetSpec.Security

namespace KetSpec

/-- Scope checks on the bound operations and target track.
    Revocation and approval requirements are independent of node/effect permissions. -/
def admitScoped (repo cert : CapabilityPolicy) (patch : SignedPatch)
    (revoked repoApproval certApproval : Bool) (modules : List String)
    (allowedModules allowedTracks : List String) (track : String) : Prop :=
  revoked = false ∧
  ((repoApproval || certApproval) = true → patch.coSigned = true) ∧
  ("*" ∈ allowedTracks ∨ track ∈ allowedTracks) ∧
  (∀ m ∈ modules, "*" ∈ allowedModules ∨ m ∈ allowedModules) ∧
  authorizePatch repo patch = .allowed ∧ authorizePatch cert patch = .allowed

theorem scope_cannot_grant_repository_denial (repo cert : CapabilityPolicy)
    (patch : SignedPatch) (r a b : Bool) (ms am at_ : List String) (track : String)
    (h : admitScoped repo cert patch r a b ms am at_ track) :
    authorizePatch repo patch = .allowed ∧ authorizePatch cert patch = .allowed :=
  h.2.2.2.2

theorem scoped_admission_requires_active_actor (repo cert : CapabilityPolicy)
    (patch : SignedPatch) (a b : Bool) (ms am at_ : List String) (track : String) :
    ¬admitScoped repo cert patch true a b ms am at_ track := by
  intro h
  cases h.1

theorem either_approval_gate_requires_cosign (repo cert : CapabilityPolicy)
    (patch : SignedPatch) (r a b : Bool) (ms am at_ : List String) (track : String)
    (h : admitScoped repo cert patch r a b ms am at_ track)
    (gated : a = true ∨ b = true) : patch.coSigned = true :=
  h.2.1 (by rcases gated with ha | hb <;> simp [*])

/-- Each serialized reservation reads the durable next index, permits skipping
    leaves and commits the successor before the signature can be emitted. -/
def reserveLeaf (disk cached : Nat) : Nat × Nat :=
  let leaf := max disk cached
  (leaf, leaf + 1)

theorem later_reservation_cannot_reuse_leaf (disk cached disk' cached' : Nat)
    (committed : (reserveLeaf disk cached).2 ≤ disk') :
    (reserveLeaf disk cached).1 < (reserveLeaf disk' cached').1 := by
  unfold reserveLeaf at *
  simp only at *
  omega

end KetSpec
