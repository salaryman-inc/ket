import KetSpec.Security

namespace KetSpec

/-- Scope checks on the bound operations and target environment.
    Revocation and approval requirements are independent of node/effect permissions. -/
def admitScoped (repo cert : CapabilityPolicy) (patch : SignedPatch)
    (revoked repoApproval certApproval : Bool) (modules : List String)
    (allowedModules allowedEnvs : List String) (env : String) : Prop :=
  revoked = false ∧
  ((repoApproval || certApproval) = true → patch.humanCoSigned = true) ∧
  ("*" ∈ allowedEnvs ∨ env ∈ allowedEnvs) ∧
  (∀ m ∈ modules, "*" ∈ allowedModules ∨ m ∈ allowedModules) ∧
  authorizePatch repo patch = .allowed ∧ authorizePatch cert patch = .allowed

theorem scope_cannot_grant_repository_denial (repo cert : CapabilityPolicy)
    (patch : SignedPatch) (r a b : Bool) (ms am ae : List String) (env : String)
    (h : admitScoped repo cert patch r a b ms am ae env) :
    authorizePatch repo patch = .allowed ∧ authorizePatch cert patch = .allowed :=
  h.2.2.2.2

theorem scoped_admission_requires_active_actor (repo cert : CapabilityPolicy)
    (patch : SignedPatch) (a b : Bool) (ms am ae : List String) (env : String) :
    ¬admitScoped repo cert patch true a b ms am ae env := by
  intro h
  cases h.1

theorem either_approval_gate_requires_cosign (repo cert : CapabilityPolicy)
    (patch : SignedPatch) (r a b : Bool) (ms am ae : List String) (env : String)
    (h : admitScoped repo cert patch r a b ms am ae env)
    (gated : a = true ∨ b = true) : patch.humanCoSigned = true :=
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
