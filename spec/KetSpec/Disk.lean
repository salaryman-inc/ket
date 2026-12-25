namespace KetSpec.Disk

/-- Disk envelopes are outside the bytes used for hashing and signature verification. -/
structure Record where
  schemaVersion : Option Nat
  payload : List UInt8

def upgrade (r : Record) : Option Record :=
  if r.schemaVersion = none ∨ r.schemaVersion = some 1 then
    some { r with schemaVersion := some 1 }
  else none

theorem unsupported (n : Nat) (h : n ≠ 1) (bytes : List UInt8) :
    upgrade ⟨some n, bytes⟩ = none := by
  simp [upgrade, h]

theorem preserved (r out : Record) (h : upgrade r = some out) :
    out.payload = r.payload ∧ upgrade out = some out := by
  unfold upgrade at h
  split at h
  · cases h
    simp [upgrade]
  · contradiction

/-- A batch is published only after all records have passed the version gate. -/
def migrate : List Record → Option (List Record)
  | [] => some []
  | r :: rest => do
    let head ← upgrade r
    let tail ← migrate rest
    pure (head :: tail)

theorem history_preserved (rs out : List Record) (h : migrate rs = some out) :
    out.map Record.payload = rs.map Record.payload := by
  induction rs generalizing out with
  | nil => simp [migrate] at h; simp [h]
  | cons head rest ih =>
    cases a : upgrade head with
    | none => simp [migrate, a] at h
    | some upgraded =>
      cases b : migrate rest with
      | none => simp [migrate, a, b] at h
      | some tail =>
        simp [migrate, a, b] at h
        rw [← h]
        simp [(preserved head upgraded a).1, ih tail b]

end KetSpec.Disk
