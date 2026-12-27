import KetSpec.Model

namespace KetSpec

/--
  Mathematical commutation relation for two concurrent (non-ancestor) graph operations.
  Matches `classifyOpPair` in the TypeScript implementation (`src/core/algebra.ts`).
-/
def classifyOpPair (a b : GraphOp) : PairRelation :=
  if opTargetNodeId a ≠ opTargetNodeId b then
    match a, b with
    | .addNode nA, .addNode nB =>
      if nA.moduleName = nB.moduleName ∧ nA.name = nB.name then
        .structuralConflict
      else
        .commutes
    | _, _ => .commutes
  else
    match a, b with
    | .removeNode _, .removeNode _ => .commutes
    | .setProjection _ _ _, .renameSymbol _ _ | .renameSymbol _ _, .setProjection _ _ _
    | .setProjection _ _ _, .mutateBody _ _ _ | .mutateBody _ _ _, .setProjection _ _ _
    | .setProjection _ _ _, .changeContract _ _ _ _ | .changeContract _ _ _ _, .setProjection _ _ _
    | .setProjection _ _ _, .resolveSuperposition _ _ _ _ _
    | .resolveSuperposition _ _ _ _ _, .setProjection _ _ _ => .commutes
    | .renameSymbol _ n1, .renameSymbol _ n2 =>
      if n1 = n2 then .commutes else .structuralConflict
    | .moveNode _ m1 fp1, .moveNode _ m2 fp2 =>
      if m1 = m2 ∧ fp1 = fp2 then .commutes else .structuralConflict
    | .renameSymbol _ _, .moveNode _ _ _ => .commutes
    | .moveNode _ _ _, .renameSymbol _ _ => .commutes
    | .renameSymbol _ _, .mutateBody _ _ _ => .commutes
    | .mutateBody _ _ _, .renameSymbol _ _ => .commutes
    | .renameSymbol _ _, .changeContract _ _ _ _ => .commutes
    | .changeContract _ _ _ _, .renameSymbol _ _ => .commutes
    | .renameSymbol _ _, .resolveSuperposition _ _ _ _ _ => .commutes
    | .resolveSuperposition _ _ _ _ _, .renameSymbol _ _ => .commutes
    | .moveNode _ _ _, .mutateBody _ _ _ => .commutes
    | .mutateBody _ _ _, .moveNode _ _ _ => .commutes
    | .moveNode _ _ _, .changeContract _ _ _ _ => .commutes
    | .changeContract _ _ _ _, .moveNode _ _ _ => .commutes
    | .moveNode _ _ _, .resolveSuperposition _ _ _ _ _ => .commutes
    | .resolveSuperposition _ _ _ _ _, .moveNode _ _ _ => .commutes
    | .mutateBody _ _ _, .mutateBody _ _ _ => .superposition
    | .mutateBody _ _ _, .changeContract _ _ _ _ => .superposition
    | .mutateBody _ _ _, .resolveSuperposition _ _ _ _ _ => .superposition
    | .changeContract _ _ _ _, .mutateBody _ _ _ => .superposition
    | .changeContract _ _ _ _, .changeContract _ _ _ _ => .superposition
    | .changeContract _ _ _ _, .resolveSuperposition _ _ _ _ _ => .superposition
    | .resolveSuperposition _ _ _ _ _, .mutateBody _ _ _ => .superposition
    | .resolveSuperposition _ _ _ _ _, .changeContract _ _ _ _ => .superposition
    | .resolveSuperposition _ _ _ _ _, .resolveSuperposition _ _ _ _ _ => .superposition
    | _, _ => .structuralConflict

/-- Theorem 1: The commutation / superposition / conflict classification is strictly symmetric. -/
theorem classifyOpPair_symm (a b : GraphOp) :
    classifyOpPair a b = classifyOpPair b a := by
  unfold classifyOpPair
  by_cases hne : opTargetNodeId a ≠ opTargetNodeId b
  · have hne' : opTargetNodeId b ≠ opTargetNodeId a := fun h => hne h.symm
    rw [ite_eq_left_of_eq_true _ _ (eq_true hne), ite_eq_left_of_eq_true _ _ (eq_true hne')]
    cases a <;> cases b <;> try rfl
    rename_i nA nB
    by_cases hm : nA.moduleName = nB.moduleName
    · by_cases hn : nA.name = nB.name
      · simp [hm, hn]
      · have hn' : nB.name ≠ nA.name := fun h => hn h.symm
        simp [hm, hn, hn']
    · have hm' : nB.moduleName ≠ nA.moduleName := fun h => hm h.symm
      simp [hm, hm']
  · have heq : opTargetNodeId a = opTargetNodeId b := Classical.not_not.mp hne
    have hne' : ¬ (opTargetNodeId b ≠ opTargetNodeId a) := by simp [heq]
    rw [ite_eq_right_of_eq_false _ _ (eq_false hne), ite_eq_right_of_eq_false _ _ (eq_false hne')]
    cases a <;> cases b <;> try rfl
    · rename_i _ n1 _ n2
      by_cases h : n1 = n2
      · simp [h]
      · have h' : n2 ≠ n1 := fun e => h e.symm
        simp [h, h']
    · rename_i _ m1 fp1 _ m2 fp2
      by_cases hm : m1 = m2
      · by_cases hfp : fp1 = fp2
        · simp [hm, hfp]
        · have hfp' : fp2 ≠ fp1 := fun e => hfp e.symm
          simp [hm, hfp, hfp']
      · have hm' : m2 ≠ m1 := fun e => hm e.symm
        simp [hm, hm']

/-- Pure single-operation transition on a SemanticGraph. -/
def applyOp (g : SemanticGraph) : GraphOp → SemanticGraph
  | .addNode node =>
    g.set node.id (some node)
  | .removeNode id =>
    g.set id none
  | .setProjection id p fp =>
    match g.nodes id with
    | some node => g.set id (some { node with projection := p, filePath := fp })
    | none => g
  | .mutateBody id newBody newEdges =>
    match g.nodes id with
    | some node => g.set id (some { node with body := newBody, edges := newEdges })
    | none => g
  | .changeContract id newContract newBody newEdges =>
    match g.nodes id with
    | some node =>
      g.set id (some { node with contract := newContract, body := newBody, edges := newEdges })
    | none => g
  | .renameSymbol id newName =>
    match g.nodes id with
    | some node => g.set id (some { node with name := newName })
    | none => g
  | .moveNode id targetMod targetFp =>
    match g.nodes id with
    | some node => g.set id (some { node with moduleName := targetMod, filePath := targetFp })
    | none => g
  | .resolveSuperposition id unifiedContract unifiedBody unifiedEdges _ =>
    match g.nodes id with
    | some node =>
      g.set id (some {
        node with
        contract := unifiedContract,
        body := unifiedBody,
        edges := unifiedEdges
      })
    | none => g

private def opNextVal (cur : Option SemanticNode) : GraphOp → Option SemanticNode
  | .addNode node => some node
  | .removeNode _ => none
  | .setProjection _ p fp => cur.map (fun node => { node with projection := p, filePath := fp })
  | .mutateBody _ newBody newEdges =>
    cur.map (fun node => { node with body := newBody, edges := newEdges })
  | .changeContract _ newContract newBody newEdges =>
    cur.map (fun node => { node with contract := newContract, body := newBody, edges := newEdges })
  | .renameSymbol _ newName =>
    cur.map (fun node => { node with name := newName })
  | .moveNode _ targetMod targetFp =>
    cur.map (fun node => { node with moduleName := targetMod, filePath := targetFp })
  | .resolveSuperposition _ unifiedContract unifiedBody unifiedEdges _ =>
    cur.map (fun node => {
      node with
      contract := unifiedContract,
      body := unifiedBody,
      edges := unifiedEdges
    })

private theorem set_same_none (g : SemanticGraph) (k : NodeID) (h : g.nodes k = none) :
    g.set k none = g := by
  apply SemanticGraph.ext
  intro id
  by_cases heq : id = k
  · subst heq; simp [SemanticGraph.set, h]
  · simp [SemanticGraph.set, heq]

private theorem applyOp_eq_set (g : SemanticGraph) (op : GraphOp) :
    applyOp g op = g.set (opTargetNodeId op) (opNextVal (g.nodes (opTargetNodeId op)) op) := by
  cases op with
  | addNode node => rfl
  | removeNode id => rfl
  | setProjection id p fp =>
    simp only [applyOp, opTargetNodeId, opNextVal]
    cases h : g.nodes id with
    | none => simp [set_same_none g id h]
    | some node => rfl
  | mutateBody id b e =>
    simp only [applyOp, opTargetNodeId, opNextVal]
    cases h : g.nodes id with
    | none => simp [set_same_none g id h]
    | some node => rfl
  | changeContract id c b e =>
    simp only [applyOp, opTargetNodeId, opNextVal]
    cases h : g.nodes id with
    | none => simp [set_same_none g id h]
    | some node => rfl
  | renameSymbol id n =>
    simp only [applyOp, opTargetNodeId, opNextVal]
    cases h : g.nodes id with
    | none => simp [set_same_none g id h]
    | some node => rfl
  | moveNode id m fp =>
    simp only [applyOp, opTargetNodeId, opNextVal]
    cases h : g.nodes id with
    | none => simp [set_same_none g id h]
    | some node => rfl
  | resolveSuperposition id c b e _ =>
    simp only [applyOp, opTargetNodeId, opNextVal]
    cases h : g.nodes id with
    | none => simp [set_same_none g id h]
    | some node => rfl

private theorem set_set_same (g : SemanticGraph) (k : NodeID)
    (v1 v2 : Option SemanticNode) :
    (g.set k v1).set k v2 = g.set k v2 := by
  apply SemanticGraph.ext
  intro id
  by_cases h : id = k <;> simp [SemanticGraph.set, h]

/--
  Theorem 2 (Crown Jewel — Order-Independent Patch Confluence):
  For ANY SemanticGraph `g` and ANY two operations `a, b` with `classifyOpPair a b = .commutes`,
  applying `a` then `b` yields the EXACT same SemanticGraph as applying `b` then `a`!
-/
theorem applyOp_commutes (g : SemanticGraph) (a b : GraphOp)
    (hcomm : classifyOpPair a b = .commutes) :
    applyOp (applyOp g a) b = applyOp (applyOp g b) a := by
  by_cases hne : opTargetNodeId a ≠ opTargetNodeId b
  · -- Distinct target NodeIDs: reads and writes are completely disjoint!
    have hne' : opTargetNodeId b ≠ opTargetNodeId a := fun h => hne h.symm
    rw [applyOp_eq_set g a, applyOp_eq_set _ b, applyOp_eq_set g b, applyOp_eq_set _ a]
    rw [SemanticGraph.get_set_other g (opTargetNodeId a) (opTargetNodeId b) _ hne']
    rw [SemanticGraph.get_set_other g (opTargetNodeId b) (opTargetNodeId a) _ hne]
    exact SemanticGraph.set_set_comm g (opTargetNodeId a) (opTargetNodeId b) _ _ hne
  · -- Same target NodeID: orthogonal field updates commute definitionally!
    have heq : opTargetNodeId a = opTargetNodeId b := Classical.not_not.mp hne
    unfold classifyOpPair at hcomm
    simp only [hne, ↓reduceIte] at hcomm
    cases a <;> cases b <;>
      simp only [reduceCtorEq] at hcomm <;>
      simp only [opTargetNodeId] at heq <;>
      subst heq
    · -- removeNode + removeNode
      simp [applyOp, set_set_same]
    · -- mutateBody + renameSymbol
      simp only [applyOp]
      cases h : g.nodes _ with
      | none => simp [h]
      | some node => simp [SemanticGraph.get_set_same, set_set_same]
    · -- mutateBody + moveNode
      simp only [applyOp]
      cases h : g.nodes _ with
      | none => simp [h]
      | some node => simp [SemanticGraph.get_set_same, set_set_same]
    · simp only [applyOp]
      cases h : g.nodes _ with
      | none => simp [h]
      | some node => simp [SemanticGraph.get_set_same, set_set_same]
    · -- changeContract + renameSymbol
      simp only [applyOp]
      cases h : g.nodes _ with
      | none => simp [h]
      | some node => simp [SemanticGraph.get_set_same, set_set_same]
    · -- changeContract + moveNode
      simp only [applyOp]
      cases h : g.nodes _ with
      | none => simp [h]
      | some node => simp [SemanticGraph.get_set_same, set_set_same]
    · simp only [applyOp]
      cases h : g.nodes _ with
      | none => simp [h]
      | some node => simp [SemanticGraph.get_set_same, set_set_same]
    · -- renameSymbol + mutateBody
      simp only [applyOp]
      cases h : g.nodes _ with
      | none => simp [h]
      | some node => simp [SemanticGraph.get_set_same, set_set_same]
    · -- renameSymbol + changeContract
      simp only [applyOp]
      cases h : g.nodes _ with
      | none => simp [h]
      | some node => simp [SemanticGraph.get_set_same, set_set_same]
    · -- renameSymbol + renameSymbol (same newName)
      split at hcomm
      · rename_i hsame
        subst hsame
        rfl
      · cases hcomm
    · -- renameSymbol + moveNode
      simp only [applyOp]
      cases h : g.nodes _ with
      | none => simp [h]
      | some node => simp [SemanticGraph.get_set_same, set_set_same]
    · -- renameSymbol + resolveSuperposition
      simp only [applyOp]
      cases h : g.nodes _ with
      | none => simp [h]
      | some node => simp [SemanticGraph.get_set_same, set_set_same]
    · simp only [applyOp]
      cases h : g.nodes _ with
      | none => simp [h]
      | some node => simp [SemanticGraph.get_set_same, set_set_same]
    · -- moveNode + mutateBody
      simp only [applyOp]
      cases h : g.nodes _ with
      | none => simp [h]
      | some node => simp [SemanticGraph.get_set_same, set_set_same]
    · -- moveNode + changeContract
      simp only [applyOp]
      cases h : g.nodes _ with
      | none => simp [h]
      | some node => simp [SemanticGraph.get_set_same, set_set_same]
    · -- moveNode + renameSymbol
      simp only [applyOp]
      cases h : g.nodes _ with
      | none => simp [h]
      | some node => simp [SemanticGraph.get_set_same, set_set_same]
    · -- moveNode + moveNode (same targetModule and targetFilePath)
      split at hcomm
      · rename_i hsame
        rcases hsame with ⟨hm, hfp⟩
        subst hm
        subst hfp
        rfl
      · cases hcomm
    · -- moveNode + resolveSuperposition
      simp only [applyOp]
      cases h : g.nodes _ with
      | none => simp [h]
      | some node => simp [SemanticGraph.get_set_same, set_set_same]
    · -- resolveSuperposition + renameSymbol
      simp only [applyOp]
      cases h : g.nodes _ with
      | none => simp [h]
      | some node => simp [SemanticGraph.get_set_same, set_set_same]
    · -- resolveSuperposition + moveNode
      simp only [applyOp]
      cases h : g.nodes _ with
      | none => simp [h]
      | some node => simp [SemanticGraph.get_set_same, set_set_same]
    all_goals
      simp only [applyOp]
      cases h : g.nodes _ with
      | none => simp [h]
      | some node => simp [SemanticGraph.get_set_same, set_set_same]

/-- Explicit confluence guarantee for purely local `MoveNode`: moving `n1` into `targetMod`
    always commutes with updating projection or adding a distinct node `n2` in `targetMod`,
    producing identical `filePath` and full `SemanticNode` state in both orders. -/
theorem moveNode_commutes_with_distinct_setProjection (g : SemanticGraph)
    (n1 n2 : NodeID) (targetMod : ModuleName) (targetFp : Option String)
    (proj : String) (projFp : Option String) (hne : n1 ≠ n2) :
    applyOp (applyOp g (.moveNode n1 targetMod targetFp)) (.setProjection n2 proj projFp) =
    applyOp (applyOp g (.setProjection n2 proj projFp)) (.moveNode n1 targetMod targetFp) := by
  apply applyOp_commutes
  simp [classifyOpPair, opTargetNodeId, hne]

theorem moveNode_commutes_with_distinct_addNode (g : SemanticGraph)
    (n1 : NodeID) (targetMod : ModuleName) (targetFp : Option String)
    (n2 : SemanticNode) (hne : n1 ≠ n2.id) :
    applyOp (applyOp g (.moveNode n1 targetMod targetFp)) (.addNode n2) =
    applyOp (applyOp g (.addNode n2)) (.moveNode n1 targetMod targetFp) := by
  apply applyOp_commutes
  simp [classifyOpPair, opTargetNodeId, hne]

theorem moveNode_different_filePath_conflicts (id : NodeID) (m : ModuleName)
    (fp1 fp2 : Option String) (hne : fp1 ≠ fp2) :
    classifyOpPair (.moveNode id m fp1) (.moveNode id m fp2) = .structuralConflict := by
  simp [classifyOpPair, opTargetNodeId, hne]

/-- Two Superpositions represent the same unordered variant set. -/
def sameVariantSet (s1 s2 : Superposition) : Prop :=
  s1.nodeId = s2.nodeId ∧ ∀ v, v ∈ s1.variants ↔ v ∈ s2.variants

def mkPairSuperposition (nodeId : NodeID) (v1 v2 : SuperpositionVariant) : Superposition :=
  { nodeId := nodeId, variants := [v1, v2] }

/-- Theorem 3: Superposition formation is symmetric with respect to variant membership. -/
theorem superposition_pair_symm (nodeId : NodeID) (v1 v2 : SuperpositionVariant) :
    sameVariantSet (mkPairSuperposition nodeId v1 v2) (mkPairSuperposition nodeId v2 v1) := by
  constructor
  · rfl
  · intro v
    simp [mkPairSuperposition, or_comm]

/-- A ResolveSuperposition patch is valid only if it supersedes EVERY variant in the superposition. -/
def isValidResolution (sp : Superposition) (supersedes : List PatchID) : Bool :=
  sp.variants.all (fun v => supersedes.contains v.patchId)

/-- Theorem 4: Valid superposition resolution guarantees no competing variant is silently dropped. -/
theorem resolveSuperposition_requires_full_coverage (sp : Superposition)
    (supersedes : List PatchID) (h : isValidResolution sp supersedes = true) :
    ∀ v ∈ sp.variants, v.patchId ∈ supersedes := by
  intro v hv
  unfold isValidResolution at h
  rw [List.all_eq_true] at h
  have hc := h v hv
  exact List.mem_of_elem_eq_true hc

-- ============================================================================
-- Multi-Operation Sequence Confluence (Lifting Pairwise Commutation to Lists)
-- ============================================================================

def applyOps (g : SemanticGraph) (ops : List GraphOp) : SemanticGraph :=
  ops.foldl applyOp g

/-- Every distinct pair of operations in the list commutes mathematically. -/
def PairwiseCommute : List GraphOp → Prop
  | [] => True
  | a :: rest => (∀ b ∈ rest, classifyOpPair a b = .commutes) ∧ PairwiseCommute rest

/-- Theorem 15a: An operation commuting with every element of `bs` commutes across the entire sequence `bs`. -/
theorem applyOps_commute_head (g : SemanticGraph) (a : GraphOp) (bs : List GraphOp)
    (hcomm : ∀ b ∈ bs, classifyOpPair a b = .commutes) :
    applyOps (applyOp g a) bs = applyOp (applyOps g bs) a := by
  induction bs generalizing g with
  | nil => rfl
  | cons b rest ih =>
    have hab : classifyOpPair a b = .commutes := hcomm b (by simp)
    have hrest : ∀ x ∈ rest, classifyOpPair a x = .commutes :=
      fun x hx => hcomm x (List.mem_cons_of_mem b hx)
    simp only [applyOps, List.foldl_cons]
    rw [applyOp_commutes g a b hab]
    exact ih (applyOp g b) hrest

private theorem applyOps_append (g : SemanticGraph) (xs ys : List GraphOp) :
    applyOps g (xs ++ ys) = applyOps (applyOps g xs) ys := by
  simp [applyOps, List.foldl_append]

/-- Theorem 15b (Multi-Op Confluence): Any pairwise-commuting list produces the exact same graph in reverse order! -/
theorem applyOps_reverse_eq (g : SemanticGraph) (ops : List GraphOp)
    (hpw : PairwiseCommute ops) :
    applyOps g ops.reverse = applyOps g ops := by
  induction ops generalizing g with
  | nil => rfl
  | cons a rest ih =>
    rcases hpw with ⟨hhead, hrest⟩
    rw [List.reverse_cons, applyOps_append, ih g hrest]
    have h1 : applyOps (applyOps g rest) [a] = applyOp (applyOps g rest) a := rfl
    have h2 : applyOps g (a :: rest) = applyOps (applyOp g a) rest := rfl
    rw [h1, h2]
    exact (applyOps_commute_head g a rest hhead).symm

-- ============================================================================
-- Resolution Isolation & Namespace-Uniqueness Invariants
-- ============================================================================

/-- Namespace uniqueness invariant: no two distinct NodeIDs occupy the same (module, name) slot. -/
def namespaceUnique (g : SemanticGraph) : Prop :=
  ∀ id1 id2 n1 n2,
    g.nodes id1 = some n1 →
    g.nodes id2 = some n2 →
    n1.moduleName = n2.moduleName →
    n1.name = n2.name →
    id1 = id2

/-- Theorem 27: A same-node `resolveSuperposition` NEVER commutes with a concurrent body write. -/
theorem resolveSuperposition_conflicts_with_mutateBody
    (id : NodeID) (c : Contract) (b1 b2 : String) (e1 e2 : List Edge) (sup : List PatchID) :
    classifyOpPair (.resolveSuperposition id c b1 e1 sup) (.mutateBody id b2 e2) = .superposition := by
  simp [classifyOpPair, opTargetNodeId]

/-- Theorem 28: `removeNode` always preserves `namespaceUnique`. -/
theorem removeNode_preserves_namespaceUnique (g : SemanticGraph) (target : NodeID)
    (huniq : namespaceUnique g) :
    namespaceUnique (applyOp g (.removeNode target)) := by
  intro id1 id2 n1 n2 h1 h2 hm hn
  simp only [applyOp, SemanticGraph.set] at h1 h2
  split at h1
  · cases h1
  · split at h2
    · cases h2
    · exact huniq id1 id2 n1 n2 h1 h2 hm hn

/-- Theorem 29: `resolveSuperposition` preserves `namespaceUnique` because it never changes `(moduleName, name)`. -/
theorem resolveSuperposition_preserves_namespaceUnique
    (g : SemanticGraph) (target : NodeID) (c : Contract) (b : String)
    (e : List Edge) (sup : List PatchID) (huniq : namespaceUnique g) :
    namespaceUnique (applyOp g (.resolveSuperposition target c b e sup)) := by
  intro id1 id2 n1 n2 h1 h2 hm hn
  simp only [applyOp] at h1 h2
  cases ht : g.nodes target with
  | none =>
    simp [ht] at h1 h2
    exact huniq id1 id2 n1 n2 h1 h2 hm hn
  | some orig =>
    simp only [ht, SemanticGraph.set] at h1 h2
    by_cases h1t : id1 = target <;> by_cases h2t : id2 = target
    · exact h1t.trans h2t.symm
    · simp [h1t] at h1
      simp [h2t] at h2
      subst h1
      exact huniq id1 id2 orig n2 (by rwa [h1t]) h2 hm hn
    · simp [h1t] at h1
      simp [h2t] at h2
      subst h2
      exact huniq id1 id2 n1 orig h1 (by rwa [h2t]) hm hn
    · simp [h1t] at h1
      simp [h2t] at h2
      exact huniq id1 id2 n1 n2 h1 h2 hm hn

-- ============================================================================
-- Causal Patch DAG Ancestry (Reachability over Committed Patch History)
-- ============================================================================

def dagParentsOf (dag : List (PatchID × List PatchID)) (pid : PatchID) : List PatchID :=
  match dag.find? (fun entry => entry.1 == pid) with
  | some (_, pars) => pars
  | none => []

def dagExpandStep (dag : List (PatchID × List PatchID)) (reached : List PatchID) : List PatchID :=
  let next := (reached.flatMap (dagParentsOf dag)).filter (fun p => !reached.contains p)
  reached ++ next

def dagReachIterate (dag : List (PatchID × List PatchID)) : Nat → List PatchID → List PatchID
  | 0, acc => acc
  | n + 1, acc => dagReachIterate dag n (dagExpandStep dag acc)

/-- Reachable causal ancestors of `start` within `dag`. -/
def dagAncestors (dag : List (PatchID × List PatchID)) (start : PatchID) : List PatchID :=
  dagReachIterate dag dag.length (dagParentsOf dag start)

def isDagAncestor (dag : List (PatchID × List PatchID)) (ancestor start : PatchID) : Bool :=
  (dagAncestors dag start).contains ancestor

private theorem mem_dagExpandStep_of_mem (dag : List (PatchID × List PatchID))
    (acc : List PatchID) (x : PatchID) (hx : x ∈ acc) :
    x ∈ dagExpandStep dag acc := by
  unfold dagExpandStep
  exact List.mem_append_left _ hx

private theorem mem_dagReachIterate_of_mem (dag : List (PatchID × List PatchID)) :
    ∀ n acc x, x ∈ acc → x ∈ dagReachIterate dag n acc
  | 0, _, _, hx => hx
  | n + 1, acc, x, hx =>
    mem_dagReachIterate_of_mem dag n (dagExpandStep dag acc) x (mem_dagExpandStep_of_mem dag acc x hx)

/-- Theorem 30 (Direct Parent Reachability): Every direct parent of `start` is guaranteed to be a causal DAG ancestor. -/
theorem dag_direct_parent_is_ancestor (dag : List (PatchID × List PatchID))
    (start par : PatchID) (hPar : par ∈ dagParentsOf dag start) :
    isDagAncestor dag par start = true := by
  unfold isDagAncestor dagAncestors
  exact List.elem_eq_true_of_mem (mem_dagReachIterate_of_mem dag dag.length _ par hPar)

end KetSpec
