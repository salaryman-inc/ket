import KetSpec.Model

namespace KetSpec

structure CapabilityPolicy where
  allowedNodes : List NodeID
  allowNewNetworkEffect : Bool
  allowNewDbEffect : Bool
  protectedWitnesses : List WitnessID
  allowProtectedWitnessEdits : Bool := false
  canApproveEffects : Bool := false
  canApproveProtectedWitnesses : Bool := false
  canApproveProposals : Bool := false
  canApproveTracks : List String := []
  canIssueCerts : Bool := false
  canExciseActors : Bool := false
  deriving DecidableEq, Repr, BEq

inductive AuthDecision where
  | allowed
  | deniedOutOfScopeNode (nodeId : NodeID)
  | deniedEscalationRequired (reason : String)
  | deniedProtectedWitness (witnessId : WitnessID)
  deriving DecidableEq, Repr, BEq

def opEdges : GraphOp → List Edge
  | .addNode node => node.edges
  | .mutateBody _ _ edges => edges
  | .changeContract _ _ _ edges => edges
  | .resolveSuperposition _ _ _ edges _ => edges
  | _ => []

def introducesEffect (p : SignedPatch) (kind : EdgeKind) : Bool :=
  p.mutates.any (fun op => (opEdges op).any (fun e => e.kind == kind))

def allowsPattern (patterns : List String) (value : String) : Bool :=
  patterns.any (fun pat => pat == "*" || pat == value)

def patternsAttenuate (issuerPatterns childPatterns : List String) : Bool :=
  if issuerPatterns.any (fun p => p == "*") then
    true
  else
    childPatterns.all (fun child =>
      child != "*" && issuerPatterns.any (fun issuer => issuer == child))

def nodeAllowed (pol : CapabilityPolicy) (nodeId : NodeID) : Bool :=
  allowsPattern pol.allowedNodes nodeId

def hasAnyApprovalCapability (pol : CapabilityPolicy) (targetTrack : String) : Bool :=
  pol.canApproveEffects ||
  pol.canApproveProtectedWitnesses ||
  pol.canApproveProposals ||
  allowsPattern pol.canApproveTracks targetTrack

def normalizePatternChars (cs : List Char) : List Char :=
  let slash := cs.map (fun c => if c == '\\' then '/' else c)
  match slash with
  | '.' :: '/' :: rest => rest
  | other => other

def stripSuiteChars : List Char → List Char
  | 's' :: 'u' :: 'i' :: 't' :: 'e' :: ':' :: rest => rest
  | other => other

def basenameChars (cs : List Char) : List Char :=
  let rec go (acc : List Char) : List Char → List Char
    | [] => acc.reverse
    | '/' :: rest => go [] rest
    | c :: rest => go (c :: acc) rest
  go [] cs

def globMatchChars (starCrossesSlash : Bool) : List Char → List Char → Bool
  | [], [] => true
  | '*' :: '*' :: '/' :: ps, ts =>
      globMatchChars starCrossesSlash ps ts ||
      match ts with
      | [] => false
      | _ :: ts' => globMatchChars starCrossesSlash ('*' :: '*' :: '/' :: ps) ts'
  | '*' :: '*' :: ps, ts =>
      globMatchChars starCrossesSlash ps ts ||
      match ts with
      | [] => false
      | _ :: ts' => globMatchChars starCrossesSlash ('*' :: '*' :: ps) ts'
  | '*' :: ps, ts =>
      globMatchChars starCrossesSlash ps ts ||
      match ts with
      | [] => false
      | c :: ts' =>
          (starCrossesSlash || c != '/') && globMatchChars starCrossesSlash ('*' :: ps) ts'
  | '?' :: ps, c :: ts =>
      c != '/' && globMatchChars starCrossesSlash ps ts
  | p :: ps, c :: ts =>
      p == c && globMatchChars starCrossesSlash ps ts
  | _, _ => false
termination_by p t => p.length + t.length

def matchesProtectedPattern (rawPat candidate : String) : Bool :=
  let patNorm := normalizePatternChars rawPat.toList
  if patNorm.isEmpty then
    false
  else if patNorm == ['*'] || patNorm == ['*', '*'] then
    true
  else
    let candNorm := normalizePatternChars candidate.toList
    let candStripped := stripSuiteChars candNorm
    let candBase := basenameChars candStripped
    let patHasSlash := patNorm.contains '/'
    globMatchChars false patNorm candNorm ||
    globMatchChars false patNorm candStripped ||
    (!patHasSlash && globMatchChars true patNorm candBase)

def matchesProtectedWitness (patterns : List WitnessID) (candidate : String) : Bool :=
  patterns.any (fun pat => matchesProtectedPattern pat candidate)

def opProtectedCandidates : GraphOp → List String
  | .addNode node =>
      match node.filePath with
      | some fp => [fp, node.name]
      | none => [node.name]
  | _ => []

def firstProtectedWitnessViolation
    (patterns : List WitnessID)
    (p : SignedPatch)
    (touchedTargets : List String := []) : Option WitnessID :=
  if patterns.isEmpty then
    none
  else
    let candidates :=
      p.removedWitnesses ++
      p.witnesses ++
      p.touchedTargets ++
      touchedTargets ++
      p.mutates.flatMap opProtectedCandidates
    candidates.find? (fun c => matchesProtectedWitness patterns c)

def dropsProtectedWitness
    (pol : CapabilityPolicy)
    (p : SignedPatch)
    (extraProtectedPatterns : List WitnessID := [])
    (touchedTargets : List String := []) : Bool :=
  (firstProtectedWitnessViolation
    (pol.protectedWitnesses ++ extraProtectedPatterns) p touchedTargets).isSome

def allOpsInScope (pol : CapabilityPolicy) (p : SignedPatch) : Bool :=
  p.mutates.all (fun op => nodeAllowed pol (opTargetNodeId op))

/--
  Context-aware Capability & Effect-Escalation Gate enforced by the Frontier Resolver
  BEFORE projection, compilation, or witness execution.
-/
def authorizePatchWithContext
    (pol : CapabilityPolicy)
    (p : SignedPatch)
    (extraProtectedPatterns : List WitnessID := [])
    (touchedTargets : List String := []) : AuthDecision :=
  if !allOpsInScope pol p then
    match p.mutates.find? (fun op => !nodeAllowed pol (opTargetNodeId op)) with
    | some badOp => .deniedOutOfScopeNode (opTargetNodeId badOp)
    | none => .deniedEscalationRequired "out_of_scope"
  else if !pol.allowNewNetworkEffect && !p.coSigned && introducesEffect p .effect_net then
    .deniedEscalationRequired "new_network_effect_requires_cosign"
  else if !pol.allowNewDbEffect && !p.coSigned && introducesEffect p .effect_db then
    .deniedEscalationRequired "new_db_effect_requires_cosign"
  else if !pol.allowProtectedWitnessEdits && !p.coSigned then
    match firstProtectedWitnessViolation
        (pol.protectedWitnesses ++ extraProtectedPatterns) p touchedTargets with
    | some w => .deniedProtectedWitness w
    | none => .allowed
  else
    .allowed

def authorizePatch (pol : CapabilityPolicy) (p : SignedPatch) : AuthDecision :=
  authorizePatchWithContext pol p [] []

/--
  Capability-based independent co-signer authorization (separation of duties + least privilege).
  Matches `ket_crypto::authorize_cosigner_with_context`: verifies non-self-approval,
  node scope (including `"*"` wildcards), escalated effect approval, protected witness/glob
  approval, target track approval, and fallback general approval capability.
-/
def authorizeCosignerWithContext
    (authorPol cosignerPol : CapabilityPolicy)
    (authorRequiresApproval : Bool)
    (p : SignedPatch)
    (cosignerId : ActorID)
    (targetTrack : String)
    (trackRequiresApproval : Bool)
    (extraProtectedPatterns : List WitnessID := [])
    (touchedTargets : List String := []) : Bool :=
  let needsEffectApproval :=
    (!authorPol.allowNewNetworkEffect && introducesEffect p .effect_net) ||
    (!authorPol.allowNewDbEffect && introducesEffect p .effect_db)
  let needsWitnessApproval :=
    !authorPol.allowProtectedWitnessEdits &&
    dropsProtectedWitness authorPol p extraProtectedPatterns touchedTargets
  let needsFallbackApproval :=
    !needsEffectApproval && !needsWitnessApproval && !trackRequiresApproval
  let _ := authorRequiresApproval
  cosignerId != p.principal.actorId &&
  allOpsInScope cosignerPol p &&
  (!needsEffectApproval || cosignerPol.canApproveEffects) &&
  (!needsWitnessApproval || cosignerPol.canApproveProtectedWitnesses) &&
  (!trackRequiresApproval || allowsPattern cosignerPol.canApproveTracks targetTrack) &&
  (!needsFallbackApproval || hasAnyApprovalCapability cosignerPol targetTrack)

def authorizeCosigner
    (authorPol cosignerPol : CapabilityPolicy)
    (p : SignedPatch)
    (cosignerId : ActorID)
    (targetTrack : String := "dev")
    (trackRequiresApproval : Bool := false)
    (authorRequiresApproval : Bool := false) : Bool :=
  authorizeCosignerWithContext
    authorPol cosignerPol authorRequiresApproval p cosignerId targetTrack trackRequiresApproval [] []

/-- Strict capability attenuation for delegated certificates. -/
def attenuatesPolicy (issuer child : CapabilityPolicy) : Bool :=
  issuer.canIssueCerts &&
  patternsAttenuate issuer.allowedNodes child.allowedNodes &&
  (!child.allowNewNetworkEffect || issuer.allowNewNetworkEffect) &&
  (!child.allowNewDbEffect || issuer.allowNewDbEffect) &&
  (!child.allowProtectedWitnessEdits || issuer.allowProtectedWitnessEdits) &&
  (!child.canApproveEffects || issuer.canApproveEffects) &&
  (!child.canApproveProtectedWitnesses || issuer.canApproveProtectedWitnesses) &&
  (!child.canApproveProposals || issuer.canApproveProposals) &&
  patternsAttenuate issuer.canApproveTracks child.canApproveTracks &&
  (!child.canIssueCerts || issuer.canIssueCerts) &&
  (!child.canExciseActors || issuer.canExciseActors)

/-- Strict validity-window attenuation for delegated certificates. -/
def attenuatesCertWindow (issuerNotBefore issuerNotAfter childNotBefore childNotAfter : Nat) : Bool :=
  decide (issuerNotBefore ≤ childNotBefore) && decide (childNotAfter ≤ issuerNotAfter)

/-- The verifier is the same full-patch predicate used when auditing stored entries. -/
def submitClientPatch (verify : SignedPatch -> Bool) (pol : CapabilityPolicy)
    (prepareOnly : Bool) (pending : List SignedPatch) (p : SignedPatch) : List SignedPatch :=
  if prepareOnly then pending
  else if authorizePatch pol p = .allowed then
    if verify p then pending ++ [p] else pending
  else pending

theorem preparation_preserves_queue (verify : SignedPatch -> Bool)
    (pol : CapabilityPolicy) (pending : List SignedPatch) (p : SignedPatch) :
    submitClientPatch verify pol true pending p = pending := by
  simp [submitClientPatch]

theorem submit_preserves_verifiable_queue (verify : SignedPatch -> Bool)
    (pol : CapabilityPolicy) (prepareOnly : Bool) (pending : List SignedPatch)
    (p : SignedPatch) (h : pending.all verify = true) :
    (submitClientPatch verify pol prepareOnly pending p).all verify = true := by
  unfold submitClientPatch
  split
  · exact h
  split
  · split
    · rename_i valid
      simp [List.all_append, h, valid]
    · exact h
  · exact h

theorem allowsPattern_iff (patterns : List String) (value : String) :
    allowsPattern patterns value = true ↔ "*" ∈ patterns ∨ value ∈ patterns := by
  unfold allowsPattern
  constructor
  · intro h
    rw [List.any_eq_true] at h
    rcases h with ⟨pat, hmem, hcond⟩
    simp only [Bool.or_eq_true, beq_iff_eq] at hcond
    rcases hcond with rfl | rfl
    · exact Or.inl hmem
    · exact Or.inr hmem
  · intro h
    rw [List.any_eq_true]
    rcases h with hstar | hval
    · exact ⟨"*", hstar, by simp⟩
    · exact ⟨value, hval, by simp⟩

/-- Theorem 5: An authorized patch NEVER mutates a NodeID outside the policy's allowed scope
    (either explicitly listed or authorized by the `"*"` wildcard). -/
theorem admit_implies_node_authorized (pol : CapabilityPolicy) (p : SignedPatch)
    (h : authorizePatch pol p = .allowed) :
    ∀ op ∈ p.mutates, "*" ∈ pol.allowedNodes ∨ opTargetNodeId op ∈ pol.allowedNodes := by
  intro op hop
  unfold authorizePatch authorizePatchWithContext at h
  by_cases hscope : allOpsInScope pol p = true
  · unfold allOpsInScope at hscope
    rw [List.all_eq_true] at hscope
    have hnode : nodeAllowed pol (opTargetNodeId op) = true := hscope op hop
    exact (allowsPattern_iff pol.allowedNodes (opTargetNodeId op)).mp hnode
  · have hfalse : allOpsInScope pol p = false := Bool.eq_false_iff.mpr hscope
    simp only [hfalse, Bool.not_false, ↓reduceIte] at h
    split at h <;> cases h

/-- A policy containing `"*"` in `allowedNodes` brings every operation into scope. -/
theorem wildcard_policy_allows_all_ops (pol : CapabilityPolicy) (p : SignedPatch)
    (hWild : "*" ∈ pol.allowedNodes) :
    allOpsInScope pol p = true := by
  unfold allOpsInScope
  rw [List.all_eq_true]
  intro op _
  exact (allowsPattern_iff pol.allowedNodes (opTargetNodeId op)).mpr (Or.inl hWild)

/-- Theorem 6: Without an authorized co-signature, no patch can introduce an unauthorized `effect_net` edge. -/
theorem admit_blocks_unauthorized_network_exfil (pol : CapabilityPolicy) (p : SignedPatch)
    (hNoNet : pol.allowNewNetworkEffect = false)
    (hNoCosign : p.coSigned = false)
    (hHasNet : introducesEffect p .effect_net = true) :
    authorizePatch pol p ≠ .allowed := by
  intro h
  unfold authorizePatch authorizePatchWithContext at h
  by_cases hscope : allOpsInScope pol p = true
  · simp [hscope, hNoNet, hNoCosign, hHasNet] at h
  · have hfalse : allOpsInScope pol p = false := Bool.eq_false_iff.mpr hscope
    simp only [hfalse, Bool.not_false, ↓reduceIte] at h
    split at h <;> cases h

/-- Conflict resolution must respect the same database effect gate as ordinary edits. -/
theorem resolution_requires_db_permission (pol : CapabilityPolicy) (p : SignedPatch)
    (node : NodeID) (contract : Contract) (body : String) (edges : List Edge) (ids : List PatchID)
    (hOp : p.mutates = [.resolveSuperposition node contract body edges ids])
    (hDb : edges.any (fun e => e.kind == .effect_db) = true)
    (hDenied : pol.allowNewDbEffect = false) (hNoCosign : p.coSigned = false) :
    authorizePatch pol p ≠ .allowed := by
  have effect : introducesEffect p .effect_db = true := by
    simp [introducesEffect, hOp, opEdges, hDb]
  intro h
  unfold authorizePatch authorizePatchWithContext at h
  split at h
  · split at h <;> cases h
  · split at h
    · cases h
    · simp [hDenied, hNoCosign, effect] at h

/-- Theorem 7: Without explicit witness-edit permission or an authorized co-signature,
    no actor can touch or remove a protected Frontier witness or protected spec glob. -/
theorem admit_protects_frontier_witnesses_with_context
    (pol : CapabilityPolicy) (p : SignedPatch)
    (extraPatterns : List WitnessID) (touched : List String)
    (hNoDirect : pol.allowProtectedWitnessEdits = false)
    (hNoCosign : p.coSigned = false)
    (hDrops : dropsProtectedWitness pol p extraPatterns touched = true) :
    authorizePatchWithContext pol p extraPatterns touched ≠ .allowed := by
  intro h
  unfold authorizePatchWithContext at h
  split at h
  · split at h <;> cases h
  · split at h
    · cases h
    · split at h
      · cases h
      · simp only [hNoDirect, hNoCosign, Bool.not_false, Bool.and_self, ↓reduceIte] at h
        unfold dropsProtectedWitness at hDrops
        cases hfind : firstProtectedWitnessViolation (pol.protectedWitnesses ++ extraPatterns) p touched with
        | none => simp [hfind] at hDrops
        | some w => simp [hfind] at h

theorem admit_protects_frontier_witnesses (pol : CapabilityPolicy) (p : SignedPatch)
    (hNoDirect : pol.allowProtectedWitnessEdits = false)
    (hNoCosign : p.coSigned = false)
    (hDrops : dropsProtectedWitness pol p = true) :
    authorizePatch pol p ≠ .allowed :=
  admit_protects_frontier_witnesses_with_context pol p [] [] hNoDirect hNoCosign hDrops

theorem wildcard_protected_pattern_matches_any (candidate : String) :
    matchesProtectedPattern "*" candidate = true ∧
    matchesProtectedPattern "**" candidate = true := by
  constructor <;> simp [matchesProtectedPattern, normalizePatternChars]

/-- Separation of duties: no actor (human, agent, or CI) can co-sign its own patch. -/
theorem cosigner_cannot_self_approve (authorPol cosignerPol : CapabilityPolicy)
    (p : SignedPatch) (cosignerId : ActorID)
    (hSelf : cosignerId = p.principal.actorId) :
    authorizeCosigner authorPol cosignerPol p cosignerId = false := by
  simp [authorizeCosigner, authorizeCosignerWithContext, hSelf]

/-- Least-privilege co-signing: an actor without `canApproveEffects` cannot co-sign an unauthorized network effect. -/
theorem cosigner_requires_effect_capability (authorPol cosignerPol : CapabilityPolicy)
    (p : SignedPatch) (cosignerId : ActorID)
    (hNoNet : authorPol.allowNewNetworkEffect = false)
    (hHasNet : introducesEffect p .effect_net = true)
    (hNoCap : cosignerPol.canApproveEffects = false) :
    authorizeCosigner authorPol cosignerPol p cosignerId = false := by
  simp [authorizeCosigner, authorizeCosignerWithContext, hNoNet, hHasNet, hNoCap]

/-- Least-privilege co-signing: an actor without `canApproveProtectedWitnesses` cannot co-sign protected witness edits. -/
theorem cosigner_requires_witness_capability (authorPol cosignerPol : CapabilityPolicy)
    (p : SignedPatch) (cosignerId : ActorID)
    (hNoDirect : authorPol.allowProtectedWitnessEdits = false)
    (hDrops : dropsProtectedWitness authorPol p = true)
    (hNoCap : cosignerPol.canApproveProtectedWitnesses = false) :
    authorizeCosigner authorPol cosignerPol p cosignerId = false := by
  simp [authorizeCosigner, authorizeCosignerWithContext, hNoDirect, hDrops, hNoCap]

/-- Track-gated co-signing: when `targetTrack` requires approval, the co-signer must hold matching `canApproveTracks`. -/
theorem cosigner_requires_track_approval_capability
    (authorPol cosignerPol : CapabilityPolicy)
    (authorReq : Bool) (p : SignedPatch) (cosignerId : ActorID)
    (targetTrack : String) (extraPat : List WitnessID) (touched : List String)
    (hNoTrack : allowsPattern cosignerPol.canApproveTracks targetTrack = false) :
    authorizeCosignerWithContext authorPol cosignerPol authorReq p cosignerId targetTrack true extraPat touched = false := by
  simp [authorizeCosignerWithContext, hNoTrack]

/-- A co-signer holding zero approval capabilities for `targetTrack` is always rejected,
    even when no effect, witness, or track escalation gate fired. -/
theorem cosigner_requires_some_approval_capability
    (authorPol cosignerPol : CapabilityPolicy)
    (authorReq trackReq : Bool) (p : SignedPatch) (cosignerId : ActorID)
    (targetTrack : String) (extraPat : List WitnessID) (touched : List String)
    (hEff : cosignerPol.canApproveEffects = false)
    (hWit : cosignerPol.canApproveProtectedWitnesses = false)
    (hPrev : cosignerPol.canApproveProposals = false)
    (hTrack : allowsPattern cosignerPol.canApproveTracks targetTrack = false) :
    authorizeCosignerWithContext authorPol cosignerPol authorReq p cosignerId targetTrack trackReq extraPat touched = false := by
  unfold authorizeCosignerWithContext hasAnyApprovalCapability
  simp only [hEff, hWit, hPrev, hTrack, Bool.or_false]
  cases trackReq <;>
  cases ((!authorPol.allowNewNetworkEffect && introducesEffect p .effect_net) ||
         (!authorPol.allowNewDbEffect && introducesEffect p .effect_db)) <;>
  cases (!authorPol.allowProtectedWitnessEdits &&
         dropsProtectedWitness authorPol p extraPat touched) <;>
  simp

theorem patternsAttenuate_preserves_allows (issuer child : List String) (v : String)
    (hAtt : patternsAttenuate issuer child = true)
    (hChild : allowsPattern child v = true) :
    allowsPattern issuer v = true := by
  unfold patternsAttenuate at hAtt
  by_cases hStar : issuer.any (fun p => p == "*") = true
  · rw [List.any_eq_true] at hStar
    rcases hStar with ⟨p, hmem, hp⟩
    simp only [beq_iff_eq] at hp
    subst hp
    exact (allowsPattern_iff issuer v).mpr (Or.inl hmem)
  · have hStarFalse : issuer.any (fun p => p == "*") = false := Bool.eq_false_iff.mpr hStar
    simp only [hStarFalse, Bool.false_eq_true, ↓reduceIte] at hAtt
    rw [List.all_eq_true] at hAtt
    have hv := (allowsPattern_iff child v).mp hChild
    rcases hv with hChildStar | hChildVal
    · have hbad := hAtt "*" hChildStar
      simp at hbad
    · have hok := hAtt v hChildVal
      simp only [Bool.and_eq_true, List.any_eq_true, beq_iff_eq] at hok
      rcases hok.2 with ⟨iss, hissMem, hissEq⟩
      rw [← hissEq]
      exact (allowsPattern_iff issuer iss).mpr (Or.inr hissMem)

/-- Attenuated sub-delegation: a child certificate cannot escalate network effects beyond its issuer. -/
theorem attenuated_child_cannot_escalate_net (issuer child : CapabilityPolicy)
    (hAtt : attenuatesPolicy issuer child = true)
    (hNoNet : issuer.allowNewNetworkEffect = false) :
    child.allowNewNetworkEffect = false := by
  unfold attenuatesPolicy at hAtt
  cases hc : child.allowNewNetworkEffect <;> simp [hNoNet, hc] at hAtt ⊢

/-- Attenuated sub-delegation: a child certificate cannot escalate track approval beyond its issuer. -/
theorem attenuated_child_cannot_escalate_track_approval (issuer child : CapabilityPolicy) (track : String)
    (hAtt : attenuatesPolicy issuer child = true)
    (hChildTrack : allowsPattern child.canApproveTracks track = true) :
    allowsPattern issuer.canApproveTracks track = true := by
  unfold attenuatesPolicy at hAtt
  simp only [Bool.and_eq_true] at hAtt
  exact patternsAttenuate_preserves_allows issuer.canApproveTracks child.canApproveTracks track hAtt.1.1.2 hChildTrack

/-- Attenuated sub-delegation: a child certificate cannot escalate actor excision beyond its issuer. -/
theorem attenuated_child_cannot_escalate_excise (issuer child : CapabilityPolicy)
    (hAtt : attenuatesPolicy issuer child = true)
    (hNoExcise : issuer.canExciseActors = false) :
    child.canExciseActors = false := by
  unfold attenuatesPolicy at hAtt
  cases hc : child.canExciseActors <;> simp [hNoExcise, hc] at hAtt ⊢

/-- Attenuated sub-delegation: a child certificate cannot exceed its issuer's validity window. -/
theorem attenuated_child_cannot_outlive_issuer (inb ina cnb cna : Nat)
    (hWin : attenuatesCertWindow inb ina cnb cna = true) :
    cna ≤ ina := by
  unfold attenuatesCertWindow at hWin
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hWin
  exact hWin.2

-- ============================================================================
-- Post-Compromise Causal Taint Tracing & Malicious Excision (M / T / C)
-- Log-order sensitive over parents, supersedes, readDeps, assumes, mutations,
-- and outgoing edge references (matches `ket_crypto::partition_for_excision`).
-- ============================================================================

def patchWrittenNodes (p : SignedPatch) : List NodeID :=
  p.mutates.map opTargetNodeId

def patchSupersedes (p : SignedPatch) : List PatchID :=
  p.supersedes ++ p.mutates.flatMap (fun op =>
    match op with
    | .resolveSuperposition _ _ _ _ sup => sup
    | _ => [])

def patchReferencedNodes (p : SignedPatch) : List NodeID :=
  p.readDeps ++
  p.assumes ++
  patchWrittenNodes p ++
  (p.mutates.flatMap opEdges).map (·.to)

def priorTaintedNodes (log : List SignedPatch) (taintedIds : List PatchID) (idx : Nat) :
    List NodeID :=
  ((log.take idx).filter (fun q => taintedIds.contains q.id)).flatMap patchWrittenNodes

def patchDependsOnTaintAt (log : List SignedPatch) (taintedIds : List PatchID)
    (idx : Nat) (p : SignedPatch) : Bool :=
  let priorBadNodes := priorTaintedNodes log taintedIds idx
  p.parents.any (fun pid => taintedIds.contains pid) ||
  (patchSupersedes p).any (fun sid => taintedIds.contains sid) ||
  (patchReferencedNodes p).any (fun nid => priorBadNodes.contains nid)

def taintStep (log : List SignedPatch) (current : List PatchID) : List PatchID :=
  let newlyTainted :=
    (log.zipIdx.filter (fun entry =>
      !current.contains entry.1.id &&
      patchDependsOnTaintAt log current entry.2 entry.1)).map (fun entry => entry.1.id)
  current ++ newlyTainted

def iterateTaint (log : List SignedPatch) : Nat → List PatchID → List PatchID
  | 0, acc => acc
  | n + 1, acc => iterateTaint log n (taintStep log acc)

/-- Full order-sensitive causal taint closure starting from all patches authored by `badActor`. -/
def taintClosure (log : List SignedPatch) (badActor : ActorID) : List PatchID :=
  let seeds := (log.filter (fun p => p.principal.actorId == badActor)).map (·.id)
  iterateTaint log log.length seeds

structure ExcisionPartition where
  malicious : List SignedPatch
  tainted : List SignedPatch
  clean : List SignedPatch
  deriving DecidableEq, Repr, BEq

def partitionForExcision (log : List SignedPatch) (badActor : ActorID) : ExcisionPartition :=
  let closure := taintClosure log badActor
  {
    malicious := log.filter (fun p => p.principal.actorId == badActor)
    tainted := log.filter (fun p => p.principal.actorId != badActor && closure.contains p.id)
    clean := log.filter (fun p => p.principal.actorId != badActor && !closure.contains p.id)
  }

private theorem mem_taintStep_of_mem (log : List SignedPatch) (acc : List PatchID) (x : PatchID)
    (hx : x ∈ acc) : x ∈ taintStep log acc := by
  unfold taintStep
  exact List.mem_append_left _ hx

private theorem mem_iterateTaint_of_mem (log : List SignedPatch) :
    ∀ n acc x, x ∈ acc → x ∈ iterateTaint log n acc
  | 0, _, _, hx => hx
  | n + 1, acc, x, hx =>
    mem_iterateTaint_of_mem log n (taintStep log acc) x (mem_taintStep_of_mem log acc x hx)

/-- Theorem 8: Every patch authored by the compromised actor is guaranteed to be in `taintClosure`. -/
theorem taint_contains_all_malicious (log : List SignedPatch) (badActor : ActorID)
    (p : SignedPatch) (hIn : p ∈ log) (hBad : p.principal.actorId = badActor) :
    p.id ∈ taintClosure log badActor := by
  unfold taintClosure
  apply mem_iterateTaint_of_mem
  rw [List.mem_map]
  refine ⟨p, ?_, rfl⟩
  rw [List.mem_filter]
  exact ⟨hIn, by simp [hBad]⟩

/-- Theorem 9: Surviving clean patches `C` are strictly disjoint from the taint closure `M ∪ T`. -/
theorem excision_clean_disjoint_from_taint (log : List SignedPatch) (badActor : ActorID)
    (p : SignedPatch) (hClean : p ∈ (partitionForExcision log badActor).clean) :
    p.id ∉ taintClosure log badActor := by
  unfold partitionForExcision at hClean
  rw [List.mem_filter] at hClean
  have hAnd := hClean.2
  rw [Bool.and_eq_true] at hAnd
  have hNotContains : (taintClosure log badActor).contains p.id = false := by
    have h2 := hAnd.2
    cases hc : (taintClosure log badActor).contains p.id <;> simp_all
  intro hMem
  have hElem : (taintClosure log badActor).contains p.id = true := List.elem_eq_true_of_mem hMem
  rw [hNotContains] at hElem
  cases hElem

/-- Theorem 10: Every patch in the immutable log is accounted for in Malicious (M), Tainted (T), or Clean (C). -/
theorem excision_complete_partition (log : List SignedPatch) (badActor : ActorID)
    (p : SignedPatch) (hIn : p ∈ log) :
    p ∈ (partitionForExcision log badActor).malicious ∨
    p ∈ (partitionForExcision log badActor).tainted ∨
    p ∈ (partitionForExcision log badActor).clean := by
  unfold partitionForExcision
  by_cases hBad : (p.principal.actorId == badActor) = true
  · left
    exact List.mem_filter.mpr ⟨hIn, hBad⟩
  · have hNotBad : (p.principal.actorId != badActor) = true := by
      simp [bne, Bool.eq_false_iff.mpr hBad]
    by_cases hTaint : (taintClosure log badActor).contains p.id = true
    · right; left
      exact List.mem_filter.mpr ⟨hIn, by rw [hNotBad, hTaint]; rfl⟩
    · right; right
      have hNotTaint : (taintClosure log badActor).contains p.id = false :=
        Bool.eq_false_iff.mpr hTaint
      exact List.mem_filter.mpr ⟨hIn, by rw [hNotBad, hNotTaint]; rfl⟩

-- ============================================================================
-- Fixed-Point Completeness of Taint Closure (Zero Escaped Tainted Patches!)
-- ============================================================================

private def untaintedCount (log : List SignedPatch) (acc : List PatchID) : Nat :=
  (log.filter (fun p => !acc.contains p.id)).length

private theorem length_filter_le_of_imp {α : Type} (xs : List α) (p q : α → Bool)
    (himp : ∀ x ∈ xs, p x = true → q x = true) :
    (xs.filter p).length ≤ (xs.filter q).length := by
  induction xs with
  | nil => simp
  | cons y ys ih =>
    have hys := ih (fun z hz => himp z (List.mem_cons_of_mem y hz))
    cases hp : p y <;> cases hq : q y <;> simp [hp, hq] <;> try omega
    have hbad := himp y (by simp) hp
    rw [hq] at hbad; cases hbad

private theorem length_filter_lt_of_imp_and_witness {α : Type} (l : List α)
    (p q : α → Bool)
    (himp : ∀ x ∈ l, p x = true → q x = true)
    (w : α) (hwMem : w ∈ l) (hwQ : q w = true) (hwNotP : p w = false) :
    (l.filter p).length < (l.filter q).length := by
  induction l with
  | nil => cases hwMem
  | cons hd tl ih =>
    have himpTl : ∀ x ∈ tl, p x = true → q x = true :=
      fun x hx => himp x (List.mem_cons_of_mem hd hx)
    cases hwMem with
    | head =>
      have hle := length_filter_le_of_imp tl p q himpTl
      simp [hwNotP, hwQ]
      omega
    | tail _ htl =>
      have hRec := ih himpTl htl
      cases hp : p hd <;> cases hq : q hd <;> simp [hp, hq] <;> try omega
      have hbad := himp hd (by simp) hp
      rw [hq] at hbad; cases hbad

private theorem mem_of_mem_zipIdx_aux {α : Type} :
    ∀ (xs : List α) (n : Nat) (x : α) (i : Nat), (x, i) ∈ xs.zipIdx n → x ∈ xs
  | [], _, _, _, h => by cases h
  | hd :: tl, n, x, i, h => by
    simp only [List.zipIdx] at h
    cases h with
    | head => exact List.mem_cons_self
    | tail _ htl => exact List.mem_cons_of_mem hd (mem_of_mem_zipIdx_aux tl (n + 1) x i htl)

private theorem mem_of_mem_zipIdx_fst {α : Type} (xs : List α) (x : α) (i : Nat)
    (h : (x, i) ∈ xs.zipIdx) : x ∈ xs :=
  mem_of_mem_zipIdx_aux xs 0 x i h

private theorem iterateTaint_stationary_of_step_eq (log : List SignedPatch) :
    ∀ n acc, taintStep log acc = acc → iterateTaint log n acc = acc
  | 0, _, _ => rfl
  | n + 1, acc, hfix => by
    simp only [iterateTaint, hfix]
    exact iterateTaint_stationary_of_step_eq log n acc hfix

private theorem taintStep_strict_decrease_or_fixed (log : List SignedPatch) (acc : List PatchID) :
    taintStep log acc = acc ∨ untaintedCount log (taintStep log acc) < untaintedCount log acc := by
  unfold taintStep
  cases hN : log.zipIdx.filter (fun entry =>
      !acc.contains entry.1.id && patchDependsOnTaintAt log acc entry.2 entry.1) with
  | nil =>
    left
    simp
  | cons w rest =>
    right
    have hwInFilter : w ∈ log.zipIdx.filter (fun entry =>
        !acc.contains entry.1.id && patchDependsOnTaintAt log acc entry.2 entry.1) := by
      rw [hN]; exact List.mem_cons_self
    rw [List.mem_filter] at hwInFilter
    have hwInLog : w.1 ∈ log := mem_of_mem_zipIdx_fst log w.1 w.2 hwInFilter.1
    have hwAnd := hwInFilter.2
    rw [Bool.and_eq_true] at hwAnd
    have hwNotAcc : (!acc.contains w.1.id) = true := hwAnd.1
    have hwInStep : w.1.id ∈ acc ++ (w :: rest).map (fun entry => entry.1.id) := by
      apply List.mem_append_right
      exact List.mem_cons_self
    have hwInStepBool : (acc ++ (w :: rest).map (fun entry => entry.1.id)).contains w.1.id = true :=
      List.elem_eq_true_of_mem hwInStep
    unfold untaintedCount
    apply length_filter_lt_of_imp_and_witness log
      (fun p => !(acc ++ (w :: rest).map (fun entry => entry.1.id)).contains p.id)
      (fun p => !acc.contains p.id)
    · intro x _ hx
      cases hc : acc.contains x.id
      · rfl
      · have hMemAcc : x.id ∈ acc := List.mem_of_elem_eq_true hc
        have hMemApp : x.id ∈ acc ++ (w :: rest).map (fun entry => entry.1.id) :=
          List.mem_append_left _ hMemAcc
        have hAppTrue : (acc ++ (w :: rest).map (fun entry => entry.1.id)).contains x.id = true :=
          List.elem_eq_true_of_mem hMemApp
        rw [hAppTrue] at hx
        cases hx
    · exact hwInLog
    · exact hwNotAcc
    · simp

private theorem iterateTaint_reaches_fixed_point (log : List SignedPatch) :
    ∀ n acc, untaintedCount log acc ≤ n →
      taintStep log (iterateTaint log n acc) = iterateTaint log n acc
  | 0, acc, hle => by
    rcases taintStep_strict_decrease_or_fixed log acc with hfix | hlt
    · exact hfix
    · omega
  | n + 1, acc, hle => by
    rcases taintStep_strict_decrease_or_fixed log acc with hfix | hlt
    · simp only [iterateTaint, hfix]
      rw [iterateTaint_stationary_of_step_eq log n acc hfix]
      exact hfix
    · simp only [iterateTaint]
      apply iterateTaint_reaches_fixed_point log n (taintStep log acc)
      omega

/-- Theorem 16: `taintClosure` is a true fixed point of `taintStep`. -/
theorem taintClosure_fixed_point (log : List SignedPatch) (badActor : ActorID) :
    taintStep log (taintClosure log badActor) = taintClosure log badActor := by
  unfold taintClosure
  apply iterateTaint_reaches_fixed_point
  unfold untaintedCount
  exact List.length_filter_le _ _

/--
  Theorem 17 (Order-Sensitive Transitive Taint-Closure Completeness):
  For EVERY indexed patch `(p, idx) ∈ log.zipIdx`, if `p` depends on any tainted parent,
  tainted superseded patch, or references (via `readDeps`, `assumes`, same-node mutations,
  or outgoing edges) any node written by a prior (`i < idx`) tainted patch, then `p` is
  GUARANTEED to be in `taintClosure log badActor`.
-/
theorem taintClosure_closed_under_deps (log : List SignedPatch) (badActor : ActorID)
    (p : SignedPatch) (idx : Nat) (hIn : (p, idx) ∈ log.zipIdx)
    (hDep : patchDependsOnTaintAt log (taintClosure log badActor) idx p = true) :
    p.id ∈ taintClosure log badActor := by
  by_cases hMem : (taintClosure log badActor).contains p.id = true
  · exact List.mem_of_elem_eq_true hMem
  · have hFalse : (taintClosure log badActor).contains p.id = false := Bool.eq_false_iff.mpr hMem
    have hFix := taintClosure_fixed_point log badActor
    have hInNew : p.id ∈ taintStep log (taintClosure log badActor) := by
      unfold taintStep
      apply List.mem_append_right
      rw [List.mem_map]
      refine ⟨(p, idx), ?_, rfl⟩
      rw [List.mem_filter]
      exact ⟨hIn, by rw [hFalse, hDep]; rfl⟩
    rw [hFix] at hInNew
    exact hInNew

/-- Corollary: a patch referencing a prior tainted node via an outgoing edge is guaranteed tainted. -/
theorem taintClosure_closed_under_edges (log : List SignedPatch) (badActor : ActorID)
    (p : SignedPatch) (idx : Nat) (op : GraphOp) (e : Edge)
    (hIn : (p, idx) ∈ log.zipIdx)
    (hOp : op ∈ p.mutates)
    (hEdge : e ∈ opEdges op)
    (hPrior : e.to ∈ priorTaintedNodes log (taintClosure log badActor) idx) :
    p.id ∈ taintClosure log badActor := by
  apply taintClosure_closed_under_deps log badActor p idx hIn
  unfold patchDependsOnTaintAt
  have hRef : e.to ∈ patchReferencedNodes p := by
    unfold patchReferencedNodes
    apply List.mem_append_right
    rw [List.mem_map]
    refine ⟨e, ?_, rfl⟩
    rw [List.mem_flatMap]
    exact ⟨op, hOp, hEdge⟩
  simp only [Bool.or_eq_true, List.any_eq_true, List.contains_eq_mem, decide_eq_true_eq]
  exact Or.inr ⟨e.to, hRef, hPrior⟩

/-- Corollary: a patch assuming a prior tainted node is guaranteed tainted. -/
theorem taintClosure_closed_under_assumes (log : List SignedPatch) (badActor : ActorID)
    (p : SignedPatch) (idx : Nat) (nid : NodeID)
    (hIn : (p, idx) ∈ log.zipIdx)
    (hAss : nid ∈ p.assumes)
    (hPrior : nid ∈ priorTaintedNodes log (taintClosure log badActor) idx) :
    p.id ∈ taintClosure log badActor := by
  apply taintClosure_closed_under_deps log badActor p idx hIn
  unfold patchDependsOnTaintAt
  have hRef : nid ∈ patchReferencedNodes p := by
    unfold patchReferencedNodes
    apply List.mem_append_left
    apply List.mem_append_left
    exact List.mem_append_right _ hAss
  simp only [Bool.or_eq_true, List.any_eq_true, List.contains_eq_mem, decide_eq_true_eq]
  exact Or.inr ⟨nid, hRef, hPrior⟩

/-- Order sensitivity: at index 0, `priorTaintedNodes` is empty, so later malicious patches
    cannot retroactively taint an earlier node-only edit through node references. -/
theorem priorTaintedNodes_zero_empty (log : List SignedPatch) (taintedIds : List PatchID) :
    priorTaintedNodes log taintedIds 0 = [] := by
  simp [priorTaintedNodes]

-- ============================================================================
-- Issue #10: Short-Lived ML-DSA-87 Certificate TTL & Revocation Gate
-- ============================================================================

structure ShortLivedCert where
  certId : String
  actorId : ActorID
  issuerId : String
  notBefore : Nat
  notAfter : Nat
  deriving DecidableEq, Repr, BEq

inductive CertDecision where
  | valid
  | deniedUntrustedIssuer (issuerId : String)
  | deniedRevoked (certId : String)
  | deniedNotYetValid (now : Nat) (notBefore : Nat)
  | deniedExpired (now : Nat) (notAfter : Nat)
  deriving DecidableEq, Repr, BEq

def verifyCertGate
    (trustedIssuers : List String)
    (revokedCertIds : List String)
    (now : Nat)
    (cert : ShortLivedCert) : CertDecision :=
  if !trustedIssuers.contains cert.issuerId then
    .deniedUntrustedIssuer cert.issuerId
  else if revokedCertIds.contains cert.certId then
    .deniedRevoked cert.certId
  else if now < cert.notBefore then
    .deniedNotYetValid now cert.notBefore
  else if now > cert.notAfter then
    .deniedExpired now cert.notAfter
  else
    .valid

/-- Theorem 18: An expired certificate (`now > cert.notAfter`) NEVER passes `verifyCertGate`. -/
theorem cert_gate_rejects_expired
    (trustedIssuers revokedCertIds : List String) (now : Nat) (cert : ShortLivedCert)
    (hExp : now > cert.notAfter) :
    verifyCertGate trustedIssuers revokedCertIds now cert ≠ .valid := by
  intro h
  unfold verifyCertGate at h
  split at h
  · cases h
  · split at h
    · cases h
    · split at h
      · cases h
      · cases h

/-- Theorem 19: A revoked certificate (`cert.certId ∈ revokedCertIds`) NEVER passes `verifyCertGate`. -/
theorem cert_gate_rejects_revoked
    (trustedIssuers revokedCertIds : List String) (now : Nat) (cert : ShortLivedCert)
    (hRev : revokedCertIds.contains cert.certId = true) :
    verifyCertGate trustedIssuers revokedCertIds now cert ≠ .valid := by
  intro h
  unfold verifyCertGate at h
  split at h
  · cases h
  · cases h

end KetSpec
