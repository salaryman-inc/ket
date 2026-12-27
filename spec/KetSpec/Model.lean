namespace KetSpec

abbrev NodeID := String
abbrev PatchID := String
abbrev ModuleName := String
abbrev ActorID := String
abbrev WitnessID := String

inductive EdgeKind where
  | calls
  | uses_type
  | implements
  | reads
  | ordered_after
  | uses_resource
  | effect_db
  | effect_net
  | effect_clock
  | effect_state
  deriving DecidableEq, Repr, BEq

structure Edge where
  to : NodeID
  kind : EdgeKind
  deriving DecidableEq, Repr, BEq

structure Contract where
  signature : String
  behaviorTags : List String
  deriving DecidableEq, Repr, BEq

structure SemanticNode where
  id : NodeID
  projection : String := ""
  filePath : Option String := none
  moduleName : ModuleName
  name : String
  contract : Contract
  body : String
  edges : List Edge
  deriving DecidableEq, Repr, BEq

/-- Total-map representation of a SemanticGraph for clean extensional proofs. -/
structure SemanticGraph where
  nodes : NodeID → Option SemanticNode

namespace SemanticGraph

def empty : SemanticGraph :=
  { nodes := fun _ => none }

def get (g : SemanticGraph) (id : NodeID) : Option SemanticNode :=
  g.nodes id

def set (g : SemanticGraph) (k : NodeID) (v : Option SemanticNode) : SemanticGraph :=
  { nodes := fun id => if id = k then v else g.nodes id }

def ofList (ns : List SemanticNode) : SemanticGraph :=
  ns.foldl (fun g n => g.set n.id (some n)) empty

@[ext]
theorem ext {g1 g2 : SemanticGraph} (h : ∀ id, g1.nodes id = g2.nodes id) : g1 = g2 := by
  cases g1
  cases g2
  congr
  funext id
  exact h id

theorem get_set_same (g : SemanticGraph) (k : NodeID) (v : Option SemanticNode) :
    (g.set k v).nodes k = v := by
  simp [set]

theorem get_set_other (g : SemanticGraph) (k id : NodeID) (v : Option SemanticNode)
    (hne : id ≠ k) : (g.set k v).nodes id = g.nodes id := by
  simp [set, hne]

theorem set_set_comm (g : SemanticGraph) (k1 k2 : NodeID)
    (v1 v2 : Option SemanticNode) (hne : k1 ≠ k2) :
    (g.set k1 v1).set k2 v2 = (g.set k2 v2).set k1 v1 := by
  apply SemanticGraph.ext
  intro id
  by_cases h2 : id = k2
  · subst h2
    have h1 : id ≠ k1 := fun h => hne h.symm
    simp [set, h1]
  · by_cases h1 : id = k1
    · subst h1
      simp [set, h2]
    · simp [set, h1, h2]

end SemanticGraph

inductive GraphOp where
  | addNode (node : SemanticNode)
  | removeNode (nodeId : NodeID)
  | mutateBody (nodeId : NodeID) (newBody : String) (newEdges : List Edge)
  | changeContract (nodeId : NodeID) (newContract : Contract) (newBody : String) (newEdges : List Edge)
  | renameSymbol (nodeId : NodeID) (newName : String)
  | moveNode (nodeId : NodeID) (targetModule : ModuleName) (targetFilePath : Option String := none)
  | resolveSuperposition (nodeId : NodeID) (unifiedContract : Contract) (unifiedBody : String)
      (unifiedEdges : List Edge) (supersedes : List PatchID)
  | setProjection (nodeId : NodeID) (projection : String) (filePath : Option String := none)
  deriving DecidableEq, Repr, BEq

def opTargetNodeId : GraphOp → NodeID
  | .addNode node => node.id
  | .removeNode id => id
  | .mutateBody id _ _ => id
  | .changeContract id _ _ _ => id
  | .renameSymbol id _ => id
  | .moveNode id _ _ => id
  | .resolveSuperposition id _ _ _ _ => id
  | .setProjection id _ _ => id

inductive PairRelation where
  | commutes
  | superposition
  | structuralConflict
  deriving DecidableEq, Repr, BEq

structure SuperpositionVariant where
  patchId : PatchID
  contract : Contract
  body : String
  edges : List Edge
  deriving DecidableEq, Repr, BEq

structure Superposition where
  nodeId : NodeID
  variants : List SuperpositionVariant
  deriving DecidableEq, Repr, BEq

inductive ActorType where
  | human
  | agent
  | synthesizer
  deriving DecidableEq, Repr, BEq

structure Principal where
  actorId : ActorID
  actorType : ActorType
  delegatedBy : ActorID
  deriving DecidableEq, Repr, BEq

structure SignedPatch where
  id : PatchID
  principal : Principal
  parents : List PatchID
  supersedes : List PatchID
  readDeps : List NodeID
  mutates : List GraphOp
  removedWitnesses : List WitnessID
  coSigned : Bool
  witnesses : List WitnessID := []
  touchedTargets : List String := []
  assumes : List NodeID := []
  deriving DecidableEq, Repr, BEq

end KetSpec
