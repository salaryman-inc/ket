import KetSpec.Model
import KetSpec.Security

namespace KetSpec

/-- Direct outgoing NodeIDs referenced by a SemanticNode. -/
def nodeDirectDeps (n : SemanticNode) : List NodeID :=
  n.edges.map (·.to)

/-- One closure expansion step over an upstream node list. -/
def closureStep (upstream : List SemanticNode) (current : List NodeID) : List NodeID :=
  let newlyReached :=
    ((upstream.filter (fun n => current.contains n.id)).flatMap nodeDirectDeps).filter
      (fun id => !current.contains id)
  current ++ newlyReached

def iterateClosure (upstream : List SemanticNode) : Nat → List NodeID → List NodeID
  | 0, acc => acc
  | n + 1, acc => iterateClosure upstream n (closureStep upstream acc)

/-- Minimal transitive closure of NodeIDs reachable from `roots` inside `upstream`. -/
def closureIds (upstream : List SemanticNode) (roots : List NodeID) : List NodeID :=
  iterateClosure upstream upstream.length roots

/-- Pull ONLY the minimal reachable subgraph from `upstream` (omitting all unused nodes!). -/
def pullSubgraph (upstream : List SemanticNode) (roots : List NodeID) : List SemanticNode :=
  let ids := closureIds upstream roots
  upstream.filter (fun n => ids.contains n.id)

/-- Check whether any node inside a pulled subgraph carries an effect edge of `kind`. -/
def subgraphHasEffect (nodes : List SemanticNode) (kind : EdgeKind) : Bool :=
  nodes.any (fun n => n.edges.any (fun e => e.kind == kind))

/-- Supply-chain pull authorization gate (enforced BEFORE installing upstream subgraph). -/
def authorizeSubgraphPull (allowNetworkEffect : Bool) (pulled : List SemanticNode) : Bool :=
  allowNetworkEffect || !subgraphHasEffect pulled .effect_net

/--
  Theorem 22 (Pulled Subgraph Integrity):
  Every node pulled into the consumer graph comes strictly from `upstream` (nothing invented).
-/
theorem pulled_nodes_subset_upstream (upstream : List SemanticNode) (roots : List NodeID)
    (n : SemanticNode) (hIn : n ∈ pullSubgraph upstream roots) :
    n ∈ upstream := by
  unfold pullSubgraph at hIn
  exact (List.mem_filter.mp hIn).1

/--
  Theorem 23 (Supply-Chain Effect Gate Soundness):
  When `allowNetworkEffect = false`, if ANY node inside the pulled closure introduces an
  `effect_net` edge, the subgraph pull is mechanically REJECTED (`false`).
-/
theorem supply_chain_gate_blocks_network_effect (upstream : List SemanticNode)
    (roots : List NodeID) (n : SemanticNode) (e : Edge)
    (hPulled : n ∈ pullSubgraph upstream roots)
    (hEdge : e ∈ n.edges)
    (hNet : e.kind = .effect_net) :
    authorizeSubgraphPull false (pullSubgraph upstream roots) = false := by
  unfold authorizeSubgraphPull
  have hHas : subgraphHasEffect (pullSubgraph upstream roots) .effect_net = true := by
    unfold subgraphHasEffect
    rw [List.any_eq_true]
    refine ⟨n, hPulled, ?_⟩
    rw [List.any_eq_true]
    exact ⟨e, hEdge, by rw [hNet]; rfl⟩
  simp [hHas]

/--
  Theorem 24 (Unreachable Upstream Vulnerability Isolation):
  If a vulnerable/malicious node `badNode` is NOT in `closureIds upstream roots`, then
  `badNode` NEVER enters `pullSubgraph upstream roots` (provable zero exposure!).
-/
theorem unreachable_node_excluded_from_pull (upstream : List SemanticNode)
    (roots : List NodeID) (badNode : SemanticNode)
    (hNotReached : badNode.id ∉ closureIds upstream roots) :
    badNode ∉ pullSubgraph upstream roots := by
  intro hMem
  unfold pullSubgraph at hMem
  rw [List.mem_filter] at hMem
  have hInIds : badNode.id ∈ closureIds upstream roots := List.mem_of_elem_eq_true hMem.2
  exact hNotReached hInIds

end KetSpec
