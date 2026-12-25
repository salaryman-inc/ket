import { cloneNode, hashContract, SemanticGraph } from "./graph.ts";
import type {
  CausalConflict,
  CausalPatch,
  Edge,
  GraphOp,
  NodeID,
  PatchID,
  StructuralConflict,
  SuperpositionNode,
  SuperpositionVariant,
} from "./types.ts";

export type PairRelation =
  | "commutes"
  | "superposition"
  | "structural_conflict";

export function opTargetNodeId(op: GraphOp): NodeID {
  return op.kind === "AddNode" ? op.node.id : op.nodeId;
}

/**
 * Mathematical commutation relation for two concurrent (non-ancestor) graph ops.
 * This is the core of the Patch Algebra:
 * - RenameSymbol(N) + MutateBody(N) => COMMUTES!
 * - MoveNode(N) + MutateBody(N) => COMMUTES!
 * - RenameSymbol(N) + MoveNode(N) => COMMUTES!
 * - MutateBody(N) + MutateBody(N) => SUPERPOSITION (A ⊕ B)!
 */
export function classifyOpPair(opA: GraphOp, opB: GraphOp): PairRelation {
  const idA = opTargetNodeId(opA);
  const idB = opTargetNodeId(opB);

  // Two distinct nodes: check module+name collision only for AddNode + AddNode
  if (idA !== idB) {
    if (
      opA.kind === "AddNode" &&
      opB.kind === "AddNode" &&
      opA.node.module === opB.node.module &&
      opA.node.name === opB.node.name
    ) {
      return "structural_conflict";
    }
    return "commutes";
  }

  // Same node:
  if (opA.kind === "ResolveSuperposition" || opB.kind === "ResolveSuperposition") {
    return "commutes";
  }

  if (opA.kind === "RemoveNode" || opB.kind === "RemoveNode") {
    if (opA.kind === "RemoveNode" && opB.kind === "RemoveNode") {
      return "commutes";
    }
    return "structural_conflict";
  }

  if (opA.kind === "AddNode" || opB.kind === "AddNode") {
    return "structural_conflict";
  }

  // Rename + Move commute; Rename + MutateBody/ChangeContract commute; Move + MutateBody/ChangeContract commute!
  const isMetaA = opA.kind === "RenameSymbol" || opA.kind === "MoveNode";
  const isMetaB = opB.kind === "RenameSymbol" || opB.kind === "MoveNode";

  if (isMetaA && isMetaB) {
    if (opA.kind !== opB.kind) {
      return "commutes";
    }
    if (
      opA.kind === "RenameSymbol" &&
      opB.kind === "RenameSymbol" &&
      opA.newName === opB.newName
    ) {
      return "commutes";
    }
    if (
      opA.kind === "MoveNode" &&
      opB.kind === "MoveNode" &&
      opA.targetModule === opB.targetModule
    ) {
      return "commutes";
    }
    return "structural_conflict";
  }

  if (isMetaA !== isMetaB) {
    return "commutes";
  }

  // Both are body/contract edits on the SAME node -> first-class Superposition!
  return "superposition";
}

export interface PatchApplicationResult {
  graph: SemanticGraph;
  superpositions: SuperpositionNode[];
  structuralConflicts: StructuralConflict[];
  causalConflicts: CausalConflict[];
  commutedPairs: string[];
}

function isAncestor(
  candidateAncestor: PatchID,
  patchId: PatchID,
  patchMap: Map<PatchID, CausalPatch>,
): boolean {
  const visited = new Set<PatchID>();
  const stack = [...(patchMap.get(patchId)?.parents ?? [])];
  while (stack.length > 0) {
    const cur = stack.pop()!;
    if (cur === candidateAncestor) return true;
    if (visited.has(cur)) continue;
    visited.add(cur);
    const parentPatch = patchMap.get(cur);
    if (parentPatch) {
      for (const p of parentPatch.parents) stack.push(p);
    }
  }
  return false;
}

function topoSortPatches(patches: CausalPatch[]): CausalPatch[] {
  const byId = new Map(patches.map((p) => [p.id, p]));
  const inDegree = new Map<PatchID, number>();
  const children = new Map<PatchID, PatchID[]>();

  for (const p of patches) {
    inDegree.set(p.id, 0);
    children.set(p.id, []);
  }
  for (const p of patches) {
    for (const parentId of p.parents) {
      if (byId.has(parentId)) {
        inDegree.set(p.id, (inDegree.get(p.id) ?? 0) + 1);
        children.get(parentId)!.push(p.id);
      }
    }
  }

  const ready = patches
    .filter((p) => (inDegree.get(p.id) ?? 0) === 0)
    .map((p) => p.id)
    .sort();
  const ordered: CausalPatch[] = [];

  while (ready.length > 0) {
    const id = ready.shift()!;
    ordered.push(byId.get(id)!);
    for (const childId of children.get(id) ?? []) {
      const next = (inDegree.get(childId) ?? 1) - 1;
      inDegree.set(childId, next);
      if (next === 0) {
        ready.push(childId);
        ready.sort();
      }
    }
  }

  if (ordered.length !== patches.length) {
    throw new Error("Cycle detected in patch parent DAG");
  }
  return ordered;
}

/**
 * Apply a set of patches to a base SemanticGraph using the Patch Algebra.
 * Commuting ops compose cleanly regardless of order; concurrent body/contract
 * edits on the same node form typed SuperpositionNodes instead of aborting.
 */
export function applyPatchSet(
  baseGraph: SemanticGraph,
  patches: CausalPatch[],
): PatchApplicationResult {
  const graph = baseGraph.clone();
  const ordered = topoSortPatches(patches);
  const patchMap = new Map(ordered.map((p) => [p.id, p]));

  const structuralConflicts: StructuralConflict[] = [];
  const commutedPairs: string[] = [];

  // Track which patches mutated which nodes (and how) for commutation & superposition detection
  const implWriters = new Map<
    NodeID,
    { patch: CausalPatch; op: Extract<GraphOp, { kind: "MutateBody" | "ChangeContract" }> }[]
  >();
  const renameWriters = new Map<NodeID, { patchId: PatchID; newName: string }[]>();
  const moveWriters = new Map<NodeID, { patchId: PatchID; targetModule: string }[]>();
  const deleteWriters = new Map<NodeID, PatchID[]>();
  const resolvedNodes = new Set<NodeID>();

  // First record resolution supersessions so superseded writers don't stay in superposition
  const supersededByResolution = new Map<NodeID, Set<PatchID>>();
  for (const p of ordered) {
    for (const op of p.mutates) {
      if (op.kind === "ResolveSuperposition") {
        let set = supersededByResolution.get(op.nodeId);
        if (!set) {
          set = new Set();
          supersededByResolution.set(op.nodeId, set);
        }
        for (const sid of op.supersedes) set.add(sid);
      }
    }
  }

  for (const patch of ordered) {
    for (const op of patch.mutates) {
      if (op.kind === "AddNode") {
        const existing = graph.getNode(op.node.id);
        if (existing) {
          structuralConflicts.push({
            kind: "duplicate_name",
            nodeId: op.node.id,
            patchIds: [patch.id],
            reason: `Node ID ${op.node.id} already exists`,
          });
          continue;
        }
        const nameCollision = [...graph.nodes.values()].find(
          (n) => n.module === op.node.module && n.name === op.node.name,
        );
        if (nameCollision) {
          structuralConflicts.push({
            kind: "duplicate_name",
            nodeId: op.node.id,
            patchIds: [patch.id],
            reason: `Duplicate symbol "${op.node.name}" in module "${op.node.module}"`,
          });
          continue;
        }
        graph.nodes.set(op.node.id, cloneNode(op.node));
        continue;
      }

      if (op.kind === "RemoveNode") {
        const list = deleteWriters.get(op.nodeId) ?? [];
        list.push(patch.id);
        deleteWriters.set(op.nodeId, list);
        graph.nodes.delete(op.nodeId);
        continue;
      }

      if (op.kind === "RenameSymbol") {
        const node = graph.getNode(op.nodeId);
        if (!node) {
          structuralConflicts.push({
            kind: "missing_node",
            nodeId: op.nodeId,
            patchIds: [patch.id],
            reason: `Cannot rename missing node ${op.nodeId}`,
          });
          continue;
        }
        const prevRenames = renameWriters.get(op.nodeId) ?? [];
        const concurrentConflict = prevRenames.find(
          (r) =>
            r.newName !== op.newName &&
            !isAncestor(r.patchId, patch.id, patchMap),
        );
        if (concurrentConflict) {
          structuralConflicts.push({
            kind: "concurrent_rename",
            nodeId: op.nodeId,
            patchIds: [concurrentConflict.patchId, patch.id],
            reason: `Concurrent rename of ${op.nodeId}: "${concurrentConflict.newName}" vs "${op.newName}"`,
          });
          continue;
        }
        prevRenames.push({ patchId: patch.id, newName: op.newName });
        renameWriters.set(op.nodeId, prevRenames);

        // Record commutation if impl was also edited concurrently
        for (const w of implWriters.get(op.nodeId) ?? []) {
          if (!isAncestor(w.patch.id, patch.id, patchMap)) {
            commutedPairs.push(
              `RenameSymbol(${op.nodeId} -> ${op.newName}) [${patch.id}] ⇄ ${w.op.kind}(${op.nodeId}) [${w.patch.id}]`,
            );
          }
        }
        if (node.name !== op.newName) {
          const prev = node.previousNames ? [...node.previousNames] : [];
          if (!prev.includes(node.name)) prev.push(node.name);
          node.previousNames = prev;
        }
        node.name = op.newName;
        continue;
      }

      if (op.kind === "MoveNode") {
        const node = graph.getNode(op.nodeId);
        if (!node) {
          structuralConflicts.push({
            kind: "missing_node",
            nodeId: op.nodeId,
            patchIds: [patch.id],
            reason: `Cannot move missing node ${op.nodeId}`,
          });
          continue;
        }
        const prevMoves = moveWriters.get(op.nodeId) ?? [];
        const concurrentConflict = prevMoves.find(
          (m) =>
            m.targetModule !== op.targetModule &&
            !isAncestor(m.patchId, patch.id, patchMap),
        );
        if (concurrentConflict) {
          structuralConflicts.push({
            kind: "concurrent_move",
            nodeId: op.nodeId,
            patchIds: [concurrentConflict.patchId, patch.id],
            reason: `Concurrent move of ${op.nodeId}: "${concurrentConflict.targetModule}" vs "${op.targetModule}"`,
          });
          continue;
        }
        prevMoves.push({ patchId: patch.id, targetModule: op.targetModule });
        moveWriters.set(op.nodeId, prevMoves);

        for (const w of implWriters.get(op.nodeId) ?? []) {
          if (!isAncestor(w.patch.id, patch.id, patchMap)) {
            commutedPairs.push(
              `MoveNode(${op.nodeId} -> ${op.targetModule}) [${patch.id}] ⇄ ${w.op.kind}(${op.nodeId}) [${w.patch.id}]`,
            );
          }
        }
        node.module = op.targetModule;
        continue;
      }

      if (op.kind === "MutateBody" || op.kind === "ChangeContract") {
        const node = graph.getNode(op.nodeId);
        if (!node) {
          structuralConflicts.push({
            kind: "missing_node",
            nodeId: op.nodeId,
            patchIds: [patch.id],
            reason: `Cannot edit missing node ${op.nodeId}`,
          });
          continue;
        }

        // Record algebraic commutation with concurrent Rename/Move
        for (const r of renameWriters.get(op.nodeId) ?? []) {
          if (!isAncestor(r.patchId, patch.id, patchMap)) {
            commutedPairs.push(
              `RenameSymbol(${op.nodeId} -> ${r.newName}) [${r.patchId}] ⇄ ${op.kind}(${op.nodeId}) [${patch.id}]`,
            );
          }
        }
        for (const m of moveWriters.get(op.nodeId) ?? []) {
          if (!isAncestor(m.patchId, patch.id, patchMap)) {
            commutedPairs.push(
              `MoveNode(${op.nodeId} -> ${m.targetModule}) [${m.patchId}] ⇄ ${op.kind}(${op.nodeId}) [${patch.id}]`,
            );
          }
        }

        const writers = implWriters.get(op.nodeId) ?? [];
        const concurrentWriters = writers.filter(
          (w) => !isAncestor(w.patch.id, patch.id, patchMap),
        );

        const nextContract =
          op.kind === "ChangeContract"
            ? {
                signature: op.newContract.signature,
                behaviorTags: [...op.newContract.behaviorTags],
              }
            : {
                signature: node.contract.signature,
                behaviorTags: [...node.contract.behaviorTags],
              };

        if (concurrentWriters.length > 0) {
          // Concurrent edits on the same node -> create/extend a first-class SuperpositionNode!
          const baseSnapshot = baseGraph.getNode(op.nodeId) ?? cloneNode(node);
          let sp = graph.superpositions.get(op.nodeId);
          if (!sp) {
            const initialVariants: SuperpositionVariant[] = concurrentWriters.map(
              (w) => ({
                patchId: w.patch.id,
                author: w.patch.author,
                intent: w.patch.intent,
                baseFrontier: w.patch.baseFrontier,
                contract:
                  w.op.kind === "ChangeContract"
                    ? {
                        signature: w.op.newContract.signature,
                        behaviorTags: [...w.op.newContract.behaviorTags],
                      }
                    : {
                        signature: baseSnapshot.contract.signature,
                        behaviorTags: [...baseSnapshot.contract.behaviorTags],
                      },
                body: w.op.newBody,
                edges: w.op.newEdges.map((e) => ({ ...e })),
                witnesses: w.patch.witnesses,
              }),
            );
            sp = {
              nodeId: op.nodeId,
              base: cloneNode(baseSnapshot),
              variants: initialVariants,
            };
            graph.superpositions.set(op.nodeId, sp);
          }
          sp.variants.push({
            patchId: patch.id,
            author: patch.author,
            intent: patch.intent,
            baseFrontier: patch.baseFrontier,
            contract: nextContract,
            body: op.newBody,
            edges: op.newEdges.map((e) => ({ ...e })),
            witnesses: patch.witnesses,
          });
        } else {
          // Non-concurrent (first writer or descendant of previous writer)
          node.contract = nextContract;
          node.body = op.newBody;
          node.edges = op.newEdges.map((e) => ({ ...e }));
        }

        writers.push({ patch, op });
        implWriters.set(op.nodeId, writers);
        continue;
      }

      if (op.kind === "ResolveSuperposition") {
        const node = graph.getNode(op.nodeId);
        if (!node) {
          structuralConflicts.push({
            kind: "missing_node",
            nodeId: op.nodeId,
            patchIds: [patch.id],
            reason: `Cannot resolve superposition on missing node ${op.nodeId}`,
          });
          continue;
        }
        node.contract = {
          signature: op.unifiedContract.signature,
          behaviorTags: [...op.unifiedContract.behaviorTags],
        };
        node.body = op.unifiedBody;
        node.edges = op.unifiedEdges.map((e) => ({ ...e }));

        const sp = graph.superpositions.get(op.nodeId);
        if (sp) {
          const superseded = new Set(op.supersedes);
          const remaining = sp.variants.filter((v) => !superseded.has(v.patchId));
          if (remaining.length === 0) {
            graph.superpositions.delete(op.nodeId);
            resolvedNodes.add(op.nodeId);
          } else {
            sp.variants = remaining;
          }
        }
      }
    }
  }

  // Check delete-vs-modify structural conflicts
  for (const [nodeId, delPatchIds] of deleteWriters) {
    const modIds = [
      ...(implWriters.get(nodeId) ?? []).map((w) => w.patch.id),
      ...(renameWriters.get(nodeId) ?? []).map((r) => r.patchId),
      ...(moveWriters.get(nodeId) ?? []).map((m) => m.patchId),
    ].filter((id) => !delPatchIds.includes(id));
    if (modIds.length > 0) {
      structuralConflicts.push({
        kind: "delete_vs_modify",
        nodeId,
        patchIds: [...new Set([...delPatchIds, ...modIds])],
        reason: `Node ${nodeId} was both deleted and modified concurrently`,
      });
    }
  }

  // Check dangling references across the resulting graph
  for (const node of graph.nodes.values()) {
    for (const edge of node.edges) {
      if (!graph.nodes.has(edge.to)) {
        structuralConflicts.push({
          kind: "dangling_reference",
          nodeId: edge.to,
          patchIds: ordered.map((p) => p.id),
          reason: `Node ${node.id} (${node.name}) has dangling ${edge.kind} edge to missing node ${edge.to}`,
        });
      }
    }
  }

  // Check causal assumptions of every patch against the resulting graph!
  const causalConflicts: CausalConflict[] = [];
  for (const patch of ordered) {
    // Skip patches whose writes were superseded by a ResolveSuperposition in this same set
    const isSuperseded = [...supersededByResolution.values()].some((s) =>
      s.has(patch.id),
    );
    if (isSuperseded && resolvedNodes.size > 0) {
      // Still check non-superseded assumptions if any
    }

    for (const assumption of patch.assumes) {
      const check = graph.checkAssumption(assumption);
      if (!check.satisfied) {
        // Identify which other patches mutated the assumed resource
        const culprits = findCulpritPatches(ordered, patch.id, assumption, baseGraph);
        causalConflicts.push({
          patchId: patch.id,
          causedByPatchIds: culprits,
          assumption,
          reason: check.reason ?? "Assumption violated",
          oldReality: check.oldReality,
          newReality: check.newReality,
        });
      }
    }
  }

  return {
    graph,
    superpositions: [...graph.superpositions.values()],
    structuralConflicts,
    causalConflicts,
    commutedPairs: [...new Set(commutedPairs)],
  };
}

function findCulpritPatches(
  patches: CausalPatch[],
  victimPatchId: PatchID,
  assumption: CausalPatch["assumes"][number],
  baseGraph: SemanticGraph,
): PatchID[] {
  const culprits: PatchID[] = [];
  for (const p of patches) {
    if (p.id === victimPatchId) continue;
    for (const op of p.mutates) {
      if (assumption.kind === "contract" || assumption.kind === "behavior_tag") {
        const target = opTargetNodeId(op);
        if (target === assumption.nodeId) {
          if (op.kind === "ChangeContract" || op.kind === "RemoveNode" || op.kind === "ResolveSuperposition") {
            culprits.push(p.id);
          } else if (op.kind === "MutateBody" && assumption.kind === "contract") {
            const baseNode = baseGraph.getNode(target);
            if (baseNode && hashContract(baseNode.contract) !== assumption.expectedContractHash) {
              culprits.push(p.id);
            }
          }
        }
      } else if (assumption.kind === "query") {
        // Any AddNode/RemoveNode/MoveNode/edge mutation can change a query result
        culprits.push(p.id);
      }
    }
  }
  return [...new Set(culprits)];
}

export function edgesFromIds(ids: NodeID[], kind: Edge["kind"] = "calls"): Edge[] {
  return ids.map((to) => ({ to, kind }));
}
