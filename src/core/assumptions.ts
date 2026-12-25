import { bindTypeScriptEdit, type BindEditResult } from "./binder.ts";
import { hashBody, hashContract, SemanticGraph } from "./graph.ts";
import { resolveTemplate } from "./projector.ts";
import type {
  Assumption,
  CausalPatch,
  FrontierID,
  ModuleName,
  NodeID,
  PatchID,
  QueryKind,
  Witness,
} from "./types.ts";

export interface ReadFootprintEntry {
  nodeId: NodeID;
  name: string;
  contractHash: string;
  bodyHash: string;
  bodySnapshot: string;
}

export interface SoftBodyDrift {
  nodeId: NodeID;
  name: string;
  oldBodyHash: string;
  newBodyHash: string;
  oldBody: string;
  newBody: string;
  reason: string;
}

/**
 * Gap #2 Prototype: Implicit Three-Layer Assumption Capture.
 *
 * Wraps an agent's read/query/edit workflow inside a Lens so the agent NEVER has to
 * manually write `assumes` arrays or behavioral tags:
 *  - Layer 1: Compiler-derived contract assumptions from Binder edges
 *  - Layer 2: Automatic Read-Set footprint (contractHash + bodyHash of every node inspected)
 *  - Layer 3: Automatic Query assumptions (e.g., all_implementors / module_nodes)
 *
 * When a node that the agent BOTH read AND calls changes its body without changing its
 * contract, `detectSoftBodyDrift()` surfaces the exact 5-line behavioral diff automatically!
 */
export class LensSession {
  readonly baseFrontier: FrontierID;
  readonly baseGraph: SemanticGraph;
  readonly author: string;

  private readonly observedReads = new Map<NodeID, ReadFootprintEntry>();
  private readonly observedQueries = new Map<string, Assumption>();
  private readonly referencedTargets = new Set<NodeID>();

  constructor(baseFrontier: FrontierID, baseGraph: SemanticGraph, author: string) {
    this.baseFrontier = baseFrontier;
    this.baseGraph = baseGraph.clone();
    this.author = author;
  }

  /** Agent reads a node as normal TypeScript; session records (contractHash, bodyHash) silently. */
  readNode(nodeId: NodeID): string {
    const node = this.baseGraph.getNode(nodeId);
    if (!node) throw new Error(`Missing node ${nodeId}`);

    const rendered = resolveTemplate(node.body, this.baseGraph, node);
    this.observedReads.set(nodeId, {
      nodeId,
      name: node.name,
      contractHash: hashContract(node.contract),
      bodyHash: hashBody(node.body),
      bodySnapshot: rendered,
    });
    return rendered;
  }

  /** Agent runs a graph query; session records a Query assumption automatically. */
  query(kind: QueryKind, target: string): NodeID[] {
    const assumption = this.baseGraph.assumeQuery(kind, target);
    this.observedQueries.set(`${kind}:${target}`, assumption);
    return assumption.kind === "query" ? [...assumption.expectedNodeIds] : [];
  }

  /** Edit using normal TypeScript via the Transparent Binder and build a complete CausalPatch. */
  createPatchFromCode(options: {
    id: PatchID;
    intent: string;
    goalId?: string;
    module: ModuleName;
    code: string;
    targetNodeId?: NodeID;
    parents?: PatchID[];
    witnesses?: Witness[];
  }): { patch: CausalPatch; bindResult: BindEditResult } {
    const bindResult = bindTypeScriptEdit(this.baseGraph, {
      module: options.module,
      code: options.code,
      targetNodeId: options.targetNodeId,
    });

    for (const sym of bindResult.boundSymbols) {
      this.referencedTargets.add(sym.resolvedNodeId);
    }

    // Merge compiler-derived contract assumptions + recorded query assumptions
    const dedupedAssumes: Assumption[] = [...bindResult.assumes];
    const seenContractIds = new Set(
      dedupedAssumes
        .filter((a): a is Extract<Assumption, { kind: "contract" }> => a.kind === "contract")
        .map((a) => a.nodeId),
    );

    // Also include contract assumptions for any read-and-referenced nodes
    for (const nodeId of this.referencedTargets) {
      if (!seenContractIds.has(nodeId) && this.baseGraph.getNode(nodeId)) {
        dedupedAssumes.push(this.baseGraph.assumeContract(nodeId));
        seenContractIds.add(nodeId);
      }
    }

    for (const q of this.observedQueries.values()) {
      dedupedAssumes.push(q);
    }

    const patch: CausalPatch = {
      id: options.id,
      author: this.author,
      intent: options.intent,
      goalId: options.goalId,
      baseFrontier: this.baseFrontier,
      parents: options.parents ?? [],
      assumes: dedupedAssumes,
      mutates: bindResult.ops,
      witnesses: options.witnesses ?? [],
    };

    return { patch, bindResult };
  }

  getStrongReadSet(): ReadFootprintEntry[] {
    return [...this.observedReads.values()].filter((r) =>
      this.referencedTargets.has(r.nodeId),
    );
  }

  /**
   * Checks whether any node in the agent's Strong Read Set (read AND referenced)
   * changed its implementation body even though its contract stayed identical.
   */
  detectSoftBodyDrift(currentGraph: SemanticGraph): SoftBodyDrift[] {
    const drifts: SoftBodyDrift[] = [];
    for (const entry of this.getStrongReadSet()) {
      const current = currentGraph.getNode(entry.nodeId);
      if (!current) continue;
      const curContractHash = hashContract(current.contract);
      const curBodyHash = hashBody(current.body);

      if (curContractHash === entry.contractHash && curBodyHash !== entry.bodyHash) {
        drifts.push({
          nodeId: entry.nodeId,
          name: current.name,
          oldBodyHash: entry.bodyHash,
          newBodyHash: curBodyHash,
          oldBody: entry.bodySnapshot,
          newBody: resolveTemplate(current.body, currentGraph, current),
          reason: `Read-and-referenced node ${current.name} (${entry.nodeId}) changed implementation body with unchanged contract`,
        });
      }
    }
    return drifts;
  }
}
