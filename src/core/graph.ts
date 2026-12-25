import { createHash } from "node:crypto";
import type {
  Assumption,
  Contract,
  ModuleName,
  NodeID,
  QueryKind,
  SemanticNode,
  SuperpositionNode,
} from "./types.ts";

export function hashContract(contract: Contract): string {
  const canonical = JSON.stringify({
    signature: contract.signature.trim(),
    behaviorTags: [...contract.behaviorTags].sort(),
  });
  return createHash("sha384").update(canonical).digest("hex").slice(0, 16);
}

export function hashBody(body: string): string {
  return createHash("sha384").update(body.trim()).digest("hex").slice(0, 16);
}

export function formatContractSummary(contract: Contract): string {
  const tags =
    contract.behaviorTags.length > 0
      ? ` [tags: ${[...contract.behaviorTags].sort().join(", ")}]`
      : "";
  return `${contract.signature}${tags}`;
}

export function cloneNode(node: SemanticNode): SemanticNode {
  return {
    ...node,
    language: node.language,
    filePath: node.filePath,
    directive: node.directive,
    orderRank: node.orderRank,
    leadingTrivia: node.leadingTrivia,
    previousNames: node.previousNames ? [...node.previousNames] : undefined,
    isDefaultExport: node.isDefaultExport,
    contract: {
      signature: node.contract.signature,
      behaviorTags: [...node.contract.behaviorTags],
    },
    edges: node.edges.map((e) => ({ ...e })),
    externalImports: node.externalImports
      ? node.externalImports.map((ei) => ({ ...ei }))
      : undefined,
  };
}

export class SemanticGraph {
  readonly nodes: Map<NodeID, SemanticNode>;
  readonly superpositions: Map<NodeID, SuperpositionNode>;

  constructor(
    nodes?: Iterable<[NodeID, SemanticNode]>,
    superpositions?: Iterable<[NodeID, SuperpositionNode]>,
  ) {
    this.nodes = new Map();
    if (nodes) {
      for (const [id, node] of nodes) {
        this.nodes.set(id, cloneNode(node));
      }
    }
    this.superpositions = new Map();
    if (superpositions) {
      for (const [id, sp] of superpositions) {
        this.superpositions.set(id, {
          nodeId: sp.nodeId,
          base: cloneNode(sp.base),
          variants: sp.variants.map((v) => ({
            ...v,
            contract: {
              signature: v.contract.signature,
              behaviorTags: [...v.contract.behaviorTags],
            },
            edges: v.edges.map((e) => ({ ...e })),
            witnesses: v.witnesses.map((w) => ({
              ...w,
              targetNodes: [...w.targetNodes],
            })),
          })),
        });
      }
    }
  }

  clone(): SemanticGraph {
    return new SemanticGraph(this.nodes, this.superpositions);
  }

  getNode(id: NodeID): SemanticNode | undefined {
    return this.nodes.get(id);
  }

  getNodesByModule(moduleName: ModuleName): SemanticNode[] {
    return [...this.nodes.values()]
      .filter((n) => n.module === moduleName)
      .sort((a, b) => a.id.localeCompare(b.id));
  }

  getModules(): ModuleName[] {
    const mods = new Set<ModuleName>();
    for (const node of this.nodes.values()) {
      mods.add(node.module);
    }
    return [...mods].sort();
  }

  evaluateQuery(query: QueryKind, target: string): NodeID[] {
    const matches: NodeID[] = [];
    for (const node of this.nodes.values()) {
      if (query === "module_nodes" && node.module === target) {
        matches.push(node.id);
      } else if (
        query === "implementors" &&
        node.edges.some((e) => e.kind === "implements" && e.to === target)
      ) {
        matches.push(node.id);
      } else if (
        query === "callers" &&
        node.edges.some((e) => e.kind === "calls" && e.to === target)
      ) {
        matches.push(node.id);
      }
    }
    return matches.sort();
  }

  assumeContract(nodeId: NodeID): Assumption {
    const node = this.nodes.get(nodeId);
    if (!node) {
      throw new Error(`Cannot snapshot assumption for missing node ${nodeId}`);
    }
    return {
      kind: "contract",
      nodeId,
      expectedContractHash: hashContract(node.contract),
      expectedSummary: formatContractSummary(node.contract),
    };
  }

  assumeBehaviorTag(nodeId: NodeID, tag: string): Assumption {
    const node = this.nodes.get(nodeId);
    if (!node) {
      throw new Error(`Cannot snapshot behavior tag for missing node ${nodeId}`);
    }
    return {
      kind: "behavior_tag",
      nodeId,
      tag,
      expectedPresent: node.contract.behaviorTags.includes(tag),
    };
  }

  assumeQuery(query: QueryKind, target: string): Assumption {
    return {
      kind: "query",
      query,
      target,
      expectedNodeIds: this.evaluateQuery(query, target),
    };
  }

  checkAssumption(assumption: Assumption): {
    satisfied: boolean;
    reason?: string;
    oldReality: string;
    newReality: string;
  } {
    if (assumption.kind === "contract") {
      const node = this.nodes.get(assumption.nodeId);
      if (!node) {
        return {
          satisfied: false,
          reason: `Assumed node ${assumption.nodeId} was removed`,
          oldReality: assumption.expectedSummary,
          newReality: "<deleted>",
        };
      }
      const actualHash = hashContract(node.contract);
      const actualSummary = formatContractSummary(node.contract);
      return {
        satisfied: actualHash === assumption.expectedContractHash,
        reason:
          actualHash === assumption.expectedContractHash
            ? undefined
            : `Contract of ${node.name} (${node.id}) changed`,
        oldReality: assumption.expectedSummary,
        newReality: actualSummary,
      };
    }

    if (assumption.kind === "behavior_tag") {
      const node = this.nodes.get(assumption.nodeId);
      if (!node) {
        return {
          satisfied: false,
          reason: `Assumed node ${assumption.nodeId} was removed`,
          oldReality: `${assumption.tag}=${assumption.expectedPresent}`,
          newReality: "<deleted>",
        };
      }
      const actualPresent = node.contract.behaviorTags.includes(assumption.tag);
      return {
        satisfied: actualPresent === assumption.expectedPresent,
        reason:
          actualPresent === assumption.expectedPresent
            ? undefined
            : `Behavioral tag "${assumption.tag}" on ${node.name} (${node.id}) changed`,
        oldReality: `${assumption.tag}=${assumption.expectedPresent}`,
        newReality: `${assumption.tag}=${actualPresent}`,
      };
    }

    const actualIds = this.evaluateQuery(assumption.query, assumption.target);
    const expectedSorted = [...assumption.expectedNodeIds].sort();
    const same =
      actualIds.length === expectedSorted.length &&
      actualIds.every((id, i) => id === expectedSorted[i]);
    return {
      satisfied: same,
      reason: same
        ? undefined
        : `Query ${assumption.query}(${assumption.target}) result set changed`,
      oldReality: `[${expectedSorted.join(", ")}]`,
      newReality: `[${actualIds.join(", ")}]`,
    };
  }
}
