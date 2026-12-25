import { createHash } from "node:crypto";
import { cloneNode, hashBody, hashContract, SemanticGraph } from "./graph.ts";
import type { Assumption, EdgeKind, NodeID, SemanticNode } from "./types.ts";

/**
 * Tier-2 Toolchain / CLI Environment Manifest (kept OUT of the code-symbol graph!).
 * Changing a pinned tool (e.g. tsc or test runner) updates `environmentDigest` via SHA-512
 * without polluting the code call graph or triggering false consumer API bumps.
 */
export interface ToolchainPin {
  name: string;
  version: string;
  contentDigest: string;
}

export function computeEnvironmentDigest(tools: ToolchainPin[]): string {
  const canonical = [...tools]
    .sort((a, b) => a.name.localeCompare(b.name))
    .map((t) => `${t.name}@${t.version}:${t.contentDigest}`);
  return createHash("sha512").update(JSON.stringify(canonical)).digest("hex").slice(0, 24);
}

export interface SubgraphPullPolicy {
  allowNetworkEffect: boolean;
  allowDbEffect: boolean;
}

export interface SubgraphPullResult {
  ok: boolean;
  reason?: string;
  pulledNodeIds: NodeID[];
  omittedUpstreamNodeIds: NodeID[];
  detectedEffects: { nodeId: NodeID; effectKind: EdgeKind; target: NodeID }[];
  closureHash: string;
  pulledNodes: SemanticNode[];
}

const EFFECT_KINDS = new Set<EdgeKind>([
  "effect_db",
  "effect_net",
  "effect_clock",
  "effect_state",
]);

/**
 * Minimal Transitive Closure Pulling (1:1 mirror of Lean 4 `KetSpec.Dependencies`!):
 * Pulls ONLY `Closure(rootNodeIds)` from an upstream Settled Frontier graph, omitting all
 * unused upstream nodes (zero bloat, zero exposure to unreachable CVEs/effects), and enforces
 * the supply-chain effect gate BEFORE merging into the consumer graph!
 */
export function pullDependencySubgraph(
  upstreamGraph: SemanticGraph,
  rootNodeIds: NodeID[],
  policy: SubgraphPullPolicy = { allowNetworkEffect: false, allowDbEffect: false },
): SubgraphPullResult {
  const reached = new Set<NodeID>();
  const queue: NodeID[] = [...rootNodeIds];

  while (queue.length > 0) {
    const id = queue.shift()!;
    if (reached.has(id)) continue;
    const node = upstreamGraph.getNode(id);
    if (!node) continue;
    reached.add(id);
    for (const edge of node.edges) {
      if (!EFFECT_KINDS.has(edge.kind) && !reached.has(edge.to)) {
        queue.push(edge.to);
      }
    }
  }

  const pulledNodes: SemanticNode[] = [];
  const omittedUpstreamNodeIds: NodeID[] = [];
  const detectedEffects: SubgraphPullResult["detectedEffects"] = [];

  for (const [id, node] of upstreamGraph.nodes) {
    if (reached.has(id)) {
      pulledNodes.push(cloneNode(node));
      for (const e of node.edges) {
        if (EFFECT_KINDS.has(e.kind)) {
          detectedEffects.push({ nodeId: id, effectKind: e.kind, target: e.to });
        }
      }
    } else {
      omittedUpstreamNodeIds.push(id);
    }
  }

  pulledNodes.sort((a, b) => a.id.localeCompare(b.id));
  omittedUpstreamNodeIds.sort();

  const closureHash = createHash("sha512")
    .update(
      JSON.stringify(
        pulledNodes.map((n) => ({
          id: n.id,
          name: n.name,
          contract: hashContract(n.contract),
          body: hashBody(n.body),
          edges: n.edges,
        })),
      ),
    )
    .digest("hex")
    .slice(0, 24);

  if (
    !policy.allowNetworkEffect &&
    detectedEffects.some((e) => e.effectKind === "effect_net")
  ) {
    return {
      ok: false,
      reason: `Supply-chain gate blocked pull: unauthorized effect_net inside Closure([${rootNodeIds.join(", ")}])`,
      pulledNodeIds: pulledNodes.map((n) => n.id),
      omittedUpstreamNodeIds,
      detectedEffects,
      closureHash,
      pulledNodes: [],
    };
  }

  if (
    !policy.allowDbEffect &&
    detectedEffects.some((e) => e.effectKind === "effect_db")
  ) {
    return {
      ok: false,
      reason: `Supply-chain gate blocked pull: unauthorized effect_db inside Closure([${rootNodeIds.join(", ")}])`,
      pulledNodeIds: pulledNodes.map((n) => n.id),
      omittedUpstreamNodeIds,
      detectedEffects,
      closureHash,
      pulledNodes: [],
    };
  }

  return {
    ok: true,
    pulledNodeIds: pulledNodes.map((n) => n.id),
    omittedUpstreamNodeIds,
    detectedEffects,
    closureHash,
    pulledNodes,
  };
}

export interface RelationalCompatReport {
  compatible: boolean;
  safeAutoUpgrade: boolean;
  brokenAssumptions: { nodeId: NodeID; reason: string; oldReality: string; newReality: string }[];
  pullResult: SubgraphPullResult;
}

/**
 * Consumer-Relative Compatibility (Replacing Global SemVer!):
 * Checks whether an upstream Frontier update is provably compatible with THIS consumer's
 * used subgraph + causal `assumes`, even if upstream deleted or broke unrelated exports!
 */
export function checkRelationalUpgrade(
  consumerAssumptions: Assumption[],
  usedUpstreamRoots: NodeID[],
  nextUpstreamGraph: SemanticGraph,
  policy?: SubgraphPullPolicy,
): RelationalCompatReport {
  const pullResult = pullDependencySubgraph(nextUpstreamGraph, usedUpstreamRoots, policy);
  if (!pullResult.ok) {
    return {
      compatible: false,
      safeAutoUpgrade: false,
      brokenAssumptions: [],
      pullResult,
    };
  }

  const pulledGraph = new SemanticGraph(pullResult.pulledNodes.map((n) => [n.id, n]));
  const brokenAssumptions: RelationalCompatReport["brokenAssumptions"] = [];

  for (const a of consumerAssumptions) {
    const check = pulledGraph.checkAssumption(a);
    if (!check.satisfied) {
      brokenAssumptions.push({
        nodeId: a.kind === "query" ? a.target : a.nodeId,
        reason: check.reason ?? "Assumption violated",
        oldReality: check.oldReality,
        newReality: check.newReality,
      });
    }
  }

  const compatible = brokenAssumptions.length === 0;
  return {
    compatible,
    safeAutoUpgrade: compatible && pullResult.ok,
    brokenAssumptions,
    pullResult,
  };
}
