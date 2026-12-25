import { applyPatchSet, opTargetNodeId } from "./algebra.ts";
import { SemanticGraph } from "./graph.ts";
import {
  authorizePatch,
  type AuthDecision,
  type CapabilityPolicy,
  type KeyRegistry,
} from "./security.ts";
import type { PatchLogStore } from "./store.ts";
import type {
  CausalConflict,
  CausalPatch,
  ComponentReport,
  FrontierID,
  NodeID,
  PatchID,
  SolveReport,
  SuperpositionNode,
  SynthesisResolver,
  VerificationResult,
  Witness,
} from "./types.ts";
import { verifyLens } from "./verifier.ts";

export interface RepoSecurityConfig {
  defaultPolicy?: CapabilityPolicy;
  actorPolicies?: Map<string, CapabilityPolicy>;
  keyRegistry?: KeyRegistry;
  store?: PatchLogStore;
  sourceDir?: string;
}

/**
 * AgentForgeRepo: Live Patch-Algebra Semantic Graph Repository
 * with Lenses, First-Class Superpositions, Causal Conflict Detection,
 * and a Continuous Frontier Solver (no branches, no serial merge queue).
 */
export class AgentForgeRepo {
  private frontierVersion = 0;
  private frontierGraph: SemanticGraph;
  private frontierWitnesses: Witness[];
  private readonly appliedPatches = new Map<PatchID, CausalPatch>();
  private readonly pendingPatches = new Map<PatchID, CausalPatch>();
  private readonly frontierHistory: {
    version: number;
    frontier: FrontierID;
    patchId: PatchID;
    author: string;
    intent: string;
  }[] = [];
  private activeSuperpositions = new Map<NodeID, SuperpositionNode>();
  private activeCausalConflicts: CausalConflict[] = [];
  private readonly security?: RepoSecurityConfig;

  constructor(
    initialGraph: SemanticGraph,
    initialWitnesses: Witness[] = [],
    security?: RepoSecurityConfig,
  ) {
    this.frontierGraph = initialGraph.clone();
    this.frontierWitnesses = [...initialWitnesses];
    this.security = security;
  }

  /**
   * Enforce capability policy + Ed25519 signature BEFORE admitting a patch into the DAG.
   * Mirrors Lean 4 `KetSpec.Security.authorizePatch` 1:1.
   */
  checkAuthorization(patch: CausalPatch): AuthDecision {
    if (!this.security) return { kind: "allowed" };
    const actorId = patch.principal?.actorId ?? patch.author;
    const policy =
      this.security.actorPolicies?.get(actorId) ?? this.security.defaultPolicy;
    if (!policy) {
      if (this.security.keyRegistry) {
        const sig = this.security.keyRegistry.verifyPatchSignature(patch);
        return sig.valid
          ? { kind: "allowed" }
          : { kind: "denied_invalid_signature", reason: sig.reason ?? "Invalid signature" };
      }
      return { kind: "allowed" };
    }
    return authorizePatch(policy, patch, this.security.keyRegistry);
  }

  get frontierId(): FrontierID {
    return `F${this.frontierVersion}`;
  }

  getFrontierGraph(): SemanticGraph {
    return this.frontierGraph.clone();
  }

  getFrontierWitnesses(): Witness[] {
    return [...this.frontierWitnesses];
  }

  getInterleavedPatches(
    sinceFrontier: FrontierID,
    excludePatchId?: PatchID,
  ): { frontier: FrontierID; patchId: PatchID; author: string; intent: string }[] {
    const m = /^F(\d+)$/.exec(sinceFrontier);
    const sinceVer = m ? Number(m[1]) : 0;
    return this.frontierHistory
      .filter((h) => h.version > sinceVer && h.patchId !== excludePatchId)
      .map(({ frontier, patchId, author, intent }) => ({
        frontier,
        patchId,
        author,
        intent,
      }));
  }

  getPendingPatch(patchId: PatchID): CausalPatch | undefined {
    return this.pendingPatches.get(patchId);
  }

  getPendingPatches(): CausalPatch[] {
    return [...this.pendingPatches.values()];
  }

  getActiveSuperpositions(): SuperpositionNode[] {
    return [...this.activeSuperpositions.values()];
  }

  getActiveCausalConflicts(): CausalConflict[] {
    return [...this.activeCausalConflicts];
  }

  submit(patch: CausalPatch): void {
    if (this.appliedPatches.has(patch.id) || this.pendingPatches.has(patch.id)) {
      throw new Error(`Patch ${patch.id} already exists in repository`);
    }
    const auth = this.checkAuthorization(patch);
    if (auth.kind !== "allowed") {
      this.security?.store?.append("patch_rejected", {
        patchId: patch.id,
        author: patch.principal?.actorId ?? patch.author,
        decision: auth,
      });
      throw new Error(`Security gate rejected patch ${patch.id}: ${JSON.stringify(auth)}`);
    }
    this.pendingPatches.set(patch.id, patch);
  }

  submitBatch(patches: CausalPatch[]): void {
    for (const p of patches) this.submit(p);
  }

  withdraw(patchId: PatchID): boolean {
    return this.pendingPatches.delete(patchId);
  }

  /**
   * Open a speculative Lens combining the Blessed Frontier + selected unmerged patches
   * (including transitive pending parents), without ever mutating the Frontier.
   */
  openLens(patchIds: PatchID[]): {
    patchIds: PatchID[];
    graph: SemanticGraph;
    superpositions: SuperpositionNode[];
    causalConflicts: CausalConflict[];
  } {
    const closure = this.collectPendingClosure(patchIds);
    const result = applyPatchSet(this.frontierGraph, closure);
    return {
      patchIds: closure.map((p) => p.id),
      graph: result.graph,
      superpositions: result.superpositions,
      causalConflicts: result.causalConflicts,
    };
  }

  async verifyCurrentFrontier(): Promise<VerificationResult> {
    return verifyLens(this.frontierGraph, this.frontierWitnesses, {
      sourceDir: this.security?.sourceDir,
    });
  }

  /**
   * Continuous Frontier Solver:
   * 1. Partitions pending patches into connected components along write, parent, and causal edges.
   * 2. Evaluates disjoint components independently against the Blessed Frontier.
   * 3. Advances every green component in parallel into the new Frontier.
   * 4. Isolates collisions into typed Superpositions or Causal Conflict deltas without blocking peers.
   */
  async solveFrontier(options?: { onlyComponentOf?: PatchID }): Promise<SolveReport> {
    const previousFrontier = this.frontierId;
    const pending = [...this.pendingPatches.values()];
    const allComponents = this.partitionIntoComponents(pending);
    const components = options?.onlyComponentOf
      ? allComponents.filter((comp) =>
          comp.some((p) => p.id === options.onlyComponentOf),
        )
      : allComponents;

    const componentReports: ComponentReport[] = [];
    const patchesToAdvance: CausalPatch[] = [];
    const nextSuperpositions = new Map<NodeID, SuperpositionNode>(
      options?.onlyComponentOf ? this.activeSuperpositions : [],
    );
    const nextCausalConflicts: CausalConflict[] = options?.onlyComponentOf
      ? [...this.activeCausalConflicts]
      : [];

    for (const compPatches of components) {
      const report = await this.evaluateComponent(compPatches);
      componentReports.push(report);

      for (const sp of report.superpositions) {
        nextSuperpositions.set(sp.nodeId, sp);
      }
      for (const cc of report.causalConflicts) {
        nextCausalConflicts.push(cc);
      }
      for (const advId of report.advancedPatchIds) {
        const p = this.pendingPatches.get(advId);
        if (p) patchesToAdvance.push(p);
      }
    }

    // Compose all accepted disjoint components onto the Blessed Frontier atomically
    const actuallyAdvanced: PatchID[] = [];
    if (patchesToAdvance.length > 0) {
      const combined = applyPatchSet(this.frontierGraph, patchesToAdvance);
      const combinedWitnesses = this.dedupeWitnesses([
        ...this.frontierWitnesses,
        ...patchesToAdvance.flatMap((p) => p.witnesses),
      ]);

      const combinedCheck =
        combined.structuralConflicts.length === 0 &&
        combined.superpositions.length === 0 &&
        combined.causalConflicts.length === 0
          ? await verifyLens(combined.graph, combinedWitnesses, {
              sourceDir: this.security?.sourceDir,
            })
          : null;

      if (combinedCheck?.ok) {
        this.frontierGraph = combined.graph;
        this.frontierWitnesses = combinedWitnesses;
        this.frontierVersion += 1;
        for (const p of patchesToAdvance) {
          this.pendingPatches.delete(p.id);
          this.appliedPatches.set(p.id, p);
          this.frontierHistory.push({
            version: this.frontierVersion,
            frontier: this.frontierId,
            patchId: p.id,
            author: p.author,
            intent: p.intent,
          });
          this.security?.store?.append("patch_admitted", p);
          actuallyAdvanced.push(p.id);
        }
      } else {
        // Rare cross-component interaction: fall back to advancing components one by one
        for (const report of componentReports) {
          if (report.advancedPatchIds.length === 0) continue;
          const subset = report.advancedPatchIds
            .map((id) => this.pendingPatches.get(id))
            .filter((p): p is CausalPatch => Boolean(p));
          const step = applyPatchSet(this.frontierGraph, subset);
          const stepWitnesses = this.dedupeWitnesses([
            ...this.frontierWitnesses,
            ...subset.flatMap((p) => p.witnesses),
          ]);
          const stepCheck = await verifyLens(step.graph, stepWitnesses, {
            sourceDir: this.security?.sourceDir,
          });
          if (
            step.structuralConflicts.length === 0 &&
            step.superpositions.length === 0 &&
            step.causalConflicts.length === 0 &&
            stepCheck.ok
          ) {
            this.frontierGraph = step.graph;
            this.frontierWitnesses = stepWitnesses;
            this.frontierVersion += 1;
            for (const p of subset) {
              this.pendingPatches.delete(p.id);
              this.appliedPatches.set(p.id, p);
              this.frontierHistory.push({
                version: this.frontierVersion,
                frontier: this.frontierId,
                patchId: p.id,
                author: p.author,
                intent: p.intent,
              });
              this.security?.store?.append("patch_admitted", p);
              actuallyAdvanced.push(p.id);
            }
          }
        }
      }
    }

    // Re-evaluate remaining pending patches against the NEW frontier so causal deltas stay fresh!
    if (actuallyAdvanced.length > 0 && this.pendingPatches.size > 0 && !options?.onlyComponentOf) {
      const remainingResult = applyPatchSet(
        this.frontierGraph,
        [...this.pendingPatches.values()],
      );
      nextSuperpositions.clear();
      for (const sp of remainingResult.superpositions) {
        nextSuperpositions.set(sp.nodeId, sp);
      }
      nextCausalConflicts.length = 0;
      for (const cc of remainingResult.causalConflicts) {
        nextCausalConflicts.push(cc);
      }
    }

    this.activeSuperpositions = nextSuperpositions;
    this.activeCausalConflicts = nextCausalConflicts;

    return {
      previousFrontier,
      newFrontier: this.frontierId,
      advancedPatchIds: actuallyAdvanced,
      stillPendingPatchIds: [...this.pendingPatches.keys()],
      components: componentReports,
      activeSuperpositions: [...this.activeSuperpositions.values()],
      activeCausalConflicts: [...this.activeCausalConflicts],
    };
  }

  /**
   * Witness-Guided Synthesis Merge:
   * Given an active SuperpositionNode (A ⊕ B), invoke a SynthesisResolver to produce
   * a unified node implementation, attach BOTH variants' witnesses, and advance via solveFrontier().
   */
  async synthesizeSuperposition(
    nodeId: NodeID,
    resolver: SynthesisResolver,
    options?: { patchId?: PatchID; author?: string },
  ): Promise<{
    resolutionPatchId: PatchID;
    rationale: string;
    solveReport: SolveReport;
  }> {
    const sp = this.activeSuperpositions.get(nodeId);
    if (!sp) {
      throw new Error(`No active superposition on node ${nodeId}`);
    }

    const proposal = resolver(sp, { allNodes: this.frontierGraph.nodes });
    if (!proposal) {
      throw new Error(`SynthesisResolver returned null for superposition ${nodeId}`);
    }

    const supersedes = sp.variants.map((v) => v.patchId);
    const combinedWitnesses = this.dedupeWitnesses(
      sp.variants.flatMap((v) => v.witnesses),
    );
    const resolutionPatchId =
      options?.patchId ?? `synth_${nodeId}_${Date.now()}`;

    const resolutionPatch: CausalPatch = {
      id: resolutionPatchId,
      author: options?.author ?? "synthesis-merger",
      intent: `Synthesize superposition (${supersedes.join(" ⊕ ")}) on ${nodeId}: ${proposal.rationale}`,
      baseFrontier: this.frontierId,
      parents: supersedes,
      assumes: [],
      mutates: [
        {
          kind: "ResolveSuperposition",
          nodeId,
          unifiedContract: proposal.contract,
          unifiedBody: proposal.body,
          unifiedEdges: proposal.edges,
          supersedes,
        },
      ],
      witnesses: combinedWitnesses,
    };

    this.submit(resolutionPatch);
    const solveReport = await this.solveFrontier();
    return {
      resolutionPatchId,
      rationale: proposal.rationale,
      solveReport,
    };
  }

  private async evaluateComponent(
    compPatches: CausalPatch[],
  ): Promise<ComponentReport> {
    const patchIds = compPatches.map((p) => p.id);
    const applied = applyPatchSet(this.frontierGraph, compPatches);
    const notes: string[] = [];

    if (applied.commutedPairs.length > 0) {
      for (const pair of applied.commutedPairs) {
        notes.push(`Algebraically commuted: ${pair}`);
      }
    }

    if (applied.structuralConflicts.length > 0) {
      return {
        patchIds,
        outcome: "structural_conflict",
        advancedPatchIds: [],
        heldPatchIds: patchIds,
        superpositions: applied.superpositions,
        causalConflicts: applied.causalConflicts,
        structuralConflicts: applied.structuralConflicts,
        notes,
      };
    }

    if (applied.superpositions.length > 0) {
      notes.push(
        `Isolated ${applied.superpositions.length} typed superposition(s) without blocking peer components`,
      );
      return {
        patchIds,
        outcome: "superposition",
        advancedPatchIds: [],
        heldPatchIds: patchIds,
        superpositions: applied.superpositions,
        causalConflicts: applied.causalConflicts,
        structuralConflicts: [],
        notes,
      };
    }

    // Causal conflict handling: check if non-victim patches can advance cleanly on their own!
    if (applied.causalConflicts.length > 0) {
      const victimIds = new Set(applied.causalConflicts.map((c) => c.patchId));
      const cleanSubset = compPatches.filter((p) => !victimIds.has(p.id));

      if (cleanSubset.length > 0) {
        const subApplied = applyPatchSet(this.frontierGraph, cleanSubset);
        const subWitnesses = this.dedupeWitnesses([
          ...this.frontierWitnesses,
          ...cleanSubset.flatMap((p) => p.witnesses),
        ]);
        const subCheck =
          subApplied.structuralConflicts.length === 0 &&
          subApplied.superpositions.length === 0 &&
          subApplied.causalConflicts.length === 0
            ? await verifyLens(subApplied.graph, subWitnesses, {
                sourceDir: this.security?.sourceDir,
              })
            : null;

        if (subCheck?.ok) {
          notes.push(
            `Advanced clean writer(s) [${cleanSubset.map((p) => p.id).join(", ")}] while isolating stale-assumption patch(es) [${[...victimIds].join(", ")}]`,
          );
          return {
            patchIds,
            outcome: "partial_advanced",
            advancedPatchIds: cleanSubset.map((p) => p.id),
            heldPatchIds: [...victimIds],
            superpositions: [],
            causalConflicts: applied.causalConflicts,
            structuralConflicts: [],
            verification: subCheck,
            notes,
          };
        }
      }

      return {
        patchIds,
        outcome: "causal_conflict",
        advancedPatchIds: [],
        heldPatchIds: patchIds,
        superpositions: [],
        causalConflicts: applied.causalConflicts,
        structuralConflicts: [],
        notes,
      };
    }

    // Algebraically clean & causally consistent -> project Lens & run real tsc + witnesses!
    const allWitnesses = this.dedupeWitnesses([
      ...this.frontierWitnesses,
      ...compPatches.flatMap((p) => p.witnesses),
    ]);
    const verification = await verifyLens(applied.graph, allWitnesses, {
      sourceDir: this.security?.sourceDir,
    });

    if (!verification.ok) {
      return {
        patchIds,
        outcome: "verification_failed",
        advancedPatchIds: [],
        heldPatchIds: patchIds,
        superpositions: [],
        causalConflicts: [],
        structuralConflicts: [],
        verification,
        notes,
      };
    }

    return {
      patchIds,
      outcome: "advanced",
      advancedPatchIds: patchIds,
      heldPatchIds: [],
      superpositions: [],
      causalConflicts: [],
      structuralConflicts: [],
      verification,
      notes,
    };
  }

  /**
   * Partition pending patches into connected components along:
   * - explicit parent edges
   * - shared target NodeID writes (or same module+name AddNode)
   * - causal edges (patch A mutates a node/query in patch B's assumes)
   */
  private partitionIntoComponents(patches: CausalPatch[]): CausalPatch[][] {
    const adj = new Map<PatchID, Set<PatchID>>();
    for (const p of patches) adj.set(p.id, new Set());

    const link = (a: PatchID, b: PatchID) => {
      if (a === b) return;
      adj.get(a)?.add(b);
      adj.get(b)?.add(a);
    };

    const byId = new Map(patches.map((p) => [p.id, p]));

    for (let i = 0; i < patches.length; i++) {
      const pA = patches[i]!;
      for (const parentId of pA.parents) {
        if (byId.has(parentId)) link(pA.id, parentId);
      }

      for (let j = i + 1; j < patches.length; j++) {
        const pB = patches[j]!;
        if (this.patchesInteract(pA, pB)) {
          link(pA.id, pB.id);
        }
      }
    }

    const visited = new Set<PatchID>();
    const components: CausalPatch[][] = [];

    for (const p of patches) {
      if (visited.has(p.id)) continue;
      const comp: CausalPatch[] = [];
      const queue: PatchID[] = [p.id];
      visited.add(p.id);
      while (queue.length > 0) {
        const cur = queue.shift()!;
        comp.push(byId.get(cur)!);
        for (const nxt of adj.get(cur) ?? []) {
          if (!visited.has(nxt)) {
            visited.add(nxt);
            queue.push(nxt);
          }
        }
      }
      components.push(comp);
    }

    return components;
  }

  private patchesInteract(a: CausalPatch, b: CausalPatch): boolean {
    const writesA = new Set(a.mutates.map(opTargetNodeId));
    const writesB = new Set(b.mutates.map(opTargetNodeId));

    // Shared node write
    for (const id of writesA) {
      if (writesB.has(id)) return true;
    }

    // Same module+name AddNode collision
    for (const opA of a.mutates) {
      if (opA.kind !== "AddNode") continue;
      for (const opB of b.mutates) {
        if (
          opB.kind === "AddNode" &&
          opA.node.module === opB.node.module &&
          opA.node.name === opB.node.name
        ) {
          return true;
        }
      }
    }

    // Causal assumption overlap (either direction)
    if (this.patchAffectsAssumptions(a, b) || this.patchAffectsAssumptions(b, a)) {
      return true;
    }

    return false;
  }

  private patchAffectsAssumptions(
    writer: CausalPatch,
    reader: CausalPatch,
  ): boolean {
    const writes = new Set(writer.mutates.map(opTargetNodeId));
    for (const assumption of reader.assumes) {
      if (assumption.kind === "contract" || assumption.kind === "behavior_tag") {
        if (writes.has(assumption.nodeId)) return true;
      } else if (assumption.kind === "query") {
        // Any structural add/remove/move/edge edit can affect a query assumption
        if (
          writer.mutates.some(
            (op) =>
              op.kind === "AddNode" ||
              op.kind === "RemoveNode" ||
              op.kind === "MoveNode" ||
              op.kind === "MutateBody" ||
              op.kind === "ChangeContract",
          )
        ) {
          return true;
        }
      }
    }
    return false;
  }

  private collectPendingClosure(patchIds: PatchID[]): CausalPatch[] {
    const result = new Map<PatchID, CausalPatch>();
    const stack = [...patchIds];
    while (stack.length > 0) {
      const id = stack.pop()!;
      if (result.has(id) || this.appliedPatches.has(id)) continue;
      const p = this.pendingPatches.get(id);
      if (!p) {
        throw new Error(`Unknown pending patch ${id}`);
      }
      result.set(id, p);
      for (const parentId of p.parents) {
        stack.push(parentId);
      }
    }
    return [...result.values()];
  }

  private dedupeWitnesses(witnesses: Witness[]): Witness[] {
    const byId = new Map<string, Witness>();
    for (const w of witnesses) {
      byId.set(w.id, w);
    }
    return [...byId.values()];
  }
}
