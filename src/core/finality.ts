import { applyPatchSet, opTargetNodeId } from "./algebra.ts";
import { analyzePurity, runDifferentialProbe } from "./effects.ts";
import { generateFuzzInputsForNode } from "./fuzzer.ts";
import { SemanticGraph } from "./graph.ts";
import { AgentForgeRepo } from "./solver.ts";
import type {
  CausalPatch,
  NodeID,
  PatchID,
  SolveReport,
  Witness,
} from "./types.ts";

export interface DecoherenceEvent {
  lensId: string;
  excisedPatchId: PatchID;
  reason: string;
  counterexampleWitness: Witness;
  recommendedAction: "rebase_onto_settled" | "inspect_counterexample";
}

export interface TrackedLens {
  id: string;
  author: string;
  mode: "settled" | "tentative";
  baseLabel: string;
  pinnedTentativePatchIds: PatchID[];
  graph: SemanticGraph;
  decoherenceInbox: DecoherenceEvent[];
}

export interface Loop2FuzzProbe {
  id: string;
  description: string;
  targetNodeId: NodeID;
  /** Random/edge-case inputs replayed differentially against F_settled vs F_tentative. */
  inputs: unknown[][];
  /** Optional custom predicate on (input, baseOutput, candOutput) -> error string or null. */
  customCheck?: (
    input: unknown[],
    baseOutput: unknown,
    candidateOutput: unknown,
  ) => string | null;
}

export interface Loop2ProbeResult {
  settledPatchIds: PatchID[];
  excisedPatchIds: PatchID[];
  crystallizedWitnesses: Witness[];
  decoherenceEvents: DecoherenceEvent[];
  notes: string[];
}

/**
 * Gap #5 Prototype: Two-Stage Finality (`F_tentative` vs. `F_settled`)
 * + Loop-2 Targeted Behavioral Probes + Algebraic Patch Excision + Live Decoherence.
 */
export class FinalityController {
  private settledVersion = 0;
  private tentativeVersion = 0;
  private settledGraph: SemanticGraph;
  private settledWitnesses: Witness[];
  private tentativePatches = new Map<PatchID, CausalPatch>();
  private repo: AgentForgeRepo;
  private readonly activeLenses = new Map<string, TrackedLens>();

  constructor(initialGraph: SemanticGraph, initialWitnesses: Witness[] = []) {
    this.settledGraph = initialGraph.clone();
    this.settledWitnesses = [...initialWitnesses];
    this.repo = new AgentForgeRepo(initialGraph, initialWitnesses);
  }

  get settledId(): string {
    return `F_settled_${this.settledVersion}`;
  }

  get tentativeId(): string {
    return `F_tentative_${this.tentativeVersion}`;
  }

  getSettledGraph(): SemanticGraph {
    return this.settledGraph.clone();
  }

  getTentativeGraph(): SemanticGraph {
    return this.repo.getFrontierGraph();
  }

  getTentativePatchIds(): PatchID[] {
    return [...this.tentativePatches.keys()];
  }

  getSettledWitnesses(): Witness[] {
    return [...this.settledWitnesses];
  }

  /** Loop 1: Fast optimistic collapse into `F_tentative`. */
  async collapseToTentative(patches: CausalPatch[]): Promise<SolveReport> {
    this.repo.submitBatch(patches);
    const report = await this.repo.solveFrontier();
    if (report.advancedPatchIds.length > 0) {
      this.tentativeVersion += 1;
      for (const p of patches) {
        if (report.advancedPatchIds.includes(p.id)) {
          this.tentativePatches.set(p.id, p);
        }
      }
    }
    return report;
  }

  /**
   * Open a tracked Lens. Default `mode: "settled"` is completely immune to async excision;
   * `mode: "tentative"` sees bleeding-edge patches and subscribes to live Decoherence events.
   */
  openTrackedLens(options: {
    id: string;
    author: string;
    mode?: "settled" | "tentative";
  }): TrackedLens {
    const mode = options.mode ?? "settled";
    const lens: TrackedLens =
      mode === "settled"
        ? {
            id: options.id,
            author: options.author,
            mode: "settled",
            baseLabel: this.settledId,
            pinnedTentativePatchIds: [],
            graph: this.settledGraph.clone(),
            decoherenceInbox: [],
          }
        : {
            id: options.id,
            author: options.author,
            mode: "tentative",
            baseLabel: this.tentativeId,
            pinnedTentativePatchIds: [...this.tentativePatches.keys()],
            graph: this.repo.getFrontierGraph(),
            decoherenceInbox: [],
          };

    this.activeLenses.set(lens.id, lens);
    return lens;
  }

  /**
   * Zero-Config Automatic Loop-2 Fuzzing:
   * Discovers every pure function mutated in `F_tentative`, auto-generates boundary + random
   * inputs from its TypeScript parameter types (recursively resolving graph types), and runs
   * differential probes + algebraic excision with zero hand-written input arrays!
   */
  async runAutoLoop2Fuzzing(options?: { maxCasesPerNode?: number; seed?: number }): Promise<{
    autoDiscoveredProbes: { nodeId: NodeID; generatedInputCount: number }[];
    result: Loop2ProbeResult;
  }> {
    const mutatedPureNodes = new Set<NodeID>();
    for (const patch of this.tentativePatches.values()) {
      for (const op of patch.mutates) {
        if (op.kind === "MutateBody" || op.kind === "ResolveSuperposition") {
          const nid = opTargetNodeId(op);
          const node = this.settledGraph.getNode(nid);
          if (node?.kind === "function" && analyzePurity(this.settledGraph, nid).isPure) {
            mutatedPureNodes.add(nid);
          }
        }
      }
    }

    const probes: Loop2FuzzProbe[] = [];
    const autoDiscoveredProbes: { nodeId: NodeID; generatedInputCount: number }[] = [];

    for (const nodeId of mutatedPureNodes) {
      const inputs = generateFuzzInputsForNode(this.settledGraph, nodeId, {
        maxCases: options?.maxCasesPerNode ?? 12,
        seed: options?.seed ?? 42,
      });
      if (inputs.length > 0) {
        probes.push({
          id: `auto_fuzz_${nodeId}`,
          description: `Type-directed auto-fuzz probe on pure node ${nodeId}`,
          targetNodeId: nodeId,
          inputs,
        });
        autoDiscoveredProbes.push({ nodeId, generatedInputCount: inputs.length });
      }
    }

    const result = await this.runLoop2Probes(probes);
    return { autoDiscoveredProbes, result };
  }

  /**
   * Loop 2: Run targeted async behavioral probes (differential / fuzz bursts) against
   * tentative patches. Any patch causing unexpected behavioral drift is algebraically
   * excised from `F_tentative`, crystallized into a permanent counterexample Witness,
   * and signaled as a DecoherenceEvent to any opt-in tentative Lenses!
   */
  async runLoop2Probes(probes: Loop2FuzzProbe[]): Promise<Loop2ProbeResult> {
    const excisedPatchIds: PatchID[] = [];
    const crystallizedWitnesses: Witness[] = [];
    const decoherenceEvents: DecoherenceEvent[] = [];
    const notes: string[] = [];

    const badPatchIds = new Set<PatchID>();

    for (const probe of probes) {
      // Find tentative patches that mutated `probe.targetNodeId`
      const suspects = [...this.tentativePatches.values()].filter((p) =>
        p.mutates.some(
          (op) =>
            opTargetNodeId(op) === probe.targetNodeId &&
            (op.kind === "MutateBody" || op.kind === "ResolveSuperposition"),
        ),
      );
      if (suspects.length === 0) continue;

      for (const suspect of suspects) {
        // Isolate `settledGraph + suspect` to attribute regressions cleanly
        const isolated = applyPatchSet(this.settledGraph, [suspect]);
        const diff = await runDifferentialProbe(this.settledGraph, isolated.graph, {
          nodeId: probe.targetNodeId,
          inputs: probe.inputs,
        });

        let failureReason: string | null = null;
        let failingInput: unknown[] | null = null;
        let expectedVal: unknown;

        if (!diff.equivalent && diff.mismatches.length > 0) {
          const first = diff.mismatches[0]!;
          if (probe.customCheck) {
            const customErr = probe.customCheck(
              first.input,
              first.baseOutput,
              first.candidateOutput,
            );
            if (customErr) {
              failureReason = customErr;
              failingInput = first.input;
              expectedVal = first.baseOutput;
            }
          } else {
            failureReason = `Loop-2 differential drift on ${probe.targetNodeId}(${JSON.stringify(first.input)}): ${first.reason}`;
            failingInput = first.input;
            expectedVal = first.baseOutput;
          }
        }

        if (failureReason && failingInput) {
          badPatchIds.add(suspect.id);

          // 1. Crystallize counterexample into a permanent deterministic Witness!
          const witnessId = `w_repro_${suspect.id}_${probe.targetNodeId}`;
          const argsCode = failingInput.map((a) => JSON.stringify(a)).join(", ");
          const counterexampleWitness: Witness = {
            id: witnessId,
            description: `Crystallized Loop-2 counterexample: ${probe.targetNodeId}(${argsCode}) === ${JSON.stringify(expectedVal)}`,
            targetNodes: [probe.targetNodeId],
            code: `
              const actual = @{${probe.targetNodeId}}(${argsCode});
              if (JSON.stringify(actual) !== ${JSON.stringify(JSON.stringify(expectedVal))}) {
                throw new Error("Counterexample regression on ${probe.targetNodeId}(${argsCode}): expected " + ${JSON.stringify(JSON.stringify(expectedVal))} + ", got " + JSON.stringify(actual));
              }
            `,
          };
          crystallizedWitnesses.push(counterexampleWitness);
          this.settledWitnesses.push(counterexampleWitness);

          // 2. Fire live DecoherenceEvent to any active Lens pinned on this tentative patch!
          for (const lens of this.activeLenses.values()) {
            if (lens.pinnedTentativePatchIds.includes(suspect.id)) {
              const evt: DecoherenceEvent = {
                lensId: lens.id,
                excisedPatchId: suspect.id,
                reason: failureReason,
                counterexampleWitness,
                recommendedAction: "rebase_onto_settled",
              };
              lens.decoherenceInbox.push(evt);
              decoherenceEvents.push(evt);
            }
          }

          notes.push(
            `Excised tentative patch ${suspect.id}: ${failureReason} → crystallized ${witnessId}`,
          );
        }
      }
    }

    // 3. Algebraically excise bad patches and promote all surviving clean tentative patches to F_settled!
    const survivors: CausalPatch[] = [];
    for (const [id, patch] of this.tentativePatches) {
      if (badPatchIds.has(id)) {
        excisedPatchIds.push(id);
      } else {
        survivors.push(patch);
      }
    }

    this.tentativePatches.clear();

    if (survivors.length > 0) {
      const applied = applyPatchSet(this.settledGraph, survivors);
      this.settledGraph = applied.graph;
      for (const s of survivors) {
        for (const w of s.witnesses) {
          if (!this.settledWitnesses.some((ew) => ew.id === w.id)) {
            this.settledWitnesses.push(w);
          }
        }
      }
      this.settledVersion += 1;
      notes.push(
        `Promoted ${survivors.length} verified patch(es) [${survivors.map((s) => s.id).join(", ")}] to ${this.settledId} (clean excision left zero revert conflicts!)`,
      );
    }

    // Rebuild tentative repo cleanly from the new settled frontier + crystallized witnesses
    this.repo = new AgentForgeRepo(this.settledGraph, this.settledWitnesses);
    this.tentativeVersion += 1;

    return {
      settledPatchIds: survivors.map((s) => s.id),
      excisedPatchIds,
      crystallizedWitnesses,
      decoherenceEvents,
      notes,
    };
  }
}
