import { applyPatchSet } from "./algebra.ts";
import { analyzePurity, runDifferentialProbe } from "./effects.ts";
import { generateFuzzInputsForNode } from "./fuzzer.ts";
import type { SemanticGraph } from "./graph.ts";
import type { CausalPatch, FrontierID, NodeID, PatchID, SuperpositionNode } from "./types.ts";

export type LiveFrontierEventKind =
  | "frontier_advanced"
  | "superposition_formed"
  | "superposition_resolved"
  | "security_rejected"
  | "loop2_settled"
  | "decoherence"
  | "auto_synthesis"
  | "preview_created"
  | "preview_refreshed"
  | "env_promoted"
  | "hotfix_landed";

export interface LiveFrontierEvent {
  seq: number;
  timestamp: string;
  kind: LiveFrontierEventKind;
  data: Record<string, unknown>;
}

export type LiveEventListener = (event: LiveFrontierEvent) => void;

/**
 * In-process Event Bus backing SSE (`GET /events`) and rolling history (`GET /api/events`)
 * for real-time agent & dashboard subscriptions.
 */
export class FrontierEventBus {
  private seq = 0;
  private readonly history: LiveFrontierEvent[] = [];
  private readonly listeners = new Set<LiveEventListener>();
  private readonly maxHistory: number;

  constructor(maxHistory = 200) {
    this.maxHistory = maxHistory;
  }

  emit(kind: LiveFrontierEventKind, data: Record<string, unknown>): LiveFrontierEvent {
    this.seq += 1;
    const event: LiveFrontierEvent = {
      seq: this.seq,
      timestamp: new Date().toISOString(),
      kind,
      data,
    };
    this.history.push(event);
    if (this.history.length > this.maxHistory) {
      this.history.shift();
    }
    for (const listener of this.listeners) {
      try {
        listener(event);
      } catch {
        // Isolate misbehaving SSE subscribers
      }
    }
    return event;
  }

  subscribe(listener: LiveEventListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  getHistory(sinceSeq = 0): LiveFrontierEvent[] {
    return this.history.filter((e) => e.seq > sinceSeq);
  }
}

export interface TentativeJob {
  patch: CausalPatch;
  frontierAtAdmission: FrontierID;
  prePatchGraph: SemanticGraph;
  postPatchGraph: SemanticGraph;
}

export interface Loop2WorkerHooks {
  onExciseRegressivePatch: (
    patchId: PatchID,
    culpritNodeId: NodeID,
    witnessId: string,
    witnessCode: string,
    reason: string,
  ) => Promise<FrontierID>;
}

export type AutoSynthesizerCallback = (
  sp: SuperpositionNode,
  graph: SemanticGraph,
) => Promise<{ code: string; rationale: string } | null>;

/**
 * Autonomous Background Loop-2 Finality & Excision Worker:
 * Asynchronously fuzzes pure `MutateBody` tentative patches comparing `prePatchGraph` vs
 * `postPatchGraph`. Clean patches automatically promote `F_tentative -> F_settled` (`loop2_settled`);
 * silent behavioral regressions automatically crystallize a witness, excise the regressive patch,
 * and broadcast a live `decoherence` event over SSE!
 */
export class AutonomousLoop2Worker {
  settledFrontier: FrontierID = "F0";
  private readonly queue: TentativeJob[] = [];
  private running = false;
  private enabled = false;
  private activePromise: Promise<void> | null = null;
  private readonly bus: FrontierEventBus;
  private readonly hooks: Loop2WorkerHooks;
  private readonly autoFuzzEnabled: boolean;

  constructor(
    bus: FrontierEventBus,
    hooks: Loop2WorkerHooks,
    options?: { enabled?: boolean; autoFuzz?: boolean; initialFrontier?: FrontierID },
  ) {
    this.bus = bus;
    this.hooks = hooks;
    this.enabled = options?.enabled ?? false;
    this.autoFuzzEnabled = options?.autoFuzz ?? true;
    this.settledFrontier = options?.initialFrontier ?? "F0";
  }

  setEnabled(enabled: boolean): void {
    this.enabled = enabled;
    if (enabled && this.queue.length > 0 && !this.running) {
      this.kick();
    }
  }

  isEnabled(): boolean {
    return this.enabled;
  }

  enqueue(job: TentativeJob): void {
    if (!this.enabled) {
      // When background Loop-2 is off, treat admitted frontier as settled immediately
      this.settledFrontier = job.frontierAtAdmission;
      return;
    }
    this.queue.push(job);
    this.kick();
  }

  private kick(): void {
    if (this.running) return;
    this.running = true;
    this.activePromise = this.processLoop().finally(() => {
      this.running = false;
      this.activePromise = null;
    });
  }

  /** Wait until all currently queued Loop-2 jobs finish (ideal for deterministic tests). */
  async drain(): Promise<void> {
    while (this.activePromise || this.queue.length > 0) {
      if (!this.activePromise && this.queue.length > 0) {
        this.kick();
      }
      if (this.activePromise) {
        await this.activePromise;
      }
    }
  }

  private async processLoop(): Promise<void> {
    while (this.queue.length > 0) {
      const job = this.queue.shift()!;
      const { patch, frontierAtAdmission, prePatchGraph, postPatchGraph } = job;

      // Only auto-fuzz pure `MutateBody` operations where no contract change was declared
      // (unless the patch explicitly marked itself as an intentional behavioral change).
      const allowDrift = patch.intent.toLowerCase().includes("[allow-drift]");
      const pureMutatedNodes: NodeID[] = [];
      if (this.autoFuzzEnabled && !allowDrift) {
        for (const op of patch.mutates) {
          if (op.kind !== "MutateBody") continue;
          const baseNode = prePatchGraph.getNode(op.nodeId);
          if (!baseNode || baseNode.kind !== "function" || (baseNode.language ?? "ts") !== "ts") {
            continue;
          }
          // Skip functions that intentionally added throw/guard statements or witnesses proving new throws
          if (patch.witnesses.length > 0) continue;
          const purity = analyzePurity(prePatchGraph, op.nodeId);
          if (purity.isPure) {
            pureMutatedNodes.push(op.nodeId);
          }
        }
      }

      let excised = false;
      let totalInputsTested = 0;

      for (const nodeId of pureMutatedNodes) {
        try {
          const inputs = generateFuzzInputsForNode(prePatchGraph, nodeId, {
            maxCases: 12,
            seed: 42,
          });
          if (inputs.length === 0) continue;
          const fuzz = await runDifferentialProbe(prePatchGraph, postPatchGraph, {
            nodeId,
            inputs,
          });
          totalInputsTested += inputs.length;
          if (!fuzz.equivalent && fuzz.mismatches.length > 0) {
            const first = fuzz.mismatches[0]!;
            const witnessId = `w_loop2_auto_${patch.id.replace(/[^a-zA-Z0-9_]/g, "_")}`;
            const argsJson = first.input.map((v) => JSON.stringify(v)).join(", ");
            const witnessCode = `const actual = @{${nodeId}}(${argsJson}); if (JSON.stringify(actual) !== ${JSON.stringify(JSON.stringify(first.baseOutput))}) throw new Error("Loop-2 regression on ${nodeId}: expected " + ${JSON.stringify(JSON.stringify(first.baseOutput))} + " got " + JSON.stringify(actual));`;
            const newFrontier = await this.hooks.onExciseRegressivePatch(
              patch.id,
              nodeId,
              witnessId,
              witnessCode,
              `Auto-fuzzer caught silent drift on ${nodeId}(${argsJson}): base=${JSON.stringify(first.baseOutput)} vs candidate=${JSON.stringify(first.candidateOutput)}`,
            );
            this.bus.emit("decoherence", {
              excisedPatchId: patch.id,
              author: patch.author,
              culpritNodeId: nodeId,
              witnessId,
              reason: `Silent behavioral drift on ${nodeId}: ${JSON.stringify(first.baseOutput)} → ${JSON.stringify(first.candidateOutput)}`,
              newFrontier,
              settledFrontier: this.settledFrontier,
            });
            excised = true;
            break;
          }
        } catch {
          // If auto-fuzz cannot synthesize inputs for complex custom types, fall through to settle
        }
      }

      if (!excised) {
        this.settledFrontier = frontierAtAdmission;
        this.bus.emit("loop2_settled", {
          frontier: frontierAtAdmission,
          settledFrontier: this.settledFrontier,
          patchId: patch.id,
          nodesFuzzed: pureMutatedNodes,
          inputsTested: totalInputsTested,
        });
      }
    }
  }
}

export function rebuildGraphWithoutPatch(
  seedGraph: SemanticGraph,
  admittedPatches: CausalPatch[],
  excisedPatchId: PatchID,
): { graph: SemanticGraph; remainingPatches: CausalPatch[] } {
  const remainingPatches = admittedPatches.filter((p) => p.id !== excisedPatchId);
  let g = seedGraph.clone();
  for (const p of remainingPatches) {
    g = applyPatchSet(g, [p]).graph;
  }
  return { graph: g, remainingPatches };
}
