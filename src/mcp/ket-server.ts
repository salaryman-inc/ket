import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { applyPatchSet } from "../core/algebra.ts";
import { LensSession } from "../core/assumptions.ts";
import { bindTypeScriptEdit, bindTypeScriptWitness } from "../core/binder.ts";
import { EnvironmentManager } from "../core/environments.ts";
import type { SemanticGraph } from "../core/graph.ts";
import { exportGraphToDir, ingestTypeScriptRepo, type IngestReport } from "../core/ingestor.ts";
import {
  AutonomousLoop2Worker,
  FrontierEventBus,
  rebuildGraphWithoutPatch,
  type AutoSynthesizerCallback,
} from "../core/live-engine.ts";
import { DogfoodMetricsLogger } from "../core/metrics.ts";
import { NarrativeLedger } from "../core/narrative.ts";
import {
  loadEnvState,
  loadKetConfig,
  saveEnvState,
  saveKetConfig,
} from "../core/workspace-config.ts";
import { resolveTemplate } from "../core/projector.ts";
import {
  canonicalPatchPayload,
  exciseMaliciousActor,
  KeyRegistry,
  type CapabilityPolicy,
} from "../core/security.ts";
import { AgentForgeRepo } from "../core/solver.ts";
import { PatchLogStore } from "../core/store.ts";
import type {
  CausalPatch,
  NodeID,
  Principal,
  QueryKind,
  SuperpositionNode,
  Witness,
  WitnessFalsificationResult,
} from "../core/types.ts";
import { checkWitnessFalsification, verifyLens } from "../core/verifier.ts";
import { WarmTypecheckDaemon } from "../core/warm-verifier.ts";

/** Compact line diff showing added/removed lines of `variantCode` relative to `baseCode`. */
function computeCompactDiff(baseCode: string, variantCode: string): string[] {
  const baseLines = baseCode.split("\n");
  const varLines = variantCode.split("\n");
  const baseSet = new Set(baseLines.map((l) => l.trim()).filter(Boolean));
  const varSet = new Set(varLines.map((l) => l.trim()).filter(Boolean));
  const diff: string[] = [];
  for (const l of baseLines) {
    const t = l.trim();
    if (t && !varSet.has(t)) diff.push(`- ${l}`);
  }
  for (const l of varLines) {
    const t = l.trim();
    if (t && !baseSet.has(t)) diff.push(`+ ${l}`);
  }
  return diff;
}

function formatSuperpositions(
  superpositions: SuperpositionNode[],
  g: SemanticGraph,
) {
  return superpositions.map((sp) => {
    const baseCode = resolveTemplate(sp.base.body, g, sp.base);
    return {
      nodeId: sp.nodeId,
      baseCode,
      variants: sp.variants.map((v) => {
        const variantCode = resolveTemplate(v.body, g, { ...sp.base, body: v.body });
        return {
          patchId: v.patchId,
          author: v.author,
          intent: v.intent,
          baseFrontier: v.baseFrontier ?? null,
          code: variantCode,
          diffFromBase: computeCompactDiff(baseCode, variantCode),
          witnesses: v.witnesses.map((w) => ({
            id: w.id,
            description: w.description,
          })),
        };
      }),
    };
  });
}

function dashboardComparisons(
  superpositions: SuperpositionNode[],
  graph: SemanticGraph,
  pending: CausalPatch[],
) {
  const signatures = new Map(pending.map((p) => [p.id, p.signature?.slice(0, 24)]));
  return formatSuperpositions(superpositions, graph).map((sp) => ({
    ...sp,
    variants: sp.variants.map((v) => ({ ...v, signatureShort: signatures.get(v.patchId) })),
  }));
}

type Comparison = ReturnType<typeof dashboardComparisons>[number];
// Retain source while its event is in the rolling history, without expanding SSE payloads.
const branchHistory = new WeakMap<object, Comparison>();
interface TimelineStep {
  id: string;
  seq: number;
  timestamp: string;
  kind:
    | "seed"
    | "collapsed"
    | "superposition"
    | "resolved"
    | "loop2_settled"
    | "decoherence"
    | "security_rejected";
  frontier: string;
  author: string;
  intent: string;
  patchId?: string;
  parents?: string[];
  nodeIds: string[];
  witnessIds?: string[];
  signatureShort?: string;
  entryHash?: string;
  comparison?: Comparison;
  changes: {
    nodeId: string;
    module: string;
    nodeName: string;
    opKind: string;
    beforeCode?: string;
    afterCode?: string;
  }[];
}

// Resolve references on both sides of the transition so renames also show up in callers.
function sourceChanges(before: SemanticGraph | undefined, after: SemanticGraph, patch?: CausalPatch) {
  const ops = new Map(
    patch?.mutates.map((op) => [op.kind === "AddNode" ? op.node.id : op.nodeId, op.kind]),
  );
  const ids = new Set([...ops.keys(), ...after.nodes.keys(), ...(before?.nodes.keys() ?? [])]);
  const changes: TimelineStep["changes"] = [];
  for (const nodeId of ids) {
    const old = before?.nodes.get(nodeId);
    const next = after.nodes.get(nodeId);
    const n = next ?? old;
    if (!n) continue;
    const beforeCode = old && before ? resolveTemplate(old.body, before, old) : undefined;
    const afterCode = next && resolveTemplate(next.body, after, next);
    if (beforeCode === afterCode && old?.module === next?.module && !ops.has(nodeId)) continue;
    changes.push({
      nodeId,
      module: n.module,
      nodeName: n.name,
      beforeCode,
      afterCode,
      opKind:
        old && next && old.name !== next.name
          ? "RenameSymbol"
          : (ops.get(nodeId) ?? (!before ? "Seed" : patch ? "Reference" : "Restore")),
    });
  }
  return changes;
}

function dashboardTimeline(
  store: PatchLogStore,
  events: ReturnType<FrontierEventBus["getHistory"]>,
  active: Comparison[],
) {
  const seed = store.loadSeed();
  if (!seed) return [];
  let graph = seed.graph;
  let frontier = "F0";
  let applied: CausalPatch[] = [];
  const steps: TimelineStep[] = [];
  const admissions = new Map<string, TimelineStep>();
  const labels = new Map<string, string>();
  for (const { data } of events) {
    const ids = (data.patchIds as string[] | undefined) ?? [data.resolutionPatchId];
    for (const id of ids) if (id && data.frontier) labels.set(String(id), String(data.frontier));
  }
  for (const entry of store.getEntries()) {
    const { seq, timestamp, entryHash, payload } = entry;
    const base = {
      id: "log-" + seq,
      seq,
      timestamp,
      entryHash,
      frontier,
      author: "system",
      nodeIds: [],
      changes: [],
    };
    if (entry.kind === "seed_snapshot") {
      const changes = sourceChanges(undefined, graph);
      steps.push({
        ...base,
        kind: "seed",
        intent: "Initial graph",
        changes,
        nodeIds: changes.map((c) => c.nodeId),
        witnessIds: seed.witnesses.map((w) => w.id),
      });
    } else if (entry.kind === "patch_admitted") {
      const patch = payload as CausalPatch;
      const next = applyPatchSet(graph, [patch]).graph;
      const changes = sourceChanges(graph, next, patch);
      graph = next;
      applied.push(patch);
      frontier = labels.get(patch.id) ?? "F" + (Number(frontier.slice(1)) + 1);
      const resolution = patch.mutates.find((op) => op.kind === "ResolveSuperposition");
      const step: TimelineStep = {
        ...base,
        kind: resolution ? "resolved" : "collapsed",
        frontier,
        patchId: patch.id,
        author: patch.author,
        intent: patch.intent,
        parents: resolution?.supersedes ?? patch.parents,
        signatureShort: patch.signature?.slice(0, 24),
        witnessIds: patch.witnesses.map((w) => w.id),
        nodeIds: changes.map((c) => c.nodeId),
        changes,
      };
      steps.push(step);
      admissions.set(patch.id, step);
    } else if (entry.kind === "patch_excised") {
      const p = payload as {
        patchId?: string;
        badActorId?: string;
        clean?: string[];
        witnessId?: string;
        reason?: string;
      };
      applied = applied.filter((a) => (p.clean ? p.clean.includes(a.id) : a.id !== p.patchId));
      const next = applied.reduce((g, a) => applyPatchSet(g, [a]).graph, seed.graph);
      const changes = sourceChanges(graph, next);
      graph = next;
      frontier = "F0";
      steps.push({
        ...base,
        kind: "decoherence",
        frontier,
        patchId: p.patchId,
        author: p.badActorId ?? admissions.get(p.patchId ?? "")?.author ?? "Loop 2",
        intent: p.reason ?? "Excised actor and dependent patches",
        witnessIds: p.witnessId ? [p.witnessId] : [],
        changes,
        nodeIds: changes.map((c) => c.nodeId),
      });
    } else if (entry.kind === "patch_rejected") {
      const p = payload as {
        patchId: string;
        actorId?: string;
        author?: string;
        decision: { reason?: string; kind: string };
      };
      steps.push({
        ...base,
        kind: "security_rejected",
        patchId: p.patchId,
        author: p.actorId ?? p.author ?? "unknown",
        intent: p.decision.reason ?? p.decision.kind,
      });
    }
  }

  function branch(comparison: Comparison, id: string, timestamp: string, label: string) {
    const { nodeId, variants, baseCode } = comparison;
    const n = graph.nodes.get(nodeId);
    steps.push({
      id,
      seq: 0,
      timestamp,
      kind: "superposition",
      frontier: label,
      comparison,
      author: variants.map((v) => v.author).join(" + "),
      intent: "Concurrent edits to " + (n?.name ?? nodeId),
      parents: variants.map((v) => v.patchId),
      nodeIds: [nodeId],
      witnessIds: variants.flatMap((v) => v.witnesses.map((w) => w.id)),
      changes: variants.map((v) => ({
        nodeId,
        module: n?.module ?? "",
        nodeName: n?.name ?? nodeId,
        opKind: "Variant",
        beforeCode: baseCode,
        afterCode: v.code,
      })),
    });
  }
  for (const { kind, data, timestamp, seq } of events) {
    const id = "event-" + seq;
    if (kind === "loop2_settled") {
      const original = admissions.get(String(data.patchId));
      steps.push({
        ...original,
        id,
        seq,
        timestamp,
        kind,
        frontier: String(data.frontier),
        author: "Loop 2",
        intent: String(data.inputsTested) + " inputs checked",
        patchId: String(data.patchId),
        nodeIds: original?.nodeIds ?? (data.nodesFuzzed as string[]),
        changes: original?.changes ?? [],
      });
    } else if (kind === "superposition_formed") {
      const comparison = branchHistory.get(data) ?? active.find((s) => s.nodeId === data.nodeId);
      if (comparison) branch(comparison, id, timestamp, String(data.frontier));
    }
  }
  for (const sp of active) {
    if (
      !steps.some(
        (s) =>
          s.comparison?.nodeId === sp.nodeId &&
          s.parents?.join() === sp.variants.map((v) => v.patchId).join(),
      )
    ) {
      branch(sp, "pending-" + sp.nodeId, steps.at(-1)!.timestamp, frontier);
    }
  }
  return steps
    .sort((a, b) => a.timestamp.localeCompare(b.timestamp))
    .map((step, i) => ({ ...step, seq: i + 1 }));
}

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number;
  method: string;
  params?: Record<string, unknown>;
}

/**
 * Stateful `ket` MCP Server Engine:
 * Holds an ingested SemanticGraph, warm incremental ts.LanguageService, Ed25519 KeyRegistry,
 * per-actor CapabilityPolicies, hash-chained JSONL PatchLogStore, and Continuous Frontier Solver.
 */
export class KetWorkspaceServer {
  readonly sourceDir: string;
  readonly storeRoot: string;
  readonly ingestReport: IngestReport;
  readonly keys = new KeyRegistry();
  readonly store: PatchLogStore;
  readonly ledger = new NarrativeLedger();
  readonly warmDaemon: WarmTypecheckDaemon;
  readonly eventBus = new FrontierEventBus();
  readonly loop2Worker: AutonomousLoop2Worker;
  readonly envManager: EnvironmentManager;
  readonly metrics: DogfoodMetricsLogger;
  readonly actorPolicies = new Map<string, CapabilityPolicy>();
  readonly mcpProfile: "full" | "agent";
  private readonly defaultPolicy: CapabilityPolicy;
  private readonly sessions = new Map<string, LensSession>();
  private autoSynthesizer: AutoSynthesizerCallback | null = null;
  private repo: AgentForgeRepo;
  private patchCounter = 0;

  constructor(
    sourceDir: string,
    options?: {
      defaultAllowAll?: boolean;
      storeRoot?: string;
      enableLoop2Worker?: boolean;
      mcpProfile?: "full" | "agent";
      domain?: string;
    },
  ) {
    this.sourceDir = sourceDir;
    this.storeRoot = options?.storeRoot ?? sourceDir;
    this.store = new PatchLogStore(this.storeRoot);
    this.metrics = new DogfoodMetricsLogger(this.storeRoot);
    this.warmDaemon = new WarmTypecheckDaemon(sourceDir);

    const savedConfig = loadKetConfig(this.storeRoot);
    this.mcpProfile = options?.mcpProfile ?? savedConfig?.mcpProfile ?? "full";
    const defaultAllowAll =
      options?.defaultAllowAll ?? savedConfig?.defaultAllowAll ?? true;
    const enableLoop2 =
      options?.enableLoop2Worker ?? savedConfig?.enableLoop2Worker ?? false;

    this.defaultPolicy = {
      allowedNodes: defaultAllowAll === false ? [] : ["*"],
      allowNewNetworkEffect: false,
      allowNewDbEffect: false,
      protectedWitnesses: [],
    };

    if (savedConfig?.policies) {
      for (const [actorId, pol] of Object.entries(savedConfig.policies)) {
        this.actorPolicies.set(actorId, { ...pol });
      }
    }

    // Load persisted public keys if restarting from an existing `.ket/` directory
    if (existsSync(this.store.keysPath)) {
      const savedPubs = JSON.parse(readFileSync(this.store.keysPath, "utf8")) as Record<string, string | string[]>;
      for (const [actorId, pem] of Object.entries(savedPubs)) {
        this.keys.importPublicKey(actorId, pem);
      }
    }
    this.keys.registerActor("system");

    // Cold-restart log replay: if `.ket/log.jsonl` already has a seed snapshot,
    // restore the exact Frontier state from disk by replaying admitted/excised history!
    const existingSeed = this.store.loadSeed();
    if (existingSeed) {
      let restoredGraph = existingSeed.graph;
      const admitted = this.store.getAdmittedPatches();
      const excisedBadActors = new Set<string>();
      for (const entry of this.store.getEntries()) {
        if (entry.kind === "patch_excised") {
          const payload = entry.payload as { badActorId?: string };
          if (payload.badActorId) excisedBadActors.add(payload.badActorId);
        }
      }

      let replayedPatches: CausalPatch[] = [];
      if (excisedBadActors.size > 0) {
        let curPatches = admitted;
        for (const badActor of excisedBadActors) {
          const res = exciseMaliciousActor(restoredGraph, curPatches, badActor);
          curPatches = res.clean;
        }
        replayedPatches = curPatches;
        for (const p of curPatches) {
          restoredGraph = applyPatchSet(restoredGraph, [p]).graph;
        }
      } else if (admitted.length > 0) {
        // Replay admitted patches sequentially in frontier admission order!
        replayedPatches = admitted;
        for (const p of admitted) {
          restoredGraph = applyPatchSet(restoredGraph, [p]).graph;
        }
      }

      // Hydrate NarrativeLedger from durable `.ket/log.jsonl` so `ket_story` survives cold restarts!
      let replayedFrontierNum = 0;
      for (const p of replayedPatches) {
        replayedFrontierNum += 1;
        const resolveOp = p.mutates.find((o) => o.kind === "ResolveSuperposition");
        if (resolveOp && resolveOp.kind === "ResolveSuperposition" && p.goalId) {
          this.ledger.record({
            kind: "superposition_synthesized",
            goalId: p.goalId,
            nodeId: resolveOp.nodeId,
            variants: resolveOp.supersedes,
            resolutionPatchId: p.id,
            rationale: p.intent,
          });
        } else {
          this.ledger.record({
            kind: "patch_collapsed",
            patch: p,
            frontierLabel: `F${replayedFrontierNum}`,
          });
        }
      }

      this.ingestReport = {
        sourceDir,
        filesIngested: restoredGraph.getModules().length,
        nodesExtracted: restoredGraph.nodes.size,
        edgesResolved: [...restoredGraph.nodes.values()].reduce((s, n) => s + n.edges.length, 0),
        externalImportsPreserved: 0,
        modules: restoredGraph.getModules(),
      };
      this.patchCounter = Math.max(
        admitted.length,
        ...this.store.getEntries().map((e) => {
          const id = (e.payload as { id?: string; patchId?: string })?.id ??
            (e.payload as { patchId?: string })?.patchId ?? "";
          const m = /^p_(?:synth_)?(\d+)/.exec(id);
          return m ? Number(m[1]) : 0;
        }),
      );
      this.repo = new AgentForgeRepo(restoredGraph, existingSeed.witnesses, {
        defaultPolicy: this.defaultPolicy,
        actorPolicies: this.actorPolicies,
        keyRegistry: this.keys,
        store: this.store,
        sourceDir,
      });
    } else {
      const { graph, report } = ingestTypeScriptRepo(sourceDir);
      this.ingestReport = report;
      this.repo = new AgentForgeRepo(graph, [], {
        defaultPolicy: this.defaultPolicy,
        actorPolicies: this.actorPolicies,
        keyRegistry: this.keys,
        store: this.store,
        sourceDir,
      });
      this.store.saveSeed(graph, []);
    }
    this.store.savePublicKeys(this.keys);

    this.loop2Worker = new AutonomousLoop2Worker(
      this.eventBus,
      {
        onExciseRegressivePatch: async (patchId, culpritNodeId, witnessId, witnessCode, reason) => {
          const seed = this.store.loadSeed();
          if (!seed) return this.repo.frontierId;
          const admitted = this.store.getAdmittedPatches();
          const { graph: cleanGraph } = rebuildGraphWithoutPatch(seed.graph, admitted, patchId);
          const crystallizedWitness: Witness = {
            id: witnessId,
            description: reason,
            targetNodes: [culpritNodeId],
            code: witnessCode,
          };
          const existingWits = this.repo.getFrontierWitnesses();
          this.repo = new AgentForgeRepo(
            cleanGraph,
            [...existingWits, crystallizedWitness],
            {
              defaultPolicy: this.defaultPolicy,
              actorPolicies: this.actorPolicies,
              keyRegistry: this.keys,
              store: this.store,
              sourceDir: this.sourceDir,
            },
          );
          this.sessions.clear();
          this.store.append("patch_excised", {
            patchId,
            culpritNodeId,
            witnessId,
            reason,
          });
          return this.repo.frontierId;
        },
      },
      {
        enabled: enableLoop2,
        initialFrontier: this.repo.frontierId,
      },
    );

    const seed = this.store.loadSeed();
    this.envManager = new EnvironmentManager(
      seed ? seed.graph : this.repo.getFrontierGraph(),
      seed ? seed.witnesses : [],
      { sourceDir: this.sourceDir, domain: options?.domain ?? savedConfig?.domain ?? "ket.app" },
    );
    for (const p of this.store.getAdmittedPatches()) {
      this.envManager.recordDevPatch(p);
    }
    const savedEnvState = loadEnvState(this.storeRoot);
    if (savedEnvState) {
      this.envManager.restorePersistedState(savedEnvState);
    }

    // Automatically record dogfood telemetry from live Frontier events
    this.eventBus.subscribe((ev) => {
      if (ev.kind === "decoherence") {
        this.metrics.record("loop2_regression_excised", 1, ev.data);
      } else if (ev.kind === "superposition_resolved") {
        this.metrics.record("superposition_synthesized", 1, ev.data);
      } else if (ev.kind === "preview_refreshed") {
        this.metrics.record("preview_auto_rebased", 1, ev.data);
      } else if (ev.kind === "hotfix_landed") {
        this.metrics.record("hotfix_commuted", 1, ev.data);
      }
    });
  }

  getFrontierGraph(): SemanticGraph {
    return this.repo.getFrontierGraph();
  }

  private persistEnvState(): void {
    saveEnvState(this.storeRoot, this.envManager.exportPersistedState());
  }

  persistConfig(): void {
    const policiesObj: Record<string, CapabilityPolicy> = {};
    for (const [k, v] of this.actorPolicies) policiesObj[k] = v;
    saveKetConfig(this.storeRoot, {
      version: 1,
      sourceDir: this.sourceDir,
      defaultAllowAll: this.defaultPolicy.allowedNodes.includes("*"),
      enableLoop2Worker: this.loop2Worker.isEnabled(),
      domain: "ket.app",
      mcpProfile: this.mcpProfile,
      policies: policiesObj,
    });
  }

  /**
   * Resolve either an opaque `NodeID` (e.g., `fn_8f3a1c2e`), a `module::name` alias
   * (e.g., `orders::placeOrder`), or a unique bare symbol name (`placeOrder`).
   */
  resolveSymbolRef(ref: string | undefined): NodeID | undefined {
    if (!ref) return undefined;
    const g = this.repo.getFrontierGraph();
    if (g.nodes.has(ref)) return ref;
    if (ref.includes("::")) {
      const [mod, name] = ref.split("::");
      const hit = [...g.nodes.values()].find(
        (n) => n.module === mod && (n.name === name || n.previousNames?.includes(name ?? "")),
      );
      if (hit) return hit.id;
    }
    const bareMatches = [...g.nodes.values()].filter(
      (n) => n.name === ref || n.previousNames?.includes(ref),
    );
    if (bareMatches.length === 1) return bareMatches[0]!.id;
    return ref;
  }

  setAutoSynthesizer(cb: AutoSynthesizerCallback | null): void {
    this.autoSynthesizer = cb;
  }

  private async maybeAutoSynthesize(superpositions: SuperpositionNode[]): Promise<void> {
    if (!this.autoSynthesizer || superpositions.length === 0) return;
    const g = this.repo.getFrontierGraph();
    for (const sp of superpositions) {
      try {
        const proposal = await this.autoSynthesizer(sp, g);
        if (!proposal) continue;
        const res = await this.callTool("ket_resolve_superposition", {
          actorId: "auto-synthesizer",
          nodeId: sp.nodeId,
          module: sp.base.module,
          code: proposal.code,
          rationale: proposal.rationale,
        });
        this.eventBus.emit("auto_synthesis", {
          nodeId: sp.nodeId,
          ok: Boolean(res.ok),
          resolutionPatchId: res.resolutionPatchId ?? null,
          frontier: res.frontier ?? this.repo.frontierId,
        });
      } catch (err) {
        this.eventBus.emit("auto_synthesis", {
          nodeId: sp.nodeId,
          ok: false,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }
  }

  getDashboardSnapshot() {
    const g = this.repo.getFrontierGraph();
    const warm = this.warmDaemon.typecheckLens(g);
    const events = this.eventBus.getHistory();
    const superpositions = dashboardComparisons(this.repo.getActiveSuperpositions(), g, this.repo.getPendingPatches());
    const logIntegrity = this.store.verifyIntegrity(this.keys);
    const envSnap = this.envManager.getSnapshotForUI();
    return {
      frontier: this.repo.frontierId,
      settledFrontier: this.loop2Worker.settledFrontier,
      logIntegrity,
      warmTypecheckMs: warm.timingsMs.typecheck,
      environments: envSnap.environments,
      previews: envSnap.previews,
      nodes: [...g.nodes.values()]
        .sort((a, b) => a.id.localeCompare(b.id))
        .map((n) => ({
          id: n.id,
          module: n.module,
          kind: n.kind,
          name: n.name,
          language: n.language ?? "ts",
          previousNames: n.previousNames,
          signature: resolveTemplate(n.contract.signature, g, n),
          code: resolveTemplate(n.body, g, n),
          edges: n.edges,
        })),
      superpositions,
      timeline: dashboardTimeline(this.store, events, superpositions),
      events,
    };
  }

  registerAgent(
    actorId: string,
    delegatedBy: string,
    policy?: Partial<CapabilityPolicy>,
  ): void {
    this.keys.registerActor(actorId);
    this.store.savePublicKeys(this.keys);
    if (policy) {
      this.actorPolicies.set(actorId, {
        allowedNodes: policy.allowedNodes ?? ["*"],
        allowNewNetworkEffect: policy.allowNewNetworkEffect ?? false,
        allowNewDbEffect: policy.allowNewDbEffect ?? false,
        protectedWitnesses: policy.protectedWitnesses ?? [],
      });
    }
    void delegatedBy;
  }

  /**
   * Zero-Trust Public-Key Registration:
   * Imports ONLY the actor's ML-DSA-87 public key PEM — the server NEVER possesses or generates
   * this actor's private key!
   */
  registerPublicKeyAgent(
    actorId: string,
    publicKeyPem: string,
    delegatedBy: string,
    policy?: Partial<CapabilityPolicy>,
  ): void {
    this.keys.importPublicKey(actorId, publicKeyPem);
    this.store.savePublicKeys(this.keys);
    if (policy) {
      this.actorPolicies.set(actorId, {
        allowedNodes: policy.allowedNodes ?? ["*"],
        allowNewNetworkEffect: policy.allowNewNetworkEffect ?? false,
        allowNewDbEffect: policy.allowNewDbEffect ?? false,
        protectedWitnesses: policy.protectedWitnesses ?? [],
      });
    }
    void delegatedBy;
  }

  private getOrCreateSession(actorId: string): LensSession {
    let sess = this.sessions.get(actorId);
    if (!sess) {
      sess = new LensSession(
        this.repo.frontierId,
        this.repo.getFrontierGraph(),
        actorId,
      );
      this.sessions.set(actorId, sess);
    }
    return sess;
  }

  async callTool(
    name: string,
    args: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    switch (name) {
      case "ket_status": {
        const g = this.repo.getFrontierGraph();
        const warm = this.warmDaemon.typecheckLens(g);
        const logCheck = this.store.verifyIntegrity(this.keys);
        return {
          frontier: this.repo.frontierId,
          settledFrontier: this.loop2Worker.settledFrontier,
          nodes: g.nodes.size,
          modules: g.getModules(),
          pendingPatches: this.repo.getPendingPatches().map((p) => p.id),
          activeSuperpositions: formatSuperpositions(
            this.repo.getActiveSuperpositions(),
            g,
          ),
          activeCausalConflicts: this.repo.getActiveCausalConflicts(),
          warmTypecheck: warm,
          logIntegrity: logCheck,
        };
      }

      case "ket_list_nodes": {
        const moduleFilter = typeof args.module === "string" ? args.module : undefined;
        const g = this.repo.getFrontierGraph();
        const nodes = [...g.nodes.values()]
          .filter((n) => !moduleFilter || n.module === moduleFilter)
          .sort((a, b) => a.id.localeCompare(b.id))
          .map((n) => ({
            id: n.id,
            module: n.module,
            filePath: n.filePath,
            kind: n.kind,
            name: n.name,
            previousNames: n.previousNames,
            signature: resolveTemplate(n.contract.signature, g, n),
            edges: n.edges,
          }));
        return { frontier: this.repo.frontierId, count: nodes.length, nodes };
      }

      case "ket_explore": {
        const g = this.repo.getFrontierGraph();
        const moduleFilter = typeof args.module === "string" ? args.module : undefined;
        const search = typeof args.search === "string" ? args.search.toLowerCase() : undefined;
        const callersOf = typeof args.callersOf === "string" ? this.resolveSymbolRef(args.callersOf) : undefined;
        const nodes = [...g.nodes.values()]
          .filter((n) => !moduleFilter || n.module === moduleFilter)
          .filter(
            (n) =>
              !search ||
              n.name.toLowerCase().includes(search) ||
              n.module.toLowerCase().includes(search) ||
              (n.filePath?.toLowerCase().includes(search) ?? false),
          )
          .filter((n) => !callersOf || n.edges.some((e) => e.to === callersOf))
          .sort((a, b) => a.id.localeCompare(b.id))
          .map((n) => ({
            symbol: `${n.module}::${n.name}`,
            id: n.id,
            module: n.module,
            filePath: n.filePath,
            kind: n.kind,
            name: n.name,
            previousNames: n.previousNames,
            signature: resolveTemplate(n.contract.signature, g, n),
            edges: n.edges,
          }));
        return {
          ok: true,
          frontier: this.repo.frontierId,
          settledFrontier: this.loop2Worker.settledFrontier,
          count: nodes.length,
          nodes,
        };
      }

      case "ket_read": {
        const actorId = String(args.actorId ?? "anonymous-agent");
        const rawRef = String(args.symbol ?? args.nodeId);
        const nodeId = this.resolveSymbolRef(rawRef) ?? rawRef;
        if (args.refresh === true) {
          this.sessions.delete(actorId);
        }
        const sess = this.getOrCreateSession(actorId);
        const code = sess.readNode(nodeId);
        const node = this.repo.getFrontierGraph().getNode(nodeId);
        return {
          frontier: sess.baseFrontier,
          headFrontier: this.repo.frontierId,
          staleLens: sess.baseFrontier !== this.repo.frontierId,
          nodeId,
          symbol: node ? `${node.module}::${node.name}` : nodeId,
          filePath: node?.filePath,
          module: node?.module,
          name: node?.name,
          code,
          readTracked: true,
        };
      }

      case "ket_land": {
        const target = args.target === "prod" ? "prod" : "dev";
        const resolvedId = this.resolveSymbolRef(
          typeof args.symbol === "string"
            ? args.symbol
            : typeof args.targetNodeId === "string"
              ? args.targetNodeId
              : undefined,
        );
        const resolvedNode = resolvedId
          ? this.repo.getFrontierGraph().getNode(resolvedId)
          : undefined;
        const mod =
          typeof args.module === "string"
            ? args.module
            : resolvedNode?.module ??
              (typeof args.symbol === "string" && args.symbol.includes("::")
                ? args.symbol.split("::")[0]!
                : "");
        if (target === "prod") {
          return this.callTool("ket_hotfix_prod", {
            ...args,
            module: mod,
            targetNodeId: resolvedId,
          });
        }
        return this.callTool("ket_edit", {
          ...args,
          module: mod,
          targetNodeId: resolvedId,
        });
      }

      case "ket_resolve": {
        const resolvedId = this.resolveSymbolRef(
          typeof args.symbol === "string"
            ? args.symbol
            : typeof args.nodeId === "string"
              ? args.nodeId
              : undefined,
        );
        const resolvedNode = resolvedId
          ? this.repo.getFrontierGraph().getNode(resolvedId)
          : undefined;
        return this.callTool("ket_resolve_superposition", {
          ...args,
          nodeId: resolvedId ?? args.nodeId,
          module: typeof args.module === "string" ? args.module : resolvedNode?.module ?? "",
        });
      }

      case "ket_metrics": {
        return { ok: true, summary: this.metrics.summarize() };
      }

      case "ket_query": {
        const actorId = String(args.actorId ?? "anonymous-agent");
        const kind = String(args.kind) as QueryKind;
        const target = String(args.target);
        const sess = this.getOrCreateSession(actorId);
        const matches = sess.query(kind, target);
        return { frontier: this.repo.frontierId, kind, target, matches };
      }

      case "ket_edit": {
        const actorId = String(args.actorId ?? "agent");
        const delegatedBy = String(args.delegatedBy ?? "human-operator");
        const intent = String(args.intent ?? "edit");
        const goalId = typeof args.goalId === "string" ? args.goalId : undefined;
        const moduleName = String(args.module);
        const code = String(args.code);
        const targetNodeId = this.resolveSymbolRef(
          typeof args.symbol === "string"
            ? args.symbol
            : typeof args.targetNodeId === "string"
              ? args.targetNodeId
              : undefined,
        );
        const humanCoSigned = Boolean(args.humanCoSigned);
        const rawWitnesses = Array.isArray(args.witnesses)
          ? (args.witnesses as Partial<Witness>[])
          : [];
        const rejectVacuousWitnesses = Boolean(args.rejectVacuousWitnesses);
        const solveMode: "queue" | "component" | "all" =
          args.solveMode === "queue" ||
          args.solveMode === "component" ||
          args.solveMode === "all"
            ? args.solveMode
            : args.solve === false
              ? "queue"
              : "component";

        this.keys.registerActor(actorId);
        this.store.savePublicKeys(this.keys);
        const sess = this.getOrCreateSession(actorId);
        const baseFrontier = sess.baseFrontier;
        const preEditGraph = this.repo.getFrontierGraph();
        this.patchCounter += 1;
        const patchId =
          typeof args.patchId === "string"
            ? args.patchId
            : `p_${this.patchCounter}_${actorId}`;

        // Bind code first so witnesses can resolve against newly added/renamed symbols too!
        const { patch: rawPatchNoW, bindResult } = sess.createPatchFromCode({
          id: patchId,
          intent,
          goalId,
          module: moduleName,
          code,
          targetNodeId,
          witnesses: [],
        });

        const candidateForWitnesses = applyPatchSet(preEditGraph, [rawPatchNoW]).graph;
        const boundWitnesses: Witness[] = [];
        const witnessTypeErrors: string[] = [];

        for (const rw of rawWitnesses) {
          if (typeof rw?.id !== "string" || typeof rw?.code !== "string") continue;
          const bw = bindTypeScriptWitness(candidateForWitnesses, {
            id: rw.id,
            description: typeof rw.description === "string" ? rw.description : rw.id,
            code: rw.code,
            targetNodes: Array.isArray(rw.targetNodes)
              ? rw.targetNodes
              : targetNodeId
                ? [targetNodeId]
                : [],
          });
          if (bw.typeErrors.length > 0) {
            witnessTypeErrors.push(...bw.typeErrors);
          }
          boundWitnesses.push(bw.witness);
        }

        // Fail fast at queue/edit time if any witness has TypeScript type errors!
        if (witnessTypeErrors.length > 0) {
          return {
            ok: false,
            errorCode: "WITNESS_TYPE_ERROR",
            status: "witness_type_error",
            message: `Witness typecheck failed (${witnessTypeErrors.length} error(s))`,
            patchId,
            details: { typeErrors: witnessTypeErrors },
          };
        }

        // Baseline falsification check: warn (or reject) if a new witness already passes pre-edit!
        const witnessFalsification: WitnessFalsificationResult[] =
          boundWitnesses.length > 0
            ? await checkWitnessFalsification(preEditGraph, boundWitnesses)
            : [];
        const vacuousWarnings = witnessFalsification
          .filter((r) => r.vacuous)
          .map((r) => r.note);

        if (vacuousWarnings.length > 0) {
          this.metrics.record("vacuous_witness_caught", vacuousWarnings.length, { patchId });
        }
        if (rejectVacuousWitnesses && vacuousWarnings.length > 0) {
          return {
            ok: false,
            errorCode: "VACUOUS_WITNESS",
            status: "vacuous_witness_rejected",
            message: vacuousWarnings[0]!,
            patchId,
            details: { witnessFalsification },
          };
        }

        const rawPatch: CausalPatch = {
          ...rawPatchNoW,
          witnesses: boundWitnesses,
        };

        const principal: Principal = {
          actorId,
          actorType: "agent",
          delegatedBy,
        };
        const signedPatch = this.keys.signPatch(
          {
            ...rawPatch,
            readDeps: sess.getStrongReadSet().map((r) => r.nodeId),
            humanCoSigned,
          },
          principal,
        );

        // Enforce Lean-specified capability & signature gate BEFORE solving!
        const auth = this.repo.checkAuthorization(signedPatch);
        if (auth.kind !== "allowed") {
          this.store.append("patch_rejected", {
            patchId: signedPatch.id,
            actorId,
            decision: auth,
          });
          this.eventBus.emit("security_rejected", {
            patchId: signedPatch.id,
            actorId,
            decision: auth,
          });
          return {
            ok: false,
            errorCode: "SECURITY_REJECTED",
            status: "security_rejected",
            message:
              auth.kind === "denied_out_of_scope" && auth.hint
                ? auth.hint
                : `Security gate rejected patch: ${auth.kind}`,
            patchId: signedPatch.id,
            decision: auth,
            details: { decision: auth },
          };
        }

        // Compute rename provenance + affected caller IDs before submitting
        const renameOp = signedPatch.mutates.find((o) => o.kind === "RenameSymbol");
        const renameInfo =
          renameOp && renameOp.kind === "RenameSymbol"
            ? {
                nodeId: renameOp.nodeId,
                renamedFrom: preEditGraph.getNode(renameOp.nodeId)?.name ?? null,
                renamedTo: renameOp.newName,
                affectedCallerIds: [...preEditGraph.nodes.values()]
                  .filter((n) => n.edges.some((e) => e.to === renameOp.nodeId))
                  .map((n) => n.id),
              }
            : null;

        this.envManager.registerPatch(signedPatch);
        this.repo.submit(signedPatch);
        const targetNodeIds = signedPatch.mutates.map((o) =>
          o.kind === "AddNode" ? o.node.id : o.nodeId,
        );
        if (solveMode === "queue") {
          return {
            ok: true,
            status: "queued",
            solveMode,
            patchId: signedPatch.id,
            baseFrontier,
            headFrontier: this.repo.frontierId,
            targetNodeIds,
            renameInfo,
            witnessesRegistered: signedPatch.witnesses.map((w) => w.id),
            witnessFalsification,
            vacuousWitnessWarnings: vacuousWarnings,
            boundSymbols: bindResult.boundSymbols,
            ops: signedPatch.mutates.map((o) => o.kind),
          };
        }

        const pendingAuthors = new Map(
          this.repo.getPendingPatches().map((p) => [p.id, p.author]),
        );
        const report = await this.repo.solveFrontier(
          solveMode === "component" ? { onlyComponentOf: signedPatch.id } : undefined,
        );
        // Invalidate lenses for every actor whose patch just landed
        for (const advId of report.advancedPatchIds) {
          const author = pendingAuthors.get(advId);
          if (author) this.sessions.delete(author);
        }
        // Refresh warm LanguageService cache on the new frontier
        const warmCheck = this.warmDaemon.typecheckLens(this.repo.getFrontierGraph());
        this.metrics.record("warm_tsc_sample", warmCheck.timingsMs.typecheck, { patchId: signedPatch.id });

        if (report.activeCausalConflicts.length > 0) {
          this.metrics.record("causal_conflict_caught", report.activeCausalConflicts.length, { patchId: signedPatch.id });
        }
        if (report.advancedPatchIds.includes(signedPatch.id)) {
          this.envManager.recordDevPatch(signedPatch);
          this.persistEnvState();
          this.ledger.record({
            kind: "patch_collapsed",
            patch: signedPatch,
            frontierLabel: report.newFrontier,
          });
          this.sessions.delete(actorId);
          const postGraph = this.repo.getFrontierGraph();
          this.eventBus.emit("frontier_advanced", {
            frontier: report.newFrontier,
            settledFrontier: this.loop2Worker.settledFrontier,
            patchIds: report.advancedPatchIds,
            author: actorId,
            nodes: postGraph.nodes.size,
          });
          this.loop2Worker.enqueue({
            patch: signedPatch,
            frontierAtAdmission: report.newFrontier,
            prePatchGraph: preEditGraph,
            postPatchGraph: postGraph,
          });
        } else if (report.activeSuperpositions.length > 0) {
          for (const sp of report.activeSuperpositions) {
            const event = this.eventBus.emit("superposition_formed", {
              nodeId: sp.nodeId,
              variants: sp.variants.map((v) => v.patchId),
              frontier: report.newFrontier,
            });
            branchHistory.set(event.data, dashboardComparisons([sp], this.repo.getFrontierGraph(), this.repo.getPendingPatches())[0]);
          }
          await this.maybeAutoSynthesize(report.activeSuperpositions);
        }

        const landed = report.advancedPatchIds.includes(signedPatch.id);
        const interleavedPatches = this.repo.getInterleavedPatches(
          baseFrontier,
          signedPatch.id,
        );

        return {
          ok: landed,
          ...(landed
            ? {}
            : {
                errorCode:
                  report.activeSuperpositions.length > 0
                    ? "SUPERPOSITION_CREATED"
                    : report.activeCausalConflicts.length > 0
                      ? "CAUSAL_CONFLICT"
                      : "VERIFICATION_FAILED",
                message:
                  report.activeSuperpositions.length > 0
                    ? "Concurrent edit formed a typed superposition"
                    : report.activeCausalConflicts.length > 0
                      ? "Patch held due to causal assumption conflict"
                      : "Patch failed verification",
              }),
          status: landed
            ? "collapsed"
            : report.activeSuperpositions.length > 0
              ? "superposition"
              : report.activeCausalConflicts.length > 0
                ? "causal_conflict"
                : "held",
          solveMode,
          patchId: signedPatch.id,
          baseFrontier,
          frontier: report.newFrontier,
          landedFrontier: landed ? report.newFrontier : null,
          interleavedPatches,
          targetNodeIds,
          renameInfo,
          witnessesRegistered: signedPatch.witnesses.map((w) => w.id),
          witnessFalsification,
          vacuousWitnessWarnings: vacuousWarnings,
          advancedPatchIds: report.advancedPatchIds,
          activeSuperpositions: report.activeSuperpositions.map((sp) => ({
            nodeId: sp.nodeId,
            variants: sp.variants.map((v) => v.patchId),
          })),
          activeCausalConflicts: report.activeCausalConflicts,
          boundSymbols: bindResult.boundSymbols,
          warmTypecheckMs: warmCheck.timingsMs.typecheck,
        };
      }

      case "ket_check": {
        const actorId = String(args.actorId ?? "agent");
        const delegatedBy = String(args.delegatedBy ?? "human-operator");
        const moduleName = String(args.module);
        const code = String(args.code);
        const targetNodeId = this.resolveSymbolRef(
          typeof args.symbol === "string"
            ? args.symbol
            : typeof args.targetNodeId === "string"
              ? args.targetNodeId
              : undefined,
        );
        const rawWitnesses = Array.isArray(args.witnesses)
          ? (args.witnesses as Partial<Witness>[])
          : [];
        const runFalsification = args.checkFalsification !== false;

        this.keys.registerActor(actorId);
        const preGraph = this.repo.getFrontierGraph();
        const bound = bindTypeScriptEdit(preGraph, {
          module: moduleName,
          code,
          targetNodeId,
        });
        const dryPatch: CausalPatch = this.keys.signPatch(
          {
            id: `dryrun_${Date.now()}`,
            author: actorId,
            intent: "dry-run check",
            baseFrontier: this.repo.frontierId,
            parents: [],
            assumes: bound.assumes,
            mutates: bound.ops,
            witnesses: [],
          },
          { actorId, actorType: "agent", delegatedBy },
        );

        const auth = this.repo.checkAuthorization(dryPatch);
        const applied = applyPatchSet(preGraph, [dryPatch]);
        const boundWitnesses: Witness[] = [];
        const witnessTypeErrors: string[] = [];

        for (const rw of rawWitnesses) {
          if (typeof rw?.id !== "string" || typeof rw?.code !== "string") continue;
          const bw = bindTypeScriptWitness(applied.graph, {
            id: rw.id,
            description: typeof rw.description === "string" ? rw.description : rw.id,
            code: rw.code,
            targetNodes: Array.isArray(rw.targetNodes)
              ? rw.targetNodes
              : targetNodeId
                ? [targetNodeId]
                : [],
          });
          witnessTypeErrors.push(...bw.typeErrors);
          boundWitnesses.push(bw.witness);
        }

        const allWitnesses = [...this.repo.getFrontierWitnesses(), ...boundWitnesses];
        const verification =
          witnessTypeErrors.length === 0
            ? await verifyLens(applied.graph, allWitnesses)
            : null;
        const witnessFalsification =
          runFalsification && witnessTypeErrors.length === 0 && boundWitnesses.length > 0
            ? await checkWitnessFalsification(preGraph, boundWitnesses)
            : [];

        const ok =
          auth.kind === "allowed" &&
          witnessTypeErrors.length === 0 &&
          applied.structuralConflicts.length === 0 &&
          Boolean(verification?.ok);

        return {
          ok,
          dryRun: true,
          frontier: this.repo.frontierId,
          authorization: auth,
          ops: bound.ops.map((o) => o.kind),
          targetNodeIds: bound.ops.map((o) =>
            o.kind === "AddNode" ? o.node.id : o.nodeId,
          ),
          boundSymbols: bound.boundSymbols,
          witnessTypeErrors,
          structuralConflicts: applied.structuralConflicts,
          verification,
          witnessFalsification,
          vacuousWitnessWarnings: witnessFalsification
            .filter((r) => r.vacuous)
            .map((r) => r.note),
          ...(ok
            ? {}
            : {
                errorCode:
                  auth.kind !== "allowed"
                    ? "SECURITY_REJECTED"
                    : witnessTypeErrors.length > 0
                      ? "WITNESS_TYPE_ERROR"
                      : "DRY_RUN_FAILED",
                message: "Dry-run check failed; inspect authorization, typeErrors, or witnessResults",
              }),
        };
      }

      case "ket_withdraw": {
        const actorId = String(args.actorId ?? "");
        const patchId = String(args.patchId ?? "");
        const pending = this.repo.getPendingPatch(patchId);
        if (!pending) {
          return {
            ok: false,
            errorCode: "PATCH_NOT_FOUND",
            message: `Pending patch "${patchId}" not found (may already be collapsed or withdrawn)`,
          };
        }
        if (actorId && actorId !== "system" && pending.author !== actorId) {
          return {
            ok: false,
            errorCode: "FORBIDDEN_WITHDRAW",
            message: `Actor "${actorId}" cannot withdraw patch "${patchId}" authored by "${pending.author}"`,
          };
        }
        const withdrawn = this.repo.withdraw(patchId);
        const refreshReport = await this.repo.solveFrontier();
        return {
          ok: withdrawn,
          withdrawnPatchId: patchId,
          frontier: refreshReport.newFrontier,
          remainingPendingPatchIds: refreshReport.stillPendingPatchIds,
          remainingSuperpositions: refreshReport.activeSuperpositions.length,
        };
      }

      case "ket_register_public_key": {
        const actorId = String(args.actorId ?? "");
        const publicKeyPem = String(args.publicKeyPem ?? "");
        const delegatedBy = String(args.delegatedBy ?? "human-operator");
        if (!actorId || !publicKeyPem) {
          return {
            ok: false,
            errorCode: "INVALID_ARGS",
            message: "actorId and publicKeyPem are required",
          };
        }
        this.keys.importPublicKey(actorId, publicKeyPem);
        this.store.savePublicKeys(this.keys);
        void delegatedBy;
        return {
          ok: true,
          actorId,
          zeroTrust: !this.keys.hasPrivateKey(actorId),
          publicKeyRegistered: this.keys.hasPublicKey(actorId),
        };
      }

      case "ket_prepare_edit": {
        const actorId = String(args.actorId ?? "agent");
        const delegatedBy = String(args.delegatedBy ?? "human-operator");
        const intent = String(args.intent ?? "edit");
        const goalId = typeof args.goalId === "string" ? args.goalId : undefined;
        const moduleName = String(args.module);
        const code = String(args.code);
        const targetNodeId = this.resolveSymbolRef(
          typeof args.symbol === "string"
            ? args.symbol
            : typeof args.targetNodeId === "string"
              ? args.targetNodeId
              : undefined,
        );
        const humanCoSigned = Boolean(args.humanCoSigned);
        const rawWitnesses = Array.isArray(args.witnesses)
          ? (args.witnesses as Partial<Witness>[])
          : [];

        const sess = this.getOrCreateSession(actorId);
        const preEditGraph = this.repo.getFrontierGraph();
        this.patchCounter += 1;
        const patchId =
          typeof args.patchId === "string"
            ? args.patchId
            : `p_${this.patchCounter}_${actorId}`;

        const { patch: rawNoW, bindResult } = sess.createPatchFromCode({
          id: patchId,
          intent,
          goalId,
          module: moduleName,
          code,
          targetNodeId,
          witnesses: [],
        });

        const candidateForWitnesses = applyPatchSet(preEditGraph, [rawNoW]).graph;
        const boundWitnesses: Witness[] = [];
        const witnessTypeErrors: string[] = [];
        for (const rw of rawWitnesses) {
          if (typeof rw?.id !== "string" || typeof rw?.code !== "string") continue;
          const bw = bindTypeScriptWitness(candidateForWitnesses, {
            id: rw.id,
            description: typeof rw.description === "string" ? rw.description : rw.id,
            code: rw.code,
            targetNodes: Array.isArray(rw.targetNodes)
              ? rw.targetNodes
              : targetNodeId
                ? [targetNodeId]
                : [],
          });
          witnessTypeErrors.push(...bw.typeErrors);
          boundWitnesses.push(bw.witness);
        }

        if (witnessTypeErrors.length > 0) {
          return {
            ok: false,
            errorCode: "WITNESS_TYPE_ERROR",
            message: `Witness typecheck failed (${witnessTypeErrors.length} error(s))`,
            patchId,
            details: { typeErrors: witnessTypeErrors },
          };
        }

        const witnessFalsification =
          boundWitnesses.length > 0
            ? await checkWitnessFalsification(preEditGraph, boundWitnesses)
            : [];

        const principal: Principal = {
          actorId,
          actorType: "agent",
          delegatedBy,
        };
        const unsignedPatch: CausalPatch = {
          ...rawNoW,
          witnesses: boundWitnesses,
          readDeps: sess.getStrongReadSet().map((r) => r.nodeId),
          humanCoSigned,
          principal,
        };
        const canonicalPayload = canonicalPatchPayload(unsignedPatch);
        const payloadSha512 = createHash("sha512").update(canonicalPayload).digest("hex");

        return {
          ok: true,
          patchId,
          baseFrontier: sess.baseFrontier,
          unsignedPatch,
          canonicalPayload,
          payloadSha512,
          boundSymbols: bindResult.boundSymbols,
          witnessFalsification,
          vacuousWitnessWarnings: witnessFalsification
            .filter((r) => r.vacuous)
            .map((r) => r.note),
        };
      }

      case "ket_submit_signed_patch": {
        const signedPatch = args.patch as CausalPatch | undefined;
        if (!signedPatch || typeof signedPatch.id !== "string") {
          return {
            ok: false,
            errorCode: "INVALID_PATCH",
            message: "A client-signed CausalPatch object is required",
          };
        }
        const solveMode: "queue" | "component" | "all" =
          args.solveMode === "queue" ||
          args.solveMode === "component" ||
          args.solveMode === "all"
            ? args.solveMode
            : "component";

        const actorId = signedPatch.principal?.actorId ?? signedPatch.author;
        const preEditGraph = this.repo.getFrontierGraph();
        const baseFrontier = signedPatch.baseFrontier;

        // Zero-trust verification: check ML-DSA-87 signature against PUBLIC key + Lean capability gate!
        const auth = this.repo.checkAuthorization(signedPatch);
        if (auth.kind !== "allowed") {
          this.store.append("patch_rejected", {
            patchId: signedPatch.id,
            actorId,
            decision: auth,
          });
          return {
            ok: false,
            errorCode:
              auth.kind === "denied_invalid_signature"
                ? "INVALID_SIGNATURE"
                : "SECURITY_REJECTED",
            status: "security_rejected",
            message:
              auth.kind === "denied_out_of_scope" && auth.hint
                ? auth.hint
                : auth.kind === "denied_invalid_signature"
                  ? auth.reason
                  : `Security gate rejected patch: ${auth.kind}`,
            patchId: signedPatch.id,
            decision: auth,
          };
        }

        const renameOp = signedPatch.mutates.find((o) => o.kind === "RenameSymbol");
        const renameInfo =
          renameOp && renameOp.kind === "RenameSymbol"
            ? {
                nodeId: renameOp.nodeId,
                renamedFrom: preEditGraph.getNode(renameOp.nodeId)?.name ?? null,
                renamedTo: renameOp.newName,
                affectedCallerIds: [...preEditGraph.nodes.values()]
                  .filter((n) => n.edges.some((e) => e.to === renameOp.nodeId))
                  .map((n) => n.id),
              }
            : null;

        this.envManager.registerPatch(signedPatch);
        this.repo.submit(signedPatch);
        const targetNodeIds = signedPatch.mutates.map((o) =>
          o.kind === "AddNode" ? o.node.id : o.nodeId,
        );
        if (solveMode === "queue") {
          return {
            ok: true,
            status: "queued",
            zeroTrustVerified: !this.keys.hasPrivateKey(actorId),
            patchId: signedPatch.id,
            baseFrontier,
            headFrontier: this.repo.frontierId,
            targetNodeIds,
            renameInfo,
          };
        }

        const pendingAuthors = new Map(
          this.repo.getPendingPatches().map((p) => [p.id, p.author]),
        );
        const report = await this.repo.solveFrontier(
          solveMode === "component" ? { onlyComponentOf: signedPatch.id } : undefined,
        );
        for (const advId of report.advancedPatchIds) {
          const author = pendingAuthors.get(advId);
          if (author) this.sessions.delete(author);
        }
        const warmCheck = this.warmDaemon.typecheckLens(this.repo.getFrontierGraph());
        const landed = report.advancedPatchIds.includes(signedPatch.id);
        if (landed) {
          this.envManager.recordDevPatch(signedPatch);
          this.ledger.record({
            kind: "patch_collapsed",
            patch: signedPatch,
            frontierLabel: report.newFrontier,
          });
          this.sessions.delete(actorId);
        }

        return {
          ok: landed,
          ...(landed
            ? {}
            : {
                errorCode:
                  report.activeSuperpositions.length > 0
                    ? "SUPERPOSITION_CREATED"
                    : report.activeCausalConflicts.length > 0
                      ? "CAUSAL_CONFLICT"
                      : "VERIFICATION_FAILED",
                message: "Submitted signed patch did not collapse cleanly",
              }),
          status: landed
            ? "collapsed"
            : report.activeSuperpositions.length > 0
              ? "superposition"
              : report.activeCausalConflicts.length > 0
                ? "causal_conflict"
                : "held",
          zeroTrustVerified: !this.keys.hasPrivateKey(actorId),
          patchId: signedPatch.id,
          baseFrontier,
          frontier: report.newFrontier,
          landedFrontier: landed ? report.newFrontier : null,
          interleavedPatches: this.repo.getInterleavedPatches(baseFrontier, signedPatch.id),
          targetNodeIds,
          renameInfo,
          advancedPatchIds: report.advancedPatchIds,
          activeSuperpositions: formatSuperpositions(
            report.activeSuperpositions,
            this.repo.getFrontierGraph(),
          ),
          activeCausalConflicts: report.activeCausalConflicts,
          warmTypecheckMs: warmCheck.timingsMs.typecheck,
        };
      }

      case "ket_pull_snapshot": {
        const g = this.repo.getFrontierGraph();
        const entries = this.store.getEntries();
        const logTipSha512 =
          entries.length > 0 ? entries[entries.length - 1]!.entryHash : null;
        return {
          ok: true,
          frontier: this.repo.frontierId,
          logTipSha512,
          nodeCount: g.nodes.size,
          nodes: [...g.nodes.values()],
        };
      }

      case "ket_solve": {
        const pendingAuthors = new Map(
          this.repo.getPendingPatches().map((p) => [p.id, p.author]),
        );
        const report = await this.repo.solveFrontier();
        for (const advId of report.advancedPatchIds) {
          const author = pendingAuthors.get(advId);
          if (author) this.sessions.delete(author);
        }
        const warmCheck = this.warmDaemon.typecheckLens(this.repo.getFrontierGraph());
        const g = this.repo.getFrontierGraph();
        if (report.advancedPatchIds.length > 0) {
          this.eventBus.emit("frontier_advanced", {
            frontier: report.newFrontier,
            settledFrontier: this.loop2Worker.settledFrontier,
            patchIds: report.advancedPatchIds,
            nodes: g.nodes.size,
          });
        }
        if (report.activeSuperpositions.length > 0) {
          for (const sp of report.activeSuperpositions) {
            const event = this.eventBus.emit("superposition_formed", {
              nodeId: sp.nodeId,
              variants: sp.variants.map((v) => v.patchId),
              frontier: report.newFrontier,
            });
            branchHistory.set(event.data, dashboardComparisons([sp], this.repo.getFrontierGraph(), this.repo.getPendingPatches())[0]);
          }
          await this.maybeAutoSynthesize(report.activeSuperpositions);
        }
        return {
          frontier: this.repo.frontierId,
          settledFrontier: this.loop2Worker.settledFrontier,
          advancedPatchIds: report.advancedPatchIds,
          stillPendingPatchIds: this.repo.getPendingPatches().map((p) => p.id),
          activeSuperpositions: formatSuperpositions(
            this.repo.getActiveSuperpositions(),
            this.repo.getFrontierGraph(),
          ),
          activeCausalConflicts: this.repo.getActiveCausalConflicts(),
          warmTypecheck: this.warmDaemon.typecheckLens(this.repo.getFrontierGraph()),
        };
      }

      case "ket_resolve_superposition": {
        const nodeId = String(args.nodeId);
        const moduleName = String(args.module);
        const unifiedCode = String(args.code);
        const rationale = String(args.rationale ?? "Unified superposition");
        const actorId = String(args.actorId ?? "synthesizer");

        this.keys.registerActor(actorId);
        const bound = bindTypeScriptEdit(this.repo.getFrontierGraph(), {
          module: moduleName,
          targetNodeId: nodeId,
          code: unifiedCode,
        });
        const editOp = bound.ops.find(
          (o) => o.kind === "MutateBody" || o.kind === "ChangeContract",
        );
        if (!editOp) {
          return {
            ok: false,
            errorCode: "BIND_FAILED",
            message: "Could not bind unified code to target node",
          };
        }

        const sp = this.repo
          .getActiveSuperpositions()
          .find((s) => s.nodeId === nodeId);
        if (!sp) {
          return {
            ok: false,
            errorCode: "NO_ACTIVE_SUPERPOSITION",
            message: `No active superposition on ${nodeId}`,
          };
        }

        const supersedes = sp.variants.map((v) => v.patchId);
        const combinedWitnesses = sp.variants.flatMap((v) => v.witnesses);
        this.patchCounter += 1;
        const synthPatch: CausalPatch = this.keys.signPatch(
          {
            id: `p_synth_${this.patchCounter}`,
            author: actorId,
            intent: `Synthesize (${supersedes.join(" ⊕ ")}) on ${nodeId}: ${rationale}`,
            goalId: typeof args.goalId === "string" ? args.goalId : undefined,
            baseFrontier: this.repo.frontierId,
            parents: supersedes,
            assumes: [],
            mutates: [
              {
                kind: "ResolveSuperposition",
                nodeId,
                unifiedContract:
                  editOp.kind === "ChangeContract"
                    ? editOp.newContract
                    : sp.base.contract,
                unifiedBody: editOp.newBody,
                unifiedEdges: editOp.newEdges,
                supersedes,
              },
            ],
            witnesses: combinedWitnesses,
          },
          { actorId, actorType: "synthesizer", delegatedBy: "system" },
        );

        const pendingAuthors = new Map(
          this.repo.getPendingPatches().map((p) => [p.id, p.author]),
        );
        this.repo.submit(synthPatch);
        let report;
        try {
          report = await this.repo.solveFrontier();
        } catch (err) {
          // Atomic rollback: never leave an orphaned synth patch behind on crash!
          this.repo.withdraw(synthPatch.id);
          throw err;
        }
        const resolved = report.advancedPatchIds.includes(synthPatch.id);
        let remainingSuperpositions = report.activeSuperpositions.length;
        if (!resolved) {
          // Roll back failed synthesis attempt AND restore active superposition cleanly so agent can retry!
          this.repo.withdraw(synthPatch.id);
          const restored = await this.repo.solveFrontier();
          remainingSuperpositions = restored.activeSuperpositions.length;
        } else {
          for (const advId of report.advancedPatchIds) {
            const author = pendingAuthors.get(advId);
            if (author) this.sessions.delete(author);
          }
          if (typeof args.goalId === "string") {
            this.ledger.record({
              kind: "superposition_synthesized",
              goalId: args.goalId,
              nodeId,
              variants: supersedes,
              resolutionPatchId: synthPatch.id,
              rationale,
            });
          }
          this.eventBus.emit("superposition_resolved", {
            nodeId,
            variants: supersedes,
            resolutionPatchId: synthPatch.id,
            frontier: report.newFrontier,
          });
        }
        const warmCheck = this.warmDaemon.typecheckLens(this.repo.getFrontierGraph());
        return {
          ok: resolved,
          resolutionPatchId: resolved ? synthPatch.id : null,
          resolvedNodeId: resolved ? nodeId : null,
          frontier: report.newFrontier,
          advancedPatchIds: report.advancedPatchIds,
          remainingSuperpositions,
          boundSymbols: bound.boundSymbols,
          warmTypecheckMs: warmCheck.timingsMs.typecheck,
          diagnostics: resolved
            ? null
            : {
                outcomes: report.components.map((c) => c.outcome),
                typeErrors: report.components.flatMap(
                  (c) => c.verification?.typeErrors ?? [],
                ),
                witnessResults: report.components.flatMap(
                  (c) => c.verification?.witnessResults ?? [],
                ),
                structuralConflicts: report.components.flatMap(
                  (c) => c.structuralConflicts,
                ),
                causalConflicts: report.components.flatMap(
                  (c) => c.causalConflicts,
                ),
              },
        };
      }

      case "ket_excise_actor": {
        const badActorId = String(args.badActorId);
        const seed = this.store.loadSeed();
        if (!seed) {
          return { ok: false, error: "No seed snapshot in PatchLogStore" };
        }
        const admitted = this.store.getAdmittedPatches();
        const result = exciseMaliciousActor(seed.graph, admitted, badActorId);
        this.store.append("patch_excised", {
          badActorId,
          malicious: result.malicious.map((p) => p.id),
          tainted: result.tainted.map((p) => p.id),
          clean: result.clean.map((p) => p.id),
        });

        // Rebuild live repo cleanly from F_clean!
        this.repo = new AgentForgeRepo(result.rebuiltCleanGraph, seed.witnesses, {
          defaultPolicy: this.defaultPolicy,
          actorPolicies: this.actorPolicies,
          keyRegistry: this.keys,
          store: this.store,
          sourceDir: this.sourceDir,
        });
        this.sessions.clear();
        const warm = this.warmDaemon.typecheckLens(this.repo.getFrontierGraph());

        return {
          ok: warm.ok,
          badActorId,
          maliciousPatchIds: result.malicious.map((p) => p.id),
          taintedPatchIds: result.tainted.map((p) => p.id),
          cleanPreservedPatchIds: result.clean.map((p) => p.id),
          warmTypecheck: warm,
        };
      }

      case "ket_story": {
        const goalId = String(args.goalId);
        return {
          goalId,
          story: this.ledger.projectGoalStory(goalId),
          rendered: this.ledger.renderSyntheticPR(goalId),
        };
      }

      case "ket_envs": {
        return { ok: true, ...this.envManager.getSnapshotForUI() };
      }

      case "ket_preview_create": {
        const slug = String(args.slug ?? "");
        const author = String(args.author ?? args.actorId ?? "agent");
        const baseEnv =
          args.baseEnv === "dev" || args.baseEnv === "staging" || args.baseEnv === "prod"
            ? args.baseEnv
            : "prod";
        if (!slug) {
          return { ok: false, errorCode: "INVALID_ARGS", message: "slug is required" };
        }
        let preview;
        if (Array.isArray(args.composeFrom) && args.composeFrom.length > 0) {
          preview = await this.envManager.composePreviews({
            slug,
            fromSlugs: args.composeFrom.map(String),
            author,
            baseEnv,
          });
        } else {
          const patchIds = Array.isArray(args.patchIds) ? args.patchIds.map(String) : [];
          preview = await this.envManager.createPreview({
            slug,
            patchIds,
            author,
            goalId: typeof args.goalId === "string" ? args.goalId : undefined,
            baseEnv,
            requireApproval: args.requireApproval !== false,
          });
        }
        this.eventBus.emit("preview_created", {
          slug: preview.slug,
          url: preview.url,
          baseEnv: preview.baseEnv,
          baseFrontier: preview.baseFrontierAtBuild,
          status: preview.status,
          patchIds: preview.patchIds,
          author,
        });
        this.persistEnvState();
        return { ok: true, preview };
      }

      case "ket_preview_approve": {
        const slug = String(args.slug ?? "");
        const approverId = String(args.approverId ?? args.actorId ?? "human-approver");
        const preview = this.envManager.approvePreview(slug, approverId);
        this.persistEnvState();
        return { ok: true, preview };
      }

      case "ket_promote": {
        const promotedBy = String(args.promotedBy ?? args.actorId ?? "human-operator");
        const toEnv = args.toEnv === "staging" ? "staging" : "prod";
        if (typeof args.previewSlug === "string" && args.previewSlug.length > 0) {
          const res = await this.envManager.promotePreview(
            args.previewSlug,
            toEnv,
            promotedBy,
            {
              requireApprovalForProd: args.requireApprovalForProd !== false,
            },
          );
          if (!res.ok) {
            return {
              ok: false,
              errorCode: "PROMOTION_BLOCKED",
              message: res.error ?? "Preview promotion blocked by gates",
              preview: res.preview,
            };
          }
          this.eventBus.emit("env_promoted", {
            source: `preview:${res.preview.slug}`,
            toEnv,
            frontier: res.target.frontierLabel,
            patchIds: res.preview.patchIds,
            promotedBy,
          });
          for (const rf of res.refreshedPreviews) {
            this.eventBus.emit("preview_refreshed", {
              slug: rf.slug,
              status: rf.status,
              baseFrontier: rf.baseFrontier,
            });
          }
          this.persistEnvState();
          return {
            ok: true,
            preview: res.preview,
            target: {
              name: res.target.name,
              url: res.target.url,
              frontierLabel: res.target.frontierLabel,
              patchIds: res.target.patchIds,
            },
            refreshedPreviews: res.refreshedPreviews,
          };
        }

        const fromEnv = args.fromEnv === "staging" ? "staging" : "dev";
        const res = await this.envManager.promoteEnvironment(fromEnv, toEnv, promotedBy);
        if (!res.ok) {
          return {
            ok: false,
            errorCode: "PROMOTION_BLOCKED",
            message: res.error ?? "Environment promotion failed",
          };
        }
        this.eventBus.emit("env_promoted", {
          source: fromEnv,
          toEnv,
          frontier: res.to.frontierLabel,
          patchIds: res.promotedPatchIds,
          promotedBy,
        });
        for (const rf of res.refreshedPreviews) {
          this.eventBus.emit("preview_refreshed", {
            slug: rf.slug,
            status: rf.status,
            baseFrontier: rf.baseFrontier,
          });
        }
        this.persistEnvState();
        return {
          ok: true,
          fromEnv,
          toEnv,
          frontier: res.to.frontierLabel,
          promotedPatchIds: res.promotedPatchIds,
          refreshedPreviews: res.refreshedPreviews,
        };
      }

      case "ket_hotfix_prod": {
        const actorId = String(args.actorId ?? "oncall-human");
        const delegatedBy = String(args.delegatedBy ?? "incident-response");
        const intent = String(args.intent ?? "prod hotfix");
        const moduleName = String(args.module);
        const code = String(args.code);
        const targetNodeId = this.resolveSymbolRef(
          typeof args.symbol === "string"
            ? args.symbol
            : typeof args.targetNodeId === "string"
              ? args.targetNodeId
              : undefined,
        );
        const rawWitnesses = Array.isArray(args.witnesses)
          ? (args.witnesses as Partial<Witness>[])
          : [];

        this.keys.registerActor(actorId);
        this.store.savePublicKeys(this.keys);
        const prodEnv = this.envManager.getEnvironment("prod");
        const prodGraph = prodEnv.graph.clone();
        const bound = bindTypeScriptEdit(prodGraph, {
          module: moduleName,
          code,
          targetNodeId,
        });
        this.patchCounter += 1;
        const patchId = `p_hotfix_${this.patchCounter}_${actorId}`;
        const prePatch: CausalPatch = {
          id: patchId,
          author: actorId,
          intent,
          goalId: typeof args.goalId === "string" ? args.goalId : "PROD-HOTFIX",
          baseFrontier: prodEnv.frontierLabel,
          parents: [],
          assumes: bound.assumes,
          mutates: bound.ops,
          witnesses: [],
        };

        const candGraph = applyPatchSet(prodGraph, [prePatch]).graph;
        const boundWitnesses: Witness[] = [];
        const witErrors: string[] = [];
        for (const rw of rawWitnesses) {
          if (typeof rw?.id !== "string" || typeof rw?.code !== "string") continue;
          const bw = bindTypeScriptWitness(candGraph, {
            id: rw.id,
            description: typeof rw.description === "string" ? rw.description : rw.id,
            code: rw.code,
            targetNodes: targetNodeId ? [targetNodeId] : [],
          });
          witErrors.push(...bw.typeErrors);
          boundWitnesses.push(bw.witness);
        }
        if (witErrors.length > 0) {
          return {
            ok: false,
            errorCode: "WITNESS_TYPE_ERROR",
            message: `Hotfix witness type errors: ${witErrors.join("; ")}`,
          };
        }

        const signedHotfix = this.keys.signPatch(
          { ...prePatch, witnesses: boundWitnesses },
          { actorId, actorType: "human", delegatedBy },
        );
        const auth = this.repo.checkAuthorization(signedHotfix);
        if (auth.kind !== "allowed") {
          return {
            ok: false,
            errorCode: "SECURITY_REJECTED",
            message: `Hotfix rejected by capability gate: ${auth.kind}`,
            decision: auth,
          };
        }

        const res = await this.envManager.hotfixProd(signedHotfix, actorId);
        if (!res.ok) {
          return {
            ok: false,
            errorCode: "HOTFIX_FAILED",
            message: res.error ?? "Hotfix failed",
          };
        }

        // Also submit & collapse onto the live dev Frontier if commuting cleanly
        this.repo.submit(signedHotfix);
        await this.repo.solveFrontier({ onlyComponentOf: signedHotfix.id });

        this.eventBus.emit("hotfix_landed", {
          patchId: signedHotfix.id,
          author: actorId,
          intent,
          prodFrontier: res.prod.frontierLabel,
          commutedInto: res.commutedInto,
          refreshedPreviews: res.refreshedPreviews,
        });
        this.persistEnvState();
        return {
          ok: true,
          patchId: signedHotfix.id,
          prodFrontier: res.prod.frontierLabel,
          stagingFrontier: res.staging.frontierLabel,
          devFrontier: res.dev.frontierLabel,
          commutedInto: res.commutedInto,
          refreshedPreviews: res.refreshedPreviews,
        };
      }

      case "ket_export": {
        const outDir = String(args.outDir);
        const files = exportGraphToDir(this.repo.getFrontierGraph(), outDir);
        return { ok: true, outDir, filesWritten: files.length, files };
      }

      default:
        throw new Error(`Unknown ket MCP tool: ${name}`);
    }
  }

  getToolDefinitions(): {
    name: string;
    description: string;
    inputSchema: Record<string, unknown>;
  }[] {
    const agentFiveVerbs = [
      {
        name: "ket_explore",
        description: "Explore symbols by module, search term, or callers using plain TypeScript signatures (zero @{nodeId}).",
        inputSchema: {
          type: "object",
          properties: {
            module: { type: "string" },
            search: { type: "string" },
            callersOf: { type: "string" },
          },
        },
      },
      {
        name: "ket_read",
        description: "Read a symbol (by `module::name` alias or opaque NodeID) as 100% normal code while tracking read assumptions.",
        inputSchema: {
          type: "object",
          properties: {
            actorId: { type: "string" },
            symbol: { type: "string" },
            nodeId: { type: "string" },
            refresh: { type: "boolean" },
          },
        },
      },
      {
        name: "ket_check",
        description: "Read-only speculative dry-run: bind plain TS code & witnesses, check capabilities, run strict tsc + sandboxed witnesses + baseline falsification check without mutating state.",
        inputSchema: {
          type: "object",
          properties: {
            actorId: { type: "string" },
            delegatedBy: { type: "string" },
            symbol: { type: "string" },
            module: { type: "string" },
            code: { type: "string" },
            targetNodeId: { type: "string" },
            checkFalsification: { type: "boolean" },
            witnesses: { type: "array", items: { type: "object" } },
          },
          required: ["actorId", "code"],
        },
      },
      {
        name: "ket_land",
        description: "Land plain TypeScript code + plain TypeScript witnesses (accepts `module::name` symbol alias or opaque NodeID) onto `dev` or emergency `prod`.",
        inputSchema: {
          type: "object",
          properties: {
            actorId: { type: "string" },
            symbol: { type: "string" },
            module: { type: "string" },
            code: { type: "string" },
            intent: { type: "string" },
            goalId: { type: "string" },
            target: { type: "string", enum: ["dev", "prod"] },
            solveMode: { type: "string", enum: ["queue", "component", "all"] },
            witnesses: { type: "array", items: { type: "object" } },
          },
          required: ["actorId", "code"],
        },
      },
      {
        name: "ket_resolve",
        description: "Collapse an active A ⊕ B superposition on a symbol (`module::name` or NodeID), verified against tsc + combined witnesses.",
        inputSchema: {
          type: "object",
          properties: {
            actorId: { type: "string" },
            symbol: { type: "string" },
            nodeId: { type: "string" },
            module: { type: "string" },
            code: { type: "string" },
            rationale: { type: "string" },
            goalId: { type: "string" },
          },
          required: ["code"],
        },
      },
    ];

    if (this.mcpProfile === "agent") {
      return agentFiveVerbs;
    }

    return [
      ...agentFiveVerbs,
      {
        name: "ket_status",
        description: "Get current Frontier status, active superpositions, causal conflicts, warm tsc diagnostics, and hash-chain log integrity.",
        inputSchema: { type: "object", properties: {} },
      },
      {
        name: "ket_list_nodes",
        description: "List addressable semantic nodes and their contracts/edges.",
        inputSchema: {
          type: "object",
          properties: { module: { type: "string" } },
        },
      },
      {
        name: "ket_read",
        description: "Read a node as 100% normal TypeScript while automatically recording read-set assumptions.",
        inputSchema: {
          type: "object",
          properties: {
            actorId: { type: "string" },
            nodeId: { type: "string" },
            refresh: { type: "boolean" },
          },
          required: ["nodeId"],
        },
      },
      {
        name: "ket_query",
        description: "Query graph structure (module_nodes, callers, implementors) and record a query assumption.",
        inputSchema: {
          type: "object",
          properties: {
            actorId: { type: "string" },
            kind: { type: "string", enum: ["module_nodes", "callers", "implementors"] },
            target: { type: "string" },
          },
          required: ["kind", "target"],
        },
      },
      {
        name: "ket_edit",
        description: "Submit 100% normal TypeScript code and plain TypeScript witnesses (zero @{nodeId}, zero imports). Bound via ts.TypeChecker, signed with ML-DSA-87, capability-checked, falsification-checked, and collapsed into the Frontier.",
        inputSchema: {
          type: "object",
          properties: {
            actorId: { type: "string" },
            delegatedBy: { type: "string" },
            intent: { type: "string" },
            goalId: { type: "string" },
            module: { type: "string" },
            code: { type: "string" },
            targetNodeId: { type: "string" },
            humanCoSigned: { type: "boolean" },
            solve: { type: "boolean" },
            solveMode: { type: "string", enum: ["queue", "component", "all"] },
            rejectVacuousWitnesses: { type: "boolean" },
            witnesses: {
              type: "array",
              items: {
                type: "object",
                properties: {
                  id: { type: "string" },
                  description: { type: "string" },
                  code: { type: "string" },
                },
                required: ["id", "code"],
              },
            },
          },
          required: ["actorId", "module", "code"],
        },
      },
      {
        name: "ket_check",
        description: "Read-only speculative dry-run: bind plain TS code & witnesses, check capabilities, run strict tsc + sandboxed witnesses + baseline falsification check without mutating state.",
        inputSchema: {
          type: "object",
          properties: {
            actorId: { type: "string" },
            delegatedBy: { type: "string" },
            module: { type: "string" },
            code: { type: "string" },
            targetNodeId: { type: "string" },
            checkFalsification: { type: "boolean" },
            witnesses: {
              type: "array",
              items: {
                type: "object",
                properties: {
                  id: { type: "string" },
                  description: { type: "string" },
                  code: { type: "string" },
                },
                required: ["id", "code"],
              },
            },
          },
          required: ["actorId", "module", "code"],
        },
      },
      {
        name: "ket_withdraw",
        description: "Withdraw an actor's own uncollapsed pending patch from the solver queue.",
        inputSchema: {
          type: "object",
          properties: {
            actorId: { type: "string" },
            patchId: { type: "string" },
          },
          required: ["actorId", "patchId"],
        },
      },
      {
        name: "ket_register_public_key",
        description: "Zero-trust onboarding: register ONLY an actor's ML-DSA-87 public key PEM (private key never leaves the client).",
        inputSchema: {
          type: "object",
          properties: {
            actorId: { type: "string" },
            publicKeyPem: { type: "string" },
            delegatedBy: { type: "string" },
          },
          required: ["actorId", "publicKeyPem"],
        },
      },
      {
        name: "ket_prepare_edit",
        description: "Zero-trust step 1: bind plain TS + witnesses into an unsigned CausalPatch and SHA-512 canonical payload for local client ML-DSA-87 signing.",
        inputSchema: {
          type: "object",
          properties: {
            actorId: { type: "string" },
            delegatedBy: { type: "string" },
            intent: { type: "string" },
            goalId: { type: "string" },
            module: { type: "string" },
            code: { type: "string" },
            targetNodeId: { type: "string" },
            humanCoSigned: { type: "boolean" },
            witnesses: { type: "array", items: { type: "object" } },
          },
          required: ["actorId", "module", "code"],
        },
      },
      {
        name: "ket_submit_signed_patch",
        description: "Zero-trust step 2 (and offline push): submit a client-signed ML-DSA-87 CausalPatch for public-key verification, capability checking, and Frontier solving.",
        inputSchema: {
          type: "object",
          properties: {
            patch: { type: "object" },
            solveMode: { type: "string", enum: ["queue", "component", "all"] },
          },
          required: ["patch"],
        },
      },
      {
        name: "ket_pull_snapshot",
        description: "Pull a full SemanticGraph Frontier snapshot + SHA-512 log tip for 100% offline local Lens authoring.",
        inputSchema: { type: "object", properties: {} },
      },
      {
        name: "ket_envs",
        description: "List release environments (dev, staging, prod) and all active Vercel-style Preview Environments.",
        inputSchema: { type: "object", properties: {} },
      },
      {
        name: "ket_preview_create",
        description: "Create an ephemeral Preview Environment Lens (F_prod + patches) or compose multiple previews together.",
        inputSchema: {
          type: "object",
          properties: {
            slug: { type: "string" },
            patchIds: { type: "array", items: { type: "string" } },
            composeFrom: { type: "array", items: { type: "string" } },
            author: { type: "string" },
            goalId: { type: "string" },
            baseEnv: { type: "string", enum: ["dev", "staging", "prod"] },
            requireApproval: { type: "boolean" },
          },
          required: ["slug"],
        },
      },
      {
        name: "ket_preview_approve",
        description: "Approve a Preview Environment's human release gate before promoting to prod.",
        inputSchema: {
          type: "object",
          properties: {
            slug: { type: "string" },
            approverId: { type: "string" },
          },
          required: ["slug"],
        },
      },
      {
        name: "ket_promote",
        description: "Promote a passing Preview Environment directly into staging/prod, or promote dev -> staging -> prod, auto-refreshing all remaining open previews.",
        inputSchema: {
          type: "object",
          properties: {
            previewSlug: { type: "string" },
            fromEnv: { type: "string", enum: ["dev", "staging"] },
            toEnv: { type: "string", enum: ["staging", "prod"] },
            promotedBy: { type: "string" },
          },
          required: ["toEnv"],
        },
      },
      {
        name: "ket_hotfix_prod",
        description: "Land an urgent hotfix directly on prod without shipping unpromoted staging work, commuting the same PatchID into staging & dev and refreshing open previews.",
        inputSchema: {
          type: "object",
          properties: {
            actorId: { type: "string" },
            module: { type: "string" },
            code: { type: "string" },
            targetNodeId: { type: "string" },
            intent: { type: "string" },
            witnesses: { type: "array", items: { type: "object" } },
          },
          required: ["actorId", "module", "code"],
        },
      },
      {
        name: "ket_solve",
        description: "Run the Continuous Frontier Solver across all queued pending patches.",
        inputSchema: { type: "object", properties: {} },
      },
      {
        name: "ket_resolve_superposition",
        description: "Synthesize a unified TypeScript implementation for an active A ⊕ B superposition, verified against tsc + combined witnesses.",
        inputSchema: {
          type: "object",
          properties: {
            actorId: { type: "string" },
            nodeId: { type: "string" },
            module: { type: "string" },
            code: { type: "string" },
            rationale: { type: "string" },
            goalId: { type: "string" },
          },
          required: ["nodeId", "module", "code"],
        },
      },
      {
        name: "ket_excise_actor",
        description: "Compute Malicious/Tainted/Clean taint cone for a compromised actor and algebraically rebuild a clean Frontier.",
        inputSchema: {
          type: "object",
          properties: { badActorId: { type: "string" } },
          required: ["badActorId"],
        },
      },
      {
        name: "ket_story",
        description: "Render a human-readable Synthetic PR narrative for a goalId.",
        inputSchema: {
          type: "object",
          properties: { goalId: { type: "string" } },
          required: ["goalId"],
        },
      },
      {
        name: "ket_export",
        description: "Project the Blessed Frontier back to ordinary TypeScript files on disk.",
        inputSchema: {
          type: "object",
          properties: { outDir: { type: "string" } },
          required: ["outDir"],
        },
      },
    ];
  }

  /** Run a standard JSON-RPC 2.0 MCP server over stdin/stdout! */
  serveStdio(): void {
    const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
    rl.on("line", async (line) => {
      if (!line.trim()) return;
      let req: JsonRpcRequest;
      try {
        req = JSON.parse(line) as JsonRpcRequest;
      } catch {
        return;
      }

      if (req.id === undefined) return; // notification

      try {
        if (req.method === "initialize") {
          this.sendRpc(req.id, {
            protocolVersion: "2024-11-05",
            capabilities: { tools: {} },
            serverInfo: { name: "ket-mcp-server", version: "0.1.0" },
          });
        } else if (req.method === "tools/list") {
          this.sendRpc(req.id, { tools: this.getToolDefinitions() });
        } else if (req.method === "tools/call") {
          const toolName = String(req.params?.name ?? "");
          const toolArgs = (req.params?.arguments ?? {}) as Record<string, unknown>;
          const result = await this.callTool(toolName, toolArgs);
          this.sendRpc(req.id, {
            isError: result.ok === false,
            content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
          });
        } else {
          this.sendRpcError(req.id, -32601, `Method not found: ${req.method}`);
        }
      } catch (err) {
        this.sendRpcError(
          req.id,
          -32000,
          err instanceof Error ? err.message : String(err),
        );
      }
    });
  }

  private sendRpc(id: string | number, result: unknown): void {
    process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id, result })}\n`);
  }

  private sendRpcError(id: string | number, code: number, message: string): void {
    process.stdout.write(
      `${JSON.stringify({ jsonrpc: "2.0", id, error: { code, message } })}\n`,
    );
  }

  dispose(): void {
    this.warmDaemon.dispose();
  }
}

export function renderNodePlain(
  server: KetWorkspaceServer,
  nodeId: NodeID,
): string {
  void server;
  void nodeId;
  void resolveTemplate;
  return "";
}
