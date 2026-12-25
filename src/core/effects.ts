import { execFile } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { SemanticGraph } from "./graph.ts";
import { projectGraph } from "./projector.ts";
import type { EdgeKind, NodeID } from "./types.ts";

const execFileAsync = promisify(execFile);

const EFFECT_EDGE_KINDS = new Set<EdgeKind>([
  "effect_db",
  "effect_net",
  "effect_clock",
  "effect_state",
]);

export interface PurityAnalysis {
  nodeId: NodeID;
  isPure: boolean;
  effects: { viaNodeId: NodeID; effectKind: EdgeKind; target: NodeID }[];
}

/**
 * Gap #3 Prototype (Part A): Transitive Purity & Effect Subgraph Analysis.
 * Pure subgraphs (zero `effect_*` edges) qualify automatically for fast Loop-2 fuzzing.
 */
export function analyzePurity(
  graph: SemanticGraph,
  rootNodeId: NodeID,
): PurityAnalysis {
  const visited = new Set<NodeID>();
  const stack: NodeID[] = [rootNodeId];
  const effects: PurityAnalysis["effects"] = [];

  while (stack.length > 0) {
    const curId = stack.pop()!;
    if (visited.has(curId)) continue;
    visited.add(curId);
    const node = graph.getNode(curId);
    if (!node) continue;

    for (const edge of node.edges) {
      if (EFFECT_EDGE_KINDS.has(edge.kind)) {
        effects.push({
          viaNodeId: curId,
          effectKind: edge.kind,
          target: edge.to,
        });
      } else {
        stack.push(edge.to);
      }
    }
  }

  return {
    nodeId: rootNodeId,
    isPure: effects.length === 0,
    effects,
  };
}

export interface EffectRecord {
  channel: string;
  payload: unknown;
}

export interface DifferentialMismatch {
  input: unknown[];
  baseOutput: unknown;
  candidateOutput: unknown;
  baseEffects: EffectRecord[];
  candidateEffects: EffectRecord[];
  reason: string;
}

export interface DifferentialProbeReport {
  nodeId: NodeID;
  totalInputs: number;
  equivalent: boolean;
  mismatches: DifferentialMismatch[];
}

/**
 * Gap #3 Prototype (Part B): Hermetic Differential Execution with Effect Cassette.
 *
 * Projects `baseGraph` and `candidateGraph` into completely separate isolated module realms,
 * invokes `nodeId` on every input with a deterministic Effect Cassette (`__AGENTFORGE_EFFECTS__`
 * stub hook for seeded clock & outbound call capture), and diffs BOTH return values AND
 * outbound side-effect traces!
 */
export async function runDifferentialProbe(
  baseGraph: SemanticGraph,
  candidateGraph: SemanticGraph,
  options: {
    nodeId: NodeID;
    inputs: unknown[][];
    seededNowMs?: number;
  },
): Promise<DifferentialProbeReport> {
  const baseNode = baseGraph.getNode(options.nodeId);
  const candNode = candidateGraph.getNode(options.nodeId);
  if (!baseNode || !candNode) {
    throw new Error(`Node ${options.nodeId} missing in base or candidate graph`);
  }

  const runInRealm = async (
    graph: SemanticGraph,
    targetName: string,
    targetModule: string,
    args: unknown[],
  ): Promise<{ output: unknown; effects: EffectRecord[] }> => {
    const realmDir = mkdtempSync(join(tmpdir(), "agentforge-diff-realm-"));
    const effects: EffectRecord[] = [];
    const globalRef = globalThis as Record<string, unknown>;
    const prevCassette = globalRef.__AGENTFORGE_CASSETTE__;

    // Deterministic Effect Cassette injected into this isolated realm
    globalRef.__AGENTFORGE_CASSETTE__ = {
      now: () => options.seededNowMs ?? 1_766_620_800_000,
      emit: (channel: string, payload: unknown) => {
        effects.push({ channel, payload });
      },
    };

    try {
      const projected = projectGraph(graph);
      for (const mod of projected) {
        writeFileSync(join(realmDir, mod.fileName), mod.code, "utf8");
      }
      const targetPath = join(realmDir, `${targetModule}.ts`);
      const mod = (await import(pathToFileURL(targetPath).href)) as Record<
        string,
        unknown
      >;
      const fn = mod[targetName];
      if (typeof fn !== "function") {
        throw new Error(`Projected symbol ${targetName} is not callable`);
      }
      const output = await fn(...args);
      return { output, effects };
    } finally {
      if (prevCassette === undefined) {
        delete globalRef.__AGENTFORGE_CASSETTE__;
      } else {
        globalRef.__AGENTFORGE_CASSETTE__ = prevCassette;
      }
      rmSync(realmDir, { recursive: true, force: true });
    }
  };

  const mismatches: DifferentialMismatch[] = [];

  for (const input of options.inputs) {
    const baseRun = await runInRealm(baseGraph, baseNode.name, baseNode.module, input);
    const candRun = await runInRealm(
      candidateGraph,
      candNode.name,
      candNode.module,
      input,
    );

    const outSame =
      JSON.stringify(baseRun.output) === JSON.stringify(candRun.output);
    const effectsSame =
      JSON.stringify(baseRun.effects) === JSON.stringify(candRun.effects);

    if (!outSame || !effectsSame) {
      const reasons: string[] = [];
      if (!outSame) {
        reasons.push(
          `output drifted (${JSON.stringify(baseRun.output)} → ${JSON.stringify(candRun.output)})`,
        );
      }
      if (!effectsSame) {
        reasons.push(
          `outbound effect trace drifted (${baseRun.effects.length} calls → ${candRun.effects.length} calls)`,
        );
      }
      mismatches.push({
        input,
        baseOutput: baseRun.output,
        candidateOutput: candRun.output,
        baseEffects: baseRun.effects,
        candidateEffects: candRun.effects,
        reason: reasons.join("; "),
      });
    }
  }

  return {
    nodeId: options.nodeId,
    totalInputs: options.inputs.length,
    equivalent: mismatches.length === 0,
    mismatches,
  };
}

/**
 * Zero-Instrumentation Automatic Effect Interception Probe:
 * Runs unmodified user code inside a `--permission` sandboxed Node 24 child process
 * while automatically intercepting `globalThis.fetch`, `Date.now`, and `Math.random`
 * at process startup—catching hidden duplicate HTTP calls or clock drift with ZERO
 * manual cassette calls in business code!
 */
export async function runZeroInstrumentationEffectProbe(
  baseGraph: SemanticGraph,
  candidateGraph: SemanticGraph,
  options: {
    nodeId: NodeID;
    inputs: unknown[][];
    seededNowMs?: number;
    fetchStubJson?: unknown;
  },
): Promise<DifferentialProbeReport> {
  const baseNode = baseGraph.getNode(options.nodeId);
  const candNode = candidateGraph.getNode(options.nodeId);
  if (!baseNode || !candNode) {
    throw new Error(`Node ${options.nodeId} missing in base or candidate graph`);
  }

  const runIntercepted = async (
    graph: SemanticGraph,
    targetName: string,
    targetModule: string,
    args: unknown[],
  ): Promise<{ output: unknown; effects: EffectRecord[] }> => {
    const realmDir = mkdtempSync(join(tmpdir(), "ket-auto-intercept-"));
    try {
      for (const mod of projectGraph(graph)) {
        writeFileSync(join(realmDir, mod.fileName), mod.code, "utf8");
      }
      const targetUrl = pathToFileURL(join(realmDir, `${targetModule}.ts`)).href;
      const runnerPath = join(realmDir, "__intercept_runner__.mjs");
      const seededNow = options.seededNowMs ?? 1_766_620_800_000;
      const stubResp = options.fetchStubJson ?? { ok: true, id: "stub_resp_1" };

      writeFileSync(
        runnerPath,
        `const effects = [];
let rngState = 42;
Date.now = () => {
  effects.push({ channel: "clock.now", payload: ${seededNow} });
  return ${seededNow};
};
Math.random = () => {
  rngState = (rngState * 1664525 + 1013904223) >>> 0;
  const val = rngState / 0x100000000;
  effects.push({ channel: "rng.random", payload: val });
  return val;
};
globalThis.fetch = async (url, init) => {
  effects.push({
    channel: "net.fetch",
    payload: {
      url: String(url),
      method: (init && init.method) || "GET",
      body: init && init.body ? String(init.body) : null,
    },
  });
  const bodyObj = ${JSON.stringify(stubResp)};
  return {
    ok: true,
    status: 200,
    json: async () => bodyObj,
    text: async () => JSON.stringify(bodyObj),
  };
};

const mod = await import(${JSON.stringify(targetUrl)});
const fn = mod[${JSON.stringify(targetName)}];
const output = await fn(...${JSON.stringify(args)});
process.stdout.write(JSON.stringify({ output, effects }));
`,
        "utf8",
      );

      const { stdout } = await execFileAsync(
        process.execPath,
        ["--permission", `--allow-fs-read=${realmDir}`, runnerPath],
        { cwd: realmDir, env: {}, timeout: 5000, windowsHide: true },
      );
      return JSON.parse(stdout) as { output: unknown; effects: EffectRecord[] };
    } finally {
      rmSync(realmDir, { recursive: true, force: true });
    }
  };

  const mismatches: DifferentialMismatch[] = [];
  for (const input of options.inputs) {
    const baseRun = await runIntercepted(baseGraph, baseNode.name, baseNode.module, input);
    const candRun = await runIntercepted(candidateGraph, candNode.name, candNode.module, input);

    const outSame = JSON.stringify(baseRun.output) === JSON.stringify(candRun.output);
    const effectsSame = JSON.stringify(baseRun.effects) === JSON.stringify(candRun.effects);

    if (!outSame || !effectsSame) {
      const reasons: string[] = [];
      if (!outSame) {
        reasons.push(
          `output drifted (${JSON.stringify(baseRun.output)} → ${JSON.stringify(candRun.output)})`,
        );
      }
      if (!effectsSame) {
        reasons.push(
          `intercepted runtime effects drifted (${baseRun.effects.length} calls → ${candRun.effects.length} calls)`,
        );
      }
      mismatches.push({
        input,
        baseOutput: baseRun.output,
        candidateOutput: candRun.output,
        baseEffects: baseRun.effects,
        candidateEffects: candRun.effects,
        reason: reasons.join("; "),
      });
    }
  }

  return {
    nodeId: options.nodeId,
    totalInputs: options.inputs.length,
    equivalent: mismatches.length === 0,
    mismatches,
  };
}
