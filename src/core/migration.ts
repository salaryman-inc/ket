import { execFile } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { generateFuzzInputsForNode } from "./fuzzer.ts";
import { hashBody, SemanticGraph } from "./graph.ts";
import { projectGraph } from "./projector.ts";
import type { NodeID } from "./types.ts";

const execFileAsync = promisify(execFile);

export type SupportedLanguage = "ts" | "py" | "go" | "rust";

export type CanonicalType =
  | { kind: "int" | "float" | "string" | "bool" | "null" }
  | { kind: "list"; elem: CanonicalType }
  | { kind: "record"; fields: Record<string, CanonicalType> };

export interface CanonicalContract {
  params: { name: string; type: CanonicalType }[];
  returns: CanonicalType;
}

/** Language-agnostic JSON input/output witness executable against ANY language adapter. */
export interface DataWitness {
  id: string;
  description: string;
  inputs: unknown[];
  expectedOutput: unknown;
}

export type MigrationStatus =
  | { kind: "unmigrated" }
  | { kind: "draft" }
  | { kind: "equivalent"; verifiedSourceHash: string }
  | { kind: "stale"; verifiedSourceHash: string; currentSourceHash: string }
  | { kind: "cutover" };

export interface BilingualNodeState {
  nodeId: NodeID;
  sourceLang: SupportedLanguage;
  targetLang: SupportedLanguage;
  sourceBodyHash: string;
  targetCode?: string;
  targetFnName?: string;
  status: MigrationStatus;
  dataWitnesses: DataWitness[];
}

export interface CrossLangMismatch {
  inputs: unknown[];
  sourceOutput: unknown;
  targetOutput: unknown;
  reason: string;
}

export interface CrossLangEquivalenceReport {
  nodeId: NodeID;
  sourceLang: SupportedLanguage;
  targetLang: SupportedLanguage;
  inputsTested: number;
  equivalent: boolean;
  mismatches: CrossLangMismatch[];
  crystallizedWitness?: DataWitness;
  newStatus: MigrationStatus;
}

/**
 * Computes the strict bottom-up (leaf-to-root) topological migration order
 * for a set of target nodes in a SemanticGraph.
 */
export function computeBottomUpMigrationOrder(
  graph: SemanticGraph,
  targetNodeIds: NodeID[],
): NodeID[] {
  const scope = new Set(targetNodeIds);
  const visited = new Set<NodeID>();
  const order: NodeID[] = [];

  const dfs = (id: NodeID) => {
    if (visited.has(id) || !scope.has(id)) return;
    visited.add(id);
    const node = graph.getNode(id);
    if (node) {
      for (const edge of node.edges) {
        if (scope.has(edge.to)) dfs(edge.to);
      }
    }
    order.push(id);
  };

  for (const id of [...targetNodeIds].sort()) {
    dfs(id);
  }
  return order;
}

async function runTypeScriptBatch(
  graph: SemanticGraph,
  nodeId: NodeID,
  inputsList: unknown[][],
): Promise<unknown[]> {
  const node = graph.getNode(nodeId);
  if (!node) throw new Error(`Missing TS node ${nodeId}`);

  const realmDir = mkdtempSync(join(tmpdir(), "ket-mig-ts-"));
  try {
    for (const mod of projectGraph(graph)) {
      writeFileSync(join(realmDir, mod.fileName), mod.code, "utf8");
    }
    const targetUrl = pathToFileURL(join(realmDir, `${node.module}.ts`)).href;
    const runnerPath = join(realmDir, "__mig_runner__.mjs");
    writeFileSync(
      runnerPath,
      `import * as mod from ${JSON.stringify(targetUrl)};
const fn = mod[${JSON.stringify(node.name)}];
const inputs = ${JSON.stringify(inputsList)};
const outputs = [];
for (const args of inputs) {
  outputs.push(await fn(...args));
}
process.stdout.write(JSON.stringify(outputs));
`,
      "utf8",
    );

    const { stdout } = await execFileAsync(
      process.execPath,
      ["--permission", `--allow-fs-read=${realmDir}`, runnerPath],
      { cwd: realmDir, env: {}, timeout: 5000, windowsHide: true },
    );
    return JSON.parse(stdout) as unknown[];
  } finally {
    rmSync(realmDir, { recursive: true, force: true });
  }
}

async function runPythonBatch(
  pythonCode: string,
  fnName: string,
  inputsList: unknown[][],
): Promise<unknown[]> {
  const realmDir = mkdtempSync(join(tmpdir(), "ket-mig-py-"));
  try {
    const modPath = join(realmDir, "target_mod.py");
    writeFileSync(modPath, pythonCode, "utf8");

    const runnerPath = join(realmDir, "__py_runner__.py");
    writeFileSync(
      runnerPath,
      `import json, sys
sys.path.insert(0, ${JSON.stringify(realmDir)})
import target_mod
fn = getattr(target_mod, ${JSON.stringify(fnName)})
inputs = json.loads(${JSON.stringify(JSON.stringify(inputsList))})
outputs = [fn(*args) for args in inputs]
sys.stdout.write(json.dumps(outputs))
`,
      "utf8",
    );

    const { stdout } = await execFileAsync("python", ["-I", runnerPath], {
      cwd: realmDir,
      env: { SYSTEMROOT: process.env.SYSTEMROOT ?? "C:\\Windows" },
      timeout: 5000,
      windowsHide: true,
    });
    return JSON.parse(stdout) as unknown[];
  } finally {
    rmSync(realmDir, { recursive: true, force: true });
  }
}

/**
 * Bilingual Cross-Language Migration Engine (1:1 mirror of Lean 4 `KetSpec.Migration`!):
 * - Holds `TS ⊕ Python` bilingual variants on the exact same `NodeID`
 * - Proves behavioral equivalence via real cross-language differential fuzzing
 * - Crystallizes language-agnostic JSON `DataWitness`es on any mismatch
 * - Detects moving-target source edits immediately (`equivalent` → `stale`)
 * - Enforces strict bottom-up leaf-to-root cutover safety!
 */
export class BilingualMigrationTracker {
  private sourceGraph: SemanticGraph;
  private readonly nodes = new Map<NodeID, BilingualNodeState>();
  readonly targetLang: SupportedLanguage;

  constructor(
    sourceGraph: SemanticGraph,
    nodeIds: NodeID[],
    targetLang: SupportedLanguage = "py",
  ) {
    this.sourceGraph = sourceGraph.clone();
    this.targetLang = targetLang;
    for (const id of nodeIds) {
      const node = sourceGraph.getNode(id);
      if (!node) throw new Error(`Cannot track missing node ${id}`);
      this.nodes.set(id, {
        nodeId: id,
        sourceLang: "ts",
        targetLang,
        sourceBodyHash: hashBody(node.body),
        status: { kind: "unmigrated" },
        dataWitnesses: [],
      });
    }
  }

  getBottomUpSchedule(): NodeID[] {
    return computeBottomUpMigrationOrder(this.sourceGraph, [...this.nodes.keys()]);
  }

  getState(nodeId: NodeID): BilingualNodeState | undefined {
    return this.nodes.get(nodeId);
  }

  attachTargetTwin(
    nodeId: NodeID,
    targetCode: string,
    targetFnName?: string,
  ): BilingualNodeState {
    const st = this.nodes.get(nodeId);
    if (!st) throw new Error(`Node ${nodeId} not in migration scope`);
    const srcNode = this.sourceGraph.getNode(nodeId)!;
    st.targetCode = targetCode;
    st.targetFnName = targetFnName ?? srcNode.name;
    st.status = { kind: "draft" };
    return st;
  }

  /**
   * Moving-target synchronization (mirrors Lean 4 Theorem 19 `source_mutation_invalidates_equivalence`):
   * Whenever the legacy TypeScript Frontier advances, any migrated twin whose source `bodyHash`
   * changed is immediately invalidated to `stale`!
   */
  syncSourceGraph(updatedGraph: SemanticGraph): {
    invalidatedNodeIds: NodeID[];
  } {
    this.sourceGraph = updatedGraph.clone();
    const invalidatedNodeIds: NodeID[] = [];

    for (const st of this.nodes.values()) {
      const cur = updatedGraph.getNode(st.nodeId);
      if (!cur) continue;
      const newHash = hashBody(cur.body);
      if (newHash !== st.sourceBodyHash) {
        if (st.status.kind === "equivalent") {
          st.status = {
            kind: "stale",
            verifiedSourceHash: st.status.verifiedSourceHash,
            currentSourceHash: newHash,
          };
          invalidatedNodeIds.push(st.nodeId);
        } else if (st.status.kind === "stale") {
          st.status = {
            kind: "stale",
            verifiedSourceHash: st.status.verifiedSourceHash,
            currentSourceHash: newHash,
          };
        }
        st.sourceBodyHash = newHash;
      }
    }

    return { invalidatedNodeIds };
  }

  /**
   * Real Cross-Language Differential Fuzzing (Node 24 TS vs. Python 3.14):
   * Auto-generates typed inputs from the TS signature, runs ALL previously crystallized
   * `DataWitness`es + fuzzed inputs against BOTH languages, and mirrors Lean 4 Theorem 21!
   */
  async verifyCrossLanguageEquivalence(
    nodeId: NodeID,
    options?: { maxFuzzCases?: number; extraInputs?: unknown[][] },
  ): Promise<CrossLangEquivalenceReport> {
    const st = this.nodes.get(nodeId);
    if (!st || !st.targetCode || !st.targetFnName) {
      throw new Error(`No target twin attached for ${nodeId}`);
    }
    if (st.targetLang !== "py") {
      throw new Error(`Target runner currently wired for Python ("py"), got "${st.targetLang}"`);
    }

    const fuzzed = generateFuzzInputsForNode(this.sourceGraph, nodeId, {
      maxCases: options?.maxFuzzCases ?? 10,
      seed: 42,
    });
    const witnessInputs = st.dataWitnesses.map((w) => w.inputs);
    const allInputs = [...witnessInputs, ...(options?.extraInputs ?? []), ...fuzzed];

    const tsOutputs = await runTypeScriptBatch(this.sourceGraph, nodeId, allInputs);
    const pyOutputs = await runPythonBatch(st.targetCode, st.targetFnName, allInputs);

    const mismatches: CrossLangMismatch[] = [];
    for (let i = 0; i < allInputs.length; i++) {
      const a = tsOutputs[i];
      const b = pyOutputs[i];
      if (JSON.stringify(a) !== JSON.stringify(b)) {
        mismatches.push({
          inputs: allInputs[i]!,
          sourceOutput: a,
          targetOutput: b,
          reason: `Cross-language drift on ${nodeId}(${JSON.stringify(allInputs[i])}): ts=${JSON.stringify(a)} vs py=${JSON.stringify(b)}`,
        });
      }
    }

    let crystallizedWitness: DataWitness | undefined;
    if (mismatches.length > 0) {
      st.status = { kind: "draft" };
      const first = mismatches[0]!;
      crystallizedWitness = {
        id: `dw_${nodeId}_${st.dataWitnesses.length + 1}`,
        description: `Cross-language equivalence witness: ${nodeId}(${JSON.stringify(first.inputs)}) === ${JSON.stringify(first.sourceOutput)}`,
        inputs: first.inputs,
        expectedOutput: first.sourceOutput,
      };
      if (
        !st.dataWitnesses.some(
          (w) => JSON.stringify(w.inputs) === JSON.stringify(first.inputs),
        )
      ) {
        st.dataWitnesses.push(crystallizedWitness);
      }
    } else {
      st.status = { kind: "equivalent", verifiedSourceHash: st.sourceBodyHash };
    }

    return {
      nodeId,
      sourceLang: st.sourceLang,
      targetLang: st.targetLang,
      inputsTested: allInputs.length,
      equivalent: mismatches.length === 0,
      mismatches,
      crystallizedWitness,
      newStatus: st.status,
    };
  }

  /**
   * Bottom-up cutover gate (mirrors Lean 4 Theorems 18 & 20):
   * Rejects cutover if node is not freshly `equivalent` to `sourceBodyHash` OR if any
   * in-scope dependency has not yet cut over!
   */
  cutover(nodeId: NodeID): { ok: boolean; reason?: string; status: MigrationStatus } {
    const st = this.nodes.get(nodeId);
    if (!st) throw new Error(`Unknown migration node ${nodeId}`);

    const srcNode = this.sourceGraph.getNode(nodeId);
    const unmigratedDeps = (srcNode?.edges ?? [])
      .map((e) => e.to)
      .filter((depId) => {
        const depState = this.nodes.get(depId);
        return depState !== undefined && depState.status.kind !== "cutover";
      });

    if (unmigratedDeps.length > 0) {
      return {
        ok: false,
        reason: `Bottom-up cutover blocked: dependencies [${unmigratedDeps.join(", ")}] have not cut over yet`,
        status: st.status,
      };
    }

    if (
      st.status.kind !== "equivalent" ||
      st.status.verifiedSourceHash !== st.sourceBodyHash
    ) {
      return {
        ok: false,
        reason: `Cutover blocked: node status is "${st.status.kind}" (requires fresh equivalence to ${st.sourceBodyHash})`,
        status: st.status,
      };
    }

    st.status = { kind: "cutover" };
    return { ok: true, status: st.status };
  }
}
