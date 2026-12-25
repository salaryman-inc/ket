import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, it } from "node:test";
import { applyPatchSet, classifyOpPair } from "../core/algebra.ts";
import { LensSession } from "../core/assumptions.ts";
import { bindTypeScriptEdit } from "../core/binder.ts";
import { analyzePurity, runDifferentialProbe } from "../core/effects.ts";
import { FinalityController } from "../core/finality.ts";
import { NarrativeLedger } from "../core/narrative.ts";
import {
  assignAtomicMigrationSequences,
  createAutoSequencedMigrationNode,
} from "../core/polyglot.ts";
import { projectGraph } from "../core/projector.ts";
import {
  authorizePatch,
  exciseMaliciousActor,
  KeyRegistry,
} from "../core/security.ts";
import { PatchLogStore } from "../core/store.ts";
import { verifyLens } from "../core/verifier.ts";
import { WarmTypecheckDaemon } from "../core/warm-verifier.ts";
import { ingestTypeScriptRepo } from "../core/ingestor.ts";
import { runScenario12 } from "../demos/scenario-12-subgraphs-and-http-daemon.ts";
import { BilingualMigrationTracker } from "../core/migration.ts";
import { run500TraceLeanDifferentialFuzz } from "../demos/scenario-10-autofuzz-and-lean-fuzz.ts";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { KetZeroTrustClient } from "../core/client.ts";
import { exportFrontierToGit, ingestHumanGitCommitToFrontier } from "../core/git-bridge.ts";
import {
  initKetWorkspace,
  landHumanLens,
  openHumanLens,
  syncHumanLens,
} from "../core/human-workspace.ts";
import {
  bindPythonEdit,
  ingestPythonRepo,
  projectPythonGraph,
  verifyPythonLens,
} from "../core/python-frontend.ts";
import { exportGraphToDir } from "../core/ingestor.ts";
import { runBenchmarkVsGit } from "../demos/benchmark-vs-git.ts";
import {
  createDefaultLanguageRegistry,
  verifyExternalPluginDigest,
} from "../languages/index.ts";
import { KetHttpDaemon } from "../mcp/ket-http-server.ts";
import { KetWorkspaceServer } from "../mcp/ket-server.ts";
import { AgentForgeRepo } from "../core/solver.ts";
import type { CausalPatch } from "../core/types.ts";
import { createPaymentsSeed } from "../fixtures/payments-graph.ts";

describe("AgentForge Patch Algebra & Frontier Solver", () => {
  it("commutes RenameSymbol and MutateBody independently of patch order", () => {
    const { graph } = createPaymentsSeed();

    const pRename: CausalPatch = {
      id: "p_rename",
      author: "a",
      intent: "rename",
      baseFrontier: "F0",
      parents: [],
      assumes: [],
      mutates: [
        { kind: "RenameSymbol", nodeId: "fn_calculateFee", newName: "computeFee" },
      ],
      witnesses: [],
    };

    const pMutate: CausalPatch = {
      id: "p_mutate",
      author: "b",
      intent: "mutate body",
      baseFrontier: "F0",
      parents: [],
      assumes: [],
      mutates: [
        {
          kind: "MutateBody",
          nodeId: "fn_calculateFee",
          newBody: `export function @{self}(amount: @{ty_cents}): @{ty_cents} { return Math.floor(amount * 0.03) + 25; }`,
          newEdges: [{ to: "ty_cents", kind: "uses_type" }],
        },
      ],
      witnesses: [],
    };

    assert.equal(classifyOpPair(pRename.mutates[0]!, pMutate.mutates[0]!), "commutes");

    const rAB = applyPatchSet(graph, [pRename, pMutate]);
    const rBA = applyPatchSet(graph, [pMutate, pRename]);

    assert.equal(rAB.superpositions.length, 0);
    assert.equal(rBA.superpositions.length, 0);
    assert.equal(rAB.graph.getNode("fn_calculateFee")?.name, "computeFee");
    assert.equal(rBA.graph.getNode("fn_calculateFee")?.name, "computeFee");
    assert.equal(
      rAB.graph.getNode("fn_calculateFee")?.body,
      rBA.graph.getNode("fn_calculateFee")?.body,
    );
  });

  it("derives imports purely from graph edges after MoveNode + RenameSymbol", () => {
    const { graph } = createPaymentsSeed();
    const res = applyPatchSet(graph, [
      {
        id: "p_move_rename",
        author: "a",
        intent: "move and rename",
        baseFrontier: "F0",
        parents: [],
        assumes: [],
        mutates: [
          { kind: "MoveNode", nodeId: "fn_calculateFee", targetModule: "fees" },
          { kind: "RenameSymbol", nodeId: "fn_calculateFee", newName: "computeFee" },
        ],
        witnesses: [],
      },
    ]);

    const projected = projectGraph(res.graph);
    const payments = projected.find((m) => m.moduleName === "payments")!;
    assert.ok(
      payments.generatedImports.includes('import { computeFee } from "./fees.ts";'),
      `Expected auto-derived import, got: ${payments.generatedImports.join("; ")}`,
    );
    assert.ok(payments.code.includes("computeFee(amount)"));
  });

  it("creates typed Superposition on concurrent same-node edits and enforces combined witnesses", async () => {
    const { graph, witnesses } = createPaymentsSeed();
    const repo = new AgentForgeRepo(graph, witnesses);

    repo.submitBatch([
      {
        id: "p1",
        author: "a1",
        intent: "variant 1",
        baseFrontier: "F0",
        parents: [],
        assumes: [],
        mutates: [
          {
            kind: "MutateBody",
            nodeId: "fn_formatAuditEntry",
            newBody: `export function @{self}(action: string, ref: string): string { return \`[\${action.toUpperCase()}] \${ref}\`; }`,
            newEdges: [],
          },
        ],
        witnesses: [
          {
            id: "w_upper",
            description: "action is uppercased",
            targetNodes: ["fn_formatAuditEntry"],
            code: `if (!@{fn_formatAuditEntry}("pay", "r1").startsWith("[PAY]")) throw new Error("not upper");`,
          },
        ],
      },
      {
        id: "p2",
        author: "a2",
        intent: "variant 2",
        baseFrontier: "F0",
        parents: [],
        assumes: [],
        mutates: [
          {
            kind: "MutateBody",
            nodeId: "fn_formatAuditEntry",
            newBody: `export function @{self}(action: string, ref: string): string { return \`[\${action}] ref=\${ref}\`; }`,
            newEdges: [],
          },
        ],
        witnesses: [
          {
            id: "w_ref_prefix",
            description: "ref is prefixed with ref=",
            targetNodes: ["fn_formatAuditEntry"],
            code: `if (!@{fn_formatAuditEntry}("pay", "r1").includes("ref=r1")) throw new Error("missing ref=");`,
          },
        ],
      },
    ]);

    const r1 = await repo.solveFrontier();
    assert.equal(r1.activeSuperpositions.length, 1);
    assert.equal(r1.activeSuperpositions[0]!.nodeId, "fn_formatAuditEntry");

    const unified = await repo.synthesizeSuperposition(
      "fn_formatAuditEntry",
      (sp) => ({
        contract: sp.base.contract,
        body: `export function @{self}(action: string, ref: string): string { return \`[\${action.toUpperCase()}] ref=\${ref}\`; }`,
        edges: [],
        rationale: "Apply both uppercase action and ref= prefix",
      }),
    );

    assert.equal(unified.solveReport.activeSuperpositions.length, 0);
    assert.equal(unified.solveReport.stillPendingPatchIds.length, 0);
    assert.equal(repo.frontierId, "F1");
  });

  it("detects causal assumption conflicts across disjoint nodes without blocking unrelated patches", async () => {
    const { graph, witnesses } = createPaymentsSeed();
    const repo = new AgentForgeRepo(graph, witnesses);

    repo.submitBatch([
      {
        id: "p_change_tag",
        author: "a1",
        intent: "change tag on formatAuditEntry",
        baseFrontier: "F0",
        parents: [],
        assumes: [],
        mutates: [
          {
            kind: "ChangeContract",
            nodeId: "fn_formatAuditEntry",
            newContract: {
              signature: "function @{self}(action: string, ref: string): string",
              behaviorTags: ["json_format"],
            },
            newBody: `export function @{self}(action: string, ref: string): string { return JSON.stringify({ action, ref }); }`,
            newEdges: [],
          },
        ],
        witnesses: [],
      },
      {
        id: "p_assumes_pure",
        author: "a2",
        intent: "depends on old tag on formatAuditEntry",
        baseFrontier: "F0",
        parents: [],
        assumes: [graph.assumeBehaviorTag("fn_formatAuditEntry", "pure")],
        mutates: [
          {
            kind: "AddNode",
            node: {
              id: "fn_parseAudit",
              module: "audit",
              kind: "function",
              name: "parseAudit",
              exported: true,
              contract: { signature: "function @{self}(s: string): string", behaviorTags: [] },
              body: `export function @{self}(s: string): string { return s; }`,
              edges: [],
            },
          },
        ],
        witnesses: [],
      },
    ]);

    const r1 = await repo.solveFrontier();
    assert.deepEqual(r1.advancedPatchIds, ["p_change_tag"]);
    assert.deepEqual(r1.stillPendingPatchIds, ["p_assumes_pure"]);
    assert.equal(r1.activeCausalConflicts.length, 1);
  });

  it("binds plain TypeScript via real ts.TypeChecker without @{nodeId} syntax (Gap #1 & #2)", () => {
    const { graph } = createPaymentsSeed();
    const res = bindTypeScriptEdit(graph, {
      module: "pricing",
      code: `export function doubleFee(amount: Cents): Cents { return calculateFee(amount) * 2; }`,
    });

    assert.equal(res.ops.length, 1);
    assert.equal(res.ops[0]!.kind, "AddNode");
    const added = res.ops[0]!.kind === "AddNode" ? res.ops[0]!.node : null;
    assert.ok(added?.body.includes("@{fn_calculateFee}(amount)"));
    assert.ok(added?.body.includes("@{ty_cents}"));
    assert.ok(res.assumes.some((a) => a.kind === "contract" && a.nodeId === "fn_calculateFee"));

    const session = new LensSession("F0", graph, "tester");
    session.readNode("fn_calculateFee");
    session.createPatchFromCode({
      id: "p_read_check",
      intent: "uses fee",
      module: "pricing",
      code: `export function x(a: Cents): Cents { return calculateFee(a); }`,
    });
    const mutated = graph.clone();
    mutated.getNode("fn_calculateFee")!.body =
      "export function @{self}(amount: @{ty_cents}): @{ty_cents} { return Math.round(amount * 0.029) + 30; }";
    const drifts = session.detectSoftBodyDrift(mutated);
    assert.equal(drifts.length, 1);
    assert.equal(drifts[0]!.nodeId, "fn_calculateFee");
  });

  it("sequences concurrent DB migrations atomically and detects differential drift (Gap #3 & #4)", async () => {
    const { graph } = createPaymentsSeed();
    assert.equal(analyzePurity(graph, "fn_calculateFee").isPure, true);

    const cand = graph.clone();
    cand.getNode("fn_calculateFee")!.body =
      "export function @{self}(amount: @{ty_cents}): @{ty_cents} { return Math.round(amount * 0.029) + 30; }";
    const diff = await runDifferentialProbe(graph, cand, {
      nodeId: "fn_calculateFee",
      inputs: [[100], [1000]],
    });
    assert.equal(diff.equivalent, false);
    assert.equal(diff.mismatches.length, 1);
    assert.deepEqual(diff.mismatches[0]!.input, [100]);

    const { assignments } = assignAtomicMigrationSequences(graph, [
      {
        id: "m1",
        author: "a",
        intent: "m1",
        baseFrontier: "F0",
        parents: [],
        assumes: [],
        mutates: [{ kind: "AddNode", node: createAutoSequencedMigrationNode("one", "SELECT 1;") }],
        witnesses: [],
      },
      {
        id: "m2",
        author: "b",
        intent: "m2",
        baseFrontier: "F0",
        parents: [],
        assumes: [],
        mutates: [{ kind: "AddNode", node: createAutoSequencedMigrationNode("two", "SELECT 2;") }],
        witnesses: [],
      },
    ]);
    assert.equal(assignments[0]!.assignedFileName, "0001_one.sql");
    assert.equal(assignments[1]!.assignedFileName, "0002_two.sql");
    assert.equal(assignments[1]!.orderedAfter, "db:mig:one");
  });

  it("excises bad tentative patches via Loop-2 probes with Decoherence & Narrative (Gap #5 & #6)", async () => {
    const { graph, witnesses } = createPaymentsSeed();
    const fc = new FinalityController(graph, witnesses);

    await fc.collapseToTentative([
      {
        id: "p_bad_round",
        author: "agent-a",
        intent: "bad round",
        goalId: "G1",
        baseFrontier: fc.settledId,
        parents: [],
        assumes: [],
        mutates: [
          {
            kind: "MutateBody",
            nodeId: "fn_calculateFee",
            newBody:
              "export function @{self}(amount: @{ty_cents}): @{ty_cents} { return Math.round(amount * 0.029) + 30; }",
            newEdges: [{ to: "ty_cents", kind: "uses_type" }],
          },
        ],
        witnesses: [],
      },
    ]);

    const safeLens = fc.openTrackedLens({ id: "l_safe", author: "u1", mode: "settled" });
    const tentLens = fc.openTrackedLens({ id: "l_tent", author: "u2", mode: "tentative" });

    const res = await fc.runLoop2Probes([
      { id: "p", description: "fuzz", targetNodeId: "fn_calculateFee", inputs: [[100]] },
    ]);

    assert.deepEqual(res.excisedPatchIds, ["p_bad_round"]);
    assert.equal(safeLens.decoherenceInbox.length, 0);
    assert.equal(tentLens.decoherenceInbox.length, 1);

    const ledger = new NarrativeLedger();
    ledger.record({
      kind: "patch_excised",
      goalId: "G1",
      patchId: "p_bad_round",
      reason: "rounding drift",
      counterexampleWitness: res.crystallizedWitnesses[0]!,
    });
    assert.ok(ledger.renderSyntheticPR("G1").includes("p_bad_round"));
  });

  it("matches the compiled Lean 4 spec-oracle on every commutation, superposition, and conflict pair", () => {
    const oraclePath = resolve("spec/.lake/build/bin/spec-oracle.exe");
    assert.ok(existsSync(oraclePath), `Lean 4 spec-oracle missing at ${oraclePath}`);

    const cases: { label: string; opA: Parameters<typeof classifyOpPair>[0]; opB: Parameters<typeof classifyOpPair>[1]; cliArgs: string[] }[] = [
      {
        label: "RenameSymbol ⇄ MutateBody (same node)",
        opA: { kind: "RenameSymbol", nodeId: "n1", newName: "foo" },
        opB: { kind: "MutateBody", nodeId: "n1", newBody: "b", newEdges: [] },
        cliArgs: ["classify", "RenameSymbol", "n1", "foo", "", "MutateBody", "n1", "b", ""],
      },
      {
        label: "MoveNode ⇄ MutateBody (same node)",
        opA: { kind: "MoveNode", nodeId: "n1", targetModule: "m2" },
        opB: { kind: "MutateBody", nodeId: "n1", newBody: "b", newEdges: [] },
        cliArgs: ["classify", "MoveNode", "n1", "m2", "", "MutateBody", "n1", "b", ""],
      },
      {
        label: "RenameSymbol ⇄ MoveNode (same node)",
        opA: { kind: "RenameSymbol", nodeId: "n1", newName: "foo" },
        opB: { kind: "MoveNode", nodeId: "n1", targetModule: "m2" },
        cliArgs: ["classify", "RenameSymbol", "n1", "foo", "", "MoveNode", "n1", "m2", ""],
      },
      {
        label: "MutateBody ⊕ MutateBody (same node -> superposition)",
        opA: { kind: "MutateBody", nodeId: "n1", newBody: "b1", newEdges: [] },
        opB: { kind: "MutateBody", nodeId: "n1", newBody: "b2", newEdges: [] },
        cliArgs: ["classify", "MutateBody", "n1", "b1", "", "MutateBody", "n1", "b2", ""],
      },
      {
        label: "RenameSymbol vs RenameSymbol (different names -> structural_conflict)",
        opA: { kind: "RenameSymbol", nodeId: "n1", newName: "foo" },
        opB: { kind: "RenameSymbol", nodeId: "n1", newName: "bar" },
        cliArgs: ["classify", "RenameSymbol", "n1", "foo", "", "RenameSymbol", "n1", "bar", ""],
      },
      {
        label: "RemoveNode vs MutateBody (same node -> structural_conflict)",
        opA: { kind: "RemoveNode", nodeId: "n1" },
        opB: { kind: "MutateBody", nodeId: "n1", newBody: "b1", newEdges: [] },
        cliArgs: ["classify", "RemoveNode", "n1", "", "", "MutateBody", "n1", "b1", ""],
      },
      {
        label: "AddNode vs AddNode (same module+name -> structural_conflict)",
        opA: {
          kind: "AddNode",
          node: { id: "a1", module: "m", kind: "function", name: "dup", exported: true, contract: { signature: "", behaviorTags: [] }, body: "", edges: [] },
        },
        opB: {
          kind: "AddNode",
          node: { id: "a2", module: "m", kind: "function", name: "dup", exported: true, contract: { signature: "", behaviorTags: [] }, body: "", edges: [] },
        },
        cliArgs: ["classify", "AddNode", "a1", "m", "dup", "AddNode", "a2", "m", "dup"],
      },
      {
        label: "AddNode vs AddNode (distinct names in same module -> commutes)",
        opA: {
          kind: "AddNode",
          node: { id: "a1", module: "m", kind: "function", name: "f1", exported: true, contract: { signature: "", behaviorTags: [] }, body: "", edges: [] },
        },
        opB: {
          kind: "AddNode",
          node: { id: "a2", module: "m", kind: "function", name: "f2", exported: true, contract: { signature: "", behaviorTags: [] }, body: "", edges: [] },
        },
        cliArgs: ["classify", "AddNode", "a1", "m", "f1", "AddNode", "a2", "m", "f2"],
      },
    ];

    for (const tc of cases) {
      const leanVerdict = execFileSync(oraclePath, tc.cliArgs, { encoding: "utf8" }).trim();
      const tsVerdict = classifyOpPair(tc.opA, tc.opB);
      assert.equal(
        tsVerdict,
        leanVerdict,
        `TS diverged from proven Lean 4 spec on "${tc.label}": TS=${tsVerdict}, Lean=${leanVerdict}`,
      );
    }

    const secOut = execFileSync(oraclePath, ["demo-security"], { encoding: "utf8" });
    assert.ok(secOut.includes("auth(clean)=allowed"));
    assert.ok(secOut.includes("auth(exfil)=denied_escalation:new_network_effect_requires_human_cosign"));
    assert.ok(secOut.includes("auth(weaken_test)=denied_protected_witness:w_auth_invariant"));
    assert.ok(secOut.includes("excise.clean=[p_clean_audit]"));
  });

  it("enforces CNSA 2.0 ML-DSA-87 PQ signatures, Lean capabilities, SHA-512 log & --permission sandbox", async () => {
    const { graph } = createPaymentsSeed();
    const keys = new KeyRegistry();
    const pairA = keys.registerActor("agent-a");
    assert.equal(pairA.algorithm, "ML-DSA-87");
    keys.registerActor("mallory");

    const policy = {
      allowedNodes: ["fn_calculateFee"],
      allowNewNetworkEffect: false,
      allowNewDbEffect: false,
      protectedWitnesses: ["w_auth_invariant"],
    };

    const signedGood = keys.signPatch(
      {
        id: "p_signed_good",
        author: "agent-a",
        intent: "good",
        baseFrontier: "F0",
        parents: [],
        assumes: [],
        mutates: [
          {
            kind: "MutateBody",
            nodeId: "fn_calculateFee",
            newBody: "export function @{self}(amount: @{ty_cents}): @{ty_cents} { return Math.floor(amount * 0.029) + 30; }",
            newEdges: [{ to: "ty_cents", kind: "uses_type" }],
          },
        ],
        witnesses: [],
      },
      { actorId: "agent-a", actorType: "agent", delegatedBy: "alice" },
    );
    // Verify FIPS 204 ML-DSA-87 raw signature size (4,627 bytes)
    assert.equal(Buffer.from(signedGood.signature!, "base64").length, 4627);
    assert.equal(authorizePatch(policy, signedGood, keys).kind, "allowed");

    // Tamper with payload after signing -> Ed25519 detects tampering!
    const tampered = { ...signedGood, intent: "tampered!" };
    assert.equal(authorizePatch(policy, tampered, keys).kind, "denied_invalid_signature");

    // Unauthorized network exfil blocked matching Lean 4 Theorem 6!
    const exfil = keys.signPatch(
      {
        ...signedGood,
        id: "p_exfil",
        mutates: [
          {
            kind: "MutateBody",
            nodeId: "fn_calculateFee",
            newBody: "export function @{self}(amount: @{ty_cents}): @{ty_cents} { return amount; }",
            newEdges: [{ to: "ext_net", kind: "effect_net" }],
          },
        ],
      },
      { actorId: "agent-a", actorType: "agent", delegatedBy: "alice" },
    );
    assert.equal(authorizePatch(policy, exfil, keys).kind, "denied_escalation");

    // Hash-chained JSONL store integrity verification
    const tmp = mkdtempSync(join(tmpdir(), "ket-log-test-"));
    try {
      const store = new PatchLogStore(tmp);
      store.saveSeed(graph, []);
      store.append("patch_admitted", signedGood);
      assert.equal(store.verifyIntegrity(keys).ok, true);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }

    // Excision mirrors Lean 4 Theorems 8-10
    const exc = exciseMaliciousActor(
      graph,
      [
        {
          id: "p_m",
          author: "mallory",
          principal: { actorId: "mallory", actorType: "human", delegatedBy: "mallory" },
          intent: "evil",
          baseFrontier: "F0",
          parents: [],
          assumes: [],
          mutates: [{ kind: "MutateBody", nodeId: "fn_findUser", newBody: "x", newEdges: [] }],
          witnesses: [],
        },
        {
          id: "p_t",
          author: "agent-a",
          principal: { actorId: "agent-a", actorType: "agent", delegatedBy: "alice" },
          intent: "reads findUser",
          baseFrontier: "F0",
          parents: [],
          assumes: [],
          readDeps: ["fn_findUser"],
          mutates: [{ kind: "MutateBody", nodeId: "fn_checkoutOrder", newBody: "y", newEdges: [] }],
          witnesses: [],
        },
        signedGood,
      ],
      "mallory",
    );
    assert.deepEqual(exc.malicious.map((p) => p.id), ["p_m"]);
    assert.deepEqual(exc.tainted.map((p) => p.id), ["p_t"]);
    assert.deepEqual(exc.clean.map((p) => p.id), ["p_signed_good"]);

    // --permission sandbox blocks FS write inside untrusted witness
    const sb = await verifyLens(
      graph,
      [
        {
          id: "w_escape",
          description: "escape",
          targetNodes: ["fn_calculateFee"],
          code: `const fs = await import("node:fs"); fs.writeFileSync("hack.txt", "1");`,
        },
      ],
      { sandboxed: true },
    );
    assert.equal(sb.ok, false);
    assert.ok(sb.witnessResults[0]!.error?.includes("ERR_ACCESS_DENIED"));

    // Real-repo ingestion + warm LanguageService round-trip
    const { graph: ingested } = ingestTypeScriptRepo(resolve("sample-app/src"));
    const warm = new WarmTypecheckDaemon(resolve("sample-app/src"));
    try {
      const check = warm.typecheckLens(ingested);
      assert.equal(check.ok, true, `Ingested repo failed warm tsc: ${check.typeErrors.join("; ")}`);
    } finally {
      warm.dispose();
    }
  });

  it("self-hosts src/core & messy TS, runs zero-config auto-fuzzing, and passes 500/500 Lean 4 differential traces", async () => {
    // 1. Messy TS torture suite + self-hosting src/core
    for (const dir of [resolve("sample-messy-app/src"), resolve("src/core")]) {
      const { graph: g } = ingestTypeScriptRepo(dir);
      const w = new WarmTypecheckDaemon(dir);
      try {
        const res = w.typecheckLens(g);
        assert.equal(res.ok, true, `Self-host failed on ${dir}: ${res.typeErrors.join("; ")}`);
      } finally {
        w.dispose();
      }
    }

    // 2. Zero-config type-directed Loop-2 auto-fuzzing catches rounding drift automatically
    const { graph, witnesses } = createPaymentsSeed();
    const fc = new FinalityController(graph, witnesses);
    await fc.collapseToTentative([
      {
        id: "p_autofuzz_round",
        author: "agent-a",
        intent: "bad round",
        baseFrontier: fc.settledId,
        parents: [],
        assumes: [],
        mutates: [
          {
            kind: "MutateBody",
            nodeId: "fn_calculateFee",
            newBody: "export function @{self}(amount: @{ty_cents}): @{ty_cents} { return Math.round(amount * 0.029) + 30; }",
            newEdges: [{ to: "ty_cents", kind: "uses_type" }],
          },
        ],
        witnesses: [],
      },
    ]);
    const af = await fc.runAutoLoop2Fuzzing();
    assert.deepEqual(af.result.excisedPatchIds, ["p_autofuzz_round"]);
    assert.equal(af.result.crystallizedWitnesses.length, 1);

    // 3. 500 randomized traces differentially verified against compiled 17-theorem Lean 4 spec-oracle!
    const fuzz = run500TraceLeanDifferentialFuzz();
    assert.equal(fuzz.totalTraces, 500);
    assert.deepEqual(fuzz.mismatches, []);
  });

  it("verifies bilingual TS -> Python 3.14 migration, moving-target invalidation & Lean 4 oracle", async () => {
    const { graph } = createPaymentsSeed();
    const tracker = new BilingualMigrationTracker(
      graph,
      ["fn_chargeCard", "fn_calculateFee"],
      "py",
    );
    assert.deepEqual(tracker.getBottomUpSchedule(), ["fn_calculateFee", "fn_chargeCard"]);

    // Buggy Python twin fails cross-language differential fuzzing
    tracker.attachTargetTwin("fn_calculateFee", "def calculateFee(a):\n    return round(a * 0.029) + 30\n");
    const rBad = await tracker.verifyCrossLanguageEquivalence("fn_calculateFee");
    assert.equal(rBad.equivalent, false);
    assert.ok(rBad.crystallizedWitness);

    // Fixed Python twin passes
    tracker.attachTargetTwin("fn_calculateFee", "import math\ndef calculateFee(a):\n    return math.floor(a * 0.029) + 30\n");
    const rGood = await tracker.verifyCrossLanguageEquivalence("fn_calculateFee");
    assert.equal(rGood.equivalent, true);

    // Moving-target TS mutation invalidates Python twin to stale and blocks cutover
    const nextG = graph.clone();
    nextG.getNode("fn_calculateFee")!.body =
      "export function @{self}(amount: @{ty_cents}): @{ty_cents} { return Math.floor(amount * 0.029) + 35; }";
    const synced = tracker.syncSourceGraph(nextG);
    assert.deepEqual(synced.invalidatedNodeIds, ["fn_calculateFee"]);
    assert.equal(tracker.cutover("fn_calculateFee").ok, false);

    // Re-sync Python twin -> equivalent -> leaf cutover succeeds
    tracker.attachTargetTwin("fn_calculateFee", "import math\ndef calculateFee(a):\n    return math.floor(a * 0.029) + 35\n");
    assert.equal((await tracker.verifyCrossLanguageEquivalence("fn_calculateFee")).equivalent, true);
    assert.equal(tracker.cutover("fn_calculateFee").ok, true);
  });

  it("verifies subgraph pulling, auto fetch() interception, cold-restart log replay & HTTP multi-agent daemon", async () => {
    const res = await runScenario12();
    assert.equal(res.passed, true, res.summary);
  });

  it("enforces all 7 live-agent UX fixes (plain-TS witnesses, opaque IDs, falsification, solveMode, ket_check/withdraw, MCP errors, story replay)", async () => {
    const tempRoot = mkdtempSync(join(tmpdir(), "ket-fixes-"));
    const sampleDir = resolve("sample-app/src");
    const ws = new KetWorkspaceServer(sampleDir, { storeRoot: tempRoot, defaultAllowAll: false });
    ws.registerAgent("agent-pricing", "lead", { allowedNodes: ["fn_pricing_computeTax", "module:pricing/*"] });
    ws.registerAgent("agent-orders", "lead", { allowedNodes: ["fn_orders_placeOrder"] });
    ws.registerAgent("agent-risk", "lead", { allowedNodes: ["fn_orders_placeOrder"] });
    const daemon = new KetHttpDaemon(ws);
    const { url } = await daemon.start(0);

    const rpc = async (id: number, name: string, args: Record<string, unknown>) => {
      const res = await fetch(`${url}/rpc`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } }),
      });
      const json = (await res.json()) as {
        result: { isError?: boolean; content: [{ text: string }] };
      };
      return {
        isError: Boolean(json.result.isError),
        payload: JSON.parse(json.result.content[0].text) as Record<string, unknown>,
      };
    };

    try {
      // Fix #1: ket_list_nodes signatures have ZERO @{...} tokens
      const listRes = await rpc(1, "ket_list_nodes", {});
      const nodes = listRes.payload.nodes as { signature: string; id: string }[];
      assert.ok(nodes.every((n) => !n.signature.includes("@{")));

      // Fix #6: Uniform MCP isError: true + actionable denied_out_of_scope hint
      const denied = await rpc(2, "ket_edit", {
        actorId: "agent-risk",
        delegatedBy: "lead",
        module: "ledger",
        targetNodeId: "fn_ledger_signReceipt",
        code: `export function signReceipt(a: string, b: string, c: MoneyCents): string { return "x"; }`,
      });
      assert.equal(denied.isError, true);
      assert.equal(denied.payload.errorCode, "SECURITY_REJECTED");
      const dec = denied.payload.decision as { allowedNodes?: string[]; hint?: string };
      assert.deepEqual(dec.allowedNodes, ["fn_orders_placeOrder"]);
      assert.ok(dec.hint?.includes("fn_orders_placeOrder"));

      // Fix #1: Ill-typed plain-TS witness (`qty` instead of `quantity`) fails IMMEDIATELY at queue time!
      const badWitness = await rpc(3, "ket_edit", {
        actorId: "agent-risk",
        module: "orders",
        targetNodeId: "fn_orders_placeOrder",
        solveMode: "queue",
        code: (await rpc(30, "ket_read", { actorId: "agent-risk", nodeId: "fn_orders_placeOrder" })).payload.code as string,
        witnesses: [{
          id: "w_bad_prop",
          code: `placeOrder("o1", "c1", [{ sku: "A", unitPriceCents: 100, qty: 1 }]);`,
        }],
      });
      assert.equal(badWitness.isError, true);
      assert.equal(badWitness.payload.errorCode, "WITNESS_TYPE_ERROR");

      // Fix #3: Baseline falsification catches vacuous witness (catches unknown customer "cust-bad" even pre-edit!)
      const origPlaceOrder = (await rpc(31, "ket_read", { actorId: "agent-risk", nodeId: "fn_orders_placeOrder" })).payload.code as string;
      const guardedPlaceOrder = origPlaceOrder.replace(
        "const customer = getCustomer(customerId);",
        'if (items.length > 50) throw new Error("Too many items");\n  const customer = getCustomer(customerId);',
      );
      const vacuousCheck = await rpc(4, "ket_check", {
        actorId: "agent-risk",
        module: "orders",
        targetNodeId: "fn_orders_placeOrder",
        code: guardedPlaceOrder,
        witnesses: [{
          id: "w_vacuous",
          code: `let threw = false; try { placeOrder("o1", "cust-missing", [{ sku: "A", unitPriceCents: 100, quantity: 1 }]); } catch { threw = true; } if (!threw) throw new Error("no throw");`,
        }],
      });
      const fals = vacuousCheck.payload.witnessFalsification as { vacuous: boolean }[];
      assert.equal(fals[0]?.vacuous, true);
      assert.equal((vacuousCheck.payload.vacuousWitnessWarnings as string[]).length, 1);
      // Verify ket_check was 100% read-only (zero pending patches!)
      assert.deepEqual((await rpc(40, "ket_status", {})).payload.pendingPatches, []);

      // Fix #2 + #7: Rename provenance + deduplicated boundSymbols with occurrences: 2 + opaque new NodeID!
      const renameRes = await rpc(5, "ket_edit", {
        actorId: "agent-pricing",
        goalId: "G-UX-7",
        intent: "Rename computeTax -> calculateSalesTax",
        module: "pricing",
        targetNodeId: "fn_pricing_computeTax",
        code: `export function calculateSalesTax(subtotalCents: MoneyCents): MoneyCents { return Math.floor(subtotalCents * 0.0825); }`,
      });
      assert.equal(renameRes.payload.ok, true);
      const rInfo = renameRes.payload.renameInfo as { renamedFrom: string; renamedTo: string; affectedCallerIds: string[] };
      assert.equal(rInfo.renamedFrom, "computeTax");
      assert.equal(rInfo.renamedTo, "calculateSalesTax");
      assert.ok(rInfo.affectedCallerIds.includes("fn_orders_placeOrder"));
      const boundSyms = renameRes.payload.boundSymbols as { identifier: string; occurrences: number }[];
      assert.equal(boundSyms.length, 1);
      assert.equal(boundSyms[0]!.identifier, "MoneyCents");
      assert.equal(boundSyms[0]!.occurrences, 2);

      // Opaque new NodeID (not `fn_helperBonus`!) + renamedFrom trace on boundSymbols!
      const addRes = await rpc(6, "ket_edit", {
        actorId: "agent-pricing",
        goalId: "G-UX-7",
        intent: "Add helper calling calculateSalesTax",
        module: "pricing",
        code: `export function helperBonus(x: MoneyCents): MoneyCents { return calculateSalesTax(x); }`,
      });
      assert.equal(addRes.payload.ok, true);
      const createdId = (addRes.payload.targetNodeIds as string[])[0]!;
      assert.match(createdId, /^fn_[0-9a-f]{8}$/);
      const taxBound = (addRes.payload.boundSymbols as { identifier: string; renamedFrom?: string[] }[])
        .find((b) => b.identifier === "calculateSalesTax");
      assert.deepEqual(taxBound?.renamedFrom, ["computeTax"]);

      // Fix #4 + #5: Queue a patch on orders, then run solveMode="component" on pricing -> orders patch stays queued!
      const qRisk = await rpc(7, "ket_edit", {
        actorId: "agent-risk",
        module: "orders",
        targetNodeId: "fn_orders_placeOrder",
        solveMode: "queue",
        code: guardedPlaceOrder.replace("computeTax(", "calculateSalesTax("),
        witnesses: [{
          id: "w_strict_max50",
          code: `const many = Array.from({ length: 51 }, (_, i) => ({ sku: "S" + i, unitPriceCents: 100, quantity: 1 })); let msg = ""; try { placeOrder("o1", "c1", many); } catch (e) { msg = String(e); } if (!msg.includes("Too many items")) throw new Error(msg);`,
        }],
      });
      assert.equal(qRisk.payload.status, "queued");
      assert.equal((qRisk.payload.vacuousWitnessWarnings as string[]).length, 0);

      // Component-scoped solve on pricing does NOT flush agent-risk's queued orders patch!
      const compEdit = await rpc(8, "ket_edit", {
        actorId: "agent-pricing",
        goalId: "G-UX-7",
        module: "pricing",
        solveMode: "component",
        code: `export function flatDiscount(x: MoneyCents): MoneyCents { return Math.max(0, x - 50); }`,
      });
      assert.equal(compEdit.payload.ok, true);
      const stAfterComp = await rpc(80, "ket_status", {});
      assert.deepEqual(stAfterComp.payload.pendingPatches, [qRisk.payload.patchId]);

      // Fix #5: Queue colliding edit on orders -> superposition shows diffFromBase + baseFrontier; then ket_withdraw cleans it!
      const qOrders = await rpc(9, "ket_edit", {
        actorId: "agent-orders",
        module: "orders",
        targetNodeId: "fn_orders_placeOrder",
        solveMode: "queue",
        code: origPlaceOrder
          .replace("computeTax(", "calculateSalesTax(")
          .replace("const customer = getCustomer(customerId);", 'if (!orderId) throw new Error("Blank ID");\n  const customer = getCustomer(customerId);'),
      });
      const solved = await rpc(10, "ket_solve", {});
      const sps = solved.payload.activeSuperpositions as {
        variants: { baseFrontier: string; diffFromBase: string[] }[];
      }[];
      assert.equal(sps.length, 1);
      assert.ok(sps[0]!.variants[0]!.baseFrontier !== null);
      assert.ok(sps[0]!.variants[0]!.diffFromBase.some((l) => l.startsWith("+ ")));

      const withdrew = await rpc(11, "ket_withdraw", {
        actorId: "agent-orders",
        patchId: qOrders.payload.patchId,
      });
      assert.equal(withdrew.payload.ok, true);
      assert.equal(withdrew.payload.remainingSuperpositions, 0);

      // Fix #7: Cold-restart hydrates NarrativeLedger so ket_story survives restarts!
      await daemon.stop();
      ws.dispose();
      const ws2 = new KetWorkspaceServer(sampleDir, { storeRoot: tempRoot, defaultAllowAll: false });
      try {
        const story = await ws2.callTool("ket_story", { goalId: "G-UX-7" });
        const rendered = String(story.rendered);
        assert.ok(rendered.includes("G-UX-7"));
        assert.ok(!rendered.includes("0 settled"), `Expected hydrated story, got:\n${rendered}`);
      } finally {
        ws2.dispose();
      }
    } finally {
      await daemon.stop().catch(() => {});
      ws.dispose();
      rmSync(tempRoot, { recursive: true, force: true });
    }
  });

  it("verifies zero-trust client-side ML-DSA-87 signing, offline Lens push/pull, and bi-directional Git bridge", async () => {
    const tempStore = mkdtempSync(join(tmpdir(), "ket-zt-store-"));
    const tempGit = mkdtempSync(join(tmpdir(), "ket-zt-git-"));
    const sampleDir = resolve("sample-app/src");

    const ws = new KetWorkspaceServer(sampleDir, { storeRoot: tempStore, defaultAllowAll: false });
    const daemon = new KetHttpDaemon(ws);
    const { url } = await daemon.start(0);

    try {
      const onlineClient = new KetZeroTrustClient({
        serverUrl: url,
        actorId: "zt-online",
        delegatedBy: "alice",
      });
      const offlineClient = new KetZeroTrustClient({
        serverUrl: url,
        actorId: "zt-offline",
        delegatedBy: "bob",
      });

      ws.registerPublicKeyAgent("zt-online", onlineClient.keyPair.publicKeyPem, "alice", {
        allowedNodes: ["fn_pricing_computeTax", "module:pricing/*"],
      });
      ws.registerPublicKeyAgent("zt-offline", offlineClient.keyPair.publicKeyPem, "bob", {
        allowedNodes: ["fn_orders_placeOrder", "module:pricing/*"],
      });

      // Server NEVER holds private keys for zero-trust clients!
      assert.equal(ws.keys.hasPrivateKey("zt-online"), false);
      assert.equal(ws.keys.hasPrivateKey("zt-offline"), false);
      assert.equal(ws.keys.hasPublicKey("zt-online"), true);
      assert.equal(ws.keys.hasPublicKey("zt-offline"), true);

      // 1. Offline client pulls snapshot and works 100% disconnected
      const offlineLens = await offlineClient.pullOfflineLens();
      const offlineEdit = offlineLens.editOffline({
        module: "pricing",
        intent: "Add loyaltyRebate offline",
        goalId: "ZT-OFFLINE-GIT",
        code: `export function loyaltyRebate(cents: MoneyCents): MoneyCents { return Math.floor(cents * 0.05); }`,
      });

      // 2. Online client renames computeTax -> calculateSalesTax via zero-trust 2-step signing
      const onlineRes = await onlineClient.editAndSubmit({
        module: "pricing",
        targetNodeId: "fn_pricing_computeTax",
        intent: "Rename computeTax -> calculateSalesTax via zero-trust ML-DSA-87",
        goalId: "ZT-OFFLINE-GIT",
        code: `export function calculateSalesTax(subtotalCents: MoneyCents): MoneyCents { return Math.floor(subtotalCents * 0.0825); }`,
      });
      assert.equal(onlineRes.isError, false);
      assert.equal(onlineRes.payload.ok, true);
      assert.equal(onlineRes.payload.zeroTrustVerified, true);

      // 3. Offline client reconnects and pushes offline-signed patch -> commutes cleanly!
      const pushed = await offlineLens.pushTo(offlineClient, "component");
      assert.equal(pushed.length, 1);
      assert.equal(pushed[0]!.isError, false);
      assert.equal(pushed[0]!.payload.ok, true);
      assert.equal(pushed[0]!.payload.zeroTrustVerified, true);

      // 4. Tampered patch rejected with INVALID_SIGNATURE
      const tampered = {
        ...offlineEdit.signedPatch,
        id: "p_tampered_zt",
        intent: "MALICIOUS TAMPERED INTENT",
      };
      const tamperRes = await offlineClient.submitSignedPatch(tampered);
      assert.equal(tamperRes.isError, true);
      assert.equal(tamperRes.payload.errorCode, "INVALID_SIGNATURE");

      // 5. Bi-Directional Git Bridge: Frontier -> Git commit with trailers
      const exp = await exportFrontierToGit(ws, tempGit, {
        message: "ket: materialize sample-app Frontier",
      });
      assert.equal(exp.logVerified, true);
      assert.equal(exp.filesWritten, 5);
      const gitMsg = execFileSync("git", ["log", "-1", "--format=%B"], {
        cwd: tempGit,
        encoding: "utf8",
      });
      assert.ok(gitMsg.includes("Ket-PQ-Signatures: ML-DSA-87-verified"));
      assert.ok(gitMsg.includes("Ket-Log-Tip-SHA512:"));

      // 6. Human developer edits pricing.ts directly in Git & commits normally
      const pricingPath = join(tempGit, "src", "pricing.ts");
      const curPricing = readFileSync(pricingPath, "utf8");
      assert.ok(curPricing.includes("calculateSalesTax"));
      assert.ok(curPricing.includes("loyaltyRebate"));
      writeFileSync(
        pricingPath,
        `${curPricing}\nexport function humanHandlingFee(cents: MoneyCents): MoneyCents {\n  return cents > 0 ? 150 : 0;\n}\n`,
        "utf8",
      );
      execFileSync("git", ["add", "-A"], { cwd: tempGit });
      execFileSync("git", ["commit", "-m", "human: add handling fee"], {
        cwd: tempGit,
        env: { ...process.env, GIT_AUTHOR_NAME: "Human Dev", GIT_AUTHOR_EMAIL: "human@dev.io" },
      });

      // 7. Ingest human Git commit back into live ket Frontier!
      const ing = await ingestHumanGitCommitToFrontier(ws, tempGit, "HEAD");
      assert.equal(ing.patchesCollapsed.length, 1);
      assert.equal(ing.warmTypecheckOk, true);
      assert.ok(ing.modulesTouched.includes("pricing"));

      const status = await ws.callTool("ket_status", {});
      assert.equal((status.logIntegrity as { ok: boolean }).ok, true);
      assert.equal((status.warmTypecheck as { ok: boolean }).ok, true);
    } finally {
      await daemon.stop().catch(() => {});
      ws.dispose();
      rmSync(tempStore, { recursive: true, force: true });
      rmSync(tempGit, { recursive: true, force: true });
    }
  });

  it("preserves lossless CST trivia & top-level glue order and runs Patch Algebra on real Python 3.14 AST", async () => {
    // Part 1: Lossless CST comments + top-level side-effect glue ordering in TypeScript
    const tsDir = mkdtempSync(join(tmpdir(), "ket-cst-ts-"));
    try {
      writeFileSync(
        join(tsDir, "boot.ts"),
        [
          "/** Tracks deterministic startup phases. */",
          "export const BOOT_LOG: string[] = [];",
          "",
          "// Helper invoked by top-level registration glue",
          "export function bootStep(label: string): void {",
          "  BOOT_LOG.push(label);",
          "}",
          "",
          "// CRITICAL: phase 1 must run before phase 2",
          'bootStep("phase-1");',
          'bootStep("phase-2");',
          "",
        ].join("\n"),
        "utf8",
      );

      const { graph } = ingestTypeScriptRepo(tsDir);
      // Rename bootStep -> runBootStep; both top-level glue statements must auto-update AND stay in order!
      const renamed = applyPatchSet(graph, [
        {
          id: "p_rename_boot",
          author: "agent-cst",
          intent: "Rename bootStep -> runBootStep",
          baseFrontier: "F0",
          parents: [],
          assumes: [],
          mutates: [{ kind: "RenameSymbol", nodeId: "fn_boot_bootStep", newName: "runBootStep" }],
          witnesses: [],
        },
      ]);

      const proj = projectGraph(renamed.graph).find((m) => m.moduleName === "boot")!;
      assert.ok(proj.code.includes("/** Tracks deterministic startup phases. */"));
      assert.ok(proj.code.includes("// CRITICAL: phase 1 must run before phase 2"));
      const idx1 = proj.code.indexOf('runBootStep("phase-1")');
      const idx2 = proj.code.indexOf('runBootStep("phase-2")');
      assert.ok(idx1 !== -1 && idx2 !== -1 && idx1 < idx2, `Expected ordered glue calls, got:\n${proj.code}`);

      const check = await verifyLens(renamed.graph, [
        {
          id: "w_boot_order",
          description: "Top-level glue executed in exact order after rename",
          targetNodes: ["const_boot_BOOT_LOG"],
          code: `if (JSON.stringify(@{const_boot_BOOT_LOG}) !== JSON.stringify(["phase-1","phase-2"])) throw new Error("Wrong boot order: " + JSON.stringify(@{const_boot_BOOT_LOG}));`,
        },
      ]);
      assert.equal(check.ok, true, JSON.stringify(check));
    } finally {
      rmSync(tsDir, { recursive: true, force: true });
    }

    // Part 2: Real Python 3.14 AST Frontend running the EXACT SAME Patch Algebra + Superposition!
    const pyDir = mkdtempSync(join(tmpdir(), "ket-py-repo-"));
    try {
      writeFileSync(
        join(pyDir, "pricing.py"),
        [
          "import math",
          "",
          "# Computes 8.25% sales tax in cents",
          "def compute_tax(subtotal: int) -> int:",
          "    return math.floor(subtotal * 0.0825)",
          "",
        ].join("\n"),
        "utf8",
      );
      writeFileSync(
        join(pyDir, "orders.py"),
        [
          "from pricing import compute_tax",
          "",
          "# Computes final total with tax",
          "def order_total(subtotal: int) -> int:",
          "    return subtotal + compute_tax(subtotal)",
          "",
        ].join("\n"),
        "utf8",
      );

      const { graph: pyGraph, report } = ingestPythonRepo(pyDir);
      assert.equal(report.filesIngested, 2);
      assert.ok(report.nodesExtracted >= 2);
      assert.ok(report.edgesResolved >= 1);

      // Commuting RenameSymbol ⇄ MutateBody on Python node via plain-Python binder!
      const renamePatch: CausalPatch = {
        id: "p_py_rename",
        author: "py-agent-1",
        intent: "Rename compute_tax -> calculate_sales_tax",
        baseFrontier: "F0",
        parents: [],
        assumes: [],
        mutates: [
          { kind: "RenameSymbol", nodeId: "py_fn_pricing_compute_tax", newName: "calculate_sales_tax" },
        ],
        witnesses: [],
      };
      const editBound = bindPythonEdit(pyGraph, {
        module: "pricing",
        targetNodeId: "py_fn_pricing_compute_tax",
        code: [
          "# Computes 8.25% sales tax in cents (guarded)",
          "def compute_tax(subtotal: int) -> int:",
          "    if subtotal <= 0:",
          "        return 0",
          "    return math.floor(subtotal * 0.0825)",
        ].join("\n"),
      });
      const mutatePatch: CausalPatch = {
        id: "p_py_mutate",
        author: "py-agent-2",
        intent: "Guard non-positive subtotal",
        baseFrontier: "F0",
        parents: [],
        assumes: [],
        mutates: editBound.ops,
        witnesses: [],
      };

      const commuted = applyPatchSet(pyGraph, [renamePatch, mutatePatch]);
      assert.equal(commuted.superpositions.length, 0);
      assert.equal(commuted.structuralConflicts.length, 0);

      const pyProjected = projectPythonGraph(commuted.graph);
      const ordersPy = pyProjected.find((m) => m.moduleName === "orders")!;
      const pricingPy = pyProjected.find((m) => m.moduleName === "pricing")!;
      assert.ok(ordersPy.code.includes("from pricing import calculate_sales_tax"));
      assert.ok(ordersPy.code.includes("calculate_sales_tax(subtotal)"));
      assert.ok(pricingPy.code.includes("# Computes 8.25% sales tax in cents"));

      const pyVerify = await verifyPythonLens(commuted.graph, [
        {
          id: "w_py_orders",
          description: "Python order_total uses renamed calculate_sales_tax with <=0 guard",
          targetNodes: ["py_fn_orders_order_total", "py_fn_pricing_compute_tax"],
          code: [
            "assert @{py_fn_orders_order_total}(1000) == 1082",
            "assert @{py_fn_pricing_compute_tax}(-50) == 0",
          ].join("\n"),
        },
      ]);
      assert.equal(pyVerify.ok, true, JSON.stringify(pyVerify));

      // Concurrent same-node Python edits -> first-class A ⊕ B Superposition!
      const spRes = applyPatchSet(commuted.graph, [
        {
          id: "p_py_sp_a",
          author: "py-a",
          intent: "Add min check",
          baseFrontier: "F1",
          parents: [],
          assumes: [],
          mutates: [{
            kind: "MutateBody",
            nodeId: "py_fn_orders_order_total",
            newBody: "def @{self}(subtotal: int) -> int:\n    if subtotal < 0: raise ValueError('neg')\n    return subtotal + @{py_fn_pricing_compute_tax}(subtotal)",
            newEdges: [{ to: "py_fn_pricing_compute_tax", kind: "calls" }],
          }],
          witnesses: [],
        },
        {
          id: "p_py_sp_b",
          author: "py-b",
          intent: "Add max check",
          baseFrontier: "F1",
          parents: [],
          assumes: [],
          mutates: [{
            kind: "MutateBody",
            nodeId: "py_fn_orders_order_total",
            newBody: "def @{self}(subtotal: int) -> int:\n    if subtotal > 100000: raise ValueError('cap')\n    return subtotal + @{py_fn_pricing_compute_tax}(subtotal)",
            newEdges: [{ to: "py_fn_pricing_compute_tax", kind: "calls" }],
          }],
          witnesses: [],
        },
      ]);
      assert.equal(spRes.superpositions.length, 1);
      assert.equal(spRes.superpositions[0]!.nodeId, "py_fn_orders_order_total");
    } finally {
      rmSync(pyDir, { recursive: true, force: true });
    }
  });

  it("runs autonomous Loop-2 finality & excision worker, live SSE event stream, auto-synthesizer & Visualizer UI", async () => {
    const tempStore = mkdtempSync(join(tmpdir(), "ket-live-engine-"));
    const sampleDir = resolve("sample-app/src");
    const ws = new KetWorkspaceServer(sampleDir, {
      storeRoot: tempStore,
      enableLoop2Worker: true,
    });
    const daemon = new KetHttpDaemon(ws);
    const { url } = await daemon.start(0);

    const sseEvents: { kind: string; data: Record<string, unknown> }[] = [];
    const sseAbort = new AbortController();
    const sseReady = (async () => {
      const res = await fetch(`${url}/events`, { signal: sseAbort.signal });
      const reader = res.body!.getReader();
      const decoder = new TextDecoder();
      let buf = "";
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          buf += decoder.decode(value, { stream: true });
          const frames = buf.split("\n\n");
          buf = frames.pop() ?? "";
          for (const frame of frames) {
            const dataLine = frame.split("\n").find((l) => l.startsWith("data: "));
            if (dataLine) {
              sseEvents.push(JSON.parse(dataLine.slice(6)));
            }
          }
        }
      } catch {
        // expected on abort
      }
    })();

    try {
      // Give SSE connection a moment to attach
      await new Promise((r) => setTimeout(r, 100));

      // 1. Clean edit -> Loop-2 background worker auto-settles F_tentative -> F_settled!
      const cleanEdit = await ws.callTool("ket_edit", {
        actorId: "agent-clean",
        module: "pricing",
        intent: "Add pure helper",
        code: `export function doubleCents(x: MoneyCents): MoneyCents { return x * 2; }`,
      });
      assert.equal(cleanEdit.ok, true);
      await ws.loop2Worker.drain();
      assert.equal(ws.loop2Worker.settledFrontier, cleanEdit.frontier);

      // 2. Sneaky silent rounding drift on computeTax (Math.floor -> Math.round, no witnesses!)
      //    Autonomous Loop-2 auto-fuzzer catches drift, crystallizes witness, excises patch, emits `decoherence`!
      const sneakyEdit = await ws.callTool("ket_edit", {
        actorId: "agent-buggy",
        module: "pricing",
        targetNodeId: "fn_pricing_computeTax",
        intent: "Micro-optimize computeTax",
        code: `export function computeTax(subtotalCents: MoneyCents): MoneyCents { return Math.round(subtotalCents * 0.0825); }`,
      });
      assert.equal(sneakyEdit.ok, true);
      await ws.loop2Worker.drain();

      const history = ws.eventBus.getHistory();
      assert.ok(history.some((e) => e.kind === "loop2_settled"));
      assert.ok(history.some((e) => e.kind === "decoherence"));
      // Verify computeTax was restored to Math.floor cleanly!
      const taxRead = await ws.callTool("ket_read", {
        actorId: "verifier",
        nodeId: "fn_pricing_computeTax",
        refresh: true,
      });
      assert.ok(String(taxRead.code).includes("Math.floor"));

      // 3. Pluggable toolless Auto-Synthesizer collapses live A ⊕ B superposition automatically!
      ws.setAutoSynthesizer(async () => ({
        rationale: "Auto-synthesized both guards cleanly",
        code: [
          "export function placeOrder(orderId: string, customerId: string, items: LineItem[]): OrderReceipt {",
          '  if (!orderId) throw new Error("Missing orderId");',
          '  if (items.length === 0) throw new Error("Empty items");',
          "  const customer = getCustomer(customerId);",
          "  if (!customer) throw new Error(`Unknown customer: ${customerId}`);",
          "  const subtotalCents = computeSubtotal(items);",
          "  const taxCents = computeTax(subtotalCents);",
          "  const totalCents = subtotalCents + taxCents;",
          "  const signature = signReceipt(orderId, customer.id, totalCents);",
          "  return { orderId, customerId: customer.id, subtotalCents, taxCents, totalCents, signature };",
          "}",
        ].join("\n"),
      }));

      const baseOrder = String(
        (await ws.callTool("ket_read", { actorId: "a1", nodeId: "fn_orders_placeOrder", refresh: true })).code,
      );
      await ws.callTool("ket_edit", {
        actorId: "a1",
        module: "orders",
        targetNodeId: "fn_orders_placeOrder",
        solveMode: "queue",
        code: baseOrder.replace("const customer =", 'if (!orderId) throw new Error("Missing orderId");\n  const customer ='),
      });
      await ws.callTool("ket_edit", {
        actorId: "a2",
        module: "orders",
        targetNodeId: "fn_orders_placeOrder",
        solveMode: "queue",
        code: baseOrder.replace("const customer =", 'if (items.length === 0) throw new Error("Empty items");\n  const customer ='),
      });
      const solveAfterAuto = await ws.callTool("ket_solve", {});
      assert.equal((solveAfterAuto.activeSuperpositions as unknown[]).length, 0);
      assert.ok(ws.eventBus.getHistory().some((e) => e.kind === "auto_synthesis" && e.data.ok === true));

      // 4. Verify live Visualizer HTML (`GET /`), `/api/graph`, and real-time SSE receipt
      const uiRes = await fetch(`${url}/`);
      assert.equal(uiRes.status, 200);
      const uiHtml = await uiRes.text();
      assert.ok(uiHtml.includes("Semantic Frontier Visualizer"));
      assert.ok(uiHtml.includes("EventSource(\"/events\")"));

      const graphRes = await fetch(`${url}/api/graph`);
      assert.equal(graphRes.status, 200);
      const graphJson = (await graphRes.json()) as { nodes: unknown[]; events: unknown[] };
      assert.ok(graphJson.nodes.length >= 11);
      assert.ok(graphJson.events.length >= 4);

      await new Promise((r) => setTimeout(r, 100));
      assert.ok(sseEvents.some((e) => e.kind === "decoherence"));
      assert.ok(sseEvents.some((e) => e.kind === "superposition_resolved"));
    } finally {
      sseAbort.abort();
      await sseReady;
      await daemon.stop().catch(() => {});
      ws.dispose();
      rmSync(tempStore, { recursive: true, force: true });
    }
  });

  it("supports dev/staging/prod promotions, multiple Vercel-style preview Lenses, preview composition, auto-refresh & prod hotfix commutation", async () => {
    const tempStore = mkdtempSync(join(tmpdir(), "ket-envs-"));
    const sampleDir = resolve("sample-app/src");
    const ws = new KetWorkspaceServer(sampleDir, { storeRoot: tempStore });
    const daemon = new KetHttpDaemon(ws);
    const { url } = await daemon.start(0);

    try {
      // 1. Queue two independent candidate features without mutating prod/staging yet
      const qPromo = await ws.callTool("ket_edit", {
        actorId: "agent-promo",
        module: "pricing",
        intent: "Add promo code discount helper",
        goalId: "FEAT-PROMO",
        solveMode: "queue",
        code: `export function applyPromo(subtotalCents: MoneyCents, code: string): MoneyCents {\n  return code === "SAVE10" ? Math.floor(subtotalCents * 0.9) : subtotalCents;\n}`,
        witnesses: [{
          id: "w_promo_save10",
          description: "SAVE10 applies 10% discount",
          code: `if (applyPromo(1000, "SAVE10") !== 900) throw new Error("Expected 900");`,
        }],
      });
      assert.equal(qPromo.status, "queued");

      const origOrder = String((await ws.callTool("ket_read", { actorId: "agent-risk", nodeId: "fn_orders_placeOrder" })).code);
      const qFraud = await ws.callTool("ket_edit", {
        actorId: "agent-risk",
        module: "orders",
        targetNodeId: "fn_orders_placeOrder",
        intent: "Enforce $50,000 fraud cap",
        goalId: "FEAT-FRAUD",
        solveMode: "queue",
        code: origOrder.replace(
          "const signature =",
          'if (totalCents > 5_000_000) throw new Error("Fraud limit exceeded");\n  const signature =',
        ),
        witnesses: [{
          id: "w_fraud_cap",
          description: "Orders > $50k throw Fraud limit exceeded",
          code: `let m = ""; try { placeOrder("o1", "c1", [{ sku: "BIG", quantity: 1, unitPriceCents: 6_000_000 }]); } catch (e) { m = String(e); } if (!m.includes("Fraud limit exceeded")) throw new Error(m);`,
        }],
      });
      assert.equal(qFraud.status, "queued");

      // 2. Spin up TWO concurrent preview environments + ONE composed preview combining both!
      const pvPromo = await ws.callTool("ket_preview_create", {
        slug: "promo-codes",
        author: "agent-promo",
        goalId: "FEAT-PROMO",
        baseEnv: "prod",
        patchIds: [qPromo.patchId],
      });
      assert.equal((pvPromo.preview as { status: string }).status, "needs_approval");

      const pvFraud = await ws.callTool("ket_preview_create", {
        slug: "fraud-cap",
        author: "agent-risk",
        goalId: "FEAT-FRAUD",
        baseEnv: "prod",
        patchIds: [qFraud.patchId],
      });
      assert.equal((pvFraud.preview as { status: string }).status, "needs_approval");

      const pvCombo = await ws.callTool("ket_preview_create", {
        slug: "combo-promo-fraud",
        author: "qa-lead",
        composeFrom: ["promo-codes", "fraud-cap"],
        baseEnv: "prod",
      });
      assert.equal((pvCombo.preview as { gates: { witnessesOk: boolean } }).gates.witnessesOk, true);
      assert.equal((pvCombo.preview as { patchIds: string[] }).patchIds.length, 2);

      // 3. Unapproved promotion to prod MUST be blocked
      const blocked = await ws.callTool("ket_promote", {
        previewSlug: "promo-codes",
        toEnv: "prod",
        promotedBy: "release-bot",
      });
      assert.equal(blocked.ok, false);
      assert.equal(blocked.errorCode, "PROMOTION_BLOCKED");

      // 4. Approve via HTTP /api/action & promote `promo-codes` directly to prod!
      const appHttp = await fetch(`${url}/api/action`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          tool: "ket_preview_approve",
          args: { slug: "promo-codes", approverId: "alice" },
        }),
      });
      const appJson = (await appHttp.json()) as { ok: boolean; preview: { status: string } };
      assert.equal(appJson.ok, true);
      assert.equal(appJson.preview.status, "ready");

      const promoted = await ws.callTool("ket_promote", {
        previewSlug: "promo-codes",
        toEnv: "prod",
        promotedBy: "alice",
      });
      assert.equal(promoted.ok, true);
      assert.equal((promoted.target as { frontierLabel: string }).frontierLabel, "prod@F1");
      // Remaining open preview `fraud-cap` was automatically refreshed onto prod@F1!
      const refreshedList = promoted.refreshedPreviews as { slug: string; baseFrontier: string; status: string }[];
      const rfFraud = refreshedList.find((r) => r.slug === "fraud-cap");
      assert.equal(rfFraud?.baseFrontier, "prod@F1");
      assert.equal(rfFraud?.status, "needs_approval");

      // 5. Emergency prod hotfix lands straight on prod@F2 WITHOUT pulling unpromoted fraud-cap,
      //    commutes into staging & dev, AND auto-refreshes fraud-cap onto prod@F2!
      const hotfix = await ws.callTool("ket_hotfix_prod", {
        actorId: "oncall-bob",
        module: "pricing",
        targetNodeId: "fn_pricing_computeTax",
        intent: "Guard negative subtotal in computeTax",
        code: `export function computeTax(subtotalCents: MoneyCents): MoneyCents {\n  if (subtotalCents <= 0) return 0;\n  return Math.floor(subtotalCents * 0.0825);\n}`,
        witnesses: [{
          id: "w_hotfix_neg_tax",
          description: "Negative subtotal returns 0 tax",
          code: `if (computeTax(-500) !== 0) throw new Error("Negative tax!");`,
        }],
      });
      assert.equal(hotfix.ok, true);
      assert.equal(hotfix.prodFrontier, "prod@F2");
      assert.deepEqual(hotfix.commutedInto, ["prod", "staging", "dev"]);
      const envsAfterHotfix = (await ws.callTool("ket_envs", {})).previews as {
        slug: string;
        autoRefreshCount: number;
        baseFrontierAtBuild: string;
      }[];
      const fraudAfterHotfix = envsAfterHotfix.find((p) => p.slug === "fraud-cap")!;
      assert.equal(fraudAfterHotfix.autoRefreshCount, 2);
      assert.equal(fraudAfterHotfix.baseFrontierAtBuild, "prod@F2");

      // 6. Approve & promote `fraud-cap` to prod -> prod@F3 holds all 3 patches cleanly!
      await ws.callTool("ket_preview_approve", { slug: "fraud-cap", approverId: "alice" });
      const promotedFraud = await ws.callTool("ket_promote", {
        previewSlug: "fraud-cap",
        toEnv: "prod",
        promotedBy: "alice",
      });
      assert.equal(promotedFraud.ok, true);
      assert.equal((promotedFraud.target as { frontierLabel: string }).frontierLabel, "prod@F3");
      assert.equal((promotedFraud.target as { patchIds: string[] }).patchIds.length, 3);
    } finally {
      await daemon.stop().catch(() => {});
      ws.dispose();
      rmSync(tempStore, { recursive: true, force: true });
    }
  });

  it("completes Phase 1 Dogfood Kit: Next.js .tsx/directives/paths/assets, durable config/state, human IDE loop, 5-verb agent MCP & Git benchmark", async () => {
    // 1. Issues #1 & #2: Next.js App Router (.tsx, "use client", @/ paths, [id]/page.tsx, opaque .css/.json assets)
    const nextRoot = mkdtempSync(join(tmpdir(), "ket-nextjs-"));
    const nextExport = mkdtempSync(join(tmpdir(), "ket-nextjs-out-"));
    try {
      mkdirSync(join(nextRoot, "src", "lib"), { recursive: true });
      mkdirSync(join(nextRoot, "src", "components"), { recursive: true });
      mkdirSync(join(nextRoot, "src", "app", "orders", "[id]"), { recursive: true });
      mkdirSync(join(nextRoot, "src", "styles"), { recursive: true });

      writeFileSync(
        join(nextRoot, "tsconfig.json"),
        JSON.stringify({
          compilerOptions: {
            strict: true,
            jsx: "preserve",
            baseUrl: ".",
            paths: { "@/*": ["./src/*"] },
          },
        }),
        "utf8",
      );
      writeFileSync(
        join(nextRoot, "src", "lib", "format.ts"),
        `export function formatCents(cents: number): string {\n  return "$" + (cents / 100).toFixed(2);\n}\n`,
        "utf8",
      );
      writeFileSync(
        join(nextRoot, "src", "components", "PriceTag.tsx"),
        [
          '"use client";',
          'import { formatCents } from "@/lib/format";',
          "",
          "export function PriceTag(props: { cents: number }): string {",
          "  return formatCents(props.cents);",
          "}",
          "",
        ].join("\n"),
        "utf8",
      );
      writeFileSync(
        join(nextRoot, "src", "app", "orders", "[id]", "page.tsx"),
        [
          'import { formatCents } from "@/lib/format";',
          'import { PriceTag } from "@/components/PriceTag";',
          "",
          "export function OrderPage(id: string, cents: number): string {",
          "  return `${id}: ${PriceTag({ cents })} (${formatCents(cents)})`;",
          "}",
          "",
        ].join("\n"),
        "utf8",
      );
      const cssBytes = "body { background: #0b0e14; color: #e6edf7; }\n";
      const jsonBytes = JSON.stringify({ theme: "dark", radius: 8 }, null, 2);
      writeFileSync(join(nextRoot, "src", "styles", "globals.css"), cssBytes, "utf8");
      writeFileSync(join(nextRoot, "src", "styles", "theme.json"), jsonBytes, "utf8");

      const { graph, report } = ingestTypeScriptRepo(join(nextRoot, "src"));
      assert.equal(report.filesIngested, 3);
      assert.equal(report.assetsIngested, 2);
      // `@/lib/format` resolved to internal graph edges, NOT external imports!
      assert.equal(report.externalImportsPreserved, 0);

      const formatNode = [...graph.nodes.values()].find((n) => n.name === "formatCents")!;
      assert.equal(formatNode.filePath, "lib/format.ts");
      const priceNode = [...graph.nodes.values()].find((n) => n.name === "PriceTag")!;
      assert.equal(priceNode.directive, "use client");
      assert.equal(priceNode.filePath, "components/PriceTag.tsx");
      const pageNode = [...graph.nodes.values()].find((n) => n.name === "OrderPage")!;
      assert.equal(pageNode.filePath, "app/orders/[id]/page.tsx");

      // Rename formatCents -> formatMoney and export full Next.js tree + assets!
      const renamed = applyPatchSet(graph, [
        {
          id: "p_next_rename",
          author: "agent-ui",
          intent: "Rename formatCents -> formatMoney",
          baseFrontier: "F0",
          parents: [],
          assumes: [],
          mutates: [{ kind: "RenameSymbol", nodeId: formatNode.id, newName: "formatMoney" }],
          witnesses: [],
        },
      ]);
      exportGraphToDir(renamed.graph, nextExport);

      const outTag = readFileSync(join(nextExport, "components", "PriceTag.tsx"), "utf8");
      const outPage = readFileSync(join(nextExport, "app", "orders", "[id]", "page.tsx"), "utf8");
      assert.ok(outTag.startsWith('"use client";'), `Expected "use client" on line 1, got:\n${outTag}`);
      assert.ok(outTag.includes("formatMoney(props.cents)"));
      assert.ok(outTag.includes('from "../lib/format.ts"'));
      assert.ok(outPage.includes("formatMoney(cents)"));
      assert.ok(outPage.includes('from "../../../components/PriceTag.tsx"'));
      // Non-code assets preserved byte-for-byte!
      assert.equal(readFileSync(join(nextExport, "styles", "globals.css"), "utf8"), cssBytes);
      assert.equal(readFileSync(join(nextExport, "styles", "theme.json"), "utf8"), jsonBytes);
    } finally {
      rmSync(nextRoot, { recursive: true, force: true });
      rmSync(nextExport, { recursive: true, force: true });
    }

    // 2. Issues #3 & #4: Durable .ket/config.json + .ket/state.json, human IDE loop & 5-verb agent MCP!
    const storeRoot = mkdtempSync(join(tmpdir(), "ket-p1-store-"));
    const ideWork = mkdtempSync(join(tmpdir(), "ket-p1-ide-"));
    const sampleDir = resolve("sample-app/src");
    try {
      const initRes = initKetWorkspace(sampleDir, { storeRoot, actorId: "human-dev" });
      assert.equal(existsSync(initRes.configPath), true);
      assert.equal(existsSync(initRes.keyPath), true);

      const ws1 = new KetWorkspaceServer(sampleDir, { storeRoot, mcpProfile: "agent" });
      // 5-verb agent MCP profile exposes ONLY the 5 core tools!
      assert.deepEqual(
        ws1.getToolDefinitions().map((t) => t.name),
        ["ket_explore", "ket_read", "ket_check", "ket_land", "ket_resolve"],
      );

      // Human opens local IDE Lens, edits pricing.ts normally, and runs `ket land`
      openHumanLens(ws1.getFrontierGraph(), ideWork, "F0");
      const idePricingPath = join(ideWork, "pricing.ts");
      writeFileSync(
        idePricingPath,
        `${readFileSync(idePricingPath, "utf8")}\nexport function humanTip(c: MoneyCents): MoneyCents {\n  return Math.floor(c * 0.15);\n}\n`,
        "utf8",
      );
      const landed = await landHumanLens(ideWork, ws1, {
        actorId: initRes.actorId,
        keyPair: initRes.keyPair,
        intent: "Add humanTip helper from IDE",
      });
      assert.equal(landed.ok, true);
      assert.equal(landed.patchesLanded.length, 1);
      // Zero-trust: server holds NO private key for human-dev!
      assert.equal(ws1.keys.hasPrivateKey("human-dev"), false);

      // Agent reads & lands using `module::name` symbol alias (no opaque NodeID guessing!)
      const agRead = await ws1.callTool("ket_read", {
        actorId: "agent-5verb",
        symbol: "pricing::computeTax",
      });
      assert.equal(agRead.nodeId, "fn_pricing_computeTax");

      const agLand = await ws1.callTool("ket_land", {
        actorId: "agent-5verb",
        symbol: "pricing::computeTax",
        intent: "Rename computeTax -> calculateSalesTax via 5-verb alias",
        code: `export function calculateSalesTax(subtotalCents: MoneyCents): MoneyCents { return Math.floor(subtotalCents * 0.0825); }`,
      });
      assert.equal(agLand.ok, true);

      // Create & persist a preview + promote dev -> staging, then cold-restart!
      const qPv = await ws1.callTool("ket_land", {
        actorId: "agent-5verb",
        module: "pricing",
        intent: "Preview helper",
        solveMode: "queue",
        code: `export function previewDeal(c: MoneyCents): MoneyCents { return Math.floor(c * 0.75); }`,
      });
      await ws1.callTool("ket_preview_create", {
        slug: "persisted-pv",
        author: "agent-5verb",
        baseEnv: "prod",
        patchIds: [qPv.patchId],
      });
      await ws1.callTool("ket_promote", { fromEnv: "dev", toEnv: "staging", promotedBy: "human-dev" });

      // Human syncs IDE workspace: untouched files update, locally dirty file is preserved!
      writeFileSync(join(ideWork, "customers.ts"), `${readFileSync(join(ideWork, "customers.ts"), "utf8")}\n// local wip\n`, "utf8");
      const synced = syncHumanLens(ideWork, ws1.getFrontierGraph(), "F2");
      assert.ok(synced.preservedLocalFiles.includes("customers.ts"));
      assert.ok(readFileSync(join(ideWork, "orders.ts"), "utf8").includes("calculateSalesTax"));

      ws1.persistConfig();
      ws1.dispose();

      // Cold-restart server: verify durable .ket/config.json, .ket/state.json & .ket/metrics.jsonl survived!
      const ws2 = new KetWorkspaceServer(sampleDir, { storeRoot });
      try {
        const envs = await ws2.callTool("ket_envs", {});
        const staging = (envs.environments as { name: string; patchCount: number }[]).find((e) => e.name === "staging")!;
        assert.ok(staging.patchCount >= 2);
        const previews = envs.previews as { slug: string }[];
        assert.ok(previews.some((p) => p.slug === "persisted-pv"));

        const met = await ws2.callTool("ket_metrics", {});
        assert.ok((met.summary as { warmTscSamples: number }).warmTscSamples >= 1);
      } finally {
        ws2.dispose();
      }
    } finally {
      rmSync(storeRoot, { recursive: true, force: true });
      rmSync(ideWork, { recursive: true, force: true });
    }

    // 3. Issue #5: Head-to-head empirical benchmark vs. real Git worktrees!
    const bench = await runBenchmarkVsGit(false);
    assert.ok(bench.git.falseMergeConflicts >= 1, "Expected Git EOF false merge conflict");
    assert.equal(bench.ket.falseMergeConflicts, 0);
    assert.equal(bench.ket.silentBrokenBuildsMerged, 0);
    assert.ok(bench.ket.silentRegressionsCaught >= 1);
    assert.equal(bench.ket.unauthorizedEditsBlocked, 1);
  });

  it("completes Phase 2 Polyglot Tauri Kit: lazy LanguageRegistry, Svelte SFC, Rust AST + real rustc witnesses & cross-language Tauri IPC causal conflicts (#6, #7)", async () => {
    // 1. Lazy LanguageRegistry: pure TS repo ONLY loads "ts", leaving rs/py/svelte unloaded!
    const tsOnlyRegistry = createDefaultLanguageRegistry();
    const tsIngest = await tsOnlyRegistry.ingestPolyglotRepo(resolve("sample-app/src"));
    assert.deepEqual(tsIngest.languagesDetected, ["ts"]);
    assert.equal(tsOnlyRegistry.isLoaded("ts"), true);
    assert.equal(tsOnlyRegistry.isLoaded("rs"), false);
    assert.equal(tsOnlyRegistry.isLoaded("py"), false);
    assert.equal(tsOnlyRegistry.isLoaded("svelte"), false);

    // 2. Tier-2 external language plugin SHA-512 verification (valid vs tampered)
    const pluginDir = mkdtempSync(join(tmpdir(), "ket-plugin-pin-"));
    try {
      const pluginPath = join(pluginDir, "ket-lang-go.mjs");
      const pluginSrc = "export default { id: 'go', extensions: ['.go'] };\n";
      writeFileSync(pluginPath, pluginSrc, "utf8");
      const sha512 = createHash("sha512").update(pluginSrc).digest("hex");

      assert.equal(
        verifyExternalPluginDigest({
          id: "go",
          extensions: [".go"],
          entryPath: pluginPath,
          expectedSha512: sha512,
        }).ok,
        true,
      );
      writeFileSync(pluginPath, `${pluginSrc}// tampered!\n`, "utf8");
      assert.equal(
        verifyExternalPluginDigest({
          id: "go",
          extensions: [".go"],
          entryPath: pluginPath,
          expectedSha512: sha512,
        }).ok,
        false,
      );
    } finally {
      rmSync(pluginDir, { recursive: true, force: true });
    }

    // 3. Real Polyglot Tauri App (Rust src-tauri/ + Svelte src/routes/)
    const tauriRoot = mkdtempSync(join(tmpdir(), "ket-tauri-polyglot-"));
    const tauriExport = mkdtempSync(join(tmpdir(), "ket-tauri-out-"));
    try {
      mkdirSync(join(tauriRoot, "src-tauri", "src"), { recursive: true });
      mkdirSync(join(tauriRoot, "src", "routes"), { recursive: true });

      writeFileSync(
        join(tauriRoot, "src-tauri", "src", "pricing.rs"),
        [
          "/// Compute sales tax in cents.",
          "pub fn compute_tax(subtotal: i64) -> i64 {",
          "    subtotal * 8 / 100",
          "}",
          "",
        ].join("\n"),
        "utf8",
      );

      writeFileSync(
        join(tauriRoot, "src-tauri", "src", "commands.rs"),
        [
          "use crate::pricing::compute_tax;",
          "",
          "/// Tauri IPC handler for order quoting.",
          "#[tauri::command]",
          "pub fn quote_order(order_id: String, subtotal: i64) -> i64 {",
          "    let _ = order_id;",
          "    subtotal + compute_tax(subtotal)",
          "}",
          "",
        ].join("\n"),
        "utf8",
      );

      const styleBlock = "<style>\n  .panel { border: 1px solid #30363d; padding: 12px; }\n</style>";
      writeFileSync(
        join(tauriRoot, "src", "routes", "OrderPanel.svelte"),
        [
          '<script lang="ts">',
          'import { invoke } from "@tauri-apps/api/core";',
          "",
          "export function formatQuote(cents: number): string {",
          '  return "$" + (cents / 100).toFixed(2);',
          "}",
          "",
          "export async function submitOrder(orderId: string, subtotal: number): Promise<string> {",
          '  const total = await invoke<number>("quote_order", { order_id: orderId, subtotal });',
          "  return formatQuote(total);",
          "}",
          "</script>",
          "",
          '<div class="panel">',
          "  <span>{formatQuote(1000)}</span>",
          '  <button on:click={() => submitOrder("ord-1", 1000)}>Place Order</button>',
          "</div>",
          "",
          styleBlock,
          "",
        ].join("\n"),
        "utf8",
      );

      const registry = createDefaultLanguageRegistry();
      const ingested = await registry.ingestPolyglotRepo(tauriRoot);
      assert.deepEqual(ingested.languagesDetected, ["rs", "svelte"]);
      assert.equal(registry.isLoaded("rs"), true);
      assert.equal(registry.isLoaded("svelte"), true);
      assert.equal(registry.isLoaded("py"), false);
      assert.equal(ingested.polyglotResourcesLinked, 1);

      const baseGraph = ingested.graph;
      const tauriNode = baseGraph.getNode("tauri_cmd_quote_order");
      assert.ok(tauriNode, "Expected first-class tauri_cmd_quote_order resource node");
      assert.equal(tauriNode.kind, "tauri_command");

      const rustCmdNode = [...baseGraph.nodes.values()].find(
        (n) => n.language === "rs" && n.name === "quote_order",
      )!;
      const svelteSubmitNode = [...baseGraph.nodes.values()].find(
        (n) => n.language === "svelte" && n.name === "submitOrder",
      )!;
      assert.ok(
        rustCmdNode.edges.some((e) => e.to === tauriNode.id && e.kind === "implements"),
        "Expected Rust handler -> tauri_command `implements` edge",
      );
      assert.ok(
        svelteSubmitNode.edges.some((e) => e.to === tauriNode.id && e.kind === "uses_resource"),
        "Expected Svelte caller -> tauri_command `uses_resource` edge",
      );

      const rsAdapter = await registry.getAdapter("rs");
      const svAdapter = await registry.getAdapter("svelte");

      // 4. Rust Commutation + real `rustc 1.97.0` compilation & witness execution!
      const rustTaxNode = [...baseGraph.nodes.values()].find(
        (n) => n.language === "rs" && n.name === "compute_tax",
      )!;
      const pRustRename: CausalPatch = {
        id: "p_rs_rename",
        author: "agent-rust-a",
        intent: "Rename compute_tax -> calculate_sales_tax",
        baseFrontier: "F0",
        parents: [],
        assumes: [],
        mutates: [{ kind: "RenameSymbol", nodeId: rustTaxNode.id, newName: "calculate_sales_tax" }],
        witnesses: [],
      };
      const pRustMutate: CausalPatch = {
        id: "p_rs_rate",
        author: "agent-rust-b",
        intent: "Update tax rate from 8% to 10%",
        baseFrontier: "F0",
        parents: [],
        assumes: [],
        mutates: [
          {
            kind: "MutateBody",
            nodeId: rustTaxNode.id,
            newBody: "pub fn @{self}(subtotal: i64) -> i64 {\n    subtotal * 10 / 100\n}",
            newEdges: [],
          },
        ],
        witnesses: [],
      };
      const rsMerged = applyPatchSet(baseGraph, [pRustRename, pRustMutate]);
      assert.equal(rsMerged.superpositions.length, 0);
      assert.equal(rsMerged.causalConflicts.length, 0);

      // Verify auto-rewritten `use crate::pricing::calculate_sales_tax;` and real rustc + witness!
      const rsProj = rsAdapter.project(rsMerged.graph);
      const cmdMod = rsProj.find((m) => m.moduleName === "commands")!;
      assert.ok(cmdMod.code.includes("use crate::pricing::calculate_sales_tax;"));
      assert.ok(cmdMod.code.includes("calculate_sales_tax(subtotal)"));
      assert.ok(cmdMod.code.includes("#[tauri::command]"));

      const rustVerify = await rsAdapter.verify(rsMerged.graph, [
        {
          id: "w_rust_quote_10pct",
          description: "quote_order applies 10% calculate_sales_tax",
          targetNodes: [rustCmdNode.id],
          code: `assert_eq!(@{${rustCmdNode.id}}("ord-1".to_string(), 1000), 1100);`,
        },
      ]);
      assert.equal(rustVerify.ok, true, `Rust verify failed: ${JSON.stringify(rustVerify)}`);
      assert.equal(rustVerify.witnessResults.length, 1);
      assert.equal(rustVerify.witnessResults[0]!.passed, true);

      // 5. Svelte Rename Commutation + Lossless Markup/Style CST + real `tsc` verification!
      const svFormatNode = [...baseGraph.nodes.values()].find(
        (n) => n.language === "svelte" && n.name === "formatQuote",
      )!;
      const svMerged = applyPatchSet(rsMerged.graph, [
        {
          id: "p_sv_rename",
          author: "agent-ui",
          intent: "Rename formatQuote -> renderQuoteLabel",
          baseFrontier: "F1",
          parents: [],
          assumes: [],
          mutates: [{ kind: "RenameSymbol", nodeId: svFormatNode.id, newName: "renderQuoteLabel" }],
          witnesses: [],
        },
      ]);
      const svProj = svAdapter.project(svMerged.graph)[0]!;
      assert.ok(svProj.code.includes("return renderQuoteLabel(total);"));
      assert.ok(svProj.code.includes("<span>{renderQuoteLabel(1000)}</span>"));
      assert.ok(svProj.code.includes(styleBlock), "Expected Svelte <style> preserved byte-for-byte");

      const svVerify = await svAdapter.verify(svMerged.graph, []);
      assert.equal(svVerify.ok, true, `Svelte tsc verify failed: ${JSON.stringify(svVerify.typeErrors)}`);

      // 6. Rust & Svelte A ⊕ B Superpositions on concurrent same-function edits
      const rsEdit1 = await rsAdapter.bindEdit(baseGraph, {
        module: "pricing",
        targetNodeId: rustTaxNode.id,
        code: "pub fn compute_tax(subtotal: i64) -> i64 {\n    subtotal * 9 / 100\n}",
      });
      const rsEdit2 = await rsAdapter.bindEdit(baseGraph, {
        module: "pricing",
        targetNodeId: rustTaxNode.id,
        code: "pub fn compute_tax(subtotal: i64) -> i64 {\n    subtotal * 12 / 100\n}",
      });
      const rsSup = applyPatchSet(baseGraph, [
        { id: "p_rs_s1", author: "a", intent: "9%", baseFrontier: "F0", parents: [], assumes: rsEdit1.assumes, mutates: rsEdit1.ops, witnesses: [] },
        { id: "p_rs_s2", author: "b", intent: "12%", baseFrontier: "F0", parents: [], assumes: rsEdit2.assumes, mutates: rsEdit2.ops, witnesses: [] },
      ]);
      assert.equal(rsSup.superpositions.length, 1);
      assert.equal(rsSup.superpositions[0]!.nodeId, rustTaxNode.id);

      // 7. Issue #7: Cross-Language Rust <-> Svelte CausalConflict on Tauri IPC signature change!
      const rustBreakingEdit = await rsAdapter.bindEdit(baseGraph, {
        module: "commands",
        targetNodeId: rustCmdNode.id,
        code: [
          "#[tauri::command]",
          "pub fn quote_order(order_id: String, subtotal: i64, currency: String) -> i64 {",
          "    let _ = (order_id, currency);",
          "    subtotal + compute_tax(subtotal)",
          "}",
        ].join("\n"),
      });
      assert.ok(
        rustBreakingEdit.ops.some(
          (o) => o.kind === "ChangeContract" && o.nodeId === "tauri_cmd_quote_order",
        ),
        "Expected Rust #[tauri::command] signature change to auto-emit ChangeContract on tauri_cmd_quote_order",
      );

      const svelteConcurrentEdit = await svAdapter.bindEdit(baseGraph, {
        module: svelteSubmitNode.module,
        targetNodeId: svelteSubmitNode.id,
        code: [
          "export async function submitOrder(orderId: string, subtotal: number): Promise<string> {",
          '  const total = await invoke<number>("quote_order", { order_id: orderId, subtotal });',
          '  return "Total: " + formatQuote(total);',
          "}",
        ].join("\n"),
      });
      assert.ok(
        svelteConcurrentEdit.assumes.some(
          (a) => a.kind === "contract" && a.nodeId === "tauri_cmd_quote_order",
        ),
        "Expected Svelte invoke() edit to auto-assume tauri_cmd_quote_order contract",
      );

      const crossLangRes = applyPatchSet(baseGraph, [
        {
          id: "p_rust_break_ipc",
          author: "agent-rust",
          intent: "Add required currency arg to quote_order Tauri command",
          baseFrontier: "F0",
          parents: [],
          assumes: rustBreakingEdit.assumes,
          mutates: rustBreakingEdit.ops,
          witnesses: [],
        },
        {
          id: "p_svelte_old_ipc",
          author: "agent-svelte",
          intent: "Prefix quote label using old quote_order IPC contract",
          baseFrontier: "F0",
          parents: [],
          assumes: svelteConcurrentEdit.assumes,
          mutates: svelteConcurrentEdit.ops,
          witnesses: [],
        },
      ]);
      assert.equal(
        crossLangRes.causalConflicts.length,
        1,
        "Expected deterministic cross-language Rust <-> Svelte CausalConflict on Tauri IPC break!",
      );
      assert.equal(crossLangRes.causalConflicts[0]!.assumption.kind, "contract");
      if (crossLangRes.causalConflicts[0]!.assumption.kind === "contract") {
        assert.equal(crossLangRes.causalConflicts[0]!.assumption.nodeId, "tauri_cmd_quote_order");
      }
      assert.equal(crossLangRes.causalConflicts[0]!.patchId, "p_svelte_old_ipc");

      // Unrelated Svelte edit commutes cleanly with the Rust IPC signature change!
      const svelteUnrelated = await svAdapter.bindEdit(baseGraph, {
        module: svFormatNode.module,
        targetNodeId: svFormatNode.id,
        code: 'export function formatQuote(cents: number): string {\n  return "USD $" + (cents / 100).toFixed(2);\n}',
      });
      const unrelatedRes = applyPatchSet(baseGraph, [
        {
          id: "p_rust_break_ipc_2",
          author: "agent-rust",
          intent: "Add currency param",
          baseFrontier: "F0",
          parents: [],
          assumes: rustBreakingEdit.assumes,
          mutates: rustBreakingEdit.ops,
          witnesses: [],
        },
        {
          id: "p_svelte_unrelated",
          author: "agent-svelte",
          intent: "Update currency prefix",
          baseFrontier: "F0",
          parents: [],
          assumes: svelteUnrelated.assumes,
          mutates: svelteUnrelated.ops,
          witnesses: [],
        },
      ]);
      assert.equal(unrelatedRes.causalConflicts.length, 0);
      assert.equal(unrelatedRes.superpositions.length, 0);

      // 8. Export unified polyglot graph back to disk
      const exported = await registry.exportPolyglotGraph(svMerged.graph, tauriExport);
      assert.equal(exported.length, 3);
      assert.ok(readFileSync(join(tauriExport, "src-tauri", "src", "commands.rs"), "utf8").includes("#[tauri::command]"));
      assert.ok(readFileSync(join(tauriExport, "src", "routes", "OrderPanel.svelte"), "utf8").includes("renderQuoteLabel"));
    } finally {
      rmSync(tauriRoot, { recursive: true, force: true });
      rmSync(tauriExport, { recursive: true, force: true });
    }
  });
});
