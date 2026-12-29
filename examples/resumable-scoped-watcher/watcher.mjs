import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { pathToFileURL } from "node:url";
import { connectAgent } from "../../sdk/typescript/index.ts";

export function scopeResourceUri(scope) {
  if (scope.symbol) return `ket://symbol/${scope.symbol}`;
  if (scope.goalId) return `ket://goal/${scope.goalId}`;
  if (scope.track) return `ket://track/${scope.track}`;
  return "ket://frontier";
}

/**
 * Push-driven, zero-poll resumable scoped watcher built on MCP resource subscriptions
 * and bounded `ket_changes` deltas. Tracks event cursor separately from semantic Frontier
 * and exposes explicit stale state until authorized snapshot reconciliation completes.
 */
export function createResumableWatcher({
  scope,
  limit = 32,
  maxBytes = 65536,
  onStateChange = () => {},
  onActionable = async () => {},
}) {
  const watchedUri = scopeResourceUri(scope);
  const seenEventIds = new Set();
  let state = "uninitialized";
  let staleReason = null;
  let cursor = null;
  let cursorSeq = 0;
  let frontier = null;
  let merkleRoot = null;
  let nodes = new Map();
  let status = {};
  let reconcileCount = 0;
  let deltaCount = 0;
  let actionableCount = 0;
  let pushCount = 0;
  let inFlight = Promise.resolve();
  let agent = null;

  function setState(nextState, reason = null) {
    state = nextState;
    staleReason = reason;
    onStateChange({ state, stale: state !== "synchronized", reason, cursor, frontier });
  }

  async function reconcile(reason) {
    setState("stale", reason);
    const nextNodes = new Map();
    let pageCursor = null;
    let finalPage = null;
    while (true) {
      const page = await agent.changes({
        ...scope,
        includeSnapshot: true,
        includeCode: true,
        limit,
        maxBytes,
        ...(pageCursor ? { pageCursor } : {}),
      });
      if (!page.ok) {
        nodes.clear();
        status = {};
        setState("revoked", page.reason ?? "security_rejected");
        throw new Error(`Authorized snapshot failed: ${page.reason}`);
      }
      if (page.resetRequired) {
        nextNodes.clear();
        pageCursor = null;
        continue;
      }
      for (const node of page.nodes ?? []) {
        nextNodes.set(node.nodeId, node);
      }
      finalPage = page;
      if (!page.hasMore || !page.nextPageCursor) break;
      pageCursor = page.nextPageCursor;
    }
    nodes = nextNodes;
    cursor = finalPage.cursor;
    cursorSeq = finalPage.cursorSeq;
    frontier = finalPage.frontier;
    merkleRoot = finalPage.merkleRoot;
    status = finalPage.status ?? {};
    reconcileCount += 1;
    setState("synchronized", null);
    return finalPage;
  }

  async function catchUp(triggerMeta = {}) {
    const receivedAt = performance.now();
    let pageCursor = null;
    const changedNodes = [];
    const removedNodeIds = [];
    const verificationChanges = [];
    const proposalChanges = [];
    const events = [];
    let finalPage = null;

    while (true) {
      const page = await agent.changes({
        ...scope,
        sinceCursor: cursor,
        sinceFrontier: frontier,
        sinceMerkleRoot: merkleRoot,
        includeCode: true,
        includeEvents: true,
        limit,
        maxBytes,
        ...(pageCursor ? { pageCursor } : {}),
      });
      if (!page.ok) {
        nodes.clear();
        status = {};
        setState("revoked", page.reason ?? "security_rejected");
        return { kind: "revoked", reason: page.reason };
      }
      if (page.resetRequired) {
        await reconcile(page.resetReason ?? "reset_required");
        return { kind: "reconciled", reason: page.resetReason, frontier, cursor };
      }
      for (const nid of page.removedNodeIds ?? []) {
        nodes.delete(nid);
        removedNodeIds.push(nid);
      }
      for (const node of page.changedNodes ?? []) {
        const clean = { ...node };
        delete clean.changeKind;
        nodes.set(node.nodeId, clean);
        changedNodes.push(node);
      }
      for (const ev of page.events ?? []) {
        if (!seenEventIds.has(ev.eventId)) {
          seenEventIds.add(ev.eventId);
          events.push(ev);
        }
      }
      for (const vc of page.verificationChanges ?? []) verificationChanges.push(vc);
      for (const pc of page.proposalChanges ?? []) proposalChanges.push(pc);
      if (page.status) status = page.status;
      finalPage = page;
      if (!page.hasMore || !page.nextPageCursor) break;
      pageCursor = page.nextPageCursor;
    }

    cursor = finalPage.cursor;
    cursorSeq = finalPage.cursorSeq;
    frontier = finalPage.frontier;
    merkleRoot = finalPage.merkleRoot;
    deltaCount += 1;
    setState("synchronized", null);

    const actionable =
      changedNodes.length > 0 ||
      removedNodeIds.length > 0 ||
      verificationChanges.length > 0 ||
      proposalChanges.length > 0;
    if (actionable) {
      actionableCount += 1;
      await onActionable({
        frontier,
        frontierChanged: finalPage.frontierChanged,
        cursor,
        cursorSeq,
        changedNodes,
        removedNodeIds,
        verificationChanges,
        proposalChanges,
        events,
        status,
        triggerMeta,
        deltaReadyMs: performance.now() - receivedAt,
      });
    }
    return {
      kind: "delta",
      actionable,
      frontier,
      frontierChanged: finalPage.frontierChanged,
      cursor,
      cursorSeq,
      changedNodes,
      removedNodeIds,
      verificationChanges,
      proposalChanges,
    };
  }

  function enqueue(fn) {
    inFlight = inFlight.then(fn, fn);
    return inFlight;
  }

  async function start(connectOptions) {
    agent = await connectAgent({
      ...connectOptions,
      onConnectionStateChange: (ev) => {
        if (ev.state === "reconnecting" || ev.state === "disconnected") {
          setState("stale", `connection_${ev.state}`);
        } else if (ev.state === "connected" && (ev.reconnected || ev.refreshRequired)) {
          setState("stale", "reconnected");
          enqueue(() => catchUp({ reason: "reconnected" }));
        }
      },
      onUpdate: (uri, meta) => {
        if (uri !== watchedUri) return;
        pushCount += 1;
        if (meta?.stale || meta?.resetRequired || meta?.reason === "reconnected") {
          setState("stale", meta.reason ?? "notification_reset");
        }
        enqueue(() => catchUp(meta ?? { uri }));
      },
    });
    await agent.request("resources/subscribe", { uri: watchedUri });
    await reconcile("bootstrap");
    return {
      agent,
      watchedUri,
      reconcile,
      catchUp: () => enqueue(() => catchUp({ reason: "manual" })),
      flush: () => inFlight,
      snapshot: () => ({
        state,
        stale: state !== "synchronized",
        staleReason,
        cursor,
        cursorSeq,
        frontier,
        merkleRoot,
        nodes: Object.fromEntries(nodes),
        status,
        stats: {
          polls: 0,
          pushCount,
          deltaCount,
          reconcileCount,
          actionableCount,
        },
      }),
      close: () => agent.close(),
    };
  }

  return { start };
}

export async function runDemo({ ket }) {
  const root = resolve(import.meta.dirname, "../..");
  const dir = mkdtempSync(join(tmpdir(), "ket-watcher-demo-"));
  const repo = join(dir, "repo");
  const env = {
    HOME: dir,
    KET_HOME: join(dir, "home"),
    PATH: process.env.PATH ?? "",
    KET_TSC_CMD: join(root, "sdk/typescript/node_modules/.bin/tsc"),
    KET_TRUST_PROJECT_RUNNERS: "1",
  };
  const cli = (...args) =>
    execFileSync(ket, args, { cwd: repo, env, timeout: 60000, encoding: "utf8" }).trim();

  let daemon;
  let watcherHandle;
  let publisher;
  try {
    mkdirSync(join(repo, "src"), { recursive: true });
    writeFileSync(
      join(repo, "src/pricing.ts"),
      "export function taxRate(): number {\n  return 0.08;\n}\n",
    );
    writeFileSync(
      join(repo, "src/orders.ts"),
      "import { taxRate } from './pricing';\nexport function orderTax(amount: number): number {\n  return amount * taxRate();\n}\n",
    );
    writeFileSync(
      join(repo, "src/unrelated.ts"),
      "export function noise(): number {\n  return 1;\n}\n",
    );
    cli("init", "--tracks", "dev");
    cli("daemon", "start", ".", "--profile", "agent");
    daemon = JSON.parse(readFileSync(join(repo, ".ket/daemon.json"), "utf8"));

    const provision = (actor) => {
      const key = join(dir, `${actor}.key`);
      const cert = join(dir, `${actor}.cert`);
      cli("actor", "keygen", actor, "--key", key, "--public-out", `${key}.pub`);
      cli(
        "cert",
        "issue",
        actor,
        "--public-key",
        `${key}.pub`,
        "--out",
        cert,
        "--allowed-modules",
        "src__pricing,src__orders,src__unrelated",
        "--allowed-read-modules",
        "src__pricing,src__orders,src__unrelated",
        "--allowed-tracks",
        "dev",
        "--ttl",
        "3600",
      );
      return { key, cert };
    };
    const watcherCreds = provision("watcher");
    const pubCreds = provision("publisher");

    let commitDoneAt = 0;
    let reactedResolve;
    const reactedPromise = new Promise((res) => {
      reactedResolve = res;
    });

    const watcher = createResumableWatcher({
      scope: { symbol: "src__pricing::taxRate" },
      onActionable: async (delta) => {
        const actionableAt = performance.now();
        reactedResolve({
          actionableAt,
          deltaReadyMs: delta.deltaReadyMs,
          frontier: delta.frontier,
          cursorSeq: delta.cursorSeq,
          changedSymbols: delta.changedNodes.map((n) => n.symbol),
          updatedCode: delta.changedNodes[0]?.code ?? "",
        });
      },
    });
    watcherHandle = await watcher.start({
      ket,
      daemon: daemon.addr,
      token: daemon.token,
      key: watcherCreds.key,
      cert: watcherCreds.cert,
    });

    publisher = await connectAgent({
      ket,
      daemon: daemon.addr,
      token: daemon.token,
      key: pubCreds.key,
      cert: pubCreds.cert,
    });

    await publisher.call("ket_read", { symbol: "src__unrelated::noise" });
    const irr = await publisher.call("ket_land", {
      symbol: "src__unrelated::noise",
      edits: [{ old: "return 1;", new: "return 2;" }],
      intent: "Irrelevant edit outside watched symbol",
    });
    assert.equal(irr.ok, true);
    await new Promise((r) => setTimeout(r, 120));
    assert.equal(
      watcherHandle.snapshot().stats.pushCount,
      0,
      "Irrelevant edit must not trigger scoped push notifications",
    );

    await publisher.call("ket_read", { symbol: "src__pricing::taxRate" });
    const rel = await publisher.call("ket_land", {
      symbol: "src__pricing::taxRate",
      edits: [{ old: "0.08", new: "0.10" }],
      intent: "Update watched taxRate",
    });
    commitDoneAt = performance.now();
    assert.equal(rel.ok, true);

    const rawReaction = await Promise.race([
      reactedPromise,
      new Promise((_, rej) => setTimeout(() => rej(new Error("Watcher timed out")), 10000)),
    ]);
    const reaction = {
      deliveryToActionableMs: Number(
        Math.max(rawReaction.actionableAt - commitDoneAt, rawReaction.deltaReadyMs).toFixed(2),
      ),
      frontier: rawReaction.frontier,
      cursorSeq: rawReaction.cursorSeq,
      changedSymbols: rawReaction.changedSymbols,
      updatedCode: rawReaction.updatedCode,
    };
    assert(reaction.updatedCode.includes("0.10"));
    const finalSnapshot = watcherHandle.snapshot();
    assert.equal(finalSnapshot.stats.polls, 0);
    assert.equal(finalSnapshot.stats.pushCount, 1);
    assert.equal(finalSnapshot.stats.actionableCount, 1);

    return {
      ok: true,
      watchedUri: watcherHandle.watchedUri,
      reaction,
      stats: finalSnapshot.stats,
    };
  } finally {
    if (publisher) publisher.close();
    if (watcherHandle) watcherHandle.close();
    try {
      if (daemon) cli("daemon", "stop");
    } finally {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
    }
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { values } = parseArgs({
    args: process.argv.slice(2),
    options: {
      demo: { type: "boolean" },
      ket: { type: "string" },
      daemon: { type: "string" },
      cert: { type: "string" },
      key: { type: "string" },
      symbol: { type: "string" },
      goal: { type: "string" },
      track: { type: "string" },
    },
  });
  const ket = values.ket ?? process.env.KET_BIN ?? "ket";
  if (values.demo) {
    const out = await runDemo({ ket });
    console.log(JSON.stringify(out, null, 2));
  } else {
    assert(values.daemon && values.cert && values.key, "Pass --demo or --daemon --cert --key");
    const scope = values.symbol
      ? { symbol: values.symbol }
      : values.goal
        ? { goalId: values.goal }
        : values.track
          ? { track: values.track }
          : {};
    const watcher = createResumableWatcher({
      scope,
      onStateChange: (st) => console.error(JSON.stringify({ event: "state", ...st })),
      onActionable: async (delta) => console.log(JSON.stringify({ event: "actionable", ...delta })),
    });
    const handle = await watcher.start({
      ket,
      daemon: values.daemon,
      cert: values.cert,
      key: values.key,
    });
    process.on("SIGINT", () => {
      handle.close();
      process.exit(0);
    });
  }
}
