import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { EventEmitter, once } from "node:events";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { connectAgent } from "./dist/index.js";

const HERE = dirname(fileURLToPath(import.meta.url));

test("failure to start a local signer rejects initialization", async () => {
  await assert.rejects(connectAgent({
    ket: "nonexistent-ket-binary", daemon: "http://127.0.0.1:4173", cert: "agent.cert", key: "agent.key",
  }), { code: "ENOENT" });
});

test("signed SDK edits publish settled changes and block failing probes before publication", {
  skip: !process.env.KET_BIN, timeout: 45_000,
}, async t => {
  const ket = resolve(process.env.KET_BIN);
  const dir = mkdtempSync(join(tmpdir(), "ket-client-"));
  const cwd = join(dir, "repo");
  const env = { ...process.env, KET_HOME: join(dir, "home") };
  delete env.KET_SIGNING_KEY;
  delete env.KET_DAEMON_TOKEN;
  const run = (...args) => execFileSync(ket, args, { cwd, env });
  mkdirSync(cwd);
  let daemon;
  t.after(async () => {
    if (daemon && daemon.exitCode === null && daemon.signalCode === null) {
      const exited = once(daemon, "exit");
      daemon.kill();
      await exited;
    }
    rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
  });
  writeFileSync(join(cwd, "m.py"), "def price():\n    return 0\n");
  const key = join(dir, "agent.key");
  const cert = join(dir, "agent.cert");
  const pub = join(dir, "agent.pub");
  run("init");
  run("actor", "keygen", "agent", "--key", key, "--public-out", pub);
  run("cert", "issue", "agent", "--public-key", pub, "--out", cert);
  const configPath = join(cwd, ".ket/config.json");
  const config = JSON.parse(readFileSync(configPath, "utf8"));
  config.tests = { probes: [[process.platform === "win32" ? "python" : "python3", "-c", "from m import price; assert price() >= 0"]] };
  writeFileSync(configPath, JSON.stringify(config));
  env.KET_TRUST_PROJECT_RUNNERS = "1";
  daemon = spawn(ket, ["daemon", "start", "--foreground", ".", "--port", "0", "--profile", "agent"], { cwd, env });
  let descriptor;
  for (let i = 0; i < 200 && !descriptor; i++) {
    try {
      descriptor = JSON.parse(readFileSync(join(cwd, ".ket/daemon.json"), "utf8"));
    } catch (err) {
      if (err.code !== "ENOENT") throw err;
      await delay(25);
    }
  }
  assert.ok(descriptor);
  const updates = new EventEmitter();
  const frontier = once(updates, "ket://frontier");
  const statusUpdate = once(updates, "ket://status");
  const agent = await connectAgent({
    ket, daemon: descriptor.addr, token: descriptor.token, key, cert, onUpdate: uri => updates.emit(uri),
  });
  try {
    const uri = "ket://status";
    const readStatus = async () => {
      const response = await agent.request("resources/read", { uri });
      return JSON.parse(response.contents[0].text);
    };
    await agent.request("resources/subscribe", { uri });
    await agent.request("resources/subscribe", { uri: "ket://frontier" });
    const result = await agent.call("ket_land", { symbol: "price", code: "def price():\n    return 2\n" });
    assert.equal(result.status, "collapsed", JSON.stringify(result));
    assert.equal(result.finality.state, "settled");
    await Promise.all([frontier, statusUpdate]);
    const settled = await readStatus();
    assert.equal(settled.frontier, "F1");
    assert.equal(settled.finality[result.patchId].state, "settled");
    const rejected = await agent.call("ket_land", { symbol: "price", code: "def price():\n    return -1\n" });
    assert.equal(rejected.ok, false, JSON.stringify(rejected));
    assert.equal(rejected.status, "held");
    assert.equal(rejected.verification.ok, false);
    assert.equal(rejected.finality, null);
    assert.equal(rejected.frontier, settled.frontier);
    const after = await readStatus();
    assert.equal(after.frontier, settled.frontier);
    assert.deepEqual(after.finality, settled.finality);
    const node = await agent.call("ket_read", { symbol: "price" });
    assert.match(node.code, /return 2/);
    const grouped = await agent.readContext({ symbols: ["m::price"], depth: 1, limit: 8 });
    assert.equal(grouped.ok, true, JSON.stringify(grouped));
    assert.equal(grouped.view, "group");
    assert.equal(grouped.readTracked, true);
    assert.equal(grouped.items.length, 1);
    assert.match(grouped.items[0].code, /return 2/);
    const snap = await agent.changes({ symbol: "m::price", includeSnapshot: true });
    assert.equal(snap.ok, true, JSON.stringify(snap));
    assert.equal(snap.mode, "snapshot");
    assert.equal(snap.stale, false);
    assert.equal(snap.nodes.length, 1);
    assert.match(snap.cursor, /^evt:v1:/);
    const [r1, r2, r3, r4] = await Promise.all([
      agent.call("ket_read", { symbol: "price" }),
      agent.readContext({ symbols: ["m::price"], depth: 0 }),
      agent.changes({ symbol: "m::price", sinceCursor: snap.cursor }),
      agent.request("ping", {}),
    ]);
    assert.equal(r1.ok, true);
    assert.equal(r2.ok, true);
    assert.equal(r3.ok, true, JSON.stringify(r3));
    assert.equal(r3.mode, "delta");
    assert.deepEqual(r4, {});
    assert.match(run("fsck").toString(), /signed entries 1\b/);
  } finally {
    agent.close();
  }
});

test("Web Review UI app.js reconnects with bounded backoff on clean SSE EOF and refreshes state", async () => {
  const appJsPath = resolve(HERE, "../../crates/ket-daemon/src/server/ui/app.js");
  const appJs = readFileSync(appJsPath, "utf8");

  const makeEl = id => {
    const classes = new Set();
    return {
      id,
      textContent: "",
      innerHTML: "",
      value: "",
      title: "",
      open: false,
      modalShown: 0,
      children: [],
      dataset: {},
      className: "",
      classList: {
        add: (...c) => c.forEach(x => classes.add(x)),
        remove: (...c) => c.forEach(x => classes.delete(x)),
        toggle: (c, f) => (f ? classes.add(c) : classes.delete(c)),
      },
      prepend(child) {
        this.children.unshift(child);
      },
      removeChild(child) {
        const idx = this.children.indexOf(child);
        if (idx >= 0) this.children.splice(idx, 1);
      },
      get lastChild() {
        return this.children[this.children.length - 1];
      },
      addEventListener() {},
      querySelectorAll() {
        return [];
      },
      setAttribute() {},
      getAttribute() {
        return "";
      },
      showModal() {
        this.open = true;
        this.modalShown += 1;
      },
      close() {
        this.open = false;
      },
    };
  };

  const elements = new Map();
  const getEl = id => {
    if (!elements.has(id)) elements.set(id, makeEl(id));
    return elements.get(id);
  };

  let nextTimerId = 1;
  const timers = new Map();
  const scheduledDelays = [];
  const fakeSetTimeout = (fn, ms) => {
    const id = nextTimerId++;
    scheduledDelays.push(ms);
    timers.set(id, fn);
    return id;
  };
  const fakeClearTimeout = id => {
    timers.delete(id);
  };
  const flushNextTimer = async () => {
    const first = timers.entries().next();
    assert.ok(!first.done, "expected a scheduled SSE reconnect timer");
    const [id, fn] = first.value;
    timers.delete(id);
    fn();
    await delay(20);
  };

  let stateFetches = 0;
  let sseFetches = 0;
  const sseRequestHeaders = [];
  let releaseSecondStreamEof;
  const secondStreamEofGate = new Promise(resolveGate => {
    releaseSecondStreamEof = resolveGate;
  });
  const encoder = new TextEncoder();

  const fakeFetch = async (path, opts) => {
    if (path === "/api/ui/state") {
      stateFetches += 1;
      return {
        status: 200,
        ok: true,
        text: async () =>
          JSON.stringify({
            frontier: `F${stateFetches}`,
            merkleRoot: "a".repeat(64),
            nodeCount: 1,
            tips: [],
            pendingPatches: [],
            superpositions: [],
            causalConflicts: [],
            auditLog: { integrity: { ok: true, checkedEntries: 0 }, entries: [] },
            tracks: { tracks: [], proposals: [] },
            narrative: { entries: [], goals: {} },
            actors: [],
          }),
      };
    }
    if (path === "/events") {
      sseFetches += 1;
      sseRequestHeaders.push((opts && opts.headers) || {});
      if (sseFetches === 1) {
        let step = 0;
        return {
          status: 200,
          ok: true,
          body: {
            getReader() {
              return {
                async read() {
                  step += 1;
                  if (step === 1) {
                    const ev = JSON.stringify({
                      schemaVersion: 1,
                      seq: 3,
                      eventId: "evt_connected_3",
                      type: "stream.connected",
                      timestampUnixSecs: 1766900000,
                      tenant: "local",
                      payload: { frontier: "F1", latestSeq: 3, earliestAvailableSeq: 1 },
                    });
                    return {
                      done: false,
                      value: encoder.encode(`id: 3\nevent: stream.connected\ndata: ${ev}\n\n`),
                    };
                  }
                  return { done: true, value: undefined };
                },
                cancel() {},
              };
            },
          },
        };
      }
      if (sseFetches === 2) {
        return { status: 503, ok: false, body: null };
      }
      if (sseFetches === 3) {
        let step = 0;
        return {
          status: 200,
          ok: true,
          body: {
            getReader() {
              return {
                async read() {
                  step += 1;
                  if (step === 1) {
                    const ev = JSON.stringify({
                      schemaVersion: 1,
                      seq: 4,
                      eventId: "evt_frontier_4",
                      type: "frontier.advanced",
                      timestampUnixSecs: 1766900001,
                      tenant: "local",
                      payload: { frontier: "F2", previousFrontier: "F1", tips: [] },
                    });
                    return {
                      done: false,
                      value: encoder.encode(`id: 4\nevent: frontier.advanced\ndata: ${ev}\n\n`),
                    };
                  }
                  await secondStreamEofGate;
                  return { done: true, value: undefined };
                },
                cancel() {},
              };
            },
          },
        };
      }
      return { status: 401, ok: false, body: null };
    }
    throw new Error(`Unexpected fetch path: ${path}`);
  };

  const storage = new Map();
  const context = {
    window: { location: { hash: "", pathname: "/" } },
    history: { replaceState() {} },
    sessionStorage: {
      getItem: k => storage.get(k) ?? null,
      setItem: (k, v) => storage.set(k, String(v)),
      removeItem: k => storage.delete(k),
    },
    document: {
      getElementById: getEl,
      querySelectorAll: () => [],
      createElement: tag => makeEl(tag),
    },
    fetch: fakeFetch,
    AbortController,
    TextDecoder,
    URL,
    Date,
    Math,
    JSON,
    Number,
    String,
    Object,
    Array,
    Error,
    setTimeout: fakeSetTimeout,
    clearTimeout: fakeClearTimeout,
  };

  vm.runInNewContext(appJs, context, { filename: "app.js" });
  await delay(30);

  const pill = getEl("sse-pill");
  assert.equal(sseFetches, 1);
  assert.equal(stateFetches, 1);
  assert.equal(pill.textContent, "SSE: Reconnecting");
  assert.equal(pill.className, "pill pill-warn");
  assert.equal(timers.size, 1);
  assert.ok(scheduledDelays[0] >= 500 && scheduledDelays[0] <= 15000, `${scheduledDelays}`);

  await flushNextTimer();
  assert.equal(sseFetches, 2);
  assert.equal(pill.textContent, "SSE: Reconnecting");
  assert.equal(timers.size, 1);
  assert.ok(scheduledDelays[1] >= 500 && scheduledDelays[1] <= 15000, `${scheduledDelays}`);

  await flushNextTimer();
  assert.equal(sseFetches, 3);
  assert.equal(sseRequestHeaders[0]["Last-Event-ID"], undefined);
  assert.equal(sseRequestHeaders[1]["Last-Event-ID"], "3");
  assert.equal(sseRequestHeaders[2]["Last-Event-ID"], "3");
  assert.equal(pill.textContent, "SSE: Live");
  assert.equal(pill.className, "pill pill-ok");
  assert.ok(stateFetches >= 2, "reconnect and frontier.advanced must refresh /api/ui/state");
  assert.equal(timers.size, 0);

  releaseSecondStreamEof();
  await delay(20);
  assert.equal(pill.textContent, "SSE: Reconnecting");
  assert.equal(timers.size, 1);

  await flushNextTimer();
  assert.equal(sseFetches, 4);
  assert.equal(sseRequestHeaders[3]["Last-Event-ID"], "4");
  assert.equal(pill.textContent, "SSE: Auth Required");
  assert.equal(getEl("auth-dialog").modalShown, 1);
  assert.equal(timers.size, 0, "401 must halt reconnect attempts until user re-authenticates");
});

test("agent-proxy and TypeScript SDK surface connection state and reconnect after SSE EOF", {
  skip: !process.env.KET_BIN, timeout: 30_000,
}, async t => {
  const ket = resolve(process.env.KET_BIN);
  const dir = mkdtempSync(join(tmpdir(), "ket-sse-reconnect-"));
  const cwd = join(dir, "repo");
  const env = { ...process.env, KET_HOME: join(dir, "home") };
  delete env.KET_SIGNING_KEY;
  delete env.KET_DAEMON_TOKEN;
  const run = (...args) => execFileSync(ket, args, { cwd, env });
  mkdirSync(cwd);
  writeFileSync(join(cwd, "m.py"), "def price():\n    return 0\n");
  const key = join(dir, "agent.key");
  const cert = join(dir, "agent.cert");
  const pub = join(dir, "agent.pub");
  run("init");
  run("actor", "keygen", "agent", "--key", key, "--public-out", pub);
  run("cert", "issue", "agent", "--public-key", pub, "--out", cert);

  const token = "mock-sse-reconnect-token";
  let sseHits = 0;
  let releaseFirstSse;
  const firstSseGate = new Promise(r => {
    releaseFirstSse = r;
  });
  const openSseResponses = new Set();

  const server = http.createServer((req, res) => {
    if (req.headers.authorization !== `Bearer ${token}`) {
      res.writeHead(401).end();
      return;
    }
    if (req.method === "POST" && req.url === "/mcp") {
      let body = "";
      req.setEncoding("utf8");
      req.on("data", chunk => {
        body += chunk;
      });
      req.on("end", () => {
        const rpc = JSON.parse(body);
        if (rpc.id === undefined) {
          res.writeHead(202).end();
          return;
        }
        const payload =
          rpc.method === "initialize"
            ? {
                jsonrpc: "2.0",
                id: rpc.id,
                result: {
                  protocolVersion: "2025-06-18",
                  capabilities: { resources: { subscribe: true } },
                  serverInfo: { name: "mock-ket", version: "1.0.0" },
                },
              }
            : { jsonrpc: "2.0", id: rpc.id, result: {} };
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Mcp-Session-Id": "mock-sess-1",
        });
        res.end(JSON.stringify(payload));
      });
      return;
    }
    if (req.method === "GET" && req.url === "/mcp") {
      sseHits += 1;
      res.writeHead(200, {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache",
        Connection: "keep-alive",
      });
      if (sseHits === 1) {
        res.write(
          `data: ${JSON.stringify({
            jsonrpc: "2.0",
            method: "notifications/resources/updated",
            params: { uri: "ket://frontier" },
          })}\n\n`,
        );
        firstSseGate.then(() => res.end());
      } else {
        openSseResponses.add(res);
        res.on("close", () => openSseResponses.delete(res));
        res.write(
          `data: ${JSON.stringify({
            jsonrpc: "2.0",
            method: "notifications/resources/updated",
            params: { uri: "ket://status" },
          })}\n\n`,
        );
      }
      return;
    }
    if (req.method === "DELETE" && req.url === "/mcp") {
      for (const open of openSseResponses) open.end();
      openSseResponses.clear();
      res.writeHead(204).end();
      return;
    }
    res.writeHead(404).end();
  });

  await new Promise(resolveListen => server.listen(0, "127.0.0.1", resolveListen));
  const { port } = server.address();
  t.after(async () => {
    for (const open of openSseResponses) open.end();
    await new Promise(resolveClose => server.close(resolveClose));
    rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
  });

  const states = [];
  const stateEmitter = new EventEmitter();
  const updateEmitter = new EventEmitter();
  const receivedUpdates = [];

  const agent = await connectAgent({
    ket,
    daemon: `http://127.0.0.1:${port}`,
    token,
    key,
    cert,
    onUpdate: uri => {
      receivedUpdates.push(uri);
      updateEmitter.emit(uri);
    },
    onConnectionStateChange: ev => {
      states.push(ev);
      stateEmitter.emit(ev.state, ev);
    },
  });

  try {
    assert.equal(agent.connectionState, "connected");
    assert.equal(states[0]?.state, "connected");
    assert.equal(states[0]?.reconnected, false);

    await agent.request("resources/subscribe", { uri: "ket://frontier" });
    if (!receivedUpdates.includes("ket://frontier")) {
      await once(updateEmitter, "ket://frontier");
    }

    const reconnectingP = once(stateEmitter, "reconnecting");
    const reconnectedP = once(stateEmitter, "connected");
    const postReconnectStatusP = once(updateEmitter, "ket://status");
    const refreshFrontierP = once(updateEmitter, "ket://frontier");

    releaseFirstSse();

    const [reconnectingEv] = await reconnectingP;
    assert.equal(reconnectingEv.state, "reconnecting");
    assert.ok(reconnectingEv.attempt >= 1);

    const [reconnectedEv] = await reconnectedP;
    assert.equal(reconnectedEv.state, "connected");
    assert.equal(reconnectedEv.reconnected, true);
    assert.equal(reconnectedEv.refreshRequired, true);
    assert.equal(agent.connectionState, "connected");

    await refreshFrontierP;
    await postReconnectStatusP;
    assert.ok(sseHits >= 2);
  } finally {
    const disconnectedP = once(stateEmitter, "disconnected");
    agent.close();
    const [discEv] = await disconnectedP;
    assert.equal(discEv.state, "disconnected");
    assert.equal(agent.connectionState, "disconnected");
  }
});

test("CLI and replacement SDK signer replay the same signed proposal history", {
  skip: !process.env.KET_BIN, timeout: 45000,
}, async t => {
  const ket = resolve(process.env.KET_BIN);
  const dir = mkdtempSync(join(tmpdir(), "ket-revision-"));
  const cwd = join(dir, "repo");
  mkdirSync(cwd);
  const env = { ...process.env, KET_HOME: join(dir, "home") };
  delete env.KET_SIGNING_KEY;
  delete env.KET_DAEMON_TOKEN;
  const run = (...args) => execFileSync(ket, args, { cwd, env }).toString();
  const key = join(dir, "worker.key");
  const cert = join(dir, "worker.cert");
  const pub = join(dir, "worker.pub");
  writeFileSync(join(cwd,"m.py"), "def price():\n    return 0\n");
  run("init");
  run("actor", "keygen", "worker", "--key", key, "--public-out", pub);
  run("cert", "issue", "worker", "--public-key", pub, "--out", cert);
  const daemon = spawn(ket, ["daemon", "start", "--foreground", ".", "--port", "0", "--profile", "full"], { cwd, env });
  let agent;
  t.after(async () => {
    agent?.close();
    if (daemon.exitCode === null && daemon.signalCode === null) {
      const exited = once(daemon, "exit");
      daemon.kill();
      await exited;
    }
    rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
  });
  let descriptor;
  for (let i = 0; i < 200 && !descriptor; i++) {
    try {
      descriptor = JSON.parse(readFileSync(join(cwd, ".ket/daemon.json"), "utf8"));
    } catch (err) {
      if (err.code !== "ENOENT") throw err;
      await delay(25);
    }
  }
  assert.ok(descriptor);
  const connect = () => connectAgent({ ket, daemon: descriptor.addr, token: descriptor.token, key, cert });
  agent = await connect();
  const edit = await agent.call("ket_land", { symbol: "price", code: "def price():\n    return 2\n", goalId: "repair" });
  assert.equal(edit.ok, true, JSON.stringify(edit));
  run("goal", "complete", "repair");
  const slug = "repair-price";
  const created = await agent.call("ket_proposal_create", {slug, baseTrack: "dev", patchIds:[edit.patchId]});
  assert.equal(created.ok, true, JSON.stringify(created));
  const first = await agent.inspectProposal(slug);
  assert.equal(first.currentRevision, 1, JSON.stringify(first));
  const revised = await agent.reviseProposal(slug, 1, {goalId: "repair"});
  assert.equal(revised.currentRevision, 2, JSON.stringify(revised));
  const checked = await agent.call("ket_proposal_verify", { slug, expectedRevision: 2 });
  assert.equal(checked.verification, "passed", JSON.stringify(checked));
  agent.close();
  agent = await connect();
  const replay = await agent.inspectProposal(slug, first.cursor);
  const cli = JSON.parse(run("proposal","inspect",slug,"--after",String(first.cursor)));
  assert.deepEqual(replay.events,cli.events);
  assert.deepEqual(replay.timings,cli.timings);
  assert.ok(Number.isSafeInteger(replay.timings.verifiedAtMs));
  assert.deepEqual(replay.outstandingGates,cli.outstandingGates);
  assert.equal(replay.events[0].type,"proposal.revised");
  assert.equal(replay.events[0].payload.revision,2);
  assert.equal(replay.events[1].type, "proposal.verification");
  assert.deepEqual((await agent.inspectProposal(slug,replay.cursor)).events,[]);
});

test("hosted Proposal client preserves signed bytes and reconnects with an exclusive cursor", async t => {
  const { hostedProposals } = await import("./dist/index.js");
  assert.throws(() => hostedProposals("http://example.com/v1/repos/org/repo", "read"));
  const requests = [];
  const server = http.createServer(async (req, res) => {
    let body = "";
    for await (const part of req) body += part;
    requests.push([req.url, req.headers.authorization, JSON.parse(body)]);
    res.writeHead(req.headers.authorization === "Bearer read" ? 200 : 403);
    res.end(JSON.stringify({ slug: "external-x", cursor: 7 }));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  const url = `http://127.0.0.1:${server.address().port}/v1/repos/org/repo`;
  const client = hostedProposals(url, "read");
  const { slug, cursor } = await client.submit('{"signed":"a+b"}', "prod");
  await client.status(slug, cursor);
  assert.deepEqual(requests, [
    ["/v1/repos/org/repo/intake/submit", "Bearer read", { repository: "org/repo", target: "prod", bundle: '{"signed":"a+b"}' }],
    ["/v1/repos/org/repo/intake/status", "Bearer read", { slug, after: 7 }],
  ]);
  await assert.rejects(hostedProposals(url, "other").status(slug), /403/);
});
