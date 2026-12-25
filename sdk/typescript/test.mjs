import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { EventEmitter, on, once } from "node:events";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { connectAgent } from "./dist/index.js";

test("failure to start a local signer rejects initialization", async () => {
  await assert.rejects(connectAgent({
    ket: "nonexistent-ket-binary", daemon: "http://127.0.0.1:4173", cert: "agent.cert", key: "agent.key",
  }), { code: "ENOENT" });
});

test("signed SDK edits notify subscribers of settlement and rollback", {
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
  config.tests = { probes: [["python", "-c", "from m import price; assert price() >= 0"]] };
  writeFileSync(configPath, JSON.stringify(config));
  env.KET_TRUST_PROJECT_RUNNERS = "1";
  daemon = spawn(ket, ["serve-http", ".", "--port", "0", "--profile", "agent"], { cwd, env });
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
  const statusUpdates = on(updates, "ket://status", { signal: AbortSignal.timeout(30_000) });
  const agent = await connectAgent({
    ket, daemon: descriptor.addr, token: descriptor.token, key, cert, onUpdate: uri => updates.emit(uri),
  });
  try {
    const uri = "ket://status";
    const finalState = async patchId => {
      for (;;) {
        await statusUpdates.next();
        const response = await agent.request("resources/read", { uri });
        const status = JSON.parse(response.contents[0].text);
        const state = status.finality[patchId]?.state;
        if (state && state !== "tentative") return { state, frontier: status.frontier };
      }
    };
    await agent.request("resources/subscribe", { uri });
    await agent.request("resources/subscribe", { uri: "ket://frontier" });
    const result = await agent.call("ket_land", { symbol: "price", code: "def price():\n    return 2\n" });
    assert.equal(result.status, "collapsed", JSON.stringify(result));
    assert.equal(result.finality.state, "tentative");
    await frontier;
    assert.deepEqual(await finalState(result.patchId), { state: "settled", frontier: "F1" });
    const rejected = await agent.call("ket_land", { symbol: "price", code: "def price():\n    return -1\n" });
    assert.equal(rejected.finality.state, "tentative");
    assert.deepEqual(await finalState(rejected.patchId), { state: "excised", frontier: "F1" });
    const node = await agent.call("ket_read", { symbol: "price" });
    assert.match(node.code, /return 2/);
    assert.match(run("fsck").toString(), /signed entries 2/);
  } finally {
    await statusUpdates.return();
    agent.close();
  }
});
