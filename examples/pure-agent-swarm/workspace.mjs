import { EventEmitter } from "node:events";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { connectAgent } from "../../sdk/typescript/index.ts";

const root = resolve(import.meta.dirname, "../..");
const ket = resolve(process.env.KET_BIN ?? join(root, "target/debug/ket"));
const json = file => JSON.parse(readFileSync(file, "utf8"));

export async function withWorkspace(run) {
  const dir = mkdtempSync(join(tmpdir(), "ket-swarm-"));
  const cwd = join(dir, "repo");
  const agents = [];
  // The SDK inherits process.env. Keep provider keys and ambient Ket authority out of all children.
  const originalEnv = process.env;
  process.env = {
    HOME: dir, KET_HOME: join(dir, "home"), KET_TRUST_PROJECT_RUNNERS: "1",
    PATH: originalEnv.PATH,
    KET_TSC_CMD: join(root, "benchmarks/node_modules/.bin/tsc"),
  };
  // Node can inherit the native environment when env is omitted, even after replacing process.env.
  const cli = (...args) => execFileSync(ket, args, {
    cwd, env: { ...process.env }, encoding: "utf8", timeout: 30000,
  }).trim();
  let started = false;
  try {
    mkdirSync(join(cwd, "src"), { recursive: true });
    for (const name of ["models", "pricing", "orders", "customers", "ledger"]) {
      const file = "src/" + name + ".ts";
      copyFileSync(join(root, "tests/fixtures/typescript/basic", name + ".ts"), join(cwd, file));
    }
    cli("init", "--tracks", "dev,staging");
    cli("track", "create", "qa", "--integrate-from", "dev", "--require-approval");
    cli("track", "create", "preview", "--integrate-from", "dev");
    const configPath = join(cwd, ".ket/config.json");
    const config = json(configPath);
    config.tests = { behavioralProbes: [{
      id: "vat-quantities", kind: "command", runAsBackgroundProbe: false,
      requireOnIntegrateTracks: ["staging", "qa"],
      command: ["node", "--input-type=module", "-e", `
        import { createHash } from 'node:crypto';
        import { placeOrder } from './src/orders.ts';
        const receipt = placeOrder("1", "c1", [{sku:"a",quantity:1,unitPriceCents:103}]);
        if (receipt.taxCents !== 21 || receipt.totalCents !== 124 || receipt.taxRegion !== "EU")
          throw Error("EU VAT must round 20.6 cents to 21 and label the receipt");
        const signature = createHash("sha256").update("EU:1:c1:124").digest("hex").slice(0, 16);
        if (receipt.signature !== signature) throw Error("Missing EU signature prefix");
        let rejected = false;
        try { placeOrder("2", "c1", [{sku:"a",quantity:-1,unitPriceCents:103}]); }
        catch (error) { rejected = error.message === "Negative quantity"; }
        if (!rejected) throw Error("Reject negative quantities");
        // Leave a review window after the assertions for the review-first demonstration.
        await new Promise(resolve => setTimeout(resolve, 5000));
      `],
    }] };
    writeFileSync(configPath, JSON.stringify(config));

    function mint(actor, modules, tracks, options = [], ttl = "900") {
      const key = join(dir, actor + ".key");
      const cert = join(dir, actor + ".cert");
      cli("actor", "keygen", actor, "--key", key, "--public-out", key + ".pub");
      cli("cert", "issue", actor, "--public-key", key + ".pub", "--out", cert,
        "--allowed-modules", modules, "--allowed-tracks", tracks, "--ttl", ttl, ...options);
      console.log("cert", actor, modules, tracks);
      return { key, cert };
    }
    // Attenuation requires the issuer to cover every child. Never connect an
    // issuer proxy. The planner uses a separate credential with no writable nodes.
    const modules = "src__models,src__pricing,src__orders,src__ledger";
    const issuer = mint("issuer", modules, "dev", ["--can-issue-certs", "--pinned-goal-id", "eu-vat"]);
    const credentials = {
      planner: mint("planner", "none", "dev", ["--allowed-nodes", "none"]),
      submitter: mint("submitter", modules, "dev,staging,qa,preview", ["--allowed-nodes", "none", "--can-approve-tracks", "preview"]),
      reviewer: mint("reviewer", modules, "dev,staging,qa", ["--allowed-nodes", "none", "--can-approve-proposals", "--can-approve-tracks", "staging,qa"]),
    };
    for (const [actor, module] of Object.entries({
      contract: "models", checkout: "orders", receipts: "ledger", rate: "pricing", rounding: "pricing",
    })) {
      credentials[actor] = mint(actor, "src__" + module, "dev", [
        "--issuer-key", issuer.key, "--issuer-cert", issuer.cert, "--pinned-goal-id", "eu-vat",
      ], "720");
    }
    cli("daemon", "start", ".", "--profile", "full");
    started = true;
    const { addr, token } = json(join(cwd, ".ket/daemon.json"));
    const updates = new EventEmitter();
    const clients = {};
    for (const [actor, files] of Object.entries(credentials)) {
      const client = await connectAgent({ ket, daemon: addr, token, ...files, onUpdate: uri => updates.emit(uri) });
      agents.push(client);
      clients[actor] = client;
    }
    await run({ updates, clients, addr, token, cli, reviewer: credentials.reviewer });
    const report = cli("fsck");
    assert.match(report, /signed entries 7\b/);
    console.log(report);
  } finally {
    for (const agent of agents) agent.close();
    try {
      if (started) cli("daemon", "stop");
    } finally {
      process.env = originalEnv;
      rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
    }
  }
}

export function checked(result) {
  assert.notEqual(result.ok, false, JSON.stringify(result).slice(0, 1600));
  return result;
}
