import { execFile, execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { connectAgent } from "../../sdk/typescript/index.ts";

const root = resolve(import.meta.dirname, "../..");
const ket = resolve(process.env.KET_BIN ?? join(root, "target/debug/ket"));
const execute = promisify(execFile);
export const json = (path) => JSON.parse(readFileSync(path, "utf8"));
export const now = () => performance.now();

export async function workspace(files, run) {
  const dir = mkdtempSync(join(tmpdir(), "suite-c-"));
  const repo = join(dir, "repo");
  const original = process.env;
  const clean = {
    HOME: dir,
    KET_HOME: join(dir, "home"),
    PATH: original.PATH,
    KET_TSC_CMD: join(root, "sdk/typescript/node_modules/.bin/tsc"),
    KET_TRUST_PROJECT_RUNNERS: "1",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_EDITOR: "true",
    GIT_AUTHOR_NAME: "Suite C",
    GIT_AUTHOR_EMAIL: "suite@example.invalid",
    GIT_COMMITTER_NAME: "Suite C",
    GIT_COMMITTER_EMAIL: "suite@example.invalid",
  };
  process.env = clean;
  const options = (cwd) => ({ cwd, env: { ...clean }, timeout: 90000, encoding: "utf8" });
  const cli = (...args) => execFileSync(ket, args, options(repo)).trim();
  const command = async (cwd, bin, ...args) => {
    try {
      return (await execute(bin === "ket" ? ket : bin, args, options(cwd))).stdout;
    } catch (error) {
      if (bin === "ket" && args.includes("--json") && error.stdout?.trim().startsWith("{")) return error.stdout;
      throw error;
    }
  };
  const clients = [];
  let daemon;
  function start() {
    cli("daemon", "start", ".", "--profile", "full");
    daemon = json(join(repo, ".ket/daemon.json"));
    return daemon;
  }
  async function agent(actor, modules, tracks = "dev", flags = []) {
    const key = join(dir, actor + ".key"),
      cert = join(dir, actor + ".cert");
    cli("actor", "keygen", actor, "--key", key, "--public-out", key + ".pub");
    cli(
      "cert",
      "issue",
      actor,
      "--public-key",
      key + ".pub",
      "--out",
      cert,
      "--allowed-modules",
      modules,
      "--allowed-tracks",
      tracks,
      "--ttl",
      "3600",
      ...flags,
    );
    const client = await connectAgent({ ket, daemon: daemon.addr, token: daemon.token, key, cert });
    clients.push(client);
    return { client, cert, key };
  }
  const stats = { peakRssKiB: 0 };
  function sample() {
    const rows = execFileSync("ps", ["-axo", "pid=,ppid=,rss="], options(repo))
      .trim()
      .split("\n")
      .map((line) => line.trim().split(/\s+/).map(Number));
    const ids = new Set([process.pid, daemon?.pid]);
    for (let before = 0; before !== ids.size; ) {
      before = ids.size;
      for (const [pid, parent] of rows) if (ids.has(parent)) ids.add(pid);
    }
    const rss = rows.reduce((sum, [pid, , kb]) => sum + (ids.has(pid) ? kb : 0), 0);
    stats.peakRssKiB = Math.max(stats.peakRssKiB, rss);
  }
  let timer;
  try {
    mkdirSync(join(repo, "src"), { recursive: true });
    for (const [path, code] of Object.entries(files)) writeFileSync(join(repo, path), code);
    timer = setInterval(sample, 150);
    const result = await run({ dir, repo, cli, command, start, agent });
    sample();
    stats.diskKiB = parseInt(execFileSync("du", ["-sk", dir], options(repo)), 10);
    return { ...result, ...stats };
  } finally {
    clearInterval(timer);
    for (const client of clients) client.close();
    try {
      if (daemon) cli("daemon", "stop");
    } finally {
      process.env = original;
      rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
    }
  }
}
