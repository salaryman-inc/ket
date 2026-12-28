import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { workspace, now } from "./host.mjs";
import { render } from "./workloads.mjs";
import { compile, accept } from "./acceptance.mjs";
import { edit, meter } from "./model.mjs";

export const arms = ["git", "lens", "mcp"];
const read = (dir, path) => readFileSync(join(dir, path), "utf8");
const snapshot = (dir, files) => Object.fromEntries(Object.keys(files).map((p) => [p, read(dir, p)]));
function write(dir, symbols, changes) {
  for (const [name, code] of Object.entries(changes)) {
    const { path } = symbols[name];
    const source = read(dir, path);
    const target = new RegExp("export function " + name + "\\(.*");
    assert(target.test(source), name);
    writeFileSync(join(dir, path), source.replace(target, code));
  }
}

export async function trial(arm, fixture, model) {
  const { files, jobs, kind, symbols } = fixture;
  const start = now();
  return workspace(files, async ({ repo, dir, command, cli, start: launch, agent }) => {
    const git = (cwd, ...args) => command(cwd, "git", ...args);
    const ket = (cwd, ...args) => command(cwd, "ket", ...args);
    const row = {
      arm,
      workload: kind,
      agents: jobs.length,
      productive: meter(),
      rework: meter(),
      invalidResponses: 0,
      signatureRetries: 0,
      mergeConflicts: 0,
      superpositions: 0,
      causalConflicts: 0,
      retries: 0,
      fixups: 0,
      clean: 0,
      escapes: 0,
      feedbackSeconds: [],
      rejected: 0,
    };
    if (arm === "git") {
      await git(repo, "init", "-b", "main");
      await git(repo, "add", "src");
      await git(repo, "commit", "-m", "snapshot");
    } else {
      cli("init", "--tracks", "dev,staging");
      launch();
    }
    const workers = [];
    for (const [i, job] of jobs.entries()) {
      const actor = "worker" + i,
        cwd = join(dir, actor);
      const modules = [...new Set(Object.keys(job.repair).map((s) => symbols[s].module))].join(",");
      const worker = { job, actor, cwd };
      if (arm === "git") await git(repo, "worktree", "add", "-b", actor, cwd, "main");
      if (arm === "lens") await ket(repo, "lens", "spawn", actor, cwd, "--modules", modules);
      if (arm === "mcp") worker.client = (await agent(actor, modules)).client;
      workers.push(worker);
    }
    const coding = now();
    row.setupMs = coding - start;
    async function plan(worker, feedback) {
      const { job, context } = worker;
      const usage = feedback ? row.rework : row.productive;
      try {
        const values = await edit(model, usage, job, context, feedback);
        return render(kind, values);
      } catch (error) {
        if (!model || !(error instanceof assert.AssertionError || error instanceof SyntaxError)) throw error;
        row.invalidResponses++;
        return null;
      }
    }
    await Promise.all(
      workers.map(async (worker) => {
        const { job, client, cwd } = worker;
        const names = Object.keys(job.edits);
        if (job.intent.startsWith("Call core") && !names.includes("core")) names.push("core");
        worker.context = {};
        for (const symbol of names) {
          const code = client
            ? (await client.call("ket_read", { symbol })).code
            : read(cwd, symbols[symbol].path)
                .split("\n")
                .find((line) => line.startsWith("export function " + symbol + "("));
          assert.equal(code?.trim(), symbols[symbol].code);
          worker.context[symbol] = code.trim();
        }
        worker.changes = await plan(worker);
        if (!worker.changes) return;
        if (!client) write(cwd, symbols, worker.changes);
        worker.edited = now();
        if (arm === "git") await git(cwd, "commit", "--allow-empty", "-am", job.intent);
      }),
    );
    for (const worker of workers) {
      if (!worker.changes) {
        row.rejected++;
        worker.skip = true;
      }
    }
    const integration = now();
    row.codingMs = integration - coding;
    async function repair(worker, feedback, conflict) {
      if (conflict) row.feedbackSeconds.push((now() - worker.edited) / 1000);
      row.fixups++;
      return plan(worker, { previous: worker.changes, evidence: feedback });
    }
    async function integrateGit(worker) {
      if (worker.skip) return true;
      const { cwd, actor } = worker;
      try {
        await git(cwd, "rebase", "main");
        row.clean++;
      } catch (error) {
        const paths = (await git(cwd, "diff", "--name-only", "--diff-filter=U")).trim().split("\n");
        if (!paths[0]) throw error;
        worker.conflicted = true;
        row.mergeConflicts += paths.length;
        const fixes = await repair(
          worker,
          paths.map((path) => read(cwd, path)),
          true,
        );
        if (!fixes) return false;
        await git(cwd, "checkout", "HEAD", "--", ...paths);
        write(cwd, symbols, fixes);
        await git(cwd, "add", "src");
        row.retries++;
        await git(cwd, "rebase", "--continue");
      }
      const current = snapshot(cwd, files);
      const diagnostics = compile(current);
      if (diagnostics) {
        if (!worker.conflicted) row.escapes++;
        const fixes = await repair(worker, { current, diagnostics });
        if (!fixes) return false;
        write(cwd, symbols, fixes);
        if (compile(snapshot(cwd, files))) return false;
        await git(cwd, "commit", "-am", "Repair build");
      }
      await git(repo, "merge", "--ff-only", actor);
      return true;
    }
    async function integrateKet(worker) {
      if (worker.skip) return true;
      let { cwd } = worker;
      const { client, job } = worker;
      async function refresh() {
        cwd = join(dir, worker.actor + "repair");
        await ket(
          repo,
          "lens",
          "spawn",
          worker.actor + "repair",
          cwd,
          "--modules",
          symbols[Object.keys(job.edits)[0]].module,
        );
      }
      async function land(changes) {
        if (!client) return JSON.parse(await ket(cwd, "land", "--json", "-m", job.intent));
        const batch = Object.entries(changes).map(([symbol, code]) => ({ symbol, code }));
        return client.call("ket_land", {
          ...(batch.length === 1 ? batch[0] : { changes: batch }),
          intent: job.intent,
        });
      }
      let result = await land(worker.changes);
      for (let attempt = 0; attempt < 3; attempt++) {
        if (result.ok && result.status !== "superposition") {
          if (!attempt) row.clean++;
          return true;
        }
        const conflicts = result.activeSuperpositions ?? result.superpositions ?? [];
        if (conflicts.length) {
          row.superpositions += conflicts.length;
          const conflict = conflicts[0];
          const evidence = client ? conflict.variants.map((v) => v.code) : await ket(cwd, "diff", conflict.nodeId);
          const fixes = await repair(worker, evidence, true);
          const name = conflict.symbol.split("::").at(-1);
          const code = fixes?.[name];
          if (!code) return false;
          if (client) {
            const resolved = await client.call("ket_resolve", {
              nodeId: conflict.nodeId,
              code,
              rationale: job.intent,
            });
            if (!resolved.ok) return false;
          } else {
            writeFileSync(join(dir, "resolution.ts"), code);
            const resolution = await ket(
              cwd,
              "resolve",
              conflict.nodeId,
              "--file",
              join(dir, "resolution.ts"),
              "--json",
            );
            if (JSON.parse(resolution).ok === false) return false;
          }
          delete fixes[name];
          if (!Object.keys(fixes).length) return true;
          if (!client) await refresh();
          else for (const symbol of Object.keys(fixes)) await client.call("ket_read", { symbol });
          if (!client) write(cwd, symbols, fixes);
          result = await land(fixes);
          continue;
        }
        if (result.status === "security_rejected" && /clientSignature/.test(result.reason)) return "resign";
        const causal = result.status === "causal_conflict" || result.activeCausalConflicts?.length;
        if (causal) row.causalConflicts++;
        if (attempt) return false;
        if (!client) await refresh();
        else for (const symbol of Object.keys(job.edits)) await client.call("ket_read", { symbol });
        const symbol = kind === "contract" ? "core" : Object.keys(job.edits)[0];
        const current = client
          ? (await client.call("ket_read", { symbol })).code
          : read(cwd, symbols[symbol].path);
        const fixes = await repair(
          worker,
          { current, status: result.status, summary: result.summary },
          Boolean(causal),
        );
        if (!fixes) return false;
        if (!client) write(cwd, symbols, fixes);
        result = await land(fixes);
      }
      return result.ok;
    }
    if (arm === "git") {
      for (const worker of workers) if (!(await integrateGit(worker))) row.rejected++;
    } else {
      // Release dependent edits in a reproducible order after the common read barrier.
      const concurrent = [...workers];
      const prefix = { refactor: 2, collision: 2, contract: 1 }[kind] ?? 0;
      for (const worker of concurrent.splice(0, prefix)) if ((await integrateKet(worker)) !== true) row.rejected++;
      const stale = kind === "contract" ? concurrent.pop() : null;
      const results = await Promise.all(concurrent.map(integrateKet));
      for (const [i, outcome] of results.entries()) {
        let ok = outcome;
        if (ok === "resign") {
          row.signatureRetries++;
          ok = await integrateKet(concurrent[i]);
        }
        if (ok !== true) row.rejected++;
      }
      if (stale && (await integrateKet(stale)) !== true) row.rejected++;
    }
    const verification = now();
    row.integrationMs = verification - integration;
    let final;
    if (arm === "git") final = snapshot(repo, files);
    else {
      const view = join(dir, "verification");
      await ket(repo, "lens", "spawn", "observer", view);
      final = snapshot(view, files);
    }
    const passed = accept(fixture, final, repo);
    if (!passed && row.clean === jobs.length && !row.escapes) row.escapes++;
    row.pass = passed && !row.rejected;
    row.wallMs = now() - start;
    row.greenMs = row.pass ? row.wallMs : null;
    row.verificationMs = row.wallMs - (verification - start);
    row.firstFeedbackSeconds = row.feedbackSeconds.length ? row.feedbackSeconds[0] : null;
    row.tokens = row.productive.tokens + row.rework.tokens;
    row.usd = row.productive.usd + row.rework.usd;
    row.escapeRate = row.clean ? row.escapes / row.clean : null;
    return row;
  });
}
