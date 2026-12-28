import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { approve } from "../../examples/pure-agent-swarm/proposals.mjs";
import { checked } from "../../examples/pure-agent-swarm/workspace.mjs";
import { tool } from "../../examples/pure-agent-swarm/model.mjs";
import { meter } from "./model.mjs";
import { workspace, json, now } from "./host.mjs";

const code = (symbol, value) => `export function ${symbol}(): number { return ${value}; }`;
const tracks = "dev,staging,qa,preview,race,stream";
export async function gates(n, model) {
  const names = ["price", "repair", "offset", ...Array.from({ length: n }, (_, i) => "unit" + i)];
  const files = { "src/rates.ts": names.map((name) => code(name, 0)).join("\n") + "\n" };
  return workspace(files, async (w) => {
    const { cli, repo, agent } = w;
    cli("init", "--tracks", "dev,staging");
    cli("track", "create", "qa", "--integrate-from", "dev", "--require-approval");
    for (const track of ["preview", "race", "stream"]) cli("track", "create", track, "--integrate-from", "dev");
    const path = join(repo, ".ket/config.json");
    const config = json(path);
    const probe = (id, destinations, script) => ({
      id,
      kind: "command",
      timeoutMs: 60000,
      runAsBackgroundProbe: false,
      requireOnIntegrateTracks: destinations,
      command: ["node", "--input-type=module", "-e", script],
    });
    config.tests = {
      behavioralProbes: [
        probe(
          "repair",
          ["preview"],
          'import { repair, offset } from "./src/rates.ts"; if (repair() + offset() === 1) throw Error("expected two")',
        ),
        probe(
          "window",
          ["staging", "race"],
          `import { price, unit0 } from "./src/rates.ts";
        if (price() === 10 && unit0() === 0) await new Promise(r => setTimeout(r, ${model ? 48000 : 3500}));`,
        ),
      ],
    };
    writeFileSync(path, JSON.stringify(config));
    const { addr, token } = w.start();
    const reviewer = await agent("reviewer", "src__rates", tracks, [
      "--allowed-nodes",
      "none",
      "--can-approve-proposals",
      "--can-approve-tracks",
      "staging,qa,race,stream",
    ]);
    const reader = reviewer.client;
    const submitter = (
      await agent("submitter", "src__rates", tracks, [
        "--allowed-nodes",
        "none",
        "--can-approve-tracks",
        "preview,race",
      ])
    ).client;
    const writer = (await agent("author", "src__rates", "dev")).client;
    const rival = (
      await agent("contender", "src__rates", "dev,race,stream", ["--can-approve-tracks", "race,stream"])
    ).client;
    const land = async (symbol, value, client = writer, targetTrack = "dev") => {
      checked(await client.call("ket_read", { symbol }));
      return client.call("ket_land", {
        symbol,
        code: code(symbol, value),
        targetTrack,
        intent: "Set " + symbol + " to " + value,
      });
    };
    const patch = async (name, value) => checked(await land(name, value)).patchId;
    const price = await patch("price", 10);
    const rows = [];
    const reviewUsage = meter();
    async function submit(slug, baseTrack, patchIds, order, revision = 1, client = submitter) {
      const start = now();
      const request =
        revision === 1
          ? client.call("ket_proposal_create", { slug, baseTrack, patchIds })
          : client.reviseProposal(slug, revision - 1, { patchIds });
      let error;
      const done = request.then(checked).catch((e) => {
        error = e;
      });
      const inspect = async () => {
        for (;;) {
          if (error) throw error;
          const state = await reader.inspectProposal(slug).catch((e) => {
            if (e.message === "Unknown proposal") return { ok: false };
            throw e;
          });
          if (state.ok && state.currentRevision === revision) return state;
          if (now() - start > 90000) throw Error("Submission unavailable: " + slug);
          await sleep(25);
        }
      };
      let state = await inspect();

      let reviewStartMs = null,
        reviewMs = null,
        contention = 0;
      const updates = [];
      async function stream() {
        for (let i = 0; i < n; i++) {
          checked(await land("unit" + i, i + 1, rival, baseTrack));
          updates.push(Date.now());
        }
      }
      if (baseTrack === "stream") {
        await stream();
        state = await inspect();
      }
      while (state.outcome === "open" && state.verification !== "checks_failed") {
        if (now() - start > 120000) break;
        if (
          order !== "automatic" &&
          (reviewMs === null || state.outstandingGates.includes("review")) &&
          (order === "review-first" || state.verification === "passed")
        ) {
          reviewStartMs ??= Date.now() - state.timings.submittedAtMs;
          const began = now();
          const range = new URL("/api/diff", addr);
          range.searchParams.set("from", baseTrack);
          range.searchParams.set("to", "proposal:" + slug);
          const response = await fetch(range, {
            headers: { Authorization: "Bearer " + token },
            redirect: "error",
            signal: AbortSignal.timeout(10000),
          });
          const diff = await response.json();
          assert(response.ok && !diff.restrictedContentOmitted);
          assert.deepEqual(diff.patchIds, [...patchIds].sort());
          const source = checked(await reader.call("ket_read", { symbol: "price" })).code;
          assert.equal(source, code("price", 10));
          assert.equal(diff.changes.length, 1);
          if (model) {
            const vote = await model(
              reviewUsage,
              "Approve only a single change setting price to 10.",
              [{ diff, source }],
              [tool("approve", "Accept"), tool("reject", "Decline")],
            );
            if (vote.name !== "approve") throw Error("Reviewer declined " + slug);
          }
          reviewMs = (reviewMs ?? 0) + now() - began;
          await approve({ cli, reviewer, clients: { reviewer: reader } }, state, diff.to);
          if (baseTrack === "race" && !contention) {
            const conflict = await land("price", 20, rival, "race").catch((e) => ({ reason: e.message }));
            assert.match(JSON.stringify(conflict), /approved work/);
            contention++;
            await stream();
          }
        }
        await sleep(25);
        state = await inspect();
      }
      const observed = Date.now();
      await done;
      if (error) throw error;
      const events = state.events.filter((e) => e.payload.revision === revision);
      assert(!state.hasMore, "Proposal event history truncated");
      const checks = events.filter((e) => e.type === "proposal.verification").map((e) => e.payload);
      const failure = checks.find((e) => e.status === "checks_failed");
      const t = state.timings;
      const integrated = state.outcome === "integrated";
      const row = {
        slug,
        order,
        revision,
        revisions: revision > 1 ? 1 : 0,
        integrated,
        target: baseTrack,
        reviewStartMs,
        reviewMs,
        submissionMs: integrated ? t.integratedAtMs - t.submittedAtMs : null,
        lastGateMs: integrated ? t.integratedAtMs - Math.max(t.verifiedAtMs, t.reviewedAtMs ?? 0) : null,
        verificationMs: checks.length ? checks.reduce((a, c) => a + c.durationUs / 1000, 0) : null,
        failureFeedbackMs: failure ? observed - failure.recordedAtMs : null,
        cacheHits: checks.reduce((a, c) => a + c.cacheHits, 0),
        reruns: Math.max(0, checks.length - 1),
        unnecessaryReruns: checks.length - new Set(checks.map((c) => c.targetFrontier)).size,
        reapprovals: Math.max(0, events.filter((e) => e.type === "proposal.approved").length - 1),
        refreshes: events.filter((e) => e.type === "proposal.refreshed").length,
        starvation: !integrated && !failure,
        contention,
        compatible: updates.length,
        compatibleBeforeIntegration: updates.filter((time) => !integrated || time <= t.integratedAtMs).length,
        timings: t,
      };
      rows.push(row);

      if (integrated && order === "review-first") assert(t.reviewedAtMs < t.verifiedAtMs);
      if (integrated && order === "verification-first") assert(t.reviewedAtMs > t.verifiedAtMs);
      return row;
    }
    const bad = await patch("repair", 1);
    const failure = await submit("fix", "preview", [bad], "automatic");
    assert(failure.failureFeedbackMs !== null);
    const good = await patch("offset", 1);
    const repaired = await submit("fix", "preview", [bad, good], "automatic", 2);
    if (repaired.integrated)
      repaired.includingRepairMs = repaired.timings.integratedAtMs - failure.timings.submittedAtMs;
    await submit("free", "preview", [price], "automatic");
    await submit("early", "staging", [price], "review-first");
    await submit("late", "qa", [price], "verification-first");
    await submit("protected", "race", [price], "review-first");
    await submit("stream", "stream", [price], "verification-first");
    const batch = [];
    for (let i = 0; i < n; i++) {
      const id = await patch("unit" + i, i + 1);
      const client = (
        await agent("submit" + i, "src__rates", tracks, [
          "--allowed-nodes",
          "none",
          "--can-approve-tracks",
          "preview",
        ])
      ).client;
      batch.push(() => submit("independent" + i, "preview", [id], "automatic", 1, client));
    }
    const began = now();
    const results = await Promise.all(batch.map((run) => run()));
    const independentPerSecond = (results.filter((r) => r.integrated).length * 1000) / (now() - began);
    return { agents: n, rows, independentPerSecond, reviewUsage };
  });
}
