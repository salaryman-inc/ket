import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export function distribution(values) {
  const sorted = values.filter(Number.isFinite).sort((a, b) => a - b);
  const quantile = (p) => {
    if (!sorted.length) return null;
    const index = p * (sorted.length - 1);
    const low = Math.floor(index);
    return sorted[low] + (sorted[Math.ceil(index)] - sorted[low]) * (index - low);
  };
  return { samples: sorted.length, p50: quantile(0.5), p90: quantile(0.9), p95: quantile(0.95) };
}

const timing = ["setupMs", "codingMs", "integrationMs", "verificationMs", "wallMs", "greenMs"];
const cost = ["tokens", "usd", "productive.tokens", "productive.usd", "rework.tokens", "rework.usd"];
const conflict = [
  "mergeConflicts",
  "superpositions",
  "causalConflicts",
  "retries",
  "signatureRetries",
  "fixups",
  "firstFeedbackSeconds",
];
const footprint = ["clean", "escapes", "escapeRate", "invalidResponses", "rejected", "diskKiB", "peakRssKiB"];
const gateTimes = [
  "submissionMs",
  "includingRepairMs",
  "reviewStartMs",
  "reviewMs",
  "verificationMs",
  "failureFeedbackMs",
  "lastGateMs",
];
const gateCounts = [
  "revisions",
  "cacheHits",
  "reruns",
  "unnecessaryReruns",
  "reapprovals",
  "starvation",
  "contention",
  "compatible",
  "compatibleBeforeIntegration",
  "refreshes",
];
const streams = ["independentPerSecond", "reviewUsage.tokens", "reviewUsage.usd"];

function summarize(rows, labels, metrics) {
  return Object.entries(Object.groupBy(rows, (row) => labels.map((k) => row[k]).join(" / "))).map(
    ([group, entries]) => {
      const summary = { group, runs: entries.length };
      if ("pass" in entries[0]) summary.passRate = entries.filter((r) => r.pass).length / entries.length;
      for (const key of metrics) {
        summary[key] = distribution(
          entries.map((row) => {
            const value = key.split(".").reduce((obj, k) => obj[k], row);
            return typeof value === "boolean" ? Number(value) : value;
          }),
        );
      }
      return summary;
    },
  );
}

export function report(options, trials, proposals) {
  const summary = summarize(
    trials,
    ["agents", "workload", "arm"],
    [...timing, ...cost, ...conflict, ...footprint],
  );
  const gates = proposals.flatMap(({ agents, rows }) =>
    rows.map((row) => ({
      ...row,
      agents,
      scenario: row.slug.startsWith("independent") ? "independent" : row.slug,
    })),
  );
  const gateSummary = summarize(
    gates,
    ["agents", "scenario", "revision", "order"],
    [...gateTimes, ...gateCounts, "integrated"],
  );
  const throughput = summarize(proposals, ["agents"], streams);
  const json = {
    schema: 1,
    options,
    node: process.version,
    platform: process.platform,
    trials,
    proposals,
    summary,
    gateSummary,
    throughput,
  };
  const lines = [
    "# Suite C live swarm",
    "",
    options.mock
      ? "Offline scripted workers. No model usage."
      : `${options.provider} / ${options.model} at USD ${options.input} input and ${options.output} output per million tokens.`,
    "",
    "Cells show p50 / p90 / p95. — means no applicable observations. Rates range from 0 to 1. Green time excludes failures.",
    "",
  ];
  const fmt = (value) => (value == null ? "—" : String(Number(value.toPrecision(4))));
  function table(title, label, rows, metrics) {
    lines.push(
      "## " + title,
      "",
      [label, ...metrics].join(" | "),
      Array(metrics.length + 1)
        .fill("---")
        .join(" | "),
    );
    for (const row of rows)
      lines.push(
        [
          row.group,
          ...metrics.map((k) => {
            const d = row[k];
            if (typeof d === "number") return fmt(d);
            return d.samples ? [d.p50, d.p90, d.p95].map(fmt).join(" / ") : "—";
          }),
        ].join(" | "),
      );
    lines.push("");
  }
  const label = "N / workload / arm";
  table("Time to verified green", label, summary, ["runs", "passRate", ...timing]);
  table("Model usage", label, summary, cost);
  table("Conflicts and repairs", label, summary, conflict);
  table("Clean integration escapes and footprint", label, summary, footprint);
  const key = "N / scenario / revision / order";
  table("Proposal gates", key, gateSummary, ["integrated", ...gateTimes]);
  table("Proposal work and contention", key, gateSummary, gateCounts);
  table("Independent throughput and reviewer usage", "N", throughput, streams);
  return { json, markdown: lines.join("\n") };
}

export function save(dir, { json, markdown }) {
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "bench-live.json"), JSON.stringify(json, null, 2) + "\n");
  writeFileSync(join(dir, "bench-live.md"), markdown);
}
