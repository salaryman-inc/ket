import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

export type DogfoodMetricKind =
  | "commuted_same_file"
  | "causal_conflict_caught"
  | "vacuous_witness_caught"
  | "loop2_regression_excised"
  | "superposition_synthesized"
  | "warm_tsc_sample"
  | "preview_auto_rebased"
  | "hotfix_commuted";

export interface DogfoodMetricEvent {
  timestamp: string;
  kind: DogfoodMetricKind;
  value?: number;
  meta?: Record<string, unknown>;
}

export interface DogfoodMetricsSummary {
  totalEvents: number;
  counts: Record<DogfoodMetricKind, number>;
  warmTscSamples: number;
  warmTscMedianMs: number | null;
  warmTscP95Ms: number | null;
}

/**
 * Built-in Dogfood Telemetry (`.ket/metrics.jsonl`):
 * Captures objective, append-only counters while dogfooding on real repositories
 * so you can measure real wins (commuted same-file edits, caught causal conflicts,
 * vacuous witnesses, Loop-2 auto-excisions, auto-rebased previews, warm tsc latency).
 */
export class DogfoodMetricsLogger {
  readonly filePath: string;

  constructor(storeRoot: string) {
    const dir = join(storeRoot, ".ket");
    mkdirSync(dir, { recursive: true });
    this.filePath = join(dir, "metrics.jsonl");
  }

  record(kind: DogfoodMetricKind, value?: number, meta?: Record<string, unknown>): DogfoodMetricEvent {
    const ev: DogfoodMetricEvent = {
      timestamp: new Date().toISOString(),
      kind,
      ...(value !== undefined ? { value } : {}),
      ...(meta ? { meta } : {}),
    };
    appendFileSync(this.filePath, `${JSON.stringify(ev)}\n`, "utf8");
    return ev;
  }

  readAll(): DogfoodMetricEvent[] {
    if (!existsSync(this.filePath)) return [];
    const raw = readFileSync(this.filePath, "utf8").trim();
    if (!raw) return [];
    return raw
      .split(/\r?\n/)
      .filter((l) => l.trim().length > 0)
      .map((l) => JSON.parse(l) as DogfoodMetricEvent);
  }

  summarize(): DogfoodMetricsSummary {
    const events = this.readAll();
    const counts: Record<DogfoodMetricKind, number> = {
      commuted_same_file: 0,
      causal_conflict_caught: 0,
      vacuous_witness_caught: 0,
      loop2_regression_excised: 0,
      superposition_synthesized: 0,
      warm_tsc_sample: 0,
      preview_auto_rebased: 0,
      hotfix_commuted: 0,
    };
    const tscMs: number[] = [];

    for (const ev of events) {
      if (ev.kind in counts) counts[ev.kind] += 1;
      if (ev.kind === "warm_tsc_sample" && typeof ev.value === "number") {
        tscMs.push(ev.value);
      }
    }

    tscMs.sort((a, b) => a - b);
    const percentile = (arr: number[], p: number): number | null => {
      if (arr.length === 0) return null;
      const idx = Math.min(arr.length - 1, Math.floor(arr.length * p));
      return Math.round(arr[idx]! * 100) / 100;
    };

    return {
      totalEvents: events.length,
      counts,
      warmTscSamples: tscMs.length,
      warmTscMedianMs: percentile(tscMs, 0.5),
      warmTscP95Ms: percentile(tscMs, 0.95),
    };
  }
}
