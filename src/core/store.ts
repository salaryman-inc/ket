import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, appendFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { SemanticGraph } from "./graph.ts";
import type { KeyRegistry } from "./security.ts";
import type { CausalPatch, SemanticNode, Witness } from "./types.ts";

export type LogEntryKind =
  | "seed_snapshot"
  | "patch_admitted"
  | "patch_rejected"
  | "patch_excised"
  | "witness_crystallized";

export interface ChainedLogEntry {
  seq: number;
  timestamp: string;
  kind: LogEntryKind;
  prevHash: string;
  entryHash: string;
  payload: unknown;
}

const GENESIS_HASH = "0".repeat(128);

/** CNSA 2.0 compliant SHA-512 hash-chaining for the immutable transparency log. */
function hashEntry(
  seq: number,
  timestamp: string,
  kind: LogEntryKind,
  prevHash: string,
  payload: unknown,
): string {
  return createHash("sha512")
    .update(JSON.stringify({ seq, timestamp, kind, prevHash, payload }))
    .digest("hex");
}

/**
 * Durable, hash-chained append-only JSONL transparency log stored in `<dir>/.ket/log.jsonl`.
 * Survives restarts and allows full cryptographic audit of hash chain + Ed25519 patch signatures.
 */
export class PatchLogStore {
  readonly ketDir: string;
  readonly logPath: string;
  readonly keysPath: string;
  private entries: ChainedLogEntry[] = [];

  constructor(repoRoot: string) {
    this.ketDir = join(repoRoot, ".ket");
    this.logPath = join(this.ketDir, "log.jsonl");
    this.keysPath = join(this.ketDir, "public-keys.json");
    mkdirSync(this.ketDir, { recursive: true });
    if (existsSync(this.logPath)) {
      this.reload();
    }
  }

  reload(): void {
    const raw = readFileSync(this.logPath, "utf8").trim();
    if (!raw) {
      this.entries = [];
      return;
    }
    this.entries = raw
      .split("\n")
      .filter((line) => line.trim().length > 0)
      .map((line) => JSON.parse(line) as ChainedLogEntry);
  }

  append(kind: LogEntryKind, payload: unknown): ChainedLogEntry {
    const seq = this.entries.length + 1;
    const prevHash =
      this.entries.length > 0
        ? this.entries[this.entries.length - 1]!.entryHash
        : GENESIS_HASH;
    const timestamp = new Date().toISOString();
    const entryHash = hashEntry(seq, timestamp, kind, prevHash, payload);
    const entry: ChainedLogEntry = {
      seq,
      timestamp,
      kind,
      prevHash,
      entryHash,
      payload,
    };
    this.entries.push(entry);
    appendFileSync(this.logPath, `${JSON.stringify(entry)}\n`, "utf8");
    return entry;
  }

  saveSeed(graph: SemanticGraph, witnesses: Witness[]): ChainedLogEntry {
    return this.append("seed_snapshot", {
      nodes: [...graph.nodes.values()],
      witnesses,
    });
  }

  savePublicKeys(registry: KeyRegistry): void {
    writeFileSync(
      this.keysPath,
      JSON.stringify(registry.exportPublicKeys(), null, 2),
      "utf8",
    );
  }

  getEntries(): readonly ChainedLogEntry[] {
    return this.entries;
  }

  getAdmittedPatches(): CausalPatch[] {
    return this.entries
      .filter((e) => e.kind === "patch_admitted")
      .map((e) => e.payload as CausalPatch);
  }

  loadSeed(): { graph: SemanticGraph; witnesses: Witness[] } | null {
    const seed = this.entries.find((e) => e.kind === "seed_snapshot");
    if (!seed) return null;
    const data = seed.payload as { nodes: SemanticNode[]; witnesses: Witness[] };
    return {
      graph: new SemanticGraph(data.nodes.map((n) => [n.id, n])),
      witnesses: data.witnesses,
    };
  }

  verifyIntegrity(keyRegistry?: KeyRegistry): {
    ok: boolean;
    checkedEntries: number;
    errors: string[];
  } {
    const errors: string[] = [];
    let expectedPrev = GENESIS_HASH;

    for (let i = 0; i < this.entries.length; i++) {
      const e = this.entries[i]!;
      if (e.seq !== i + 1) {
        errors.push(`Entry ${i}: sequence mismatch (got ${e.seq}, expected ${i + 1})`);
      }
      if (e.prevHash !== expectedPrev) {
        errors.push(`Entry #${e.seq}: broken hash chain (prevHash mismatch)`);
      }
      const recomputed = hashEntry(e.seq, e.timestamp, e.kind, e.prevHash, e.payload);
      if (recomputed !== e.entryHash) {
        errors.push(`Entry #${e.seq}: tampered payload (entryHash mismatch)`);
      }
      if (e.kind === "patch_admitted" && keyRegistry) {
        const patch = e.payload as CausalPatch;
        if (patch.signature) {
          const sig = keyRegistry.verifyPatchSignature(patch);
          if (!sig.valid) {
            errors.push(`Entry #${e.seq} (${patch.id}): ${sig.reason}`);
          }
        }
      }
      expectedPrev = e.entryHash;
    }

    return {
      ok: errors.length === 0,
      checkedEntries: this.entries.length,
      errors,
    };
  }
}
