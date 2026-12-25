import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { CapabilityPolicy } from "./security.ts";
import type { CausalPatch, PatchID } from "./types.ts";

export interface KetConfig {
  version: 1;
  sourceDir: string;
  defaultAllowAll: boolean;
  enableLoop2Worker: boolean;
  domain: string;
  gitMirrorDir?: string;
  mcpProfile?: "full" | "agent";
  policies: Record<string, CapabilityPolicy>;
}

export interface PersistedEnvCut {
  name: "dev" | "staging" | "prod";
  version: number;
  patchIds: PatchID[];
  updatedAt: string;
  promotedBy: string;
  gatesPassed: string[];
}

export interface PersistedPreviewRecord {
  slug: string;
  goalId?: string;
  author: string;
  baseEnv: "dev" | "staging" | "prod";
  patchIds: PatchID[];
  approvedBy?: string;
  promotedTo?: "dev" | "staging" | "prod";
  status: string;
  createdAt: string;
  refreshedAt: string;
  autoRefreshCount: number;
}

export interface PersistedEnvState {
  version: 1;
  updatedAt: string;
  environments: PersistedEnvCut[];
  previews: PersistedPreviewRecord[];
  /** Unpromoted patches referenced by open Preview Environments so restarts preserve full preview diffs. */
  patchCatalog?: CausalPatch[];
}

export function ketConfigPath(storeRoot: string): string {
  return join(storeRoot, ".ket", "config.json");
}

export function ketStatePath(storeRoot: string): string {
  return join(storeRoot, ".ket", "state.json");
}

export function loadKetConfig(storeRoot: string): KetConfig | null {
  const path = ketConfigPath(storeRoot);
  if (!existsSync(path)) return null;
  return JSON.parse(readFileSync(path, "utf8")) as KetConfig;
}

export function saveKetConfig(storeRoot: string, config: KetConfig): string {
  const path = ketConfigPath(storeRoot);
  mkdirSync(join(storeRoot, ".ket"), { recursive: true });
  writeFileSync(path, JSON.stringify(config, null, 2), "utf8");
  return path;
}

export function loadEnvState(storeRoot: string): PersistedEnvState | null {
  const path = ketStatePath(storeRoot);
  if (!existsSync(path)) return null;
  return JSON.parse(readFileSync(path, "utf8")) as PersistedEnvState;
}

export function saveEnvState(storeRoot: string, state: PersistedEnvState): string {
  const path = ketStatePath(storeRoot);
  mkdirSync(join(storeRoot, ".ket"), { recursive: true });
  writeFileSync(path, JSON.stringify(state, null, 2), "utf8");
  return path;
}
