import * as fs from "fs";
import * as path from "path";

export interface DaemonDescriptor {
  schemaVersion?: number;
  addr: string;
  token?: string;
}

export interface ReviewUiUrlInputs {
  cfgUrl?: string;
  daemonUrlArg?: string;
  statusDaemonUrl?: string | null;
  descriptor?: DaemonDescriptor | null;
  nodeId?: string;
}

export interface ConfigurationInspectLike<T> {
  defaultValue?: T;
  globalValue?: T;
  workspaceValue?: T;
  workspaceFolderValue?: T;
}

export interface WorkspaceConfigurationLike {
  get<T>(section: string, defaultValue: T): T;
  inspect?<T>(section: string): ConfigurationInspectLike<T> | undefined;
}

const NODE_ID_RE = /^[A-Za-z0-9_.:][A-Za-z0-9_.:-]*$/;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const LOOPBACK_AUTHORITY_RE = /^(127\.0\.0\.1|\[::1\]|localhost)(:[1-9][0-9]*)?$/i;

export function isValidNodeId(value: unknown): value is string {
  return typeof value === "string" && NODE_ID_RE.test(value);
}

export function buildResolveCommandArgs(nodeId: unknown): string[] | null {
  if (!isValidNodeId(nodeId)) return null;
  return ["resolve", "--", nodeId];
}

export function resolveKetCliPath(serverPath: string): string {
  const trimmed = serverPath.trim();
  if (!trimmed) return "ket";
  const base = path.basename(trimmed).toLowerCase();
  if (base === "ket-lsp" || base === "ket-lsp.exe") {
    const dir = path.dirname(trimmed);
    const sibling = base.endsWith(".exe") ? "ket.exe" : "ket";
    return dir && dir !== "." ? path.join(dir, sibling) : "ket";
  }
  return trimmed;
}

export function getMachineSetting<T>(
  cfg: WorkspaceConfigurationLike,
  key: string,
  defaultValue: T
): T {
  const inspected = cfg.inspect?.<T>(key);
  if (
    inspected &&
    (inspected.workspaceValue !== undefined || inspected.workspaceFolderValue !== undefined)
  ) {
    return inspected.globalValue ?? inspected.defaultValue ?? defaultValue;
  }
  return cfg.get<T>(key, defaultValue);
}

export function normalizeLoopbackOrigin(raw: unknown): string | null {
  if (typeof raw !== "string" || CONTROL_CHAR_RE.test(raw)) return null;
  const trimmed = raw.trim();
  if (!trimmed || /\s/.test(trimmed)) return null;

  const withoutTrailingSlashes = trimmed.replace(/\/+$/, "");
  const schemeMatch = /^(https?):\/\/(.+)$/i.exec(withoutTrailingSlashes);
  if (!schemeMatch) return null;

  const authority = schemeMatch[2];
  if (!LOOPBACK_AUTHORITY_RE.test(authority)) return null;

  let parsed: URL;
  try {
    parsed = new URL(withoutTrailingSlashes);
  } catch {
    return null;
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
  if (parsed.username !== "" || parsed.password !== "") return null;
  if (
    (parsed.pathname !== "/" && parsed.pathname !== "") ||
    parsed.search !== "" ||
    parsed.hash !== ""
  ) {
    return null;
  }
  if (parsed.port === "0") return null;
  if (
    parsed.hostname !== "127.0.0.1" &&
    parsed.hostname !== "[::1]" &&
    parsed.hostname !== "localhost"
  ) {
    return null;
  }

  return parsed.origin;
}

export function normalizeHttpUrl(raw: unknown): string | null {
  if (typeof raw !== "string" || CONTROL_CHAR_RE.test(raw)) return null;
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (!trimmed || /\s/.test(trimmed)) return null;

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
  if (parsed.username !== "" || parsed.password !== "") return null;
  if (parsed.port === "0") return null;
  return parsed.origin + (parsed.pathname === "/" ? "" : parsed.pathname);
}

export function parseDaemonDescriptor(raw: unknown): DaemonDescriptor | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  if (obj.schemaVersion !== undefined && obj.schemaVersion !== 1) return null;
  const addr = normalizeLoopbackOrigin(obj.addr);
  if (!addr) return null;
  const token =
    typeof obj.token === "string" && obj.token.trim().length > 0 ? obj.token.trim() : undefined;
  return {
    schemaVersion: typeof obj.schemaVersion === "number" ? obj.schemaVersion : undefined,
    addr,
    token,
  };
}

export function discoverDaemonDescriptor(startDir?: string): DaemonDescriptor | null {
  if (!startDir) return null;
  let dir = startDir;
  for (let depth = 0; depth < 10; depth++) {
    const candidate = path.join(dir, ".ket", "daemon.json");
    if (fs.existsSync(candidate)) {
      try {
        const parsed: unknown = JSON.parse(fs.readFileSync(candidate, "utf8"));
        return parseDaemonDescriptor(parsed);
      } catch {
        return null;
      }
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return null;
}

export function composeReviewUiUrl(inputs: ReviewUiUrlInputs): string | null {
  const cfgBase = normalizeHttpUrl(inputs.cfgUrl);
  const argBase = normalizeLoopbackOrigin(inputs.daemonUrlArg);
  const statusBase = normalizeLoopbackOrigin(inputs.statusDaemonUrl);
  const descriptorAddr = inputs.descriptor
    ? normalizeLoopbackOrigin(inputs.descriptor.addr)
    : null;

  const baseUrl = cfgBase || argBase || statusBase || descriptorAddr;
  if (!baseUrl) return null;

  const hashParts: string[] = [];
  const baseLoopback = normalizeLoopbackOrigin(baseUrl);
  if (
    inputs.descriptor?.token &&
    descriptorAddr &&
    baseLoopback &&
    baseLoopback === descriptorAddr
  ) {
    hashParts.push(`token=${encodeURIComponent(inputs.descriptor.token)}`);
  }
  if (inputs.nodeId && isValidNodeId(inputs.nodeId)) {
    hashParts.push(`superposition=${encodeURIComponent(inputs.nodeId)}`);
  }
  return hashParts.length > 0 ? `${baseUrl}/#${hashParts.join("&")}` : `${baseUrl}/`;
}
