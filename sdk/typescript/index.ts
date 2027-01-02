import { spawn } from "node:child_process";
import { createInterface } from "node:readline";

export * from "./change-set.js";

export type ConnectionState = "connected" | "reconnecting" | "disconnected";

export interface ConnectionStateEvent {
  state: ConnectionState;
  attempt?: number;
  reason?: string;
  reconnected?: boolean;
  refreshRequired?: boolean;
  retryAfterMs?: number;
}

export interface ResourceUpdateMeta {
  uri: string;
  cursorSeq?: number;
  streamEpoch?: string;
  coalescedCount?: number;
  stale?: boolean;
  resetRequired?: boolean;
  reason?: string;
}

export interface ChangesOptions {
  goalId?: string;
  track?: string;
  symbol?: string;
  symbols?: string[];
  nodeId?: string;
  nodeIds?: string[];
  module?: string;
  sinceCursor?: string;
  sinceSeq?: number;
  sinceFrontier?: string;
  sinceMerkleRoot?: string;
  includeCode?: boolean;
  includeEvents?: boolean;
  includeSnapshot?: boolean;
  limit?: number;
  maxBytes?: number;
  pageCursor?: string;
}

export interface ChangesNodeItem {
  nodeId: string;
  symbol: string;
  module: string;
  name: string;
  file?: string | null;
  kind: string;
  language: string;
  signature: string;
  behaviorTags?: string[];
  hasActiveSuperposition: boolean;
  changeKind?: "added" | "modified";
  code?: string;
  redacted?: boolean;
  confidentialityMode?: string;
}

export type ChangesResult =
  | {
      ok: false;
      status: "security_rejected" | string;
      reason: string;
      stale?: boolean;
      revoked?: boolean;
    }
  | {
      ok: true;
      mode: "delta" | "snapshot" | "reset";
      stale: boolean;
      resetRequired: boolean;
      resetReason?: string;
      recovery?: "snapshot_reconcile";
      cursor: string;
      cursorSeq: number;
      streamEpoch: string;
      earliestAvailableSeq: number;
      latestSeq: number;
      cursorAdvanced: boolean;
      frontier: string;
      previousFrontier?: string | null;
      merkleRoot: string;
      tips: string[];
      frontierChanged: boolean;
      count?: number;
      totalMatching?: number;
      offset?: number;
      limit?: number;
      maxBytes?: number;
      itemsBytes?: number;
      truncated: boolean;
      truncationReason?: "limit" | "maxBytes" | null;
      hasMore: boolean;
      nextPageCursor: string | null;
      nodes?: ChangesNodeItem[];
      changedNodes?: ChangesNodeItem[];
      removedNodeIds?: string[];
      verificationChanges?: Array<Record<string, unknown>>;
      proposalChanges?: Array<Record<string, unknown>>;
      goalChanges?: Array<Record<string, unknown>>;
      trackChanges?: Array<Record<string, unknown>>;
      superpositionChanges?: Array<Record<string, unknown>>;
      events?: Array<Record<string, unknown>>;
      eventsTruncated?: boolean;
      status?: Record<string, unknown>;
    };

export interface ProgressEvent {
  progressToken: string | number;
  progress: number;
  total?: number;
  message?: string;
}
export interface AgentOptions {
  /** Loopback origin printed by ket daemon start. */
  daemon: string;
  cert: string;
  key: string;
  /** Defaults to KET_DAEMON_TOKEN from the environment. */
  token?: string;
  /** Path to the ket executable. */
  ket?: string;
  /** Maximum overlapping independent read requests per proxy process (defaults to 4; set 1 for serialized mode). */
  maxConcurrentReads?: number;
  /** Force strict serialized request-response dispatch for hosts that do not accept out-of-order replies. */
  serialized?: boolean;
  /** Per-request timeout in milliseconds enforced by ket agent-proxy. */
  requestTimeoutMs?: number;
  onUpdate?: (uri: string, meta?: ResourceUpdateMeta) => void;
  /** Invoked when the server emits MCP `notifications/progress` events. */
  onProgress?: (event: ProgressEvent) => void;
  /** Invoked whenever the MCP SSE event stream transitions between connected, reconnecting, and disconnected. */
  onConnectionStateChange?: (event: ConnectionStateEvent) => void;
}

export interface ReadContextOptions {
  symbols?: string[];
  nodeIds?: string[];
  symbol?: string;
  nodeId?: string;
  depth?: 0 | 1 | 2 | 3;
  direction?: "both" | "callees" | "dependencies" | "callers";
  codeMode?: "all" | "seeds" | "none";
  includeContext?: boolean;
  limit?: number;
  maxBytes?: number;
  cursor?: string;
  pinSnapshot?: boolean;
  raw?: boolean;
}

export interface GroupedReadItem {
  nodeId: string;
  symbol: string;
  module: string;
  name: string;
  file?: string | null;
  kind: string;
  language: string;
  signature: string;
  behaviorTags?: string[];
  distance: number;
  relation: "seed" | "callee" | "caller" | "caller_and_callee";
  code?: string;
  redacted?: boolean;
  confidentialityMode?: string;
  hasActiveSuperposition: boolean;
  discoveredFrom?: string[];
  edgeKinds?: string[];
  viaResource?: string;
}

export type ReadContextResult =
  | {
      ok: false;
      status: "stale_cursor" | "security_rejected" | string;
      reason: string;
      staleCursor?: boolean;
      cursorFrontier?: string;
      currentFrontier?: string;
    }
  | {
      ok: true;
      view: "group";
      frontier: string;
      baseFrontier: string;
      merkleRoot: string;
      pinnedSnapshot: boolean;
      currentFrontier?: string;
      depth: number;
      direction: string;
      codeMode: string;
      count: number;
      totalMatching: number;
      offset: number;
      limit: number;
      maxBytes: number;
      itemsBytes: number;
      truncated: boolean;
      truncationReason: "limit" | "maxBytes" | "expansionLimit" | null;
      nextCursor: string | null;
      items: GroupedReadItem[];
      contracts?: Array<Record<string, unknown>>;
      contractsTruncated?: boolean;
      callers?: Array<Record<string, unknown>>;
      callersTruncated?: boolean;
      verification?: {
        witnesses: Array<Record<string, unknown>>;
        witnessIds: string[];
        hasActiveSuperposition: boolean;
        activeSuperpositions: Array<Record<string, unknown>>;
        causalConflicts: Array<Record<string, unknown>>;
        snapshotOnly?: boolean;
      };
      hasActiveSuperposition?: boolean;
      readTracked: boolean;
      trackedNodeIds: string[];
      trackedCount: number;
      readTrackingTruncated: boolean;
      filtered: boolean;
      denied?: Array<{ ref: string; reason: string }>;
      missing?: string[];
    };

export interface FinalityRecord {
  state: "settled" | "tentative" | "rolled_back" | string;
  reason?: string | null;
  updatedAt?: number;
  [key: string]: unknown;
}

export interface TextReplacement {
  old: string;
  new: string;
}

export interface ChangeItem {
  nodeId?: string;
  symbol?: string;
  file?: string;
  module?: string;
  language?: string;
  code?: string;
  edits?: TextReplacement[];
  patch?: string;
}

export interface CheckOptions {
  code?: string;
  edits?: TextReplacement[];
  patch?: string;
  changes?: ChangeItem[];
  nodeId?: string;
  symbol?: string;
  file?: string;
  module?: string;
  language?: string;
  intent?: string;
  goalId?: string;
  sessionId?: string;
  metadata?: Record<string, string>;
  baseFrontier?: string;
  parents?: string[];
  solveMode?: "immediate" | "queue";
  targetTrack?: string;
  fresh?: boolean;
  witnessId?: string;
  witnessIds?: string[];
  testsOnly?: boolean;
  typecheckOnly?: boolean;
  raw?: boolean;
}

export interface CheckResult {
  ok: boolean;
  dryRun?: boolean;
  status?: string;
  reason?: string;
  summary?: string;
  frontier?: string;
  verification?: Record<string, unknown>;
  activeSuperpositions?: Array<Record<string, unknown>>;
  activeCausalConflicts?: Array<Record<string, unknown>>;
  structuralConflicts?: Array<Record<string, unknown>>;
  [key: string]: unknown;
}

export interface LandOptions {
  code?: string;
  edits?: TextReplacement[];
  patch?: string;
  changes?: ChangeItem[];
  nodeId?: string;
  symbol?: string;
  file?: string;
  module?: string;
  language?: string;
  intent?: string;
  goalId?: string;
  sessionId?: string;
  metadata?: Record<string, string>;
  baseFrontier?: string;
  parents?: string[];
  solveMode?: "immediate" | "queue";
  targetTrack?: string;
  fresh?: boolean;
  operationId?: string;
  witnesses?: Array<Record<string, unknown>>;
  removedWitnesses?: string[];
  raw?: boolean;
}

export interface LandResult {
  ok: boolean;
  protocolFormat?: "ket-change-set-v1" | string;
  changeSetId?: string;
  memberPatchIds?: string[];
  patchId?: string;
  goalId?: string | null;
  sessionId?: string | null;
  metadata?: Record<string, string>;
  status?: "collapsed" | "queued" | "superposition" | "held" | "cancelled" | "contention" | "security_rejected" | string;
  reason?: string;
  errorCode?: string;
  frontier?: string;
  merkleRoot?: string;
  finality?: FinalityRecord | null;
  memberFinality?: Record<string, FinalityRecord>;
  reconciled?: boolean;
  resolutionOwner?: string;
  canSelfResolve?: boolean;
  verification?: Record<string, unknown> | null;
  summary?: string;
  activeSuperpositions?: Array<Record<string, unknown>>;
  activeCausalConflicts?: Array<Record<string, unknown>>;
  [key: string]: unknown;
}

export interface ResolveOptions {
  nodeId?: string;
  symbol?: string;
  code?: string;
  take?: number;
  baseVariant?: number;
  edits?: TextReplacement[];
  patch?: string;
  rationale?: string;
  goalId?: string;
  sessionId?: string;
  metadata?: Record<string, string>;
  operationId?: string;
  parents?: string[];
  sourceMerge?: boolean;
  raw?: boolean;
}

export interface ResolveResult {
  ok: boolean;
  protocolFormat?: "ket-change-set-v1" | string;
  changeSetId?: string;
  memberPatchIds?: string[];
  resolutionPatchId?: string;
  resolverActorId?: string;
  goalId?: string | null;
  status?: "resolved" | "security_rejected" | string;
  supersedes?: string[];
  frontier?: string;
  merkleRoot?: string;
  finality?: FinalityRecord | null;
  memberFinality?: Record<string, FinalityRecord>;
  remainingSuperpositions?: number;
  reconciled?: boolean;
  reason?: string;
  [key: string]: unknown;
}

export interface ProposalEvent {
  eventId: string;
  seq: number;
  type: string;
  timestampUnixSecs: number;
  payload: { revision: number; slug: string; targetFrontier: string; [key: string]: unknown };
}

export type ProposalResult = { ok: false; reason: string } | {
  ok: true;
  currentRevision: number;
  outcome: "open" | "integrated" | "withdrawn" | "rejected";
  state: string;
  outstandingGates: string[];
  verification: string;
  timings: {
    submittedAtMs: number;
    reviewedAtMs: number | null;
    verifiedAtMs: number | null;
    protectedAtMs: number | null;
    lastGatePassedAtMs: number | null;
    integratedAtMs: number | null;
    integrationDelayMs: number | null;
  };
  revisions: Array<{ revision: number; patchIds: string[]; authors: string[]; baseTrack: string; baseFrontier: string; goalId?: string | null }>;
  events: ProposalEvent[];
  cursor: number;
  hasMore: boolean;
};

type Pending = { resolve: (value: any) => void; reject: (error: Error) => void };

/** Keep one stdio proxy per agent so independent swarms never share a key or session. */
export async function connectAgent(options: AgentOptions) {
  const args = [
    "agent-proxy", "--daemon", options.daemon, "--key", options.key, "--cert", options.cert,
  ];
  if (options.serialized) {
    args.push("--serialized");
  } else if (typeof options.maxConcurrentReads === "number") {
    args.push("--max-concurrent-reads", String(options.maxConcurrentReads));
  }
  if (typeof options.requestTimeoutMs === "number") {
    args.push("--request-timeout-ms", String(options.requestTimeoutMs));
  }
  const child = spawn(options.ket ?? "ket", args, {
    stdio: ["pipe", "pipe", "inherit"],
    env: { ...process.env, KET_DAEMON_TOKEN: options.token ?? process.env.KET_DAEMON_TOKEN },
    windowsHide: true,
  });
  let next = 0;
  let closed = false;
  let initialized = false;
  let connectionState: ConnectionState = "disconnected";
  const pending = new Map<number, Pending>();
  function setConnectionState(event: ConnectionStateEvent) {
    connectionState = event.state;
    options.onConnectionStateChange?.(event);
  }
  function close(error = new Error("Ket proxy closed")) {
    if (closed) return;
    closed = true;
    if (initialized && connectionState !== "disconnected") {
      setConnectionState({ state: "disconnected", reason: error.message });
    }
    child.stdin.end();
    for (const entry of pending.values()) entry.reject(error);
    pending.clear();
  }
  child.on("error", close);
  child.stdin.on("error", close);
  child.on("close", () => close());
  createInterface({ input: child.stdout }).on("line", line => {
    let message;
    try {
      message = JSON.parse(line);
    } catch {
      close(new Error("Invalid JSON from Ket proxy"));
      return;
    }
    if (message.method === "notifications/resources/updated") {
      options.onUpdate?.(message.params.uri, message.params as ResourceUpdateMeta);
      return;
    }
    if (message.method === "notifications/progress") {
      const params = message.params ?? {};
      if (
        (typeof params.progressToken === "string" || typeof params.progressToken === "number") &&
        typeof params.progress === "number"
      ) {
        options.onProgress?.({
          progressToken: params.progressToken,
          progress: params.progress,
          total: typeof params.total === "number" ? params.total : undefined,
          message: typeof params.message === "string" ? params.message : undefined,
        });
      }
      return;
    }
    if (message.method === "notifications/ket/connection") {
      const params = message.params ?? {};
      const state = params.state;
      if (state === "connected" || state === "reconnecting" || state === "disconnected") {
        setConnectionState({
          state,
          attempt: typeof params.attempt === "number" ? params.attempt : undefined,
          reason: typeof params.reason === "string" ? params.reason : undefined,
          reconnected: typeof params.reconnected === "boolean" ? params.reconnected : undefined,
          refreshRequired: typeof params.refreshRequired === "boolean" ? params.refreshRequired : undefined,
          retryAfterMs: typeof params.retryAfterMs === "number" ? params.retryAfterMs : undefined,
        });
      }
      return;
    }
    const entry = pending.get(message.id);
    if (!entry) return;
    pending.delete(message.id);
    if (message.error) entry.reject(new Error(message.error.message));
    else entry.resolve(message.result);
  });
  function request(method: string, params: object = {}): Promise<any> {
    return new Promise((resolve, reject) => {
      if (closed) return reject(new Error("Ket proxy closed"));
      const id = ++next;
      const line = JSON.stringify({ jsonrpc: "2.0", id, method, params });
      pending.set(id, { resolve, reject });
      child.stdin.write(line + "\n");
    });
  }
  try {
    await request("initialize", {
      protocolVersion: "2025-06-18", capabilities: {},
      clientInfo: { name: "@ket/agent", version: "0.2.0" },
    });
    child.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
    initialized = true;
    setConnectionState({ state: "connected", reconnected: false, attempt: 0 });
  } catch (error) {
    close();
    throw error;
  }
  async function call(name: string, args: object = {}): Promise<Record<string, unknown>> {
    const result = await request("tools/call", { name, arguments: args });
    return JSON.parse(result.content[0].text);
  }
  return {
    request,
    readContext(options: ReadContextOptions) {
      return call("ket_read", options) as Promise<ReadContextResult>;
    },
    check(options: CheckOptions = {}) {
      return call("ket_check", options) as Promise<CheckResult>;
    },
    land(options: LandOptions) {
      return call("ket_land", options) as Promise<LandResult>;
    },
    resolve(options: ResolveOptions) {
      return call("ket_resolve", options) as Promise<ResolveResult>;
    },
    changes(options: ChangesOptions = {}) {
      return call("ket_changes", options) as Promise<ChangesResult>;
    },
    inspectProposal(slug: string, after = 0, diffRevision?: number) {
      return call("ket_proposal_inspect", { slug, after, diffRevision }) as Promise<ProposalResult>;
    },
    reviseProposal(slug: string, expectedRevision: number, selection: { patchIds?: string[]; goalId?: string; baseTrack?: string }) {
      return call("ket_proposal_revise", { ...selection, slug, expectedRevision }) as Promise<ProposalResult>;
    },
    /** Current MCP event stream connection state. */
    get connectionState(): ConnectionState {
      return connectionState;
    },
    /** Tool rejections are returned as Ket results with ok=false. */
    call,
    close: () => close(),
  };
}

export interface SubmissionStatus {
  slug: string;
  target: string;
  revision: number;
  status: "submitted" | "admitted" | "changes_requested" | "target_changed" | "rejected" | "integrated";
  cursor: number;
  reset: boolean;
  events: Array<Omit<ProposalEvent, "payload"> & {
    payload: { slug: string; target: string; revision: number; status: string };
  }>;
}

/** Use a repository read token with an explicit intake grant. Keep signing keys local. */
export function hostedProposals(remote: string, token: string) {
  const url = new URL(remote);
  const match = /^\/v1\/repos\/([\w-]+\/[\w-]+)\/?$/.exec(url.pathname);
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (!match || url.username || url.password || url.search || url.hash ||
      !(url.protocol === "https:" || (local && url.protocol === "http:"))) {
    throw new Error("Expected a secure hosted repository URL");
  }
  const repository = match[1];
  async function request(action: string, body: object): Promise<SubmissionStatus> {
    const response = await fetch(`${url.origin}/v1/repos/${repository}/intake/${action}`, {
      method: "POST", redirect: "error",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (!response.ok) throw new Error(`Proposal ${action} failed (${response.status})`);
    return response.json() as Promise<SubmissionStatus>;
  }
  return {
    submit(bundle: string, target: string) {
      return request("submit", { repository, target, bundle });
    },
    status(slug: string, after = 0) {
      return request("status", { slug, after });
    },
  };
}
