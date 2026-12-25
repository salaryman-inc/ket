import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { KetWorkspaceServer } from "./ket-server.ts";
import { renderFrontierDashboardHtml } from "./visualizer-ui.ts";

interface JsonRpcReq {
  jsonrpc: "2.0";
  id?: string | number;
  method: string;
  params?: Record<string, unknown>;
}

/**
 * Shared HTTP JSON-RPC 2.0 Multi-Agent Daemon (`ket serve-http`):
 * Allows 3–50 live agents to connect concurrently to ONE live Frontier Solver,
 * serializing Frontier mutations cleanly via an in-process mutex while maintaining
 * per-agent Lens sessions, ML-DSA-87 signing, and capability policies.
 */
export class KetHttpDaemon {
  readonly workspace: KetWorkspaceServer;
  private server: Server | null = null;
  private mutexTail: Promise<void> = Promise.resolve();
  private readonly sseClients = new Set<ServerResponse>();
  private readonly sseUnsubs = new Map<ServerResponse, () => void>();

  constructor(workspace: KetWorkspaceServer) {
    this.workspace = workspace;
  }

  private async withLock<T>(fn: () => Promise<T>): Promise<T> {
    let release!: () => void;
    const next = new Promise<void>((r) => {
      release = r;
    });
    const prev = this.mutexTail;
    this.mutexTail = prev.then(() => next);
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }

  async start(port = 0, host = "127.0.0.1"): Promise<{ url: string; port: number }> {
    if (this.server) {
      throw new Error("KetHttpDaemon already running");
    }

    this.server = createServer((req, res) => {
      void this.handleRequest(req, res);
    });

    await new Promise<void>((resolveListen, rejectListen) => {
      this.server!.once("error", rejectListen);
      this.server!.listen(port, host, () => resolveListen());
    });

    const addr = this.server.address() as AddressInfo;
    return { url: `http://${host}:${addr.port}`, port: addr.port };
  }

  async stop(): Promise<void> {
    for (const client of this.sseClients) {
      const unsub = this.sseUnsubs.get(client);
      if (unsub) unsub();
      try {
        client.end();
      } catch {
        // ignore closed sockets
      }
    }
    this.sseClients.clear();
    this.sseUnsubs.clear();
    if (!this.server) return;
    await new Promise<void>((resolveClose) => {
      this.server!.close(() => resolveClose());
    });
    this.server = null;
  }

  private async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    if (req.method === "GET" && (req.url === "/" || req.url === "/ui")) {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(renderFrontierDashboardHtml());
      return;
    }

    if (req.method === "GET" && req.url === "/api/graph") {
      const snap = await this.withLock(async () => this.workspace.getDashboardSnapshot());
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(snap));
      return;
    }

    if (req.method === "GET" && req.url === "/api/events") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ events: this.workspace.eventBus.getHistory() }));
      return;
    }

    if (req.method === "POST" && req.url === "/api/action") {
      const chunks: Buffer[] = [];
      for await (const chunk of req) {
        chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
      }
      try {
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
          tool?: string;
          args?: Record<string, unknown>;
        };
        const allowed = new Set([
          "ket_preview_approve",
          "ket_promote",
          "ket_preview_create",
          "ket_envs",
        ]);
        if (!body.tool || !allowed.has(body.tool)) {
          this.sendJson(res, { ok: false, error: `Action "${body.tool ?? ""}" is not allowed` });
          return;
        }
        const result = await this.withLock(() =>
          this.workspace.callTool(body.tool!, body.args ?? {}),
        );
        this.sendJson(res, result);
      } catch (err) {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: false, error: err instanceof Error ? err.message : String(err) }));
      }
      return;
    }

    if (req.method === "GET" && req.url === "/events") {
      res.writeHead(200, {
        "content-type": "text/event-stream",
        "cache-control": "no-cache",
        connection: "keep-alive",
      });
      // Replay recent history so newly connected agents/UIs catch up immediately
      for (const ev of this.workspace.eventBus.getHistory()) {
        res.write(`id: ${ev.seq}\ndata: ${JSON.stringify(ev)}\n\n`);
      }
      this.sseClients.add(res);
      const unsub = this.workspace.eventBus.subscribe((ev) => {
        res.write(`id: ${ev.seq}\ndata: ${JSON.stringify(ev)}\n\n`);
      });
      this.sseUnsubs.set(res, unsub);
      req.on("close", () => {
        unsub();
        this.sseUnsubs.delete(res);
        this.sseClients.delete(res);
      });
      return;
    }

    if (req.method === "GET" && req.url === "/health") {
      const status = await this.withLock(() => this.workspace.callTool("ket_status", {}));
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, ...status }));
      return;
    }

    if (req.method === "POST" && req.url === "/rpc") {
      const chunks: Buffer[] = [];
      for await (const chunk of req) {
        chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
      }
      const raw = Buffer.concat(chunks).toString("utf8");

      let rpc: JsonRpcReq;
      try {
        rpc = JSON.parse(raw) as JsonRpcReq;
      } catch {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32700, message: "Parse error" },
          }),
        );
        return;
      }

      const id = rpc.id ?? null;
      try {
        if (rpc.method === "initialize") {
          this.sendJson(res, {
            jsonrpc: "2.0",
            id,
            result: {
              protocolVersion: "2024-11-05",
              capabilities: { tools: {} },
              serverInfo: { name: "ket-http-daemon", version: "0.1.0" },
            },
          });
        } else if (rpc.method === "tools/list") {
          this.sendJson(res, {
            jsonrpc: "2.0",
            id,
            result: { tools: this.workspace.getToolDefinitions() },
          });
        } else if (rpc.method === "tools/call") {
          const toolName = String(rpc.params?.name ?? "");
          const toolArgs = (rpc.params?.arguments ?? {}) as Record<string, unknown>;
          const result = await this.withLock(() =>
            this.workspace.callTool(toolName, toolArgs),
          );
          const isError = result.ok === false;
          this.sendJson(res, {
            jsonrpc: "2.0",
            id,
            result: {
              isError,
              content: [{ type: "text", text: JSON.stringify(result) }],
            },
          });
        } else {
          this.sendJson(res, {
            jsonrpc: "2.0",
            id,
            error: { code: -32601, message: `Method not found: ${rpc.method}` },
          });
        }
      } catch (err) {
        this.sendJson(res, {
          jsonrpc: "2.0",
          id,
          error: {
            code: -32000,
            message: err instanceof Error ? err.message : String(err),
          },
        });
      }
      return;
    }

    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "Not found" }));
  }

  private sendJson(res: ServerResponse, body: unknown): void {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify(body));
  }
}
