import { spawn } from "node:child_process";
import { createInterface } from "node:readline";

export interface AgentOptions {
  /** Loopback origin printed by ket serve-http. */
  daemon: string;
  cert: string;
  key: string;
  /** Defaults to KET_DAEMON_TOKEN from the environment. */
  token?: string;
  /** Path to the ket executable. */
  ket?: string;
  onUpdate?: (uri: string) => void;
}

type Pending = { resolve: (value: any) => void; reject: (error: Error) => void };

/** Keep one stdio proxy per agent so independent swarms never share a key or session. */
export async function connectAgent(options: AgentOptions) {
  const child = spawn(options.ket ?? "ket", [
    "agent-proxy", "--daemon", options.daemon, "--key", options.key, "--cert", options.cert,
  ], {
    stdio: ["pipe", "pipe", "inherit"],
    env: { ...process.env, KET_DAEMON_TOKEN: options.token ?? process.env.KET_DAEMON_TOKEN },
    windowsHide: true,
  });
  let next = 0;
  let closed = false;
  const pending = new Map<number, Pending>();
  function close(error = new Error("Ket proxy closed")) {
    if (closed) return;
    closed = true;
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
      options.onUpdate?.(message.params.uri);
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
  } catch (error) {
    close();
    throw error;
  }
  return {
    request,
    /** Tool rejections are returned as Ket results with ok=false. */
    async call(name: string, args: object = {}): Promise<Record<string, unknown>> {
      const result = await request("tools/call", { name, arguments: args });
      return JSON.parse(result.content[0].text);
    },
    close: () => close(),
  };
}
