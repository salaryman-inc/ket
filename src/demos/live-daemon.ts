import { rmSync } from "node:fs";
import { resolve } from "node:path";
import { KetHttpDaemon } from "../mcp/ket-http-server.ts";
import { KetWorkspaceServer } from "../mcp/ket-server.ts";

const sampleDir = resolve("sample-app/src");
const storeRoot = resolve(".ket-live-test");
const resume = process.argv.includes("--resume");
if (!resume) {
  rmSync(storeRoot, { recursive: true, force: true });
}

const workspace = new KetWorkspaceServer(sampleDir, {
  storeRoot,
  defaultAllowAll: false,
});

// Scoped least-privilege CapabilityPolicies (matching Lean 4 Security.lean!)
workspace.registerAgent("agent-pricing", "human-lead", {
  allowedNodes: [
    "fn_pricing_computeTax",
    "module:pricing/*",
  ],
  allowNewNetworkEffect: false,
  allowNewDbEffect: false,
});

workspace.registerAgent("agent-orders", "human-lead", {
  allowedNodes: [
    "module:pricing/*",
    "fn_orders_placeOrder",
  ],
  allowNewNetworkEffect: false,
  allowNewDbEffect: false,
});

workspace.registerAgent("agent-risk", "human-lead", {
  allowedNodes: ["fn_orders_placeOrder"],
  allowNewNetworkEffect: false,
  allowNewDbEffect: false,
});

workspace.registerAgent("agent-synthesizer", "system", {
  allowedNodes: ["fn_orders_placeOrder"],
  allowNewNetworkEffect: false,
  allowNewDbEffect: false,
});

const daemon = new KetHttpDaemon(workspace);
const port = Number(process.argv[2] ?? 4173);
const { url } = await daemon.start(port, "127.0.0.1");
console.log(`KET_LIVE_DAEMON_READY ${url} store=${storeRoot}`);
