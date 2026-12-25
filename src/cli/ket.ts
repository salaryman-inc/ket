import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { exportFrontierToGit } from "../core/git-bridge.ts";
import {
  initKetWorkspace,
  landHumanLens,
  openHumanLens,
  syncHumanLens,
} from "../core/human-workspace.ts";
import { exportGraphToDir, ingestTypeScriptRepo } from "../core/ingestor.ts";
import type { ActorKeyPair } from "../core/security.ts";
import { WarmTypecheckDaemon } from "../core/warm-verifier.ts";
import { createDefaultLanguageRegistry } from "../languages/index.ts";
import { KetHttpDaemon } from "../mcp/ket-http-server.ts";
import { KetWorkspaceServer } from "../mcp/ket-server.ts";

const args = process.argv.slice(2);
const [cmd, arg1, arg2] = args;

function getFlag(name: string): string | undefined {
  const idx = args.indexOf(name);
  return idx !== -1 && idx + 1 < args.length ? args[idx + 1] : undefined;
}

if (cmd === "init" && arg1) {
  const srcDir = resolve(arg1);
  const storeRoot = getFlag("--store") ? resolve(getFlag("--store")!) : srcDir;
  const res = initKetWorkspace(srcDir, {
    storeRoot,
    actorId: getFlag("--actor") ?? "human-local",
    domain: getFlag("--domain") ?? "ket.local",
  });
  const ws = new KetWorkspaceServer(srcDir, { storeRoot });
  ws.registerPublicKeyAgent(res.actorId, res.keyPair.publicKeyPem, "ket-init", {
    allowedNodes: ["*"],
    allowNewNetworkEffect: true,
    allowNewDbEffect: true,
  });
  ws.persistConfig();
  ws.dispose();
  console.log(`Initialized ket workspace in ${storeRoot}`);
  console.log(`  config:   ${res.configPath}`);
  console.log(`  keypair:  ${res.keyPath} (ML-DSA-87 local private key)`);
  console.log(`  actorId:  ${res.actorId}`);
} else if (cmd === "open" && arg1 && arg2) {
  const srcDir = resolve(arg1);
  const workDir = resolve(arg2);
  const storeRoot = getFlag("--store") ? resolve(getFlag("--store")!) : srcDir;
  const ws = new KetWorkspaceServer(srcDir, { storeRoot });
  const status = await ws.callTool("ket_status", {});
  const opened = openHumanLens(ws.getFrontierGraph(), workDir, String(status.frontier));
  ws.dispose();
  console.log(
    `Opened local Lens at ${opened.workDir} (${opened.filesWritten} files @ ${opened.manifest.baseFrontier})`,
  );
} else if (cmd === "land" && arg1) {
  const workDir = resolve(arg1);
  const srcDir = getFlag("--src") ? resolve(getFlag("--src")!) : workDir;
  const storeRoot = getFlag("--store") ? resolve(getFlag("--store")!) : srcDir;
  const intent = getFlag("-m") ?? getFlag("--message") ?? "Human IDE edit";
  const goalId = getFlag("--goal");
  const target = getFlag("--target") === "prod" ? "prod" : "dev";

  const keyPath = join(storeRoot, ".ket", "human-key.json");
  const keyPair = existsSync(keyPath)
    ? (JSON.parse(readFileSync(keyPath, "utf8")) as ActorKeyPair)
    : undefined;

  const ws = new KetWorkspaceServer(srcDir, { storeRoot });
  const landed = await landHumanLens(workDir, ws, {
    actorId: keyPair?.actorId ?? getFlag("--actor") ?? "human-local",
    keyPair,
    intent,
    goalId,
    target,
  });
  ws.dispose();
  console.log(
    `Landed ${landed.patchesLanded.length} patch(es) from ${landed.filesProcessed.length} file(s) -> ${landed.frontier}`,
  );
} else if (cmd === "sync" && arg1 && arg2) {
  const srcDir = resolve(arg1);
  const workDir = resolve(arg2);
  const storeRoot = getFlag("--store") ? resolve(getFlag("--store")!) : srcDir;
  const ws = new KetWorkspaceServer(srcDir, { storeRoot });
  const status = await ws.callTool("ket_status", {});
  const synced = syncHumanLens(workDir, ws.getFrontierGraph(), String(status.frontier));
  ws.dispose();
  console.log(
    `Synced ${workDir} -> ${synced.frontier} (updated=${synced.updatedFiles.length}, preservedLocal=${synced.preservedLocalFiles.length})`,
  );
} else if (cmd === "metrics" && arg1) {
  const storeRoot = resolve(arg1);
  const ws = new KetWorkspaceServer(storeRoot, { storeRoot });
  console.log(JSON.stringify(ws.metrics.summarize(), null, 2));
  ws.dispose();
} else if (cmd === "ingest" && arg1) {
  const dir = resolve(arg1);
  const registry = createDefaultLanguageRegistry();
  const detected = registry.detectLanguagesInDir(dir);
  const isPolyglot = detected.some((l) => l !== "ts");

  if (isPolyglot) {
    const res = await registry.ingestPolyglotRepo(dir);
    console.log("ket polyglot ingest summary:");
    console.log(`  sourceDir:          ${dir}`);
    console.log(`  languagesDetected:  ${res.languagesDetected.join(", ")}`);
    console.log(`  filesIngested:      ${res.filesIngested}`);
    console.log(`  nodesExtracted:     ${res.nodesExtracted}`);
    console.log(`  edgesResolved:      ${res.edgesResolved}`);
    console.log(`  polyglotResources:  ${res.polyglotResourcesLinked}`);
  } else {
    const { graph, report } = ingestTypeScriptRepo(dir);
    const daemon = new WarmTypecheckDaemon(dir);
    const check = daemon.typecheckLens(graph);
    daemon.dispose();

    console.log("ket ingest summary:");
    console.log(`  sourceDir:        ${report.sourceDir}`);
    console.log(`  filesIngested:    ${report.filesIngested}`);
    console.log(`  assetsIngested:   ${report.assetsIngested ?? 0}`);
    console.log(`  nodesExtracted:   ${report.nodesExtracted}`);
    console.log(`  edgesResolved:    ${report.edgesResolved}`);
    console.log(`  externalImports:  ${report.externalImportsPreserved}`);
    console.log(`  roundTrip tsc OK: ${check.ok} (${check.timingsMs.typecheck}ms)`);
    if (!check.ok) {
      for (const err of check.typeErrors) console.error(`  ✗ ${err}`);
      process.exit(1);
    }
  }
} else if (cmd === "export" && arg1 && arg2) {
  const { graph } = ingestTypeScriptRepo(resolve(arg1));
  const files = exportGraphToDir(graph, resolve(arg2));
  console.log(`Exported ${files.length} projected modules/assets to ${resolve(arg2)}`);
} else if (cmd === "git-export" && arg1 && arg2) {
  const ws = new KetWorkspaceServer(resolve(arg1));
  const res = await exportFrontierToGit(ws, resolve(arg2));
  ws.dispose();
  console.log(
    `Exported Frontier ${res.frontier} -> Git commit ${res.commitSha.slice(0, 8)} (${res.filesWritten} files, logVerified=${res.logVerified})`,
  );
} else if (cmd === "serve" && arg1) {
  const profile = getFlag("--profile") === "agent" ? "agent" : "full";
  const server = new KetWorkspaceServer(resolve(arg1), { mcpProfile: profile });
  server.serveStdio();
} else if (cmd === "serve-http" && arg1) {
  const port = arg2 && !arg2.startsWith("--") ? Number(arg2) : 4173;
  const profile = getFlag("--profile") === "agent" ? "agent" : "full";
  const workspace = new KetWorkspaceServer(resolve(arg1), { mcpProfile: profile });
  const daemon = new KetHttpDaemon(workspace);
  const { url } = await daemon.start(port);
  console.log(`ket HTTP multi-agent daemon listening at ${url} (profile=${profile}, POST /rpc, GET /, GET /events)`);
} else {
  console.log("Usage:");
  console.log("  node src/cli/ket.ts init <src-dir> [--store <dir>]");
  console.log("  node src/cli/ket.ts open <src-dir> <work-dir> [--store <dir>]");
  console.log("  node src/cli/ket.ts land <work-dir> --src <src-dir> -m <msg> [--target dev|prod]");
  console.log("  node src/cli/ket.ts sync <src-dir> <work-dir> [--store <dir>]");
  console.log("  node src/cli/ket.ts metrics <src-dir>");
  console.log("  node src/cli/ket.ts ingest <ts-src-dir>");
  console.log("  node src/cli/ket.ts export <ts-src-dir> <out-dir>");
  console.log("  node src/cli/ket.ts git-export <ts-src-dir> <git-dir>");
  console.log("  node src/cli/ket.ts serve <ts-src-dir> [--profile agent|full]");
  console.log("  node src/cli/ket.ts serve-http <ts-src-dir> [port] [--profile agent|full]");
}
