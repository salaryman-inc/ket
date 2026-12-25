import { resolve } from "node:path";
import { exportFrontierToGit } from "../core/git-bridge.ts";
import { exportGraphToDir, ingestTypeScriptRepo } from "../core/ingestor.ts";
import { WarmTypecheckDaemon } from "../core/warm-verifier.ts";
import { KetHttpDaemon } from "../mcp/ket-http-server.ts";
import { KetWorkspaceServer } from "../mcp/ket-server.ts";

const [cmd, targetArg, outArg] = process.argv.slice(2);

if (cmd === "ingest" && targetArg) {
  const dir = resolve(targetArg);
  const { graph, report } = ingestTypeScriptRepo(dir);
  const daemon = new WarmTypecheckDaemon(dir);
  const check = daemon.typecheckLens(graph);
  daemon.dispose();

  console.log("ket ingest summary:");
  console.log(`  sourceDir:        ${report.sourceDir}`);
  console.log(`  filesIngested:    ${report.filesIngested}`);
  console.log(`  nodesExtracted:   ${report.nodesExtracted}`);
  console.log(`  edgesResolved:    ${report.edgesResolved}`);
  console.log(`  externalImports:  ${report.externalImportsPreserved}`);
  console.log(`  roundTrip tsc OK: ${check.ok} (${check.timingsMs.typecheck}ms)`);
  if (!check.ok) {
    for (const err of check.typeErrors) console.error(`  ✗ ${err}`);
    process.exit(1);
  }
} else if (cmd === "export" && targetArg && outArg) {
  const { graph } = ingestTypeScriptRepo(resolve(targetArg));
  const files = exportGraphToDir(graph, resolve(outArg));
  console.log(`Exported ${files.length} projected modules to ${resolve(outArg)}`);
} else if (cmd === "git-export" && targetArg && outArg) {
  const ws = new KetWorkspaceServer(resolve(targetArg));
  const res = await exportFrontierToGit(ws, resolve(outArg));
  ws.dispose();
  console.log(
    `Exported Frontier ${res.frontier} -> Git commit ${res.commitSha.slice(0, 8)} (${res.filesWritten} files, logVerified=${res.logVerified})`,
  );
} else if (cmd === "serve" && targetArg) {
  const server = new KetWorkspaceServer(resolve(targetArg));
  server.serveStdio();
} else if (cmd === "serve-http" && targetArg) {
  const port = outArg ? Number(outArg) : 4173;
  const workspace = new KetWorkspaceServer(resolve(targetArg));
  const daemon = new KetHttpDaemon(workspace);
  const { url } = await daemon.start(port);
  console.log(`ket HTTP multi-agent daemon listening at ${url} (POST /rpc, GET /health)`);
} else {
  console.log("Usage:");
  console.log("  node src/cli/ket.ts ingest <ts-src-dir>");
  console.log("  node src/cli/ket.ts export <ts-src-dir> <out-dir>");
  console.log("  node src/cli/ket.ts git-export <ts-src-dir> <git-dir>");
  console.log("  node src/cli/ket.ts serve <ts-src-dir>            # MCP stdio server");
  console.log("  node src/cli/ket.ts serve-http <ts-src-dir> [port] # Shared HTTP multi-agent daemon");
}
