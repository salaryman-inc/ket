import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import ts from "typescript";
import { exportGraphToDir } from "./ingestor.ts";
import {
  generateClientKeyPair,
  signPatchWithPrivateKey,
  type ActorKeyPair,
} from "./security.ts";
import type { CausalPatch, ModuleName, NodeID } from "./types.ts";
import type { CapabilityPolicy } from "./security.ts";

/** Structural workspace interface so `src/core/git-bridge.ts` has zero upward dependency on `src/mcp/`. */
export interface KetBridgeWorkspace {
  readonly store: { getEntries(): readonly { entryHash: string }[] };
  callTool(name: string, args: Record<string, unknown>): Promise<Record<string, unknown>>;
  registerPublicKeyAgent(
    actorId: string,
    publicKeyPem: string,
    delegatedBy: string,
    policy?: Partial<CapabilityPolicy>,
  ): void;
}

export interface GitExportResult {
  commitSha: string;
  frontier: string;
  filesWritten: number;
  logTipSha512: string | null;
  logVerified: boolean;
}

export interface GitIngestCommitResult {
  commitSha: string;
  humanAuthor: string;
  commitMessage: string;
  modulesTouched: ModuleName[];
  patchesCollapsed: string[];
  frontier: string;
  warmTypecheckOk: boolean;
}

function runGit(cwd: string, args: string[], envExtra?: Record<string, string>): string {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
    env: envExtra ? { ...process.env, ...envExtra } : process.env,
  }).trim();
}

function ensureGitRepo(repoDir: string): void {
  mkdirSync(repoDir, { recursive: true });
  if (!existsSync(join(repoDir, ".git"))) {
    runGit(repoDir, ["init", "-b", "main"]);
    runGit(repoDir, ["config", "user.name", "ket-bridge"]);
    runGit(repoDir, ["config", "user.email", "ket@local.dev"]);
  }
}

/**
 * Bi-Directional Git Bridge (Frontier -> Git):
 * Projects the Blessed Frontier to ordinary TypeScript files inside a real Git repository
 * and creates a signed-provenance Git commit carrying SHA-512 log tip & ML-DSA-87 trailers.
 */
export async function exportFrontierToGit(
  workspace: KetBridgeWorkspace,
  gitRepoDir: string,
  options?: {
    subDir?: string;
    message?: string;
    authorName?: string;
    authorEmail?: string;
  },
): Promise<GitExportResult> {
  const repoDir = resolve(gitRepoDir);
  ensureGitRepo(repoDir);

  const subDir = options?.subDir ?? "src";
  const targetDir = join(repoDir, subDir);
  const status = await workspace.callTool("ket_status", {});
  const frontier = String(status.frontier);
  const logIntegrity = status.logIntegrity as { ok: boolean; checkedEntries: number };
  const entries = workspace.store.getEntries();
  const logTipSha512 = entries.length > 0 ? entries[entries.length - 1]!.entryHash : null;

  const snap = await workspace.callTool("ket_pull_snapshot", {});
  const exported = await workspace.callTool("ket_export", { outDir: targetDir });
  const filesWritten = Number(exported.filesWritten ?? 0);

  runGit(repoDir, ["add", "-A"]);

  const commitTitle = options?.message ?? `ket: materialize Frontier ${frontier}`;
  const commitBody = [
    commitTitle,
    "",
    `Ket-Frontier: ${frontier}`,
    `Ket-Nodes: ${snap.nodeCount ?? 0}`,
    `Ket-Log-Entries: ${logIntegrity.checkedEntries}`,
    `Ket-Log-Tip-SHA512: ${logTipSha512 ?? "none"}`,
    `Ket-PQ-Signatures: ${logIntegrity.ok ? "ML-DSA-87-verified" : "UNVERIFIED"}`,
  ].join("\n");

  const envExtra =
    options?.authorName || options?.authorEmail
      ? {
          GIT_AUTHOR_NAME: options.authorName ?? "ket-bridge",
          GIT_AUTHOR_EMAIL: options.authorEmail ?? "ket@local.dev",
          GIT_COMMITTER_NAME: options.authorName ?? "ket-bridge",
          GIT_COMMITTER_EMAIL: options.authorEmail ?? "ket@local.dev",
        }
      : undefined;

  runGit(repoDir, ["commit", "--allow-empty", "-m", commitBody], envExtra);
  const commitSha = runGit(repoDir, ["rev-parse", "HEAD"]);

  void exportGraphToDir;
  return {
    commitSha,
    frontier,
    filesWritten,
    logTipSha512,
    logVerified: logIntegrity.ok,
  };
}

function getTopLevelDeclName(stmt: ts.Statement): string | null {
  if (
    (ts.isFunctionDeclaration(stmt) ||
      ts.isInterfaceDeclaration(stmt) ||
      ts.isTypeAliasDeclaration(stmt) ||
      ts.isClassDeclaration(stmt)) &&
    stmt.name
  ) {
    return stmt.name.text;
  }
  if (ts.isVariableStatement(stmt)) {
    const first = stmt.declarationList.declarations[0];
    if (first && ts.isIdentifier(first.name)) return first.name.text;
  }
  return null;
}

/**
 * Bi-Directional Git Bridge (Human Git Commit -> Frontier):
 * Inspects a real Git commit authored by a human developer, lifts modified/added TypeScript
 * declarations into client-signed ML-DSA-87 CausalPatches, and collapses them into the live
 * `ket` Frontier — commuting cleanly with concurrent agent edits!
 */
export async function ingestHumanGitCommitToFrontier(
  workspace: KetBridgeWorkspace,
  gitRepoDir: string,
  commitRef = "HEAD",
  options?: {
    subDir?: string;
    actorId?: string;
    keyPair?: ActorKeyPair;
  },
): Promise<GitIngestCommitResult> {
  const repoDir = resolve(gitRepoDir);
  const subDir = options?.subDir ?? "src";
  const commitSha = runGit(repoDir, ["rev-parse", commitRef]);
  const humanAuthor = runGit(repoDir, ["show", "-s", "--format=%an <%ae>", commitSha]);
  const commitMessage = runGit(repoDir, ["show", "-s", "--format=%s", commitSha]);
  const actorId =
    options?.actorId ??
    `human-${humanAuthor.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "")}`;

  // Zero-trust: human bridge signs locally with its own ML-DSA-87 keypair (public key only on server!)
  const keyPair = options?.keyPair ?? generateClientKeyPair(actorId);
  workspace.registerPublicKeyAgent(actorId, keyPair.publicKeyPem, "git-bridge", {
    allowedNodes: ["*"],
    allowNewNetworkEffect: false,
    allowNewDbEffect: false,
  });

  const changedOutput = runGit(repoDir, [
    "diff-tree",
    "--no-commit-id",
    "--name-only",
    "-r",
    commitSha,
  ]);
  const changedRelPaths = changedOutput
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter((p) => p.endsWith(".ts") && !p.endsWith(".d.ts"));

  const srcRoot = join(repoDir, subDir);
  const modulesTouched: ModuleName[] = [];
  const patchesCollapsed: string[] = [];

  for (const relPath of changedRelPaths) {
    const absPath = join(repoDir, relPath);
    if (!existsSync(absPath)) continue;
    const relFromSrc = relative(srcRoot, absPath).split(sep).join("/");
    if (relFromSrc.startsWith("..")) continue;
    const moduleName = relFromSrc.replace(/\.ts$/, "").replace(/\//g, "__");
    modulesTouched.push(moduleName);

    const fileContent = readFileSync(absPath, "utf8");
    const sf = ts.createSourceFile(absPath, fileContent, ts.ScriptTarget.ES2023, true);

    const listRes = await workspace.callTool("ket_list_nodes", { module: moduleName });
    const existingNodes = (listRes.nodes as { id: NodeID; name: string }[]) ?? [];
    const byName = new Map(existingNodes.map((n) => [n.name, n.id]));

    for (const stmt of sf.statements) {
      if (ts.isImportDeclaration(stmt)) continue;
      const declName = getTopLevelDeclName(stmt);
      if (!declName) continue;
      const declCode = stmt.getText(sf).trim();
      const targetNodeId = byName.get(declName);

      // Skip unchanged declarations by comparing against current rendered node code
      if (targetNodeId) {
        const curRead = await workspace.callTool("ket_read", {
          actorId,
          nodeId: targetNodeId,
          refresh: true,
        });
        if (String(curRead.code ?? "").trim() === declCode) {
          continue;
        }
      }

      const prep = await workspace.callTool("ket_prepare_edit", {
        actorId,
        delegatedBy: "git-bridge",
        intent: `Git commit ${commitSha.slice(0, 8)} (${humanAuthor}): ${commitMessage}`,
        goalId: `GIT-${commitSha.slice(0, 8)}`,
        module: moduleName,
        targetNodeId,
        code: declCode,
      });
      if (prep.ok === false) {
        throw new Error(`Git bridge prepare failed for ${moduleName}::${declName}: ${JSON.stringify(prep)}`);
      }

      const unsignedPatch = prep.unsignedPatch as CausalPatch;
      const signedPatch = signPatchWithPrivateKey(
        unsignedPatch,
        { actorId, actorType: "human", delegatedBy: "git-bridge" },
        keyPair.privateKeyPem,
      );
      const submitRes = await workspace.callTool("ket_submit_signed_patch", {
        patch: signedPatch,
        solveMode: "component",
      });
      if (submitRes.ok !== true) {
        throw new Error(`Git bridge submit failed for ${moduleName}::${declName}: ${JSON.stringify(submitRes)}`);
      }
      patchesCollapsed.push(String(submitRes.patchId));
    }
  }

  const finalStatus = await workspace.callTool("ket_status", {});
  const warm = finalStatus.warmTypecheck as { ok: boolean };

  return {
    commitSha,
    humanAuthor,
    commitMessage,
    modulesTouched: [...new Set(modulesTouched)],
    patchesCollapsed,
    frontier: String(finalStatus.frontier),
    warmTypecheckOk: Boolean(warm?.ok),
  };
}
