import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import ts from "typescript";
import type { SemanticGraph } from "./graph.ts";
import { exportGraphToDir } from "./ingestor.ts";
import { projectAssetNodes, projectGraph } from "./projector.ts";
import {
  generateClientKeyPair,
  signPatchWithPrivateKey,
  type ActorKeyPair,
  type CapabilityPolicy,
} from "./security.ts";
import type { CausalPatch, FrontierID, NodeID } from "./types.ts";
import {
  loadKetConfig,
  saveKetConfig,
  type KetConfig,
} from "./workspace-config.ts";

export interface HumanLensManifest {
  version: 1;
  baseFrontier: FrontierID;
  openedAt: string;
  fileHashes: Record<string, string>;
}

export interface HumanLandWorkspace {
  callTool(name: string, args: Record<string, unknown>): Promise<Record<string, unknown>>;
  registerPublicKeyAgent(
    actorId: string,
    publicKeyPem: string,
    delegatedBy: string,
    policy?: Partial<CapabilityPolicy>,
  ): void;
}

function sha384(content: string): string {
  return createHash("sha384").update(content).digest("hex").slice(0, 24);
}

function walkWorkspaceFiles(rootDir: string): string[] {
  const out: string[] = [];
  const skip = new Set(["node_modules", ".git", ".ket", ".next", "dist"]);
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir)) {
      if (skip.has(entry) || entry === ".ket-lens.json") continue;
      const full = join(dir, entry);
      const st = statSync(full);
      if (st.isDirectory()) walk(full);
      else out.push(full);
    }
  };
  if (existsSync(rootDir)) walk(rootDir);
  return out.sort();
}

function toRelPosix(root: string, abs: string): string {
  return relative(root, abs).split(sep).join("/");
}

function getTopLevelDeclName(stmt: ts.Statement): string | null {
  if (
    (ts.isFunctionDeclaration(stmt) ||
      ts.isInterfaceDeclaration(stmt) ||
      ts.isTypeAliasDeclaration(stmt) ||
      ts.isClassDeclaration(stmt) ||
      ts.isEnumDeclaration(stmt)) &&
    stmt.name
  ) {
    return stmt.name.text;
  }
  if (ts.isModuleDeclaration(stmt) && ts.isIdentifier(stmt.name)) {
    return stmt.name.text;
  }
  if (ts.isVariableStatement(stmt)) {
    const first = stmt.declarationList.declarations[0];
    if (first && ts.isIdentifier(first.name)) return first.name.text;
  }
  return null;
}

/**
 * `ket init`: Initialize `.ket/config.json` and a local client-side ML-DSA-87 keypair
 * (`.ket/human-key.json`) so the human developer signs every edit locally.
 */
export function initKetWorkspace(
  sourceDir: string,
  options?: { storeRoot?: string; actorId?: string; domain?: string },
): {
  configPath: string;
  keyPath: string;
  actorId: string;
  keyPair: ActorKeyPair;
  config: KetConfig;
} {
  const storeRoot = resolve(options?.storeRoot ?? sourceDir);
  const actorId = options?.actorId ?? "human-local";
  const ketDir = join(storeRoot, ".ket");
  mkdirSync(ketDir, { recursive: true });

  const keyPath = join(ketDir, "human-key.json");
  let keyPair: ActorKeyPair;
  if (existsSync(keyPath)) {
    keyPair = JSON.parse(readFileSync(keyPath, "utf8")) as ActorKeyPair;
  } else {
    keyPair = generateClientKeyPair(actorId);
    writeFileSync(keyPath, JSON.stringify(keyPair, null, 2), "utf8");
  }

  const existingCfg = loadKetConfig(storeRoot);
  const config: KetConfig = existingCfg ?? {
    version: 1,
    sourceDir: resolve(sourceDir),
    defaultAllowAll: true,
    enableLoop2Worker: true,
    domain: options?.domain ?? "ket.local",
    mcpProfile: "full",
    policies: {
      [actorId]: {
        allowedNodes: ["*"],
        allowNewNetworkEffect: true,
        allowNewDbEffect: true,
        protectedWitnesses: [],
      },
    },
  };
  const configPath = saveKetConfig(storeRoot, config);

  return { configPath, keyPath, actorId, keyPair, config };
}

/**
 * `ket open`: Materialize a local IDE workspace Lens directory containing all projected
 * `.ts`/`.tsx` modules + opaque non-code assets, plus a `.ket-lens.json` baseline manifest.
 */
export function openHumanLens(
  graph: SemanticGraph,
  workDir: string,
  frontier: FrontierID,
): { workDir: string; filesWritten: number; manifest: HumanLensManifest } {
  const absWork = resolve(workDir);
  const written = exportGraphToDir(graph, absWork);
  const fileHashes: Record<string, string> = {};
  for (const abs of written) {
    const rel = toRelPosix(absWork, abs);
    fileHashes[rel] = sha384(readFileSync(abs, "utf8"));
  }
  const manifest: HumanLensManifest = {
    version: 1,
    baseFrontier: frontier,
    openedAt: new Date().toISOString(),
    fileHashes,
  };
  writeFileSync(join(absWork, ".ket-lens.json"), JSON.stringify(manifest, null, 2), "utf8");
  return { workDir: absWork, filesWritten: written.length, manifest };
}

export function diffHumanLens(workDir: string): {
  baseFrontier: FrontierID;
  modified: string[];
  added: string[];
  unchanged: string[];
} {
  const absWork = resolve(workDir);
  const manifestPath = join(absWork, ".ket-lens.json");
  if (!existsSync(manifestPath)) {
    throw new Error(`No .ket-lens.json found in ${absWork}. Run \`ket open\` first.`);
  }
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as HumanLensManifest;
  const modified: string[] = [];
  const added: string[] = [];
  const unchanged: string[] = [];

  for (const abs of walkWorkspaceFiles(absWork)) {
    const rel = toRelPosix(absWork, abs);
    const curHash = sha384(readFileSync(abs, "utf8"));
    const prevHash = manifest.fileHashes[rel];
    if (prevHash === undefined) added.push(rel);
    else if (prevHash !== curHash) modified.push(rel);
    else unchanged.push(rel);
  }
  return { baseFrontier: manifest.baseFrontier, modified, added, unchanged };
}

/**
 * `ket land`: Diff local IDE edits in `workDir`, bind changed declarations via `ts.TypeChecker`,
 * sign locally with the developer's `ML-DSA-87` private key (zero-trust!), and land onto `dev` or `prod`!
 */
export async function landHumanLens(
  workDir: string,
  workspace: HumanLandWorkspace,
  options: {
    actorId?: string;
    keyPair?: ActorKeyPair;
    intent: string;
    goalId?: string;
    target?: "dev" | "prod";
  },
): Promise<{
  ok: boolean;
  filesProcessed: string[];
  patchesLanded: string[];
  frontier: string;
}> {
  const absWork = resolve(workDir);
  const diff = diffHumanLens(absWork);
  const changed = [...diff.modified, ...diff.added].filter(
    (p) => p.endsWith(".ts") || p.endsWith(".tsx"),
  );
  const actorId = options.actorId ?? "human-local";
  const keyPair = options.keyPair ?? generateClientKeyPair(actorId);
  workspace.registerPublicKeyAgent(actorId, keyPair.publicKeyPem, "human-cli", {
    allowedNodes: ["*"],
    allowNewNetworkEffect: true,
    allowNewDbEffect: true,
  });

  const patchesLanded: string[] = [];
  const allNodesRes = await workspace.callTool("ket_list_nodes", {});
  const allNodes = (allNodesRes.nodes as { id: NodeID; module: string; name: string; filePath?: string }[]) ?? [];

  for (const relPath of changed) {
    const absPath = join(absWork, relPath);
    const fileContent = readFileSync(absPath, "utf8");
    const sf = ts.createSourceFile(absPath, fileContent, ts.ScriptTarget.ES2023, true);

    const matchingMod =
      allNodes.find((n) => n.filePath === relPath)?.module ??
      relPath.replace(/\.tsx?$/, "").replace(/\//g, "__").replace(/[^a-zA-Z0-9_-]/g, "_");
    const existingByName = new Map(
      allNodes.filter((n) => n.module === matchingMod).map((n) => [n.name, n.id]),
    );

    for (const stmt of sf.statements) {
      if (ts.isImportDeclaration(stmt)) continue;
      if (
        ts.isExpressionStatement(stmt) &&
        ts.isStringLiteral(stmt.expression) &&
        (stmt.expression.text === "use client" || stmt.expression.text === "use server")
      ) {
        continue;
      }
      const declName = getTopLevelDeclName(stmt);
      if (!declName) continue;
      const declCode = stmt.getText(sf).trim();
      const targetNodeId = existingByName.get(declName);

      if (targetNodeId) {
        const cur = await workspace.callTool("ket_read", {
          actorId,
          nodeId: targetNodeId,
          refresh: true,
        });
        if (String(cur.code ?? "").trim() === declCode) continue;
      }

      if (options.target === "prod") {
        const hf = await workspace.callTool("ket_hotfix_prod", {
          actorId,
          module: matchingMod,
          targetNodeId,
          intent: options.intent,
          goalId: options.goalId,
          code: declCode,
        });
        if (hf.ok !== true) {
          throw new Error(`ket land --target prod failed: ${JSON.stringify(hf)}`);
        }
        patchesLanded.push(String(hf.patchId));
        continue;
      }

      const prep = await workspace.callTool("ket_prepare_edit", {
        actorId,
        delegatedBy: "human-cli",
        intent: options.intent,
        goalId: options.goalId,
        module: matchingMod,
        targetNodeId,
        code: declCode,
      });
      if (prep.ok === false) {
        throw new Error(`ket land prepare failed: ${JSON.stringify(prep)}`);
      }
      const signed = signPatchWithPrivateKey(
        prep.unsignedPatch as CausalPatch,
        { actorId, actorType: "human", delegatedBy: "human-cli" },
        keyPair.privateKeyPem,
      );
      const sub = await workspace.callTool("ket_submit_signed_patch", {
        patch: signed,
        solveMode: "component",
      });
      if (sub.ok !== true) {
        throw new Error(`ket land submit failed: ${JSON.stringify(sub)}`);
      }
      patchesLanded.push(String(sub.patchId));
    }
  }

  const st = await workspace.callTool("ket_status", {});
  const frontier = String(st.frontier);

  // Refresh manifest hashes for landed files
  const manifestPath = join(absWork, ".ket-lens.json");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as HumanLensManifest;
  manifest.baseFrontier = frontier;
  for (const rel of changed) {
    manifest.fileHashes[rel] = sha384(readFileSync(join(absWork, rel), "utf8"));
  }
  writeFileSync(manifestPath, JSON.stringify(manifest, null, 2), "utf8");

  return { ok: true, filesProcessed: changed, patchesLanded, frontier };
}

/**
 * `ket sync`: Pull the latest Frontier into `workDir`, updating files untouched locally
 * while safely preserving any files currently modified in the developer's IDE.
 */
export function syncHumanLens(
  workDir: string,
  latestGraph: SemanticGraph,
  latestFrontier: FrontierID,
): {
  frontier: FrontierID;
  updatedFiles: string[];
  preservedLocalFiles: string[];
} {
  const absWork = resolve(workDir);
  const diff = diffHumanLens(absWork);
  const dirtySet = new Set([...diff.modified, ...diff.added]);

  const projected = projectGraph(latestGraph);
  const modToRelPath = new Map<string, string>();
  for (const mod of projected) {
    const ext = mod.fileName.endsWith(".tsx") ? ".tsx" : ".ts";
    modToRelPath.set(
      mod.moduleName,
      mod.filePath ?? `${mod.moduleName.replace(/__/g, "/")}${ext}`,
    );
  }

  const manifestPath = join(absWork, ".ket-lens.json");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as HumanLensManifest;
  const updatedFiles: string[] = [];
  const preservedLocalFiles: string[] = [];

  for (const mod of projected) {
    const relPath = modToRelPath.get(mod.moduleName)!;
    if (dirtySet.has(relPath)) {
      preservedLocalFiles.push(relPath);
      continue;
    }
    const rewrittenCode = mod.code.replace(
      /from "\.\/([^"]+)\.(tsx?)";/g,
      (full, targetMod: string) => {
        const targetRel = modToRelPath.get(targetMod);
        if (!targetRel) return full;
        let rel = relative(dirname(relPath), targetRel).split(sep).join("/");
        if (!rel.startsWith(".")) rel = `./${rel}`;
        return `from "${rel}";`;
      },
    );
    const absPath = join(absWork, relPath);
    mkdirSync(dirname(absPath), { recursive: true });
    writeFileSync(absPath, rewrittenCode, "utf8");
    manifest.fileHashes[relPath] = sha384(rewrittenCode);
    updatedFiles.push(relPath);
  }

  for (const asset of projectAssetNodes(latestGraph)) {
    if (dirtySet.has(asset.filePath)) {
      preservedLocalFiles.push(asset.filePath);
      continue;
    }
    const absPath = join(absWork, asset.filePath);
    mkdirSync(dirname(absPath), { recursive: true });
    writeFileSync(absPath, asset.content, "utf8");
    manifest.fileHashes[asset.filePath] = sha384(asset.content);
    updatedFiles.push(asset.filePath);
  }

  manifest.baseFrontier = latestFrontier;
  writeFileSync(manifestPath, JSON.stringify(manifest, null, 2), "utf8");

  return {
    frontier: latestFrontier,
    updatedFiles,
    preservedLocalFiles,
  };
}
