import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, extname, join, relative, resolve, sep } from "node:path";
import ts from "typescript";
import { SemanticGraph } from "./graph.ts";
import { projectAssetNodes, projectGraph } from "./projector.ts";
import type {
  Edge,
  ExternalImport,
  ModuleName,
  NodeID,
  NodeKind,
  SemanticNode,
} from "./types.ts";

export interface IngestReport {
  sourceDir: string;
  filesIngested: number;
  assetsIngested?: number;
  nodesExtracted: number;
  edgesResolved: number;
  externalImportsPreserved: number;
  modules: ModuleName[];
}

const ASSET_EXTENSIONS = new Set([
  ".css",
  ".scss",
  ".json",
  ".mdx",
  ".md",
  ".svg",
  ".sql",
  ".mjs",
  ".cjs",
  ".txt",
]);

const IGNORED_DIRS = new Set([
  "node_modules",
  ".ket",
  ".git",
  ".next",
  "dist",
  "build",
  "out",
]);

function buildIngestOptions(sourceDir: string): ts.CompilerOptions {
  const base: ts.CompilerOptions = {
    target: ts.ScriptTarget.ES2023,
    module: ts.ModuleKind.NodeNext,
    moduleResolution: ts.ModuleResolutionKind.NodeNext,
    jsx: ts.JsxEmit.Preserve,
    strict: true,
    noEmit: true,
    allowImportingTsExtensions: true,
    erasableSyntaxOnly: false,
    skipLibCheck: true,
    typeRoots: [resolve("node_modules/@types")],
    types: ["node"],
  };

  for (const candidate of [
    join(resolve(sourceDir), "tsconfig.json"),
    join(resolve(sourceDir, ".."), "tsconfig.json"),
  ]) {
    if (!existsSync(candidate)) continue;
    try {
      const cfgDir = dirname(candidate);
      const parsed = ts.readConfigFile(candidate, (p) => readFileSync(p, "utf8"));
      const co = (parsed.config?.compilerOptions ?? {}) as Record<string, unknown>;
      if (co.paths && typeof co.paths === "object") {
        base.paths = co.paths as ts.MapLike<string[]>;
        base.baseUrl =
          typeof co.baseUrl === "string" ? resolve(cfgDir, co.baseUrl) : cfgDir;
      }
      if (typeof co.strict === "boolean") base.strict = co.strict;
    } catch {
      // keep defaults
    }
    break;
  }

  return base;
}

function collectTsFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    if (IGNORED_DIRS.has(entry)) continue;
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      out.push(...collectTsFiles(full));
    } else if (
      (entry.endsWith(".ts") || entry.endsWith(".tsx")) &&
      !entry.endsWith(".d.ts") &&
      !entry.endsWith(".test.ts") &&
      !entry.endsWith(".test.tsx")
    ) {
      out.push(full);
    }
  }
  return out.sort();
}

function collectAssetFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    if (IGNORED_DIRS.has(entry)) continue;
    if (entry === "tsconfig.json" || entry === "package-lock.json") continue;
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      out.push(...collectAssetFiles(full));
    } else if (ASSET_EXTENSIONS.has(extname(entry).toLowerCase())) {
      out.push(full);
    }
  }
  return out.sort();
}

function fileToRelPosix(sourceDir: string, filePath: string): string {
  return relative(sourceDir, filePath).split(sep).join("/");
}

function fileToModuleName(sourceDir: string, filePath: string): ModuleName {
  const rel = fileToRelPosix(sourceDir, filePath);
  return rel
    .replace(/\.tsx?$/, "")
    .replace(/\//g, "__")
    .replace(/[^a-zA-Z0-9_-]/g, "_");
}

function extractDirective(stmt: ts.Statement): string | null {
  if (ts.isExpressionStatement(stmt) && ts.isStringLiteral(stmt.expression)) {
    const val = stmt.expression.text.trim();
    if (val === "use client" || val === "use server" || val === "use strict") {
      return val;
    }
  }
  return null;
}

function getDeclInfo(stmt: ts.Statement): {
  name: string;
  kind: NodeKind;
  exported: boolean;
  isDefaultExport: boolean;
} | null {
  const mods = ts.canHaveModifiers(stmt) ? ts.getModifiers(stmt) : undefined;
  const exported = Boolean(mods?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword));
  const isDefaultExport = Boolean(
    mods?.some((m) => m.kind === ts.SyntaxKind.DefaultKeyword),
  );

  if (ts.isFunctionDeclaration(stmt) && stmt.name) {
    return { name: stmt.name.text, kind: "function", exported, isDefaultExport };
  }
  if ((ts.isInterfaceDeclaration(stmt) || ts.isTypeAliasDeclaration(stmt)) && stmt.name) {
    return { name: stmt.name.text, kind: "type", exported, isDefaultExport };
  }
  if (ts.isClassDeclaration(stmt) && stmt.name) {
    return { name: stmt.name.text, kind: "class", exported, isDefaultExport };
  }
  if (ts.isModuleDeclaration(stmt) && ts.isIdentifier(stmt.name)) {
    return { name: stmt.name.text, kind: "const", exported, isDefaultExport };
  }
  if (ts.isEnumDeclaration(stmt)) {
    return { name: stmt.name.text, kind: "const", exported, isDefaultExport };
  }
  if (ts.isVariableStatement(stmt)) {
    const first = stmt.declarationList.declarations[0];
    if (first && ts.isIdentifier(first.name)) {
      return { name: first.name.text, kind: "const", exported, isDefaultExport };
    }
  }
  return null;
}

function isOwnDeclIdent(ident: ts.Identifier, stmt: ts.Statement): boolean {
  if (
    (ts.isFunctionDeclaration(stmt) ||
      ts.isInterfaceDeclaration(stmt) ||
      ts.isTypeAliasDeclaration(stmt) ||
      ts.isClassDeclaration(stmt) ||
      ts.isEnumDeclaration(stmt) ||
      ts.isModuleDeclaration(stmt)) &&
    stmt.name === ident
  ) {
    return true;
  }
  if (ts.isVariableStatement(stmt)) {
    const first = stmt.declarationList.declarations[0];
    if (first && first.name === ident) return true;
  }
  return false;
}

function extractLeadingTrivia(sf: ts.SourceFile, stmt: ts.Statement): string | undefined {
  const fullText = sf.getFullText();
  const ranges = ts.getLeadingCommentRanges(fullText, stmt.getFullStart());
  if (!ranges || ranges.length === 0) return undefined;
  const comments = ranges
    .map((r) => fullText.slice(r.pos, r.end))
    .filter((c) => !c.startsWith("// Projected from AgentForge SemanticGraph"));
  return comments.length > 0 ? comments.join("\n") : undefined;
}

function isTopLevelGlueStatement(stmt: ts.Statement): boolean {
  return (
    ts.isExpressionStatement(stmt) ||
    ts.isIfStatement(stmt) ||
    ts.isForStatement(stmt) ||
    ts.isForOfStatement(stmt) ||
    ts.isForInStatement(stmt) ||
    ts.isWhileStatement(stmt) ||
    ts.isTryStatement(stmt) ||
    ts.isSwitchStatement(stmt) ||
    ts.isBlock(stmt)
  );
}

function extractSignature(templateBody: string, kind: NodeKind): string {
  const cleaned = templateBody.replace(/^export\s+(default\s+)?/, "").trim();
  if (kind === "function") {
    const braceIdx = cleaned.search(/(?<!@)\{/);
    if (braceIdx !== -1) {
      return cleaned.slice(0, braceIdx).replace(/\s+/g, " ").trim();
    }
  }
  return cleaned.split("\n")[0]?.trim() ?? cleaned;
}

/**
 * Escapes any literal `@{` already present in raw source code (e.g., comments or template regexes
 * in self-hosted `projector.ts`!) as `@@{`, then safely applies symbol-binding replacements.
 */
function applyReplacementsEscapingLiteralTokens(
  stmtText: string,
  replacements: { start: number; end: number; text: string }[],
): string {
  // Sort ascending, escape literal `@{` only in untouched gaps between replacements!
  const sorted = [...replacements].sort((a, b) => a.start - b.start);
  let out = "";
  let cursor = 0;
  for (const r of sorted) {
    if (r.start < cursor) continue; // skip overlapping nested hit
    out += stmtText.slice(cursor, r.start).replace(/@\{/g, "@@{");
    out += r.text;
    cursor = r.end;
  }
  out += stmtText.slice(cursor).replace(/@\{/g, "@@{");
  return out;
}

/**
 * Real-Repo TypeScript Ingestor (hardened for messy real-world TS & self-hosting!):
 * Supports default exports, `export *` / named barrel re-exports, class inheritance & `this` methods,
 * module-level `let`/`const` closures, aliased imports, generic functions, and literal `@{...}` escaping!
 */
export function ingestTypeScriptRepo(sourceDir: string): {
  graph: SemanticGraph;
  report: IngestReport;
} {
  const files = collectTsFiles(sourceDir);
  const assetFiles = collectAssetFiles(sourceDir);
  if (files.length === 0 && assetFiles.length === 0) {
    throw new Error(`No TypeScript source files found in ${sourceDir}`);
  }

  const ingestOptions = buildIngestOptions(sourceDir);
  const program = ts.createProgram(files, ingestOptions);
  const checker = program.getTypeChecker();

  const normalizedFiles = new Set(files.map((f) => f.replace(/\\/g, "/")));

  // Map normalized file path -> moduleName and exact POSIX relative filePath
  const fileToModMap = new Map<string, ModuleName>();
  const fileToRelMap = new Map<string, string>();
  for (const f of files) {
    const norm = f.replace(/\\/g, "/");
    fileToModMap.set(norm, fileToModuleName(sourceDir, f));
    fileToRelMap.set(norm, fileToRelPosix(sourceDir, f));
  }

  const declToNodeId = new Map<string, NodeID>();
  const defaultExportByFile = new Map<string, NodeID>();
  const nodeMetaById = new Map<
    NodeID,
    {
      filePath: string;
      relFilePath: string;
      moduleName: ModuleName;
      kind: NodeKind;
      name: string;
      exported: boolean;
      isDefaultExport: boolean;
      directive?: string;
      orderRank: number;
      leadingTrivia?: string;
      stmt: ts.Statement;
      sf: ts.SourceFile;
    }
  >();

  // Track external imports per source file: localName -> ExternalImport
  const fileExternalImports = new Map<string, Map<string, ExternalImport>>();
  // Preserve barrel re-export statements (`export * from ...`, `export { ... } from ...`)
  const reExportNodes: SemanticNode[] = [];

  for (const filePath of files) {
    const sf = program.getSourceFile(filePath);
    if (!sf) continue;
    const normPath = filePath.replace(/\\/g, "/");
    const moduleName = fileToModMap.get(normPath)!;
    const relFilePath = fileToRelMap.get(normPath)!;

    const extMap = new Map<string, ExternalImport>();
    fileExternalImports.set(normPath, extMap);

    let reExportIdx = 0;
    let glueIdx = 0;
    let stmtSeq = 0;
    let fileDirective: string | undefined;

    for (const stmt of sf.statements) {
      // Detect Next.js `"use client"` / `"use server"` directives before imports!
      if (stmtSeq === 0 && !fileDirective) {
        const dir = extractDirective(stmt);
        if (dir) {
          fileDirective = dir;
          continue;
        }
      }

      if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
        const spec = stmt.moduleSpecifier.text;
        // Check whether a tsconfig path alias (e.g. `@/lib/format`) resolves to an INTERNAL repo file!
        let resolvesInternal = spec.startsWith(".");
        if (!resolvesInternal) {
          const resolvedMod = ts.resolveModuleName(
            spec,
            filePath,
            ingestOptions,
            ts.sys,
          ).resolvedModule;
          if (resolvedMod) {
            const normTarget = resolvedMod.resolvedFileName.replace(/\\/g, "/");
            if (normalizedFiles.has(normTarget)) {
              resolvesInternal = true;
            }
          }
        }
        if (!resolvesInternal && stmt.importClause) {
          const isTypeOnly = Boolean(stmt.importClause.isTypeOnly);
          if (stmt.importClause.name) {
            extMap.set(stmt.importClause.name.text, {
              specifier: spec,
              clause: stmt.importClause.name.text,
              isTypeOnly,
            });
          }
          const bindings = stmt.importClause.namedBindings;
          if (bindings && ts.isNamespaceImport(bindings)) {
            extMap.set(bindings.name.text, {
              specifier: spec,
              clause: `* as ${bindings.name.text}`,
              isTypeOnly,
            });
          } else if (bindings && ts.isNamedImports(bindings)) {
            for (const el of bindings.elements) {
              const local = el.name.text;
              const orig = el.propertyName ? `${el.propertyName.text} as ${local}` : local;
              extMap.set(local, {
                specifier: spec,
                clause: `{ ${orig} }`,
                isTypeOnly: isTypeOnly || el.isTypeOnly,
              });
            }
          }
        }
        continue;
      }

      // Barrel re-exports: `export * from "./foo.ts"` or `export { a as b } from "./foo.ts"`
      if (ts.isExportDeclaration(stmt) && stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier)) {
        reExportIdx += 1;
        const spec = stmt.moduleSpecifier.text;
        let rewritten = stmt.getText(sf);
        if (spec.startsWith(".")) {
          const resolvedTarget = resolve(filePath, "..", spec).replace(/\\/g, "/");
          const candidates = [
            resolvedTarget,
            `${resolvedTarget}.ts`,
            `${resolvedTarget}.tsx`,
          ];
          const hit = candidates.find((c) => fileToModMap.has(c));
          if (hit) {
            const targetMod = fileToModMap.get(hit)!;
            const targetExt = hit.endsWith(".tsx") ? ".tsx" : ".ts";
            rewritten = rewritten.replace(spec, `./${targetMod}${targetExt}`);
          }
        }
        stmtSeq += 1;
        reExportNodes.push({
          id: `stmt_${moduleName}_reexport_${reExportIdx}`,
          module: moduleName,
          kind: "statement",
          name: `reexport_${reExportIdx}`,
          language: "ts",
          filePath: relFilePath,
          directive: fileDirective,
          orderRank: stmtSeq * 100,
          leadingTrivia: extractLeadingTrivia(sf, stmt),
          exported: true,
          contract: { signature: rewritten, behaviorTags: ["barrel_reexport"] },
          body: rewritten.replace(/@\{/g, "@@{"),
          edges: [],
        });
        continue;
      }

      const info = getDeclInfo(stmt);
      if (!info) {
        if (isTopLevelGlueStatement(stmt)) {
          glueIdx += 1;
          stmtSeq += 1;
          const glueId: NodeID = `stmt_${moduleName}_glue_${glueIdx}`;
          nodeMetaById.set(glueId, {
            filePath: normPath,
            relFilePath,
            moduleName,
            kind: "statement",
            name: `glue_${glueIdx}`,
            exported: false,
            isDefaultExport: false,
            directive: fileDirective,
            orderRank: stmtSeq * 100,
            leadingTrivia: extractLeadingTrivia(sf, stmt),
            stmt,
            sf,
          });
        }
        continue;
      }
      stmtSeq += 1;
      const prefix =
        info.kind === "type"
          ? "ty"
          : info.kind === "const"
            ? "const"
            : info.kind === "class"
              ? "cls"
              : "fn";
      const nodeId: NodeID = `${prefix}_${moduleName}_${info.name}`;
      declToNodeId.set(`${normPath}::${info.name}`, nodeId);
      if (info.isDefaultExport) {
        defaultExportByFile.set(normPath, nodeId);
      }
      nodeMetaById.set(nodeId, {
        filePath: normPath,
        relFilePath,
        moduleName,
        kind: info.kind,
        name: info.name,
        exported: info.exported,
        isDefaultExport: info.isDefaultExport,
        directive: fileDirective,
        orderRank: stmtSeq * 100,
        leadingTrivia: extractLeadingTrivia(sf, stmt),
        stmt,
        sf,
      });
    }
  }

  // Pass 2: Resolve every identifier inside each declaration via real ts.TypeChecker
  const nodes: SemanticNode[] = [...reExportNodes];
  let totalEdges = 0;
  let totalExtImports = 0;

  for (const [nodeId, meta] of nodeMetaById) {
    const stmtStart = meta.stmt.getStart(meta.sf);
    const stmtText = meta.stmt.getText(meta.sf);
    const replacements: { start: number; end: number; text: string }[] = [];
    const edgesMap = new Map<string, Edge>();
    const extImportsUsed = new Map<string, ExternalImport>();
    const extMap = fileExternalImports.get(meta.filePath) ?? new Map();

    const visit = (n: ts.Node) => {
      if (ts.isIdentifier(n)) {
        const parent = n.parent;
        const relStart = n.getStart(meta.sf) - stmtStart;
        const relEnd = n.getEnd() - stmtStart;

        if (isOwnDeclIdent(n, meta.stmt)) {
          replacements.push({ start: relStart, end: relEnd, text: "@{self}" });
          return;
        }

        if (
          (ts.isPropertyAccessExpression(parent) && parent.name === n) ||
          (ts.isPropertyAssignment(parent) && parent.name === n) ||
          (ts.isPropertySignature(parent) && parent.name === n) ||
          (ts.isMethodDeclaration(parent) && parent.name === n) ||
          (ts.isMethodSignature(parent) && parent.name === n) ||
          (ts.isPropertyDeclaration(parent) && parent.name === n) ||
          (ts.isGetAccessorDeclaration(parent) && parent.name === n) ||
          (ts.isSetAccessorDeclaration(parent) && parent.name === n) ||
          (ts.isParameter(parent) && parent.name === n) ||
          (ts.isVariableDeclaration(parent) && parent.name === n) ||
          (ts.isBindingElement(parent) && (parent.name === n || parent.propertyName === n)) ||
          (ts.isTypeParameterDeclaration(parent) && parent.name === n)
        ) {
          return;
        }

        const extHit = extMap.get(n.text);
        if (extHit) {
          extImportsUsed.set(`${extHit.specifier}::${extHit.clause}`, extHit);
        }

        let sym = checker.getSymbolAtLocation(n);
        if (sym && (sym.flags & ts.SymbolFlags.Alias) !== 0) {
          sym = checker.getAliasedSymbol(sym);
        }
        if (sym) {
          for (const decl of sym.getDeclarations() ?? []) {
            const declFile = decl.getSourceFile().fileName.replace(/\\/g, "/");
            if (!normalizedFiles.has(declFile)) continue;
            const symName = sym.getName();
            const targetId =
              symName === "default"
                ? defaultExportByFile.get(declFile)
                : declToNodeId.get(`${declFile}::${symName}`);
            if (targetId && targetId !== nodeId) {
              const targetMeta = nodeMetaById.get(targetId);
              const edgeKind: Edge["kind"] =
                targetMeta?.kind === "type" || ts.isTypeReferenceNode(parent)
                  ? "uses_type"
                  : ts.isCallExpression(parent) && parent.expression === n
                    ? "calls"
                    : "reads";
              // Preserve shorthand property `{ foo }` -> `{ foo: @{targetId} }` so renames never break object keys!
              const replacementText = ts.isShorthandPropertyAssignment(parent)
                ? `${n.text}: @{${targetId}}`
                : `@{${targetId}}`;
              replacements.push({
                start: relStart,
                end: relEnd,
                text: replacementText,
              });
              edgesMap.set(`${targetId}:${edgeKind}`, { to: targetId, kind: edgeKind });
              break;
            }
          }
        }
      }
      ts.forEachChild(n, visit);
    };

    visit(meta.stmt);

    const templateBody = applyReplacementsEscapingLiteralTokens(stmtText, replacements);

    const edges = [...edgesMap.values()];
    const externalImports = [...extImportsUsed.values()];
    totalEdges += edges.length;
    totalExtImports += externalImports.length;

    nodes.push({
      id: nodeId,
      module: meta.moduleName,
      kind: meta.kind,
      name: meta.name,
      language: "ts",
      filePath: meta.relFilePath,
      directive: meta.directive,
      orderRank: meta.orderRank,
      leadingTrivia: meta.leadingTrivia,
      exported: meta.exported,
      isDefaultExport: meta.isDefaultExport || undefined,
      contract: {
        signature: extractSignature(templateBody, meta.kind),
        behaviorTags: [],
      },
      body: templateBody,
      edges,
      externalImports: externalImports.length > 0 ? externalImports : undefined,
    });
  }

  // Pass 3: Capture non-code opaque assets (.css, .json, .mdx, .svg, .sql, configs) byte-for-byte
  for (const assetAbs of assetFiles) {
    const rel = fileToRelPosix(sourceDir, assetAbs);
    const content = readFileSync(assetAbs, "utf8");
    const digest = createHash("sha384").update(rel).digest("hex").slice(0, 8);
    nodes.push({
      id: `asset_${digest}`,
      module: "__assets__",
      kind: "asset",
      name: rel,
      filePath: rel,
      exported: false,
      contract: {
        signature: `asset ${rel} (${content.length} bytes)`,
        behaviorTags: ["opaque_asset"],
      },
      body: content,
      edges: [],
    });
  }

  const graph = new SemanticGraph(nodes.map((n) => [n.id, n]));
  return {
    graph,
    report: {
      sourceDir,
      filesIngested: files.length,
      assetsIngested: assetFiles.length,
      nodesExtracted: nodes.length,
      edgesResolved: totalEdges,
      externalImportsPreserved: totalExtImports,
      modules: graph.getModules().filter((m) => m !== "__assets__"),
    },
  };
}

/**
 * Materialize a SemanticGraph back out to ordinary TypeScript/TSX files + opaque assets on disk,
 * restoring exact nested paths (`app/orders/[id]/page.tsx`, `styles/globals.css`) and rewriting
 * relative import specifiers cleanly so Next.js / multi-folder repos round-trip losslessly!
 */
export function exportGraphToDir(
  graph: SemanticGraph,
  outputDir: string,
): string[] {
  mkdirSync(outputDir, { recursive: true });
  const projected = projectGraph(graph);
  const modToRelPath = new Map<ModuleName, string>();
  for (const mod of projected) {
    const ext = mod.fileName.endsWith(".tsx") ? ".tsx" : ".ts";
    modToRelPath.set(
      mod.moduleName,
      mod.filePath ?? `${mod.moduleName.replace(/__/g, "/")}${ext}`,
    );
  }

  const written: string[] = [];
  for (const mod of projected) {
    const relPath = modToRelPath.get(mod.moduleName)!;
    const outPath = join(outputDir, relPath);
    mkdirSync(dirname(outPath), { recursive: true });

    // Rewrite flat `./targetMod.ts(x)` imports to accurate nested relative paths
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

    writeFileSync(outPath, rewrittenCode, "utf8");
    written.push(outPath);
  }

  // Materialize all opaque non-code assets byte-for-byte
  for (const asset of projectAssetNodes(graph)) {
    const outPath = join(outputDir, asset.filePath);
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, asset.content, "utf8");
    written.push(outPath);
  }

  return written;
}
