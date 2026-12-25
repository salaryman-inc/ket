import { mkdirSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import ts from "typescript";
import { SemanticGraph } from "./graph.ts";
import { projectGraph } from "./projector.ts";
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
  nodesExtracted: number;
  edgesResolved: number;
  externalImportsPreserved: number;
  modules: ModuleName[];
}

const INGEST_OPTIONS: ts.CompilerOptions = {
  target: ts.ScriptTarget.ES2023,
  module: ts.ModuleKind.NodeNext,
  moduleResolution: ts.ModuleResolutionKind.NodeNext,
  strict: true,
  noEmit: true,
  allowImportingTsExtensions: true,
  erasableSyntaxOnly: true,
  skipLibCheck: true,
  typeRoots: [resolve("node_modules/@types")],
  types: ["node"],
};

function collectTsFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    if (entry === "node_modules" || entry === ".ket" || entry === "dist") continue;
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      out.push(...collectTsFiles(full));
    } else if (
      entry.endsWith(".ts") &&
      !entry.endsWith(".d.ts") &&
      !entry.endsWith(".test.ts")
    ) {
      out.push(full);
    }
  }
  return out.sort();
}

function fileToModuleName(sourceDir: string, filePath: string): ModuleName {
  const rel = relative(sourceDir, filePath).split(sep).join("/");
  return rel.replace(/\.ts$/, "").replace(/\//g, "__");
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
  if (files.length === 0) {
    throw new Error(`No TypeScript source files found in ${sourceDir}`);
  }

  const program = ts.createProgram(files, INGEST_OPTIONS);
  const checker = program.getTypeChecker();

  const normalizedFiles = new Set(files.map((f) => f.replace(/\\/g, "/")));

  // Map normalized file path -> moduleName (used to rewrite relative `export * from "./sub.ts"`)
  const fileToModMap = new Map<string, ModuleName>();
  for (const f of files) {
    fileToModMap.set(f.replace(/\\/g, "/"), fileToModuleName(sourceDir, f));
  }

  const declToNodeId = new Map<string, NodeID>();
  const defaultExportByFile = new Map<string, NodeID>();
  const nodeMetaById = new Map<
    NodeID,
    {
      filePath: string;
      moduleName: ModuleName;
      kind: NodeKind;
      name: string;
      exported: boolean;
      isDefaultExport: boolean;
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

    const extMap = new Map<string, ExternalImport>();
    fileExternalImports.set(normPath, extMap);

    let reExportIdx = 0;
    let glueIdx = 0;
    let stmtSeq = 0;

    for (const stmt of sf.statements) {
      if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
        const spec = stmt.moduleSpecifier.text;
        if (!spec.startsWith(".") && stmt.importClause) {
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
          const targetWithTs = resolvedTarget.endsWith(".ts")
            ? resolvedTarget
            : `${resolvedTarget}.ts`;
          const targetMod = fileToModMap.get(targetWithTs);
          if (targetMod) {
            rewritten = rewritten.replace(spec, `./${targetMod}.ts`);
          }
        }
        stmtSeq += 1;
        reExportNodes.push({
          id: `stmt_${moduleName}_reexport_${reExportIdx}`,
          module: moduleName,
          kind: "statement",
          name: `reexport_${reExportIdx}`,
          language: "ts",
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
            moduleName,
            kind: "statement",
            name: `glue_${glueIdx}`,
            exported: false,
            isDefaultExport: false,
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
        moduleName,
        kind: info.kind,
        name: info.name,
        exported: info.exported,
        isDefaultExport: info.isDefaultExport,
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

  const graph = new SemanticGraph(nodes.map((n) => [n.id, n]));
  return {
    graph,
    report: {
      sourceDir,
      filesIngested: files.length,
      nodesExtracted: nodes.length,
      edgesResolved: totalEdges,
      externalImportsPreserved: totalExtImports,
      modules: graph.getModules(),
    },
  };
}

/**
 * Materialize a SemanticGraph back out to ordinary TypeScript files on disk,
 * restoring nested subdirectories (`sub__file` → `sub/file.ts`) and rewriting
 * relative import specifiers cleanly so multi-folder repos round-trip losslessly!
 */
export function exportGraphToDir(
  graph: SemanticGraph,
  outputDir: string,
): string[] {
  mkdirSync(outputDir, { recursive: true });
  const projected = projectGraph(graph);
  const modToRelPath = new Map<ModuleName, string>();
  for (const mod of projected) {
    modToRelPath.set(mod.moduleName, `${mod.moduleName.replace(/__/g, "/")}.ts`);
  }

  const written: string[] = [];
  for (const mod of projected) {
    const relPath = modToRelPath.get(mod.moduleName)!;
    const outPath = join(outputDir, relPath);
    mkdirSync(dirname(outPath), { recursive: true });

    // Rewrite flat `./targetMod.ts` imports to accurate nested relative paths
    const rewrittenCode = mod.code.replace(
      /from "\.\/([^"]+)\.ts";/g,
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
  return written;
}
