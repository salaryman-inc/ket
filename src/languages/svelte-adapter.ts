import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve, sep } from "node:path";
import { performance } from "node:perf_hooks";
import ts from "typescript";
import { SemanticGraph } from "../core/graph.ts";
import type {
  LanguageAdapter,
  LanguageBindRequest,
  LanguageBindResult,
  LanguageIngestOutput,
} from "../core/language-adapter.ts";
import { resolveTemplate } from "../core/projector.ts";
import type {
  Assumption,
  Edge,
  ExternalImport,
  GraphOp,
  ModuleName,
  NodeID,
  NodeKind,
  ProjectedModule,
  SemanticNode,
  VerificationResult,
  Witness,
} from "../core/types.ts";

const SKIP_DIRS = new Set(["node_modules", ".git", ".ket", ".svelte-kit", "dist", "target"]);

interface ParsedSvelteFile {
  scriptOpenTag: string;
  scriptContent: string;
  markup: string;
  styleTag: string | null;
}

function collectSvelteFiles(dir: string): string[] {
  const out: string[] = [];
  const walk = (cur: string) => {
    for (const entry of readdirSync(cur)) {
      if (SKIP_DIRS.has(entry)) continue;
      const full = join(cur, entry);
      const st = statSync(full);
      if (st.isDirectory()) walk(full);
      else if (entry.endsWith(".svelte")) out.push(full);
    }
  };
  walk(dir);
  return out.sort();
}

function splitSvelteSfc(source: string): ParsedSvelteFile {
  const scriptRe = /(<script\b[^>]*>)([\s\S]*?)<\/script>/i;
  const styleRe = /(<style\b[^>]*>[\s\S]*?<\/style>)/i;

  const scriptMatch = scriptRe.exec(source);
  const styleMatch = styleRe.exec(source);

  let remainder = source;
  if (scriptMatch) remainder = remainder.replace(scriptMatch[0], "");
  if (styleMatch) remainder = remainder.replace(styleMatch[0], "");

  return {
    scriptOpenTag: scriptMatch ? scriptMatch[1]! : '<script lang="ts">',
    scriptContent: scriptMatch ? scriptMatch[2]!.trim() : "",
    markup: remainder.trim(),
    styleTag: styleMatch ? styleMatch[1]!.trim() : null,
  };
}

function getStmtDeclInfo(stmt: ts.Statement): { name: string; kind: NodeKind; exported: boolean } | null {
  const mods = ts.canHaveModifiers(stmt) ? ts.getModifiers(stmt) : undefined;
  const exported = Boolean(mods?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword));
  if (ts.isFunctionDeclaration(stmt) && stmt.name) {
    return { name: stmt.name.text, kind: "function", exported };
  }
  if ((ts.isInterfaceDeclaration(stmt) || ts.isTypeAliasDeclaration(stmt)) && stmt.name) {
    return { name: stmt.name.text, kind: "type", exported };
  }
  if (ts.isClassDeclaration(stmt) && stmt.name) {
    return { name: stmt.name.text, kind: "class", exported };
  }
  if (ts.isVariableStatement(stmt)) {
    const first = stmt.declarationList.declarations[0];
    if (first && ts.isIdentifier(first.name)) {
      return { name: first.name.text, kind: "const", exported };
    }
  }
  return null;
}

function isOwnIdent(ident: ts.Identifier, stmt: ts.Statement): boolean {
  if (
    (ts.isFunctionDeclaration(stmt) ||
      ts.isInterfaceDeclaration(stmt) ||
      ts.isTypeAliasDeclaration(stmt) ||
      ts.isClassDeclaration(stmt)) &&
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

function extractComments(sf: ts.SourceFile, stmt: ts.Statement): string | undefined {
  const full = sf.getFullText();
  const ranges = ts.getLeadingCommentRanges(full, stmt.getFullStart());
  if (!ranges || ranges.length === 0) return undefined;
  return ranges.map((r) => full.slice(r.pos, r.end)).join("\n");
}

function applyTokenReplacements(
  src: string,
  replacements: { start: number; end: number; text: string }[],
): string {
  const sorted = [...replacements].sort((a, b) => a.start - b.start);
  let out = "";
  let cursor = 0;
  for (const r of sorted) {
    if (r.start < cursor) continue;
    out += src.slice(cursor, r.start).replace(/@\{/g, "@@{");
    out += r.text;
    cursor = r.end;
  }
  out += src.slice(cursor).replace(/@\{/g, "@@{");
  return out;
}

function relPosix(root: string, abs: string): string {
  return relative(root, abs).split(sep).join("/");
}

function fileToSvelteMod(root: string, abs: string): ModuleName {
  return `svelte__${relPosix(root, abs).replace(/\.svelte$/, "").replace(/\//g, "__").replace(/[^a-zA-Z0-9_-]/g, "_")}`;
}

export function isSvelteNode(node: SemanticNode): boolean {
  return node.language === "svelte";
}

/**
 * Svelte Single-File Component (`*.svelte`) Adapter:
 * - Parses `<script lang="ts">` declarations with real TypeScript AST into SemanticNodes
 *   (full commutation, renames, A ⊕ B superpositions, and Tauri `invoke()` linking!).
 * - Preserves template markup and `<style>` blocks losslessly as CST statement nodes.
 */
export class SvelteLanguageAdapter implements LanguageAdapter {
  readonly id = "svelte";
  readonly extensions = [".svelte"] as const;

  async ingest(sourceDir: string): Promise<LanguageIngestOutput> {
    const files = collectSvelteFiles(sourceDir);
    const nodes: SemanticNode[] = [];
    let totalEdges = 0;
    const modules: ModuleName[] = [];

    for (const filePath of files) {
      const rel = relPosix(sourceDir, filePath);
      const mod = fileToSvelteMod(sourceDir, filePath);
      modules.push(mod);

      const raw = readFileSync(filePath, "utf8");
      const sfc = splitSvelteSfc(raw);
      const sf = ts.createSourceFile(filePath, sfc.scriptContent, ts.ScriptTarget.ES2023, true);

      const externalImports: ExternalImport[] = [];
      const localDeclIds = new Map<string, NodeID>();
      const declStmts: { stmt: ts.Statement; name: string; kind: NodeKind; exported: boolean; nodeId: NodeID; orderRank: number }[] = [];
      let seq = 0;

      for (const stmt of sf.statements) {
        if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
          const spec = stmt.moduleSpecifier.text;
          if (stmt.importClause) {
            const isTypeOnly = Boolean(stmt.importClause.isTypeOnly);
            if (stmt.importClause.name) {
              externalImports.push({ specifier: spec, clause: stmt.importClause.name.text, isTypeOnly });
            }
            const nb = stmt.importClause.namedBindings;
            if (nb && ts.isNamespaceImport(nb)) {
              externalImports.push({ specifier: spec, clause: `* as ${nb.name.text}`, isTypeOnly });
            } else if (nb && ts.isNamedImports(nb)) {
              for (const el of nb.elements) {
                const clause = el.propertyName ? `{ ${el.propertyName.text} as ${el.name.text} }` : `{ ${el.name.text} }`;
                externalImports.push({ specifier: spec, clause, isTypeOnly: isTypeOnly || el.isTypeOnly });
              }
            }
          }
          continue;
        }
        const info = getStmtDeclInfo(stmt);
        if (!info) continue;
        seq += 1;
        const prefix = info.kind === "type" ? "ty" : info.kind === "const" ? "const" : info.kind === "class" ? "cls" : "fn";
        const nodeId: NodeID = `sv_${prefix}_${mod}_${info.name}`;
        localDeclIds.set(info.name, nodeId);
        declStmts.push({ ...info, stmt, nodeId, orderRank: seq * 100 });
      }

      for (const item of declStmts) {
        const start = item.stmt.getStart(sf);
        const text = item.stmt.getText(sf);
        const replacements: { start: number; end: number; text: string }[] = [];
        const edgesMap = new Map<string, Edge>();

        const visit = (n: ts.Node) => {
          if (ts.isIdentifier(n)) {
            const relStart = n.getStart(sf) - start;
            const relEnd = n.getEnd() - start;
            if (isOwnIdent(n, item.stmt)) {
              replacements.push({ start: relStart, end: relEnd, text: "@{self}" });
              return;
            }
            const targetId = localDeclIds.get(n.text);
            if (
              targetId &&
              targetId !== item.nodeId &&
              !(ts.isPropertyAccessExpression(n.parent) && n.parent.name === n) &&
              !(ts.isParameter(n.parent) && n.parent.name === n)
            ) {
              const ek: Edge["kind"] =
                ts.isCallExpression(n.parent) && n.parent.expression === n ? "calls" : "reads";
              replacements.push({ start: relStart, end: relEnd, text: `@{${targetId}}` });
              edgesMap.set(`${targetId}:${ek}`, { to: targetId, kind: ek });
            }
          }
          ts.forEachChild(n, visit);
        };
        visit(item.stmt);

        const body = applyTokenReplacements(text, replacements);
        const edges = [...edgesMap.values()];
        totalEdges += edges.length;

        nodes.push({
          id: item.nodeId,
          module: mod,
          kind: item.kind,
          name: item.name,
          language: "svelte",
          filePath: rel,
          directive: sfc.scriptOpenTag,
          orderRank: item.orderRank,
          leadingTrivia: extractComments(sf, item.stmt),
          exported: item.exported,
          contract: { signature: body.split("\n")[0]?.trim() ?? body, behaviorTags: [] },
          body,
          edges,
          externalImports: externalImports.length > 0 ? externalImports : undefined,
        });
      }

      // Preserve Svelte template markup losslessly as CST node (referencing local symbols cleanly!)
      if (sfc.markup) {
        let markupBody = sfc.markup.replace(/@\{/g, "@@{");
        const markupEdges: Edge[] = [];
        for (const [symName, symId] of localDeclIds) {
          const re = new RegExp(`\\b${symName}\\b`, "g");
          if (re.test(sfc.markup)) {
            markupBody = markupBody.replace(re, `@{${symId}}`);
            markupEdges.push({ to: symId, kind: "reads" });
          }
        }
        totalEdges += markupEdges.length;
        nodes.push({
          id: `sv_markup_${mod}`,
          module: mod,
          kind: "statement",
          name: "__svelte_markup__",
          language: "svelte",
          filePath: rel,
          directive: sfc.scriptOpenTag,
          orderRank: 100_000,
          exported: false,
          contract: { signature: "svelte:markup", behaviorTags: ["svelte_markup"] },
          body: markupBody,
          edges: markupEdges,
        });
      }

      if (sfc.styleTag) {
        nodes.push({
          id: `sv_style_${mod}`,
          module: mod,
          kind: "statement",
          name: "__svelte_style__",
          language: "svelte",
          filePath: rel,
          directive: sfc.scriptOpenTag,
          orderRank: 200_000,
          exported: false,
          contract: { signature: "svelte:style", behaviorTags: ["svelte_style"] },
          body: sfc.styleTag.replace(/@\{/g, "@@{"),
          edges: [],
        });
      }
    }

    const graph = new SemanticGraph(nodes.map((n) => [n.id, n]));
    return {
      graph,
      filesIngested: files.length,
      nodesExtracted: nodes.length,
      edgesResolved: totalEdges,
      modules,
    };
  }

  async bindEdit(
    graph: SemanticGraph,
    input: LanguageBindRequest,
  ): Promise<LanguageBindResult> {
    const sf = ts.createSourceFile("__svelte_edit__.ts", input.code, ts.ScriptTarget.ES2023, true);
    const ops: GraphOp[] = [];
    const assumes: Assumption[] = [];
    const boundSymbols: LanguageBindResult["boundSymbols"] = [];

    const byName = new Map<string, SemanticNode>();
    for (const n of graph.nodes.values()) {
      if ((n.language === "svelte" || (n.language ?? "ts") === "ts") && n.kind !== "statement") {
        if (!byName.has(n.name) || n.module === input.module) byName.set(n.name, n);
      }
    }

    for (const stmt of sf.statements) {
      if (ts.isImportDeclaration(stmt)) continue;
      const info = getStmtDeclInfo(stmt);
      if (!info) continue;

      const existing =
        (input.targetNodeId ? graph.getNode(input.targetNodeId) : undefined) ??
        [...graph.nodes.values()].find((n) => isSvelteNode(n) && n.module === input.module && n.name === info.name);

      const nodeId: NodeID =
        existing?.id ??
        `sv_fn_${createHash("sha384").update(`${input.module}::${info.name}`).digest("hex").slice(0, 8)}`;

      const start = stmt.getStart(sf);
      const text = stmt.getText(sf);
      const replacements: { start: number; end: number; text: string }[] = [];
      const edgesMap = new Map<string, Edge>();

      const visit = (n: ts.Node) => {
        if (ts.isIdentifier(n)) {
          const relStart = n.getStart(sf) - start;
          const relEnd = n.getEnd() - start;
          if (isOwnIdent(n, stmt)) {
            replacements.push({ start: relStart, end: relEnd, text: "@{self}" });
            return;
          }
          const target = byName.get(n.text);
          if (
            target &&
            target.id !== nodeId &&
            !(ts.isPropertyAccessExpression(n.parent) && n.parent.name === n) &&
            !(ts.isParameter(n.parent) && n.parent.name === n)
          ) {
            const ek: Edge["kind"] =
              ts.isCallExpression(n.parent) && n.parent.expression === n ? "calls" : "reads";
            replacements.push({ start: relStart, end: relEnd, text: `@{${target.id}}` });
            edgesMap.set(`${target.id}:${ek}`, { to: target.id, kind: ek });
            assumes.push(graph.assumeContract(target.id));
            boundSymbols.push({
              identifier: n.text,
              resolvedNodeId: target.id,
              resolvedModule: target.module,
              edgeKind: ek,
            });
          }
        }
        ts.forEachChild(n, visit);
      };
      visit(stmt);

      const templateBody = applyTokenReplacements(text, replacements);
      const edges = [...edgesMap.values()];

      // Auto-bind Tauri IPC `invoke("cmd_name", ...)` calls to first-class `tauri_command` nodes!
      for (const match of text.matchAll(/\binvoke\s*(?:<[^>]+>)?\s*\(\s*["'`]([a-zA-Z0-9_]+)["'`]/g)) {
        const cmdName = match[1];
        if (!cmdName) continue;
        const tauriNode = [...graph.nodes.values()].find(
          (n) => n.kind === "tauri_command" && n.name === cmdName,
        );
        if (tauriNode) {
          if (!edges.some((e) => e.to === tauriNode.id && e.kind === "uses_resource")) {
            edges.push({ to: tauriNode.id, kind: "uses_resource" });
          }
          assumes.push(graph.assumeContract(tauriNode.id));
          boundSymbols.push({
            identifier: `invoke("${cmdName}")`,
            resolvedNodeId: tauriNode.id,
            resolvedModule: tauriNode.module,
            edgeKind: "uses_resource",
          });
        }
      }

      const sig = templateBody.split("\n")[0]?.trim() ?? templateBody;

      if (!existing) {
        const modSibling = [...graph.nodes.values()].find((n) => isSvelteNode(n) && n.module === input.module);
        ops.push({
          kind: "AddNode",
          node: {
            id: nodeId,
            module: input.module,
            kind: info.kind,
            name: info.name,
            language: "svelte",
            filePath: modSibling?.filePath,
            directive: modSibling?.directive ?? '<script lang="ts">',
            exported: info.exported,
            contract: { signature: sig, behaviorTags: input.behaviorTags ?? [] },
            body: templateBody,
            edges,
          },
        });
      } else {
        if (existing.name !== info.name) {
          ops.push({ kind: "RenameSymbol", nodeId, newName: info.name });
        }
        ops.push({ kind: "MutateBody", nodeId, newBody: templateBody, newEdges: edges });
      }
    }

    return { ops, assumes, boundSymbols };
  }

  project(graph: SemanticGraph): ProjectedModule[] {
    const out: ProjectedModule[] = [];
    for (const mod of graph.getModules()) {
      const svNodes = graph
        .getNodesByModule(mod)
        .filter(isSvelteNode)
        .sort((a, b) => (a.orderRank ?? 9999) - (b.orderRank ?? 9999));
      if (svNodes.length === 0) continue;

      const scriptNodes = svNodes.filter(
        (n) => n.name !== "__svelte_markup__" && n.name !== "__svelte_style__",
      );
      const markupNode = svNodes.find((n) => n.name === "__svelte_markup__");
      const styleNode = svNodes.find((n) => n.name === "__svelte_style__");
      const openTag = svNodes.find((n) => n.directive)?.directive ?? '<script lang="ts">';
      const exactPath = svNodes.find((n) => n.filePath)?.filePath ?? `${mod}.svelte`;

      const imports = new Set<string>();
      for (const n of scriptNodes) {
        for (const ei of n.externalImports ?? []) {
          imports.add(
            ei.isTypeOnly
              ? `import type ${ei.clause} from ${JSON.stringify(ei.specifier)};`
              : `import ${ei.clause} from ${JSON.stringify(ei.specifier)};`,
          );
        }
      }

      const scriptBodyLines: string[] = [];
      if (imports.size > 0) scriptBodyLines.push([...imports].join("\n"));
      for (const n of scriptNodes) {
        const rendered = resolveTemplate(n.body, graph, n).trim();
        scriptBodyLines.push(
          n.leadingTrivia?.trim() ? `${n.leadingTrivia.trimEnd()}\n${rendered}` : rendered,
        );
      }

      const sections: string[] = [];
      if (scriptBodyLines.length > 0) {
        sections.push(`${openTag}\n${scriptBodyLines.join("\n\n")}\n</script>`);
      }
      if (markupNode) {
        sections.push(resolveTemplate(markupNode.body, graph, markupNode).trim());
      }
      if (styleNode) {
        sections.push(resolveTemplate(styleNode.body, graph, styleNode).trim());
      }

      out.push({
        moduleName: mod,
        fileName: `${mod}.svelte`,
        filePath: exactPath,
        generatedImports: [...imports],
        code: `${sections.join("\n\n")}\n`,
      });
    }
    return out;
  }

  exportToDir(graph: SemanticGraph, outDir: string): string[] {
    mkdirSync(outDir, { recursive: true });
    const written: string[] = [];
    for (const mod of this.project(graph)) {
      const dest = join(outDir, mod.filePath ?? mod.fileName);
      mkdirSync(dirname(dest), { recursive: true });
      writeFileSync(dest, mod.code, "utf8");
      written.push(dest);
    }
    return written;
  }

  async verify(graph: SemanticGraph, witnesses: Witness[]): Promise<VerificationResult> {
    const t0 = performance.now();
    const tempDir = mkdtempSync(join(tmpdir(), "ket-svelte-verify-"));
    try {
      const projected = this.project(graph);
      const rootFiles: string[] = [];
      // Provide lightweight ambient shim for @tauri-apps/api/core invoke() when checking Svelte scripts standalone
      const shimPath = join(tempDir, "__svelte_shims__.d.ts");
      writeFileSync(
        shimPath,
        `declare module "@tauri-apps/api/core" {\n  export function invoke<T = unknown>(cmd: string, args?: Record<string, unknown>): Promise<T>;\n}\n`,
        "utf8",
      );
      rootFiles.push(shimPath);

      for (const mod of projected) {
        const sfc = splitSvelteSfc(mod.code);
        if (!sfc.scriptContent) continue;
        const tsPath = join(tempDir, `${mod.moduleName}.ts`);
        writeFileSync(tsPath, `${sfc.scriptContent}\n`, "utf8");
        rootFiles.push(tsPath);
      }

      const program = ts.createProgram(rootFiles, {
        target: ts.ScriptTarget.ES2023,
        module: ts.ModuleKind.NodeNext,
        moduleResolution: ts.ModuleResolutionKind.NodeNext,
        strict: true,
        noEmit: true,
        skipLibCheck: true,
        typeRoots: [resolve("node_modules/@types")],
        types: ["node"],
      });
      const diags = ts
        .getPreEmitDiagnostics(program)
        .filter((d) => d.category === ts.DiagnosticCategory.Error);
      const typeErrors = diags.map((d) =>
        ts.flattenDiagnosticMessageText(d.messageText, "\n"),
      );

      void witnesses;
      return {
        ok: typeErrors.length === 0,
        typeErrors,
        witnessResults: [],
        timingsMs: {
          projection: 0,
          typecheck: Math.round((performance.now() - t0) * 100) / 100,
          witnesses: 0,
          total: Math.round((performance.now() - t0) * 100) / 100,
        },
      };
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  }
}

export function createSvelteAdapter(): LanguageAdapter {
  return new SvelteLanguageAdapter();
}
