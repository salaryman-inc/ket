import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, sep } from "node:path";
import { performance } from "node:perf_hooks";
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

const SKIP_DIRS = new Set(["target", "node_modules", ".git", ".ket", ".svelte-kit", "dist"]);

const RUST_KEYWORDS = new Set([
  "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum",
  "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod",
  "move", "mut", "pub", "ref", "return", "self", "Self", "static", "struct", "super",
  "trait", "true", "type", "unsafe", "use", "where", "while",
  // Common primitives & prelude types
  "bool", "char", "str", "i8", "i16", "i32", "i64", "i128", "isize",
  "u8", "u16", "u32", "u64", "u128", "usize", "f32", "f64",
  "String", "Vec", "Option", "Result", "Some", "None", "Ok", "Err", "Box",
]);

interface ParsedRustItem {
  kind: NodeKind;
  name: string;
  exported: boolean;
  body: string;
  signature: string;
  leadingTrivia?: string;
  orderRank: number;
}

interface ParsedRustFile {
  internalImports: Map<string, { mod: string; sym: string }>;
  externalImports: ExternalImport[];
  items: ParsedRustItem[];
}

function collectRustFiles(dir: string): string[] {
  const out: string[] = [];
  const walk = (cur: string) => {
    for (const entry of readdirSync(cur)) {
      if (SKIP_DIRS.has(entry)) continue;
      const full = join(cur, entry);
      const st = statSync(full);
      if (st.isDirectory()) walk(full);
      else if (entry.endsWith(".rs")) out.push(full);
    }
  };
  walk(dir);
  return out.sort();
}

function relPosix(root: string, abs: string): string {
  return relative(root, abs).split(sep).join("/");
}

function fileToRustMod(root: string, abs: string): ModuleName {
  const rel = relPosix(root, abs);
  const cleaned = rel
    .replace(/^src-tauri\/src\//, "")
    .replace(/^src\//, "")
    .replace(/\.rs$/, "");
  if (cleaned === "lib" || cleaned === "main") return cleaned;
  return cleaned.replace(/\//g, "__").replace(/[^a-zA-Z0-9_]/g, "_");
}

function extractRustSignature(itemText: string): string {
  // Take up to first top-level `{` or `;` (skipping `@{...}` template tokens!)
  let depthParen = 0;
  let depthAngle = 0;
  for (let i = 0; i < itemText.length; i++) {
    const ch = itemText[i]!;
    if (ch === "@" && itemText[i + 1] === "{") {
      const close = itemText.indexOf("}", i + 2);
      if (close !== -1) {
        i = close;
        continue;
      }
    }
    if (ch === "(") depthParen++;
    else if (ch === ")") depthParen = Math.max(0, depthParen - 1);
    else if (ch === "<") depthAngle++;
    else if (ch === ">" && itemText[i - 1] !== "-") depthAngle = Math.max(0, depthAngle - 1);
    else if ((ch === "{" || ch === ";") && depthParen === 0 && depthAngle === 0) {
      return itemText.slice(0, i).replace(/\s+/g, " ").trim();
    }
  }
  return itemText.split("\n")[0]?.trim() ?? itemText;
}

function parseRustItemHeader(itemText: string): { kind: NodeKind; name: string; exported: boolean } | null {
  const exported = /^pub(?:\s*\([^)]*\))?\s+/.test(itemText);
  const rest = itemText.replace(/^pub(?:\s*\([^)]*\))?\s+/, "").trimStart();

  const fnMatch = /^(?:(?:async|unsafe|const)\s+)*fn\s+([a-zA-Z_][a-zA-Z0-9_]*)/.exec(rest);
  if (fnMatch) return { kind: "function", name: fnMatch[1]!, exported };

  const typeMatch = /^(?:struct|enum|trait|type)\s+([a-zA-Z_][a-zA-Z0-9_]*)/.exec(rest);
  if (typeMatch) return { kind: "type", name: typeMatch[1]!, exported };

  const constMatch = /^(?:const|static)\s+(?:mut\s+)?([a-zA-Z_][a-zA-Z0-9_]*)/.exec(rest);
  if (constMatch) return { kind: "const", name: constMatch[1]!, exported };

  const implMatch = /^impl(?:<[^>]*>)?\s+(?:[a-zA-Z0-9_:<>]+\s+for\s+)?([a-zA-Z_][a-zA-Z0-9_]*)/.exec(rest);
  if (implMatch) return { kind: "statement", name: `impl_${implMatch[1]!}`, exported: false };

  return null;
}

/**
 * Brace- and literal-aware top-level Rust source parser.
 * Handles line/doc comments, nested block comments, strings, raw strings,
 * char literals vs lifetimes, attributes, `use` statements, and all top-level items.
 */
function parseRustSource(source: string): ParsedRustFile {
  const internalImports = new Map<string, { mod: string; sym: string }>();
  const externalImports: ExternalImport[] = [];
  const items: ParsedRustItem[] = [];

  const len = source.length;
  let i = 0;
  let pendingTrivia: string[] = [];
  let seq = 0;

  const skipWhitespace = () => {
    while (i < len && /\s/.test(source[i]!)) i++;
  };

  const readStringLiteral = (start: number): number => {
    let p = start + 1;
    while (p < len) {
      if (source[p] === "\\") {
        p += 2;
        continue;
      }
      if (source[p] === '"') return p + 1;
      p++;
    }
    return len;
  };

  const readRawStringLiteral = (start: number): number => {
    let p = start + 1;
    let hashes = 0;
    while (p < len && source[p] === "#") {
      hashes++;
      p++;
    }
    if (source[p] !== '"') return start + 1;
    p++;
    const closing = `"${"#".repeat(hashes)}`;
    const idx = source.indexOf(closing, p);
    return idx === -1 ? len : idx + closing.length;
  };

  const readBlockComment = (start: number): number => {
    let p = start + 2;
    let depth = 1;
    while (p < len - 1 && depth > 0) {
      if (source[p] === "/" && source[p + 1] === "*") {
        depth++;
        p += 2;
      } else if (source[p] === "*" && source[p + 1] === "/") {
        depth--;
        p += 2;
      } else {
        p++;
      }
    }
    return p;
  };

  const readBalanced = (start: number, open: string, close: string): number => {
    let p = start;
    let depth = 0;
    while (p < len) {
      const ch = source[p]!;
      if (ch === "/" && source[p + 1] === "/") {
        const nl = source.indexOf("\n", p);
        p = nl === -1 ? len : nl + 1;
        continue;
      }
      if (ch === "/" && source[p + 1] === "*") {
        p = readBlockComment(p);
        continue;
      }
      if (ch === '"') {
        p = readStringLiteral(p);
        continue;
      }
      if (ch === "r" && (source[p + 1] === '"' || source[p + 1] === "#")) {
        p = readRawStringLiteral(p);
        continue;
      }
      if (ch === open) depth++;
      else if (ch === close) {
        depth--;
        if (depth === 0) return p + 1;
      }
      p++;
    }
    return len;
  };

  while (i < len) {
    skipWhitespace();
    if (i >= len) break;

    // Line comment (attach `///` doc comments to next item)
    if (source[i] === "/" && source[i + 1] === "/") {
      const nl = source.indexOf("\n", i);
      const end = nl === -1 ? len : nl;
      const line = source.slice(i, end);
      if (line.startsWith("///")) {
        pendingTrivia.push(line);
      }
      i = nl === -1 ? len : nl + 1;
      continue;
    }

    // Block comment
    if (source[i] === "/" && source[i + 1] === "*") {
      i = readBlockComment(i);
      continue;
    }

    // Outer attribute `#[...]`
    if (source[i] === "#" && source[i + 1] === "[") {
      const end = readBalanced(i + 1, "[", "]");
      pendingTrivia.push(source.slice(i, end));
      i = end;
      continue;
    }

    // Inner attribute `#![...]`
    if (source[i] === "#" && source[i + 1] === "!" && source[i + 2] === "[") {
      const end = readBalanced(i + 2, "[", "]");
      i = end;
      continue;
    }

    // Read top-level statement or item until top-level `;` or balanced `{ ... }`
    const itemStart = i;
    let p = i;
    let parenDepth = 0;
    let itemEnd = len;

    while (p < len) {
      const ch = source[p]!;
      if (ch === "/" && source[p + 1] === "/") {
        const nl = source.indexOf("\n", p);
        p = nl === -1 ? len : nl + 1;
        continue;
      }
      if (ch === "/" && source[p + 1] === "*") {
        p = readBlockComment(p);
        continue;
      }
      if (ch === '"') {
        p = readStringLiteral(p);
        continue;
      }
      if (ch === "r" && (source[p + 1] === '"' || source[p + 1] === "#")) {
        p = readRawStringLiteral(p);
        continue;
      }
      if (ch === "(") {
        parenDepth++;
        p++;
        continue;
      }
      if (ch === ")") {
        parenDepth = Math.max(0, parenDepth - 1);
        p++;
        continue;
      }
      if (ch === "{" && parenDepth === 0) {
        // Note: `use crate::foo::{a, b};` has `{}` before `;`
        const headerSoFar = source.slice(itemStart, p).trimStart();
        const blockEnd = readBalanced(p, "{", "}");
        if (/^(?:pub\s+)?use\b/.test(headerSoFar)) {
          p = blockEnd;
          continue;
        }
        itemEnd = blockEnd;
        break;
      }
      if (ch === ";" && parenDepth === 0) {
        itemEnd = p + 1;
        break;
      }
      p++;
    }

    const rawItem = source.slice(itemStart, itemEnd).trim();
    i = itemEnd;

    if (!rawItem) continue;

    // Handle `use ...;`
    if (/^(?:pub(?:\s*\([^)]*\))?\s+)?use\s+/.test(rawItem)) {
      pendingTrivia = [];
      const useBody = rawItem
        .replace(/^(?:pub(?:\s*\([^)]*\))?\s+)?use\s+/, "")
        .replace(/;\s*$/, "")
        .trim();

      if (useBody.startsWith("crate::")) {
        const rest = useBody.slice("crate::".length);
        const groupMatch = /^([a-zA-Z0-9_:]+)::\{([^}]+)\}$/.exec(rest);
        if (groupMatch) {
          const modPath = groupMatch[1]!.replace(/::/g, "__");
          for (const part of groupMatch[2]!.split(",")) {
            const sym = part.trim().split(/\s+as\s+/)[0]?.trim();
            if (sym && sym !== "*") internalImports.set(sym, { mod: modPath, sym });
          }
        } else {
          const parts = rest.split("::");
          if (parts.length >= 2) {
            const sym = parts[parts.length - 1]!.split(/\s+as\s+/)[0]!.trim();
            const modPath = parts.slice(0, -1).join("__");
            if (sym && sym !== "*") internalImports.set(sym, { mod: modPath, sym });
          }
        }
      } else {
        const rootCrate = useBody.split("::")[0]?.trim() ?? useBody;
        externalImports.push({ specifier: rootCrate, clause: rawItem, isTypeOnly: false });
      }
      continue;
    }

    // Ignore bare `mod foo;` declarations
    if (/^(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+[a-zA-Z0-9_]+\s*;$/.test(rawItem)) {
      pendingTrivia = [];
      continue;
    }

    const header = parseRustItemHeader(rawItem);
    if (header) {
      seq += 1;
      items.push({
        kind: header.kind,
        name: header.name,
        exported: header.exported,
        body: rawItem,
        signature: extractRustSignature(rawItem),
        leadingTrivia: pendingTrivia.length > 0 ? pendingTrivia.join("\n") : undefined,
        orderRank: seq * 100,
      });
    }
    pendingTrivia = [];
  }

  return { internalImports, externalImports, items };
}

interface IdentToken {
  start: number;
  end: number;
  text: string;
  prevNonWs: string;
  prevTwo: string;
  nextNonWs: string;
  prevWord: string;
}

function scanRustIdentifiers(code: string): IdentToken[] {
  const tokens: IdentToken[] = [];
  const len = code.length;
  let i = 0;
  let lastWord = "";

  const prevChar = (pos: number): { one: string; two: string } => {
    let p = pos - 1;
    while (p >= 0 && /\s/.test(code[p]!)) p--;
    return {
      one: p >= 0 ? code[p]! : "",
      two: p >= 1 ? code.slice(p - 1, p + 1) : p >= 0 ? code[p]! : "",
    };
  };

  const nextChar = (pos: number): string => {
    let p = pos;
    while (p < len && /\s/.test(code[p]!)) p++;
    return p < len ? code[p]! : "";
  };

  while (i < len) {
    const ch = code[i]!;
    if (ch === "/" && code[i + 1] === "/") {
      const nl = code.indexOf("\n", i);
      i = nl === -1 ? len : nl + 1;
      continue;
    }
    if (ch === "/" && code[i + 1] === "*") {
      let depth = 1;
      i += 2;
      while (i < len - 1 && depth > 0) {
        if (code[i] === "/" && code[i + 1] === "*") { depth++; i += 2; }
        else if (code[i] === "*" && code[i + 1] === "/") { depth--; i += 2; }
        else i++;
      }
      continue;
    }
    if (ch === '"') {
      i++;
      while (i < len) {
        if (code[i] === "\\") { i += 2; continue; }
        if (code[i] === '"') { i++; break; }
        i++;
      }
      continue;
    }
    if (ch === "'" && i + 2 < len && (code[i + 2] === "'" || (code[i + 1] === "\\" && code[i + 3] === "'"))) {
      i += code[i + 1] === "\\" ? 4 : 3;
      continue;
    }
    if (/[a-zA-Z_]/.test(ch)) {
      const start = i;
      while (i < len && /[a-zA-Z0-9_]/.test(code[i]!)) i++;
      const text = code.slice(start, i);
      const prev = prevChar(start);
      tokens.push({
        start,
        end: i,
        text,
        prevNonWs: prev.one,
        prevTwo: prev.two,
        nextNonWs: nextChar(i),
        prevWord: lastWord,
      });
      lastWord = text;
      continue;
    }
    i++;
  }
  return tokens;
}

function applyReplacements(
  code: string,
  replacements: { start: number; end: number; text: string }[],
): string {
  const sorted = [...replacements].sort((a, b) => a.start - b.start);
  let out = "";
  let cursor = 0;
  for (const r of sorted) {
    if (r.start < cursor) continue;
    out += code.slice(cursor, r.start).replace(/@\{/g, "@@{");
    out += r.text;
    cursor = r.end;
  }
  out += code.slice(cursor).replace(/@\{/g, "@@{");
  return out;
}

function bindRustBody(
  body: string,
  selfId: NodeID,
  selfName: string,
  symbolResolver: (name: string) => { id: NodeID; module: ModuleName; kind: NodeKind } | undefined,
): {
  templateBody: string;
  edges: Edge[];
  bound: { identifier: string; resolvedNodeId: NodeID; resolvedModule: ModuleName; edgeKind: Edge["kind"] }[];
} {
  const tokens = scanRustIdentifiers(body);
  const replacements: { start: number; end: number; text: string }[] = [];
  const edgesMap = new Map<string, Edge>();
  const bound: { identifier: string; resolvedNodeId: NodeID; resolvedModule: ModuleName; edgeKind: Edge["kind"] }[] = [];
  let replacedSelfDecl = false;

  for (const tok of tokens) {
    if (RUST_KEYWORDS.has(tok.text)) continue;

    // Own declaration name right after fn/struct/enum/trait/type/const/static
    if (
      !replacedSelfDecl &&
      tok.text === selfName &&
      ["fn", "struct", "enum", "trait", "type", "const", "static"].includes(tok.prevWord)
    ) {
      replacements.push({ start: tok.start, end: tok.end, text: "@{self}" });
      replacedSelfDecl = true;
      continue;
    }

    // Skip method/field access `.foo` or parameter/field declarations `foo: Type` (unless `foo::bar`)
    if (tok.prevNonWs === ".") continue;
    if (tok.nextNonWs === ":" && body.slice(tok.end, tok.end + 2) !== "::") continue;

    const target = symbolResolver(tok.text);
    if (!target || target.id === selfId) continue;

    // Skip path segments that belong to an external crate path unless it's `crate::...::sym`
    if (tok.prevTwo === "::" && tok.nextNonWs === ":") continue;

    const edgeKind: Edge["kind"] =
      tok.nextNonWs === "("
        ? "calls"
        : target.kind === "type"
          ? "uses_type"
          : "reads";

    replacements.push({ start: tok.start, end: tok.end, text: `@{${target.id}}` });
    edgesMap.set(`${target.id}:${edgeKind}`, { to: target.id, kind: edgeKind });
    bound.push({
      identifier: tok.text,
      resolvedNodeId: target.id,
      resolvedModule: target.module,
      edgeKind,
    });
  }

  return {
    templateBody: applyReplacements(body, replacements),
    edges: [...edgesMap.values()],
    bound,
  };
}

export function isRustNode(node: SemanticNode): boolean {
  return node.language === "rs";
}

/**
 * Rust AST Language Adapter (`*.rs`):
 * - Parses top-level `fn`, `async fn`, `struct`, `enum`, `trait`, `type`, `const`, `static`, `impl`
 *   while preserving `#[tauri::command]`, `#[derive(...)]`, and `///` doc comments losslessly.
 * - Auto-resolves `use crate::<mod>::<sym>` and same-module references to stable `@{nodeId}` edges.
 * - Compiles and runs Rust witnesses via real `rustc` (`--crate-type lib` & `--test`).
 */
export class RustLanguageAdapter implements LanguageAdapter {
  readonly id = "rs";
  readonly extensions = [".rs"] as const;

  async ingest(sourceDir: string): Promise<LanguageIngestOutput> {
    const files = collectRustFiles(sourceDir);
    const parsedFiles: {
      absPath: string;
      relPath: string;
      mod: ModuleName;
      parsed: ParsedRustFile;
    }[] = [];

    // Pass 1: parse all files and register stable NodeIDs
    const globalLookup = new Map<string, { id: NodeID; module: ModuleName; kind: NodeKind }>();
    const modLookup = new Map<string, Map<string, { id: NodeID; module: ModuleName; kind: NodeKind }>>();

    for (const absPath of files) {
      const relPath = relPosix(sourceDir, absPath);
      const mod = fileToRustMod(sourceDir, absPath);
      const parsed = parseRustSource(readFileSync(absPath, "utf8"));
      parsedFiles.push({ absPath, relPath, mod, parsed });

      if (!modLookup.has(mod)) modLookup.set(mod, new Map());
      for (const item of parsed.items) {
        const prefix =
          item.kind === "type" ? "ty" : item.kind === "const" ? "const" : item.kind === "statement" ? "impl" : "fn";
        const id: NodeID = `rs_${prefix}_${mod}_${item.name}`;
        const entry = { id, module: mod, kind: item.kind };
        modLookup.get(mod)!.set(item.name, entry);
        globalLookup.set(`${mod}::${item.name}`, entry);
      }
    }

    // Pass 2: bind references to @{self} and @{targetNodeId}
    const nodes: SemanticNode[] = [];
    let totalEdges = 0;
    const modules = new Set<ModuleName>();

    for (const pf of parsedFiles) {
      if (pf.parsed.items.length === 0) continue;
      modules.add(pf.mod);
      const localMap = modLookup.get(pf.mod)!;

      for (const item of pf.parsed.items) {
        const selfEntry = localMap.get(item.name)!;
        const { templateBody, edges } = bindRustBody(
          item.body,
          selfEntry.id,
          item.name,
          (ident) => {
            const local = localMap.get(ident);
            if (local) return local;
            const imp = pf.parsed.internalImports.get(ident);
            if (imp) return globalLookup.get(`${imp.mod}::${imp.sym}`);
            return undefined;
          },
        );
        totalEdges += edges.length;

        nodes.push({
          id: selfEntry.id,
          module: pf.mod,
          kind: item.kind,
          name: item.name,
          language: "rs",
          filePath: pf.relPath,
          orderRank: item.orderRank,
          leadingTrivia: item.leadingTrivia,
          exported: item.exported,
          contract: {
            signature: extractRustSignature(templateBody),
            behaviorTags: item.leadingTrivia?.includes("tauri::command") ? ["tauri_command"] : [],
          },
          body: templateBody,
          edges,
          externalImports: pf.parsed.externalImports.length > 0 ? pf.parsed.externalImports : undefined,
        });
      }
    }

    const graph = new SemanticGraph(nodes.map((n) => [n.id, n]));
    return {
      graph,
      filesIngested: files.length,
      nodesExtracted: nodes.length,
      edgesResolved: totalEdges,
      modules: [...modules].sort(),
    };
  }

  async bindEdit(
    graph: SemanticGraph,
    input: LanguageBindRequest,
  ): Promise<LanguageBindResult> {
    const parsed = parseRustSource(input.code);
    const ops: GraphOp[] = [];
    const assumes: Assumption[] = [];
    const boundSymbols: LanguageBindResult["boundSymbols"] = [];

    const rsByName = new Map<string, SemanticNode>();
    for (const n of graph.nodes.values()) {
      if (isRustNode(n)) {
        if (!rsByName.has(n.name) || n.module === input.module) {
          rsByName.set(n.name, n);
        }
      }
    }

    for (const item of parsed.items) {
      const existing =
        (input.targetNodeId ? graph.getNode(input.targetNodeId) : undefined) ??
        [...graph.nodes.values()].find((n) => isRustNode(n) && n.module === input.module && n.name === item.name);

      const nodeId: NodeID =
        existing?.id ??
        `rs_fn_${createHash("sha384").update(`${input.module}::${item.name}`).digest("hex").slice(0, 8)}`;

      const { templateBody, edges, bound } = bindRustBody(
        item.body,
        nodeId,
        item.name,
        (ident) => {
          const t = rsByName.get(ident);
          return t ? { id: t.id, module: t.module, kind: t.kind } : undefined;
        },
      );

      for (const b of bound) {
        boundSymbols.push(b);
        assumes.push(graph.assumeContract(b.resolvedNodeId));
      }

      const newSig = extractRustSignature(templateBody);

      if (!existing) {
        const sibling = [...graph.nodes.values()].find((n) => isRustNode(n) && n.module === input.module);
        ops.push({
          kind: "AddNode",
          node: {
            id: nodeId,
            module: input.module,
            kind: item.kind,
            name: item.name,
            language: "rs",
            filePath: sibling?.filePath ?? `src/${input.module}.rs`,
            leadingTrivia: item.leadingTrivia,
            exported: item.exported,
            contract: { signature: newSig, behaviorTags: input.behaviorTags ?? [] },
            body: templateBody,
            edges,
          },
        });
      } else {
        // Keep existing `implements` edges (such as `tauri_command` IPC contracts!)
        const preservedResourceEdges = existing.edges.filter(
          (e) => e.kind === "implements" || e.kind === "uses_resource",
        );
        const mergedEdges = [
          ...edges,
          ...preservedResourceEdges.filter(
            (pe) => !edges.some((e) => e.to === pe.to && e.kind === pe.kind),
          ),
        ];

        const renamed = existing.name !== item.name;
        if (renamed) {
          ops.push({ kind: "RenameSymbol", nodeId, newName: item.name });
        }

        const oldResolvedSig = resolveTemplate(existing.contract.signature, graph, existing);
        const newResolvedSig = resolveTemplate(newSig, graph, { ...existing, name: item.name });
        const sigChanged = oldResolvedSig !== newResolvedSig;

        if (sigChanged) {
          ops.push({
            kind: "ChangeContract",
            nodeId,
            newContract: {
              signature: newSig,
              behaviorTags: input.behaviorTags ?? existing.contract.behaviorTags,
            },
            newBody: templateBody,
            newEdges: mergedEdges,
          });
        } else {
          ops.push({
            kind: "MutateBody",
            nodeId,
            newBody: templateBody,
            newEdges: mergedEdges,
          });
        }

        // Cross-language Tauri IPC sync: if this Rust fn implements a `tauri_command` node
        // and its signature or name changed, synchronize the `tauri_command` contract automatically!
        if (sigChanged || renamed) {
          for (const edge of preservedResourceEdges) {
            if (edge.kind !== "implements") continue;
            const tauriNode = graph.getNode(edge.to);
            if (!tauriNode || tauriNode.kind !== "tauri_command") continue;
            if (renamed) {
              ops.push({ kind: "RenameSymbol", nodeId: tauriNode.id, newName: item.name });
            }
            const nextTauriSig = `tauri::command ${newResolvedSig}`;
            ops.push({
              kind: "ChangeContract",
              nodeId: tauriNode.id,
              newContract: {
                signature: nextTauriSig,
                behaviorTags: [...new Set([...tauriNode.contract.behaviorTags, "tauri_ipc"])],
              },
              newBody: `// Tauri IPC Command Contract\n// ${newResolvedSig}`,
              newEdges: tauriNode.edges,
            });
          }
        }
      }
    }

    return { ops, assumes, boundSymbols };
  }

  project(graph: SemanticGraph): ProjectedModule[] {
    const out: ProjectedModule[] = [];
    for (const mod of graph.getModules()) {
      const rsNodes = graph
        .getNodesByModule(mod)
        .filter(isRustNode)
        .sort((a, b) => (a.orderRank ?? 9999) - (b.orderRank ?? 9999));
      if (rsNodes.length === 0) continue;

      const exactPath = rsNodes.find((n) => n.filePath)?.filePath ?? `src/${mod}.rs`;
      const generatedImports: string[] = [];
      const seenImports = new Set<string>();

      // Auto-derive `use crate::<targetMod>::<targetName>;` from cross-module Rust edges
      for (const n of rsNodes) {
        for (const e of n.edges) {
          const target = graph.getNode(e.to);
          if (!target || !isRustNode(target) || target.module === mod) continue;
          const rustModPath = target.module.replace(/__/g, "::");
          const line = `use crate::${rustModPath}::${target.name};`;
          if (!seenImports.has(line)) {
            seenImports.add(line);
            generatedImports.push(line);
          }
        }
      }

      // Preserve external crate `use ...;` lines
      for (const n of rsNodes) {
        for (const ei of n.externalImports ?? []) {
          if (!seenImports.has(ei.clause)) {
            seenImports.add(ei.clause);
            generatedImports.push(ei.clause);
          }
        }
      }

      const blocks: string[] = [];
      if (generatedImports.length > 0) {
        blocks.push(generatedImports.join("\n"));
      }
      for (const n of rsNodes) {
        const rendered = resolveTemplate(n.body, graph, n).trim();
        blocks.push(
          n.leadingTrivia?.trim() ? `${n.leadingTrivia.trimEnd()}\n${rendered}` : rendered,
        );
      }

      out.push({
        moduleName: mod,
        fileName: `${mod}.rs`,
        filePath: exactPath,
        generatedImports,
        code: `${blocks.join("\n\n")}\n`,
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
    const projected = this.project(graph);
    if (projected.length === 0) {
      return {
        ok: true,
        typeErrors: [],
        witnessResults: [],
        timingsMs: { projection: 0, typecheck: 0, witnesses: 0, total: 0 },
      };
    }

    const tempDir = mkdtempSync(join(tmpdir(), "ket-rust-verify-"));
    try {
      const srcDir = join(tempDir, "src");
      mkdirSync(srcDir, { recursive: true });

      const modDecls: string[] = [];
      for (const mod of projected) {
        if (mod.moduleName === "lib" || mod.moduleName === "main") continue;
        // Strip external #[tauri::command] proc-macro attribute when compiling standalone with rustc
        const standaloneCode = mod.code.replace(/^\s*#\[tauri::command(?:\([^)]*\))?\]\s*$/gm, "");
        const fileName = `${mod.moduleName}.rs`;
        writeFileSync(join(srcDir, fileName), standaloneCode, "utf8");
        modDecls.push(`pub mod ${mod.moduleName};`);
      }

      const libPath = join(srcDir, "lib.rs");
      const libHeader = `#![allow(dead_code, unused_imports)]\n${modDecls.join("\n")}\n`;
      writeFileSync(libPath, libHeader, "utf8");

      const tProj = performance.now();
      const typeErrors: string[] = [];
      const rmetaPath = join(tempDir, "libket_verify.rmeta");

      try {
        execFileSync(
          "rustc",
          ["--crate-type", "lib", "--edition", "2021", "--emit=metadata", "-o", rmetaPath, libPath],
          { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
        );
      } catch (err: unknown) {
        const stderr = (err as { stderr?: string }).stderr ?? String(err);
        typeErrors.push(stderr.trim());
      }

      const tType = performance.now();
      const witnessResults: VerificationResult["witnessResults"] = [];

      // Filter Rust witnesses (targeting Rust nodes)
      const rsWitnesses = witnesses.filter((w) =>
        w.targetNodes.some((id) => {
          const n = graph.getNode(id);
          return n !== undefined && isRustNode(n);
        }),
      );

      if (typeErrors.length === 0 && rsWitnesses.length > 0) {
        const modUses = projected
          .filter((m) => m.moduleName !== "lib" && m.moduleName !== "main")
          .map((m) => `  use crate::${m.moduleName}::*;`)
          .join("\n");

        const testFns = rsWitnesses.map((w, idx) => {
          const resolvedCode = resolveTemplate(w.code, graph);
          const fnName = `ket_witness_${idx}_${w.id.replace(/[^a-zA-Z0-9_]/g, "_")}`;
          return `  #[test]\n  fn ${fnName}() {\n${resolvedCode}\n  }`;
        });

        writeFileSync(
          libPath,
          `${libHeader}\n#[cfg(test)]\nmod __ket_witnesses__ {\n${modUses}\n${testFns.join("\n\n")}\n}\n`,
          "utf8",
        );

        const testBin = join(tempDir, process.platform === "win32" ? "ket_test.exe" : "ket_test");
        try {
          execFileSync(
            "rustc",
            ["--test", "--edition", "2021", "-o", testBin, libPath],
            { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
          );
          try {
            const output = execFileSync(testBin, ["--nocapture"], {
              encoding: "utf8",
              stdio: ["ignore", "pipe", "pipe"],
            });
            for (const w of rsWitnesses) {
              witnessResults.push({
                witnessId: w.id,
                description: w.description,
                passed: output.includes("test result: ok"),
              });
            }
          } catch (runErr: unknown) {
            const out =
              ((runErr as { stdout?: string }).stdout ?? "") +
              "\n" +
              ((runErr as { stderr?: string }).stderr ?? "");
            for (const w of rsWitnesses) {
              const safeId = w.id.replace(/[^a-zA-Z0-9_]/g, "_");
              const passed = new RegExp(`ket_witness_\\d+_${safeId}\\s+\\.\\.\\.\\s+ok`).test(out);
              witnessResults.push({
                witnessId: w.id,
                description: w.description,
                passed,
                error: passed ? undefined : out.trim(),
              });
            }
          }
        } catch (compileErr: unknown) {
          const stderr = (compileErr as { stderr?: string }).stderr ?? String(compileErr);
          for (const w of rsWitnesses) {
            witnessResults.push({
              witnessId: w.id,
              description: w.description,
              passed: false,
              error: `Rust witness compile failed: ${stderr.trim()}`,
            });
          }
        }
      }

      const tEnd = performance.now();
      return {
        ok: typeErrors.length === 0 && witnessResults.every((r) => r.passed),
        typeErrors,
        witnessResults,
        timingsMs: {
          projection: Math.round((tProj - t0) * 100) / 100,
          typecheck: Math.round((tType - tProj) * 100) / 100,
          witnesses: Math.round((tEnd - tType) * 100) / 100,
          total: Math.round((tEnd - t0) * 100) / 100,
        },
      };
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  }
}

export function createRustAdapter(): LanguageAdapter {
  return new RustLanguageAdapter();
}
