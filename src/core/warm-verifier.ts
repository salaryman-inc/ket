import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import ts from "typescript";
import { SemanticGraph } from "./graph.ts";
import { projectGraph, projectWitness } from "./projector.ts";
import type { Witness } from "./types.ts";

export interface WarmTypecheckResult {
  ok: boolean;
  typeErrors: string[];
  changedFiles: number;
  timingsMs: {
    projection: number;
    typecheck: number;
    total: number;
  };
}

/**
 * Warm In-Memory Incremental `ts.LanguageService` Verifier.
 *
 * Instead of writing every Lens to disk and cold-booting `ts.createProgram` (70ms–20s),
 * keeps ONE persistent `ts.LanguageService` in memory and bumps version numbers ONLY for
 * projected modules whose content actually changed!
 */
export class WarmTypecheckDaemon {
  private readonly rootDir: string;
  private readonly virtualDir: string;
  private readonly virtualFiles = new Map<string, { rawPath: string; version: number; text: string }>();
  private readonly service: ts.LanguageService;
  private readonly compilerOptions: ts.CompilerOptions;

  constructor(rootDir = process.cwd()) {
    this.rootDir = resolve(rootDir).replace(/\\/g, "/");
    this.virtualDir = `${this.rootDir}/__ket_virtual__`;
    const normKey = (p: string) => p.replace(/\\/g, "/").toLowerCase();

    // Respect target repo's tsconfig.json strictness flags when present (e.g., external OSS repos!)
    let targetStrict = true;
    let targetStrictNullChecks: boolean | undefined;
    let targetNoImplicitAny: boolean | undefined;
    let targetStrictFunctionTypes: boolean | undefined;
    let targetErasableSyntaxOnly = false;
    for (const candidate of [
      join(this.rootDir, "tsconfig.json"),
      join(resolve(this.rootDir, ".."), "tsconfig.json"),
    ]) {
      if (!existsSync(candidate)) continue;
      try {
        const parsed = ts.readConfigFile(candidate, (p) => readFileSync(p, "utf8"));
        const co = (parsed.config?.compilerOptions ?? {}) as Record<string, unknown>;
        if (typeof co.strict === "boolean") targetStrict = co.strict;
        if (typeof co.strictNullChecks === "boolean") targetStrictNullChecks = co.strictNullChecks;
        if (typeof co.noImplicitAny === "boolean") targetNoImplicitAny = co.noImplicitAny;
        if (typeof co.strictFunctionTypes === "boolean") targetStrictFunctionTypes = co.strictFunctionTypes;
        if (typeof co.erasableSyntaxOnly === "boolean") targetErasableSyntaxOnly = co.erasableSyntaxOnly;
      } catch {
        // Ignore malformed tsconfig and keep defaults
      }
      break;
    }

    this.compilerOptions = {
      target: ts.ScriptTarget.ES2023,
      module: ts.ModuleKind.NodeNext,
      moduleResolution: ts.ModuleResolutionKind.NodeNext,
      jsx: ts.JsxEmit.Preserve,
      strict: targetStrict,
      ...(targetStrictNullChecks !== undefined ? { strictNullChecks: targetStrictNullChecks } : {}),
      ...(targetNoImplicitAny !== undefined ? { noImplicitAny: targetNoImplicitAny } : {}),
      ...(targetStrictFunctionTypes !== undefined ? { strictFunctionTypes: targetStrictFunctionTypes } : {}),
      noEmit: true,
      allowImportingTsExtensions: true,
      erasableSyntaxOnly: targetErasableSyntaxOnly,
      skipLibCheck: true,
      typeRoots: [resolve("node_modules/@types")],
      types: ["node"],
    };

    const servicesHost: ts.LanguageServiceHost = {
      getScriptFileNames: () => [...this.virtualFiles.values()].map((v) => v.rawPath),
      getScriptVersion: (fileName) => {
        return String(this.virtualFiles.get(normKey(fileName))?.version ?? 0);
      },
      getScriptSnapshot: (fileName) => {
        const v = this.virtualFiles.get(normKey(fileName));
        if (v !== undefined) {
          return ts.ScriptSnapshot.fromString(v.text);
        }
        if (existsSync(fileName)) {
          return ts.ScriptSnapshot.fromString(readFileSync(fileName, "utf8"));
        }
        return undefined;
      },
      getCurrentDirectory: () => this.rootDir,
      getCompilationSettings: () => this.compilerOptions,
      getDefaultLibFileName: (options) => ts.getDefaultLibFilePath(options),
      fileExists: (fileName) => {
        return this.virtualFiles.has(normKey(fileName)) || existsSync(fileName);
      },
      readFile: (fileName) => {
        const v = this.virtualFiles.get(normKey(fileName));
        if (v !== undefined) return v.text;
        return existsSync(fileName) ? readFileSync(fileName, "utf8") : undefined;
      },
      directoryExists: (dir) => {
        const key = normKey(dir).replace(/\/+$/, "");
        if (key === normKey(this.virtualDir)) return true;
        return ts.sys.directoryExists(dir);
      },
      getDirectories: ts.sys.getDirectories,
    };

    this.service = ts.createLanguageService(
      servicesHost,
      ts.createDocumentRegistry(),
    );
  }

  /** Incrementally typecheck a SemanticGraph Lens (and optional witnesses) in memory! */
  typecheckLens(graph: SemanticGraph, witnesses: Witness[] = []): WarmTypecheckResult {
    const t0 = performance.now();
    const projected = projectGraph(graph);
    const normKey = (p: string) => p.replace(/\\/g, "/").toLowerCase();
    const nextFileTexts = new Map<string, { rawPath: string; text: string }>();

    for (const mod of projected) {
      const virtualPath = join(this.rootDir, "__ket_virtual__", mod.fileName).replace(
        /\\/g,
        "/",
      );
      nextFileTexts.set(normKey(virtualPath), { rawPath: virtualPath, text: mod.code });
    }

    for (const w of witnesses) {
      const pw = projectWitness(w, graph);
      const virtualPath = join(this.rootDir, "__ket_virtual__", pw.fileName).replace(
        /\\/g,
        "/",
      );
      nextFileTexts.set(normKey(virtualPath), { rawPath: virtualPath, text: pw.code });
    }

    // Update ONLY changed/added/removed virtual files so LanguageService reuses cached ASTs!
    let changedFiles = 0;
    for (const existingKey of [...this.virtualFiles.keys()]) {
      if (!nextFileTexts.has(existingKey)) {
        this.virtualFiles.delete(existingKey);
        changedFiles += 1;
      }
    }
    for (const [key, entry] of nextFileTexts) {
      const prev = this.virtualFiles.get(key);
      if (!prev || prev.text !== entry.text) {
        this.virtualFiles.set(key, {
          rawPath: entry.rawPath,
          version: (prev?.version ?? 0) + 1,
          text: entry.text,
        });
        changedFiles += 1;
      }
    }

    const projectionMs = performance.now() - t0;
    const t1 = performance.now();

    const typeErrors: string[] = [];
    for (const entry of nextFileTexts.values()) {
      const filePath = entry.rawPath;
      const diags = [
        ...this.service.getSyntacticDiagnostics(filePath),
        ...this.service.getSemanticDiagnostics(filePath),
      ];
      for (const d of diags) {
        const msg = ts.flattenDiagnosticMessageText(d.messageText, "\n");
        const base = filePath.split("/").pop() ?? filePath;
        if (d.file && d.start !== undefined) {
          const pos = d.file.getLineAndCharacterOfPosition(d.start);
          typeErrors.push(
            `${base}:${pos.line + 1}:${pos.character + 1} - TS${d.code}: ${msg}`,
          );
        } else {
          typeErrors.push(`${base} - TS${d.code}: ${msg}`);
        }
      }
    }

    const typecheckMs = performance.now() - t1;
    const totalMs = performance.now() - t0;

    return {
      ok: typeErrors.length === 0,
      typeErrors,
      changedFiles,
      timingsMs: {
        projection: roundMs(projectionMs),
        typecheck: roundMs(typecheckMs),
        total: roundMs(totalMs),
      },
    };
  }

  dispose(): void {
    this.service.dispose();
  }
}

function roundMs(ms: number): number {
  return Math.round(ms * 100) / 100;
}
