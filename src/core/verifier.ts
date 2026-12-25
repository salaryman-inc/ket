import { execFile } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { pathToFileURL } from "node:url";
import { promisify } from "node:util";
import ts from "typescript";

const execFileAsync = promisify(execFile);
import { SemanticGraph } from "./graph.ts";
import { projectGraph, projectWitness } from "./projector.ts";
import type {
  VerificationResult,
  Witness,
  WitnessFalsificationResult,
} from "./types.ts";

// Cache TypeScript standard library SourceFiles across Lens verifications
// so repeated strict `tsc` checks stay fast while remaining 100% genuine.
const cachedLibSourceFiles = new Map<string, ts.SourceFile>();

const DEFAULT_COMPILER_OPTIONS: ts.CompilerOptions = {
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

export function resolveRepoCompilerOptions(sourceDir?: string): ts.CompilerOptions {
  if (!sourceDir) return DEFAULT_COMPILER_OPTIONS;
  const root = resolve(sourceDir);
  let strict = true;
  let strictNullChecks: boolean | undefined;
  let noImplicitAny: boolean | undefined;
  let strictFunctionTypes: boolean | undefined;
  let erasableSyntaxOnly = false;

  for (const candidate of [
    join(root, "tsconfig.json"),
    join(resolve(root, ".."), "tsconfig.json"),
  ]) {
    if (!existsSync(candidate)) continue;
    try {
      const parsed = ts.readConfigFile(candidate, (p) => readFileSync(p, "utf8"));
      const co = (parsed.config?.compilerOptions ?? {}) as Record<string, unknown>;
      if (typeof co.strict === "boolean") strict = co.strict;
      if (typeof co.strictNullChecks === "boolean") strictNullChecks = co.strictNullChecks;
      if (typeof co.noImplicitAny === "boolean") noImplicitAny = co.noImplicitAny;
      if (typeof co.strictFunctionTypes === "boolean") strictFunctionTypes = co.strictFunctionTypes;
      if (typeof co.erasableSyntaxOnly === "boolean") erasableSyntaxOnly = co.erasableSyntaxOnly;
    } catch {
      // keep defaults
    }
    break;
  }

  return {
    ...DEFAULT_COMPILER_OPTIONS,
    strict,
    ...(strictNullChecks !== undefined ? { strictNullChecks } : {}),
    ...(noImplicitAny !== undefined ? { noImplicitAny } : {}),
    ...(strictFunctionTypes !== undefined ? { strictFunctionTypes } : {}),
    erasableSyntaxOnly,
  };
}

function createCachedHost(
  rootDir: string,
  compilerOptions: ts.CompilerOptions,
): ts.CompilerHost {
  const baseHost = ts.createCompilerHost(compilerOptions);
  const origGetSourceFile = baseHost.getSourceFile.bind(baseHost);

  baseHost.getCurrentDirectory = () => rootDir;
  baseHost.getSourceFile = (
    fileName,
    languageVersion,
    onError,
    shouldCreateNewSourceFile,
  ) => {
    const normalized = fileName.replace(/\\/g, "/");
    if (
      normalized.includes("/node_modules/typescript/lib/") ||
      normalized.includes("/node_modules/@types/")
    ) {
      const hit = cachedLibSourceFiles.get(normalized);
      if (hit) return hit;
      const sf = origGetSourceFile(
        fileName,
        languageVersion,
        onError,
        shouldCreateNewSourceFile,
      );
      if (sf) cachedLibSourceFiles.set(normalized, sf);
      return sf;
    }
    return origGetSourceFile(
      fileName,
      languageVersion,
      onError,
      shouldCreateNewSourceFile,
    );
  };

  return baseHost;
}

/**
 * Executes a single projected witness inside an OS-restricted Node 24 child process
 * (`--permission --allow-fs-read=<realmDir>`) with zero FS writes, zero child processes,
 * zero reads outside the realm, stripped host environment, and strict timeout.
 */
async function runWitnessInSandbox(
  realmDir: string,
  witnessPath: string,
  timeoutMs = 5000,
): Promise<void> {
  const runnerPath = join(realmDir, "__runner__.mjs");
  const witnessUrl = pathToFileURL(witnessPath).href;
  writeFileSync(
    runnerPath,
    `import { runWitness } from ${JSON.stringify(witnessUrl)};\nawait runWitness();\n`,
    "utf8",
  );

  try {
    await execFileAsync(
      process.execPath,
      [
        "--permission",
        `--allow-fs-read=${realmDir}`,
        runnerPath,
      ],
      {
        cwd: realmDir,
        env: {},
        timeout: timeoutMs,
        windowsHide: true,
      },
    );
  } catch (err: unknown) {
    const e = err as { stderr?: string; message?: string; killed?: boolean };
    if (e.killed) {
      throw new Error(`Witness timed out after ${timeoutMs}ms`);
    }
    const detail = (e.stderr ?? e.message ?? String(err)).trim();
    // Extract the most concise error line from Node stderr
    const lines = detail.split(/\r?\n/).filter((l) => l.trim().length > 0);
    const hasAccessDenied = detail.includes("ERR_ACCESS_DENIED");
    const errLine =
      lines.find((l) => l.startsWith("Error:")) ??
      lines[lines.length - 1] ??
      detail;
    throw new Error(hasAccessDenied ? `ERR_ACCESS_DENIED: ${errLine}` : errLine);
  }
}

/**
 * Verifies a SemanticGraph Lens by:
 * 1. Projecting the semantic graph + witnesses into a disposable temp directory
 * 2. Running real strict TypeScript typechecking via the `typescript` compiler API
 * 3. Executing every projected witness in an isolated `--permission` sandboxed Node child process
 */
export async function verifyLens(
  graph: SemanticGraph,
  witnesses: Witness[],
  options?: { sandboxed?: boolean; timeoutMs?: number; sourceDir?: string },
): Promise<VerificationResult> {
  const sandboxed = options?.sandboxed ?? true;
  const tStart = performance.now();
  const tempDir = mkdtempSync(join(tmpdir(), "agentforge-lens-"));

  try {
    // 1. Project graph & witnesses to disposable files
    const tProjStart = performance.now();
    const projectedModules = projectGraph(graph);
    const rootFiles: string[] = [];

    for (const mod of projectedModules) {
      const fullPath = join(tempDir, mod.fileName);
      writeFileSync(fullPath, mod.code, "utf8");
      rootFiles.push(fullPath);
    }

    const projectedWitnessFiles: { witness: Witness; fullPath: string }[] = [];
    for (const w of witnesses) {
      const pw = projectWitness(w, graph);
      const fullPath = join(tempDir, pw.fileName);
      writeFileSync(fullPath, pw.code, "utf8");
      rootFiles.push(fullPath);
      projectedWitnessFiles.push({ witness: w, fullPath });
    }
    const projectionMs = performance.now() - tProjStart;

    // 2. Real TypeScript typecheck (respecting target repo tsconfig strictness when provided)
    const tTypeStart = performance.now();
    const compilerOptions = resolveRepoCompilerOptions(options?.sourceDir);
    const host = createCachedHost(tempDir, compilerOptions);
    const program = ts.createProgram(rootFiles, compilerOptions, host);
    const diagnostics = ts
      .getPreEmitDiagnostics(program)
      .filter((d) => {
        const f = d.file?.fileName.replace(/\\/g, "/") ?? "";
        return !f.includes("/node_modules/typescript/lib/");
      });

    const typeErrors = diagnostics.map((d) => {
      const message = ts.flattenDiagnosticMessageText(d.messageText, "\n");
      if (d.file && d.start !== undefined) {
        const { line, character } = d.file.getLineAndCharacterOfPosition(
          d.start,
        );
        const rel = d.file.fileName.split(/[\\/]/).pop() ?? d.file.fileName;
        return `${rel}:${line + 1}:${character + 1} - TS${d.code}: ${message}`;
      }
      return `TS${d.code}: ${message}`;
    });
    const typecheckMs = performance.now() - tTypeStart;

    if (typeErrors.length > 0) {
      const totalMs = performance.now() - tStart;
      return {
        ok: false,
        typeErrors,
        witnessResults: [],
        timingsMs: {
          projection: roundMs(projectionMs),
          typecheck: roundMs(typecheckMs),
          witnesses: 0,
          total: roundMs(totalMs),
        },
      };
    }

    // 3. Execute each witness in its OWN isolated module realm (separate temp dir copy)
    //    so module-level singletons (e.g., in-memory caches) NEVER bleed across witnesses!
    const tWitStart = performance.now();
    const witnessResults: VerificationResult["witnessResults"] = [];

    for (const { witness, fullPath } of projectedWitnessFiles) {
      const realmDir = mkdtempSync(join(tmpdir(), "agentforge-realm-"));
      try {
        for (const mod of projectedModules) {
          writeFileSync(join(realmDir, mod.fileName), mod.code, "utf8");
        }
        const pw = projectWitness(witness, graph);
        const realmWitnessPath = join(realmDir, pw.fileName);
        writeFileSync(realmWitnessPath, pw.code, "utf8");
        void fullPath;

        if (sandboxed) {
          await runWitnessInSandbox(realmDir, realmWitnessPath, options?.timeoutMs ?? 5000);
        } else {
          const mod = (await import(pathToFileURL(realmWitnessPath).href)) as {
            runWitness: () => Promise<void>;
          };
          await mod.runWitness();
        }
        witnessResults.push({
          witnessId: witness.id,
          description: witness.description,
          passed: true,
        });
      } catch (err) {
        witnessResults.push({
          witnessId: witness.id,
          description: witness.description,
          passed: false,
          error: err instanceof Error ? err.message : String(err),
        });
      } finally {
        rmSync(realmDir, { recursive: true, force: true });
      }
    }

    const witnessesMs = performance.now() - tWitStart;
    const totalMs = performance.now() - tStart;
    const ok = witnessResults.every((r) => r.passed);

    return {
      ok,
      typeErrors: [],
      witnessResults,
      timingsMs: {
        projection: roundMs(projectionMs),
        typecheck: roundMs(typecheckMs),
        witnesses: roundMs(witnessesMs),
        total: roundMs(totalMs),
      },
    };
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}

/**
 * Baseline Falsification Check (Anti-Vacuous Witness Gate):
 * Runs each newly submitted witness against the PRE-EDIT graph inside the sandbox.
 * If a witness ALREADY passes before the edit is applied (e.g. `catch { threw = true }`
 * catching an unrelated error), flags `vacuous: true` because it does not distinguish
 * the new behavior from the old behavior.
 */
export async function checkWitnessFalsification(
  baseGraph: SemanticGraph,
  witnesses: Witness[],
  options?: { sandboxed?: boolean; timeoutMs?: number },
): Promise<WitnessFalsificationResult[]> {
  const results: WitnessFalsificationResult[] = [];
  for (const w of witnesses) {
    // If witness references a brand-new node not yet in baseGraph, it trivially fails pre-edit (non-vacuous!)
    const missingRefs = (w.targetNodes ?? []).filter((id) => !baseGraph.nodes.has(id));
    if (missingRefs.length > 0) {
      results.push({
        witnessId: w.id,
        vacuous: false,
        preEditError: `References newly added node(s): ${missingRefs.join(", ")}`,
        note: "Non-vacuous: exercises new symbol(s) absent before this edit.",
      });
      continue;
    }
    try {
      const preCheck = await verifyLens(baseGraph, [w], options);
      if (preCheck.ok) {
        results.push({
          witnessId: w.id,
          vacuous: true,
          note: `VACUOUS WITNESS: "${w.id}" already passes on the pre-edit Frontier! Tighten assertions (e.g. assert specific error message or return value) so it fails before your edit and passes after.`,
        });
      } else {
        const preErr =
          preCheck.typeErrors[0] ??
          preCheck.witnessResults[0]?.error ??
          "Failed pre-edit check";
        results.push({
          witnessId: w.id,
          vacuous: false,
          preEditError: preErr,
          note: "Non-vacuous: properly fails against pre-edit Frontier (red -> green).",
        });
      }
    } catch (err) {
      results.push({
        witnessId: w.id,
        vacuous: false,
        preEditError: err instanceof Error ? err.message : String(err),
        note: "Non-vacuous: fails against pre-edit Frontier.",
      });
    }
  }
  return results;
}

function roundMs(ms: number): number {
  return Math.round(ms * 100) / 100;
}
