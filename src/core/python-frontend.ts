import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";
import { performance } from "node:perf_hooks";
import { tmpdir } from "node:os";
import { SemanticGraph } from "./graph.ts";
import { extractTemplateRefs, resolveTemplate } from "./projector.ts";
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
} from "./types.ts";

export interface PythonIngestReport {
  sourceDir: string;
  filesIngested: number;
  nodesExtracted: number;
  edgesResolved: number;
  externalImportsPreserved: number;
  modules: ModuleName[];
}

interface PyParsedDecl {
  kind: "function" | "class" | "const" | "statement";
  name: string;
  startLine: number;
  endLine: number;
  source: string;
  leadingTrivia: string;
  signature: string;
  orderRank: number;
  /** References inside this declaration: { name, lineOffset, colStart, colEnd, isCall } */
  refs: { name: string; relStart: number; relEnd: number; isCall: boolean }[];
  /** Own declaration identifier offset inside `source` */
  selfSpan: { relStart: number; relEnd: number } | null;
}

interface PyParsedFile {
  imports: {
    kind: "import" | "from";
    module: string;
    names: { name: string; asname: string | null }[];
    raw: string;
  }[];
  decls: PyParsedDecl[];
}

const PY_AST_SCRIPT = String.raw`
import ast, json, sys

src = sys.stdin.read()
lines = src.splitlines(keepends=True)
line_offsets = [0]
for ln in lines:
    line_offsets.append(line_offsets[-1] + len(ln))

def to_offset(lineno, col):
    return line_offsets[lineno - 1] + col

tree = ast.parse(src)
imports = []
decls = []
prev_end_line = 0
glue_idx = 0
stmt_seq = 0

for stmt in tree.body:
    if isinstance(stmt, ast.Import):
        raw = "".join(lines[stmt.lineno - 1:stmt.end_lineno]).strip()
        imports.append({
            "kind": "import",
            "module": "",
            "names": [{"name": a.name, "asname": a.asname} for a in stmt.names],
            "raw": raw,
        })
        prev_end_line = stmt.end_lineno
        continue
    if isinstance(stmt, ast.ImportFrom):
        raw = "".join(lines[stmt.lineno - 1:stmt.end_lineno]).strip()
        mod = ("." * stmt.level) + (stmt.module or "")
        imports.append({
            "kind": "from",
            "module": mod,
            "names": [{"name": a.name, "asname": a.asname} for a in stmt.names],
            "raw": raw,
        })
        prev_end_line = stmt.end_lineno
        continue

    stmt_seq += 1
    # Collect contiguous leading comment lines right above this statement
    trivia_lines = []
    cur = stmt.lineno - 2
    while cur >= prev_end_line:
        stripped = lines[cur].strip()
        if stripped.startswith("#"):
            if not stripped.startswith("# Projected from AgentForge"):
                trivia_lines.append(lines[cur].rstrip("\r\n"))
            cur -= 1
        elif stripped == "" and len(trivia_lines) == 0:
            cur -= 1
        else:
            break
    trivia_lines.reverse()
    leading_trivia = "\n".join(trivia_lines)

    start_off = line_offsets[stmt.lineno - 1]
    end_off = line_offsets[stmt.end_lineno]
    stmt_src = src[start_off:end_off].rstrip("\r\n")

    kind = "statement"
    name = ""
    self_span = None
    signature = stmt_src.splitlines()[0].strip() if stmt_src else ""

    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
        kind = "function"
        name = stmt.name
        kw = "async def " if isinstance(stmt, ast.AsyncFunctionDef) else "def "
        idx = stmt_src.find(kw + name)
        if idx != -1:
            ns = idx + len(kw)
            self_span = {"relStart": ns, "relEnd": ns + len(name)}
    elif isinstance(stmt, ast.ClassDef):
        kind = "class"
        name = stmt.name
        idx = stmt_src.find("class " + name)
        if idx != -1:
            ns = idx + len("class ")
            self_span = {"relStart": ns, "relEnd": ns + len(name)}
    elif isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
        kind = "const"
        name = stmt.targets[0].id
        t = stmt.targets[0]
        self_span = {
            "relStart": to_offset(t.lineno, t.col_offset) - start_off,
            "relEnd": to_offset(t.end_lineno, t.end_col_offset) - start_off,
        }
    elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
        kind = "const"
        name = stmt.target.id
        t = stmt.target
        self_span = {
            "relStart": to_offset(t.lineno, t.col_offset) - start_off,
            "relEnd": to_offset(t.end_lineno, t.end_col_offset) - start_off,
        }
    else:
        glue_idx += 1
        kind = "statement"
        name = f"glue_{glue_idx}"

    # Collect locally bound parameter/variable names inside functions so we don't confuse them with module symbols
    local_names = set()
    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
        for a in list(stmt.args.posonlyargs) + list(stmt.args.args) + list(stmt.args.kwonlyargs):
            local_names.add(a.arg)
        if stmt.args.vararg:
            local_names.add(stmt.args.vararg.arg)
        if stmt.args.kwarg:
            local_names.add(stmt.args.kwarg.arg)
        for sub in ast.walk(stmt):
            if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
                local_names.add(sub.id)

    call_func_ids = set()
    for sub in ast.walk(stmt):
        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name):
            call_func_ids.add(id(sub.func))

    refs = []
    for sub in ast.walk(stmt):
        if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load):
            if sub.id in local_names:
                continue
            r_start = to_offset(sub.lineno, sub.col_offset) - start_off
            r_end = to_offset(sub.end_lineno, sub.end_col_offset) - start_off
            if 0 <= r_start < r_end <= len(stmt_src):
                refs.append({
                    "name": sub.id,
                    "relStart": r_start,
                    "relEnd": r_end,
                    "isCall": id(sub) in call_func_ids,
                })

    decls.append({
        "kind": kind,
        "name": name,
        "startLine": stmt.lineno,
        "endLine": stmt.end_lineno,
        "source": stmt_src,
        "leadingTrivia": leading_trivia,
        "signature": signature,
        "orderRank": stmt_seq * 100,
        "refs": refs,
        "selfSpan": self_span,
    })
    prev_end_line = stmt.end_lineno

print(json.dumps({"imports": imports, "decls": decls}))
`;

function parsePythonSource(source: string): PyParsedFile {
  const out = execFileSync("python", ["-c", PY_AST_SCRIPT], {
    input: source,
    encoding: "utf8",
    windowsHide: true,
  });
  return JSON.parse(out) as PyParsedFile;
}

function collectPyFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    if (entry === "__pycache__" || entry === ".ket" || entry === ".venv") continue;
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      out.push(...collectPyFiles(full));
    } else if (entry.endsWith(".py") && !entry.endsWith("_test.py") && !entry.startsWith("test_")) {
      out.push(full);
    }
  }
  return out.sort();
}

function fileToPyModuleName(sourceDir: string, filePath: string): ModuleName {
  const rel = relative(sourceDir, filePath).split(sep).join("/");
  return rel.replace(/\.py$/, "").replace(/\//g, "__");
}

function applySpansEscapingTokens(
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

export function isPythonNode(node: SemanticNode): boolean {
  return node.language === "py";
}

/**
 * Real Python 3.14 AST Frontend:
 * Ingests a multi-file Python repository directly into the EXACT SAME language-agnostic
 * `SemanticGraph` used by TypeScript, Lean 4 proofs, Patch Algebra, Superpositions, & CNSA 2.0!
 */
export function ingestPythonRepo(sourceDir: string): {
  graph: SemanticGraph;
  report: PythonIngestReport;
} {
  const files = collectPyFiles(sourceDir);
  if (files.length === 0) {
    throw new Error(`No Python source files found in ${sourceDir}`);
  }

  const parsedByMod = new Map<ModuleName, PyParsedFile>();
  const symbolLookup = new Map<string, NodeID>(); // `${mod}::${name}` -> NodeID
  const moduleNames = new Set<ModuleName>();

  for (const filePath of files) {
    const mod = fileToPyModuleName(sourceDir, filePath);
    moduleNames.add(mod);
    const parsed = parsePythonSource(readFileSync(filePath, "utf8"));
    parsedByMod.set(mod, parsed);

    for (const d of parsed.decls) {
      if (d.kind === "statement") continue;
      const prefix = d.kind === "class" ? "cls" : d.kind === "const" ? "const" : "fn";
      const nodeId: NodeID = `py_${prefix}_${mod}_${d.name}`;
      symbolLookup.set(`${mod}::${d.name}`, nodeId);
    }
  }

  const nodes: SemanticNode[] = [];
  let totalEdges = 0;
  let totalExtImports = 0;

  for (const [mod, parsed] of parsedByMod) {
    // Map local imported alias -> target NodeID (if internal) OR ExternalImport (if stdlib/3rd-party)
    const localImportTargets = new Map<string, NodeID>();
    const externalImportsByAlias = new Map<string, ExternalImport>();

    for (const imp of parsed.imports) {
      if (imp.kind === "from") {
        const cleanMod = imp.module.replace(/^\.+/, "").replace(/\./g, "__");
        const isInternal = moduleNames.has(cleanMod);
        for (const item of imp.names) {
          const alias = item.asname ?? item.name;
          if (isInternal) {
            const targetId = symbolLookup.get(`${cleanMod}::${item.name}`);
            if (targetId) localImportTargets.set(alias, targetId);
          } else {
            externalImportsByAlias.set(alias, {
              specifier: imp.module,
              clause: item.asname ? `${item.name} as ${item.asname}` : item.name,
            });
          }
        }
      } else {
        for (const item of imp.names) {
          const alias = item.asname ?? item.name.split(".")[0]!;
          externalImportsByAlias.set(alias, {
            specifier: item.name,
            clause: item.asname ? `import ${item.name} as ${item.asname}` : `import ${item.name}`,
          });
        }
      }
    }

    for (const d of parsed.decls) {
      const prefix =
        d.kind === "statement"
          ? "stmt"
          : d.kind === "class"
            ? "cls"
            : d.kind === "const"
              ? "const"
              : "fn";
      const nodeId: NodeID = `py_${prefix}_${mod}_${d.name}`;

      const replacements: { start: number; end: number; text: string }[] = [];
      if (d.selfSpan) {
        replacements.push({
          start: d.selfSpan.relStart,
          end: d.selfSpan.relEnd,
          text: "@{self}",
        });
      }

      const edgesMap = new Map<string, Edge>();
      const usedExt = new Map<string, ExternalImport>();

      for (const ref of d.refs) {
        const targetId =
          localImportTargets.get(ref.name) ?? symbolLookup.get(`${mod}::${ref.name}`);
        if (targetId && targetId !== nodeId) {
          const edgeKind: Edge["kind"] = ref.isCall ? "calls" : "reads";
          replacements.push({
            start: ref.relStart,
            end: ref.relEnd,
            text: `@{${targetId}}`,
          });
          edgesMap.set(`${targetId}:${edgeKind}`, { to: targetId, kind: edgeKind });
        } else {
          const ext = externalImportsByAlias.get(ref.name);
          if (ext) {
            usedExt.set(`${ext.specifier}::${ext.clause}`, ext);
          }
        }
      }

      const templateBody = applySpansEscapingTokens(d.source, replacements);
      const edges = [...edgesMap.values()];
      const externalImports = [...usedExt.values()];
      totalEdges += edges.length;
      totalExtImports += externalImports.length;

      nodes.push({
        id: nodeId,
        module: mod,
        kind: d.kind,
        name: d.name,
        language: "py",
        orderRank: d.orderRank,
        leadingTrivia: d.leadingTrivia || undefined,
        exported: d.kind !== "statement" && !d.name.startsWith("_"),
        contract: {
          signature: d.signature,
          behaviorTags: [],
        },
        body: templateBody,
        edges,
        externalImports: externalImports.length > 0 ? externalImports : undefined,
      });
    }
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
      modules: [...moduleNames].sort(),
    },
  };
}

/**
 * Bind plain Python source code (zero @{nodeId}, zero manual imports!) into algebraic GraphOps
 * via Python 3.14's real `ast` module.
 */
export function bindPythonEdit(
  graph: SemanticGraph,
  input: {
    module: ModuleName;
    code: string;
    targetNodeId?: NodeID;
  },
): {
  ops: GraphOp[];
  assumes: Assumption[];
  boundSymbols: { identifier: string; resolvedNodeId: NodeID; resolvedModule: ModuleName; edgeKind: Edge["kind"] }[];
} {
  const parsed = parsePythonSource(input.code);
  const symbolByName = new Map<string, SemanticNode>();
  for (const n of graph.nodes.values()) {
    if (!isPythonNode(n)) continue;
    // Prefer same-module symbol if name exists in multiple modules
    if (!symbolByName.has(n.name) || n.module === input.module) {
      symbolByName.set(n.name, n);
    }
  }

  const ops: GraphOp[] = [];
  const assumesMap = new Map<NodeID, Assumption>();
  const boundSymbols: { identifier: string; resolvedNodeId: NodeID; resolvedModule: ModuleName; edgeKind: Edge["kind"] }[] = [];

  for (const d of parsed.decls) {
    let nodeId: NodeID;
    let isNew = false;

    if (input.targetNodeId && parsed.decls.length === 1) {
      nodeId = input.targetNodeId;
    } else {
      const existing = [...graph.nodes.values()].find(
        (n) => isPythonNode(n) && n.module === input.module && n.name === d.name,
      );
      if (existing) {
        nodeId = existing.id;
      } else {
        const prefix = d.kind === "class" ? "cls" : d.kind === "const" ? "const" : "fn";
        const digest = createHash("sha384")
          .update(`py::${input.module}::${d.name}`)
          .digest("hex")
          .slice(0, 8);
        nodeId = `py_${prefix}_${digest}`;
        isNew = true;
      }
    }

    const replacements: { start: number; end: number; text: string }[] = [];
    if (d.selfSpan) {
      replacements.push({
        start: d.selfSpan.relStart,
        end: d.selfSpan.relEnd,
        text: "@{self}",
      });
    }

    const edgesMap = new Map<string, Edge>();
    for (const ref of d.refs) {
      const target = symbolByName.get(ref.name);
      if (target && target.id !== nodeId) {
        const edgeKind: Edge["kind"] = ref.isCall ? "calls" : "reads";
        replacements.push({
          start: ref.relStart,
          end: ref.relEnd,
          text: `@{${target.id}}`,
        });
        edgesMap.set(`${target.id}:${edgeKind}`, { to: target.id, kind: edgeKind });
        assumesMap.set(target.id, graph.assumeContract(target.id));
        boundSymbols.push({
          identifier: ref.name,
          resolvedNodeId: target.id,
          resolvedModule: target.module,
          edgeKind,
        });
      }
    }

    const templateBody = applySpansEscapingTokens(d.source, replacements);
    const edges = [...edgesMap.values()];
    const existing = graph.getNode(nodeId);

    if (isNew || !existing) {
      ops.push({
        kind: "AddNode",
        node: {
          id: nodeId,
          module: input.module,
          kind: d.kind as NodeKind,
          name: d.name,
          language: "py",
          leadingTrivia: d.leadingTrivia || undefined,
          exported: !d.name.startsWith("_"),
          contract: { signature: d.signature, behaviorTags: [] },
          body: templateBody,
          edges,
        },
      });
    } else {
      if (existing.name !== d.name) {
        ops.push({ kind: "RenameSymbol", nodeId, newName: d.name });
      }
      if (existing.contract.signature.trim() !== d.signature.trim()) {
        ops.push({
          kind: "ChangeContract",
          nodeId,
          newContract: {
            signature: d.signature,
            behaviorTags: [...existing.contract.behaviorTags],
          },
          newBody: templateBody,
          newEdges: edges,
        });
      } else {
        ops.push({
          kind: "MutateBody",
          nodeId,
          newBody: templateBody,
          newEdges: edges,
        });
      }
    }
  }

  return { ops, assumes: [...assumesMap.values()], boundSymbols };
}

/**
 * Project Python SemanticGraph nodes back to clean `.py` files with auto-derived
 * `from <mod> import <symbol>` statements, preserved `orderRank`, and `leadingTrivia`.
 */
export function projectPythonGraph(graph: SemanticGraph): ProjectedModule[] {
  const projected: ProjectedModule[] = [];
  for (const moduleName of graph.getModules()) {
    const pyNodes = graph
      .getNodesByModule(moduleName)
      .filter(isPythonNode)
      .sort((a, b) => {
        const ra = a.orderRank ?? Number.MAX_SAFE_INTEGER;
        const rb = b.orderRank ?? Number.MAX_SAFE_INTEGER;
        if (ra !== rb) return ra - rb;
        return a.id.localeCompare(b.id);
      });
    if (pyNodes.length === 0) continue;

    const internalImportsByMod = new Map<ModuleName, Set<string>>();
    const externalImportLines = new Set<string>();

    for (const node of pyNodes) {
      for (const ei of node.externalImports ?? []) {
        if (ei.clause.startsWith("import ")) {
          externalImportLines.add(ei.clause);
        } else {
          externalImportLines.add(`from ${ei.specifier} import ${ei.clause}`);
        }
      }

      const depIds = new Set<NodeID>([
        ...node.edges
          .filter((e) => e.kind === "calls" || e.kind === "reads" || e.kind === "uses_type")
          .map((e) => e.to),
        ...extractTemplateRefs(node.body),
      ]);
      for (const depId of depIds) {
        const target = graph.getNode(depId);
        if (!target || !isPythonNode(target) || target.module === moduleName) continue;
        let set = internalImportsByMod.get(target.module);
        if (!set) {
          set = new Set();
          internalImportsByMod.set(target.module, set);
        }
        set.add(target.name);
      }
    }

    const generatedImports: string[] = [...externalImportLines].sort();
    for (const depMod of [...internalImportsByMod.keys()].sort()) {
      const names = [...internalImportsByMod.get(depMod)!].sort();
      const dottedMod = depMod.replace(/__/g, ".");
      generatedImports.push(`from ${dottedMod} import ${names.join(", ")}`);
    }

    const bodyBlocks = pyNodes.map((node) => {
      const rendered = resolveTemplate(node.body, graph, node).trimEnd();
      return node.leadingTrivia?.trim()
        ? `${node.leadingTrivia.trimEnd()}\n${rendered}`
        : rendered;
    });

    const sections = [`# Projected from AgentForge SemanticGraph (module: ${moduleName})`];
    if (generatedImports.length > 0) sections.push(generatedImports.join("\n"));
    sections.push(bodyBlocks.join("\n\n\n"));

    projected.push({
      moduleName,
      fileName: `${moduleName.replace(/__/g, "/")}.py`,
      generatedImports,
      code: `${sections.join("\n\n")}\n`,
    });
  }
  return projected;
}

export function exportPythonGraphToDir(graph: SemanticGraph, outDir: string): string[] {
  mkdirSync(outDir, { recursive: true });
  const projected = projectPythonGraph(graph);
  const written: string[] = [];
  for (const mod of projected) {
    const dest = join(outDir, mod.fileName);
    mkdirSync(dirname(dest), { recursive: true });
    writeFileSync(dest, mod.code, "utf8");
    written.push(dest);
  }
  return written;
}

/**
 * Verify a Python SemanticGraph Lens using real Python 3.14 (`py_compile` + witness execution).
 */
export async function verifyPythonLens(
  graph: SemanticGraph,
  witnesses: Witness[],
): Promise<VerificationResult> {
  const t0 = performance.now();
  const tempDir = mkdtempSync(join(tmpdir(), "agentforge-py-lens-"));
  try {
    const tProj0 = performance.now();
    const files = exportPythonGraphToDir(graph, tempDir);
    const projectionMs = performance.now() - tProj0;

    // 1. Real Python 3.14 bytecode syntax compilation across all projected `.py` modules
    const tCheck0 = performance.now();
    const typeErrors: string[] = [];
    for (const f of files) {
      try {
        execFileSync("python", ["-m", "py_compile", f], {
          cwd: tempDir,
          encoding: "utf8",
          stdio: ["ignore", "pipe", "pipe"],
          windowsHide: true,
        });
      } catch (err) {
        const e = err as { stderr?: string; message?: string };
        typeErrors.push((e.stderr ?? e.message ?? String(err)).trim());
      }
    }
    const typecheckMs = performance.now() - tCheck0;
    if (typeErrors.length > 0) {
      return {
        ok: false,
        typeErrors,
        witnessResults: [],
        timingsMs: {
          projection: Math.round(projectionMs * 100) / 100,
          typecheck: Math.round(typecheckMs * 100) / 100,
          witnesses: 0,
          total: Math.round((performance.now() - t0) * 100) / 100,
        },
      };
    }

    // 2. Execute each Python witness in tempDir with auto-derived module imports
    const tWit0 = performance.now();
    const witnessResults: VerificationResult["witnessResults"] = [];
    for (const w of witnesses) {
      const refIds = new Set<NodeID>([
        ...(Array.isArray(w.targetNodes) ? w.targetNodes : []),
        ...extractTemplateRefs(w.code),
      ]);
      const imports: string[] = [];
      const byMod = new Map<ModuleName, Set<string>>();
      for (const id of refIds) {
        const target = graph.getNode(id);
        if (!target || !isPythonNode(target)) continue;
        let set = byMod.get(target.module);
        if (!set) {
          set = new Set();
          byMod.set(target.module, set);
        }
        set.add(target.name);
      }
      for (const [m, names] of byMod) {
        imports.push(`from ${m.replace(/__/g, ".")} import ${[...names].sort().join(", ")}`);
      }
      const script = `${imports.join("\n")}\n\n${resolveTemplate(w.code, graph)}\n`;
      const witPath = join(tempDir, `__wit_${w.id.replace(/[^a-zA-Z0-9_]/g, "_")}.py`);
      writeFileSync(witPath, script, "utf8");
      try {
        execFileSync("python", [witPath], {
          cwd: tempDir,
          encoding: "utf8",
          stdio: ["ignore", "pipe", "pipe"],
          timeout: 5000,
          windowsHide: true,
        });
        witnessResults.push({ witnessId: w.id, description: w.description, passed: true });
      } catch (err) {
        const e = err as { stderr?: string; message?: string };
        witnessResults.push({
          witnessId: w.id,
          description: w.description,
          passed: false,
          error: (e.stderr ?? e.message ?? String(err)).trim(),
        });
      }
    }
    const witnessesMs = performance.now() - tWit0;

    return {
      ok: witnessResults.every((r) => r.passed),
      typeErrors: [],
      witnessResults,
      timingsMs: {
        projection: Math.round(projectionMs * 100) / 100,
        typecheck: Math.round(typecheckMs * 100) / 100,
        witnesses: Math.round(witnessesMs * 100) / 100,
        total: Math.round((performance.now() - t0) * 100) / 100,
      },
    };
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}
