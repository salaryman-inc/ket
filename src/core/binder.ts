import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import ts from "typescript";
import { SemanticGraph } from "./graph.ts";
import { extractTemplateRefs, isTypeScriptNode, projectGraph } from "./projector.ts";
import type {
  Assumption,
  Edge,
  GraphOp,
  ModuleName,
  NodeID,
  NodeKind,
  SemanticNode,
  Witness,
} from "./types.ts";

export interface BindEditInput {
  module: ModuleName;
  /** 100% normal TypeScript code—zero @{nodeId} tokens and zero imports required! */
  code: string;
  /** If editing an existing node, specify its NodeID for exact identity preservation (even across renames). */
  targetNodeId?: NodeID;
  /** Optional explicit behavior tags to preserve/set on the contract. */
  behaviorTags?: string[];
}

export interface BoundSymbolTrace {
  identifier: string;
  resolvedNodeId: NodeID;
  resolvedModule: ModuleName;
  edgeKind: Edge["kind"];
  occurrences: number;
  renamedFrom?: string[];
}

export interface BindWitnessInput {
  id: string;
  description?: string;
  /** Plain TypeScript witness body (no @{nodeId} needed!) — legacy @{nodeId} still supported. */
  code: string;
  targetNodes?: NodeID[];
}

export interface BindWitnessResult {
  witness: Witness;
  boundSymbols: BoundSymbolTrace[];
  typeErrors: string[];
}

function mintOpaqueNodeId(
  graph: SemanticGraph,
  kind: NodeKind,
  moduleName: ModuleName,
  name: string,
  extraUsed: Set<NodeID>,
): NodeID {
  const prefix =
    kind === "type" ? "ty" : kind === "const" ? "const" : kind === "class" ? "cls" : "fn";
  let salt = 0;
  while (true) {
    const input = salt === 0 ? `${moduleName}::${name}` : `${moduleName}::${name}::${salt}`;
    const digest = createHash("sha384").update(input).digest("hex").slice(0, 8);
    const candidate = `${prefix}_${digest}`;
    if (!graph.nodes.has(candidate) && !extraUsed.has(candidate)) {
      extraUsed.add(candidate);
      return candidate;
    }
    salt += 1;
  }
}

function deduplicateBoundSymbols(raw: BoundSymbolTrace[]): BoundSymbolTrace[] {
  const byKey = new Map<string, BoundSymbolTrace>();
  for (const item of raw) {
    const key = `${item.identifier}::${item.resolvedNodeId}::${item.edgeKind}`;
    const existing = byKey.get(key);
    if (existing) {
      existing.occurrences += item.occurrences;
    } else {
      byKey.set(key, { ...item });
    }
  }
  return [...byKey.values()];
}

export interface BindEditResult {
  ops: GraphOp[];
  assumes: Assumption[];
  boundSymbols: BoundSymbolTrace[];
  liftedTemplates: { nodeId: NodeID; name: string; templateBody: string }[];
}

const BINDER_COMPILER_OPTIONS: ts.CompilerOptions = {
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

const cachedLibFiles = new Map<string, ts.SourceFile>();

function createBinderHost(rootDir: string): ts.CompilerHost {
  const baseHost = ts.createCompilerHost(BINDER_COMPILER_OPTIONS);
  const orig = baseHost.getSourceFile.bind(baseHost);
  baseHost.getCurrentDirectory = () => rootDir;
  baseHost.getSourceFile = (f, lv, onErr, createNew) => {
    const norm = f.replace(/\\/g, "/");
    if (
      norm.includes("/node_modules/typescript/lib/") ||
      norm.includes("/node_modules/@types/")
    ) {
      const hit = cachedLibFiles.get(norm);
      if (hit) return hit;
      const sf = orig(f, lv, onErr, createNew);
      if (sf) cachedLibFiles.set(norm, sf);
      return sf;
    }
    return orig(f, lv, onErr, createNew);
  };
  return baseHost;
}

/**
 * Gap #1 Prototype: Transparent Lens Binder.
 *
 * Lets agents write 100% normal TypeScript without @{nodeId} syntax or manual imports.
 * Uses the real TypeScript compiler (`ts.TypeChecker`) to resolve every identifier back
 * to its stable Graph NodeID, lift renames/extractions cleanly, derive typed Edges,
 * and populate compiler-derived contract Assumptions automatically.
 */
export function bindTypeScriptEdit(
  graph: SemanticGraph,
  input: BindEditInput,
): BindEditResult {
  const tempDir = mkdtempSync(join(tmpdir(), "agentforge-binder-"));

  try {
    // 1. Project existing graph modules as ambient context
    const projected = projectGraph(graph);
    const rootFiles: string[] = [];

    // Map (fileName, symbolName) -> NodeID so TypeChecker declarations map straight back to NodeIDs
    const declLookup = new Map<string, NodeID>();
    const modFileNameMap = new Map<ModuleName, string>();
    for (const mod of projected) {
      modFileNameMap.set(mod.moduleName, mod.fileName);
    }
    for (const node of graph.nodes.values()) {
      if (!isTypeScriptNode(node)) continue;
      const fname = modFileNameMap.get(node.module) ?? `${node.module}.ts`;
      declLookup.set(`${fname}::${node.name}`, node.id);
    }

    for (const mod of projected) {
      const fullPath = join(tempDir, mod.fileName);
      writeFileSync(fullPath, mod.code, "utf8");
      rootFiles.push(fullPath);
    }

    // 2. Strip any user-written imports and inject automatic ambient imports of all graph nodes
    //    (excluding the targetNodeId being edited so it doesn't collide with its own new declaration)
    const strippedCode = input.code
      .split("\n")
      .filter((line) => !line.trimStart().startsWith("import "))
      .join("\n")
      .trim();

    // Parse declared names in the submitted snippet so we don't import symbols the user is declaring/replacing
    const tempScanSf = ts.createSourceFile(
      "__scan.ts",
      strippedCode,
      ts.ScriptTarget.ES2023,
      true,
    );
    const localDeclaredNames = new Set<string>();
    for (const stmt of tempScanSf.statements) {
      const name = getDeclarationName(stmt);
      if (name) localDeclaredNames.add(name);
    }

    const importLines: string[] = [];
    const byModValues = new Map<ModuleName, string[]>();
    const byModTypes = new Map<ModuleName, string[]>();

    for (const node of graph.nodes.values()) {
      if (!isTypeScriptNode(node) || !node.exported) continue;
      if (node.id === input.targetNodeId) continue;
      if (localDeclaredNames.has(node.name)) continue;

      const targetMap = node.kind === "type" ? byModTypes : byModValues;
      const arr = targetMap.get(node.module) ?? [];
      arr.push(node.name);
      targetMap.set(node.module, arr);
    }

    for (const mod of new Set([...byModValues.keys(), ...byModTypes.keys()])) {
      const tNames = [...new Set(byModTypes.get(mod) ?? [])].sort();
      const vNames = [...new Set(byModValues.get(mod) ?? [])].sort();
      const modFile = modFileNameMap.get(mod) ?? `${mod}.ts`;
      if (tNames.length > 0) {
        importLines.push(`import type { ${tNames.join(", ")} } from "./${modFile}";`);
      }
      if (vNames.length > 0) {
        importLines.push(`import { ${vNames.join(", ")} } from "./${modFile}";`);
      }
    }

    const existingModIsTsx = [...graph.nodes.values()].some(
      (n) => n.module === input.module && n.filePath?.endsWith(".tsx"),
    );
    const editFileName = existingModIsTsx || /<[A-Za-z][A-Za-z0-9]*[\s/>]/.test(strippedCode)
      ? "__lens_edit__.tsx"
      : "__lens_edit__.ts";
    const header = importLines.length > 0 ? `${importLines.join("\n")}\n\n` : "";
    const fullEditSource = `${header}${strippedCode}\n`;
    const editPath = join(tempDir, editFileName);
    writeFileSync(editPath, fullEditSource, "utf8");
    rootFiles.push(editPath);

    // 3. Run real TypeScript TypeChecker over projected graph + edit file
    const host = createBinderHost(tempDir);
    const program = ts.createProgram(rootFiles, BINDER_COMPILER_OPTIONS, host);
    const checker = program.getTypeChecker();
    const editSf = program.getSourceFile(editPath);
    if (!editSf) {
      throw new Error("Binder failed to load edit SourceFile");
    }

    // Collect top-level declarations inside the edit file (skipping our synthetic imports)
    const declStatements = editSf.statements.filter(
      (s) => !ts.isImportDeclaration(s),
    );

    // Assign opaque stable NodeIDs to each top-level declaration in the snippet
    const localDeclIds = new Map<string, NodeID>();
    const mintedIds = new Set<NodeID>();
    const declMeta: {
      stmt: ts.Statement;
      name: string;
      kind: NodeKind;
      exported: boolean;
      nodeId: NodeID;
      isNew: boolean;
    }[] = [];

    for (const stmt of declStatements) {
      const name = getDeclarationName(stmt);
      if (!name) continue;
      const kind = getDeclarationKind(stmt);
      const exported = hasExportModifier(stmt);

      let nodeId: NodeID;
      let isNew = false;

      if (input.targetNodeId && declStatements.length === 1) {
        // Single node-scoped edit: exact identity preserved even if renamed!
        nodeId = input.targetNodeId;
      } else if (
        input.targetNodeId &&
        graph.getNode(input.targetNodeId)?.name === name
      ) {
        nodeId = input.targetNodeId;
      } else {
        const existingInMod = [...graph.nodes.values()].find(
          (n) => n.module === input.module && n.name === name,
        );
        if (existingInMod) {
          nodeId = existingInMod.id;
        } else {
          nodeId = mintOpaqueNodeId(graph, kind, input.module, name, mintedIds);
          isNew = true;
        }
      }

      localDeclIds.set(name, nodeId);
      declMeta.push({ stmt, name, kind, exported, nodeId, isNew });
    }

    const ops: GraphOp[] = [];
    const boundSymbols: BoundSymbolTrace[] = [];
    const liftedTemplates: BindEditResult["liftedTemplates"] = [];
    const assumedNodeIds = new Set<NodeID>();

    // 4. For each declaration, walk identifiers, resolve via TypeChecker, and rewrite into @{nodeId}
    for (const meta of declMeta) {
      const stmtStart = meta.stmt.getStart(editSf);
      const stmtText = meta.stmt.getText(editSf);
      const replacements: { start: number; end: number; text: string }[] = [];
      const edgesMap = new Map<string, Edge>();

      const addEdge = (to: NodeID, kind: Edge["kind"]) => {
        if (to === meta.nodeId) return;
        edgesMap.set(`${to}:${kind}`, { to, kind });
      };

      const visit = (node: ts.Node) => {
        if (ts.isIdentifier(node)) {
          const parent = node.parent;
          const relStart = node.getStart(editSf) - stmtStart;
          const relEnd = node.getEnd() - stmtStart;

          // Own declaration name -> @{self}
          if (isOwnDeclarationName(node, meta.stmt)) {
            replacements.push({ start: relStart, end: relEnd, text: "@{self}" });
            return;
          }

          // Skip property access RHS (obj.prop), object literal keys ({ prop: 1 }), parameter names, var decl names
          if (
            (ts.isPropertyAccessExpression(parent) && parent.name === node) ||
            (ts.isPropertyAssignment(parent) && parent.name === node) ||
            (ts.isPropertySignature(parent) && parent.name === node) ||
            (ts.isParameter(parent) && parent.name === node) ||
            (ts.isVariableDeclaration(parent) && parent.name === node)
          ) {
            return;
          }

          // Ask real TypeChecker what symbol this identifier resolves to!
          let sym = checker.getSymbolAtLocation(node);
          if (sym && (sym.flags & ts.SymbolFlags.Alias) !== 0) {
            sym = checker.getAliasedSymbol(sym);
          }

          if (sym) {
            const resolved = resolveSymbolToNodeId(
              sym,
              declLookup,
              localDeclIds,
              editFileName,
            );
            if (resolved) {
              const targetNode = graph.getNode(resolved);
              const edgeKind = inferEdgeKind(node, targetNode?.kind);
              replacements.push({
                start: relStart,
                end: relEnd,
                text: `@{${resolved}}`,
              });
              addEdge(resolved, edgeKind);
              if (targetNode) {
                assumedNodeIds.add(resolved);
                boundSymbols.push({
                  identifier: node.text,
                  resolvedNodeId: resolved,
                  resolvedModule: targetNode.module,
                  edgeKind,
                  occurrences: 1,
                  renamedFrom: targetNode.previousNames?.length
                    ? [...targetNode.previousNames]
                    : undefined,
                });
              }
            }
          }
        }
        ts.forEachChild(node, visit);
      };

      visit(meta.stmt);

      // Apply replacements right-to-left to preserve offsets cleanly
      replacements.sort((a, b) => b.start - a.start);
      let templateBody = stmtText;
      for (const r of replacements) {
        templateBody =
          templateBody.slice(0, r.start) + r.text + templateBody.slice(r.end);
      }

      const edges = [...edgesMap.values()];
      const signature = extractSignatureFromTemplate(templateBody, meta.kind);
      liftedTemplates.push({
        nodeId: meta.nodeId,
        name: meta.name,
        templateBody,
      });

      const existing = graph.getNode(meta.nodeId);
      if (meta.isNew || !existing) {
        const newNode: SemanticNode = {
          id: meta.nodeId,
          module: input.module,
          kind: meta.kind,
          name: meta.name,
          exported: meta.exported,
          contract: {
            signature,
            behaviorTags: input.behaviorTags ?? [],
          },
          body: templateBody,
          edges,
        };
        ops.push({ kind: "AddNode", node: newNode });
      } else {
        // Detect automatic RenameSymbol inside a normal TypeScript edit!
        if (existing.name !== meta.name) {
          ops.push({
            kind: "RenameSymbol",
            nodeId: meta.nodeId,
            newName: meta.name,
          });
        }
        const sigChanged =
          existing.contract.signature.trim() !== signature.trim();
        const tagsChanged =
          input.behaviorTags !== undefined &&
          JSON.stringify([...input.behaviorTags].sort()) !==
            JSON.stringify([...existing.contract.behaviorTags].sort());

        if (sigChanged || tagsChanged) {
          ops.push({
            kind: "ChangeContract",
            nodeId: meta.nodeId,
            newContract: {
              signature,
              behaviorTags: input.behaviorTags ?? [...existing.contract.behaviorTags],
            },
            newBody: templateBody,
            newEdges: edges,
          });
        } else {
          ops.push({
            kind: "MutateBody",
            nodeId: meta.nodeId,
            newBody: templateBody,
            newEdges: edges,
          });
        }
      }
    }

    const assumes: Assumption[] = [...assumedNodeIds]
      .sort()
      .map((id) => graph.assumeContract(id));

    return {
      ops,
      assumes,
      boundSymbols: deduplicateBoundSymbols(boundSymbols),
      liftedTemplates,
    };
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}

/**
 * Bind a plain TypeScript witness (zero @{nodeId} tokens required!) against a candidate
 * SemanticGraph using the real TypeScript compiler (`ts.TypeChecker`), returning the
 * bound Witness (with resolved @{nodeId} refs + targetNodes) AND immediate strict tsc errors!
 */
export function bindTypeScriptWitness(
  graph: SemanticGraph,
  input: BindWitnessInput,
): BindWitnessResult {
  const hasTemplateTokens = /(?<!@)@\{[a-zA-Z0-9_]+\}/.test(input.code);
  const tempDir = mkdtempSync(join(tmpdir(), "agentforge-wbinder-"));

  try {
    const projected = projectGraph(graph);
    const rootFiles: string[] = [];
    const declLookup = new Map<string, NodeID>();
    for (const node of graph.nodes.values()) {
      if (!isTypeScriptNode(node)) continue;
      declLookup.set(`${node.module}.ts::${node.name}`, node.id);
    }

    for (const mod of projected) {
      const fullPath = join(tempDir, mod.fileName);
      writeFileSync(fullPath, mod.code, "utf8");
      rootFiles.push(fullPath);
    }

    // If legacy @{nodeId} syntax was used, resolve to plain TS for typechecking while preserving template
    let plainWitnessBody = input.code;
    if (hasTemplateTokens) {
      plainWitnessBody = input.code.replace(/(?<!@)@\{([a-zA-Z0-9_]+)\}/g, (_m, id: string) => {
        const target = graph.getNode(id);
        return target ? target.name : id;
      });
    }

    const importLines: string[] = [];
    const byModValues = new Map<ModuleName, string[]>();
    const byModTypes = new Map<ModuleName, string[]>();
    for (const node of graph.nodes.values()) {
      if (!isTypeScriptNode(node) || !node.exported) continue;
      const targetMap = node.kind === "type" ? byModTypes : byModValues;
      const arr = targetMap.get(node.module) ?? [];
      arr.push(node.name);
      targetMap.set(node.module, arr);
    }
    for (const mod of new Set([...byModValues.keys(), ...byModTypes.keys()])) {
      const tNames = [...new Set(byModTypes.get(mod) ?? [])].sort();
      const vNames = [...new Set(byModValues.get(mod) ?? [])].sort();
      if (tNames.length > 0) {
        importLines.push(`import type { ${tNames.join(", ")} } from "./${mod}.ts";`);
      }
      if (vNames.length > 0) {
        importLines.push(`import { ${vNames.join(", ")} } from "./${mod}.ts";`);
      }
    }

    const witnessFileName = "__ket_witness_bind__.ts";
    const prefix = `${importLines.join("\n")}\n\nexport async function __ket_witness__(): Promise<void> {\n`;
    const suffix = `\n}\n`;
    const fullSource = `${prefix}${plainWitnessBody}${suffix}`;
    const witnessPath = join(tempDir, witnessFileName);
    writeFileSync(witnessPath, fullSource, "utf8");
    rootFiles.push(witnessPath);

    const host = createBinderHost(tempDir);
    const program = ts.createProgram(rootFiles, BINDER_COMPILER_OPTIONS, host);
    const checker = program.getTypeChecker();
    const witnessSf = program.getSourceFile(witnessPath);
    if (!witnessSf) {
      throw new Error("Witness binder failed to load SourceFile");
    }

    const diagnostics = ts
      .getPreEmitDiagnostics(program, witnessSf)
      .filter((d) => d.category === ts.DiagnosticCategory.Error);
    const typeErrors = diagnostics.map((d) => {
      const msg = ts.flattenDiagnosticMessageText(d.messageText, "\n");
      return `witness ${input.id}: TS${d.code}: ${msg}`;
    });

    const boundSymbols: BoundSymbolTrace[] = [];
    const targetNodeSet = new Set<NodeID>(input.targetNodes ?? []);

    if (hasTemplateTokens) {
      for (const refId of extractTemplateRefs(input.code)) {
        targetNodeSet.add(refId);
      }
      return {
        witness: {
          id: input.id,
          description: input.description ?? input.id,
          code: input.code,
          targetNodes: [...targetNodeSet],
        },
        boundSymbols,
        typeErrors,
      };
    }

    // Rewrite plain TypeScript identifiers inside the witness body into @{nodeId}
    const fnDecl = witnessSf.statements.find(ts.isFunctionDeclaration);
    const replacements: { start: number; end: number; text: string }[] = [];
    const bodyOffset = prefix.length;

    const visit = (node: ts.Node) => {
      if (ts.isIdentifier(node)) {
        const parent = node.parent;
        if (
          (ts.isPropertyAccessExpression(parent) && parent.name === node) ||
          (ts.isPropertyAssignment(parent) && parent.name === node) ||
          (ts.isPropertySignature(parent) && parent.name === node) ||
          (ts.isParameter(parent) && parent.name === node) ||
          (ts.isVariableDeclaration(parent) && parent.name === node) ||
          (ts.isFunctionDeclaration(parent) && parent.name === node)
        ) {
          return;
        }
        let sym = checker.getSymbolAtLocation(node);
        if (sym && (sym.flags & ts.SymbolFlags.Alias) !== 0) {
          sym = checker.getAliasedSymbol(sym);
        }
        if (sym) {
          const resolved = resolveSymbolToNodeId(
            sym,
            declLookup,
            new Map(),
            witnessFileName,
          );
          if (resolved) {
            const targetNode = graph.getNode(resolved);
            const relStart = node.getStart(witnessSf) - bodyOffset;
            const relEnd = node.getEnd() - bodyOffset;
            if (relStart >= 0 && relEnd <= plainWitnessBody.length) {
              const edgeKind = inferEdgeKind(node, targetNode?.kind);
              replacements.push({
                start: relStart,
                end: relEnd,
                text: `@{${resolved}}`,
              });
              targetNodeSet.add(resolved);
              if (targetNode) {
                boundSymbols.push({
                  identifier: node.text,
                  resolvedNodeId: resolved,
                  resolvedModule: targetNode.module,
                  edgeKind,
                  occurrences: 1,
                  renamedFrom: targetNode.previousNames?.length
                    ? [...targetNode.previousNames]
                    : undefined,
                });
              }
            }
          }
        }
      }
      ts.forEachChild(node, visit);
    };

    if (fnDecl?.body) {
      visit(fnDecl.body);
    }

    replacements.sort((a, b) => b.start - a.start);
    let templateCode = plainWitnessBody;
    for (const r of replacements) {
      templateCode =
        templateCode.slice(0, r.start) + r.text + templateCode.slice(r.end);
    }

    return {
      witness: {
        id: input.id,
        description: input.description ?? input.id,
        code: templateCode,
        targetNodes: [...targetNodeSet],
      },
      boundSymbols: deduplicateBoundSymbols(boundSymbols),
      typeErrors,
    };
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}

function getDeclarationName(stmt: ts.Statement): string | undefined {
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
    if (first && ts.isIdentifier(first.name)) {
      return first.name.text;
    }
  }
  return undefined;
}

function getDeclarationKind(stmt: ts.Statement): NodeKind {
  if (ts.isFunctionDeclaration(stmt)) return "function";
  if (ts.isInterfaceDeclaration(stmt) || ts.isTypeAliasDeclaration(stmt)) return "type";
  if (ts.isClassDeclaration(stmt)) return "class";
  if (ts.isVariableStatement(stmt)) return "const";
  return "statement";
}

function hasExportModifier(stmt: ts.Statement): boolean {
  if (!ts.canHaveModifiers(stmt)) return false;
  const mods = ts.getModifiers(stmt);
  return Boolean(mods?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword));
}

function isOwnDeclarationName(ident: ts.Identifier, stmt: ts.Statement): boolean {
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

function resolveSymbolToNodeId(
  sym: ts.Symbol,
  declLookup: Map<string, NodeID>,
  localDeclIds: Map<string, NodeID>,
  editFileName: string,
): NodeID | undefined {
  const decls = sym.getDeclarations() ?? [];
  for (const decl of decls) {
    const sf = decl.getSourceFile();
    const baseName = sf.fileName.split(/[\\/]/).pop() ?? sf.fileName;
    if (baseName === editFileName) {
      const localId = localDeclIds.get(sym.getName());
      if (localId) return localId;
    } else {
      const match = declLookup.get(`${baseName}::${sym.getName()}`);
      if (match) return match;
    }
  }
  return undefined;
}

function inferEdgeKind(
  ident: ts.Identifier,
  targetKind?: NodeKind,
): Edge["kind"] {
  if (targetKind === "type" || ts.isTypeReferenceNode(ident.parent)) {
    return "uses_type";
  }
  if (ts.isCallExpression(ident.parent) && ident.parent.expression === ident) {
    return "calls";
  }
  return "reads";
}

function extractSignatureFromTemplate(
  templateBody: string,
  kind: NodeKind,
): string {
  const cleaned = templateBody.replace(/^export\s+/, "").trim();
  if (kind === "function") {
    // Match the function body `{`, skipping `@{...}` template tokens!
    const braceIdx = cleaned.search(/(?<!@)\{/);
    if (braceIdx !== -1) {
      return cleaned.slice(0, braceIdx).replace(/\s+/g, " ").trim();
    }
  }
  return cleaned.split("\n")[0]?.trim() ?? cleaned;
}
