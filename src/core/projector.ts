import { SemanticGraph } from "./graph.ts";
import type {
  ModuleName,
  NodeID,
  ProjectedModule,
  SemanticNode,
  Witness,
} from "./types.ts";

// Match `@{id}` tokens while ignoring escaped literal `@@{...}` in source comments/strings!
const REF_REGEX = /(?<!@)@\{([a-zA-Z0-9_:-]+)\}/g;

export function extractTemplateRefs(code: string): NodeID[] {
  const refs = new Set<NodeID>();
  for (const match of code.matchAll(REF_REGEX)) {
    const token = match[1];
    if (token && token !== "self") {
      refs.add(token);
    }
  }
  return [...refs];
}

export function resolveTemplate(
  code: string,
  graph: SemanticGraph,
  selfNode?: SemanticNode,
): string {
  const resolved = code.replace(REF_REGEX, (_full, token: string) => {
    if (token === "self") {
      if (!selfNode) {
        throw new Error("Used @{self} outside a node body");
      }
      return selfNode.name;
    }
    const target = graph.getNode(token);
    if (!target) {
      throw new Error(`Dangling symbol reference @{${token}} during projection`);
    }
    return target.name;
  });
  // Unescape literal `@@{` back to `@{` byte-for-byte
  return resolved.replace(/@@\{/g, "@{");
}

function orderModuleNodes(nodes: SemanticNode[]): SemanticNode[] {
  const kindRank: Record<SemanticNode["kind"], number> = {
    type: 0,
    const: 1,
    class: 2,
    function: 3,
    statement: 4,
    asset: 11,
    db_table: 5,
    db_column: 6,
    db_migration: 7,
    http_route: 8,
    tauri_command: 8,
    env_var: 9,
    package_dep: 10,
  };

  const byId = new Map(nodes.map((n) => [n.id, n]));
  const inDegree = new Map<NodeID, number>();
  const afterMap = new Map<NodeID, NodeID[]>();

  for (const n of nodes) {
    inDegree.set(n.id, 0);
    afterMap.set(n.id, []);
  }

  const addOrder = (beforeId: NodeID, afterId: NodeID) => {
    if (beforeId === afterId || !byId.has(beforeId) || !byId.has(afterId)) return;
    const list = afterMap.get(beforeId)!;
    if (list.includes(afterId)) return;
    list.push(afterId);
    inDegree.set(afterId, (inDegree.get(afterId) ?? 0) + 1);
  };

  for (const n of nodes) {
    for (const edge of n.edges) {
      if (edge.kind === "ordered_after") {
        addOrder(edge.to, n.id);
      } else if (
        byId.has(edge.to) &&
        (n.kind === "const" || n.kind === "class") &&
        (byId.get(edge.to)!.kind === "const" || byId.get(edge.to)!.kind === "class")
      ) {
        // Prevent JS/TS TDZ errors when a const/class references another const/class in the same module!
        addOrder(edge.to, n.id);
      }
    }
  }

  const compare = (a: SemanticNode, b: SemanticNode): number => {
    const aHasRank = a.orderRank !== undefined;
    const bHasRank = b.orderRank !== undefined;
    if (aHasRank && bHasRank && a.orderRank !== b.orderRank) {
      return a.orderRank! - b.orderRank!;
    }
    if (aHasRank !== bHasRank) {
      return aHasRank ? -1 : 1;
    }
    if (kindRank[a.kind] !== kindRank[b.kind]) {
      return kindRank[a.kind] - kindRank[b.kind];
    }
    return a.id.localeCompare(b.id);
  };

  const ready = nodes.filter((n) => (inDegree.get(n.id) ?? 0) === 0).sort(compare);
  const result: SemanticNode[] = [];

  while (ready.length > 0) {
    const cur = ready.shift()!;
    result.push(cur);
    for (const nextId of afterMap.get(cur.id) ?? []) {
      const deg = (inDegree.get(nextId) ?? 1) - 1;
      inDegree.set(nextId, deg);
      if (deg === 0) {
        ready.push(byId.get(nextId)!);
        ready.sort(compare);
      }
    }
  }

  // Fallback if an ordering cycle exists (e.g. mutual recursion)
  if (result.length < nodes.length) {
    const seen = new Set(result.map((n) => n.id));
    for (const n of nodes.sort(compare)) {
      if (!seen.has(n.id)) result.push(n);
    }
  }

  return result;
}

const TS_CODE_KINDS = new Set<SemanticNode["kind"]>([
  "function",
  "type",
  "const",
  "class",
  "statement",
]);

export function isTypeScriptNode(node: SemanticNode): boolean {
  return TS_CODE_KINDS.has(node.kind) && (node.language ?? "ts") === "ts";
}

export function isAssetNode(node: SemanticNode): boolean {
  return node.kind === "asset";
}

export interface ProjectedAsset {
  nodeId: NodeID;
  filePath: string;
  content: string;
}

export function projectAssetNodes(graph: SemanticGraph): ProjectedAsset[] {
  const out: ProjectedAsset[] = [];
  for (const node of graph.nodes.values()) {
    if (!isAssetNode(node)) continue;
    out.push({
      nodeId: node.id,
      filePath: node.filePath ?? node.name,
      content: node.body,
    });
  }
  return out.sort((a, b) => a.filePath.localeCompare(b.filePath));
}

function moduleExtension(nodes: SemanticNode[]): ".ts" | ".tsx" {
  return nodes.some((n) => n.filePath?.endsWith(".tsx")) ? ".tsx" : ".ts";
}

/**
 * Projects a SemanticGraph into disposable TypeScript/TSX source files.
 * Internal imports are derived purely from graph edges (supporting named, type-only,
 * default exports, and `.tsx` modules); `"use client"` / `"use server"` directives are
 * emitted strictly at line 1 above imports.
 */
export function projectGraph(graph: SemanticGraph): ProjectedModule[] {
  const modules = graph.getModules();
  const projected: ProjectedModule[] = [];

  // Precompute each module's extension (`.ts` vs `.tsx`) so cross-module imports match cleanly
  const extByMod = new Map<ModuleName, ".ts" | ".tsx">();
  for (const m of modules) {
    extByMod.set(m, moduleExtension(graph.getNodesByModule(m).filter(isTypeScriptNode)));
  }

  for (const moduleName of modules) {
    const moduleNodes = orderModuleNodes(
      graph.getNodesByModule(moduleName).filter(isTypeScriptNode),
    );
    if (moduleNodes.length === 0) continue;

    const modExt = extByMod.get(moduleName) ?? ".ts";
    const exactFilePath = moduleNodes.find((n) => n.filePath)?.filePath;
    const directive = moduleNodes.find((n) => n.directive)?.directive;

    // Derive external module imports purely from edges + @{nodeId} refs
    const valueImportsByMod = new Map<ModuleName, Set<string>>();
    const typeImportsByMod = new Map<ModuleName, Set<string>>();
    const defaultImportsByMod = new Map<ModuleName, string>();

    for (const node of moduleNodes) {
      const depIds = new Set<NodeID>([
        ...node.edges
          .filter(
            (e) =>
              e.kind !== "ordered_after" &&
              e.kind !== "uses_resource" &&
              !e.kind.startsWith("effect_"),
          )
          .map((e) => e.to),
        ...extractTemplateRefs(node.body),
      ]);

      for (const depId of depIds) {
        const target = graph.getNode(depId);
        if (!target || !isTypeScriptNode(target) || target.module === moduleName) continue;

        if (target.isDefaultExport) {
          defaultImportsByMod.set(target.module, target.name);
          continue;
        }

        const targetMap =
          target.kind === "type" ? typeImportsByMod : valueImportsByMod;
        let set = targetMap.get(target.module);
        if (!set) {
          set = new Set<string>();
          targetMap.set(target.module, set);
        }
        set.add(target.name);
      }
    }

    const generatedImports: string[] = [];

    // Emit external / stdlib imports (e.g., `node:crypto`, `typescript`) deduplicated
    const extSeen = new Set<string>();
    for (const node of moduleNodes) {
      for (const ei of node.externalImports ?? []) {
        const line = ei.isTypeOnly
          ? `import type ${ei.clause} from ${JSON.stringify(ei.specifier)};`
          : `import ${ei.clause} from ${JSON.stringify(ei.specifier)};`;
        if (!extSeen.has(line)) {
          extSeen.add(line);
          generatedImports.push(line);
        }
      }
    }

    const depModules = new Set<ModuleName>([
      ...valueImportsByMod.keys(),
      ...typeImportsByMod.keys(),
      ...defaultImportsByMod.keys(),
    ]);

    for (const depMod of [...depModules].sort()) {
      const depExt = extByMod.get(depMod) ?? ".ts";
      const defName = defaultImportsByMod.get(depMod);
      const types = [...(typeImportsByMod.get(depMod) ?? [])].sort();
      const values = [...(valueImportsByMod.get(depMod) ?? [])].sort();
      if (defName) {
        generatedImports.push(`import ${defName} from "./${depMod}${depExt}";`);
      }
      if (types.length > 0) {
        generatedImports.push(
          `import type { ${types.join(", ")} } from "./${depMod}${depExt}";`,
        );
      }
      if (values.length > 0) {
        generatedImports.push(
          `import { ${values.join(", ")} } from "./${depMod}${depExt}";`,
        );
      }
    }

    const bodyBlocks = moduleNodes.map((node) => {
      const rendered = resolveTemplate(node.body, graph, node).trim();
      const needsExport =
        node.exported &&
        node.kind !== "statement" &&
        !rendered.startsWith("export ");
      const decl = needsExport
        ? node.isDefaultExport
          ? `export default ${rendered}`
          : `export ${rendered}`
        : rendered;
      return node.leadingTrivia?.trim()
        ? `${node.leadingTrivia.trimEnd()}\n${decl}`
        : decl;
    });

    const sections: string[] = [];
    if (directive) {
      sections.push(`${JSON.stringify(directive)};`);
    }
    sections.push(`// Projected from AgentForge SemanticGraph (module: ${moduleName})`);
    if (generatedImports.length > 0) {
      sections.push(generatedImports.join("\n"));
    }
    sections.push(bodyBlocks.join("\n\n"));

    projected.push({
      moduleName,
      fileName: `${moduleName}${modExt}`,
      filePath: exactFilePath,
      generatedImports,
      code: `${sections.join("\n\n")}\n`,
    });
  }

  return projected;
}

export function projectWitness(
  witness: Witness,
  graph: SemanticGraph,
): { fileName: string; code: string } {
  const safeId = witness.id.replace(/[^a-zA-Z0-9_-]/g, "_");
  const refIds = new Set<NodeID>([
    ...(Array.isArray(witness.targetNodes) ? witness.targetNodes : []),
    ...extractTemplateRefs(witness.code),
  ]);

  const valueImportsByMod = new Map<ModuleName, Set<string>>();
  const typeImportsByMod = new Map<ModuleName, Set<string>>();
  const defaultImportsByMod = new Map<ModuleName, string>();

  for (const id of refIds) {
    const target = graph.getNode(id);
    if (!target || !isTypeScriptNode(target)) continue;
    if (target.isDefaultExport) {
      defaultImportsByMod.set(target.module, target.name);
      continue;
    }
    const map = target.kind === "type" ? typeImportsByMod : valueImportsByMod;
    let set = map.get(target.module);
    if (!set) {
      set = new Set();
      map.set(target.module, set);
    }
    set.add(target.name);
  }

  const imports: string[] = [];
  const mods = new Set([
    ...valueImportsByMod.keys(),
    ...typeImportsByMod.keys(),
    ...defaultImportsByMod.keys(),
  ]);
  for (const mod of [...mods].sort()) {
    const defName = defaultImportsByMod.get(mod);
    const types = [...(typeImportsByMod.get(mod) ?? [])].sort();
    const values = [...(valueImportsByMod.get(mod) ?? [])].sort();
    if (defName) {
      imports.push(`import ${defName} from "./${mod}.ts";`);
    }
    if (types.length > 0) {
      imports.push(`import type { ${types.join(", ")} } from "./${mod}.ts";`);
    }
    if (values.length > 0) {
      imports.push(`import { ${values.join(", ")} } from "./${mod}.ts";`);
    }
  }

  const resolvedBody = resolveTemplate(witness.code, graph);
  const code = [
    `// Projected Witness: ${witness.id} (${witness.description})`,
    ...imports,
    "",
    "export async function runWitness(): Promise<void> {",
    resolvedBody,
    "}",
    "",
  ].join("\n");

  return {
    fileName: `__witness_${safeId}.ts`,
    code,
  };
}
