import ts from "typescript";
import { SemanticGraph } from "./graph.ts";
import { resolveTemplate } from "./projector.ts";
import type { NodeID } from "./types.ts";

export interface FuzzGeneratorOptions {
  maxCases?: number;
  seed?: number;
}

function makeRng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s * 1664525 + 1013904223) >>> 0;
    return s / 0x100000000;
  };
}

function sampleValuesForTypeNode(
  typeNode: ts.TypeNode | undefined,
  graph: SemanticGraph,
  rng: () => number,
  depth = 0,
): unknown[] {
  if (!typeNode || depth > 4) return [0, 1, 100];

  if (typeNode.kind === ts.SyntaxKind.NumberKeyword) {
    const rand1 = Math.floor(rng() * 500) + 1;
    const rand2 = Math.floor(rng() * 10_000) + 1;
    return [0, 1, -1, 50, 100, 150, 250, 1000, rand1, rand2];
  }
  if (typeNode.kind === ts.SyntaxKind.StringKeyword) {
    return ["", "u1", "c1", "missing", "sample_str"];
  }
  if (typeNode.kind === ts.SyntaxKind.BooleanKeyword) {
    return [true, false];
  }
  if (typeNode.kind === ts.SyntaxKind.NullKeyword) {
    return [null];
  }
  if (typeNode.kind === ts.SyntaxKind.UndefinedKeyword) {
    return [undefined];
  }

  if (ts.isLiteralTypeNode(typeNode)) {
    const lit = typeNode.literal;
    if (ts.isStringLiteral(lit)) return [lit.text];
    if (ts.isNumericLiteral(lit)) return [Number(lit.text)];
    if (lit.kind === ts.SyntaxKind.TrueKeyword) return [true];
    if (lit.kind === ts.SyntaxKind.FalseKeyword) return [false];
    if (lit.kind === ts.SyntaxKind.NullKeyword) return [null];
  }

  if (ts.isUnionTypeNode(typeNode)) {
    const out: unknown[] = [];
    for (const member of typeNode.types) {
      out.push(...sampleValuesForTypeNode(member, graph, rng, depth + 1).slice(0, 3));
    }
    return out.length > 0 ? out : [null];
  }

  if (ts.isArrayTypeNode(typeNode)) {
    const elemSamples = sampleValuesForTypeNode(
      typeNode.elementType,
      graph,
      rng,
      depth + 1,
    );
    return [[], elemSamples.slice(0, 1), elemSamples.slice(0, 2)];
  }

  if (ts.isTypeLiteralNode(typeNode)) {
    return sampleMembers(typeNode.members, graph, rng, depth + 1);
  }

  // Resolve named TypeReference (`Cents`, `LineItem`, etc.) directly from the SemanticGraph!
  if (ts.isTypeReferenceNode(typeNode) && ts.isIdentifier(typeNode.typeName)) {
    const refName = typeNode.typeName.text;
    if (refName === "Array" && typeNode.typeArguments?.[0]) {
      const elemSamples = sampleValuesForTypeNode(
        typeNode.typeArguments[0],
        graph,
        rng,
        depth + 1,
      );
      return [[], elemSamples.slice(0, 1), elemSamples.slice(0, 2)];
    }

    const typeGraphNode = [...graph.nodes.values()].find(
      (n) => n.kind === "type" && n.name === refName,
    );
    if (typeGraphNode) {
      const rendered = resolveTemplate(typeGraphNode.body, graph, typeGraphNode);
      const sf = ts.createSourceFile(
        "__type.ts",
        rendered,
        ts.ScriptTarget.ES2023,
        true,
      );
      for (const stmt of sf.statements) {
        if (ts.isTypeAliasDeclaration(stmt)) {
          return sampleValuesForTypeNode(stmt.type, graph, rng, depth + 1);
        }
        if (ts.isInterfaceDeclaration(stmt)) {
          return sampleMembers(stmt.members, graph, rng, depth + 1);
        }
      }
    }
  }

  return [0, 100];
}

function sampleMembers(
  members: ts.NodeArray<ts.TypeElement>,
  graph: SemanticGraph,
  rng: () => number,
  depth: number,
): Record<string, unknown>[] {
  const fields: { name: string; values: unknown[] }[] = [];
  for (const m of members) {
    if (ts.isPropertySignature(m) && m.name && ts.isIdentifier(m.name)) {
      const vals = sampleValuesForTypeNode(m.type, graph, rng, depth + 1);
      fields.push({ name: m.name.text, values: vals });
    }
  }
  const objA: Record<string, unknown> = {};
  const objB: Record<string, unknown> = {};
  for (const f of fields) {
    objA[f.name] = f.values[0];
    objB[f.name] = f.values[Math.min(1, f.values.length - 1)];
  }
  return [objA, objB];
}

/**
 * Automatic Type-Directed Fuzz Input Generator:
 * Parses a SemanticNode's TypeScript function signature, recursively resolves graph type
 * aliases & interfaces (e.g., `Cents` → `number`, `LineItem[]` → typed object arrays),
 * and synthesizes boundary + seeded random argument tuples automatically (zero manual input lists!).
 */
export function generateFuzzInputsForNode(
  graph: SemanticGraph,
  nodeId: NodeID,
  options?: FuzzGeneratorOptions,
): unknown[][] {
  const node = graph.getNode(nodeId);
  if (!node || node.kind !== "function") return [];

  const maxCases = options?.maxCases ?? 20;
  const rng = makeRng(options?.seed ?? 42);
  const rendered = resolveTemplate(node.body, graph, node);
  const sf = ts.createSourceFile("__fn.ts", rendered, ts.ScriptTarget.ES2023, true);

  let fnDecl: ts.FunctionDeclaration | undefined;
  for (const stmt of sf.statements) {
    if (ts.isFunctionDeclaration(stmt)) {
      fnDecl = stmt;
      break;
    }
  }
  if (!fnDecl) return [];

  if (fnDecl.parameters.length === 0) return [[]];

  const paramDomains: unknown[][] = fnDecl.parameters.map((param) => {
    const vals = sampleValuesForTypeNode(param.type, graph, rng);
    return param.questionToken ? [undefined, ...vals] : vals;
  });

  // Stratified Cartesian sampling capped at `maxCases`
  const tuples: unknown[][] = [];
  if (paramDomains.length === 1) {
    for (const v of paramDomains[0]!.slice(0, maxCases)) {
      tuples.push([v]);
    }
    return tuples;
  }

  // Always include boundary combinations across parameters
  const maxLen = Math.max(...paramDomains.map((d) => d.length));
  for (let i = 0; i < Math.min(maxCases, maxLen * 2); i++) {
    const tuple = paramDomains.map((domain, pIdx) => {
      const idx = (i + pIdx) % domain.length;
      return domain[idx];
    });
    tuples.push(tuple);
    if (tuples.length >= maxCases) break;
  }

  return tuples;
}
