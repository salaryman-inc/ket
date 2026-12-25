import { SemanticGraph } from "./graph.ts";
import type { CausalPatch, NodeID, SemanticNode } from "./types.ts";

/**
 * Gap #4 Prototype: Polyglot Resource Nodes & Atomic Migration Sequencing.
 *
 * Non-code artifacts (SQL columns, HTTP routes, env vars, DB migrations, packages)
 * become first-class SemanticNodes in the exact same graph so cross-boundary conflicts
 * are caught by the exact same Frontier Solver!
 */

export function createDbColumnNode(table: string, column: string, sqlType: string): SemanticNode {
  return {
    id: `db:col:${table}.${column}`,
    module: "__resources_db__",
    kind: "db_column",
    name: `${table}.${column}`,
    exported: true,
    contract: {
      signature: `SQL COLUMN ${table}.${column} ${sqlType}`,
      behaviorTags: [`table=${table}`, `type=${sqlType}`],
    },
    body: `-- ${table}.${column} ${sqlType}`,
    edges: [],
  };
}

export function createHttpRouteNode(
  method: "GET" | "POST" | "PUT" | "DELETE",
  path: string,
  handlerNodeId: NodeID,
): SemanticNode {
  const canonicalName = `${method} ${path}`;
  return {
    id: `http:${method}:${path}`,
    module: "__resources_http__",
    kind: "http_route",
    name: canonicalName,
    exported: true,
    contract: {
      signature: `ROUTE ${canonicalName} -> ${handlerNodeId}`,
      behaviorTags: [`method=${method}`],
    },
    body: `route ${canonicalName}`,
    edges: [{ to: handlerNodeId, kind: "calls" }],
  };
}

export function createEnvVarNode(key: string, required = true): SemanticNode {
  return {
    id: `env:${key}`,
    module: "__resources_env__",
    kind: "env_var",
    name: key,
    exported: true,
    contract: {
      signature: `ENV ${key} (${required ? "required" : "optional"})`,
      behaviorTags: required ? ["required"] : ["optional"],
    },
    body: `env ${key}`,
    edges: [],
  };
}

export function createAutoSequencedMigrationNode(
  slug: string,
  sql: string,
): SemanticNode {
  return {
    id: `db:mig:${slug}`,
    module: "__resources_migrations__",
    kind: "db_migration",
    name: `AUTO_${slug}.sql`,
    exported: true,
    contract: {
      signature: `MIGRATION ${slug}`,
      behaviorTags: ["auto_sequence"],
    },
    body: sql,
    edges: [],
  };
}

export interface MigrationAssignment {
  patchId: string;
  nodeId: NodeID;
  assignedFileName: string;
  orderedAfter?: NodeID;
}

/**
 * Atomically assigns monotonic sequence numbers (`0001_...`, `0002_...`) and chains
 * `ordered_after` edges for concurrent `db_migration` patches at Frontier collapse time—
 * completely eliminating migration-number collisions between concurrent agents!
 */
export function assignAtomicMigrationSequences(
  currentFrontier: SemanticGraph,
  patches: CausalPatch[],
): { patchedList: CausalPatch[]; assignments: MigrationAssignment[] } {
  const existingMigs = [...currentFrontier.nodes.values()]
    .filter((n) => n.kind === "db_migration")
    .sort((a, b) => a.name.localeCompare(b.name));

  let nextSeq = existingMigs.length + 1;
  let lastMigId: NodeID | undefined = existingMigs[existingMigs.length - 1]?.id;
  let lastMigPatchId: string | undefined;

  const assignments: MigrationAssignment[] = [];
  const patchedList = patches.map((patch) => {
    let changed = false;
    const extraParents = new Set<string>(patch.parents);
    const nextMutates = patch.mutates.map((op) => {
      if (
        op.kind === "AddNode" &&
        op.node.kind === "db_migration" &&
        op.node.name.startsWith("AUTO_")
      ) {
        changed = true;
        const slug = op.node.name.slice("AUTO_".length);
        const seqPrefix = String(nextSeq).padStart(4, "0");
        const assignedFileName = `${seqPrefix}_${slug}`;
        const edges = [...op.node.edges];
        if (lastMigId) {
          edges.push({ to: lastMigId, kind: "ordered_after" });
        }
        if (lastMigPatchId) {
          extraParents.add(lastMigPatchId);
        }
        assignments.push({
          patchId: patch.id,
          nodeId: op.node.id,
          assignedFileName,
          orderedAfter: lastMigId,
        });
        nextSeq += 1;
        lastMigId = op.node.id;
        lastMigPatchId = patch.id;
        return {
          kind: "AddNode" as const,
          node: {
            ...op.node,
            name: assignedFileName,
            edges,
          },
        };
      }
      return op;
    });

    return changed
      ? { ...patch, parents: [...extraParents], mutates: nextMutates }
      : patch;
  });

  return { patchedList, assignments };
}
