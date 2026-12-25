import { formatContractSummary, hashContract, SemanticGraph } from "../core/graph.ts";
import type { PolyglotResourceLinkResult } from "../core/language-adapter.ts";
import { resolveTemplate } from "../core/projector.ts";
import type { Edge, NodeID, SemanticNode } from "../core/types.ts";

const INVOKE_CALL_REGEX = /\binvoke\s*(?:<[^>]+>)?\s*\(\s*["'`]([a-zA-Z0-9_]+)["'`]/g;

/**
 * Extract all Tauri `invoke("cmd_name", ...)` command names called inside a Svelte or TypeScript node.
 */
export function extractTauriInvokeCalls(code: string): string[] {
  const names = new Set<string>();
  for (const match of code.matchAll(INVOKE_CALL_REGEX)) {
    if (match[1]) names.add(match[1]);
  }
  return [...names];
}

/**
 * Determine whether a Rust SemanticNode is annotated with `#[tauri::command]`.
 */
export function isRustTauriCommandHandler(node: SemanticNode): boolean {
  if (node.language !== "rs" || node.kind !== "function") return false;
  return (
    Boolean(node.leadingTrivia?.includes("tauri::command")) ||
    node.body.includes("tauri::command") ||
    node.contract.behaviorTags.includes("tauri_command")
  );
}

/**
 * Issue #7 — Cross-Language Tauri `#[tauri::command]` <-> `invoke()` Polyglot Resource Linker:
 *
 * Scans a unified polyglot SemanticGraph containing Rust + Svelte/TypeScript nodes and:
 *   1. Mints a first-class `tauri_command` SemanticNode (`tauri_cmd_<name>`) for every Rust
 *      `#[tauri::command]` handler, carrying the Rust IPC contract signature.
 *   2. Adds an `implements` edge from the Rust handler -> `tauri_cmd_<name>`.
 *   3. Scans every Svelte & TypeScript node for `invoke("<name>", ...)` calls and links them
 *      via `uses_resource` edges -> `tauri_cmd_<name>` + contract assumptions.
 *
 * Result: if a Rust agent changes a `#[tauri::command]` signature while a Svelte/TS agent
 * concurrently edits an `invoke()` caller against the old contract, ket's Patch Algebra
 * deterministically catches the cross-language `CausalConflict` BEFORE `cargo tauri build`!
 */
export function linkTauriCommands(graph: SemanticGraph): PolyglotResourceLinkResult {
  const addedNodes: SemanticNode[] = [];
  const addedEdges: { from: NodeID; edge: Edge }[] = [];
  const addedAssumptions: PolyglotResourceLinkResult["addedAssumptions"] = [];

  const commandByName = new Map<string, SemanticNode>();

  // 1. Discover existing `tauri_command` nodes if any
  for (const node of graph.nodes.values()) {
    if (node.kind === "tauri_command") {
      commandByName.set(node.name, node);
    }
  }

  // 2. Discover Rust `#[tauri::command]` handlers and synthesize first-class `tauri_command` nodes
  for (const node of graph.nodes.values()) {
    if (!isRustTauriCommandHandler(node)) continue;

    const resolvedSig = resolveTemplate(node.contract.signature, graph, node);
    const tauriId: NodeID = `tauri_cmd_${node.name}`;
    const existing = graph.getNode(tauriId);

    const tauriNode: SemanticNode = existing ?? {
      id: tauriId,
      module: "__tauri__",
      kind: "tauri_command",
      name: node.name,
      language: "tauri",
      exported: true,
      contract: {
        signature: `tauri::command ${resolvedSig}`,
        behaviorTags: ["tauri_ipc", `rust_handler:${node.id}`],
      },
      body: `// Tauri IPC Command Contract (${node.filePath ?? node.module})\n// ${resolvedSig}`,
      edges: [],
    };

    if (!existing) {
      addedNodes.push(tauriNode);
    }
    commandByName.set(node.name, tauriNode);
    addedEdges.push({
      from: node.id,
      edge: { to: tauriNode.id, kind: "implements" },
    });
  }

  // 3. Link Svelte & TypeScript `invoke("cmd_name", ...)` callers to `tauri_command` nodes
  for (const node of graph.nodes.values()) {
    const lang = node.language ?? "ts";
    if (lang !== "svelte" && lang !== "ts") continue;
    if (node.kind === "asset" || node.kind === "tauri_command") continue;

    const invoked = extractTauriInvokeCalls(node.body);
    for (const cmdName of invoked) {
      const target = commandByName.get(cmdName);
      if (!target) continue;
      addedEdges.push({
        from: node.id,
        edge: { to: target.id, kind: "uses_resource" },
      });
      addedAssumptions.push({
        nodeId: node.id,
        assumption: {
          kind: "contract",
          nodeId: target.id,
          expectedContractHash: hashContract(target.contract),
          expectedSummary: formatContractSummary(target.contract),
        },
      });
    }
  }

  return { addedNodes, addedEdges, addedAssumptions };
}
