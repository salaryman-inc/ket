import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join } from "node:path";
import { SemanticGraph } from "./graph.ts";
import type {
  Assumption,
  Edge,
  GraphOp,
  ModuleName,
  NodeID,
  ProjectedModule,
  SemanticNode,
  VerificationResult,
  Witness,
} from "./types.ts";

export interface LanguageIngestOutput {
  graph: SemanticGraph;
  filesIngested: number;
  nodesExtracted: number;
  edgesResolved: number;
  modules: ModuleName[];
}

export interface LanguageBindRequest {
  module: ModuleName;
  code: string;
  targetNodeId?: NodeID;
  behaviorTags?: string[];
}

export interface LanguageBindResult {
  ops: GraphOp[];
  assumes: Assumption[];
  boundSymbols: {
    identifier: string;
    resolvedNodeId: NodeID;
    resolvedModule: ModuleName;
    edgeKind: Edge["kind"];
  }[];
}

export interface PolyglotResourceLinkResult {
  addedNodes: SemanticNode[];
  addedEdges: { from: NodeID; edge: Edge }[];
  addedAssumptions: { nodeId: NodeID; assumption: Assumption }[];
}

/**
 * Pluggable Language Adapter Contract:
 * Every language frontend (TypeScript/TSX, Python, Rust, Svelte, or future Tier-2 signed plugins)
 * implements this 5-method interface while the core Patch Algebra, Superpositions, Frontier Solver,
 * Promotions/Previews, Lean 4 kernel, and CNSA 2.0 security remain 100% language-agnostic.
 */
export interface LanguageAdapter {
  readonly id: string;
  readonly extensions: readonly string[];

  ingest(sourceDir: string): Promise<LanguageIngestOutput>;
  bindEdit(graph: SemanticGraph, input: LanguageBindRequest): Promise<LanguageBindResult>;
  project(graph: SemanticGraph): ProjectedModule[];
  exportToDir(graph: SemanticGraph, outDir: string): string[];
  verify(
    graph: SemanticGraph,
    witnesses: Witness[],
    options?: { sourceDir?: string; sandboxed?: boolean; timeoutMs?: number },
  ): Promise<VerificationResult>;

  /** Optional hook to extract cross-language Polyglot Resource nodes & edges (e.g., Tauri IPC). */
  extractResources?(graph: SemanticGraph): PolyglotResourceLinkResult;
}

/**
 * Tier-2 External Plugin Pin:
 * Content-addressed external language adapter verified by SHA-512 digest before execution.
 */
export interface ExternalLanguagePluginPin {
  id: string;
  extensions: string[];
  entryPath: string;
  expectedSha512: string;
}

export function verifyExternalPluginDigest(pin: ExternalLanguagePluginPin): {
  ok: boolean;
  actualSha512?: string;
  reason?: string;
} {
  if (!existsSync(pin.entryPath)) {
    return { ok: false, reason: `Plugin entry not found: ${pin.entryPath}` };
  }
  const actualSha512 = createHash("sha512")
    .update(readFileSync(pin.entryPath))
    .digest("hex");
  if (actualSha512 !== pin.expectedSha512) {
    return {
      ok: false,
      actualSha512,
      reason: `Plugin "${pin.id}" SHA-512 mismatch (possible tampering)`,
    };
  }
  return { ok: true, actualSha512 };
}

export type LazyAdapterLoader = () => Promise<LanguageAdapter>;

const SCAN_SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  ".ket",
  ".next",
  "dist",
  "target",
  "__pycache__",
  ".venv",
]);

/**
 * Lazy-Loading Language Adapter Registry:
 * Registers first-party adapters lazily so a pure TypeScript repo never imports Rust/Python/Svelte
 * code at startup, while polyglot repos (e.g., Tauri = Rust + Svelte + TS) automatically detect
 * and combine all present languages into ONE unified SemanticGraph!
 */
export class LanguageRegistry {
  private readonly loaders = new Map<string, LazyAdapterLoader>();
  private readonly extToLang = new Map<string, string>();
  private readonly loaded = new Map<string, LanguageAdapter>();
  private readonly resourceExtractors: ((graph: SemanticGraph) => PolyglotResourceLinkResult)[] = [];

  registerLazy(
    id: string,
    extensions: readonly string[],
    loader: LazyAdapterLoader,
  ): void {
    this.loaders.set(id, loader);
    for (const ext of extensions) {
      this.extToLang.set(ext.toLowerCase(), id);
    }
  }

  registerInstance(adapter: LanguageAdapter): void {
    this.loaded.set(adapter.id, adapter);
    this.loaders.set(adapter.id, async () => adapter);
    for (const ext of adapter.extensions) {
      this.extToLang.set(ext.toLowerCase(), adapter.id);
    }
  }

  registerResourceLinker(
    fn: (graph: SemanticGraph) => PolyglotResourceLinkResult,
  ): void {
    this.resourceExtractors.push(fn);
  }

  isLoaded(id: string): boolean {
    return this.loaded.has(id);
  }

  listRegisteredIds(): string[] {
    return [...this.loaders.keys()].sort();
  }

  async getAdapter(id: string): Promise<LanguageAdapter> {
    const cached = this.loaded.get(id);
    if (cached) return cached;
    const loader = this.loaders.get(id);
    if (!loader) {
      throw new Error(`No LanguageAdapter registered for "${id}"`);
    }
    const instance = await loader();
    this.loaded.set(id, instance);
    return instance;
  }

  detectLanguagesInDir(rootDir: string): string[] {
    const found = new Set<string>();
    const walk = (dir: string) => {
      for (const entry of readdirSync(dir)) {
        if (SCAN_SKIP_DIRS.has(entry)) continue;
        const full = join(dir, entry);
        const st = statSync(full);
        if (st.isDirectory()) {
          walk(full);
        } else {
          if (entry.endsWith(".d.ts") || entry.endsWith(".test.ts") || entry.endsWith(".test.tsx")) {
            continue;
          }
          const lang = this.extToLang.get(extname(entry).toLowerCase());
          if (lang) found.add(lang);
        }
      }
    };
    if (existsSync(rootDir)) walk(rootDir);
    return [...found].sort();
  }

  /**
   * Detect all languages present in `rootDir`, lazily load ONLY those adapters,
   * ingest every language into ONE unified `SemanticGraph`, and run cross-language
   * polyglot resource linkers (e.g., Rust `#[tauri::command]` <-> Svelte `invoke()`).
   */
  async ingestPolyglotRepo(rootDir: string): Promise<{
    graph: SemanticGraph;
    languagesDetected: string[];
    filesIngested: number;
    nodesExtracted: number;
    edgesResolved: number;
    polyglotResourcesLinked: number;
  }> {
    const languagesDetected = this.detectLanguagesInDir(rootDir);
    const mergedNodes = new Map<NodeID, SemanticNode>();
    let filesIngested = 0;
    let edgesResolved = 0;
    const loadedAdapters: LanguageAdapter[] = [];

    for (const langId of languagesDetected) {
      const adapter = await this.getAdapter(langId);
      loadedAdapters.push(adapter);
      const out = await adapter.ingest(rootDir);
      filesIngested += out.filesIngested;
      edgesResolved += out.edgesResolved;
      for (const [id, node] of out.graph.nodes) {
        mergedNodes.set(id, node);
      }
    }

    const graph = new SemanticGraph(mergedNodes);
    let polyglotResourcesLinked = 0;

    // Run adapter-provided and registry-level cross-language resource linkers
    const applyLinkResult = (res: PolyglotResourceLinkResult) => {
      for (const n of res.addedNodes) {
        graph.nodes.set(n.id, n);
        polyglotResourcesLinked += 1;
      }
      for (const { from, edge } of res.addedEdges) {
        const src = graph.getNode(from);
        if (src && !src.edges.some((e) => e.to === edge.to && e.kind === edge.kind)) {
          src.edges.push(edge);
          edgesResolved += 1;
        }
      }
    };

    for (const adapter of loadedAdapters) {
      if (adapter.extractResources) {
        applyLinkResult(adapter.extractResources(graph));
      }
    }
    for (const linker of this.resourceExtractors) {
      applyLinkResult(linker(graph));
    }

    return {
      graph,
      languagesDetected,
      filesIngested,
      nodesExtracted: graph.nodes.size,
      edgesResolved,
      polyglotResourcesLinked,
    };
  }

  async exportPolyglotGraph(graph: SemanticGraph, outDir: string): Promise<string[]> {
    const presentLangs = new Set<string>();
    for (const node of graph.nodes.values()) {
      if (node.kind === "asset") {
        presentLangs.add("ts");
        continue;
      }
      if (node.language) presentLangs.add(node.language);
      else presentLangs.add("ts");
    }
    const written: string[] = [];
    for (const langId of presentLangs) {
      if (!this.loaders.has(langId)) continue;
      const adapter = await this.getAdapter(langId);
      written.push(...adapter.exportToDir(graph, outDir));
    }
    return [...new Set(written)];
  }
}
