import { bindTypeScriptEdit } from "../core/binder.ts";
import { exportGraphToDir, ingestTypeScriptRepo } from "../core/ingestor.ts";
import type {
  LanguageAdapter,
  LanguageBindRequest,
  LanguageBindResult,
  LanguageIngestOutput,
} from "../core/language-adapter.ts";
import { projectGraph } from "../core/projector.ts";
import type { SemanticGraph } from "../core/graph.ts";
import type { ProjectedModule, VerificationResult, Witness } from "../core/types.ts";
import { verifyLens } from "../core/verifier.ts";

export class TypeScriptLanguageAdapter implements LanguageAdapter {
  readonly id = "ts";
  readonly extensions = [".ts", ".tsx"] as const;

  async ingest(sourceDir: string): Promise<LanguageIngestOutput> {
    const { graph, report } = ingestTypeScriptRepo(sourceDir);
    return {
      graph,
      filesIngested: report.filesIngested,
      nodesExtracted: report.nodesExtracted,
      edgesResolved: report.edgesResolved,
      modules: report.modules,
    };
  }

  async bindEdit(
    graph: SemanticGraph,
    input: LanguageBindRequest,
  ): Promise<LanguageBindResult> {
    const res = bindTypeScriptEdit(graph, {
      module: input.module,
      code: input.code,
      targetNodeId: input.targetNodeId,
      behaviorTags: input.behaviorTags,
    });
    const ops = [...res.ops];
    const assumes = [...res.assumes];
    const boundSymbols = res.boundSymbols.map((b) => ({
      identifier: b.identifier,
      resolvedNodeId: b.resolvedNodeId,
      resolvedModule: b.resolvedModule,
      edgeKind: b.edgeKind,
    }));

    // Auto-bind Tauri IPC `invoke("cmd_name", ...)` calls in TypeScript modules too
    for (const match of input.code.matchAll(/\binvoke\s*(?:<[^>]+>)?\s*\(\s*["'`]([a-zA-Z0-9_]+)["'`]/g)) {
      const cmdName = match[1];
      if (!cmdName) continue;
      const tauriNode = [...graph.nodes.values()].find(
        (n) => n.kind === "tauri_command" && n.name === cmdName,
      );
      if (tauriNode) {
        assumes.push(graph.assumeContract(tauriNode.id));
        boundSymbols.push({
          identifier: `invoke("${cmdName}")`,
          resolvedNodeId: tauriNode.id,
          resolvedModule: tauriNode.module,
          edgeKind: "uses_resource",
        });
      }
    }

    return { ops, assumes, boundSymbols };
  }

  project(graph: SemanticGraph): ProjectedModule[] {
    return projectGraph(graph);
  }

  exportToDir(graph: SemanticGraph, outDir: string): string[] {
    return exportGraphToDir(graph, outDir);
  }

  async verify(
    graph: SemanticGraph,
    witnesses: Witness[],
    options?: { sourceDir?: string; sandboxed?: boolean; timeoutMs?: number },
  ): Promise<VerificationResult> {
    return verifyLens(graph, witnesses, options);
  }
}

export function createTypeScriptAdapter(): LanguageAdapter {
  return new TypeScriptLanguageAdapter();
}
