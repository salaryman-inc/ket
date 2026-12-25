import type { SemanticGraph } from "../core/graph.ts";
import type {
  LanguageAdapter,
  LanguageBindRequest,
  LanguageBindResult,
  LanguageIngestOutput,
} from "../core/language-adapter.ts";
import {
  bindPythonEdit,
  exportPythonGraphToDir,
  ingestPythonRepo,
  projectPythonGraph,
  verifyPythonLens,
} from "../core/python-frontend.ts";
import type { ProjectedModule, VerificationResult, Witness } from "../core/types.ts";

export class PythonLanguageAdapter implements LanguageAdapter {
  readonly id = "py";
  readonly extensions = [".py"] as const;

  async ingest(sourceDir: string): Promise<LanguageIngestOutput> {
    const { graph, report } = ingestPythonRepo(sourceDir);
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
    return bindPythonEdit(graph, {
      module: input.module,
      code: input.code,
      targetNodeId: input.targetNodeId,
    });
  }

  project(graph: SemanticGraph): ProjectedModule[] {
    return projectPythonGraph(graph);
  }

  exportToDir(graph: SemanticGraph, outDir: string): string[] {
    return exportPythonGraphToDir(graph, outDir);
  }

  async verify(
    graph: SemanticGraph,
    witnesses: Witness[],
  ): Promise<VerificationResult> {
    return verifyPythonLens(graph, witnesses);
  }
}

export function createPythonAdapter(): LanguageAdapter {
  return new PythonLanguageAdapter();
}
