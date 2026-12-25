export type NodeID = string;
export type PatchID = string;
export type ModuleName = string;
export type FrontierID = string;

export type NodeKind =
  | "function"
  | "type"
  | "const"
  | "class"
  | "statement"
  | "asset"
  | "db_table"
  | "db_column"
  | "db_migration"
  | "http_route"
  | "tauri_command"
  | "env_var"
  | "package_dep";

export type EdgeKind =
  | "calls"
  | "uses_type"
  | "implements"
  | "reads"
  | "ordered_after"
  | "uses_resource"
  | "effect_db"
  | "effect_net"
  | "effect_clock"
  | "effect_state";

export interface Edge {
  to: NodeID;
  kind: EdgeKind;
}

export interface Contract {
  /** Public TypeScript declaration/signature header (may use @{self} and @{nodeId} refs). */
  signature: string;
  /** Explicit behavioral invariants/tags relied on by callers (e.g. "missing=returns_null"). */
  behaviorTags: string[];
}

export interface ExternalImport {
  specifier: string;
  /** e.g. `{ createHash }` or `* as fs` or `ts` or `type { Foo }` */
  clause: string;
  isTypeOnly?: boolean;
}

export interface SemanticNode {
  id: NodeID;
  module: ModuleName;
  kind: NodeKind;
  name: string;
  /** Source language of this node (defaults to "ts"). */
  language?: "ts" | "py" | "rs" | "svelte" | (string & {});
  /** Exact relative POSIX file path (e.g., "app/orders/[id]/page.tsx", "styles/globals.css"). */
  filePath?: string;
  /** Top-of-file directive preserved strictly above imports (e.g., "use client", "use server"). */
  directive?: string;
  /** Fractional ordering rank preserving original top-level declaration/statement order. */
  orderRank?: number;
  /** Preserved leading comments / JSDoc / CST trivia attached directly above this node. */
  leadingTrivia?: string;
  /** Prior symbol names preserved across RenameSymbol operations for provenance. */
  previousNames?: string[];
  exported: boolean;
  isDefaultExport?: boolean;
  contract: Contract;
  /**
   * Complete declaration code using @{self} for own name and @{targetId} for referenced nodes.
   * Literal `@{` in source comments/strings is escaped as `@@{`.
   */
  body: string;
  edges: Edge[];
  externalImports?: ExternalImport[];
}

export interface Witness {
  id: string;
  description: string;
  /** Executable TypeScript body using @{nodeId} refs; throw Error on failure. */
  code: string;
  /** Nodes this witness exercises (used to derive witness imports automatically). */
  targetNodes: NodeID[];
}

export interface WitnessFalsificationResult {
  witnessId: string;
  vacuous: boolean;
  preEditError?: string;
  note: string;
}

export interface SuperpositionVariant {
  patchId: PatchID;
  author: string;
  intent: string;
  baseFrontier?: FrontierID;
  contract: Contract;
  body: string;
  edges: Edge[];
  witnesses: Witness[];
}

export interface SuperpositionNode {
  nodeId: NodeID;
  base: SemanticNode;
  variants: SuperpositionVariant[];
}

export type GraphOp =
  | {
      kind: "AddNode";
      node: SemanticNode;
    }
  | {
      kind: "RemoveNode";
      nodeId: NodeID;
    }
  | {
      kind: "MutateBody";
      nodeId: NodeID;
      newBody: string;
      newEdges: Edge[];
    }
  | {
      kind: "ChangeContract";
      nodeId: NodeID;
      newContract: Contract;
      newBody: string;
      newEdges: Edge[];
    }
  | {
      kind: "RenameSymbol";
      nodeId: NodeID;
      newName: string;
    }
  | {
      kind: "MoveNode";
      nodeId: NodeID;
      targetModule: ModuleName;
    }
  | {
      kind: "ResolveSuperposition";
      nodeId: NodeID;
      unifiedContract: Contract;
      unifiedBody: string;
      unifiedEdges: Edge[];
      supersedes: PatchID[];
    };

export type QueryKind = "module_nodes" | "implementors" | "callers";

export type Assumption =
  | {
      kind: "contract";
      nodeId: NodeID;
      expectedContractHash: string;
      expectedSummary: string;
    }
  | {
      kind: "behavior_tag";
      nodeId: NodeID;
      tag: string;
      expectedPresent: boolean;
    }
  | {
      kind: "query";
      query: QueryKind;
      target: string;
      expectedNodeIds: NodeID[];
    };

export type ActorType = "human" | "agent" | "synthesizer";

export interface Principal {
  actorId: string;
  actorType: ActorType;
  delegatedBy: string;
  sessionId?: string;
}

export interface CausalPatch {
  id: PatchID;
  author: string;
  intent: string;
  goalId?: string;
  baseFrontier: FrontierID;
  parents: PatchID[];
  assumes: Assumption[];
  mutates: GraphOp[];
  witnesses: Witness[];
  /** Optional cryptographic identity & security metadata (verified against Lean 4 Security.lean spec). */
  principal?: Principal;
  signature?: string;
  readDeps?: NodeID[];
  removedWitnesses?: string[];
  humanCoSigned?: boolean;
}

export interface CausalConflict {
  patchId: PatchID;
  causedByPatchIds: PatchID[];
  assumption: Assumption;
  reason: string;
  oldReality: string;
  newReality: string;
}

export interface StructuralConflict {
  kind:
    | "duplicate_name"
    | "concurrent_rename"
    | "concurrent_move"
    | "delete_vs_modify"
    | "dangling_reference"
    | "missing_node";
  nodeId: NodeID;
  patchIds: PatchID[];
  reason: string;
}

export interface VerificationResult {
  ok: boolean;
  typeErrors: string[];
  witnessResults: {
    witnessId: string;
    description: string;
    passed: boolean;
    error?: string;
  }[];
  timingsMs: {
    projection: number;
    typecheck: number;
    witnesses: number;
    total: number;
  };
}

export interface ProjectedModule {
  moduleName: ModuleName;
  fileName: string;
  /** Original exact relative path if preserved (e.g., "app/orders/[id]/page.tsx"). */
  filePath?: string;
  generatedImports: string[];
  code: string;
}

export type SynthesisResolver = (
  superposition: SuperpositionNode,
  context: {
    allNodes: ReadonlyMap<NodeID, SemanticNode>;
  },
) => {
  contract: Contract;
  body: string;
  edges: Edge[];
  rationale: string;
} | null;

export interface ComponentReport {
  patchIds: PatchID[];
  outcome:
    | "advanced"
    | "partial_advanced"
    | "superposition"
    | "causal_conflict"
    | "structural_conflict"
    | "verification_failed";
  advancedPatchIds: PatchID[];
  heldPatchIds: PatchID[];
  superpositions: SuperpositionNode[];
  causalConflicts: CausalConflict[];
  structuralConflicts: StructuralConflict[];
  verification?: VerificationResult;
  notes: string[];
}

export interface SolveReport {
  previousFrontier: FrontierID;
  newFrontier: FrontierID;
  advancedPatchIds: PatchID[];
  stillPendingPatchIds: PatchID[];
  components: ComponentReport[];
  activeSuperpositions: SuperpositionNode[];
  activeCausalConflicts: CausalConflict[];
}
