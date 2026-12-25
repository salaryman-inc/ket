use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub type NodeId = String;
pub type ModuleName = String;
pub type PatchId = String;
pub type FrontierId = String;
pub type ActorId = String;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Function,
    Type,
    Const,
    Class,
    Statement,
    Asset,
    DbTable,
    DbColumn,
    DbMigration,
    HttpRoute,
    TauriCommand,
    EnvVar,
    PackageDep,
}

impl NodeKind {
    pub fn rank(&self) -> u8 {
        match self {
            NodeKind::Type => 0,
            NodeKind::Const => 1,
            NodeKind::Class => 2,
            NodeKind::Function => 3,
            NodeKind::Statement => 4,
            NodeKind::DbTable => 5,
            NodeKind::DbColumn => 6,
            NodeKind::DbMigration => 7,
            NodeKind::HttpRoute | NodeKind::TauriCommand => 8,
            NodeKind::EnvVar => 9,
            NodeKind::PackageDep => 10,
            NodeKind::Asset => 11,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Calls,
    UsesType,
    Reads,
    Implements,
    UsesResource,
    OrderedAfter,
    EffectNet,
    EffectDb,
    EffectFs,
    EffectEnv,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Edge {
    pub to: NodeId,
    pub kind: EdgeKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalImport {
    pub specifier: String,
    pub clause: String,
    #[serde(default)]
    pub is_type_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Contract {
    pub signature: String,
    #[serde(default)]
    pub behavior_tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SemanticNode {
    pub id: NodeId,
    pub module: ModuleName,
    pub kind: NodeKind,
    pub name: String,
    #[serde(default = "default_ts_lang")]
    pub language: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directive: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub order_rank: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leading_trivia: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub previous_names: Vec<String>,
    #[serde(default)]
    pub exported: bool,
    #[serde(default)]
    pub is_default_export: bool,
    #[serde(default)]
    pub contract: Contract,
    pub body: String,
    #[serde(default)]
    pub edges: Vec<Edge>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_imports: Vec<ExternalImport>,
}

fn default_ts_lang() -> String {
    "ts".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Witness {
    pub id: String,
    pub description: String,
    pub code: String,
    #[serde(default)]
    pub target_nodes: Vec<NodeId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SuperpositionVariant {
    pub patch_id: PatchId,
    pub author: ActorId,
    pub intent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_frontier: Option<FrontierId>,
    pub contract: Contract,
    pub body: String,
    pub edges: Vec<Edge>,
    #[serde(default)]
    pub witnesses: Vec<Witness>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SuperpositionNode {
    pub node_id: NodeId,
    pub base: SemanticNode,
    pub variants: Vec<SuperpositionVariant>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum GraphOp {
    AddNode {
        node: SemanticNode,
    },
    RemoveNode {
        #[serde(rename = "nodeId")]
        node_id: NodeId,
    },
    MutateBody {
        #[serde(rename = "nodeId")]
        node_id: NodeId,
        #[serde(rename = "newBody")]
        new_body: String,
        #[serde(rename = "newEdges")]
        new_edges: Vec<Edge>,
    },
    ChangeContract {
        #[serde(rename = "nodeId")]
        node_id: NodeId,
        #[serde(rename = "newContract")]
        new_contract: Contract,
        #[serde(rename = "newBody")]
        new_body: String,
        #[serde(rename = "newEdges")]
        new_edges: Vec<Edge>,
    },
    RenameSymbol {
        #[serde(rename = "nodeId")]
        node_id: NodeId,
        #[serde(rename = "newName")]
        new_name: String,
    },
    MoveNode {
        #[serde(rename = "nodeId")]
        node_id: NodeId,
        #[serde(rename = "targetModule")]
        target_module: ModuleName,
    },
    ResolveSuperposition {
        #[serde(rename = "nodeId")]
        node_id: NodeId,
        #[serde(rename = "unifiedContract")]
        unified_contract: Contract,
        #[serde(rename = "unifiedBody")]
        unified_body: String,
        #[serde(rename = "unifiedEdges")]
        unified_edges: Vec<Edge>,
        supersedes: Vec<PatchId>,
    },
}

impl GraphOp {
    pub fn target_node_id(&self) -> &str {
        match self {
            GraphOp::AddNode { node } => &node.id,
            GraphOp::RemoveNode { node_id }
            | GraphOp::MutateBody { node_id, .. }
            | GraphOp::ChangeContract { node_id, .. }
            | GraphOp::RenameSymbol { node_id, .. }
            | GraphOp::MoveNode { node_id, .. }
            | GraphOp::ResolveSuperposition { node_id, .. } => node_id,
        }
    }

    pub fn edges(&self) -> &[Edge] {
        match self {
            GraphOp::AddNode { node } => &node.edges,
            GraphOp::MutateBody { new_edges, .. }
            | GraphOp::ChangeContract { new_edges, .. } => new_edges,
            GraphOp::ResolveSuperposition { unified_edges, .. } => unified_edges,
            _ => &[],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryKind {
    ModuleNodes,
    Implementors,
    Callers,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Assumption {
    Contract {
        #[serde(rename = "nodeId")]
        node_id: NodeId,
        #[serde(rename = "expectedContractHash")]
        expected_contract_hash: String,
        #[serde(rename = "expectedSummary")]
        expected_summary: String,
    },
    BehaviorTag {
        #[serde(rename = "nodeId")]
        node_id: NodeId,
        tag: String,
        #[serde(rename = "expectedPresent")]
        expected_present: bool,
    },
    Query {
        query: QueryKind,
        target: String,
        #[serde(rename = "expectedNodeIds")]
        expected_node_ids: Vec<NodeId>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorType {
    Human,
    Agent,
    Synthesizer,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Principal {
    pub actor_id: ActorId,
    pub actor_type: ActorType,
    pub delegated_by: ActorId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CausalPatch {
    pub id: PatchId,
    pub author: ActorId,
    pub intent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_id: Option<String>,
    pub base_frontier: FrontierId,
    #[serde(default)]
    pub parents: Vec<PatchId>,
    #[serde(default)]
    pub assumes: Vec<Assumption>,
    #[serde(default)]
    pub mutates: Vec<GraphOp>,
    #[serde(default)]
    pub witnesses: Vec<Witness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<Principal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(default)]
    pub read_deps: Vec<NodeId>,
    #[serde(default)]
    pub removed_witnesses: Vec<String>,
    #[serde(default)]
    pub human_co_signed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairRelation {
    Commutes,
    Superposition,
    StructuralConflict,
}

impl PairRelation {
    pub fn as_oracle_str(&self) -> &'static str {
        match self {
            PairRelation::Commutes => "commutes",
            PairRelation::Superposition => "superposition",
            PairRelation::StructuralConflict => "structural_conflict",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CausalConflict {
    pub patch_id: PatchId,
    pub caused_by_patch_ids: Vec<PatchId>,
    pub assumption: Assumption,
    pub reason: String,
    pub old_reality: String,
    pub new_reality: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StructuralConflictKind {
    DuplicateName,
    ConcurrentRename,
    ConcurrentMove,
    DeleteVsModify,
    DanglingReference,
    MissingNode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StructuralConflict {
    pub kind: StructuralConflictKind,
    pub node_id: NodeId,
    pub patch_ids: Vec<PatchId>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WitnessResult {
    pub witness_id: String,
    pub description: String,
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationTimings {
    pub projection_ms: f64,
    pub typecheck_ms: f64,
    pub witnesses_ms: f64,
    pub total_ms: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationResult {
    pub ok: bool,
    pub type_errors: Vec<String>,
    pub witness_results: Vec<WitnessResult>,
    pub timings: VerificationTimings,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectedModule {
    pub module_name: ModuleName,
    pub file_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    pub generated_imports: Vec<String>,
    pub code: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectedAsset {
    pub node_id: NodeId,
    pub file_path: String,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComponentOutcome {
    Advanced,
    PartialAdvanced,
    Superposition,
    CausalConflict,
    StructuralConflict,
    VerificationFailed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComponentReport {
    pub patch_ids: Vec<PatchId>,
    pub outcome: ComponentOutcome,
    pub advanced_patch_ids: Vec<PatchId>,
    pub held_patch_ids: Vec<PatchId>,
    pub superpositions: Vec<SuperpositionNode>,
    pub causal_conflicts: Vec<CausalConflict>,
    pub structural_conflicts: Vec<StructuralConflict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<VerificationResult>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SolveReport {
    pub previous_frontier: FrontierId,
    pub new_frontier: FrontierId,
    pub advanced_patch_ids: Vec<PatchId>,
    pub still_pending_patch_ids: Vec<PatchId>,
    pub components: Vec<ComponentReport>,
    pub active_superpositions: Vec<SuperpositionNode>,
    pub active_causal_conflicts: Vec<CausalConflict>,
}

pub type NodeMap = BTreeMap<NodeId, SemanticNode>;
