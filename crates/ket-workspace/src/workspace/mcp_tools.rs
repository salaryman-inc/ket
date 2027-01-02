//! Complete JSON Schema definitions for Ket MCP tools across `--profile agent` and `--profile full`.

use super::McpProfile;
use serde_json::{json, Value};

fn witness_schema() -> Value {
    json!({
        "type": "object",
        "description": "Executable behavioral witness",
        "properties": {
            "id": { "type": "string", "description": "Unique witness identifier" },
            "description": { "type": "string", "description": "Human-readable description of what the witness checks" },
            "code": { "type": "string", "description": "Executable witness code" },
            "targetNodes": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Semantic node IDs targeted by this witness"
            }
        },
        "required": ["id", "description", "code"]
    })
}

fn data_witness_schema() -> Value {
    json!({
        "type": "object",
        "description": "Language-agnostic input/output equivalence witness",
        "properties": {
            "id": { "type": "string", "description": "Unique data witness identifier" },
            "inputJson": { "type": "string", "description": "JSON-encoded input argument payload" },
            "expectedOutputJson": { "type": "string", "description": "JSON-encoded expected output payload" }
        },
        "required": ["id", "inputJson", "expectedOutputJson"]
    })
}

fn counterexample_schema() -> Value {
    json!({
        "type": "object",
        "description": "Captured counterexample trace from a property-based or model-checking probe",
        "properties": {
            "runnerKind": { "type": "string", "description": "Runner kind (e.g. proptest, stateright, hypothesis)" },
            "probeId": { "type": "string", "description": "Behavioral probe identifier" },
            "propertyName": { "type": "string", "description": "Name of the violated property" },
            "seed": { "type": "string", "description": "PRNG seed for reproducing the failure" },
            "minimalInput": { "type": "string", "description": "Minimal shrunk failing input" },
            "steps": {
                "type": "array",
                "items": { "type": "object" },
                "description": "Shrunk counterexample transition steps"
            },
            "shrunk": { "type": "boolean", "description": "Whether the counterexample has been shrunk" },
            "invariantViolated": { "type": "string", "description": "Violated invariant description" },
            "specFile": { "type": "string", "description": "Specification or test file path" },
            "targetNodes": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Affected semantic node IDs"
            },
            "replayCode": { "type": "string", "description": "Deterministic replay code for the counterexample" },
            "rawExcerpt": { "type": "string", "description": "Raw diagnostic excerpt from the failing runner" }
        },
        "required": ["runnerKind"]
    })
}

fn cert_prop(description: &str) -> Value {
    json!({ "type": "object", "description": description })
}

fn cert_ref_prop() -> Value {
    json!({
        "type": "object",
        "description": "Optional compact reference ({ certId, certDigest }) to a previously verified certificate"
    })
}

fn attach_diagnostic_schema_props(mut schema: Value) -> Value {
    if let Some(props) = schema["properties"].as_object_mut() {
        props.insert(
            "explain".to_owned(),
            json!({
                "type": "boolean",
                "description": "When true, include structured semantic decision provenance (changed/affected nodes, test selection paths, reuse/invalidation reasons, conflict scope, resource constraints, uncertainties, and safe remediation) equivalent to CLI --explain"
            }),
        );
        props.insert(
            "verbose".to_owned(),
            json!({
                "type": "boolean",
                "description": "When true, include execution details and timings equivalent to CLI -v/--verbose. Use diagnostics for CLI -vv detail."
            }),
        );
        props.insert(
            "diagnostics".to_owned(),
            json!({
                "type": "boolean",
                "description": "When true, include deep operational diagnostics equivalent to CLI -vv (sandbox telemetry, per-check evidence decisions, workspace state, and caller-scoped service diagnostics)"
            }),
        );
        props.insert(
            "verbosity".to_owned(),
            json!({
                "type": "string",
                "enum": ["normal", "verbose", "diagnostic"],
                "description": "Diagnostic detail level: 'normal' (concise default), 'verbose' (-v execution details and timings), or 'diagnostic' (-vv deep diagnostics)"
            }),
        );
    }
    schema
}

fn status_like_schema() -> Value {
    attach_diagnostic_schema_props(json!({
        "type": "object",
        "properties": {
            "summaryOnly": { "type": "boolean", "description": "When true, return bounded summary counts, recent-N history slices (default 10, omitting secret lifecycle signatures), and workspace metadata without node or witness lists. Workspaces with more than 256 nodes default to summaryOnly: true unless includeNodes, section, limit, or cursor is requested." },
            "includeNodes": { "type": "boolean", "description": "When true, include a bounded page of semantic nodes (default limit 100, max 1000) with deterministic nextCursor pagination. When false, omit nodes like summaryOnly: true." },
            "includeDetails": { "type": "boolean", "description": "When true, return untruncated history-scaled sections (finality, counterexamples, pendingPatches, quarantinedPatches, activeSuperpositions, activeCausalConflicts, registeredWitnesses, and full secretAudit including ML-DSA lifecycle signatures) instead of bounded recent-N slices." },
            "section": {
                "type": "string",
                "enum": ["nodes", "finality", "counterexamples", "pendingPatches", "quarantinedPatches", "activeSuperpositions", "activeCausalConflicts", "registeredWitnesses", "testWitnesses", "secretAudit", "secretLifecycle"],
                "description": "Optional status section to paginate deterministically with limit and cursor (offset:<n>); defaults to nodes when limit or cursor is supplied without section"
            },
            "limit": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum number of items to return per page for deterministic node or section pagination (matching ket_explore)" },
            "cursor": { "type": "string", "description": "Pagination cursor returned in nextCursor from a previous ket_status call" },
            "raw": { "type": "boolean", "description": "When true, return raw SuperpositionNode AST structs instead of rendered code summaries" },
            "actorId": { "type": "string", "description": "Optional actor ID for capability-filtered status" },
            "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate"),
            "certRef": cert_ref_prop()
        }
    }))
}

fn explore_schema() -> Value {
    attach_diagnostic_schema_props(json!({
        "type": "object",
        "properties": {
            "goalQuery":{"type":"string","description":"Search Goal records"},
            "goalStatus":{"type":"string","description":"Filter Goals by lifecycle status"},
            "goalLimit":{"type":"integer","minimum":1,"maximum":1000,"description":"Maximum number of Goal records to include (defaults to 10 prioritized goals unless includeDetails: true)"},
            "goalCursor":{"type":"string","description":"Pagination cursor returned in goalsNextCursor from a previous ket_explore call"},
            "module": { "type": "string", "description": "Optional module prefix or glob filter (e.g. 'pricing', 'src/*')" },
            "file": { "type": "string", "description": "Optional workspace-relative file path, directory prefix, or glob filter (e.g. 'src/pricing.ts', 'src/*.ts')" },
            "kind": { "type": "string", "description": "Optional node kind filter (e.g. 'function', 'struct', 'class', 'type', 'const', 'test', 'resource', 'secret'; comma-separated allowed)" },
            "query": { "type": "string", "description": "Optional case-insensitive substring match against symbol name, signature, module, or file path" },
            "limit": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum number of nodes (or modules when summaryOnly: true) to return per page for deterministic pagination (large workspaces with >256 nodes default to a bounded 100-node page or 50-module index summary when limit is omitted)" },
            "cursor": { "type": "string", "description": "Pagination cursor returned in nextCursor from a previous ket_explore call" },
            "summaryOnly": { "type": "boolean", "description": "When true, return a compact module tree, node counts, and active conflict counts without dumping every node (uses bounded O(1)-meta module-index pagination on large workspaces >256 nodes or >50 modules)" },
            "includeDetails": { "type": "boolean", "description": "When true, return untruncated history-scaled collections (goals, finality, counterexamples, pendingPatches, quarantinedPatches, activeSuperpositions, activeCausalConflicts, registeredWitnesses, and full secretAudit including ML-DSA lifecycle signatures) instead of bounded recent-N slices" },
            "raw": { "type": "boolean", "description": "When true, return raw SuperpositionNode AST structs instead of rendered code summaries" },
            "actorId": { "type": "string", "description": "Optional actor ID for capability-filtered exploration" },
            "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate"),
            "certRef": cert_ref_prop()
        }
    }))
}

fn search_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "query": { "type": "string", "description": "Substring or regex pattern to search across rendered code bodies, symbol names, and signatures" },
            "regex": { "type": "boolean", "description": "When true, interpret query as a bounded regular expression (defaults to false)" },
            "caseSensitive": { "type": "boolean", "description": "When true, match case-sensitively (defaults to false)" },
            "callersOf": { "type": "string", "description": "Find direct and cross-language polyglot callers referencing this symbol alias (module::name) or nodeId" },
            "calleesOf": { "type": "string", "description": "Find direct and cross-language polyglot callees referenced by this symbol alias (module::name) or nodeId" },
            "module": { "type": "string", "description": "Optional module prefix or glob filter" },
            "file": { "type": "string", "description": "Optional file path, prefix, or glob filter" },
            "kind": { "type": "string", "description": "Optional node kind filter (e.g. 'function', 'struct', 'class', 'test', 'resource')" },
            "limit": { "type": "integer", "minimum": 1, "maximum": 200, "description": "Maximum number of matching nodes to return per page (defaults to 50)" },
            "cursor": { "type": "string", "description": "Snapshot-pinned pagination cursor returned in nextCursor from a previous ket_search call" },
            "pinSnapshot": { "type": "boolean", "description": "When true with cursor, continue reading the cursor's historical Frontier snapshot if still retained instead of reporting stale_cursor (defaults to false)" },
            "actorId": { "type": "string", "description": "Optional actor ID for capability-filtered search" },
            "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate"),
            "certRef": cert_ref_prop()
        }
    })
}

fn read_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "nodeId": { "type": "string", "description": "Semantic node ID to read (single-node read, or seed node when combined with depth > 0)" },
            "symbol": { "type": "string", "description": "Symbol alias (name or module::name) to read (single-symbol read, or seed symbol when combined with depth > 0)" },
            "symbols": {
                "type": "array",
                "items": { "type": "string" },
                "minItems": 1,
                "maxItems": 64,
                "description": "Explicit list of symbol aliases (module::name or name) to read together at one consistent Frontier with contracts, callers, verification context, and per-item read tracking"
            },
            "nodeIds": {
                "type": "array",
                "items": { "type": "string" },
                "minItems": 1,
                "maxItems": 64,
                "description": "Explicit list of semantic node IDs to read together at one consistent Frontier with contracts, callers, verification context, and per-item read tracking"
            },
            "file": { "type": "string", "description": "Workspace-relative file path to read as a line-numbered projected file with symbol map" },
            "module": { "type": "string", "description": "Module name to read as a line-numbered projected module with symbol map" },
            "depth": {
                "type": "integer",
                "minimum": 0,
                "maximum": 3,
                "description": "Bounded dependency expansion depth from requested seeds (0 = seeds only, 1..=3 = bounded BFS over visible neighbors; defaults to 0 so simple requests stay cheap)"
            },
            "direction": {
                "type": "string",
                "enum": ["both", "callees", "dependencies", "callers"],
                "description": "Graph traversal direction for bounded dependency expansion when depth > 0 (defaults to 'both')"
            },
            "codeMode": {
                "type": "string",
                "enum": ["all", "seeds", "none"],
                "description": "Code rendering mode for grouped reads: 'all' renders safe code for seeds and expanded neighbors (default), 'seeds' renders code only for seeds and contracts for neighbors, 'none' returns metadata/contracts only"
            },
            "limit": {
                "type": "integer",
                "minimum": 1,
                "maximum": 64,
                "description": "Maximum number of items per page in grouped reads (defaults to 16, max 64)"
            },
            "maxBytes": {
                "type": "integer",
                "minimum": 512,
                "maximum": 262_144,
                "description": "Approximate byte budget for rendered items in a grouped read page (defaults to 65536)"
            },
            "cursor": { "type": "string", "description": "Snapshot-pinned continuation cursor from a previous grouped ket_read nextCursor" },
            "pinSnapshot": { "type": "boolean", "description": "When true with cursor, continue reading the cursor's historical Frontier snapshot if still retained instead of reporting stale_cursor (defaults to false)" },
            "includeContext": { "type": "boolean", "description": "Include direct caller/callee signatures, relevant contracts, linked witnesses, and superposition status (defaults to true)" },
            "raw": { "type": "boolean", "description": "When true, return raw SuperpositionNode AST structs instead of rendered code summaries" },
            "actorId": { "type": "string", "description": "Optional actor ID for capability-filtered or tracked reads" },
            "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate"),
            "certRef": cert_ref_prop(),
            "timestamp": { "type": "integer", "description": "Unix timestamp in seconds required when readSignature is supplied" },
            "readSignature": { "type": "string", "description": "ML-DSA-87 signature over the canonical read payload for tracked reads" }
        }
    })
}

fn text_replacement_schema() -> Value {
    json!({
        "type": "object",
        "description": "Exact unique substring replacement applied sequentially to the target symbol or projected file",
        "properties": {
            "old": { "type": "string", "description": "Exact unique substring to locate in the target source (fails closed if missing or matched more than once)" },
            "new": { "type": "string", "description": "Replacement text substituted for old" }
        },
        "required": ["old", "new"]
    })
}

fn change_item_schema() -> Value {
    json!({
        "type": "object",
        "description": "Single symbol, projected file, or module change entry inside an atomic changes batch",
        "properties": {
            "nodeId": { "type": "string", "description": "Existing target semantic node ID" },
            "symbol": { "type": "string", "description": "Existing target symbol (name or module::name)" },
            "file": { "type": "string", "description": "Workspace-relative projected file path (supports editing existing files or creating a new file with code)" },
            "module": { "type": "string", "description": "Target module name (for adding a new node without nodeId/symbol/file)" },
            "language": { "type": "string", "description": "Language identifier for new nodes or files (defaults to inferred file language or ts)" },
            "code": { "type": "string", "description": "Complete replacement declaration, resource, or file source code (mutually exclusive with edits and patch)" },
            "edits": {
                "type": "array",
                "items": text_replacement_schema(),
                "description": "Ordered exact unique { old, new } replacements applied sequentially (mutually exclusive with code and patch)"
            },
            "patch": { "type": "string", "description": "Strict standard unified diff (@@ -a,b +c,d @@) applied with verbatim context verification (mutually exclusive with code and edits)" }
        }
    })
}

fn check_schema() -> Value {
    attach_diagnostic_schema_props(json!({
        "type": "object",
        "properties": {
            "depsSignature": { "type": "string", "description": "ML-DSA-87 ket_check_deps RPC signature authorizing automatic installation for this exact check" },
            "nonce": { "type": "string", "description": "Unique nonce for depsSignature" },
            "timestamp": { "type": "integer", "description": "Unix seconds for depsSignature" },
            "code": { "type": "string", "description": "Optional edit payload: complete declaration, resource, or file source code to dry-run check (omit all edit fields to run on-demand verification on the current Frontier)" },
            "edits": {
                "type": "array",
                "items": text_replacement_schema(),
                "description": "Optional edit payload: ordered exact unique { old, new } surgical replacements applied to the target symbol or projected file"
            },
            "patch": { "type": "string", "description": "Optional edit payload: strict unified diff (@@ -a,b +c,d @@) applied to the target symbol or projected file" },
            "changes": {
                "type": "array",
                "items": change_item_schema(),
                "description": "Optional edit payload: ordered multi-symbol or multi-file edits compiled into a single atomic CausalPatch (mutually exclusive with top-level code/edits/patch/symbol/nodeId/file/module)"
            },
            "nodeId": { "type": "string", "description": "Target semantic node ID (for edit dry-runs or narrowing on-demand verification to that node and covering tests)" },
            "symbol": { "type": "string", "description": "Target symbol alias (name or module::name) (for edit dry-runs or narrowing on-demand verification to that symbol and covering tests)" },
            "file": { "type": "string", "description": "Workspace-relative projected file path (e.g. 'src/pricing.ts') for edit dry-runs or narrowing on-demand verification to that file and covering tests" },
            "module": { "type": "string", "description": "Target module name (for adding a new node in edit mode or narrowing on-demand verification to that module)" },
            "witnessId": { "type": "string", "description": "On-demand mode: run only this specific registered witness or discovered project test suite ID (fails closed if unknown)" },
            "witnessIds": {
                "type": "array",
                "items": { "type": "string" },
                "description": "On-demand mode: run only these specific registered witness or discovered project test suite IDs (fails closed if any ID is unknown)"
            },
            "testsOnly": { "type": "boolean", "description": "On-demand mode: when true, skip full typechecking and run only selected or relevant witnesses and project test suites" },
            "typecheckOnly": { "type": "boolean", "description": "On-demand mode: when true, run typechecking without executing witnesses or project test suites" },
            "language": { "type": "string", "description": "Language identifier for new nodes in edit mode (defaults to ts)" },
            "intent": { "type": "string", "description": "Optional description of the proposed edit" },
            "sessionId": { "type": "string", "description": "Opaque principal session identifier (edit mode)" },
            "metadata": metadata_schema(),
            "goalId": { "type": "string", "description": "Optional goal identifier evaluated during policy preflight (edit mode)" },
            "baseFrontier": { "type": "string", "description": "Optional base Frontier ID in edit mode (defaults to tracked read frontier or active Frontier)" },
            "parents": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Optional explicit causal parent patch IDs in edit mode"
            },
            "solveMode": {
                "type": "string",
                "enum": ["immediate", "queue"],
                "description": "Target landing mode to preflight in edit mode (defaults to immediate)"
            },
            "solve": { "type": "boolean", "description": "Legacy shorthand for solveMode in edit mode" },
            "fresh": { "type": "boolean", "description": "When true, bypass cached verification results and rerun all required checks from scratch" },
            "targetTrack": { "type": "string", "description": "Target track to check against (defaults to configured tracks.defaultLanding)" },
            "witnesses": {
                "type": "array",
                "items": witness_schema(),
                "description": "Edit mode: optional inline behavioral witnesses to verify alongside the proposed edit"
            },
            "removedWitnesses": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Edit mode: optional witness IDs proposed for removal"
            },
            "injectSecrets": { "type": "boolean", "description": "Whether to check secret injection against allowed secret scopes" },
            "raw": { "type": "boolean", "description": "When true, return raw SuperpositionNode AST structs instead of rendered code summaries" },
            "actorId": { "type": "string", "description": "Optional actor ID for capability-filtered checks (defaults to agent in edit mode)" },
            "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate"),
            "certRef": cert_ref_prop(),
            "cosignerId": { "type": "string", "description": "Optional independent co-signer actor ID" },
            "cosignature": { "type": "string", "description": "Optional ML-DSA-87 co-signature over landing authorization" },
            "cosignerCert": cert_prop("Optional short-lived ML-DSA-87 certificate for the co-signer")
        }
    }))
}

fn metadata_schema() -> Value {
    json!({
        "type":"object",
        "maxProperties":16,
        "propertyNames":{"pattern":"^[!-~]{1,64}$"},
        "additionalProperties":{"type":"string","maxLength":256},
        "description":"Public signed correlation tags. Do not include secrets."
    })
}

fn attach_change_set_schema_props(mut schema: Value) -> Value {
    if let Some(props) = schema["properties"].as_object_mut() {
        props.insert(
            "expectedChangeSetId".to_owned(),
            json!({
                "type": "string",
                "description": "Optional signed ket-change-set-v1 changeSetId for idempotent submission reconciliation"
            }),
        );
        props.insert(
            "expectedCandidateBinding".to_owned(),
            json!({
                "type": "object",
                "description": "Optional CandidateContentBinding digest tying verified candidate contents to submission"
            }),
        );
        props.insert(
            "signedChangeSet".to_owned(),
            json!({
                "type": "object",
                "description": "Client-signed ket-change-set-v1 SignedChangeSet envelope and member patches (required when formatActivation activates v2 writes)"
            }),
        );
    }
    schema
}

fn edit_schema() -> Value {
    attach_diagnostic_schema_props(attach_change_set_schema_props(json!({
        "type": "object",
        "properties": {
            "actorId": { "type": "string", "description": "Authoring actor ID" },
            "code": { "type": "string", "description": "Complete declaration, resource, or file source code (provide exactly one of code, edits, patch, or changes)" },
            "edits": {
                "type": "array",
                "items": text_replacement_schema(),
                "description": "Ordered exact unique { old, new } surgical replacements applied to the target symbol or projected file (provide exactly one of code, edits, patch, or changes)"
            },
            "patch": { "type": "string", "description": "Strict unified diff (@@ -a,b +c,d @@) applied to the target symbol or projected file (provide exactly one of code, edits, patch, or changes)" },
            "changes": {
                "type": "array",
                "items": change_item_schema(),
                "description": "Ordered multi-symbol or multi-file edits compiled into a single atomic CausalPatch (mutually exclusive with top-level code/edits/patch/symbol/nodeId/file/module)"
            },
            "nodeId": { "type": "string", "description": "Existing target semantic node ID (provide nodeId, symbol, file, or module)" },
            "symbol": { "type": "string", "description": "Existing target symbol (name or module::name) (provide nodeId, symbol, file, or module)" },
            "file": { "type": "string", "description": "Workspace-relative projected file path (e.g. 'src/pricing.ts', including creating new code/test/resource files with code)" },
            "module": { "type": "string", "description": "Target module name (required when adding a new node without nodeId, symbol, or file)" },
            "language": { "type": "string", "description": "Language identifier for new nodes (defaults to ts)" },
            "intent": { "type": "string", "description": "Concise description of why this edit is being made" },
            "sessionId": {"type":"string","description":"Opaque principal session identifier"},
            "metadata": metadata_schema(),
            "goalId": { "type": "string", "description": "Optional goal identifier for grouping related edits in ket_story" },
            "baseFrontier": { "type": "string", "description": "Optional base Frontier ID (defaults to tracked read frontier or active Frontier)" },
            "parents": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Optional explicit causal parent patch IDs"
            },
            "solveMode": {
                "type": "string",
                "enum": ["immediate", "queue"],
                "description": "Whether to solve immediately (default) or enqueue the patch"
            },
            "solve": { "type": "boolean", "description": "Legacy shorthand for solveMode (false queues instead of solving immediately)" },
            "fresh": { "type": "boolean", "description": "When true, bypass cached verification results and rerun all required checks from scratch" },
            "targetTrack": { "type": "string", "description": "Target track name (defaults to configured tracks.defaultLanding)" },
            "witnesses": {
                "type": "array",
                "items": witness_schema(),
                "description": "Optional inline behavioral witnesses attached to this patch"
            },
            "removedWitnesses": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Optional witness IDs to remove"
            },
            "raw": { "type": "boolean", "description": "When true, return raw SuperpositionNode AST structs instead of rendered code summaries when a conflict occurs" },
            "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate"),
            "certRef": { "type": "object", "description": "Optional compact reference to a previously verified certificate" },
            "prepareOnly": { "type": "boolean", "description": "When true, returns unsignedPatch and authorization without mutating state" },
            "reconcileOnly": { "type": "boolean", "description": "When true, checks authoritative history for a previously signed operation without mutating state" },
            "operationId": { "type": "string", "description": "Optional client operation identity for idempotent lost-response reconciliation" },
            "expectedPatchId": { "type": "string", "description": "Optional signed patch ID for idempotent submission reconciliation" },
            "expectedPatchDigest": { "type": "string", "description": "Optional signed patch SHA-512 digest for idempotent submission reconciliation" },
            "clientSignature": { "type": "string", "description": "ML-DSA-87 signature over unsignedPatch (required for v1 format when prepareOnly is not true)" },
            "includeBindingContext": { "type": "boolean", "description": "When true with prepareOnly, returns a minimal bindingContext for local verification" },
            "bindingContextVersion": { "type": "integer", "description": "Binding context protocol version" },
            "bindingContextCache": { "type": "object", "description": "Optional frontier binding context cache hint" },
            "cosignerId": { "type": "string", "description": "Optional independent co-signer actor ID for protected edits or gated tracks" },
            "cosignature": { "type": "string", "description": "Optional ML-DSA-87 co-signature over landing authorization" },
            "cosignerCert": cert_prop("Optional short-lived ML-DSA-87 certificate for the co-signer")
        },
        "required": ["actorId"]
    })))
}

fn resolve_schema() -> Value {
    attach_diagnostic_schema_props(attach_change_set_schema_props(json!({
        "type": "object",
        "properties": {
            "actorId": { "type": "string", "description": "Synthesizer actor ID resolving the superposition" },
            "sourceMerge":{"type":"boolean","description":"Reconcile lossless source with the assigned adapter. Requires exact ordered parents and no other resolution mode."},
            "previewText":{"type":"boolean","description":"Return clean text and ordered conflicts with prepareOnly, without preparing a patch"},
            "textMerge": {
                "description": "Merge text using the ordered parent IDs from previewText. Supply one choice per conflicting hunk in preview order, or an empty choices array for a clean merge. Use this mode alone.",
                "type":"object", "required":["strategy","parents","choices"],
                "properties":{
                    "strategy":{"const":"ket-lines-v1"},
                    "parents":{"type":"array","items":{"type":"string"},"minItems":2,"maxItems":2},
                    "choices":{"type":"array","items":{"oneOf":[
                        {"type":"object","required":["take"],"properties":{"take":{"enum":[1,2]}}},
                        {"type":"object","required":["manual"],"properties":{"manual":{"type":"string"}}}
                    ]}}
                }
            },
            "code": { "type": "string", "description": "Unified declaration source code reconciling the competing variants (provide exactly one of code, sourceMerge, textMerge, take, or baseVariant + edits)" },
            "take": { "type": "integer", "minimum": 1, "description": "1-indexed competing variant number to accept directly without re-emitting code (mutually exclusive with code, sourceMerge, textMerge and baseVariant/edits)" },
            "baseVariant": { "type": "integer", "minimum": 1, "description": "1-indexed competing variant number to start from before applying surgical edits (requires edits; mutually exclusive with code, sourceMerge, textMerge and take)" },
            "edits": {
                "type": "array",
                "items": text_replacement_schema(),
                "description": "Ordered exact unique { old, new } surgical replacements applied sequentially to the chosen baseVariant (requires baseVariant)"
            },
            "nodeId": { "type": "string", "description": "Target superposed semantic node ID (provide nodeId or symbol)" },
            "symbol": { "type": "string", "description": "Target superposed symbol (name or module::name) (provide nodeId or symbol)" },
            "sessionId": {"type":"string","description":"Opaque principal session identifier"},
            "metadata": metadata_schema(),
            "goalId": {"type":"string","description":"Goal identifier for ket_story"},
            "rationale": { "type": "string", "description": "Explanation of how the unified code reconciles both variants" },
            "parents": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Optional explicit causal parent patch IDs matching the active superposition variants"
            },
            "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate"),
            "certRef": { "type": "object", "description": "Optional compact reference to a previously verified certificate" },
            "prepareOnly": { "type": "boolean", "description": "When true, returns unsignedPatch and authorization without mutating state" },
            "reconcileOnly": { "type": "boolean", "description": "When true, checks authoritative history for a previously signed operation without mutating state" },
            "operationId": { "type": "string", "description": "Optional client operation identity for idempotent lost-response reconciliation" },
            "expectedPatchId": { "type": "string", "description": "Optional signed patch ID for idempotent submission reconciliation" },
            "expectedPatchDigest": { "type": "string", "description": "Optional signed patch SHA-512 digest for idempotent submission reconciliation" },
            "clientSignature": { "type": "string", "description": "ML-DSA-87 signature over unsignedPatch (required for v1 format when prepareOnly is not true)" },
            "includeBindingContext": { "type": "boolean", "description": "When true with prepareOnly, returns a minimal bindingContext and superposition details" },
            "bindingContextVersion": { "type": "integer", "description": "Binding context protocol version" },
            "bindingContextCache": { "type": "object", "description": "Optional frontier binding context cache hint" },
            "cosignerId": { "type": "string", "description": "Optional independent co-signer actor ID" },
            "cosignature": { "type": "string", "description": "Optional ML-DSA-87 co-signature over landing authorization" },
            "cosignerCert": cert_prop("Optional short-lived ML-DSA-87 certificate for the co-signer")
        },
        "required": ["actorId"]
    })))
}

fn proposal_tool(action: &str, description: &str) -> Value {
    let mut properties = json!({
        "slug":{"type":"string","description":"Proposal slug"},
        "actorId":{"type":"string","description":"Signing actor ID"},
        "cert":cert_prop("Optional actor certificate"),
        "prepareOnly":{"type":"boolean","description":"Prepare a signed RPC action"},
        "signature":{"type":"string","description":"ML-DSA-87 signature"},
        "nonce":{"type":"string","description":"Single-use nonce"},
        "timestamp":{"type":"integer","description":"Signed Unix timestamp"},
        "after":{"type":"integer","minimum":0,"description":"Exclusive per-proposal replay cursor"}
    });
    let mut required = vec!["slug", "actorId"];
    if action == "inspect" {
        properties["diffRevision"] =
            json!({"type":"integer","description":"Include semantic changes for this revision"});
    } else {
        properties["expectedRevision"] = json!({"type":"integer","minimum":1,"description":"Current revision observed by the caller"});
        required.push("expectedRevision");
    }
    if action == "revise" {
        properties["patchIds"] = json!({"type":"array","items":{"type":"string"},"description":"Ordered accepted patch IDs"});
        properties["goalId"] =
            json!({"type":"string","description":"Select landed patches by Goal"});
        properties["baseTrack"] = json!({"type":"string","description":"Destination Track"});
    }
    if action == "review" {
        properties["decision"] = json!({"type":"string","enum":["request_changes","reject"],"description":"Review decision"});
        properties["instructions"] =
            json!({"type":"string","description":"Actionable instructions for the proposer"});
        required.push("decision");
    }
    json!({"name":format!("ket_proposal_{action}"),"description":description,"inputSchema":{"type":"object","properties":properties,"required":required}})
}

fn goal_tool(action: &str) -> Value {
    let mut props = json!({
        "goalId": {"type":"string","description":"Goal slug"},
        "actorId": {"type":"string","description":"Signing actor"},
        "signature": {"type":"string","description":"Signed action"},
        "nonce": {"type":"string","description":"Prepared action nonce"},
        "timestamp": {"type":"integer","description":"Prepared UNIX timestamp"},
        "prepareOnly": {"type":"boolean","description":"Return signing payload"},
        "cert": cert_prop("Signing certificate")
    });
    let mut required = vec!["goalId", "actorId"];
    if action == "create" {
        required.push("title");
        props["title"] = json!({"type":"string","description":"Goal title"});
        props["description"] = json!({"type":"string","description":"Goal description"});
        props["targetTracks"] =
            json!({"type":"array","description":"Intended destinations","items":{"type":"string"}});
        props["metadata"] =
            json!({"type":"object","description":"Issue links and other annotations"});
    } else if action == "revert" {
        required.push("track");
        props["track"] = json!({"type":"string","description":"Destination to revert"});
    }
    json!({
        "name": format!("ket_goal_{action}"),
        "description": format!("Sign a Goal {action} action"),
        "inputSchema": {"type":"object","required":required,"properties":props}
    })
}

fn changes_schema() -> Value {
    attach_diagnostic_schema_props(json!({
        "type": "object",
        "properties": {
            "goalId": { "type": "string", "description": "Optional Goal ID scope filter for changes and snapshots" },
            "track": { "type": "string", "description": "Optional Track name scope filter for changes and snapshots" },
            "symbol": { "type": "string", "description": "Optional single symbol alias (module::name or name) scope filter" },
            "symbols": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Optional list of symbol aliases (module::name or name) to scope changes and snapshots"
            },
            "nodeId": { "type": "string", "description": "Optional single semantic node ID scope filter" },
            "nodeIds": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Optional list of semantic node IDs to scope changes and snapshots"
            },
            "module": { "type": "string", "description": "Optional module prefix or glob scope filter" },
            "sinceCursor": { "type": "string", "description": "Opaque resumable event cursor (evt:v1:<streamEpoch>:<policyHash>:<seq>) returned by a previous ket_changes or resource read; distinct from a semantic Frontier" },
            "sinceSeq": { "type": "integer", "minimum": 0, "description": "Optional numeric event sequence cursor when resuming within the current streamEpoch" },
            "sinceFrontier": { "type": "string", "description": "Optional known semantic Frontier ID (e.g. F1) to compute authorized changed nodes since that Frontier" },
            "sinceMerkleRoot": { "type": "string", "description": "Optional Merkle root of sinceFrontier used to detect rewritten or incompatible history" },
            "includeCode": { "type": "boolean", "description": "Include caller-safe rendered code for changed or snapshot nodes (defaults to true)" },
            "includeEvents": { "type": "boolean", "description": "Include scoped verification, Proposal, Goal, Track, and superposition event records (defaults to true)" },
            "includeSnapshot": { "type": "boolean", "description": "Return a bounded paginated authorized snapshot of the watched scope at the current Frontier and event cursor for bootstrap or reset recovery" },
            "limit": { "type": "integer", "minimum": 1, "maximum": 200, "description": "Maximum changed nodes, snapshot nodes, or events per page (defaults to 32, max 200)" },
            "maxBytes": { "type": "integer", "minimum": 512, "maximum": 262_144, "description": "Approximate byte budget per response page (defaults to 65536)" },
            "pageCursor": { "type": "string", "description": "Snapshot-pinned continuation cursor returned in nextPageCursor for bounded pagination" },
            "actorId": { "type": "string", "description": "Optional actor ID for capability-filtered changes (rechecked on every call)" },
            "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate")
        }
    }))
}

/// Return MCP tool definitions with strict JSON Schema `inputSchema` for `profile`.
pub(super) fn tool_definitions(profile: McpProfile) -> Vec<Value> {
    if profile == McpProfile::Agent {
        return vec![
            json!({
                "name": "ket_explore",
                "description": "Explore semantic graph nodes, Frontier status & active superpositions with optional filters, pagination, or summaryOnly view",
                "inputSchema": explore_schema()
            }),
            json!({
                "name": "ket_search",
                "description": "Search rendered code bodies, symbols, and signatures by substring/regex or traverse direct and polyglot callers/callees with snapshot-pinned pagination",
                "inputSchema": search_schema()
            }),
            json!({
                "name": "ket_read",
                "description": "Read a single node (nodeId/symbol), a grouped multi-symbol/node context with bounded dependency expansion and snapshot-pinned pagination (symbols/nodeIds/depth/cursor), or a projected file/module view (file/module)",
                "inputSchema": read_schema()
            }),
            json!({
                "name": "ket_changes",
                "description": "Fetch bounded, paginated, capability-filtered deltas or recovery snapshots scoped by Goal, Track, symbol, or module since an event cursor and/or semantic Frontier, including verification and Proposal changes without Frontier advance",
                "inputSchema": changes_schema()
            }),
            json!({
                "name": "ket_check",
                "description": "Run on-demand typechecking and tests on the live Frontier (call with {} or filter by symbol/nodeId/file/module/witnessId/testsOnly/typecheckOnly) or dry-run check a proposed edit/changes batch",
                "inputSchema": check_schema()
            }),
            json!({
                "name": "ket_land",
                "description": "Prepare a single edit (code/edits/patch on symbol/nodeId/file/module) or atomic changes batch with prepareOnly, then submit or queue it with a clientSignature over unsignedPatch",
                "inputSchema": edit_schema()
            }),
            json!({
                "name": "ket_resolve",
                "description": "Resolve an A ⊕ B superposition by accepting a variant (take), editing a variant (baseVariant + edits), merging declarations (sourceMerge), merging text hunks (previewText then textMerge), or supplying unified code",
                "inputSchema": resolve_schema()
            }),
        ];
    }

    vec![
        goal_tool("create"),
        goal_tool("complete"),
        goal_tool("revert"),
        json!({
            "name": "ket_status",
            "description": "Inspect Frontier, node/module/asset counts, bounded recent-N history slices (superpositions, conflicts, pending/quarantined patches, finality, counterexamples, witnesses, secret audit) & SHA-512 log integrity; supports section and node pagination (limit/cursor) and includeDetails",
            "inputSchema": status_like_schema()
        }),
        json!({
            "name": "ket_list_nodes",
            "description": "List semantic nodes in the active Frontier with O(limit) module-indexed pagination (inline up to 256 nodes, default 100-node page on larger workspaces)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum number of nodes to return per page (large workspaces with >256 visible nodes default to 100 when omitted)" },
                    "cursor": { "type": "string", "description": "Pagination cursor returned in nextCursor from a previous ket_list_nodes call (offset:<n>)" },
                    "actorId": { "type": "string", "description": "Optional actor ID for capability-filtered node listing" },
                    "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate"),
                    "certRef": cert_ref_prop()
                }
            }
        }),
        json!({
            "name": "ket_search",
            "description": "Search rendered code bodies, symbols, and signatures by substring/regex or traverse direct and polyglot callers/callees with snapshot-pinned pagination",
            "inputSchema": search_schema()
        }),
        json!({
            "name": "ket_read",
            "description": "Read a single node (nodeId/symbol), a grouped multi-symbol/node context with bounded dependency expansion and snapshot-pinned pagination (symbols/nodeIds/depth/cursor), or a projected file/module view (file/module)",
            "inputSchema": read_schema()
        }),
        json!({
            "name": "ket_changes",
            "description": "Fetch bounded, paginated, capability-filtered deltas or recovery snapshots scoped by Goal, Track, symbol, or module since an event cursor and/or semantic Frontier, including verification and Proposal changes without Frontier advance",
            "inputSchema": changes_schema()
        }),
        json!({
            "name": "ket_diff",
            "description": "Inspect semantic diff between frontiers subject to read capabilities",
            "inputSchema": attach_diagnostic_schema_props(json!({
                "type": "object",
                "properties": {
                    "fromFrontier": { "type": "string", "description": "Starting Frontier ID (defaults to F0)" },
                    "toFrontier": { "type": "string", "description": "Ending Frontier ID (defaults to active Frontier)" },
                    "actorId": { "type": "string", "description": "Optional actor ID for capability-filtered diff" },
                    "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate")
                }
            }))
        }),
        json!({
            "name": "ket_check",
            "description": "Run on-demand typechecking and tests on the live Frontier (call with {} or filter by symbol/nodeId/file/module/witnessId/testsOnly/typecheckOnly) or dry-run check a proposed edit/changes batch",
            "inputSchema": check_schema()
        }),
        json!({
            "name": "ket_edit",
            "description": "Prepare a single edit (code/edits/patch on symbol/nodeId/file/module) or atomic changes batch with prepareOnly, then submit or queue it with a clientSignature over unsignedPatch",
            "inputSchema": edit_schema()
        }),
        json!({
            "name": "ket_solve",
            "description": "Solve queued patches component-by-component",
            "inputSchema": attach_diagnostic_schema_props(json!({
                "type": "object",
                "properties": {
                    "actorId": { "type": "string", "description": "Actor ID invoking the solver (also accepts requesterId)" },
                    "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate"),
                    "prepareOnly": { "type": "boolean", "description": "Return canonical RPC action payload for client-side ML-DSA-87 signing" },
                    "signature": { "type": "string", "description": "ML-DSA-87 signature over the canonical RPC action payload" },
                    "nonce": { "type": "string", "description": "Single-use replay-protection nonce from prepareOnly" },
                    "timestamp": { "type": "integer", "description": "Unix timestamp in seconds bound to the signature" }
                },
                "required": ["actorId"]
            }))
        }),
        json!({
            "name": "ket_resolve_superposition",
            "description": "Resolve an active A ⊕ B superposition using a variant, edits, unified code, sourceMerge, or text hunks (previewText then textMerge)",
            "inputSchema": resolve_schema()
        }),
        json!({
            "name": "ket_withdraw",
            "description": "Withdraw a pending patch",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "patchId": { "type": "string", "description": "Pending or quarantined patch ID to withdraw" },
                    "actorId": { "type": "string", "description": "Actor ID requesting withdrawal (also accepts requesterId)" },
                    "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate"),
                    "prepareOnly": { "type": "boolean", "description": "Return canonical RPC action payload for client-side ML-DSA-87 signing" },
                    "signature": { "type": "string", "description": "ML-DSA-87 signature over the canonical RPC action payload" },
                    "nonce": { "type": "string", "description": "Single-use replay-protection nonce from prepareOnly" },
                    "timestamp": { "type": "integer", "description": "Unix timestamp in seconds bound to the signature" }
                },
                "required": ["patchId", "actorId"]
            }
        }),
        json!({
            "name": "ket_story",
            "description": "Read intent-grouped narrative entries for a goalId",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "goalId": { "type": "string", "description": "Goal identifier to query narrative entries for" },
                    "sessionId": {"type":"string","description":"Match this principal session"},
                    "metadata": metadata_schema(),
                    "actorId": { "type": "string", "description": "Optional actor ID for capability-filtered entries" },
                    "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate")
                },
                "required": ["goalId"]
            }
        }),
        json!({
            "name":"ket_releases",
            "description":"List bounded/paginated signed release summaries (default recent 10) or inspect one label without private notes or metadata",
            "inputSchema":{
                "type":"object",
                "properties":{
                    "label":{"type":"string","description":"Exact release label to inspect"},
                    "limit":{"type":"integer","minimum":1,"maximum":1000,"description":"Maximum number of release summaries per page (default 10)"},
                    "cursor":{"type":"string","description":"Pagination cursor returned in nextCursor (offset:<n>)"},
                    "includeDetails":{"type":"boolean","description":"When true, return all release summaries without default recent-10 truncation"}
                }
            }
        }),
        json!({
            "name": "ket_tracks",
            "description": "List configured tracks, integration graph, gates, and bounded/paginated proposals & lifecycle events",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "section": { "type": "string", "enum": ["tracks", "proposals", "emittedEvents"], "description": "Optional section to paginate deterministically with limit and cursor" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum number of items per section/page (default 10 when includeDetails is false)" },
                    "cursor": { "type": "string", "description": "Pagination cursor returned in nextCursor (offset:<n>)" },
                    "includeDetails": { "type": "boolean", "description": "When true, return untruncated tracks, proposals, emittedEvents, and per-track/per-proposal patchIds" }
                }
            }
        }),
        json!({
            "name": "ket_track_show",
            "description": "Inspect one track's Frontier label, integration graph, gates, and secret scope binding",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Track name to inspect" }
                },
                "required": ["name"]
            }
        }),
        json!({
            "name": "ket_track_create",
            "description": "Create a new project track with declarative gates (requires canManagePolicy + ML-DSA-87 signature)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "New track name" },
                    "actorId": { "type": "string", "description": "Authorized operator actor ID holding canManagePolicy" },
                    "fromTrack": { "type": "string", "description": "Optional existing track whose patches seed the new track" },
                    "integrateFrom": { "type": "array", "items": { "type": "string" }, "description": "Allowed upstream tracks in the integration DAG" },
                    "requireApproval": { "type": "boolean", "description": "Require independent approval (approver != author)" },
                    "minVerificationTier": { "type": "string", "enum": ["none", "self_attested", "runner_attested"], "description": "Minimum verification attestation tier" },
                    "secretScope": { "type": "string", "description": "Confidentiality scope binding (defaults to secrets/<track>; pass \"none\" to disable)" },
                    "protected": { "type": "boolean", "description": "Prevent accidental deletion via ket track delete" },
                    "initSecretScope": { "type": "boolean", "description": "Initialize the configured secretScope in .ket/keyring.json" },
                    "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate"),
                    "prepareOnly": { "type": "boolean", "description": "Return canonical RPC action payload for client-side ML-DSA-87 signing" },
                    "signature": { "type": "string", "description": "ML-DSA-87 signature over the canonical RPC action payload" },
                    "nonce": { "type": "string", "description": "Single-use replay-protection nonce from prepareOnly" },
                    "timestamp": { "type": "integer", "description": "Unix timestamp in seconds bound to the signature" }
                },
                "required": ["name", "actorId"]
            }
        }),
        json!({
            "name": "ket_track_update",
            "description": "Update declarative gates on an existing track (requires canManagePolicy + ML-DSA-87 signature)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Existing track name to update" },
                    "actorId": { "type": "string", "description": "Authorized operator actor ID holding canManagePolicy" },
                    "requireApproval": { "type": "boolean", "description": "Require independent approval (approver != author)" },
                    "integrateFrom": { "type": "array", "items": { "type": "string" }, "description": "Allowed upstream tracks in the integration DAG (empty array clears)" },
                    "minVerificationTier": { "type": "string", "enum": ["none", "self_attested", "runner_attested"], "description": "Minimum verification attestation tier" },
                    "secretScope": { "type": "string", "description": "Updated confidentiality scope binding (\"none\" disables, \"default\" resets)" },
                    "protected": { "type": "boolean", "description": "Prevent accidental deletion" },
                    "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate"),
                    "prepareOnly": { "type": "boolean", "description": "Return canonical RPC action payload for client-side ML-DSA-87 signing" },
                    "signature": { "type": "string", "description": "ML-DSA-87 signature over the canonical RPC action payload" },
                    "nonce": { "type": "string", "description": "Single-use replay-protection nonce from prepareOnly" },
                    "timestamp": { "type": "integer", "description": "Unix timestamp in seconds bound to the signature" }
                },
                "required": ["name", "actorId"]
            }
        }),
        json!({
            "name": "ket_track_set_default",
            "description": "Set defaultLanding and/or defaultProposalBase tracks (requires canManagePolicy + ML-DSA-87 signature)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "defaultLanding": { "type": "string", "description": "Default landing track name" },
                    "defaultProposalBase": { "type": "string", "description": "Default proposal base track name" },
                    "actorId": { "type": "string", "description": "Authorized operator actor ID holding canManagePolicy" },
                    "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate"),
                    "prepareOnly": { "type": "boolean", "description": "Return canonical RPC action payload for client-side ML-DSA-87 signing" },
                    "signature": { "type": "string", "description": "ML-DSA-87 signature over the canonical RPC action payload" },
                    "nonce": { "type": "string", "description": "Single-use replay-protection nonce from prepareOnly" },
                    "timestamp": { "type": "integer", "description": "Unix timestamp in seconds bound to the signature" }
                },
                "required": ["actorId"]
            }
        }),
        json!({
            "name": "ket_track_delete",
            "description": "Delete a non-protected, non-default track not targeted by open proposals (requires canManagePolicy + ML-DSA-87 signature)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Track name to delete" },
                    "actorId": { "type": "string", "description": "Authorized operator actor ID holding canManagePolicy" },
                    "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate"),
                    "prepareOnly": { "type": "boolean", "description": "Return canonical RPC action payload for client-side ML-DSA-87 signing" },
                    "signature": { "type": "string", "description": "ML-DSA-87 signature over the canonical RPC action payload" },
                    "nonce": { "type": "string", "description": "Single-use replay-protection nonce from prepareOnly" },
                    "timestamp": { "type": "integer", "description": "Unix timestamp in seconds bound to the signature" }
                },
                "required": ["name", "actorId"]
            }
        }),
        proposal_tool(
            "inspect",
            "Inspect revision history, gates and replay feedback",
        ),
        proposal_tool(
            "revise",
            "Submit a replacement revision for automatic verification and integration",
        ),
        proposal_tool("review", "Request changes or reject an open proposal"),
        proposal_tool("withdraw", "Withdraw an open proposal"),
        proposal_tool("verify", "Run required checks for the current revision"),
        json!({
            "name": "ket_proposal_create",
            "description": "Submit a Proposal for automatic integration when policy, review and verification pass",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "complete":{"type":"boolean","description":"Explicitly complete the selected Goal"}, "goalId": {"type":"string","description":"Select landed patches by Goal"},
                    "slug": { "type": "string", "description": "Unique URL-safe slug for the new Proposal" },
                    "actorId": { "type": "string", "description": "Creator actor ID (also accepts author)" },
                    "baseTrack": { "type": "string", "description": "Base track name (defaults to configured tracks.defaultProposalBase)" },
                    "patchIds": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Patch IDs to include in the proposal"
                    },
                    "changeSetIds": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Immutable ket-change-set-v1 changeSetIds to reference without consolidating signatures"
                    },
                    "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate"),
                    "prepareOnly": { "type": "boolean", "description": "Return canonical RPC action payload for client-side ML-DSA-87 signing" },
                    "signature": { "type": "string", "description": "ML-DSA-87 signature over the canonical RPC action payload" },
                    "nonce": { "type": "string", "description": "Single-use replay-protection nonce from prepareOnly" },
                    "timestamp": { "type": "integer", "description": "Unix timestamp in seconds bound to the signature" }
                },
                "required": ["slug", "actorId"]
            }
        }),
        json!({
            "name": "ket_proposal_combine",
            "description": "Algebraically combine multiple proposals onto a shared base track",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "slug": { "type": "string", "description": "Unique slug for the combined Proposal" },
                    "sourceSlugs": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Existing proposal slugs to combine"
                    },
                    "actorId": { "type": "string", "description": "Creator actor ID (also accepts author)" },
                    "baseTrack": { "type": "string", "description": "Optional shared base track name" },
                    "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate"),
                    "prepareOnly": { "type": "boolean", "description": "Return canonical RPC action payload for client-side ML-DSA-87 signing" },
                    "signature": { "type": "string", "description": "ML-DSA-87 signature over the canonical RPC action payload" },
                    "nonce": { "type": "string", "description": "Single-use replay-protection nonce from prepareOnly" },
                    "timestamp": { "type": "integer", "description": "Unix timestamp in seconds bound to the signature" }
                },
                "required": ["slug", "sourceSlugs", "actorId"]
            }
        }),
        json!({
            "name": "ket_proposal_approve",
            "description": "Authorize this revision. The final passing gate integrates automatically",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "expectedRevision":{"type":"integer","description":"Required after resubmission"},
                    "slug": { "type": "string", "description": "Proposal slug to approve" },
                    "approverId": { "type": "string", "description": "Independent approver actor ID" },
                    "targetTrack": { "type": "string", "description": "Target track name (defaults to the proposal baseTrack)" },
                    "expectedIntegrationContextDigestSha512": { "type": "string", "description": "Reject if integration requirements changed after preparation" },
                    "approvalVersion": { "type": "integer", "description": "Optional approval protocol version (3 for ket-proposal-approve-v3)" },
                    "approverCert": cert_prop("Optional short-lived ML-DSA-87 certificate for the approver"),
                    "cert": cert_prop("Optional short-lived ML-DSA-87 certificate for the approver"),
                    "prepareOnly": { "type": "boolean", "description": "Return canonical proposal approval payload for client-side signing" },
                    "approverSignature": { "type": "string", "description": "ML-DSA-87 signature over the canonical proposal approval payload" },
                    "nonce": { "type": "string", "description": "Single-use replay-protection nonce from prepareOnly" },
                    "timestamp": { "type": "integer", "description": "Unix timestamp in seconds bound to the signature" }
                },
                "required": ["slug", "approverId"]
            }
        }),
        json!({
            "name": "ket_integrate",
            "description": "Integrate a source track or approved proposal into a destination track while preserving destination-only work",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "toTrack": { "type": "string", "description": "Destination track name (defaults to proposal baseTrack or defaultProposalBase)" },
                    "fromTrack": { "type": "string", "description": "Source track name when integrating directly" },
                    "proposalSlug": { "type": "string", "description": "Proposal slug to integrate instead of fromTrack" },
                    "integratedBy": { "type": "string", "description": "Integrating principal actor ID (provide integratedBy or actorId)" },
                    "actorId": { "type": "string", "description": "Alias for integratedBy" },
                    "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate"),
                    "prepareOnly": { "type": "boolean", "description": "Return canonical RPC action payload for client-side ML-DSA-87 signing" },
                    "signature": { "type": "string", "description": "ML-DSA-87 signature over the canonical RPC action payload" },
                    "nonce": { "type": "string", "description": "Single-use replay-protection nonce from prepareOnly" },
                    "timestamp": { "type": "integer", "description": "Unix timestamp in seconds bound to the signature" }
                }
            }
        }),
        json!({
            "name":"ket_security_response",
            "description":"Prepare or submit a signed patch hold, release or temporary independent approval requirement",
            "inputSchema":{"type":"object","required":["requesterId","action","target"],"properties":{
                "requesterId":{"description":"Independent reviewer","type":"string"},"action":{"description":"Restriction to apply or lift","type":"string","enum":["quarantine","release","step-up","step-up-cert"]},"target":{"description":"Patch, actor or certificate identifier","type":"string"},
                "expiresAt":{"description":"Absolute Unix expiry in seconds for step-up","type":"integer"},"prepareOnly":{"description":"Prepare canonical bytes for signing","type":"boolean"},"nonce":{"description":"Single-use action nonce","type":"string"},"timestamp":{"description":"Signed Unix timestamp","type":"integer"},"signature":{"description":"ML-DSA-87 signature","type":"string"},"cert":cert_prop("Requester certificate")
            }}
        }),
        json!({
            "name": "ket_excise_actor",
            "description": "Excise a compromised actor, goal, selected patch IDs, or change sets via transitive causal taint tracing while preserving unaffected siblings and signed audit evidence",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "wholeGoals":{"type":"boolean","description":"Seed all Goals touched by the actor"},
                    "goalId":{"type":"string","description":"Abort this Goal instead of excising an actor"},
                    "patchIds":{"type":"array","items":{"type":"string"},"description":"Selected patch IDs to excise surgically"},
                    "changeSetIds":{"type":"array","items":{"type":"string"},"description":"Selected change-set IDs to excise surgically"},
                    "additionalPatchIds":{"type":"array","items":{"type":"string"},"description":"Explicit additional unsafe-dependent patch IDs authorized for removal"},
                    "reason":{"type":"string","description":"Explicit reason bound into the signed excision record (required for selected patch or change-set excision)"},
                    "unsafeDependentPolicy":{"type":"string","enum":["block","quarantine"],"description":"Whether to block with an explicit additional-removals plan (default) or quarantine unsafe dependents"},
                    "planId":{"type":"string","description":"Dry-run plan digest rechecked atomically under workspace lock"},
                    "dryRun":{"description":"Preview exact partition, unaffected siblings, invariant conflicts, and approval impact without excising history","type":"boolean"},
                    "actorId": { "type": "string", "description": "Compromised actor ID to excise" },
                    "requesterId": { "type": "string", "description": "Independent authorized requester actor ID" },
                    "requesterCert": cert_prop("Optional short-lived ML-DSA-87 certificate for the requester"),
                    "cert": cert_prop("Optional short-lived ML-DSA-87 certificate for the requester"),
                    "prepareOnly": { "type": "boolean", "description": "Return canonical RPC action payload for client-side ML-DSA-87 signing" },
                    "requesterSignature": { "type": "string", "description": "ML-DSA-87 signature over the canonical excision payload" },
                    "nonce": { "type": "string", "description": "Single-use replay-protection nonce from prepareOnly" },
                    "timestamp": { "type": "integer", "description": "Unix timestamp in seconds bound to the signature" }
                },
                "required": ["requesterId"],
                "anyOf":[{"required":["goalId"]},{"required":["actorId"]},{"required":["patchIds"]},{"required":["changeSetIds"]}]
            }
        }),
        json!({
            "name": "ket_metrics",
            "description": "Return dogfood telemetry summary",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }),
        json!({
            "name": "ket_config",
            "description": "Inspect effective configuration settings, sources, defaults, and governing policy constraints without exposing secrets or restricted paths",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["list", "get", "explain"],
                        "description": "Inspection action (defaults to 'list')"
                    },
                    "key": {
                        "type": "string",
                        "description": "Canonical setting key (required for 'get', optional for 'explain')"
                    },
                    "scope": {
                        "type": "string",
                        "enum": ["default", "machine", "user", "repository", "lens", "env", "flag"],
                        "description": "Optional scope filter for 'list'"
                    }
                }
            }
        }),
        json!({
            "name": "ket_readiness",
            "description": "Run bounded, non-mutating workspace readiness and environment preflight checks before allocating an agent (toolchains, dependencies, runners, scoped rights, sync freshness, disk, memory, and optional #354 filesystem probe hook)",
            "inputSchema": attach_diagnostic_schema_props(json!({
                "type": "object",
                "properties": {
                    "actorId": { "type": "string", "description": "Optional actor ID to evaluate scoped rights for (bound to the authenticated caller in service mode)" },
                    "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate"),
                    "certRef": cert_ref_prop(),
                    "lensDir": { "type": "string", "description": "Optional local lens directory path to inspect for frontier drift" },
                    "targetTrack": { "type": "string", "description": "Optional target track for behavioral probe readiness" },
                    "offline": { "type": "boolean", "description": "When true, evaluate explicitly in offline mode without expecting network reachability" },
                    "requireFreshRemote": { "type": "boolean", "description": "When true, treat unverified remote freshness as a blocking prerequisite" },
                    "includeFilesystemProbe": { "type": "boolean", "description": "When true, opt in to an explicit #353 disposable-file copy-on-write probe via the reusable #354 hook (defaults to false so readiness is strictly non-mutating)" },
                    "cacheDir": { "type": "string", "description": "Optional cache directory for filesystem capability evaluation" },
                    "projectionDir": { "type": "string", "description": "Optional projection destination directory for filesystem capability evaluation" }
                }
            }))
        }),
        json!({
            "name": "ket_migration_register",
            "description": "Register a node or module bilingual migration pair (old -> new)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "actorId": { "type": "string", "description": "Authorized actor ID (also accepts requesterId)" },
                    "targetLang": { "type": "string", "description": "Target language identifier for migration" },
                    "nodeId": { "type": "string", "description": "Source semantic node ID (provide nodeId, symbol, or module)" },
                    "symbol": { "type": "string", "description": "Source symbol alias (provide nodeId, symbol, or module)" },
                    "module": { "type": "string", "description": "Source module name for batch registration when nodeId and symbol are omitted" },
                    "targetNodeId": { "type": "string", "description": "Optional paired target twin node ID" },
                    "targetSymbol": { "type": "string", "description": "Optional paired target twin symbol alias" },
                    "targetModule": { "type": "string", "description": "Optional paired target module name for module registration" },
                    "dataWitnesses": {
                        "type": "array",
                        "items": data_witness_schema(),
                        "description": "Optional language-agnostic input/output data witnesses"
                    },
                    "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate"),
                    "prepareOnly": { "type": "boolean", "description": "Return canonical RPC action payload for client-side ML-DSA-87 signing" },
                    "signature": { "type": "string", "description": "ML-DSA-87 signature over the canonical RPC action payload" },
                    "nonce": { "type": "string", "description": "Single-use replay-protection nonce from prepareOnly" },
                    "timestamp": { "type": "integer", "description": "Unix timestamp in seconds bound to the signature" }
                },
                "required": ["actorId", "targetLang"]
            }
        }),
        json!({
            "name": "ket_migration_verify",
            "description": "Run or record differential equivalence verification for a migrating node",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "actorId": { "type": "string", "description": "Authorized actor ID (also accepts requesterId)" },
                    "nodeId": { "type": "string", "description": "Source migrating node ID (provide nodeId or symbol)" },
                    "symbol": { "type": "string", "description": "Source migrating symbol alias (provide nodeId or symbol)" },
                    "passed": { "type": "boolean", "description": "Optional manual equivalence override (requires privileged capability)" },
                    "note": { "type": "string", "description": "Optional verification note" },
                    "witnesses": {
                        "type": "array",
                        "items": witness_schema(),
                        "description": "Optional additional behavioral witnesses to run"
                    },
                    "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate"),
                    "prepareOnly": { "type": "boolean", "description": "Return canonical RPC action payload for client-side ML-DSA-87 signing" },
                    "signature": { "type": "string", "description": "ML-DSA-87 signature over the canonical RPC action payload" },
                    "nonce": { "type": "string", "description": "Single-use replay-protection nonce from prepareOnly" },
                    "timestamp": { "type": "integer", "description": "Unix timestamp in seconds bound to the signature" }
                },
                "required": ["actorId"]
            }
        }),
        json!({
            "name": "ket_migration_status",
            "description": "Inspect bilingual migration status, staleness, and dependency blockers",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "nodeId": { "type": "string", "description": "Optional source node ID filter" },
                    "symbol": { "type": "string", "description": "Optional source symbol alias filter" }
                }
            }
        }),
        json!({
            "name": "ket_migration_cutover",
            "description": "Perform bottom-up safe cutover once equivalence and dependency prerequisites hold",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "actorId": { "type": "string", "description": "Authorized actor ID (also accepts requesterId)" },
                    "nodeId": { "type": "string", "description": "Source migrating node ID to cut over (provide nodeId, symbol, or module)" },
                    "symbol": { "type": "string", "description": "Source migrating symbol alias (provide nodeId, symbol, or module)" },
                    "module": { "type": "string", "description": "Source module name for module-wide cutover when nodeId and symbol are omitted" },
                    "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate"),
                    "prepareOnly": { "type": "boolean", "description": "Return canonical RPC action payload for client-side ML-DSA-87 signing" },
                    "signature": { "type": "string", "description": "ML-DSA-87 signature over the canonical RPC action payload" },
                    "nonce": { "type": "string", "description": "Single-use replay-protection nonce from prepareOnly" },
                    "timestamp": { "type": "integer", "description": "Unix timestamp in seconds bound to the signature" }
                },
                "required": ["actorId"]
            }
        }),
        json!({
            "name": "ket_pin_counterexample",
            "description": "Pin a captured model-checker or property-based counterexample trace as a fast deterministic Layer-1 regression witness",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "actorId": { "type": "string", "description": "Actor ID pinning the regression witness" },
                    "patchId": { "type": "string", "description": "Patch ID whose captured counterexample should be pinned" },
                    "witnessId": { "type": "string", "description": "Probe or witness ID to look up, or explicit ID for the new witness" },
                    "source": { "type": "string", "description": "Source identifier (patch ID, probe ID, or property name)" },
                    "counterexample": counterexample_schema(),
                    "targetNodes": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Target semantic node IDs or symbol aliases covered by the pinned witness"
                    },
                    "targetNode": { "type": "string", "description": "Single target semantic node ID or symbol alias" },
                    "language": { "type": "string", "description": "Language identifier for the synthesized regression witness" },
                    "newWitnessId": { "type": "string", "description": "Explicit identifier for the pinned regression witness" },
                    "id": { "type": "string", "description": "Alias for newWitnessId" },
                    "code": { "type": "string", "description": "Optional custom regression test code overriding auto-synthesis" },
                    "failingPatchId": { "type": "string", "description": "Optional patch ID used to verify red-to-green detection" },
                    "allowFailing": { "type": "boolean", "description": "Allow pinning a witness that fails on the current Frontier (privileged)" },
                    "goalId": { "type": "string", "description": "Optional goal identifier for narrative tracking" },
                    "targetTrack": { "type": "string", "description": "Target track name (defaults to configured tracks.defaultLanding)" },
                    "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate"),
                    "prepareOnly": { "type": "boolean", "description": "When true, returns unsignedPatch and authorization without mutating state" },
                    "clientSignature": { "type": "string", "description": "ML-DSA-87 signature over unsignedPatch (required when prepareOnly is not true)" },
                    "cosignerId": { "type": "string", "description": "Optional independent co-signer actor ID" },
                    "cosignature": { "type": "string", "description": "Optional ML-DSA-87 co-signature over landing authorization" },
                    "cosignerCert": cert_prop("Optional short-lived ML-DSA-87 certificate for the co-signer")
                },
                "required": ["actorId"]
            }
        }),
    ]
}
