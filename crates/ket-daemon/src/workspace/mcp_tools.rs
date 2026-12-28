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

fn status_like_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "actorId": { "type": "string", "description": "Optional actor ID for capability-filtered status" },
            "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate")
        }
    })
}

fn explore_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "module": { "type": "string", "description": "Optional module prefix or glob filter (e.g. 'pricing', 'src/*')" },
            "file": { "type": "string", "description": "Optional workspace-relative file path, directory prefix, or glob filter (e.g. 'src/pricing.ts', 'src/*.ts')" },
            "kind": { "type": "string", "description": "Optional node kind filter (e.g. 'function', 'struct', 'class', 'type', 'const', 'test', 'resource', 'secret'; comma-separated allowed)" },
            "query": { "type": "string", "description": "Optional case-insensitive substring match against symbol name, signature, module, or file path" },
            "limit": { "type": "integer", "minimum": 1, "description": "Maximum number of nodes to return per page for deterministic pagination" },
            "cursor": { "type": "string", "description": "Pagination cursor returned in nextCursor from a previous ket_explore call" },
            "summaryOnly": { "type": "boolean", "description": "When true, return a compact module tree, node counts per module/kind, and active conflict counts without dumping every node" },
            "actorId": { "type": "string", "description": "Optional actor ID for capability-filtered exploration" },
            "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate")
        }
    })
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
            "limit": { "type": "integer", "minimum": 1, "description": "Maximum number of matching nodes to return (defaults to 50)" },
            "actorId": { "type": "string", "description": "Optional actor ID for capability-filtered search" },
            "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate")
        }
    })
}

fn read_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "nodeId": { "type": "string", "description": "Semantic node ID to read (provide nodeId, symbol, file, or module)" },
            "symbol": { "type": "string", "description": "Symbol alias (name or module::name) to read (provide nodeId, symbol, file, or module)" },
            "file": { "type": "string", "description": "Workspace-relative file path to read as a line-numbered projected file with symbol map" },
            "module": { "type": "string", "description": "Module name to read as a line-numbered projected module with symbol map" },
            "includeContext": { "type": "boolean", "description": "When reading a single symbol, include direct caller/callee signatures, module imports/types, linked witnesses, and superposition status (defaults to true)" },
            "actorId": { "type": "string", "description": "Optional actor ID for capability-filtered or tracked reads" },
            "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate"),
            "timestamp": { "type": "integer", "description": "Unix timestamp in seconds required when readSignature is supplied" },
            "readSignature": { "type": "string", "description": "ML-DSA-87 signature over the canonical read payload for tracked reads" }
        }
    })
}

fn check_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "code": { "type": "string", "description": "Complete declaration or resource source code to check" },
            "nodeId": { "type": "string", "description": "Existing target semantic node ID (provide nodeId, symbol, or module)" },
            "symbol": { "type": "string", "description": "Existing target symbol (name or module::name) (provide nodeId, symbol, or module)" },
            "module": { "type": "string", "description": "Target module name (required when adding a new node without nodeId or symbol)" },
            "language": { "type": "string", "description": "Language identifier for new nodes (defaults to ts)" },
            "intent": { "type": "string", "description": "Optional description of the proposed edit" },
            "targetEnv": { "type": "string", "description": "Target environment to check against (defaults to configured environments.defaultLanding)" },
            "witnesses": {
                "type": "array",
                "items": witness_schema(),
                "description": "Optional inline behavioral witnesses to verify alongside the edit"
            },
            "removedWitnesses": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Optional witness IDs proposed for removal"
            },
            "injectSecrets": { "type": "boolean", "description": "Whether to check secret injection against allowed secret scopes" },
            "actorId": { "type": "string", "description": "Actor ID for capability verification (defaults to agent)" },
            "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate"),
            "cosignerId": { "type": "string", "description": "Optional independent co-signer actor ID" },
            "cosignature": { "type": "string", "description": "Optional ML-DSA-87 co-signature over landing authorization" },
            "cosignerCert": cert_prop("Optional short-lived ML-DSA-87 certificate for the co-signer")
        },
        "required": ["code"]
    })
}

fn edit_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "actorId": { "type": "string", "description": "Authoring actor ID" },
            "code": { "type": "string", "description": "Complete declaration or resource source code" },
            "nodeId": { "type": "string", "description": "Existing target semantic node ID (provide nodeId, symbol, or module)" },
            "symbol": { "type": "string", "description": "Existing target symbol (name or module::name) (provide nodeId, symbol, or module)" },
            "module": { "type": "string", "description": "Target module name (required when adding a new node without nodeId or symbol)" },
            "language": { "type": "string", "description": "Language identifier for new nodes (defaults to ts)" },
            "intent": { "type": "string", "description": "Concise description of why this edit is being made" },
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
            "targetEnv": { "type": "string", "description": "Target environment name (defaults to configured environments.defaultLanding)" },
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
            "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate"),
            "prepareOnly": { "type": "boolean", "description": "When true, returns unsignedPatch and authorization without mutating state" },
            "clientSignature": { "type": "string", "description": "ML-DSA-87 signature over unsignedPatch (required when prepareOnly is not true)" },
            "includeBindingContext": { "type": "boolean", "description": "When true with prepareOnly, returns a minimal bindingContext for local verification" },
            "bindingContextVersion": { "type": "integer", "description": "Binding context protocol version" },
            "bindingContextCache": { "type": "object", "description": "Optional frontier binding context cache hint" },
            "cosignerId": { "type": "string", "description": "Optional independent co-signer actor ID for protected edits or gated environments" },
            "cosignature": { "type": "string", "description": "Optional ML-DSA-87 co-signature over landing authorization" },
            "cosignerCert": cert_prop("Optional short-lived ML-DSA-87 certificate for the co-signer")
        },
        "required": ["actorId", "code"]
    })
}

fn resolve_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "actorId": { "type": "string", "description": "Synthesizer actor ID resolving the superposition" },
            "code": { "type": "string", "description": "Unified declaration source code reconciling the competing variants" },
            "nodeId": { "type": "string", "description": "Target superposed semantic node ID (provide nodeId or symbol)" },
            "symbol": { "type": "string", "description": "Target superposed symbol (name or module::name) (provide nodeId or symbol)" },
            "rationale": { "type": "string", "description": "Explanation of how the unified code reconciles both variants" },
            "parents": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Optional explicit causal parent patch IDs matching the active superposition variants"
            },
            "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate"),
            "prepareOnly": { "type": "boolean", "description": "When true, returns unsignedPatch and authorization without mutating state" },
            "clientSignature": { "type": "string", "description": "ML-DSA-87 signature over unsignedPatch (required when prepareOnly is not true)" },
            "includeBindingContext": { "type": "boolean", "description": "When true with prepareOnly, returns a minimal bindingContext and superposition details" },
            "bindingContextVersion": { "type": "integer", "description": "Binding context protocol version" },
            "bindingContextCache": { "type": "object", "description": "Optional frontier binding context cache hint" },
            "cosignerId": { "type": "string", "description": "Optional independent co-signer actor ID" },
            "cosignature": { "type": "string", "description": "Optional ML-DSA-87 co-signature over landing authorization" },
            "cosignerCert": cert_prop("Optional short-lived ML-DSA-87 certificate for the co-signer")
        },
        "required": ["actorId", "code"]
    })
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
                "description": "Search rendered code bodies, symbols, and signatures by substring/regex or traverse direct and polyglot callers/callees",
                "inputSchema": search_schema()
            }),
            json!({
                "name": "ket_read",
                "description": "Read a semantic node with neighborhood context (nodeId/symbol) or a line-numbered projected file/module view (file/module)",
                "inputSchema": read_schema()
            }),
            json!({
                "name": "ket_check",
                "description": "Dry-run check a plain-code edit against typechecker & capabilities",
                "inputSchema": check_schema()
            }),
            json!({
                "name": "ket_land",
                "description": "Prepare an edit with prepareOnly, then submit or queue it with a clientSignature over unsignedPatch",
                "inputSchema": edit_schema()
            }),
            json!({
                "name": "ket_resolve",
                "description": "Resolve an A ⊕ B superposition with unified code",
                "inputSchema": resolve_schema()
            }),
        ];
    }

    vec![
        json!({
            "name": "ket_status",
            "description": "Inspect Frontier, superpositions, pending patches & SHA-512 log integrity",
            "inputSchema": status_like_schema()
        }),
        json!({
            "name": "ket_list_nodes",
            "description": "List semantic nodes in the active Frontier",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "actorId": { "type": "string", "description": "Optional actor ID for capability-filtered node listing" },
                    "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate")
                }
            }
        }),
        json!({
            "name": "ket_search",
            "description": "Search rendered code bodies, symbols, and signatures by substring/regex or traverse direct and polyglot callers/callees",
            "inputSchema": search_schema()
        }),
        json!({
            "name": "ket_read",
            "description": "Read a semantic node with neighborhood context (nodeId/symbol) or a line-numbered projected file/module view (file/module)",
            "inputSchema": read_schema()
        }),
        json!({
            "name": "ket_diff",
            "description": "Inspect semantic diff between frontiers subject to read capabilities",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "fromFrontier": { "type": "string", "description": "Starting Frontier ID (defaults to F0)" },
                    "toFrontier": { "type": "string", "description": "Ending Frontier ID (defaults to active Frontier)" },
                    "actorId": { "type": "string", "description": "Optional actor ID for capability-filtered diff" },
                    "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate")
                }
            }
        }),
        json!({
            "name": "ket_check",
            "description": "Dry-run check a plain-code edit against typechecker & capabilities",
            "inputSchema": check_schema()
        }),
        json!({
            "name": "ket_edit",
            "description": "Prepare an edit with prepareOnly, then submit or queue it with a clientSignature over unsignedPatch",
            "inputSchema": edit_schema()
        }),
        json!({
            "name": "ket_solve",
            "description": "Solve queued patches component-by-component",
            "inputSchema": {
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
            }
        }),
        json!({
            "name": "ket_resolve_superposition",
            "description": "Resolve an active A ⊕ B superposition",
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
                    "actorId": { "type": "string", "description": "Optional actor ID for capability-filtered entries" },
                    "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate")
                },
                "required": ["goalId"]
            }
        }),
        json!({
            "name": "ket_envs",
            "description": "List configured environments, promotion graph, gates, and active proposals",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }),
        json!({
            "name": "ket_env_show",
            "description": "Inspect one environment's Frontier label, promotion graph, gates, and secret scope binding",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Environment name to inspect" }
                },
                "required": ["name"]
            }
        }),
        json!({
            "name": "ket_env_create",
            "description": "Create a new project environment with declarative gates (requires canManagePolicy + ML-DSA-87 signature)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "New environment name" },
                    "actorId": { "type": "string", "description": "Authorized operator actor ID holding canManagePolicy" },
                    "fromEnv": { "type": "string", "description": "Optional existing environment whose patches seed the new environment" },
                    "promoteFrom": { "type": "array", "items": { "type": "string" }, "description": "Allowed upstream environments in the promotion DAG" },
                    "requireApproval": { "type": "boolean", "description": "Require independent approval (approver != author)" },
                    "minVerificationTier": { "type": "string", "enum": ["none", "self_attested", "runner_attested"], "description": "Minimum verification attestation tier" },
                    "secretScope": { "type": "string", "description": "Confidentiality scope binding (defaults to secrets/<env>; pass \"none\" to disable)" },
                    "protected": { "type": "boolean", "description": "Prevent accidental deletion via ket env delete" },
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
            "name": "ket_env_update",
            "description": "Update declarative gates on an existing environment (requires canManagePolicy + ML-DSA-87 signature)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Target environment name" },
                    "actorId": { "type": "string", "description": "Authorized operator actor ID holding canManagePolicy" },
                    "requireApproval": { "type": "boolean", "description": "Require independent approval" },
                    "promoteFrom": { "type": "array", "items": { "type": "string" }, "description": "Updated allowed upstream environments" },
                    "minVerificationTier": { "type": "string", "enum": ["none", "self_attested", "runner_attested"], "description": "Updated minimum verification attestation tier" },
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
            "name": "ket_env_set_default",
            "description": "Set defaultLanding and/or defaultProposalBase environments (requires canManagePolicy + ML-DSA-87 signature)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "defaultLanding": { "type": "string", "description": "Default landing environment name" },
                    "defaultProposalBase": { "type": "string", "description": "Default proposal base environment name" },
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
            "name": "ket_env_delete",
            "description": "Delete a non-protected, non-default environment not targeted by open proposals (requires canManagePolicy + ML-DSA-87 signature)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Environment name to delete" },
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
        json!({
            "name": "ket_proposal_create",
            "description": "Create an auto-rebasing Proposal",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "slug": { "type": "string", "description": "Unique URL-safe slug for the new Proposal" },
                    "actorId": { "type": "string", "description": "Creator actor ID (also accepts author)" },
                    "baseEnv": { "type": "string", "description": "Base environment name (defaults to configured environments.defaultProposalBase)" },
                    "patchIds": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Patch IDs to include in the proposal"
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
            "description": "Algebraically combine multiple proposals onto a shared base environment",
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
                    "baseEnv": { "type": "string", "description": "Optional shared base environment name" },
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
            "description": "Record authorized approval on a Proposal",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "slug": { "type": "string", "description": "Proposal slug to approve" },
                    "approverId": { "type": "string", "description": "Independent approver actor ID" },
                    "targetEnv": { "type": "string", "description": "Target environment name (defaults to the proposal baseEnv)" },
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
            "name": "ket_promote",
            "description": "Promote an environment or approved proposal to a target environment",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "toEnv": { "type": "string", "description": "Target environment name (defaults to proposal baseEnv or defaultProposalBase)" },
                    "fromEnv": { "type": "string", "description": "Source environment name when promoting directly" },
                    "proposalSlug": { "type": "string", "description": "Proposal slug to promote instead of fromEnv" },
                    "promotedBy": { "type": "string", "description": "Promoting principal actor ID (provide promotedBy or actorId)" },
                    "actorId": { "type": "string", "description": "Alias for promotedBy" },
                    "cert": cert_prop("Optional short-lived ML-DSA-87 actor certificate"),
                    "prepareOnly": { "type": "boolean", "description": "Return canonical RPC action payload for client-side ML-DSA-87 signing" },
                    "signature": { "type": "string", "description": "ML-DSA-87 signature over the canonical RPC action payload" },
                    "nonce": { "type": "string", "description": "Single-use replay-protection nonce from prepareOnly" },
                    "timestamp": { "type": "integer", "description": "Unix timestamp in seconds bound to the signature" }
                }
            }
        }),
        json!({
            "name": "ket_excise_actor",
            "description": "Excise a compromised actor via transitive causal taint tracing",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "actorId": { "type": "string", "description": "Compromised actor ID to excise" },
                    "requesterId": { "type": "string", "description": "Independent authorized requester actor ID" },
                    "requesterCert": cert_prop("Optional short-lived ML-DSA-87 certificate for the requester"),
                    "cert": cert_prop("Optional short-lived ML-DSA-87 certificate for the requester"),
                    "prepareOnly": { "type": "boolean", "description": "Return canonical RPC action payload for client-side ML-DSA-87 signing" },
                    "requesterSignature": { "type": "string", "description": "ML-DSA-87 signature over the canonical excision payload" },
                    "nonce": { "type": "string", "description": "Single-use replay-protection nonce from prepareOnly" },
                    "timestamp": { "type": "integer", "description": "Unix timestamp in seconds bound to the signature" }
                },
                "required": ["actorId", "requesterId"]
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
                    "targetEnv": { "type": "string", "description": "Target environment name (defaults to configured environments.defaultLanding)" },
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
