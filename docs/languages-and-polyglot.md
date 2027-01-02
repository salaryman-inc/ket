# Languages & Polyglot Support

Coding agents and developers should never have to write a custom Ket syntax. Ket reads ordinary project files, represents them in a unified semantic graph, and projects ordinary source files back out.

## 1. Lazy Pluggable `LanguageRegistry`

Ket's language layer (`crates/ket-lang/src/registry.rs`) automatically scans a repository, detects which languages are actually present, and **lazily loads only the adapters needed** — so a pure TypeScript repo pays zero overhead for Rust or Python, and vice versa.

### Built-in Tier-1 Language Adapters

| Language | Extensions | Parser & Capabilities Today |
| --- | --- | --- |
| **TypeScript / TSX / JavaScript** | `.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs` | Native in-process parsing via `oxc_parser`; lossless span-indexed AST binder & capture-safe projector (`ts_scope.rs`) handling function overloads, declaration merging, namespaces, destructured re-exports, and inline comments; Next.js App Router directives (`"use client"`, `"use server"`); `tsconfig.json` path aliases; barrel/re-export preservation; static `EffectNet`/`EffectDb` extraction; Vitest & Jest test discovery. |
| **Rust** | `.rs` | Native in-process `syn` + `proc-macro2` AST parser, scope-aware span binder & capture-safe projector (`rust_scope.rs`); lossless handling of `macro_rules!`, proc-macro attributes, trait/inherent `impl` blocks, qualified paths, and inline comments; `#[tauri::command]` detection; `Cargo.toml` / `--locked` workspace verification via `cargo check` (and standalone `rustc` for single-file fixtures); inline `#[test]` discovery; static `EffectNet`/`EffectDb` extraction. |
| **Svelte SFC** | `.svelte` | Lossless preservation of `<template>` markup (with span-indexed mustache expression binding) and `<style>` blocks while using span-indexed `oxc_parser` capture-safe projection for `<script>` TypeScript/JS declarations; detects Tauri `invoke()` calls and cross-file imports; verifies scripts against project TypeScript types. |
| **Python** | `.py` | Scope-aware lossless span-indexed Python parser & capture-safe projector (`py_scope.rs`) handling decorators, comprehensions, dynamic `global`/`nonlocal`/`lambda` scopes, f-strings, relative package re-exports (`__init__.py`), and inline comments; `.venv`-aware compilation and witness execution; `pytest` discovery with JUnit XML per-case reporting; multiline signature contract extraction; static `EffectNet`/`EffectDb` extraction. |
| **[Blood](blood.md)** | `.blood` | Lossless declaration and path indexing, service effects, refinement contracts, warm query-v2 checks, per-case tests, model and property probes, and explicit web exports. |

### Capture-Safe Span-Indexed Projection

A classic subtle bug in naive refactoring tools is **variable capture**: imagine Agent A renames a module constant `tax` to `fee` while Agent B adds a local parameter named `fee` to `price() { return tax + fee; }`. A naive text substitution emits `return fee + fee;` — which compiles cleanly but computes the wrong answer!

In the TypeScript, Svelte, Rust and Python adapters (`ts_scope.rs`, `svelte.rs`, `rust_scope.rs`, and `py_scope.rs`), `SemanticNode.body` stores lossless original source bytes alongside a typed `Vec<SymbolSpanRef>` span table (`symbol_spans`, plus `contract.signature_spans`). Untouched nodes round-trip byte-for-byte with zero `@{...}` template escaping, while renames and concurrent edits alpha-rename any colliding local bindings (`fee` → `fee_1`) strictly over typed spans so lexical identity is always preserved. Legacy pre-#39 persisted `@{self}` / `@{nodeId}` snapshots remain backward-compatible on deserialization.

## 2. Files, Structured Resources, Assets & Ignore Rules

Real repositories contain much more than source code. Ket handles the full tree cleanly (`crates/ket-lang/src/files.rs`, `assets.rs`, `resource.rs`, `storage_codec.rs`):

- **Ignore rules:** Respects nested `.gitignore` and `.ketignore` files (reading `.ketignore` last within each directory). Always ignores `.git`, `.ket`, `.ket-lens`, `node_modules`, `target`, `.venv`, common build output directories, and symlinks.
- **First-class structured data & Markdown (`ResourceAdapter`, #161):** `.json`, `.yaml`/`.yml`, `.toml`, `.csv`, and `.md`/`.mdx`/`.txt` files are parsed through Ket's pluggable `ResourceRegistry` into key-path / heading-tree semantic nodes so concurrent edits to disjoint keys in `package.json`, `Cargo.toml`, or `i18n/*.json`—or separate Markdown sections—commute cleanly with zero false conflicts.
- **First-class typed `.env` & `SecretNode`s (#166):** Environment variables store public schema contracts alongside per-Track `ML-KEM-1024`-encrypted values, linking directly to `process.env`, `import.meta.env`, `std::env::var`, and `os.environ` references.
- **Pointer-only `BlobRef` & `StorageCodec` binary assets (#160):** Unknown binary assets and large media files are stored as content-addressed `BlobRef` pointers backed by FastCDC + causal Zstd chunk stores (`chunk_store.rs`) with streaming sync and concurrent mark-and-sweep GC (#171).
- **Preserved incremental projection (Rust & TypeScript, #314 / #322):** For Git interoperability, Rust and TypeScript modules persist lossless `SourceLayout` metadata (module preamble, import dependency bindings, per-declaration inter-node gaps and attached trivia, and trailing file suffix) directly in the `SemanticGraph`. Unchanged files round-trip byte-for-byte without original source files on disk. When declarations are added or removed (including the first declaration) or cross-file symbols are renamed, moved, added, or removed, preserved projection patches only the affected declarations, references, and imports while leaving untouched source regions—comments, whitespace, CRLF/LF line endings, directives, inner attributes, side-effect imports, import grouping, aliases, and declaration order—byte-identical. Preserved projection bypasses external formatters (including for function bodies) and works with no formatter installed.
- **Deterministic canonical projection (Rust & TypeScript, #323):** Teams can opt into reproducible, project-configured canonical formatting for Rust and TypeScript (including full function bodies written directly into nodes) via explicit `--projection canonical` on `ket checkout`, `ket export`, `ket git-export`, `ket git-sync`, `ket open`, and `ket lens spawn`, or versioned `ket.projection.json` / `.ket/config.json` (`canonicalProjection`) settings. Formatting runs inside the signed language plugin trust boundary (`ket.format/v1`) using either pinned built-in AST-guided formatters (`ket-rust-fmt-v1` / `ket-ts-fmt-v1`) or pinned `rustfmt`/`prettier` binaries with ambient config discovery and hooks disabled, cached by authorized rendered input, config, plugin/formatter versions, and visibility context. Preserved mode remains the default for unconfigured repositories and Git round trips; personal projection overrides (`#324`) remain separate follow-up work. See [Canonical Projection](canonical-projection.md).
- **Versioned semantic vs. cosmetic comparison (Rust & TypeScript, #325):** Across import, re-ingestion, Git reconciliation, lens saves, and direct node edits, Ket derives a non-authoritative `SemanticComparisonKey` (`language`, `parserVersion`, `semanticDigest`, optional `signatureDigest`, and byte-exact `sourceDigest`) strictly via the in-process language parsers (`syn` + `proc-macro2` for `rs-syn-v1`, `oxc_parser` for `ts-oxc-v1`) with zero external formatter dependencies:
  - **Proven cosmetic transformations ignored only in verified syntax context:** inter-token whitespace, indentation, blank lines, and LF/CRLF line breaks outside literals/comments/macros/JSX text; ordinary operator and delimiter spacing (splitting nested generic closing `>>` proven by the AST); optional trailing commas proven by the AST (never Rust 1-tuples `(x,)` or JS/TS sparse array elisions `[1, ,]`); redundant TypeScript statement-terminating semicolons and interface/type-literal member separators (`;` vs `,`) when `oxc_parser` proves identical statement/expression AST boundaries (never `EmptyStatement`); leading horizontal indentation before comments and doc comments.
  - **Always preserved / treated as semantic (conservative fail-closed fallback):** parse errors, `Verbatim`/unsupported syntax, `with`, `eval(...)`, `new Function(...)`; all string, raw string (`r#"..."#`), byte/C-string, char, numeric, bigint, regex, template-literal quasi, and `JSXText` bytes verbatim; TypeScript line breaks affecting automatic semicolon insertion (ASI, e.g. `return\n  x`, `a\n++b`, `a\n(b)`); Rust macro invocations and `macro_rules!` token trees verbatim (preserving macro token spacing such as `stringify!(a + b)` vs `stringify!(a+b)`); all attributes, directives (`"use client"`, `"use server"`, `"use strict"`), doc comments, and ordinary comments verbatim at their exact token position; location/source-sensitive constructs (`line!`, `column!`, `file!`, `module_path!`, `dbg!`, `include!`, `include_str!`, `include_bytes!`, `#[track_caller]`, `Location::caller`, `Error.captureStackTrace`, `Error.prepareStackTrace`, `new Error().stack`, `Function.prototype.toString`, and line-bound tooling directives `@ts-expect-error`, `@ts-ignore`, `@ts-nocheck`, `eslint-disable-next-line`, `biome-ignore`, `prettier-ignore`).
  - **Integrity, projection modes, and invalidation:** `SemanticComparisonKey` never replaces or masks byte-sensitive hashes (`MerkleValue::merkle_digest`, `BlobRef`, `.kpack`/object-store `SHA-384`), `SourceLayout`, history, or confidentiality envelopes (confidential/secret nodes are never normalized or cached). A proven formatting-only edit leaves semantic identity, caller contract assumptions, semantic dependency invalidation, and pure semantic test selection unchanged; explicit source-fidelity edits remain allowed in preserved mode (`LensProjectionMode::Preserved` / `preserveSource: true`); no-op saves from personal or formatted views (`LensProjectionMode::Personal` / `preserveSource: false`) emit no graph ops and never overwrite shared source; byte- and location-sensitive consumers (Merkle root, preserved export, search index, diagnostics, and tests/witnesses inspecting source bytes or locations) continue to invalidate.
  - **Parser versioning and cache behavior:** Cached outcomes are persisted non-authoritatively under `.ket/cache/semantic-keys.json` keyed by `(language, parserVersion, sourceDigest)`. On first use after reopening, Ket rederives each requested key from source before it can affect test selection. Subsequent lookups reuse the validated result in memory. Upgrading a parser/canonicalizer version (e.g. `rs-syn-v1` → `rs-syn-v2`) automatically misses prior cached entries and forces recomputation under the new version; two keys from different `parserVersion`s never compare equal, and any alteration to stored node bytes changes `sourceDigest` so stale cache entries can never mask altered bytes.
- **Deterministic preserved-projection fallback cases:** Preserved projection fails closed and falls back deterministically to canonical full-module regeneration when safe incremental reconstruction is not possible:
  - Legacy pre-#314 nodes without `source_layout`, or legacy PR #321 layouts (without split `file_header`/`file_suffix`) when module membership or imports change.
  - Modules containing `BodyOnly` or `OpaqueScope` confidential nodes, or cross-module references whose target becomes `OpaqueScope` or transitions `BodyOnly` status (never exposing confidential content through saved layout).
  - Direct `GraphOp::SetProjection` metadata edits (`leading_trivia`, `directive`, `external_imports`, `order_rank`, `file_path`, `exported`, `is_default_export`) on surviving original nodes, detected via per-node `node_projection_digest`.
  - Removing all original layout-tracked declarations from a module (leaving only newly added nodes).
  - Interleaved (mid-file) internal `import` / `use` statements whose target binding changes and cannot be matched in the module header, or syntax validation failure on the patched header (`syn` / `oxc_parser`).
  - Ambiguous relative qualified Rust paths (`super::` / `self::` / macro-generated paths) when the target moves across modules, or newly introduced unqualified imports that collide with an existing module-level binding.
  - TypeScript TDZ ordering constraints where a surviving top-level `const` or `Statement` directly depends on a newly added `const` or `class` (falls back to `order_module_nodes`).

## 3. Live Incremental Cross-Language (Polyglot) Linking

Modern applications rarely live in a single language. Ket unifies multiple languages and schemas into **one semantic graph** where resource assumptions (`SemanticNode.assumptions`) are persisted, indexed (`SemanticGraph::assumption_dependents`), and incrementally re-linked on every `ket_check`, `ket_land`, `ket_edit`, `ket_solve`, and lens landing (`LanguageRegistry::relink_incremental`):

| Contract Linker | Source Providers | Consumers & Emitted Resource Nodes |
| --- | --- | --- |
| **Tauri IPC** (`tauri_bridge.rs`) | Rust `#[tauri::command]` handlers | Emits `NodeKind::TauriCommand` nodes (`Implements` edge from Rust handler) and links Svelte/TS `invoke("cmd", ...)` callers with `UsesResource` edges and `Assumption::Contract`. Editing a Rust `#[tauri::command]` signature via `ket_land` updates the `TauriCommand` contract and immediately flags untouched Svelte/TS `invoke()` callers as `CausalConflict`s until updated. |
| **OpenAPI / REST** (`contracts.rs`) | `openapi.json`, `openapi.yaml`, `openapi.yml`, `swagger.json`/`.yaml` + backend route decorators (`#[get(...)]`, `@app.post(...)`, `router.get(...)`, `.route(...)`) | Emits `NodeKind::HttpRoute` nodes with canonical parameter/body/response signatures and links frontend `fetch()`, `axios.*()`, `requests.*()`, and `httpx.*()` callers (normalizing `{id}` / `:id` / `${expr}` path parameters) with `UsesResource` + `Assumption::Contract`. |
| **SQL / Prisma** (`contracts.rs`) | `*.prisma` (`model ...`) and `*.sql` (`CREATE TABLE ...`) schema assets | Emits `NodeKind::DbTable` and `NodeKind::DbColumn` resource nodes and links Prisma ORM calls (`prisma.<model>.*`) and SQL queries (`SELECT`/`INSERT`/`UPDATE`/`DELETE`/`JOIN`) with `UsesResource` + `Assumption::Contract`. Renaming or changing a column immediately flags stale query consumers. |
| **GraphQL** (`contracts.rs`) | `*.graphql` and `*.gql` SDL schema assets (`Query`, `Mutation`, `Subscription`, `type`, `input`, `enum`, `interface`) | Emits `NodeKind::GraphQlOperation` and `NodeKind::GraphQlType` nodes, linking backend resolvers (`Implements`) and frontend `gql`/operation callers (`UsesResource` + `Assumption::Contract`). |

## 4. Tier-2 External Language Plugin ABI (`ket.plugin/v1`)

Not every programming language needs to live inside Ket's Rust binary. `crates/ket-lang/src/plugin.rs` implements `ExternalPluginAdapter` (a full `LanguageAdapter` implementation) over a versioned line-delimited **stdio JSON-RPC 2.0 protocol (`ket.plugin/v1`)**.

### Security & Sandbox Guarantees

1. **Mandatory `SHA-512` Digest Pinning (Fail-Closed):** Every external plugin must be pinned by an `ExternalLanguagePluginPin` (`id`, `extensions`, `entryPath`, `expectedSha512` — 128 hex characters). `ExternalPluginAdapter` verifies the digest at construction **and re-verifies the exact file bytes on every invocation**, rejecting missing, malformed, or tampered binaries/scripts before launching any subprocess.
2. **TOCTOU-Safe Scratch Staging:** Verified plugin bytes are copied into a fresh per-invocation temporary scratch directory and executed from that verified copy.
3. **OS-Level Sandbox Isolation (#40):** Every plugin RPC invocation executes through `run_sandboxed_stdio_with_policy` (`crates/ket-lang/src/sandbox.rs`) — Linux `bwrap`/`unshare` + `prlimit`, macOS Seatbelt + `ulimit`, Windows `AppContainer` + Job Objects — with outbound network denied by default, read-only system mounts + isolated scratch directory, CPU/memory/process caps, and fail-closed enforcement unless `--unsafe-unsandboxed-witnesses` / `KET_UNSAFE_UNSANDBOXED_WITNESSES=1` is explicitly configured.

### `ket.plugin/v1` JSON-RPC Methods

Each invocation writes one JSON-RPC 2.0 request line to plugin `stdin` and reads one JSON-RPC 2.0 response line from `stdout`:

| Method | Request `params` | Expected `result` |
| --- | --- | --- |
| `plugin/capabilities` | `{}` | `{ "protocol": "ket.plugin/v1", "id": "<lang>", "extensions": [".ext"], "spanIndexed": true, "supportsVerify": true, "supportsResources": true }` (fail-closed if `protocol != "ket.plugin/v1"`). |
| `plugin/parse_file` | `{ "filePath": "...", "module": "...", "source": "..." }` | `{ "nodes": [ SemanticNode... ] }` — supports full #39 span-indexed `symbolSpans` and `spanIndexed: true`. |
| `plugin/bind_edit` | `{ "module": "...", "code": "...", "targetNodeId": "...", "behaviorTags": [...], "nodes": [ SemanticNode... ] }` | `{ "ops": [ GraphOp... ], "assumes": [ Assumption... ], "boundSymbols": [ BoundSymbol... ] }`. |
| `plugin/project_file` | `{ "module": "...", "filePath": "...", "nodes": [ SemanticNode... ], "renderedBodies": { "<nodeId>": "<span-projected source>" } }` | `ProjectedModule` (`{ "moduleName", "fileName", "filePath", "generatedImports", "code" }`). Ket pre-renders `renderedBodies` via `render_node_body` so plugins inherit lossless span-indexed rename projection automatically. |
| `plugin/verify` | `{ "files": [{ "moduleName", "filePath", "code" }], "witnesses": [ Witness... ] }` | `{ "ok": true, "typeErrors": [...], "witnessResults": [ WitnessResult... ] }`. Ket attaches OS sandbox telemetry to `VerificationResult.sandbox`. |
| `plugin/extract_resources` | `{ "nodes": [ SemanticNode... ] }` | `{ "addedNodes": [...], "addedEdges": [{ "from", "edge" }], "addedAssumptions": [{ "nodeId", "assumption" }] }` (invoked when `supportsResources: true`). |

### Blood

The [Blood worker](blood.md) uses the same package and source protocol as the [other language workers](language-plugins.md). Its verifier fingerprint includes the local Blood compiler.

### Plugin lifecycle roadmap

**Today**, the [CLI working-tree diff](../crates/ket-cli/src/daily/tree.rs) can show unified line diffs. The [generic asset handler](../crates/ket-lang/src/resource.rs) records a body change against one file identity. Concurrent writes to that identity can still produce a whole-file superposition. The following design describes planned behavior.

#### Working without a plugin

Under [#245](https://github.com/salaryman-inc/ket/issues/245), a team tracking Go before adopting a Go adapter can merge edits to separate functions using ordinary text rules. Ket keeps one stable file identity and computes line hunks against a verified common base. Inserting a line creates no new graph identity.

| Input | Planned behavior |
| --- | --- |
| Unclaimed UTF-8 text, including extensionless files | Combine independent hunks and identical edits. Keep clean changes while users resolve overlapping regions individually. |
| Binary or explicitly opaque content | Preserve bytes and competing variants without guessing at a textual merge. |
| File with a required handler that is unavailable | Allow authorized recovery and read-only diffs where possible. Block operations that require the handler, including its verification gates. |

An inline body and a `BlobRef` are storage choices. Crossing the 1 MiB inline threshold alone should never change merge policy. Preserve whitespace, BOM, line endings and the final newline exactly. If the base is unavailable or processing exceeds resource limits, retain the variants. Keep display markers out of recorded content. A clean text merge gives no evidence that the code compiles.

#### Sharing handlers

The [shared host](https://github.com/salaryman-inc/ket/issues/206) installs signed packages and runs sandboxed sessions. A package can offer language support, [resource inspection, editing or storage capabilities](https://github.com/salaryman-inc/ket/issues/240) independently. A diff viewer needs no write access. Before accepting custom storage, demonstrate offline byte recovery without the authoring plugin.

The [repository lock](https://github.com/salaryman-inc/ket/issues/242) travels with each Frontier. It records handler assignments, release, protocol, semantic schema, storage format and signed artifact digests for each platform. Machine paths and credentials stay local. On clone, sync or Track changes, resolve the selected files and their verification dependencies under current trust policy. Reuse cached versions and report missing offline packages. Discovery can suggest support. Installing it locally cannot change tracked semantics.

After parity and migration tests, [official language packages](https://github.com/salaryman-inc/ket/issues/207) and [structured data and prose packages](https://github.com/salaryman-inc/ket/issues/241) will use the public interface. Existing prose assignments such as `.txt` remain in effect until explicitly changed.

#### Merging inside a declaration

[Planned reconciliation](https://github.com/salaryman-inc/ket/issues/247) lets official and third-party adapters offer the same optional, versioned structural merge capability. For example, when a class occupies one node, an adapter can compare its syntax trees to combine edits to different methods without assigning persistent IDs to every statement.

| Adapter outcome | Host action |
| --- | --- |
| Proposes a combined body | Reparse and verify it under the repository’s semantic rules. |
| Lacks the optional capability or explicitly abstains | Try the [shared text engine](https://github.com/salaryman-inc/ket/issues/245) on eligible source, then apply the same semantic checks. |
| Reports an incompatibility, fails or returns invalid output | Preserve the variants and report the reason. A text merge cannot override the failure. |

The file keeps its assigned handler throughout. Ket controls [acceptance and replay](semantic-graph-and-patch-algebra.md#planned-reconciliation-within-one-node). A plugin proposal alone cannot resolve competing edits.

#### Adopting a Go adapter

1. **Preview** the [migration](https://github.com/salaryman-inc/ket/issues/243) at a fixed Frontier. Parse recoverable source with the target adapter and verify unchanged projection byte for byte. Distinguish original bytes from reconstructed source. Report unsupported syntax and allow explicit exclusions only where policy permits.
2. **Reconcile** the existing file identity with the new symbols. Preserve stable IDs or record lineage, flag ambiguous mappings and recheck affected contracts and witnesses. Outstanding line edits from another Track need a verified base and an unambiguous mapping to integrate safely.
3. **Apply** the validated graph, lineage and lock together. Reject a stale preview. A compatible release can update its pin alone. Removing semantic handling requires an explicit migration back to text. Rollback records a compensating change and checks for later edits.

[Historical interpretation](https://github.com/salaryman-inc/ket/issues/244) can trace a function into earlier text revisions on demand. Compare both endpoints under one approved schema when possible, with a unified diff as fallback. Label inferred renames and gaps in coverage. Rebuilding this index must leave original roots, authorship and verification results intact. A representation-only migration adds no source changes to blame.

The Go source in this example stays in Go. The separate workflow below handles rewriting code in another language.

## 5. Bilingual Migration Workflow (`BilingualMigrationTracker`)

`crates/ket-core/src/migration.rs` (backed by formal proofs in `spec/KetSpec/Migration.lean`), persisted atomically in `.ket/migrations.json` by `ket-daemon`, enables safe **node-by-node cross-language migrations** (e.g., migrating a service from TypeScript to Rust or Python without halting feature work):

- **State machine:** `Unmigrated` → `Draft` → `Equivalent { verified_hash }` → `Cutover`, plus automatic **moving-target invalidation** (`Stale { old_hash, new_hash }`) whenever a live `ket_land` / `ket_solve` mutates the legacy source node before cutover.
- **Bottom-up DAG safety:** `cutover` fails closed unless the node is freshly `Equivalent` to the current graph body hash **and** every migrating dependency callee has already reached `Cutover`.
- **CLI subcommands:**
  - `ket migration register <SOURCE> --target-lang <LANG> [--target <TARGET>]` (or `--module <MOD> [--target-module <DST>]`)
  - `ket migration verify <SOURCE> [--passed true|false] [--note "..."]`
  - `ket migration status [SOURCE] [--json]`
  - `ket migration cutover <SOURCE>` (or `--module <MOD>` for topological leaf-to-root cutover)
- **MCP / RPC tools:** `ket_migration_register`, `ket_migration_verify`, `ket_migration_status`, and `ket_migration_cutover`.
