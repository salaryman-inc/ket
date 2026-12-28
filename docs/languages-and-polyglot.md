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

### Capture-Safe Span-Indexed Projection

A classic subtle bug in naive refactoring tools is **variable capture**: imagine Agent A renames a module constant `tax` to `fee` while Agent B adds a local parameter named `fee` to `price() { return tax + fee; }`. A naive text substitution emits `return fee + fee;` — which compiles cleanly but computes the wrong answer!

Across all four Tier-1 adapters (`ts_scope.rs`, `svelte.rs`, `rust_scope.rs`, and `py_scope.rs`), `SemanticNode.body` stores lossless original source bytes alongside a typed `Vec<SymbolSpanRef>` span table (`symbol_spans`, plus `contract.signature_spans`). Untouched nodes round-trip byte-for-byte with zero `@{...}` template escaping, while renames and concurrent edits alpha-rename any colliding local bindings (`fee` → `fee_1`) strictly over typed spans so lexical identity is always preserved. Legacy pre-#39 persisted `@{self}` / `@{nodeId}` snapshots remain backward-compatible on deserialization.

## 2. Files, Structured Resources, Assets & Ignore Rules

Real repositories contain much more than source code. Ket handles the full tree cleanly (`crates/ket-lang/src/files.rs`, `assets.rs`, `resource.rs`, `storage_codec.rs`):

- **Ignore rules:** Respects nested `.gitignore` and `.ketignore` files (reading `.ketignore` last within each directory). Always ignores `.git`, `.ket`, `.ket-lens`, `node_modules`, `target`, `.venv`, common build output directories, and symlinks.
- **First-class structured data & Markdown (`ResourceAdapter`, #161):** `.json`, `.yaml`/`.yml`, `.toml`, `.csv`, and `.md`/`.mdx`/`.txt` files are parsed through Ket's pluggable `ResourceRegistry` into key-path / heading-tree semantic nodes so concurrent edits to disjoint keys in `package.json`, `Cargo.toml`, or `i18n/*.json`—or separate Markdown sections—commute cleanly with zero false conflicts.
- **First-class typed `.env` & `SecretNode`s (#166):** Environment variables store public schema contracts alongside per-environment `ML-KEM-1024`-encrypted values, linking directly to `process.env`, `import.meta.env`, `std::env::var`, and `os.environ` references.
- **Pointer-only `BlobRef` & `StorageCodec` binary assets (#160):** Unknown binary assets and large media files are stored as content-addressed `BlobRef` pointers backed by FastCDC + causal Zstd chunk stores (`chunk_store.rs`) with streaming sync and concurrent mark-and-sweep GC (#171).
- **No-op preservation & post-projection formatting:** Untouched modules and files preserve their exact paths, declaration ordering, and byte-for-byte contents. Inside modified modules, untouched symbol bodies stay lossless while module-level glue (synthesized imports and inter-node spacing) uses Ket's default projection—or, under [#196](https://github.com/salaryman-inc/ket/issues/196), runs the repo's configured formatter (Prettier, Biome, `rustfmt`, `ruff`) post-projection on modified files only while keeping canonical `SemanticGraph` Merkle roots 100% formatter-independent.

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

This protocol enables external adapters for Go, Java, C#, Ruby, and [Blood (`blood-lang`)](https://blood-lang.org/) (#100) without forking Ket.

### Roadmap: First-Class Installable Plugin Ecosystem (#206, #207)

To make external languages true first-class citizens (the Terraform-provider model) and keep core `ket` lightweight:
- **[#206](https://github.com/salaryman-inc/ket/issues/206):** Replaces hardcoded extension checks in `ket-daemon/src/workspace/lens.rs` with dynamic `LanguageRegistry` lookup, adds persistent warm sandboxed plugin sessions + batched RPC (`parse_files`, `project_files`), adds optional `plugin/discover_tests` for `redToGreen` parity, and introduces signed official & custom/private plugin sources with `~/.ket/plugins/` caching and `ket plugin {source,install,sync,list,verify,remove,bundle,test}`.
- **[#207](https://github.com/salaryman-inc/ket/issues/207):** Once `#206` is proven, extracts Ket's four first-party Rust adapters (`ts`, `rust`, `python`, `svelte`) into standalone official Rust plugin binaries (`ket-lang-*`) auto-detected on `ket init`—keeping `ket-server` completely plugin-free during algebraic `sync/push` replay.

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
