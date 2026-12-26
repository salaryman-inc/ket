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

## 2. Files, Assets & Ignore Rules

Real repositories contain much more than source code. Ket handles the full tree cleanly (`crates/ket-lang/src/files.rs`, `assets.rs`):

- **Ignore rules:** Respects nested `.gitignore` and `.ketignore` files (reading `.ketignore` last within each directory). Always ignores `.git`, `.ket`, `.ket-lens`, `node_modules`, `target`, `.venv`, common build output directories, and symlinks.
- **Opaque assets:** Everything else — `package.json`, `Cargo.lock`, CSS, SQL, images, fixtures, and standalone test files — is stored as content-addressed assets so checkouts and verifications have the exact files they need. Binary assets of at least 1 MiB are deduplicated by `SHA-384` digest across checkpoints.
- **No-op preservation:** Untouched modules and files preserve their exact paths, declaration ordering, and assets.

## 3. Cross-Language (Polyglot) Linking

Modern applications rarely live in a single language. Ket unifies multiple languages into **one semantic graph** so cross-boundary contracts can be checked by the exact same causal assumption engine:

- **Tauri Rust ↔ Svelte/TS IPC Bridge (`crates/ket-lang/src/tauri_bridge.rs`):**
  - On ingestion, Ket extracts Rust `#[tauri::command]` functions as `TauriCommand` resource providers and Svelte/TS `invoke("command_name", ...)` calls as consumers, linking them via `ProvidesResource` / `ConsumesResource` edges.
  - This catches frontend/backend IPC signature mismatches directly in the semantic graph before running `cargo tauri build`.

> **Current limit & next step (#55):** Today, `link_tauri_commands` runs at initial ingest and `apply_link` inserts nodes/edges without incrementally re-linking or preserving `added_assumptions` across later `ket_land` edits. Issue **#55** wires live incremental polyglot re-linking on every edit, adds general schema/contract linkers (OpenAPI, GraphQL, SQL/Prisma), and exposes `BilingualMigrationTracker` via CLI/MCP.

## 4. Tier-2 External Language Plugins

Not every programming language needs to live inside Ket's Rust binary. Ket's foundation for external adapters (`ExternalLanguagePluginPin` in `crates/ket-lang/src/registry.rs`):

- **Implemented today:** Mandatory `SHA-512` cryptographic digest pinning and fail-closed verification of external plugin binaries/scripts before they can be trusted.
- **Planned next (#55 & #100 / #101):** Wiring the versioned external plugin execution ABI (JSON-RPC over stdio / WASM Component Model) under OS sandbox containment (#40), starting with a Tier-2 external plugin for [Blood (`blood-lang`)](https://blood-lang.org/) (#100) and later promoting Blood to a built-in Tier-1 adapter (#101) once its syntax and CLI stabilize.

## 5. Bilingual Migration Foundation (`BilingualMigrationTracker`)

`crates/ket-core/src/migration.rs` (backed by formal proofs in `spec/KetSpec/Migration.lean`) implements the core state machine for safe **node-by-node cross-language migrations** (e.g., migrating a service from TypeScript to Rust or Python without halting feature work):

- Tracks each node's migration status (`Unmigrated` → `Draft` → `Equivalent` → `Cutover`, plus `Stale` if the legacy node changes before cutover).
- Enforces **bottom-up cutover** along the dependency DAG (a caller cannot cut over before its callees) and **moving-target invalidation** (any edit to the legacy implementation immediately marks its twin `Stale` and blocks cutover until re-verified).
- Currently implemented and formally verified in `ket-core` + Lean 4; exposing it to CLI and MCP workflows is tracked in **#55**.
