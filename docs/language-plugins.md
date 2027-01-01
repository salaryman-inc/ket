# Standalone language workers

Ket keeps the existing language IDs, node IDs, source spans and contract representations. The CLI and server can build without the language crates. The host retains graph solving, resource linking, hashing, history replay, compiler overlays, witness execution and enforcement of test policy. The workers parse, bind, extract effects, project source and identify merge units. Svelte reuses the TypeScript parser library for scripts. Neither worker links the Rust parser.

| Package ID | Binary | Source extensions |
| --- | --- | --- |
| [blood](blood.md) | ket-lang-blood | .blood |
| ts | ket-lang-ts | .ts .tsx .js .jsx .mjs .cjs |
| rs | ket-lang-rust | .rs |
| py | ket-lang-python | .py |
| svelte | ket-lang-svelte | .svelte |

## Install and work offline

Configure a local directory or registry URL using a publisher key verified through an independent channel. Use the same source alias across machines. In a new project run

```sh
ket plugin source add languages "$REGISTRY" --public-key "$PUBLISHER_KEY"
ket init --auto-install-plugins
ket plugin show
ket plugin verify
ket plugin bundle ../mirror
ket plugin sync --offline
```

The first sync or install from a local mirror can run disconnected. Use `--offline` after filling the cache because it forbids even local artifact acquisition. The signed package lists every supported platform. The tracked `ket.plugins` file stores requirements and artifact hashes. Publisher trust and cached executables stay local in `KET_HOME` (normally `~/.ket`). A missing, tampered or revoked pinned package blocks operations that require it. A matching signed assignment takes precedence over companion binaries. Generic replay needs no workers.

CI builds native executables on Linux, macOS and Windows and runs the offline checkout test on each. The combining job creates `ket-full-test.tar.gz` with all three CLIs under `bin/OS-ARCH` and one registry under `registry/`. Its disposable test key is generated once per bundle. For an isolated smoke test only, set a fresh temporary `KET_HOME`, set `REGISTRY` to the extracted absolute registry directory and set `PUBLISHER_KEY` to the contents of `registry/TEST-PUBLISHER`. Never add this key to a real trust store. Each new test bundle uses a different publisher. Compiler toolchains and project test runners remain separate prerequisites.

## Existing repositories

Keep the original workers available until migration and rollback are verified. A source build can run the debug companions from its Cargo output directory. A release build accepts adjacent companions only when the CLI was built with their SHA-512 digests as shown in the [build instructions](../README.md#build-from-source-rust-1101). A minimal CLI needs a configured registry and signed packages for language operations. Existing opaque assets, including JavaScript files from older versions, need an explicit schema transition before reassignment.

Install each required package, for example `ket plugin install ts@1.0.0`. Review the output of `ket plugin migrate` for file identities, recovery source, byte differences and dependent verification. Reconcile any outstanding edits before proceeding. Apply the exact plan using `ket plugin migrate --apply PLAN`. A historical track keeps its original contract. To undo the change, preview `ket plugin migrate --rollback PATCH` and submit `ket plugin migrate --rollback PATCH --apply ROLLBACK_PLAN`. See [migration safety](plugin-migrations.md). The migration fixture checks the original four representations. The signed bundle test also restores Blood offline.

## Public source model

The optional `sourceModel: "ket.source/v1"` handshake extends [ket.plugin/v2](plugins.md#language-abi). It uses the same signed pins, staged sandbox, deadlines and JSON lines. Each session belongs to one artifact and policy.

* `plugin/parse_files` receives a package batch and returns one node list per input in order. A response with `more: true` continues via `plugin/parse_next` on the same session under the original deadline. Optional `config` carries the tsconfig text and the relative source root. The worker recreates only these inputs in temporary storage. The host checks language, module, file path and duplicate IDs.
* `plugin/bind_edit` starts with a `nodes` snapshot. Subsequent calls in the same session carry `upsert` nodes and `remove` IDs computed from the Merkle diff. A replacement session always starts with a fresh snapshot. Context includes same-language declarations and shared resource nodes. Tauri, HTTP, SQL/Prisma and GraphQL contracts use the host resource linkers during ingest and replay.
* `plugin/project_files` accepts `modules`, a shared `nodes` array with referenced declarations, and optional `maxOutputBytes`. It returns `files` containing projected modules. Responses exceeding the per-line output limit paginate across `more: true` / `plugin/project_next` under the original deadline, streaming individual oversized modules in bounded base64 `fileChunk` frames. The host checks requested modules and source or contract-stub paths. Projection is batched at 32 modules.
* `plugin/analyze` supports imports, TypeScript syntax diagnostics and Svelte script extraction. `plugin/discover_tests` with `kind: "cases"`, `path` and `source` returns source evidence for Jest/Vitest, pytest or Cargo. The existing host runners retain stable `suite:` IDs, select affected cases and check candidate and transplanted base reports. This form is separate from plugin-executed witnesses advertised with `discoverTests`.
* `plugin/merge` uses `ket.merge/v1`. A candidate with all partitions empty requires independent reconstruction by the host's bounded line merger and exact byte equality. Structural candidates use ordered byte ranges. Invalid replies, conflicting changes and worker errors stop reconciliation.

## Release and measurement

Version each crate independently. Build with `cargo build --locked --release -p ket-lang-ts` or the corresponding package name. The release matrix stages worker candidates separately from the production publish job. Test a candidate with `ket plugin test PATH`. Each includes a single-declaration fixture. Assemble one platform map per version, using Rust OS and architecture names and SHA-512 over the exact executable bytes. Sign the canonical `Package::payload()` under the registry publisher policy. Publish the matching files and index together only after release approval. This change supplies test signing and CI artifacts only.

Run `cargo test -p ket-lang --test official -- --nocapture` after building the workers. The test times 500 binds after one warmup on 500 files per language. Local macOS arm64 debug measurements on the same fixture gave the following medians in microseconds. These figures exclude cold startup and include IPC for workers.

| Language | In process at 5e00e07 | Worker |
| --- | ---: | ---: |
| TypeScript | 51 | 75 |
| Rust | 45 | 78 |
| Python | 51 | 74 |
| Svelte | 40 | 71 |

IPC added 24–33 microseconds per median bind in this run. Run `ket bench --suite a` and `ket bench --suite b --max-nodes 1000 --max-patches 10 --samples 3` for broader workloads. The full release ladder is described in [BENCHMARKS.md](../BENCHMARKS.md).
