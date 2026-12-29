# On-demand structured data and prose

The signed catalog can distribute these two independent native workers alongside [media and vector](media-resources.md). Each package starts at 1.0.0, uses `ket.plugin/v2`, semantic schema 1 and storage version 1. The package ID is also the durable adapter ID.

| Package | Extensions | Stored language | Unit of change |
| --- | --- | --- | --- |
| `markdown` | .md, .mdx, .txt | `resource:markdown` | Heading, section, fence or plain-text paragraph |
| `structured` | .json, .yaml, .yml, .toml, .csv | `resource:structured` | Nested key, table field or row and column |

## Choosing a handler

Register the [trusted source](plugins.md#local-trust-and-installation) independently. Check its public key and allowed capabilities before use. A fresh `ket init --auto-install-plugins` discovers matching packages from that catalog. A Markdown-only tree downloads just `markdown`. Each reviewed pin takes precedence over suggestions. A repository without a source or pins keeps its existing behavior.

To add the first JSON file in an initialized Markdown repository, first land the pin. The following sequence assumes the new file is untracked and no other migration is pending.

```sh
ket plugin sync --discover --path items.json
ket plugin install structured@1.0.0
ket plugin migrate
ket plugin migrate --apply PLAN
ket land -m "Add items"
ket plugin resolve edit --path items.json
ket plugin resolve verify --frontier F0
```

Replace PLAN with the preview digest after checking `pinOnly`, file paths, identities, witnesses and zero byte differences. A normal land uses the committed registry. Landing a file together with a draft can leave it an Asset. Use [explicit migration](plugin-migrations.md) to promote an existing Asset. Promotion retains its root ID. New documents and all semantic children use the original deterministic identifiers. Existing semantic files keep their assigned handlers, including .txt. A generic unclaimed text file such as NOTICE uses Ket's bounded line merge with no package. Opaque overrides and binary recovery stay in the host.

For existing workspaces, inspect `ket plugin show` at the selected Frontier or Track. Keep the old release available and use `ket plugin resolve edit` and `ket plugin resolve verify` to warm matching packages before disconnecting. With no declaration, install the desired exact version and inspect the migration preview first. A compatible implementation-only change can land as a pin edit. A changed representation requires migration. When the capability set changes, remove the old declaration and install the replacement in the same proposal. Preview compensation with `ket plugin migrate --rollback PATCH`, then repeat with `--apply PLAN`. The old signed contract and bytes must still be available.

Use `ket plugin bundle ../bundle` after warming the complete lock. Register the bundled source under its original name with the independently checked key on a disconnected machine. Run `ket plugin --root ../bundle sync` to populate the cache from disk and `ket plugin --offline verify` in the workspace. Set `KET_OFFLINE=1` for normal offline work. A missing or revoked required package blocks authoring. Checkout and server replay use stored records and standard chunks without the authoring process.

## Public layout protocol

Any trusted publisher can implement these layouts. The signed capabilities are `["resource","resource.layout"]`. Grant both for edit and verify. The optional view can use the same grants. The signed extension set must exactly match the table, without magic or media hints. This prevents a prose package from claiming all UTF-8 input. The worker advertises `["layout","ingest","bind"]` in its [resource handshake](resource-plugins.md). The layout marker opts into receiving all authorized ranges in the initial request. Ordinary partition workers continue to request ranges as needed.

For either `resource/ingest` or `resource/bind`, concatenate the decoded ranges in order and check the byte count against `sizes[0]`. Return a JSON array in source order. The following examples describe `{"price":42}` and a single Markdown heading.

```json
[{"keyPath":"price","valueRaw":"42","valueType":"number","order":1}]
```

```json
[{"kind":"heading","key":"heading:guide","signature":"md:heading:h1:guide","body":"# Guide\n","orderRank":100}]
```

Structured order starts at one. Value types are string, number, integer, float, boolean, null, array, object, inline_table, datetime, empty and unknown. Prose ranks increase by 100 starting at 100. Valid kinds are heading, section and code_block. Bodies must concatenate to the exact original bytes. Keys are unique and subject to the public 256-byte limit. The host checks the proposed structure and lossless projection, constructs graph operations and computes links, diffs, conflicts and witnesses. Workers never submit graph IDs or patches. The public Rust helpers `resource_structured::structured_records` and `resource_markdown::prose_records` implement the existing key and signature conventions. See [the worker loop](../plugins/resources/worker.rs).

The v2 limits are 16 ranges of 64 KiB each, 4,096 records and the sandbox response limit. Oversized prose fails explicitly. Structured inputs of at least 512 KiB, invalid UTF-8 or NUL-containing data retain the existing blob path. Failed initial structured parses retain the original document with zero entries. Failed edits are rejected. Keep the built-in readers for legacy graphs and offline recovery.

## Reproduce and release

From the repository root on a supported Linux or macOS sandbox host, run the following commands.

```sh
bash plugins/resources/check.sh
KET_RESOURCE_BIN_DIR="$PWD/target/release" cargo test --release -p ket-lang --test resource_adapters official_resource_benchmark -- --ignored --nocapture
```

The check builds release binaries, uses a disposable signing key and isolated homes, verifies a relocated bundle covering structured data, prose, [ZIP and PDF](container-resources.md), [media and vectors](media-resources.md), and [databases, datasets and models](binary-resources.md), then runs parity, upgrade, history, rollback and plugin-free server tests. The version 2 TOML transition uses a deliberately different test worker. It is a migration fixture. To test a third-party build, run `ket plugin test BINARY --fixture FILE` with a self-contained document and rerun the parity fixture against a directory containing compatible binaries named markdown and structured.

Bump only the changed worker's Cargo package version. Run **Prepare resource packages** on the reviewed commit. It builds Linux and macOS x86_64 and aarch64 binaries plus Windows x86_64, collecting unsigned files and detached signing inputs. For a local single-platform rehearsal, replace the platform below as appropriate and use a fresh output directory.

```sh
cargo metadata --locked --format-version 1 --no-deps |
  cargo run --locked -p ket-daemon --example resource_catalog -- prepare unsigned macos-aarch64=target/release
```

Check the platform matrix, artifact digests, extensions, versions and capabilities. Sign the selected .payload file with the approved publisher process described in [Publishing](plugins.md#publishing). Add the corresponding JSON package and base64 signature as a release in the shared index. Upload immutable artifacts before updating the index. Retain historical versions for replay, offline mirrors and rollback. Verify the staged catalog and exported bundles under the independently approved public key before promotion. Neither workflow publishes releases or changes the compiled publisher root. The catalog builder's test mode prints only a disposable public key.

## Performance and rollout

A release run on macOS arm64 used a 256-key JSON object and 128 Markdown sections. Cold time includes registry construction, local digest checks, sandbox launch, negotiation, ingestion and graph construction. Edit time is the mean of 100 binds against the same graph with the worker still running. Registry transport, package installation and CLI process startup are outside this benchmark.

| Fixture | Built-in cold | Worker cold | Built-in edit | Worker edit |
| --- | ---: | ---: | ---: | ---: |
| JSON | 1.24 ms | 40.78 ms | 0.32 ms | 0.63 ms |
| Markdown | 0.81 ms | 31.67 ms | 0.81 ms | 1.08 ms |

The worker uses one sandbox session for the handshake and subsequent parses, with all bounded ranges sent together. The cold launch cost remains substantial on small documents. Use signed pins to opt into the workers. Keep the compatibility implementation available and repeat these measurements on the target platforms before retiring any built-in dependency.
