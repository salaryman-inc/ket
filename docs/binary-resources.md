# Database, dataset and model packages

These independent native workers use the [public resource protocol](resource-plugins.md). The initial releases are 1.0.0, semantic schema 1, storage version 1. Sign the resource and codec capabilities. Follow the [on-demand install, migration, bundle and detached signing procedure](official-resources.md). Use a host with schema entries and the KETX1 decoder on every replica before enabling these packages.

| Package | Extensions | Contracts | Storage |
| --- | --- | --- | --- |
| database | .db, .sqlite, .sqlite3 | Tables and columns from the SQLite schema B-tree | Native pages |
| dataset | .parquet | Nested fields, physical and logical types, repetition, precision and scale | Header, row groups, footer |
| model | .safetensors, .onnx, .npy, .gguf | Tensor names, dimensions and element types, including ONNX graph inputs and outputs | Metadata and independent named payloads |

Use `ket init --auto-install-plugins` after trusting a catalog. An unclaimed checkout stays opaque. For an existing asset, review the migration and all proposed ownership changes before applying the plan. Run `bash plugins/resources/check.sh` for the release-build rehearsal. CI uses a disposable key. Recreate the small test files with [generate.py](../plugins/resources/fixtures/generate.py) in a Python environment containing NumPy, ONNX, PyArrow and Safetensors. The checked-in fixtures run without those Python packages.

## Contracts and review

An ingest or bind reply can include a schema map in addition to ordered parts.

```json
{"parts":[{"key":"@header","end":64},{"key":"@tensor:x","end":72,"width":4}],"schema":{"x":"F32 [2]"}}
```

Schema entries are host-identified ResourceEntry nodes. They have no physical range. The document records their names separately from the ordered payload keys. A signature change produces ChangeContract. Standard graph replay links code containing a quoted repository-relative path and a matching field or tensor name in the same node. For example, `read("sample.parquet")["price"]` depends on the price contract. Use `ket check --against-frontier --json` to inspect prospective stale consumers. Dynamic paths and data flow across functions require explicit references. The matcher is lexical and can include unrelated mentions in the same function.

Use `ket diff --format json` for the resourceSummary field. Small Safetensors diffs up to 64 KiB per side include L2 and maximum absolute changes for comparable finite F16, BF16 and F32 values. Web Review shows committed schema changes and changed payload names in the audit table using stored operations. It requires no weight downloads.

## Recovery and bounds

The optional storageHints operation requires the codec grant. Each physical part can specify a stride in bytes (512 through 1 MiB) or a numeric lane width (1, 2, 4 or 8). The host chooses cuts and computes all digests. Initial file ingest streams chunks, verifies them and stores the ordered built-in recipe. For equal-sized changed tensors Ket can use the existing causal delta manifest with a versioned chunk beginning with ASCII KETX1, one byte for width and a Zstd frame. The frame contains new bytes XOR parent bytes, concatenated by lane. Inverse transposition and XOR recover the target. The host checks the parent, chain depth, length and SHA-512. Unchanged tensors reuse the original BlobRef. Keep parent manifests, chunks and graph history for offline recovery.

The normal 16-read budget applies per operation, including both sides of a diff. Individual metadata buffers are capped at 512 KiB. ONNX skips length-delimited weights and reads bounded windows around fields. Large or fragmented metadata, unsupported ONNX value types, encrypted Parquet, SQLite schema records spanning overflow pages and non-UTF-8 DDL can fail extraction. Use a checkpointed SQLite file without outstanding WAL changes. The NPY reader supports simple numeric descriptors and GGUF supports little-endian v2/v3. A file can have at most 4,096 combined entries. Streaming storage permits at most 1,048,576 leaves per part. Header inspection accepts an open file and has no payload-sized allocation. Full edit binding, verification and checkout can still materialize the file.

## Advisory asset leases

Add `"advisoryLeaseGlobs": ["**/*.blend", "**/*.psd", "**/*.wav"]` to the repository policy. The default is empty. Use an authenticated HTTP remote with repository-wide read access and write access for changes.

```sh
ket lease acquire art/scene.blend --seconds 1800
ket lease list
ket status --json
ket lease release art/scene.blend
```

Use `ket lease --remote NAME list` to select a remote other than origin. The server accepts POST on `/v1/repos/{org}/{repo}/advisory-leases`. An empty object lists leases. Supply path and seconds to acquire or renew, or zero seconds to release. The authenticated actor owns the lease. Durations are limited to 24 hours. Another holder receives HTTP 409 on a competing lease request. Editing, landing and syncing remain independent of lease state.

Each successful lease command refreshes the workspace snapshot for that remote. CLI status, the LSP ket/status notification and Web Review read the last snapshot and omit expired records. Run `ket lease list` to see other authors' latest changes. Expiration uses Unix seconds.
