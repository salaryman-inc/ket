# Resource plugins

See [ZIP and PDF](container-resources.md) for container limits and recovery. See [structured data and prose](official-resources.md) for the public layout extension, on-demand installation, migration and native release builds.

Run the two self-contained Python 3 fixtures from the repository root. The test command stages the selected file and uses Ket's normal process sandbox.

```sh
ket plugin test plugins/resources/header.py
ket plugin test plugins/resources/records.py
```

[header.py](../plugins/resources/header.py) reads at most four bytes per side. [records.py](../plugins/resources/records.py) models a line as a named entity and links a value such as `@items.json#price` to a JSON key. A value of `@guide.md#heading:hello` targets a Markdown heading. Both examples provide a handshake fixture. Pass `--fixture FILE` to replace the main input. A semantic fixture can supply a `companions` map of repository-relative paths to UTF-8 texts for built-in handlers.

## Installation and negotiation

Follow [signed publishing and installation](plugins.md#publishing). Use signed package capabilities `["resource.diff","resource.inspect"]` for the header example and `["codec","resource"]` for records. Commit the reviewed [manifest and lock](plugin-requirements.md). A view-only package has an optional view operation. Semantic authoring uses edit and verify. A codec may be granted separately for edit. The built-in recovery path needs no project or decode grant. A signed language package can also expose resource methods. The existing language hook `plugin/extract_resources` still discovers references in source code.

Use the v2 JSON-RPC framing and sandbox described in [the host protocol](plugins.md#language-abi). V1 workers keep their original framing. The result of `plugin/capabilities` can contain this extension.

```json
{"protocol":"ket.plugin/v2","id":"header","extensions":[".hdr"],
 "resource":{"semanticSchema":1,"storageVersion":1,"operations":["inspect","diff"]}}
```

The host checks the signed identity, versions and extensions, then intersects the advertised operations with local grants. Operations are independent. A reader needs no binder or encoder. A semantic package can omit bind to expose a read-only representation. Unknown operations grant nothing.

## Bounded input

Each method starts with the repository path, input lengths and an empty list of ranges. The encoder receives an empty path. Diff has two inputs in before and after order. Other operations have one. A worker can return a read request instead of a final result.

```json
{"jsonrpc":"2.0","id":1,"method":"resource/inspect","params":{"path":"a.hdr","sizes":[900000000],"ranges":[]}}
{"jsonrpc":"2.0","id":1,"result":{"read":{"input":0,"offset":0,"length":4}}}
{"jsonrpc":"2.0","id":2,"method":"resource/inspect","params":{"path":"a.hdr","sizes":[900000000],"ranges":[{"read":{"input":0,"offset":0,"length":4},"base64":"S0VUMQ=="}]}}
{"jsonrpc":"2.0","id":2,"result":{"header":"4b455431"}}
```

Workers can add `batch` to their operations to receive all input ranges in order in the first call. This marker grants no operation by itself. The same read budget applies, with no further reads after a batch.

Offsets are zero-based bytes. Each operation permits 16 reads of 1 through 65,536 bytes, shared across both sides. No path or handle can be requested. Invalid indices, overflow, out-of-bounds reads and exhausted budgets fail the call. A worker can recompute the next request entirely from the supplied ranges. The host can seek directly in authorized files for large diffs. The CLI falls back to a text or binary view if a summary is unavailable.

| Method under `resource/` | Example final result |
| --- | --- |
| inspect | `{"header":"4b455431"}` |
| diff | `{"summary":"Header 4b455431 -> 4b455432"}` |
| ingest or bind | `{"parts":[{"key":"title","end":12},{"key":"price","end":37}]}` |
| contracts | `{"links":[{"from":"price","relation":"lookup","path":"items.json","key":"price"}]}` |
| project | `{"length":37,"sha512":"<128 lowercase hex digits>"}` |
| verify | `{"passed":true}` |
| decompose | `{"version":1,"ends":[12,37],"length":37,"sha512":"<128 lowercase hex digits>"}` |

## Identity, validation and replay

The first partition starts at zero. Each exclusive end must advance and the last must equal the input length. Empty input has zero parts. The limit is 4,096 entities and 4,096 relationships per file. Names are unique within a file, nonempty, at most 256 UTF-8 bytes and free of control characters. Keep names stable across value changes. The host slices the original bytes and stores the ordered keys and typed relationships in a ResourceDocument. Each ResourceEntry holds inline text or a standard BlobRef. A project operation attests the host's lossless concatenation by length and SHA-512.

The language tag is `resource:plugin/<package>/<semanticSchema>`. The handler namespace scopes relation names and entity IDs. IDs hash the domain, handler, path and key with NUL separators. The empty key denotes the document. Implementation releases can change while those identities and the interpretation of existing bytes remain stable. Binding checks the old representation before deriving changes. Existing opaque assets keep their identity. Adoption, replacement and schema changes need explicit migration.

Ket resolves each relationship to a unique accessible resource node by path and name. It derives UsesResource edges, contract hashes and assumptions locally. Workers cannot submit graph operations, choose target IDs or decide conflicts. Independent value edits touch separate nodes. Competing writes to the same node use Ket's normal superpositions. Server replay derives links from stored layouts without starting a worker. A missing required handler fails binding or verification. Restore the reviewed source and run `ket plugin sync` before retrying.

## Recovery limits

Recipe v1 accepts ordered cuts in the original bytes. Each chunk is at most 1 MiB and there are at most 4,096 cuts. The encoder must attest the original digest and length. Ket computes each leaf digest, builds the Merkle tree and runs the built-in ordered FastCDC chunk decoder to verify length and SHA-512 before publishing. Invalid, unsupported or custom-decoder recipes fall back to ordinary storage. This version accepts no executable decoder dependencies. A future extension would need a versioned, archived decoder and an offline recovery test.

A v1 recipe can also include `deflated`, an ordered subset of `ends` marking raw DEFLATE spans. The host inflates these under the [container limits](container-resources.md#bounds-and-fallback) and builds `ket.deflate-spans/v1`. Copy spans reference one verbatim chunk. A DEFLATE span references the expanded chunk and records its compressed length. The built-in decoder uses miniz_oxide 0.8.9 at level 6 to recreate the stream. If the stream differs, Ket adds a Zstandard dictionary delta against the canonical stream, or copies the original span when the delta would be at least as large. The same pinned encoder and decoder are required for the lifetime of this recipe ID. Older hosts reject the extra field and fall back during ingest.

Keep the graph, manifests and referenced chunks together. Checkout reconstructs the ordered bytes without the publisher, registry or authoring executable. Missing or corrupt stored objects fail recovery. The records example reads the entire input and is limited to 1 MiB per call. Larger formats can sample headers and indices within the same budget. The Rust API exposes `plugin::resource::{MAX_READ, MAX_READS, MAX_PARTS, restore}` and `storage_codec::FASTCDC_MAX_SIZE`.

See [binary resources](binary-resources.md) for optional schema entries, host-verified storage hints, bounded file inspection and the built-in KETX1 causal delta frame.

## Optional v1 media fields

See [media and vector resources](media-resources.md) for limits, package selection, witnesses and offline tests. These additions are available to third-party v2 workers.

An ingest or bind part can set `"blob":true` to force pointer-only storage of its original slice. A response may contain a `metadata` object of at most 16 entries. Ket prefixes each serialized key and value with `metadata:` in the document's behavior tags and validates the 256-byte limit. For a whole raster return `{"parts":[],"raster":"png"}` or use `"webp"`. Ket derives and checks every tile itself. No worker-supplied pixels, identifiers or executable decoder are accepted.

The ordered-cut recipe remains the default. A codec may instead return an empty `ends` array and a `raster` field with the same attestation fields as v1. Ket records the reserved host codec `ket.rgba.v1`. For decompose inputs exceeding the 16-range budget the host also supplies `params.sha512` so an index reader can identify the complete input. Ket still independently verifies all proposed cuts, length and reconstructed digest before storing a manifest. Unrecognized custom codecs retain the existing recovery restrictions.
