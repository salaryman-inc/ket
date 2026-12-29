# Reading history across plugin changes

Run these commands inside an initialized workspace. Replace the example Frontiers and file with ones in your history.

```sh
ket diff F1..F6 --stat
ket diff track:frozen..F6 --json
ket diff F1..F6 --recorded --json
ket show F6 --json
ket plugin history --at F2 --path foo.toy
ket plugin history --from F1 --to F6 --format toy
ket plugin index
```

Ordinary range comparisons replay the requested Frontiers, Tracks, clean proposals or releases. For plugin files Ket tries the **same currently committed handler** on both sides, offline. The working copy of `ket.plugins` is ignored. An old language projection uses the old pinned implementation only if it still passes local trust, artifact and capability checks. Resource partitions can often be reconstructed by the host alone. Historical queries never install a handler, run a migration hook or update the active lock.

For example, suppose F0 tracked an unknown extension as text. F1 changed a function and F2 promoted that file to a language adapter. `ket diff F1..F2` reports zero content changes when both representations recover the same bytes. `ket diff F0..F2` shows the real edit. Its file evidence attributes the change to the F1 patch. The migration ID remains under `migrations`. Use `--recorded` for the original graph comparison, including the contract and replaced identities. Both range HTTP endpoints accept `recorded=true`. Use `ket show F2 --json` to inspect the signed intent, operations, audit hash and verification result.

## Reading the evidence

The JSON `interpretation` list describes each interpreted file. Each endpoint lists its source Frontier, recorded node IDs, recorded handler, content digest and recovery method. `original` denotes an Asset or a lossless resource partition. `projection` is reconstructed from recorded nodes. `receiptProjection` requires a matching migration representation and digest, plus recoverable pre-migration bytes or a saved projection. Neither projection proves original formatting.

* `derived` lists the common handler, artifact digest, semantic schema, configuration digest, revision context and derived entities. Both parses must project back to their inputs. Identifiers in this view belong to that parser.
* `recordedPatches` identifies file edits by patch, author and touched recorded identities. `mappings` preserves the direction of migration receipts, including split and merge sets. `lineage` suggests possible renames or splits among removed and added entities of the same kind in a file. Multiple candidates remain ambiguous. Neither inferred matches nor file authorship establish who wrote a newly discovered symbol.
* `text` gives the bounded unified diff of recoverable, authorized text when a suitable parser is unavailable. Hosted comparisons have no local package authority and use this fallback. A `gap` indicates unavailable source or unsupported recovery. A gap is not proof that content stayed unchanged. Check `omitted` and `restrictedContentOmitted` for budget and policy limits.

## Lazy reads and indexing

`plugin history` and its alias `plugin index` return an array of numbered transitions in audit order. F0 is the baseline. Each later row compares the preceding Frontier with the selected one, preserving line hunks and recorded contributors. Use `--at` for one row or inclusive `--from` and `--to` bounds. Omit both bounds for full history. Filter by handler ID or extension with `--format`, or by exact repository path with `--path`.

Repeat an interrupted run to reuse completed file parses, or resume at the next Frontier with `--from`. The local `.ket/history` directory holds checksummed, atomically published parses keyed by host version and platform, committed configuration including signed artifacts, path and content. Protect it like the checkout. Blob-backed parses requiring temporary chunks are recomputed. Permission checks, projection validation, graph linking and lineage run again in revision context. Missing or corrupt cache entries are disposable. Delete the directory and repeat the command to rebuild. No derived result participates in replay, verification, signing or merge decisions.
