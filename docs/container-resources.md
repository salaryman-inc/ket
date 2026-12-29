# ZIP and PDF resource packages

The native `archive` and `pdf` packages start at 1.0.0. Each declares `codec`, `resource.inspect` and `resource.diff` independently through the [public resource protocol](resource-plugins.md). The graph keeps an Asset with one BlobRef. The packages provide storage and review without changing semantic identity or merge behavior.

| Worker | Signed extensions | Review |
| --- | --- | --- |
| archive | .zip, .docx, .xlsx, .pptx, .epub, .jar, .apk, .odt, .sketch, .usdz, .kmz | Added, changed and removed members, with brief text excerpts for supported UTF-8 entries |
| pdf | .pdf | Page numbers from the page tree, image and font object changes |

## Installation and recovery

Use the [official release and trust procedure](official-resources.md#reproduce-and-release) with a reviewed publisher. This repository prepares unsigned artifacts. The test catalog uses an ephemeral key. A clean `ket init --auto-install-plugins` downloads matching packages from the configured catalog. A tree containing neither format requires neither package. For an existing workspace, use `ket plugin sync --discover --path report.pdf`, install the reviewed version and preview and apply the pin migration before landing edits. Keep the signed lock and cache for offline authoring. Use `ket plugin bundle` for a disconnected installation.

Upgrade readers and servers to a build with the built-in `ket.deflate-spans/v1` decoder before enabling ZIP authoring. Preserve the graph, chunk manifests and chunks. Both formats recover offline without a plugin, catalog or network. Older hosts may reject the DEFLATE recipe. The host verifies length and SHA-512 before storing a recipe and again on recovery. Corrupt or missing stored data fails recovery.

## Bounds and fallback

Both workers use the batch operation. A call can read 16 ranges of 64 KiB, shared across both sides of a diff. A file over 1 MiB uses ordinary storage. A comparison that needs more than 16 ranges uses the generic view. Web Review limits enrichment to eight asset changes across the latest eight audit entries with available bases, and eight competing variants per snapshot. Restricted readers do not receive those summaries.

* ZIP checks local and central headers, offsets, descriptor sizes, UTF-8 names and CRCs. It accepts up to 1,024 stored or raw DEFLATE entries, 1 MiB expanded per member, 8 MiB total and 100-fold expansion per member. It never extracts to paths or recursively opens members. Single-entry archives and archives averaging less than 64 input bytes per proposed member cut skip decomposition. Headers, descriptors, signing blocks and directory bytes remain verbatim. Member comparisons use uncompressed SHA-512. Text excerpts strip markup without evaluating entities.
* PDF accepts a single generation-zero xref section starting at object zero or a contiguous xref stream with direct lengths and optional FlateDecode. The limit is 2,048 slots and 32 levels of dictionary and page-tree nesting. The worker inflates only the xref index, bounded by the row widths, slot count and a 100-fold ratio. It keeps streams verbatim. Inspection reports version, page count, image and font object IDs and embedded font streams. Page hashes include the page dictionary and ordered content streams. Image and font changes are reported separately. The worker does not render pages or execute PDF actions.
* Encrypted inputs, failed structural checks, ambiguous names, cyclic page trees, ZIP64, PDF object streams, incremental xref chains and unsupported encodings fall back to generic storage. Optional review failures leave ordinary binary handling available.

## Reproduce

Run `bash plugins/resources/check.sh` with Python 3.9 or newer. The [fixture generator](../plugins/resources/containers.py) creates small ZIP containers with representative member paths and synthetic two-page PDFs with both xref encodings. It checks selective discovery, sandbox execution, chunk reuse, CLI and Web Review output, generic fallback and exact offline checkout before and after editing with the cache and catalog removed. The ZIP fixtures exercise container behavior, without requiring complete Office or publishing documents. The font stream is a synthetic byte fixture. To test another file, run `ket plugin test target/release/archive --fixture report.docx` or `ket plugin test target/release/pdf --fixture report.pdf`.
