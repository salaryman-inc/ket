# Reproducible binary resources

Use a tracked `<output>.ket-derived` JSON file when a binary must match its sources.
For example, an SVG exporter can read a logo on stdin and write a PNG on stdout.
Ket rejects stale candidates during `ket check`, MCP `ket_check` and `ket_land`,
and lens landing. Regeneration is explicit.

## Declare and regenerate

Start in the lens root. Install a trusted native filter outside the repository.
Only install tools intended to accept untrusted inputs **and arguments**. Each
verifier needs the same binary and an absolute `KET_DERIVED_TOOLS` directory,
including the daemon process. A recipe cannot select an executable by path.

```sh
export KET_DERIVED_TOOLS="$HOME/.local/share/ket/filters"
mkdir -p "$KET_DERIVED_TOOLS"
tool=/opt/tools/svg-to-png
pin=$(shasum -a 512 "$tool" | awk '{print $1}')
cp "$tool" "$KET_DERIVED_TOOLS/$pin"
cat > icon.png.ket-derived <<JSON
{
  "recipe": {
    "recipeId": "icon-192",
    "toolFingerprint": "$pin",
    "sources": ["logo.svg"],
    "args": ["--width", "192"]
  }
}
JSON
ket derive icon.png.ket-derived
ket check
```

Adapt the flags to the filter. Sources are repository-relative resource paths.
Ket concatenates their exact projected bytes in order, without delimiters. Use
self-framing formats for multiple inputs. The tool receives literal arguments.
Each invocation replaces the named output and writes the recipe, ordered input
and output SHA-512 hashes to the sidecar. Avoid editing the hashes by hand.
If a write is interrupted, rerun the command. Regenerate chains upstream first.
Cycles fail verification. After moving a source, update its path in the recipe.

Land the sources, sidecar and output together. Lens planning groups clean changes
when a sidecar changes. The graph resolves each declaration to a `DerivedFrom`
contract with stable source node IDs and dependency edges. Source projection
uses the resource adapter registry, so a file represented by multiple semantic
nodes contributes all those dependencies. The output is an opaque asset with
an empty body and a signed `BlobRef`, even when its bytes happen to be UTF-8.
The chunk store holds the content. Checkout, sync and lazy hydration use the
normal verified blob path and need no exporter. Missing chunks require recovery
or fetch. Keep all three files tracked and hydrate inputs before regeneration.

## Verification and limits

Ket hashes the installed tool and executes a private copy twice in fresh
sandboxes. The output digests must match each other and the candidate blob.
A bounded process-local cache remembers successful digests by recipe hash
(including the pin) and ordered input hashes. Hits still require the pinned
binary and reconstructed, digest-verified blob. Restarting the verifier clears
the proof cache. A lock alone cannot establish reproducibility.

The runner clears the environment, sets `LC_ALL=C`, `TZ=UTC` and
`SOURCE_DATE_EPOCH=0`, denies external networking and exposes no workspace
or writable directory. Linux requires Bubblewrap and prlimit under `/usr/bin`.
macOS uses Seatbelt. Other platforms fail closed, as do unavailable tools or
isolation primitives, even with unsafe witness execution enabled. Use standalone
filters with no external plugins or data. System runtime libraries remain
host-provided. A single tool pin requires compatible hosts. The two-run check
detects differing bytes but cannot prove determinism for every possible run.

Each run gets 5 CPU seconds, 10 seconds wall time and 512 MiB of memory
(Linux address space, sampled process-group RSS on macOS). Limits are 128 MiB
per tool, 64 MiB total input, 32 MiB output, 64 sources and 64 arguments per
recipe, 64 KiB per sidecar and 64 declarations per graph. Larger models need
a different storage or execution policy.
