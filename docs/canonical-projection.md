# Canonical Projection for Rust & TypeScript (`#323`)

Canonical projection renders a deterministic, project-configured source tree from Ket's semantic graph for builds, CI, shared exports, and canonical lenses—without requiring a separate formatting pass and without altering stored graph bytes or Git round-trip defaults.

## Projection Modes & Defaults

| Mode | Default Where | Behavior |
| --- | --- | --- |
| **`preserved`** (`#322`) | Unconfigured repositories; `ket git-export` / `ket git-sync`; `ket open` / `ket lens spawn` | Patches only affected declarations, references, and imports while leaving untouched source bytes intact for minimal Git diffs. Never invokes formatters and works with no formatter installed. |
| **`canonical`** (`#323`) | Explicit `--projection canonical`, or `ket checkout` / `ket export` when project config sets `"defaultMode": "canonical"` | Renders each complete authorized module from the graph (after visibility and redaction rules), then formats Rust (`rs`) and TypeScript (`ts`) source—including full function bodies written directly into nodes—through the pinned language plugin. |

Unconfigured repositories always retain `preserved` defaults. You can always pass `--projection preserved` explicitly on `ket checkout`, `ket export`, `ket git-export`, or `ket git-sync` to keep Git round trips byte-preserving even when a project configures canonical formatting.

## Selecting Canonical Mode

```sh
# Reproducible checkout of a Frontier, track, or release
ket checkout F12 --out ./build-src --projection canonical

# Direct export of a repository graph
ket export . ./dist-src --projection canonical

# Explicit canonical Git export (default remains `preserved` for Git round trips)
ket git-export . ./git-mirror --projection canonical
ket git-sync . ./git-mirror --projection canonical

# Open a canonical local lens or agent lens
ket open . ./canonical-lens --projection canonical
ket lens spawn bot ./bot-lens --projection canonical

# Override with an explicit versioned settings file
ket checkout F12 --out ./build-src --projection canonical --projection-config ./ket.projection.json
```

## Versioned Project Configuration (`schemaVersion: 1`)

Projects configure canonical projection once via either:

1. **Tracked `ket.projection.json`** at the repository root (committed into the semantic graph so every clean machine and CI runner resolves the exact same settings from the Frontier—ambient working-directory files are ignored).
2. **`.ket/config.json`** under `"canonicalProjection"` (protected by the workspace `trustAnchorMac`).
3. **Explicit `--projection-config <PATH>`** on checkout, export, Git bridge, or lens commands.

Precedence: `--projection-config` > `.ket/config.json` (`canonicalProjection`) > committed `ket.projection.json` in the graph > compiled defaults. Local user preferences (`~/.ket/settings.json`), working directory, `NO_COLOR`, `.prettierrc`, `.editorconfig`, `rustfmt.toml`, and project hooks never affect canonical output.

### Example `ket.projection.json`

```json
{
  "schemaVersion": 1,
  "defaultMode": "preserved",
  "rust": {
    "backend": "builtin",
    "edition": "2021",
    "lineWidth": 100,
    "indentStyle": "spaces",
    "indentWidth": 4,
    "lineEnding": "lf",
    "trailingComma": "vertical"
  },
  "typescript": {
    "backend": "builtin",
    "lineWidth": 100,
    "indentStyle": "spaces",
    "indentWidth": 2,
    "lineEnding": "lf",
    "semicolons": "always",
    "quoteStyle": "preserve",
    "trailingComma": "all",
    "arrowParens": "always"
  }
}
```

### Rust Options (`rust`)

| Key | Allowed Values | Default |
| --- | --- | --- |
| `backend` | `"builtin"` \| `"rustfmt"` | `"builtin"` |
| `backendVersion` | Pin string (e.g. `"ket-rust-fmt-v1"` or `"1.9.0-stable"`); **required** when `backend = "rustfmt"` | `"ket-rust-fmt-v1"` |
| `backendPath` | Absolute executable path (local `.ket/config.json` / `--projection-config` only; **rejected** in tracked `ket.projection.json` and with `backend = "builtin"`) | omitted |
| `backendSha512` | Optional 128-hex `SHA-512` digest pin for external `rustfmt` (rejected with `backend = "builtin"`) | omitted |
| `edition` | `"2018"` \| `"2021"` \| `"2024"` | `"2021"` |
| `lineWidth` | `40..=320` (must be `>= 4 * indentWidth`) | `100` |
| `indentStyle` | `"spaces"` \| `"tabs"` | `"spaces"` |
| `indentWidth` | `1..=16` | `4` |
| `lineEnding` | `"lf"` \| `"crlf"` | `"lf"` |
| `trailingComma` | `"vertical"` \| `"always"` \| `"never"` (`"always"`/`"never"` rejected on stable `rustfmt`) | `"vertical"` |

### TypeScript Options (`typescript`)

| Key | Allowed Values | Default |
| --- | --- | --- |
| `backend` | `"builtin"` \| `"prettier"` | `"builtin"` |
| `backendVersion` | Pin string (e.g. `"ket-ts-fmt-v1"` or `"3.5.3"`); **required** when `backend = "prettier"` | `"ket-ts-fmt-v1"` |
| `backendPath` | Absolute executable path (local `.ket/config.json` / `--projection-config` only; **rejected** in tracked `ket.projection.json` and with `backend = "builtin"`) | omitted |
| `backendSha512` | Optional 128-hex `SHA-512` digest pin for external `prettier` (rejected with `backend = "builtin"`) | omitted |
| `lineWidth` | `40..=320` (must be `>= 4 * indentWidth`) | `100` |
| `indentStyle` | `"spaces"` \| `"tabs"` | `"spaces"` |
| `indentWidth` | `1..=16` | `2` |
| `lineEnding` | `"lf"` \| `"crlf"` | `"lf"` |
| `semicolons` | `"always"` \| `"as-needed"` | `"always"` |
| `quoteStyle` | `"preserve"` \| `"double"` \| `"single"` (`"preserve"` is **rejected** when `backend = "prettier"`) | `"preserve"` |
| `trailingComma` | `"all"` \| `"es5"` \| `"none"` | `"all"` |
| `arrowParens` | `"always"` \| `"avoid"` | `"always"` |

Unknown fields, unsupported `schemaVersion` values, unpinned external backends, and conflicting combinations fail closed before any output files are written.

## Pinned Backends & Plugin Trust Boundary

Formatting runs inside the signed, OS-sandboxed language plugin workers (`ket-lang-rust` and `ket-lang-ts` over `ket.format/v1`):

- **`builtin` (`ket-rust-fmt-v1` / `ket-ts-fmt-v1`):** Compiled into the signed language plugins (`syn` + `proc-macro2` for Rust, `oxc_parser` + `oxc_ast` for TypeScript). Produces byte-identical, idempotent output across Linux, macOS, and Windows with zero external tool installation. Preserves directives (`#![...]`, `"use client"`), doc/inline comments, `#[rustfmt::skip]` / `prettier-ignore`, macro token spacing, raw strings, template literals, regexes, JSX text, ASI line breaks, 1-tuples, sparse arrays, side-effect ordering, and distinct colliding paths.
- **External pinned backends (`rustfmt`, `prettier`):** Executed inside the sandboxed plugin trust boundary in a fresh empty working directory with a scrubbed environment (`HOME` and `XDG_CONFIG_HOME` isolated, no `RUSTFMT_*`, `PRETTIER_*`, or `NODE_OPTIONS`). `rustfmt` receives an isolated generated `--config-path` and `--emit stdout`; `prettier` receives `--no-config --no-editorconfig --ignore-path <empty> --stdin-filepath <rel>`. Both verify `--version` against `backendVersion` (and optional `backendSha512`) before formatting.
- **Fail-closed error handling:** Unavailable binaries, version/digest mismatches, syntax errors, and non-zero formatter exits abort before mutating target files or publishing lenses—never silently claiming canonical output. Ingestion and preserved export remain available even when a configured canonical formatter is missing.

## Caching, Semantics & Confidentiality

- **Rendered-output cache (`.ket/cache/canonical-projection.json`):** Keyed by the `SHA-512` of the **actual authorized rendered input bytes** (post-visibility/post-redaction), language, relative file path, effective configuration digest, plugin version + binary pin digest, formatter backend + verified version/binary digest, and visibility context.
- **Confidentiality boundaries:** `OpaqueScope` nodes are excluded and `BodyOnly` nodes are stubbed or omitted before formatting on public exports, and the pre-commit leak gate runs again on canonical output. Authorized decrypted lenses and private lenses use isolated non-public visibility keys and are never persisted to the shared disk cache.
- **Semantic isolation (`#325`):** Canonical formatting never runs during ingestion, graph writes, or preserved exports. Stored node bytes, Merkle roots, dependency invalidation, and semantic test selection remain unchanged across formatting settings or formatter upgrades.

## Adopting Canonical Formatting

1. **Start without changing defaults:** Keep `defaultMode: "preserved"` while verifying canonical output in CI via `ket checkout <ref> --out ./ci-src --projection canonical`.
2. **Commit `ket.projection.json`:** Pin your team's `rust` and `typescript` options once (start with `"backend": "builtin"` for zero-dependency reproducibility, or pin exact `rustfmt` / `prettier` versions installed in your CI image).
3. **Verify round trips:** Confirm builds and tests pass on canonical checkouts while Git round trips continue using `ket git-export` (preserved by default).
4. **Optionally flip `defaultMode`:** Set `"defaultMode": "canonical"` in `ket.projection.json` once CI and checkout consumers expect canonical output by default; pass `--projection preserved` whenever you need exact stored bytes.

## When a Separate Formatter Is Still Needed

Canonical projection covers reproducible Rust and TypeScript source rendering from Ket's graph, but a dedicated project formatter or linter pass is still needed when:

- Formatting languages other than Rust and TypeScript (for example Python, Svelte, CSS, SQL, Markdown, or YAML).
- Relying on custom Prettier plugins, Tailwind class sorters, or experimental/nightly `rustfmt` options outside the versioned canonical schema.
- Applying semantic or lint-driven code rewrites (`eslint --fix`, `clippy --fix`, import sorting that reorders side-effectful imports, or codemods), which change semantics rather than pure presentation.
- Enforcing formatting on non-code files or generated build artifacts that bypass Rust/TypeScript module projection.

Personal developer style overrides (`#324`) reuse this exact `ket.format/v1` pipeline with isolated personal caches and are documented separately once implemented.
