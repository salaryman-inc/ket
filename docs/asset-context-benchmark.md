# Bounded Asset Context Read Benchmark (`#379`)

Reproducible before/after evaluation of bounded, plugin-supplied asset context reads against the locked v1 resource budgets (`#377`) on the pinned `rust-lang/rust` (`4b4d4d6630cb999974c5479934ccf4a291f4831f`, `260,548` nodes, `26,187` `__assets__` nodes) and `elastic/kibana` (`ad7284e42fe7346053520a8269a0c30cc9cfdb9b`, `442,527` nodes, `53,963` `__assets__` nodes) corpora.

## Environment & Methodology

- **Host**: Linux 7.0.0 x86_64 (`glibc 2.43`), warm filesystem, concurrency 1, default workspace cache budgets (`KET_CACHE_*` and `KET_WORKSPACE_CACHE_BUDGET_BYTES` unset; `graph_meta_blocks` default budget `8 MiB`).
- **Binaries**: Release builds (`cargo build --release --locked`) with identical pinned standalone language workers (`ket-lang-rust`, `ket-lang-ts`, `ket-lang-python`, `ket-lang-svelte`) comparing baseline `c57dd8f` (`before`) against this change (`after`).
- **Sampling**: `100` warm samples per session via `benchmarks/asset-context/run.py` in isolated reopened `ket serve <ws> --profile full` processes, reporting cold latency, warm median (`p50`), nearest-rank `p95`, peak session RSS, `graph_meta_blocks` cache metrics, and returned relationships across three modes:
  1. `plain`: `ket_read(symbol=asset, includeContext=false)`
  2. `context_after_source`: `ket_read(symbol=asset, includeContext=true)` after one `first_context` source read (matching `benchmarks/resources/run.py`'s reopen sequence, where the asset and its relationships are still completely cold)
  3. `context_first`: `ket_read(symbol=asset, includeContext=true)` as the very first contextual read in a freshly reopened session (includes cold-opening `.ket/witness-index.bin`)

Note: These measurements were collected on a Linux x86_64 worker rather than the locked M4 Max 64 GiB macOS reference host (`benchmarks/resources/README.md`), so they serve as controlled before/after comparative evidence on identical hardware rather than substituting for a reference-host run.

## Before / After Results (Default Budgets, `N = 100` Warm Samples)

Targets from `#379` / `#377`: warm median `<= 2 ms`, warm p95 `<= 5 ms`, cold context `< 25 ms`, without increasing the default `8 MiB` `graph_meta_blocks` cache budget.

### `rust-lang/rust` · `__assets__::.github/ISSUE_TEMPLATE/rustdoc.md` (`26,187` assets)

| Build | Mode | Cold (ms) | Warm p50 (ms) | Warm p95 (ms) | Peak RSS (MiB) | `graph_meta_blocks` misses / evictions / reloads | Returned Relationships / Legacy Internal Imports |
|---|---|---:|---:|---:|---:|---|---|
| `before` (`c57dd8f`) | `plain` | `4.037` | `1.264` | `1.319` | `24.84` | `5 / 0 / 0` (`0.32 MiB`) | — |
| `after` | `plain` | **`0.757`** | **`0.346`** | **`0.365`** | `23.11` | `5 / 0 / 0` (`0.32 MiB`) | — |
| `before` (`c57dd8f`) | `context_after_source` | `311.487` | `353.032` | `380.225` | `58.08` | `177,259 / 177,023 / 176,651` (`7.97 MiB`) | `callees=0`, `callers=0`, **`imports.internal=824`** (unrelated `__assets__` scan) |
| `after` | `context_after_source` | **`0.926`** | **`0.350`** | **`0.375`** | **`27.25`** | **`8 / 0 / 0`** (`0.45 MiB`) | `relationships=0`, `callees=0`, `callers=0`, `imports.internal=0` (`markdown`) |
| `before` (`c57dd8f`) | `context_first` | `316.928` | `354.356` | `372.593` | `57.23` | `177,256 / 177,020 / 176,650` (`7.97 MiB`) | `callees=0`, `callers=0`, `imports.internal=824` |
| `after` | `context_first` | **`5.872`** | **`0.360`** | **`0.482`** | **`25.33`** | **`5 / 0 / 0`** (`0.32 MiB`) | `relationships=0`, `callees=0`, `callers=0`, `imports.internal=0` (`markdown`) |

### `elastic/kibana` · `__assets__::.agents/skills/accessibility/references/components/button_links.md` (`53,963` assets)

| Build | Mode | Cold (ms) | Warm p50 (ms) | Warm p95 (ms) | Peak RSS (MiB) | `graph_meta_blocks` misses / evictions / reloads | Returned Relationships / Legacy Internal Imports |
|---|---|---:|---:|---:|---:|---|---|
| `before` (`c57dd8f`) | `plain` | `6.569` | `2.380` | `2.450` | `32.26` | `5 / 0 / 0` (`0.29 MiB`) | — |
| `after` | `plain` | **`0.931`** | **`0.345`** | **`0.510`** | `26.78` | `5 / 0 / 0` (`0.29 MiB`) | — |
| `before` (`c57dd8f`) | `context_after_source` | `1,495.428` | `1,402.490` | `1,673.753` | `95.24` | `715,793 / 715,602 / 295,863` (`8.00 MiB`) | `callees=2`, `callers=1`, **`imports.internal=3,822`** (unrelated `__assets__` scan) |
| `after` | `context_after_source` | **`1.435`** | **`0.423`** | **`0.478`** | **`32.92`** | **`10 / 0 / 0`** (`0.52 MiB`) | `relationships=3`, `callees=2`, `callers=1`, `imports.internal=0` (`markdown`) |
| `before` (`c57dd8f`) | `context_first` | `1,501.386` | `1,337.272` | `1,658.334` | `98.23` | `715,789 / 715,598 / 295,863` (`8.00 MiB`) | `callees=2`, `callers=1`, `imports.internal=3,822` |
| `after` | `context_first` | `77.619` | **`0.402`** | **`0.553`** | **`29.03`** | **`7 / 0 / 0`** (`0.38 MiB`) | `relationships=3`, `callees=2`, `callers=1`, `imports.internal=0` (`markdown`) |

## Returned Relationships Comparison

- **`rustdoc.md` (Rust)**: Previously scanned all `26,187` `__assets__` siblings and returned `824` unrelated `imports.internal` symbols from other files across the repository. After `#379`, it returns `0` relationships (`callees=0`, `callers=0`, `imports.internal=0`) accurately matching the issue template's lack of local links, while remaining ~1.01× the latency of a plain read (`0.350 ms` vs `0.346 ms`).
- **`button_links.md` (Kibana)**: Previously scanned all `53,963` `__assets__` siblings and returned `3,822` unrelated `imports.internal` symbols alongside its `3` genuine relationships. After `#379`, it preserves all `3` genuine relationships with explicit resource semantics — outgoing `symbol_reference` to `actionProps` and `external`, plus incoming `markdown_link` from `.agents/skills/accessibility/references/eslint.md` — while eliminating all `3,822` unrelated imports and reducing warm median latency by **3,316×** (`1,402.490 ms -> 0.423 ms`) and session peak RSS by **2.9×** (`95.24 MiB -> 32.92 MiB`) with **0** `graph_meta_blocks` cache evictions.
- **Plain reads (`includeContext=false`)**: Optimizing `SemanticGraph::find_meta_by_module_and_name` for `__assets__` to use `name_ids` before loading the giant `__assets__` module posting list also improved plain asset reads by **3.7×** on Rust (`1.264 ms -> 0.346 ms`) and **6.9×** on Kibana (`2.380 ms -> 0.345 ms`).

## Tradeoffs & Remaining Budget Misses

1. **Kibana `context_first` cold latency (`77.619 ms` vs `< 25 ms` target)**:
   - When `button_links.md` is read after `first_context` (the `benchmarks/resources/run.py` sequence), cold asset context completes in **`1.435 ms`** (17× under the `25 ms` budget).
   - However, when `button_links.md` is the **very first** `includeContext=true` call in a freshly reopened session, `resolve_discovered` opens `.ket/witness-index.bin` (`55.8 MB` on Kibana) and streams a full-file `SHA-512` checksum verification (~`76 ms`), which is the same bottleneck behind `first_context = 64.2 ms` in `BASELINE.md`. We intentionally preserved the full-file integrity check here rather than weakening tamper detection; compacting the derived witness index and reducing its cold-open cost belongs to `#383`.
2. **External resource plugins at read time**:
   - Read-time context assembly intentionally never spawns external plugin workers or decodes binary `BlobRef` payloads, relying on indexed graph edges, `ResourceSchema` bridges, and in-process built-in adapters (`markdown`, `structured`, `media`/`vector`, and `fallback`). Custom in-process `ResourceAdapter`s registered on `ResourceRegistry` can supply custom relationships via `ResourceAdapter::context_relationships`.
3. **Host-specific note**:
   - Reference-host (`M4 Max 64 GiB macOS arm64`) latency validation per `benchmarks/resources/README.md` remains manual/nightly.
