# Offline package evidence

[Dependency inventory v1](dependency-inventory.md) includes package rows in the same pages, pins and deltas as code entities. Run `ket inventory --at F12` or read the repository inventory endpoint. Apply all pages before following references. Nothing installs dependencies, evaluates project configuration, runs scripts, resolves DNS or contacts registries.

## Following an import

For a TypeScript file in `apps/client/src` importing `alias/subpath`, find its `external` row, then the `packageImport` whose `external` field contains that ID. Follow each ID in `declarations`. For example, `"alias": "npm:real@^2"` in `apps/client/package.json` gives alias `alias`, name `real` and requested constraint `^2`. Follow `resolutions` to the lockfile rows for the candidate versions and sources. A lockfile-only upgrade replaces the old resolution and updates the same declaration ID. The import stays unchanged.

| Row | Evidence |
| --- | --- |
| `product` | Package produced by a named manifest. The manifest path identifies the workspace and its optional version is independent of the lockfile. |
| `declaration` | Direct requirement in `file`, with the local alias, package name, scope, optional flag, requested constraint, source and Git revision when available. `inheritedFrom` names a Cargo workspace template. `products` links local references to manifests. |
| `resolution` | Locked name, version in `resolved`, source, revision and lockfile. `dependencies` lists child names recorded for that package, providing transitive evidence without choosing among versions by name. A lock entry alone does not establish direct use. |
| `packageImport` | Candidate declarations for an existing external import. The original external row retains the consumer entity and type-only flag. No source text is parsed again. |

All four use `p-` IDs. The [schema](dependency-inventory-v1.schema.json) defines their fields. The nearest enclosing manifest directory owns an import. The nearest ancestor lockfile directory supplies resolution candidates, including multiple lockfiles if present. Local paths are compared lexically within the graph. Explicit npm `workspace:` references match product names. A declaration can exist with no import, and neither one proves runtime execution.

`unique` means one candidate in the available evidence, `ambiguous` preserves alternatives, and `unresolved` means none. Product and lock evidence can coexist for a local dependency. No package manager solver runs. Matching uses recorded importer versions, npm installation locations, Yarn selectors, exact Python pins and compatible simple semver constraints where available. Complex constraints, environment markers, target conditions, features, workspace inclusion globs and registry configuration are not evaluated. Review candidates against the original files before treating them as an installation plan.

## Supported inputs

| Ecosystem | Manifests and locks |
| --- | --- |
| npm | `package.json` dependencies, devDependencies, optionalDependencies, peerDependencies and optional peer metadata. npm aliases, file, link, workspace and URL requests. `package-lock.json` and `npm-shrinkwrap.json` versions 2 and 3 use the packages table and nested node_modules locations. Link entries are skipped. |
| pnpm | npm manifests and `pnpm-lock.yaml` 9.0 with importers, registry package keys and simple snapshots. Peer context suffixes on importer versions are ignored. |
| Yarn | npm manifests and Classic `yarn.lock` v1 selector groups, version, resolved and dependency lines. Berry locks are unsupported. |
| Cargo | `Cargo.toml` package, normal, development, build, target-specific and inherited workspace dependencies, including package renames, optional flags, paths and Git revisions. `Cargo.lock` versions 3 and 4. |
| Python | PEP 621 `pyproject.toml` project and optional dependencies, build-system requirements, the dev dependency group and simple one-requirement-per-line `requirements*.txt`. `uv.lock` version 1 and `poetry.lock` 2.x package tables. Legacy Poetry manifest syntax, pip options and includes are unsupported. |

JavaScript package managers share ecosystem `npm`. Python distribution names are case-folded and normalize punctuation. In addition to matching the top-level module name, the built-in mappings cover PIL → Pillow, yaml → PyYAML, bs4 → beautifulsoup4 and cv2 → opencv-python, opencv-python-headless or opencv-contrib-python. Rust crate imports account for hyphen-to-underscore conversion.

## Coverage and access

`package_unavailable` marks an unsafe path, failed projection, missing blob or input exceeding the 16 MiB body or blob limit. `package_unsupported` marks recognized but unsupported or malformed inputs and partial parsing. `package_unresolved` and `package_ambiguous` summarize missing and non-unique links. A missing lockfile leaves ordinary declarations unresolved even with an exact request. Unknown filenames are ignored.

Package rows are withheld whenever the inventory reports `restricted`. No package-specific gaps or counts are added in that case. URL sources retain scheme, host, port and safe path only. User information and queries are removed. Hexadecimal pins are represented separately. Unsafe metadata is omitted. As with the rest of inventory, protect cached pages as repository data.

## Offline graph integration

Use `ket_daemon::range::History::inventory` with an in-memory `TrackManager::new(graph)`, its `base_graph` as genesis and current graph, empty entries, tips, excisions and releases, latest zero, and a query at `F0`. Supply the trusted registry, caller policy, opaque-path predicate and private key via the usual history and access parameters. Reuse the same key, namespace and graph across pages. The inventory integration tests demonstrate this without a checkout.

A scanner using the internal `inventory::Index::build` gets identical package extraction automatically. Pass the complete graph with its recorded edges, contract, visibility filter and trusted registry. Keep any read-only chunk store attached for blob-backed inputs. The builder calls `packages::extend` only after visibility checks and external row creation. It projects structured documents from the graph with the built-in adapter, including edited entries, and reads plain assets through Ket's asset API. It never falls back to the live project directory.
