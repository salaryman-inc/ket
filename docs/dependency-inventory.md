# Dependency inventory v1

Build an index of one repository at an exact committed state. The [JSON Schema](dependency-inventory-v1.schema.json) describes one page. The [Python example](../examples/dependency_inventory.py) uses only the standard library and produces the same sorted rows and coverage gaps through either transport given the same state and read access.

```sh
ket inventory --at F12 --limit 100
ket inventory --at F12 --limit 100 --cursor "$NEXT_CURSOR"
ket inventory --at track:dev
ket inventory --from F12 --base-pin "$F12_PIN" --at release:v2

python3 examples/dependency_inventory.py F12
python3 examples/dependency_inventory.py release:v2 --start F12
# Set KET_TOKEN in the environment for a repository read.
python3 examples/dependency_inventory.py release:v2 --start F12 --repo https://ket.example/v1/repos/acme/app
```

Use `GET /v1/repos/{org}/{repo}/inventory?at=F12&limit=100` with a repository bearer token or the standard certificate proof over the full path and query. URL-encode parameter values. The CLI opens the local store for review using its signer and effective policy. Both return JSON by default.

| CLI | HTTP | Meaning |
| --- | --- | --- |
| `--at` | `at` | Required destination, either `F<number>`, `track:<name>` or `release:<label>`. Release reads require unrestricted module and secret-scope read policy. |
| `--from` | `from` | Original reference for the completed base snapshot. Omit both base fields to start empty. |
| `--base-pin` | `basePin` | Exact opaque `pin` from that snapshot. Required with `from`, even for a numbered Frontier. |
| `--limit` | `limit` | 1–500 changes per page, default 100. |
| `--cursor` | `cursor` | Repeat the original request with its latest non-null `nextCursor`. Keep the limit and both references unchanged. |

## Applying changes

Stage all pages in a private map keyed by `id`. For a snapshot, start empty. For a delta, copy the index identified by `basePin`. Delete the key on `remove` and replace the entire value on `put`. Rows are deterministic, with removals first, then puts, each ordered by ID. Edges may temporarily dangle. Only publish after `nextCursor` is null and all pages agree on schema, base and destination pins. Replace coverage with the destination's `gaps` even for an empty delta.

The server compares the two materialized states, so reverse changes, merges and divergent histories work without choosing a merge parent. A Track pin selects the original ordered patch prefix even after appends. If that prefix disappears, restart. A Release uses its recorded batches and verified history and graph digests. The limit bounds returned rows. Each page still replays history and builds the authorized maps in memory, with no persistent query cache.

## Interpreting rows

See [Terraform and OpenTofu evidence](hcl.md) for infrastructure declarations, statement changes and named relationships. See [container and Kubernetes evidence](deployment-evidence.md) for an offline build-to-Ingress trace.
See [offline interface evidence](interface-evidence.md) for service calls, providers, message topics, data access and unresolved destinations.

See [offline package evidence](package-evidence.md) for product, declaration, resolution and package import rows, supported file versions and package coverage gaps.

- An `entity` has a repository-local ID stable while Ket preserves the underlying identity across moves and renames. File locations are repository-relative paths when available. No line numbers are inferred from projected source. A null name, file or handler means unavailable or unsafe metadata.
- A `relationship` points from `source` to `target`. For example, `calls` goes from caller to callee. Its identity covers both endpoints and the kind.
- An `external` represents a recorded unresolved package-style import from `source`. Identity covers the specifier and type-only flag. Import clauses, URLs, local paths and credential patterns are excluded. Cross-repository resolution belongs to the consumer.
- `recorded` identifies facts present in genesis or signed operations. `derived` identifies additions from built-in replay. Recorded handler evidence gives the visible repository declaration's version and semantic schema. Derived handler evidence gives the Ket build version for built-in replay, without asserting the historical parser version. No source, signatures, contracts, values, plugin configuration or patch descriptions are returned. The server does not run repository code or third-party analyzers.

## Coverage and invalidation

`gaps` is an unordered set. An empty set only describes coverage of this recorded view. `unknown_handler` means no known version is available. `handler_not_run` means a declared handler was not invoked. `metadata_unavailable` marks incomplete labels or locations. `incomplete_links` covers dangling references and excluded specifiers. `restricted` covers protected paths, modules, secrets, confidential nodes and private lenses. In this case v1 also withholds external specifiers, synthetic polyglot resources and inferred links that could disclose hidden inputs. There are no per-restriction identifiers or counts.

Pins and cursors bind the caller, effective policy, repository, exporter version and replayed state. They do not grant read access. Each HTTP request authenticates again and responses specify `private, no-store`. Hosted pins use a process-local key, so use the same server instance throughout a refresh. Local pins use the workspace trust key. Pins cannot transfer between CLI and HTTP.

On a stale token, changed permissions, unavailable or excised history, server restart, incompatible schema or failed replay, discard staged and cached data. Take a fresh authorized snapshot when available. HTTP returns 400 for invalid or unavailable inventory and the usual authentication errors for rejected credentials. The CLI exits unsuccessfully. Never interpret failure as an empty index. Protect downstream copies with the same read policy and purge them on revocation. Ket cannot recall an exported copy.
