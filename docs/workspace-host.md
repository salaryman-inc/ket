# Multi-Repository Workspace Host (`ket-workspace-host`, `#407`)

`ket-workspace-host` extracts Ket's multi-repository hosting primitives into a transport-independent crate shared by the optional per-user local service (`#408`) and the hosted multi-tenant server (`ket-server`) without coupling their deployments, storage backends, or trust models.

## Design Boundaries

| Consumer | Runtime Adapter | Canonical Identity | Storage / Execution Model |
| --- | --- | --- | --- |
| Optional per-user local service (`#408`) | `LocalWorkspaceRuntime` (`LocalWorkspaceHost`) | `CanonicalStoreId::Local { canonical_root }` (`local:<canonical-path>`) | Local `.ket/` stores, hosted-mode `KetWorkspaceServer` (zero caller private keys), sandboxed local witnesses, disposable local registry JSON |
| Legacy single-repo managed daemon (`ket-daemon`) | `ket-daemon::server::lifecycle` re-exports | Per-workspace `.ket/` | Reuses `ket-workspace-host::lifecycle` (`LifecycleClock`, `WorkspaceLifecyclePolicy`, `#349` pressure & anti-thrashing) |
| Hosted multi-tenant server (`ket-server`) | `HostedTenantRuntime` (`HostedWorkspaceRegistry`) | `CanonicalStoreId::Hosted { org, repo }` (`ket-tenant-v1:<org>/<repo>`) | Pluggable `ObjectStore` + `MetadataStore`, zero local `.ket/` dirs, zero local daemon/sandbox coupling |

Caller private signing keys (`ML-DSA-87`) and confidentiality DEKs remain strictly outside `ket-workspace-host`. `LocalWorkspaceRuntime::open` enforces `KetWorkspaceServer::open_hosted_*` / `enter_hosted_mode()` and rejects any handle retaining private signing key material.

## Core Guarantees

### 1. Canonical Store Identity & Non-Scanning Lazy Discovery

- **Canonical local resolution (`discover_local_store`):**
  - Resolves symlinks, relative paths, nested files/subdirectories, `.ket/` subpaths, and detached `.ket-lens/manifest.json` directories to one canonical `CanonicalStoreId::Local`.
  - Walks strictly **upward** along `Path::ancestors()` and follows an explicit lens manifest binding (`storeRoot` / `sourceDir`) when present.
  - **Never scans** drives, mounts, sibling directories, or child trees (`read_dir` is never called during discovery).
- **Clone and first-access registration:**
  - `discover_and_register_local(path, DiscoveryTrigger::FirstAccess)` and `register_cloned_local(dest_path)` (`DiscoveryTrigger::Clone`) record the canonical store and its O(1) genesis `workspace_id` (`ket-ws-v1:<merkle_root>` read lock-free from `.ket/checkpoints/genesis.json`) in Cold state.
  - Discovery alone never opens graphs, warms caches, spawns workers, or opts a repository into remote observation or project execution.
- **Canonical hosted identity (`CanonicalStoreId::hosted`):**
  - Validates `<org>` and `<repo>` segments and produces `ket-tenant-v1:<org>/<repo>`, matching `ket_server::hosted_workspace_id(org, repo)`.

### 2. Single-Flight Activation & Failure Recovery

- Each registered store maps to an independent `StoreSlot` with its own mutex and opening signal, so distinct repositories open and serve requests in parallel without cross-repository lock contention.
- Concurrent callers targeting the same cold store coalesce into one single `HostedRuntime::open` call.
- Activation errors and panics (guarded by an RAII panic guard) revert the slot cleanly from `Opening` back to `Cold` / `Dormant`, notify all waiting callers immediately with `HostError::ActivationFailed`, increment `failed_open_count`, and allow subsequent retries to succeed cleanly.

### 3. Lease-Protected Residency & Zero Cold Resources

- Accessing a repository returns a `LeasedStore<R>` owning an RAII `LeaseGuard` tagged with `LeaseKind`:
  - `ReadSession`
  - `WriteOperation`
  - `VerificationJob`
  - `Subscription`
  - `UploadLease`
  - `Custom(String)`
- Lease acquisition and residency transitions (`Resident -> Dormant`) are serialized under the same slot mutex alongside an `AcquireIntentGuard` (`pending_acquires`) counter, eliminating teardown races between concurrent opens and eviction sweeps.
- Runtime protection checks additionally block eviction whenever:
  - `KetWorkspaceServer::pending_persistence_reasons()` reports unpersisted log entries, unpersisted actors, staged webhooks/escalations, pending webhook outbox items, active background probes, or an uncommitted `.ket/transaction.json` journal.
  - Unexpired `.ket/advisory.json` leases or `.ket/gc/` upload leases exist (evaluated against the injected `LifecycleClock`).
  - Active per-store `ScopedSubscriptionHub` subscriptions (or `ket-server` live `RepoEventHub` SSE subscribers) exist.
- Cold and unloaded repositories hold **no loaded graphs, no scoped caches, no dedicated threads, and no child language worker processes** (`prepare_unload` calls `release_idle_resources()` for local stores and `invalidate_tenant_tip_cache` for hosted stores).
- `HostEvictionPolicy` layers optional aggregate bounds (`max_resident_workspaces`, `max_total_attributed_bytes`, `strict_resident_cap`) onto `WorkspaceLifecyclePolicy`'s `#349` memory-pressure and anti-thrashing controls, evicting only the least-recently-used **unprotected** repositories.

### 4. Scoped Isolation

Every resident slot owns a dedicated `ScopedStoreState` bound to its `CanonicalStoreId` and dropped atomically on unload:

- **Keys (`ScopedKeySet`):** public actor keys, trusted CA IDs, and revoked certificate IDs scoped solely to that store (zero private signing keys).
- **Policies (`ScopedPolicySet`):** per-store effective `CapabilityPolicy` mappings (and org-inherited baseline for hosted stores).
- **Subscriptions (`ScopedSubscriptionHub`):** per-store topic subscriptions and bounded event ring buffer.
- **Caches (`ScopedCacheStore`):** per-store `BoundedArcLru` with independent byte accounting alongside `#349` `WorkspaceMemoryReport` attribution.

### 5. Disposable Registry & `#425` Recovery Compatibility

- `DisposableRegistry` stores only non-authoritative routing hints (`CanonicalStoreId`, observed alias hints, last-seen `workspace_id` hint, discovery trigger, Unix `(dev, ino)` stat hints, timestamps) persisted atomically via `write_atomic`.
- Missing, deleted, truncated, or corrupted registry files never fail host startup (`RegistryLoadStatus::MissingStartedEmpty` / `CorruptResetEmpty`); repositories are lazily rediscovered on demand.
- Moves, deletions, disconnected volumes (e.g. an unmounted empty mountpoint or dangling symlink), and directory replacements (a different repository initialized at the same path) are detected via lock-free `StoreFingerprint` checks (`probe_local_store_fingerprint` + `validate_store_available`) and handled cleanly without mutating missing paths or leaking stale state across repositories.
- Because zero authoritative state resides in the registry, repositories remain 100% portable under `#425` (`backup_workspace`, `verify_backup`, `restore_workspace`, derived-cache deletion, and interrupted `.ket/transaction.json` recovery).

## Integration Notes for `#408` and `ket-server`

- **Per-user service (`#408`):** construct `LocalWorkspaceHost::with_registry_path(policy, clock, user_registry_cache_path)` and route requests through `host.open_local_with_lease(...)` (first-access / alias resolution), `host.register_cloned_local(...)` (clone notification), `host.resolve_workspace_id(...)` (stable workspace identity lookup), `host.sweep_idle()` (periodic lifecycle sweep), and `host.shutdown()` (dormant-safe shutdown).
- **Hosted server (`ket-server`):** use `ket_server::HostedWorkspaceRegistry::new(tenants, policy)` to manage `<org>/<repo>` tenant residency, active operation leases, scoped tenant metadata, and tip-cache reclamation without introducing any local filesystem or daemon dependency.

## Verification

- `cargo test --locked -p ket-workspace-host --test workspace_host_invariants`
- `cargo test --locked -p ket-server --test workspace_host_integration`
- `cargo test --locked -p ket-daemon --test managed_workspace_lifecycle`
- `cargo test --locked -p ket-core --test lint_no_comments`
- `cargo clippy --locked --workspace --all-targets -- -D warnings`
