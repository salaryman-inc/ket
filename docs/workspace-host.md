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
- **Hosted server (`ket-server`, `#421`):** `KetServerHandle` wires `HostedWorkspaceRegistry` directly into the Axum HTTP server (`AppState`), acquiring RAII `LeasedStore` guards after tenant authentication on every per-repository HTTP/sync/MCP/proposal/intake/verifier/SSE route, running periodic background `sweep_idle()` reclamation without blocking Tokio async workers, unloading resident slots cleanly on `KetServerHandle::stop()`, and exporting aggregate tenant-redacted `workspaceHost` metrics on `GET /v1/metrics`.

## Hosted Server Adoption (`ket-server`, `#421`) & Retained Differences

### Shared Primitives vs. Server-Specific Components

| Boundary | Crate / Module | Responsibilities |
| --- | --- | --- |
| **Shared Workspace Engine (`#398`)** | `ket-workspace` (`ProposalReviewContext`, `remote`, `releases`, `security`, `advisory`, `gc`, `range`) | Pure in-memory external Proposal bundle review with zero tempdirs/locks/workers, canonical sync/change-set codecs, release checks, range diff, dependency inventory, and security signal helpers. |
| **Shared Hosting Lifecycle (`#407`)** | `ket-workspace-host` (`WorkspaceHost`, `CanonicalStoreId`, `LeaseGuard`, `ScopedStoreState`, `HostEvictionPolicy`, `LifecycleClock`) | Canonical `<org>/<repo>` identity (`ket-tenant-v1:<org>/<repo>`), single-flight activation, RAII lease protection, per-repository scoped keys/policies/caches, `#349` memory-pressure evaluation, LRU/idle eviction, and clean shutdown. |
| **Server-Specific: Tenant Control Plane & Auth** | `ket-server::http`, `ket-server::tenant`, `ket-server::oidc`, `ket-server::plan` | Multi-tenant HTTP/MCP/SSE routing, bearer-token & CA-signed `ShortLivedCert` PoP authentication, OIDC/SSO short-lived `ML-DSA-87` CA & CRL distribution, org/repo policy inheritance, granular read filtering, and server-side dry-run/plan confirmation. |
| **Server-Specific: Remote Storage & Coordination** | `ket-server::storage`, `ket-server::sql_backends`, `ket-server::coordination`, `ket-server::outbox`, `ket-server::gc` | Pluggable `ObjectStore` (`LocalFsObjectStore`, `S3ObjectStore` with SigV4 chunk packs & direct presigned transfers), `MetadataStore` (JSON, SQLite WAL, PostgreSQL), multi-replica PostgreSQL advisory locks / nonce claims / `ket_pins`, durable atomic repository event outbox & cross-replica intake wakes, and hosted GC / scope crypto-shredding. |
| **Server-Specific: Outbound Verifier & Async Proposal Gates** | `ket-server::tenant::verifier`, `ket-server::tenant::intake` | Durable `ket.verifier/v1` job queues for independent outbound `ket runner` workers (`verifier != author`), repository-scoped intake quarantine, independent reviewer admission & signed approval (`approver != owner/author`), and dual-gate atomic Track integration. |

### Removed Local-Process Assumptions

- **Zero `ket-daemon` dependency:** `crates/ket-server/Cargo.toml` has zero dependency on `ket-daemon` across both production and test targets, and `tempfile` is restricted to `[dev-dependencies]`. `ket-server` deploys independently of per-user IPC sockets/pipes, local `.ket/` directories, or OS user-service installation (`systemd`/`launchd`/Task Scheduler).
- **Zero contributor code execution in intake:** `intake/submit`, `intake/inspect`, and `intake/admit` evaluate bundles strictly through in-memory `ket_workspace::ProposalReviewContext` and never spawn language workers or execute untrusted contributor code; `intake/admit` only enqueues a durable asynchronous verification job for an enrolled outbound `ket runner`.
- **Hosted-only environment configuration:** `HostedWorkspaceRegistry::policy_from_env()` reads strictly `KET_SERVER_WORKSPACE_*` settings (`KET_SERVER_WORKSPACE_UNLOAD_SECS`, `KET_SERVER_WORKSPACE_PRESSURE_IDLE_SECS`, `KET_SERVER_MAX_RESIDENT_REPOS`, `KET_SERVER_WORKSPACE_MAX_LIVE_BYTES`, `KET_SERVER_WORKSPACE_STRICT_RESIDENT_CAP`, `KET_SERVER_WORKSPACE_SWEEP_INTERVAL_SECS`) and ignores local `KET_DAEMON_*` environment variables.
- **No unauthenticated cold wakes:** Every per-repository route authenticates the caller against `MetadataStore` / `CaService` before acquiring a `HostedWorkspaceRegistry` lease; unauthorized, cross-tenant, and nonexistent-repository requests, as well as `/healthz`, `/v1/metrics`, and admin provisioning/revocation calls, never wake cold repositories.

### Retained Differences (Hosted `ket-server` vs. Local Service)

1. **In-Process Residency vs. Durable Retention (`#385` boundary):** `HostedWorkspaceRegistry` uses an in-memory `DisposableRegistry` and governs only in-process residency (tip-graph caches, scoped key/policy views, active request/SSE leases). Authoritative repository state, history, checkpoints, and retention tiers stay in `ObjectStore` and `MetadataStore` and recover transparently on process restart with zero local registry file.
2. **Protection Guards Scope:** Local `LocalWorkspaceRuntime` blocks unload on on-disk `.ket/advisory.json`, `.ket/gc/` upload leases, uncommitted `.ket/transaction.json`, and in-process child language workers. Hosted `HostedTenantRuntime` blocks unload **only** on live in-process resources (active RAII HTTP/MCP/sync/verifier/upload request leases, live `/events` SSE subscribers, and live `/intake/{slug}/events` SSE streams) because durable `advisory_leases`, `gc_state.upload_leases`, `auto_upload_leases` (`ket_pins`), and asynchronous verifier queues live in `MetadataStore` / `Coordination` and survive cold eviction and server restarts without pinning tip graphs in RAM or adding database round-trips to idle sweeps.
3. **No Process Auto-Exit:** Local managed daemons exit their process after `idle_exit_after` (Stage 2). `ket-server` forces `idle_exit_after = 0` so the shared multi-tenant HTTP control plane stays online while every cold repository drops to `0 B` attributed live memory.
4. **Live Authoritative Security Checks:** `ScopedStoreState` caches tenant-scoped public keys and merged policies (and refreshes resident slots on admin actor/policy updates or revocations without waking cold repositories), while every request continues to enforce live `MetadataStore` policies, token revocation, and `CaService` CRL checks as the authoritative security boundary.
5. **Asynchronous Outbound Verification:** Local hosts run sandboxed language workers directly in-process; `ket-server` never runs language workers or project tests and enforces independent outbound `ket runner` attestations asynchronously.

### Cold Workspace Cost Measurements

Measured via `cargo test --locked -p ket-server --test workspace_host_integration cold_workspace_cost_measurement_and_zero_cold_resources -- --nocapture` across 20 populated hosted repositories (`LocalJsonMetadataStore` + `LocalFsObjectStore`, Linux x86_64):

| Metric | Measured Result |
| --- | --- |
| Cold attributed live memory (`20` cold repos) | `0 B` (`0` resident repos, `0` active leases, `0` scoped cache bytes, `0` dedicated threads/processes) |
| Idle unload sweep (`20` resident → `20` cold) | `0.54 ms` (`540 µs` total) |
| Cold wake `GET /sync/refs` latency (p50 / p95) | `1.67 ms` / `2.17 ms` (`1,665 µs` / `2,171 µs`) |
| Warm resident `GET /sync/refs` latency (p50 / p95) | `1.60 ms` / `2.16 ms` (`1,604 µs` / `2,160 µs`) |

## Verification

- `cargo test --locked -p ket-workspace-host --test workspace_host_invariants`
- `cargo test --locked -p ket-server --test workspace_host_integration`
- `cargo test --locked -p ket-server --test proposal_review_parity`
- `cargo test --locked -p ket-daemon --test managed_workspace_lifecycle`
- `cargo test --locked -p ket-core --test lint_no_comments`
- `cargo clippy --locked --workspace --all-targets -- -D warnings`
