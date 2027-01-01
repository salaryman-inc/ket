# Managed Workspace Idle Release & On-Demand Wake (`#351`)

This document evaluates managed-daemon exit/restart against in-process workspace unloading behind a lightweight listener, specifies the chosen two-stage lifecycle design, details `#349` memory-pressure integration and ongoing-work protection guards, and reports reproducible before/after managed-daemon benchmark results across `rust-lang/rust`, `elastic/kibana`, multi-repository concurrency, and language-worker retirement.

## 1. Architecture Evaluation & Design Choice

Ket runs one managed HTTP daemon per workspace (`ket daemon start --managed`), bound to `127.0.0.1:<ephemeral-port>` with a 256-bit random bearer token published in `.ket/daemon.json` and guarded by `.ket/daemon.lock`.

| Dimension | Option A: Exit & Restart Only | Option B: Unload State in Listener Only | Chosen: Two-Stage Managed Lifecycle (Stage 1 Unload + Stage 2 Existing Hard Exit) |
| --- | --- | --- | --- |
| Live workspace heap (`baseline + caches`) while dormant | `0.00 MB` | `0.00 MB` | `0.00 MB` after Stage 1 (`60 s` default / `10 s` pressure) |
| Language worker RSS (`ket-lang-*`) while dormant | `0.00 MB` | `0.00 MB` (via `retire_idle_workers`) | `0.00 MB` after Stage 1 |
| Residual OS process RSS (macOS `libmalloc` + binary + Tokio) | `0.00 MB` immediately | ~`19–70+ MB` retained indefinitely per process | Drops live allocations + large mmap regions in Stage 1; reaches **`0.00 MB`** on Stage 2 hard exit (`1,200 s` default) |
| Client URL, bearer token & MCP session continuity | **Broken** on every idle timeout (Web UI tabs, `AgentClient`, direct `/rpc` & `/mcp` clients fail with `ConnectionRefused`) | **Preserved** seamlessly across dormancy & wake | **Preserved** across Stage 1 dormancy; long-abandoned repos still exit cleanly in Stage 2 |
| First response after wake (Rust / Kibana) | `123 ms` / `227 ms` (process spawn + ping loop + load) | `55 ms` / `154 ms` (single-flight in-process reload) | `55 ms` / `154 ms` from Stage 1; `123 ms` / `227 ms` after Stage 2 CLI restart |
| Complexity | Simplest process model, but requires every HTTP/MCP/UI client to implement re-discovery + session re-handshake | Self-contained `WorkspaceSlot` state machine inside existing `Dispatcher` | Reuses existing `KetHttpDaemon` + `.ket/daemon.lock` without introducing a multi-repo supervisor daemon or IPC proxy |

### Why Two-Stage Managed Lifecycle Is the Simplest Safe Design

1. **Preserves client lifecycles without a supervisor rewrite:** Long-lived clients (`ket agent-proxy` / `AgentClient`, Web Review UI tabs opened via `ket daemon ui`, direct `/mcp` and `/rpc` callers) hold a fixed loopback origin URL, bearer token, and `mcp-session-id`. Pure exit-and-restart breaks all of them on short idle windows. Retaining the existing lightweight Axum listener during Stage 1 dormancy preserves every client handle and coalesces concurrent wakeups into a single workspace load.
2. **Reaches true `0.00 MB` incremental memory for abandoned repositories:** Because Ket forbids `unsafe` workspace-wide (`unsafe_code = "forbid"`), in-process unloading cannot invoke platform-specific `malloc_zone_pressure_relief` / `malloc_trim` FFI; on macOS `libmalloc`, freed small-object magazine pages stay mapped in RSS until OS memory pressure or process exit. Keeping the existing Stage 2 managed exit (`--idle-timeout-secs`, default `1,200 s`) guarantees abandoned repositories return 100% of process RSS (`0.00 MB`) to the OS, while ordinary CLI commands (`ket land`, `ket sync`, `ket lens spawn`, `ket watch`) run standalone by default without restarting a daemon and explicit service entrypoints (`ket daemon start`, `ket daemon ui`, `ket agent-proxy`) start one on demand.
3. **Explicit foreground mode remains predictable:** `ket daemon start --foreground` and `ket serve` disable both automatic unload and automatic exit (`foreground: true`).

## 2. Configurable Policies, `#349` Pressure Signals & Protection Guards

### Policy Defaults & Configuration

| Policy Parameter | Managed Default | Foreground Default | CLI Flag | Environment Variable |
| --- | ---: | ---: | --- | --- |
| Stage 1 workspace unload timeout | `60 s` | Disabled (`0`) | `--workspace-unload-secs` | `KET_DAEMON_WORKSPACE_UNLOAD_SECS` |
| Stage 2 managed process exit timeout | `1,200 s` | Disabled (`0`) | `--idle-timeout-secs` | `KET_DAEMON_IDLE_TIMEOUT_SECS` |
| `#349` pressure unload grace | `10 s` | Disabled (`0`) | `--pressure-idle-secs` | `KET_DAEMON_PRESSURE_IDLE_SECS` |
| `#349` cache utilization threshold | `0.85` (85%) | — | — | `KET_DAEMON_PRESSURE_UTILIZATION` |
| Optional live attributed byte ceiling | Disabled (`None`) | Disabled | `--pressure-live-bytes` | `KET_DAEMON_PRESSURE_LIVE_BYTES` |
| Minimum residency after wake | `10 s` | `0` | — | `KET_DAEMON_MIN_RESIDENCY_SECS` |
| Anti-thrashing rapid-wake window | `120 s` | `0` | — | `KET_DAEMON_THRASH_WINDOW_SECS` |
| Max exponential unload backoff | `300 s` | `0` | — | `KET_DAEMON_MAX_UNLOAD_BACKOFF_SECS` |
| MCP SSE reconnect grace | `15 s` | `15 s` | — | `KET_DAEMON_MCP_SESSION_GRACE_SECS` |

Setting any timeout to `0` disables that stage cleanly.

### Coordination with `#349` Memory Pressure Signals

`WorkspaceLifecyclePolicy::evaluate_pressure` consumes `#349`'s `WorkspaceMemoryReport` (excluding the on-disk `verification_cache` and fixed-size `verified_certs` map from the scaled in-memory cache denominator) and asserts `underPressure = true` when any of the following hold:

1. `report.any_over_budget` is true (pinned-reader or live-byte overrun in any evictable cache).
2. Aggregate scaled in-memory cache utilization (`in_memory_live / in_memory_budget`) reaches `pressure_utilization_threshold` (default `85%`).
3. Any individual active cache slice reaches `pressure_utilization_threshold` **and** has evicted entries since the last wake (`evictionsSinceWake > 0`).
4. Optional `pressure_live_bytes_threshold` is exceeded (`totalAttributedLiveBytes >= limit`).

When `underPressure` is active, Stage 1 accelerates from `idle_unload_after` (`60 s`) down to `pressure_unload_after` (`10 s`), subject to all ongoing-work guards and anti-thrashing backoff.

### Protected Ongoing Work (Blocks Both Unload and Exit)

A workspace is never unloaded or exited while any protection guard is active:

- **Active HTTP / SSE requests** (`active_requests > 0`), including open `/events` and `/mcp` SSE streams. Control/observability probes (`/api/daemon/ping`, `/api/daemon/stop`, `/api/metrics`) do **not** wake a dormant workspace and do **not** reset the idle clock.
- **Active edits, writes, checks, and detached verifications** (`active_writes > 0` RAII guard and non-blocking `writer.try_lock()`).
- **Active leases:** unexpired advisory leases in `.ket/advisory.json` (`advisory::cached_at`) and unexpired GC upload leases (`gc::list_upload_leases`), both evaluated against the injected `LifecycleClock`.
- **Active subscriptions & protected MCP sessions:** any live `EventHub` subscriber, or any non-closed MCP session with resource subscriptions (`resources/subscribe`), in-flight requests, session-owned superposition patches (`owned_patches`), an open SSE stream, or an SSE disconnect within `mcp_session_grace`. Idle MCP sessions with no subscriptions/in-flight work/owned patches allow Stage 1 unload while keeping their `mcp-session-id` valid for seamless wake.
- **Pending persistence:** unpersisted audit-log entries (`last_persisted_log` mismatch), unpersisted in-memory actors, non-empty `staged_webhook_events` or `staged_escalations`, pending `.ket/webhook_outbox.json` entries (when auto-dispatch is enabled), active or scheduled Loop-2 background probes (`probes.lock` / tentative patches), or an uncommitted `.ket/transaction.json` journal.

### Anti-Thrashing Under Intermittent Use

- **Post-wake minimum residency (`min_residency_after_wake`, default `10 s`):** prevents immediate re-unload after waking.
- **Exponential backoff on rapid re-wake:** if a workspace wakes within `thrash_window` (`120 s`) of unloading, `backoff_level` increments (`2×`, `4×`, …, capped at `max_unload_backoff = 300 s`), stabilizing intermittent traffic without repeated unload/reload cycles. Backoff resets to `0` after a stable dormancy `>= thrash_window` or continuous residency `>= 2 × max_unload_backoff`.

### Safe On-Demand Wake & Shutdown

- **Single-flight wake:** `WorkspaceSlot` (`Active | Dormant | Waking | ShuttingDown`) uses a `tokio::sync::watch` channel inside a detached wake task so `N` concurrent requests trigger **exactly one** reload, and cancelling one caller does not abort wake for sibling waiters.
- **Failed wake & clean retry:** if reopening fails, `WorkspaceSlot` reverts cleanly to `Dormant`, increments `failedWakeCount`, records `lastWakeError`, and retries cleanly on the next request.
- **Fresh authorization & stale checkpoint recovery:** waking runs the full `KetWorkspaceServer::new_with_key_home` + `Transaction::recover` + `load_locked` + `replay_log_from` pipeline, rebuilding `ReadAuthoritySnapshot`, clearing `verified_certs`, replaying past stale checkpoints, and publishing `frontier.advanced` / `security.access_changed` / `security.excision` events if disk state drifted while dormant.
- **Shutdown without wake:** `POST /api/daemon/stop` and `KetHttpDaemon::stop()` transition directly to `ShuttingDown` without waking a dormant workspace.
- **Observability:** `GET /api/metrics` returns `workspaceLifecycle` alongside `#349`'s `memoryAttribution` (`null` when dormant) in JSON and `ket_workspace_resident`, `ket_workspace_unloads_total`, `ket_workspace_wakes_total`, `ket_workspace_wake_failures_total`, `ket_workspace_retired_workers_total`, `ket_workspace_pressure_active`, and `ket_workspace_unload_backoff_multiplier` in Prometheus text format — strictly structural and numeric, never logging source content or paths.

## 3. Reproducible Before/After Managed-Daemon Benchmarks

### Hardware, Repositories & Method

- **Machine:** Apple M4 Max, 64 GiB unified memory, warm filesystem cache.
- **Binaries:** Pinned release workers (`ket-lang-python`, `ket-lang-ts`, `ket-lang-svelte`, `ket-lang-rust`) embedded via identical `KET_BUNDLED_LANGUAGE_DIGESTS` into both **BEFORE (`cc3fd52`)** and **AFTER (`#351`)** `target/release/ket` binaries.
- **Repositories (disposable APFS clones `cp -cR`; originals untouched):**
  - `rust`: `rust-lang/rust@4b4d4d6630cb999974c5479934ccf4a291f4831f`
  - `kibana`: `elastic/kibana@ad7284e42fe7346053520a8269a0c30cc9cfdb9b`
  - `rs0`, `ts0`: 400-file Rust and TypeScript cold-tier samples
- **Runner:** `benchmarks/managed-lifecycle/run.py` (manual / nightly only; kept off PR CI). All memory figures are in decimal MB (`bytes / 1e6`); latencies in milliseconds (`ms`). Main `ket` process and language workers are sampled separately via `ps`.

### 3.1 Single-Workspace Managed Daemon (`ket daemon start`, 15 s Idle Protocol)

Protocol: start managed daemon, wait 3 s (`before`), run 101 searches (`query="get"`, `limit=5`), run plain `ket_read(includeContext=false)` and contextual `ket_read(includeContext=true)`, wait 15 s idle, then wake with `ket_search` + 25 warm searches. Language worker RSS remained **`0.00 MB`** across all reopened search/read runs.

#### `rust-lang/rust@4b4d4d66`

| Variant | Before / 101q / Plain / Ctx RSS (MB) | Peak Main RSS (MB) | Idle 15s Main / Worker RSS (MB) | Live Attributed Active → Idle (MB) | Release Time (Unload / Wall) | First Response After Wake (ms) | Warm Search p50 / p95 Before → After Wake (ms) |
| --- | --- | ---: | ---: | ---: | --- | ---: | --- |
| Historical `c0bcead` foreground ref | 1,190.3 / 1,391.2 / 1,422.3 / 1,475.9 | — | 1,475.9 / — | — | *(never)* | — | — |
| **BEFORE (`cc3fd52`, managed 1200 s)** | 19.50 / 23.40 / 36.27 / 37.67 | 37.90 | 37.90 / 0.00 | 8.73 → **8.73** | *(none in 15 s)* | *(stayed active)* | 0.319 / 0.396 |
| **AFTER Stage 1 (`unload=5s, exit=1200s`)** | 19.66 / 23.13 / 36.16 / 37.62 | 37.88 | 37.88 / 0.00 | 8.73 → **0.00** | **0.40 ms** (`397 µs`) / 5.48 s | **55.11** (reload 53.56 ms) | 0.320 / 0.394 → 0.354 / 0.413 |
| **AFTER Stage 1 Pressure (`4MiB, unload=60s, pressure=5s`)** | 19.79 / 23.15 / 35.60 / 36.54 | 36.63 | 36.63 / 0.00 | 1.78 → 1.78* | *(84.1% < 85% threshold; crossed 94.3% on follow-up)* | *(stayed active)* | 0.320 / 0.410 → 0.352 / 0.439 |
| **AFTER Stage 2 (`unload=4s, exit=10s`)** | 19.64 / 23.15 / 36.09 / 37.44 | 37.78 | **0.00 / 0.00** | 8.73 → **0.00** | Unload @ 4.64 s, Exit @ 10.27 s | **123.23** (start 114.59 + search 2.02 ms) | 0.316 / 0.384 |

#### `elastic/kibana@ad7284e4`

| Variant | Before / 101q / Plain / Ctx RSS (MB) | Peak Main RSS (MB) | Idle 15s Main / Worker RSS (MB) | Live Attributed Active → Idle (MB) | Release Time (Unload / Wall) | First Response After Wake (ms) | Warm Search p50 / p95 Before → After Wake (ms) |
| --- | --- | ---: | ---: | ---: | --- | ---: | --- |
| Historical `c0bcead` foreground ref | 3,177.7 / 3,445.4 / 3,503.2 / 3,495.5 | — | 3,495.5 / — | — | *(never)* | — | — |
| **BEFORE (`cc3fd52`, managed 1200 s)** | 27.54 / 31.03 / 67.01 / 70.07 | 70.34 | 70.34 / 0.00 | 5.52 → **5.52** | *(none in 15 s)* | *(stayed active)* | 0.314 / 0.384 |
| **AFTER Stage 1 (`unload=5s, exit=1200s`)** | 27.85 / 31.03 / 66.93 / 70.12 | 70.75 | 70.42 / 0.00 | 5.52 → **0.00** | **4.00 ms** (`3,996 µs`) / 5.45 s | **154.22** (reload 152.35 ms) | 0.305 / 0.398 → 0.362 / 0.491 |
| **AFTER Stage 1 Pressure (`4MiB, unload=60s, pressure=5s`)** | 27.97 / 31.01 / 66.29 / 68.83 | 69.26 | 69.11 / 0.00 | 3.93 → **0.00** | **1.06 ms** (`1,055 µs`) / 5.45 s (`memory_pressure`) | **160.82** (reload 157.71 ms) | 0.317 / 0.378 → 0.349 / 0.407 |
| **AFTER Stage 2 (`unload=4s, exit=10s`)** | 27.77 / 31.01 / 67.03 / 70.04 | 70.34 | **0.00 / 0.00** | 5.52 → **0.00** | Unload @ 4.41 s, Exit @ 10.24 s | **227.46** (start 217.71 + search 2.27 ms) | 0.314 / 0.393 |

Warm search median stays well below the **< 1 ms** goal across every run (`0.305–0.320 ms` pre-unload, `0.349–0.362 ms` post-wake; p95 `0.378–0.491 ms`). Stage 1 listener wake is **2.2× faster** than Stage 2 process restart on Rust (`55.1 ms` vs `123.2 ms`) and **1.5× faster** on Kibana (`154.2 ms` vs `227.5 ms`) while preserving client URL, token, and MCP sessions.

### 3.2 Multi-Repository Concurrent Managed Daemons (4 Workspaces)

Four concurrent managed daemons (`rust-hot`, `kibana-cold`, `rs0-cold`, `ts0-cold`) execute a parallel burst of searches, plain/contextual reads, and status queries. In the mixed scenario, `rust-hot` continues receiving requests every 1.5 s while the 3 cold workspaces go idle; in the all-exit scenario, all 4 go idle past Stage 2.

| Scenario | Phase | Alive / Dormant | Aggregate Main RSS (MB) | Aggregate Worker RSS (MB) | Aggregate Live Attributed (MB) | Per-Workspace RSS / Live (MB) |
| --- | --- | --- | ---: | ---: | ---: | --- |
| **BEFORE (`cc3fd52`, 1200 s)** | After burst → idle 12 s | 4 / 0 | **451.38** | 0.00 | **93.65** | `rust`: 145.88 / 36.20; `kibana`: 181.85 / 32.51; `rs0`: 56.52 / 13.29; `ts0`: 67.13 / 11.66 |
| **AFTER Stage 1 (`unload=5s`)** | Mixed (1 hot + 3 dormant) | 4 / **3** | **376.86** (-16.5%) | 0.00 | **36.20** (-61.3%) | `rust`: 127.30 / 36.20 (active); `kibana`: 138.22 / **0.00**; `rs0`: 55.08 / **0.00**; `ts0`: 56.26 / **0.00** |
| **AFTER Stage 1 (`unload=5s`)** | After waking 3 cold repos | 4 / 0 | 381.16 | 0.00 | 42.94 | Wake first-response: `kibana` **152.04 ms**, `rs0` **3.16 ms**, `ts0` **3.27 ms** |
| **AFTER Stage 2 (`unload=4s, exit=10s`)** | All 4 idle 14 s | **0 / 0** | **0.00** (-100%) | **0.00** | **0.00** (-100%) | All 4 exited: `0.00 MB` incremental memory per dormant workspace |

Under active multi-repository churn, Stage 1 reclaimed **35.2 MB of real RSS** on `kibana-cold` immediately (`173.38 → 138.22 MB`, dropping large mmap/allocation regions) and dropped live attributed memory across all 3 dormant workspaces to **`0.00 MB`** while keeping `rust-hot` uninterrupted. Stage 2 reclaimed 100% of aggregate RSS (**`451.38 MB → 0.00 MB`**) once all repositories went idle.

### 3.3 Language Worker Retirement & Committed-State Preservation

Measured on a self-contained Rust workspace running a real semantic `ket land` through a managed daemon (`--workspace-unload-secs 3 --idle-timeout-secs 120`):

| Phase | Main `ket` RSS (MB) | `ket-lang-rust` Worker RSS (MB) | Retired Workers | Notes |
| --- | ---: | ---: | ---: | --- |
| Before edit | 19.66 | 0.00 | 0 | No worker spawned yet |
| After semantic `ket land` (`F0 → F1`) | 32.00 | **3.87** | 0 | `ket-lang-rust` worker live |
| After Stage 1 idle unload | 32.13 | **0.00** | **1** | Unload completed in **7.44 ms** (`7,442 µs`) including worker teardown |
| After on-demand `ket_read` wake | 34.70 | **0.00** | 1 | Wake read in **3.51 ms**; frontier `F1` and edited body preserved intact |

## 4. Deterministic PR CI Verification

Expensive multi-gigabyte repository benchmarks stay manual/nightly via `benchmarks/managed-lifecycle/run.py`. Deterministic controllable-clock tests run in PR CI:

- `cargo test --locked -p ket-daemon --test managed_workspace_lifecycle` — policy env parsing & defaults, idle & `#349` pressure unload without waking on `/api/metrics` or `/api/daemon/ping`, anti-thrashing backoff & minimum residency, single-flight concurrent wakeups, failed wake and clean retry, authorization revocation enforced immediately on wake, stale checkpoint replay without losing committed state, protection of active SSE streams / advisory leases / upload leases / subscribed MCP sessions / in-flight edits / pending persistence, dormant shutdown without waking, and explicit foreground immunity.
- `cargo test --locked -p ket-cli --test daemon` — real managed daemon unload/wake lifecycle, `--foreground` ignoring all idle unload/exit flags, and existing concurrent client reuse & idle exit behavior.

## 5. Limitations

1. **macOS `libmalloc` magazine retention in Stage 1:** Because Ket enforces `#![forbid(unsafe_code)]`, Stage 1 in-process unload drops 100% of live Rust allocations (`0.00 MB` attributed baseline + cache) and terminates child language workers (`0.00 MB` worker RSS), and macOS reclaims large multi-megabyte allocations (`kibana-cold`: `-35.2 MB` RSS after churn), **but** smaller freed `libmalloc` magazine pages remain mapped in process RSS (`37.88 MB` on Rust, `70.42 MB` on Kibana after light single-query probes) until OS memory pressure or Stage 2 hard-idle process exit (`0.00 MB`). Linux `glibc`/`jemalloc` retention characteristics will differ.
2. **Stage 2 exit breaks already-bound HTTP/MCP/Web-UI clients:** Clients that do not re-run `.ket/daemon.json` discovery (such as an idle browser tab after 20 minutes with SSE closed) must reconnect via `ket daemon ui` or `ket daemon start` once Stage 2 exits the process. Workloads needing indefinite listener continuity can set `--idle-timeout-secs 0` while keeping Stage 1 `--workspace-unload-secs` enabled.
3. **Pressure threshold sensitivity on narrow workloads:** Under a `4 MiB` cache budget, single-query Rust probes peaked at `84.1%` active-cache utilization (just under the `85%` default) before crossing `94.3%` on subsequent queries, whereas Kibana triggered pressure immediately at `5.45 s`. Operators with strict memory ceilings can lower `KET_DAEMON_PRESSURE_UTILIZATION` or set `--pressure-live-bytes`.
4. **Single-machine reference measurements:** Absolute RSS and wake latencies reflect Apple M4 Max / macOS with warm filesystem cache; cold disk wake times will include OS page-in latency.
5. **Out-of-scope exclusions:** Lens environment isolation and external multi-repo host orchestration / cgroup enforcement are intentionally excluded from this change.

## 6. Single-Owner Request Execution, Open Counts & Required Recovery Reloads (`#400`)

CLI commands (`ket land`, local `ket sync`, remote `ket sync`, `ket lens spawn`, and `ket watch`) enforce **one authoritative workspace owner per request**:

- **Standalone mode** (`daemon::active_owner` returns `None`): the CLI opens `KetWorkspaceServer` **exactly once** (`initialOpens = 1, reloads = 0`) and reuses that instance across remote detection, execution, and lens projection (eliminating the previous double-open in bare `ket sync` and repeated reloads in continuous `ket watch`).
- **Warm-service mode** (`daemon::active_owner` returns `Some(client)`): the CLI performs **0** `KetWorkspaceServer` opens and the warm daemon performs **0** additional opens or disk-revision reloads. Private signing keys (`land`, `lens spawn`, clean auto-merge `ket_resolve`, and remote `sync` per `#449`) remain strictly local in the CLI process; the CLI fetches lightweight metadata from `GET /api/workspace/context`, verifies prepared patches locally, signs locally, and for `POST /api/remote/sync` exposes an ephemeral per-request loopback signing callback so `X-Ket-Cert` PoP, `SyncHead`, and diverged reconciled patches are signed strictly client-side with zero private key material crossing daemon IPC.
- **Fail-closed active-owner semantics:** if an active daemon is transitioning/unhealthy or an active-owner RPC fails mid-request, the CLI returns the error immediately and **never** catches the failure to open a local `KetWorkspaceServer` or replay a mutation. Explicit `--unsafe-unsandboxed-witnesses` fails closed against a sandboxed active daemon rather than weakening daemon policy or bypassing ownership.

### Required Recovery Reloads

Outside steady-state warm requests (`0` opens / `0` reloads) and standalone one-shot requests (`1` initial open / `0` reloads), the following reloads are expected and observable via `KET_PROFILE_STARTUP=1` (`phase = "workspace.load"`) and `GET /api/metrics` (`workspaceOpenCounts` + `workspaceLifecycle`):

1. **Dormant daemon wake (`workspaceLifecycle.wakeCount += 1`, `workspaceOpenCounts.initialOpens += 1`, `reloads += 0`):** the first request hitting a managed daemon in `dormant` state performs one single-flight reopen; the CLI still performs `0` opens, and subsequent warm requests return to `0` opens / `0` reloads.
2. **External disk commit reload (`workspaceOpenCounts.reloads += 1`, `reason=reload`):** when another process commits to `.ket/` on disk while a `KetWorkspaceServer` is resident (e.g., standalone continuous `ket watch` observing another CLI's commit, or a daemon refreshing after an external offline write), `lock_current()` reloads once because the committed disk revision changed.
3. **Poisoned mutex recovery reload (`workspaceOpenCounts.reloads += 1`):** if a daemon worker thread panics while holding `Mutex<KetWorkspaceServer>`, `lock_workspace_recovered()` invalidates `disk_revision` and reloads clean persisted state from disk.
4. **Interrupted transaction recovery:** `.ket/transaction.json` recovery runs inline during the single initial open without adding an extra workspace load.

### Disposable-Fixture Resource Comparison (`3f592aa` Baseline vs `#400`)

Measured on a disposable 120-file Python workspace (Linux x86_64, `debug=0` dev build, median of 3 trials per command):

| Mode & Command | Baseline (`3f592aa`) Wall (ms) | After (`#400`) Wall (ms) | Speedup | Baseline CLI Peak RSS (MB) | After CLI Peak RSS (MB) | After CLI Loads | Daemon Open/Reload Delta |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Warm `ket land` | 273.6 | **156.7** | **1.75×** | 63.0 | **39.7** | **0** | `+0` (`+0` reloads) |
| Warm `ket sync --local` | 221.1 | **82.4** | **2.68×** | 63.1 | **34.9** | **0** | `+0` (`+0` reloads) |
| Warm `ket sync` (bare remote) | 209.7 | **88.4** | **2.37×** | 64.3 | **36.1** | **0** | `+0` (`+0` reloads) |
| Warm `ket lens spawn` | 208.6 | **92.2** | **2.26×** | 64.7 | **38.3** | **0** | `+0` (`+0` reloads) |
| Warm `ket watch --once` | 23.1 | **16.3** | **1.42×** | 49.1 | **37.3** | **0** | `+0` (`+0` reloads) |
| Warm `ket watch --once --sync` | 215.5 | **111.4** | **1.93×** | 63.6 | **37.8** | **0** | `+0` (`+0` reloads) |
| Standalone (all 6 paths) | 22.9–285.0 | 22.2–306.2 | ~1.0× | 47.6–63.2 | 48.3–63.9 | **1** (was **2** for bare `sync`) | n/a |

Deterministic PR CI verification lives in `cargo test --locked -p ket-cli --test workspace_open_dedup`.
