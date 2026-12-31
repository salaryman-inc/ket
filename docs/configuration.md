# Configuration Precedence, Policy Authority & Effective Settings

Ket is **configuration-free for ordinary use**: running `ket init`, `ket check`, `ket land`, `ket sync`, `ket serve`, or `ket daemon start` requires zero configuration files. Built-in defaults provide safe fail-closed sandboxing, bounded caches, signed patches, and concise human output.

When teams, operators, or developers need customization, Ket resolves every setting through a single shared engine (`ket_core::config`) across **standalone CLI**, **foreground MCP (`ket serve`)**, and the **local HTTP daemon (`ket daemon`)**.

---

## Configuration Scopes

Ket evaluates seven scopes from lowest to highest specificity:

| Order | Scope | Source | Notes |
| --- | --- | --- | --- |
| 1 | `default` | Compiled built-in defaults | Always present; ordinary use needs nothing else. |
| 2 | `machine` | `/etc/ket/config.json` (Unix) or `%ProgramData%\ket\config.json` (Windows); override path via `KET_MACHINE_CONFIG` | Administrator-controlled resource ceilings, sandbox locks, and machine policy floors. |
| 3 | `user` | `<KET_HOME>/settings.json` (or `$HOME/.ket/settings.json`) | Personal output preferences and user-level defaults. Uses `settings.json` so `$HOME/.ket/` is never confused with a repository `.ket/config.json` store. |
| 4 | `repository` | `.ket/config.json` (existing trust-anchor policy) + optional `.ket/settings.json` | Repository checks, track defaults, Git-export rules, and governing approval/superposition policies. |
| 5 | `lens` | `.ket-lens/manifest.json` (identity correlation) + optional `.ket-lens/settings.json` | Per-lens actor/goal/session bindings and local overrides within authorized bounds. |
| 6 | `env` | `KET_*` environment variables (and `NO_COLOR`) | Process-level overrides; still bound by machine caps, sandbox locks, repository requirements, and approval policies. |
| 7 | `flag` | Per-invocation CLI flags (`--json`, `--cache-budget-bytes`, `--unsafe-unsandboxed-witnesses`, etc.) | Highest precedence among valid values; cannot bypass governing policy authority. |

### Settings File Format

Writable scope files (`machine`, `user`, `repository:.ket/settings.json`, `lens:.ket-lens/settings.json`) use canonical JSON with `"schemaVersion": 1`:

```json
{
  "schemaVersion": 1,
  "settings": {
    "output.format": "json",
    "cache.totalBudgetBytes": 67108864
  }
}
```

Hand-edited files may also use nested objects (e.g. `{"output": {"format": "json"}}`) and human byte suffixes (e.g. `"64MiB"`). Unknown keys, unsupported `schemaVersion` values, duplicate keys, symlinks, secret-named keys, and malformed JSON fail closed with actionable diagnostics.

Existing `.ket/config.json` and `.ket-lens/manifest.json` files remain 100% compatible and are projected read-only into the `repository` and `lens` layers without disturbing `trustAnchorMac` or `deny_unknown_fields`.

---

## Policy Authority Classes

Precedence alone is not enough: a repository must not dictate personal terminal colors or disable the witness sandbox, and a user flag must not bypass a machine memory cap or an approval requirement. Every setting belongs to one of five authority classes:

1. **`personal_preference`** (`flag > env > lens > user > machine > default`; **`repository` disallowed**)
   - Controls developer ergonomics (`output.*`, `mcp.profile`, `lens.actorId`/`goalId`/`sessionId`).
   - Repositories attempting to set personal preferences are rejected (`scope_not_authorized`).
2. **`machine_capped`** (`flag > env > lens > repository (trusted) > user > machine > default`, **upper-bounded by `machine`**)
   - Controls memory budgets, daemon idle/unload timeouts, replay capacities, and concurrency caps.
   - When `machine` sets a cap (or locks `service.mode`), lower scopes may tighten (`<=`) but any attempt to exceed the ceiling—including setting a timeout to `0` (unlimited) when machine sets a finite cap—is rejected (`machine_cap_exceeded` / `machine_policy_locked`).
3. **`sandbox_restricted`** (**monotonic fail-closed**)
   - Controls OS sandbox isolation, unsandboxed fallback, default network denial, sandbox resource limits, project runner trust, and plugin auto-install.
   - `repository` and `lens` can **never** enable `sandbox.allowUnsandboxed`, `sandbox.allowNetwork`, `trust.projectRunners`, or `plugins.autoInstall`, and cannot raise sandbox resource limits above defaults or machine caps.
   - When `machine` sets `sandbox.requireIsolation = true` or `sandbox.allowUnsandboxed = false`, neither `env` (`KET_UNSAFE_UNSANDBOXED_WITNESSES=1`) nor `flag` (`--unsafe-unsandboxed-witnesses`) can enable unsandboxed execution (`sandbox_restriction_violation`).
   - Numeric sandbox ceilings (`sandbox.maxMemoryBytes`, `sandbox.maxProcesses`, `sandbox.maxCpuSecs`, `sandbox.maxOutputBytes`, `sandbox.timeoutSecs`) are propagated identically into standalone `ket check`, workspace `Checks` (`ket land`, MCP `ket_check`, daemon verification), and background probes.
   - **Cache invalidation**: `VerificationCacheKey` incorporates `sandbox_policy_fingerprint(policy)` so tightening any sandbox ceiling automatically invalidates in-memory clean roots and persisted `.ket/cache` entries.
   - **External bundle isolation**: External proposal bundles always enforce full OS isolation, no network, no cache, and a scrubbed environment, clamping numeric ceilings strictly to `min(default, configured)` so external verification can never be loosened.
4. **`repository_required`** (**monotonic repository floor**)
   - Controls mandatory checks (`check.againstFrontier`, `repo.requireExplicitGoals`, `repo.requireTests`, `repo.requireFormatters`), track defaults, and Git-export confidentiality rules.
   - `user`, `lens`, `env`, and `flag` may tighten checks or limits, never weaken or disable repository requirements (`policy_weakening_rejected` / `policy_ceiling_exceeded`).
5. **`approval_governed`** (**monotonic governance floor**)
   - Controls patch signing (`policy.requireSignedPatches` — immutable floor `true`), independent approval (`policy.requireIndependentApproval`), minimum verification attestation tier (`policy.minVerificationTier`), and superposition escalation ceilings.
   - Cannot be weakened below machine or repository `.ket/config.json` floors. Repository-scoped trust-anchor policies must be modified through their dedicated signed/governance commands (`ket track`, `ket access`, `ket superposition-policy`, `ket git-export`), not `ket config set`.

### Untrusted Repositories

By default, every repository is **untrusted** (`trust.projectRunners = false`):

- A repository can never trust itself (`trust.projectRunners = true` in `.ket/settings.json` is rejected).
- Untrusted repositories cannot enable `plugins.autoInstall`, relax `sandbox.*`, set personal `output.*` preferences, or raise `cache.*` / `sandbox.*` limits above defaults (`untrusted_repository_override`).
- Declarative non-executing repository requirements (such as `check.againstFrontier = true`, `repo.requireExplicitGoals`, `tracks.*`, `gitExport.*`, and `policy.*`) remain enforced.

---

## Setting Reference

### Personal Preferences (`personal_preference`)

| Key | Type | Default | Env Var | CLI Flag |
| --- | --- | --- | --- | --- |
| `output.format` | `human \| json \| jsonl` | `human` | `KET_OUTPUT_FORMAT` | `--json` / `--jsonl` |
| `output.color` | `auto \| always \| never` | `auto` | `KET_COLOR` (`NO_COLOR` forces `never`) | — |
| `output.quiet` | `bool` | `false` | `KET_QUIET` | `--quiet` |
| `output.verbosity` | `compact \| normal \| verbose` | `normal` | `KET_VERBOSITY` | — |
| `mcp.profile` | `full \| agent` | `full` | `KET_MCP_PROFILE` | `--profile` |
| `lens.actorId` | `string \| null` | `null` | `KET_ACTOR` | `--actor` |
| `lens.goalId` | `string \| null` | `null` | `KET_GOAL` | `--goal` |
| `lens.sessionId` | `string \| null` | `null` | `KET_SESSION` | `--session` |

### Machine Resource & Lifecycle Caps (`machine_capped`)

| Key | Type | Default | Env Var | CLI Flag |
| --- | --- | --- | --- | --- |
| `cache.totalBudgetBytes` | `byte_size` | `84 MiB` | `KET_WORKSPACE_CACHE_BUDGET_BYTES` | `--cache-budget-bytes` |
| `cache.verificationBytes` | `byte_size` | `64 MiB` | `KET_CACHE_VERIFICATION_BYTES` | — |
| `daemon.idleTimeoutSecs` | `u64` (`0` = off) | `1200` | `KET_DAEMON_IDLE_TIMEOUT_SECS` | `--idle-timeout-secs` |
| `daemon.workspaceUnloadSecs` | `u64` (`0` = off) | `60` | `KET_DAEMON_WORKSPACE_UNLOAD_SECS` | `--workspace-unload-secs` |
| `daemon.pressureIdleSecs` | `u64` (`0` = off) | `10` | `KET_DAEMON_PRESSURE_IDLE_SECS` | `--pressure-idle-secs` |
| `daemon.pressureUtilization` | `f64` (`0.0..=1.0`) | `0.85` | `KET_DAEMON_PRESSURE_UTILIZATION` | — |
| `daemon.pressureLiveBytes` | `byte_size \| null` | `null` | `KET_DAEMON_PRESSURE_LIVE_BYTES` | `--pressure-live-bytes` |
| `daemon.eventReplayCapacity` | `u64` (`>= 1`) | `4096` | `KET_EVENT_REPLAY_CAPACITY` | — |
| `mcp.maxConcurrentPerSession` | `u64` (`1..=128`) | `16` | `KET_MCP_MAX_CONCURRENT_PER_SESSION` | — |
| `service.mode` | `embedded \| auto \| service` | `embedded` | `KET_SERVICE_MODE` | — |
| `service.aggregateCacheBytes` | `byte_size \| null` | `null` | `KET_SERVICE_AGGREGATE_CACHE_BYTES` | — |

### Sandbox & Trust Restrictions (`sandbox_restricted`)

| Key | Type | Default | Env Var | CLI Flag |
| --- | --- | --- | --- | --- |
| `sandbox.requireIsolation` | `bool` | `true` | — | — |
| `sandbox.allowUnsandboxed` | `bool` | `false` | `KET_UNSAFE_UNSANDBOXED_WITNESSES` | `--unsafe-unsandboxed-witnesses` |
| `sandbox.allowNetwork` | `bool` | `false` | — | — |
| `sandbox.maxMemoryBytes` | `byte_size` | `1 GiB` | `KET_SANDBOX_MAX_MEMORY_BYTES` | — |
| `sandbox.maxProcesses` | `u64` | `512` (Unix) / `128` (Windows) | `KET_SANDBOX_MAX_PROCESSES` | — |
| `sandbox.maxCpuSecs` | `u64` | `20` | `KET_SANDBOX_MAX_CPU_SECS` | — |
| `sandbox.maxOutputBytes` | `byte_size` | `2 MiB` | `KET_SANDBOX_MAX_OUTPUT_BYTES` | — |
| `sandbox.timeoutSecs` | `u64` | `10` | `KET_SANDBOX_TIMEOUT_SECS` | — |
| `trust.projectRunners` | `bool` | `false` | `KET_TRUST_PROJECT_RUNNERS` | — |
| `plugins.autoInstall` | `bool` | `false` | `KET_AUTO_INSTALL_PLUGINS` | `--auto-install-plugins` |
| `plugins.offline` | `bool` | `false` | `KET_OFFLINE` | `--offline` |

### Repository Requirements (`repository_required`)

| Key | Type | Default | Existing `.ket/config.json` Source | CLI Flag |
| --- | --- | --- | --- | --- |
| `check.againstFrontier` | `bool` | `true` | `.ket/settings.json` | `--against-frontier` / `--no-against-frontier` |
| `repo.requireExplicitGoals` | `bool` | `false` | `requireExplicitGoals` | — |
| `repo.requireTests` | `bool` | `false` | `tests` (runners/probes) | — |
| `repo.requireFormatters` | `bool` | `false` | `formatters` | — |
| `tracks.defaultLanding` | `string \| null` | `null` | `tracks.defaultLanding` | — |
| `tracks.defaultProposalBase` | `string \| null` | `null` | `tracks.defaultProposalBase` | — |
| `gitExport.bodyOnlyPolicy` | `contract-stubs \| omit` | `contract-stubs` | `gitExport.bodyOnlyPolicy` | `--body-only-policy` |
| `gitExport.maxBlobBytes` | `byte_size` | `50 MiB` | `gitExport.blobPolicy.maxBlobBytes` | `--max-blob-bytes` |
| `gitExport.oversizedBlobMode` | `skip-with-manifest \| git-lfs-pointer \| fail-closed` | `fail-closed` | `gitExport.blobPolicy.oversizedMode` | `--oversized-blob-mode` |

### Governing Approval Policies (`approval_governed`)

| Key | Type | Default | Governing Source |
| --- | --- | --- | --- |
| `policy.requireSignedPatches` | `bool` | `true` | Immutable cryptographic floor |
| `policy.requireIndependentApproval` | `bool` | `false` | Machine policy & `.ket/config.json` (`tracks.definitions.*.requireApproval`) |
| `policy.minVerificationTier` | `none \| self_attested \| runner_attested` | `none` | Machine policy & `.ket/config.json` (`tracks.definitions.*.minVerificationTier`) |
| `policy.superpositionEscalationTimeoutSecs` | `u64` | `3600` | Machine policy & `.ket/config.json` (`superposition.escalationTimeoutSecs`) |
| `policy.superpositionMaxFailedAttempts` | `u64` | `3` | Machine policy & `.ket/config.json` (`superposition.maxFailedAttempts`) |

---

## Inspecting & Editing Configuration

### CLI (`ket config`)

```bash
# List all effective settings with sources, defaults, and constraints
ket config list
ket config list --scope user --json

# Read one effective setting (fails closed if a policy constraint is violated)
ket config get cache.totalBudgetBytes
ket config get output.format --json

# Set or unset a setting in a writable scope (default: user)
ket config set output.format json
ket config set --scope repository check.againstFrontier true
ket config unset output.format

# Explain precedence, active constraints, layer trace, and any rejected overrides
ket config explain cache.totalBudgetBytes
ket config explain --json
```

### Backend Parity (CLI, MCP, and Local Daemon)

All backends evaluate the exact same `ket_core::config` resolver and return identical effective values, sources, defaults, and constraints:

- **Standalone CLI**: `ket config list|get|explain --json`
- **MCP (`ket serve` and daemon `/mcp`)**: read-only `ket_config` tool (in `--profile full`) accepting `{ "action": "list" | "get" | "explain", "key": "...", "scope": "..." }`
- **Local HTTP Daemon**: authenticated `GET /api/config?action=list|get|explain&key=...&scope=...`

---

## Secret & Restricted Path Protection

Configuration inspection never exposes secrets or restricted paths:

- Secret keys (`*token*`, `*secret*`, `*password*`, `*privateKey*`, `*keyFile*`, `*certFile*`, etc.) are rejected from `ket config set` and never stored in `settings.json`.
- Source provenance reports logical scope labels (`default`, `machine`, `user`, `repository:.ket/config.json`, `lens:.ket-lens/manifest.json`, `env:VAR`, `flag:--flag`) instead of absolute host paths.
- Existing `.ket/config.json` fields such as `publicKeys`, `trustedCaKeys`, `webhookUrls`, `superposition.opaquePaths`, and `trustAnchorMac`, and `.ket-lens/manifest.json` fields such as `keyFile`, `certFile`, `storeRoot`, and `sourceDir`, are never included in configuration outputs.
- Any string values or error diagnostics are scrubbed for credential patterns (`<REDACTED:secret>`) and restricted paths (`<REDACTED:restricted_path>`).

---

## Coordination With Related Roadmap Issues

- **`#398` (`ket-workspace` extraction)**: Core configuration schemas, file loading, redaction, and policy authority live in `ket-core::config` with a thin `ket-daemon` adapter (`workspace/config_inspect.rs`), ready for direct reuse by `ket-workspace`.
- **`#410` (optional per-user service)**: `service.mode` (`embedded | auto | service`) defines the machine-governed backend selection setting; service handoff and IPC fencing are implemented in `#410`.
- **`#423` (aggregate service resource budgets)**: `service.aggregateCacheBytes` defines the machine-capped aggregate cache budget setting; multi-repo service enforcement and measurement are tracked in `#423`.
- **`#426` (non-interactive CLI contract)**: `output.format`, `output.color`, `output.quiet`, and `output.verbosity` flow directly into `cli_contract` defaults below per-invocation `--json`, `--jsonl`, and `--quiet` flags (with `output.format = jsonl` selecting JSONL on streaming commands and falling back to JSON on non-streaming commands, while protocol commands `serve`/`agent-proxy`/`runner`/`scan` stay unaffected).
