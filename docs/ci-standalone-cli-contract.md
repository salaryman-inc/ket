# Standalone Ket CLI Contract for CI and Ephemeral Runners

This contract defines how ordinary `ket` commands behave on clean CI runners, containers, and ephemeral machines without installing, configuring, or starting a local `ket daemon` service.

It builds directly on:

- **[Non-Interactive CLI Contract (#426)](cli-contract.md)** — structured outputs (`--json`, `--jsonl`, `--quiet`), stdout/stderr separation, redaction, and stable exit categories.
- **Standalone Execution by Default (#399)** — in-process execution with automatic daemon ownership respect and zero implicit service startup.
- **Cross-Process Commits, Locking & Recovery (#405)** — OS advisory locks, optimistic snapshot verification outside `.ket/lock`, bounded contention retries, and crash recovery.
- **Verified Local Landing (#403)** — synchronous isolated candidate verification before advancing the authoritative frontier (see [Coordination with #403](#8-coordination-with-verified-local-landing-403)).

## 1. Clean Machine & Disposable CI Directories

CI jobs and ephemeral runners can run Ket with zero persistent host state:

- **`KET_HOME`**: Set to an absolute disposable directory outside the workspace (for example, `$RUNNER_TEMP/ket-home` or `%RUNNER_TEMP%\ket-home`). Ket stores keys, user settings, and plugin caches under `KET_HOME` and never requires `$HOME`, `$USERPROFILE`, or `$XDG_*` to exist or be writable.
- **`TMPDIR` / `TEMP`**: Ket stages verification scratch directories and bundled language workers in the OS temporary directory and removes them before exiting, including on verification failure, timeout, or signal cancellation.
- **Fresh vs. initialized workspaces**:
  - **Fresh (uninitialized) directory**: `ket check --json` verifies local files using an ephemeral scratch directory without creating `.ket/`, `.ket-lens/`, or `daemon.*`. `ket init --offline --actor <id> --json` initializes a clean repository without network access or interactive prompts.
  - **Initialized workspace or lens**: `ket status`, `ket check`, `ket land`, `ket diff`, `ket log`, `ket show`, `ket sync --local`, `ket fsck`, `ket doctor`, `ket config`, `ket lens list`, and `ket watch --once` execute in-process and exit with zero persistent listeners or background workers.

## 2. Explicit Credentials and Redaction

Clean runners do not need pre-populated user home directories:

- Pass explicit key material via `--key-file <path>` (highest priority) or `KET_SIGNING_KEY=<path>`, optionally paired with a short-lived delegated certificate via `--cert-file <path>`.
- For non-signing preflight checks (`ket check`), pass `--actor <id>` (or `--key-file` / `--cert-file`); `ket check` never signs patches or mutates `.ket/`.
- Explicit credentials outside the workspace are validated against path/symlink escapes and capability policies identically in `ket check` and `ket land`.
- All CLI error messages, `nextSteps`, and structured JSON details redact bearer tokens, credential patterns, and values in `KET_SERVER_ADMIN_TOKEN`, `KET_REMOTE_TOKEN`, `KET_OIDC_TOKEN`, `KET_DAEMON_TOKEN`, and `KET_WEBHOOK_SECRET`.

## 3. Offline Operation & Zero Unrequested Network Access

Ordinary standalone commands perform **zero unrequested network I/O**:

- `ket init --offline`, `ket status`, `ket check`, `ket land`, `ket diff`, `ket log`, `ket show`, `ket sync --local`, `ket watch --once`, `ket fsck`, `ket doctor`, `ket config`, `ket scan`, and `ket lens list/spawn/close` never contact configured HTTP `origin` remotes, plugin registries, OIDC issuers, or `HTTP_PROXY`/`HTTPS_PROXY` endpoints.
- Remote network access occurs only when explicitly requested (for example, `ket sync --remote <url>`, `ket push`, `ket pull`, `ket login`, or `ket clone`).

## 4. Read-Only Inspection

When a workspace or `.ket/` store is mounted read-only (for example, a read-only CI checkout or immutable audit volume), Ket supports strictly read-only inspection without creating `.ket/lock`, `.ket/search/`, `.ket/cache/`, or mutating any file under `.ket/`:

| Supported Read-Only Commands | Behavior on Read-Only `.ket/` |
| --- | --- |
| `ket status`, `ket diff`, `ket log`, `ket show`, `ket checkout --out <writable>` | Opens the store read-only (`ContentObjectStore::open_readonly`, in-memory search/verification caches, zero writes). |
| `ket check` | Runs full candidate preparation and verification against an ephemeral scratch directory in `$TMPDIR` without writing to `.ket/`. |
| `ket fsck` (without `--repair`) | Verifies all objects, checkpoints, signatures, and log integrity read-only. |
| `ket watch --once` (without `--sync`), `ket lens list`, `ket lens check-edit` | Inspects frontier, drift, and conflicts read-only. |
| `ket config list/get/explain`, `ket scan`, `ket doctor` | Reports effective configuration, offline dependencies, and diagnostics read-only (`workspace_lock` reports `read-only (inspection mode)`). |

**Fail-closed invariant:** If an interrupted `.ket/transaction.json` exists on a read-only store, read-only inspection refuses to guess or ignore uncommitted journal state and fails closed until recovery runs on a writable store.

## 5. Service Ownership & Ownership Conflicts

- **No implicit startup:** Ordinary commands never spawn `ket daemon` and never create `.ket/daemon.json`, `.ket/daemon.lock`, `.ket/daemon.start.lock`, or `.ket/daemon.log`.
- **Respecting an active owner:** When an operator has explicitly started `ket daemon start`, commands including `ket check`, `ket land`, `ket sync`, `ket lens spawn`, and `ket watch` detect the live `.ket/daemon.lock` owner, verify its health, and coordinate with it without spawning a competing daemon.
- **Clear ownership conflict failures:** If an active owner is mid-startup (`.ket/daemon.start.lock` held), shutting down (HTTP `503`), or holding `.ket/daemon.lock` with missing, corrupt, or unreachable `.ket/daemon.json`, commands fail closed with exit code **`7` (`E_SERVICE_UNAVAILABLE`)**, an empty `stdout` in `--json` mode, a structured error envelope on `stderr`, and zero workspace mutations.

## 6. Structured Output, Determinism, Closed Stdin, Timeouts, and Cancellation

### Closed Stdin & Non-Interactive Guarantee

- Every ordinary command works cleanly with `stdin` closed (`/dev/null` / `NUL`).
- Interactive-only operations (`ket resolve` without `--take`/`--from-lens`/etc., `ket excise` / `ket gc --shred-scope` without `--plan`, or `--interactive` without a TTY) fail immediately with exit code **`2` (`E_INTERACTIVE_REQUIRED` or `E_CONFIRMATION_REQUIRED`)** instead of blocking.

### Deterministic Structured Fields (`ket check --json` & `ket land --json`)

Automation should assert on deterministic contract fields and ignore wall-clock timing/telemetry fields (`verification.timings`, `verification.sandbox` host telemetry):

- **`ket check --json` deterministic fields**:
  - `ok`, `dryRun`, `checkedAgainstFrontier`, `frontier`, `workingBase`, `clean`, `files`, `fresh`
  - `candidate` (`workspaceId`, `baseFrontier`, `liveFrontier`, `targetTrack`, `actorId`, `candidateMerkleRoot`, `patchDigests`, `fresh`)
  - `verification.ok`, `verification.typeErrors`, `verification.witnessResults[*].{witnessId, passed}`
  - On failure (`ok: false`): `errorCode`, `exitCategory`, `exitCode`, `nextSteps`, plus conflict arrays (`prospectiveSuperpositions`, `activeSuperpositions`, `prospectiveCausalConflicts`, `activeCausalConflicts`, `structuralConflicts`) or `policyDenial`.
- **`ket land --json` deterministic fields**:
  - `ok`, `status`, `frontier`, `landedPatches`, `files`, `reconciled`
  - On failure (`ok: false`): `errorCode`, `exitCategory`, `exitCode`, `nextSteps`, plus structured conflict or `verificationFailures` arrays.

### Exit Codes for CI Automation

| Exit Code | Error Code | CI Meaning |
| ---: | --- | --- |
| `0` | — | Success (including clean `ket check` and `--dry-run` previews). |
| `2` | `E_INVALID_INVOCATION` / `E_INTERACTIVE_REQUIRED` / `E_CONFIRMATION_REQUIRED` | Bad flags, interactive flow attempted without TTY, or destructive action missing `--plan`. |
| `3` | `E_VERIFICATION_FAILED` | Type error, failing witness/test, behavioral probe rejection, or verification timeout. |
| `4` | `E_CONFLICT` | Superposition, causal/structural conflict, already-initialized workspace, or dirty lens close. |
| `5` | `E_STALE_STATE` / `E_STALE_PLAN` | Frontier moved, contention retries exhausted, or stale `--plan` digest. |
| `6` | `E_PERMISSION_DENIED` | Policy/capability denial, expired/revoked certificate, approval required, or auth error. |
| `7` | `E_SERVICE_UNAVAILABLE` | Daemon ownership conflict/transition, unreachable remote, or HTTP 5xx. |
| `8` | `E_MISSING_DEPENDENCY` | Missing `.ket` workspace, missing external tool (`tsc`, `python3`, `cargo`, test runner), missing sandbox primitive, unreviewed plugin, or `deps_changed`. |
| `9` | `E_INTEGRITY_ERROR` | `ket fsck` failure, invalid signature, hash mismatch, or path/symlink escape. |
| `10` | `E_RESOURCE_LIMIT` | Byte budget (`max_bytes`), quota, lock contention, or LMS leaf exhaustion. |
| `130` | `E_CANCELLED` | Process cancelled via `SIGINT` or `SIGTERM` (structured JSON error emitted on `stderr`, zero partial publication). |

### Failure, Timeout, and Cancellation Cleanup

- **Timeouts**: Enforced by OS sandbox policies (`sandbox.timeoutSecs` / `KET_SANDBOX_TIMEOUT_SECS`). On timeout, Ket kills the entire child process group (Unix) or Job Object (Windows), reaps the process tree, removes temporary directories, leaves the authoritative frontier unchanged, and exits with `3` (`E_VERIFICATION_FAILED`).
- **Cancellation (`SIGINT` / `SIGTERM`)**: Ket immediately signals in-flight sandboxed witnesses/workers to terminate their process trees, refuses to commit any cancelled landing under `.ket/lock`, retires all bundled `ket-lang-*` workers (reaping processes and deleting worker scratch directories in `$TMPDIR`), emits `E_CANCELLED` on `stderr`, and exits with `130`.
- **No surviving workers or listeners**: Before exiting on any path (success, error, or cancellation), `ket` retires all bundled language/evidence worker processes and releases all OS advisory locks.
- **Never weaken mandatory verification**: CI examples and tests must never disable required verification, pass `--unsafe-unsandboxed-witnesses` to mask failures, or silently publish unverified changes.

## 7. Portable Examples

See [`examples/ci-standalone/`](../examples/ci-standalone/README.md) for a zero-dependency cross-platform Python 3 automation script (`check_and_land.py`) and CI workflow recipes (Linux, macOS, Windows) that consume `#426` structured JSON results.

## 8. Coordination with Verified Local Landing (#403)

Synchronous verification (typechecks, witnesses, project test suites, derived checks, and foreground checks) already completes before `ket check` and `ket land` return. Final end-to-end validation that background-configured behavioral probes (`runAsBackgroundProbe`) also run synchronously inside isolated candidate verification before advancing the authoritative frontier—without spawning background `probe-worker` processes—completes when #403 lands and integrates with this suite.
