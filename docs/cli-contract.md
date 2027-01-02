# Ket CLI Contract: Non-Interactive Behavior, Structured Output, Safety, and Errors

Ket's CLI is designed to be predictable for human developers, shell scripts, CI pipelines, and autonomous coding agents.

## 1. Non-Interactive Defaults and Explicit Interactive Opt-In

Ordinary `ket` commands **never wait on unexpected stdin**.

- **Default output:** Concise human-readable summaries on `stdout`, accompanied by actionable `Next:` commands when follow-up work is needed (for example, `ket status`, `ket check`, `ket init`, `ket sync`, `ket excise --dry-run`).
- **Explicit interactive opt-in:** Flows that prompt for human input require `--interactive` (or an explicit editor flag like `ket resolve --editor`). Passing `--interactive` without a real TTY on `stdin` fails immediately with `E_INTERACTIVE_REQUIRED` (exit code `2`) instead of blocking or treating closed/piped `stdin` as consent.
- **Documented automation alternatives:**

| Flow | Interactive Opt-In (TTY only) | Non-Interactive Automation Alternative |
| --- | --- | --- |
| Superposition resolution | `ket resolve <target> --interactive` or `--editor` | `ket resolve <target> --take <N>`, `--from-lens`, `--from-file <PATH>`, `--file <PATH>`, or `--merge --hunk <1\|2\|@FILE>` |
| Plugin activation on init | `ket init --interactive` | `ket init --auto-install-plugins` (after reviewing `ket.plugins`) |
| Secret entry | `ket secret set <scope> <key> --interactive` | Pipe value on stdin (`printf '%s' "$SECRET" \| ket secret set <scope> <key>`) — never via argv |
| Actor/goal excision | `ket excise <actor> --interactive`, `ket goal abort <slug> --interactive` | Preview with `--dry-run`, then authorize with `--plan <planId>` |
| Irreversible DEK crypto-shredding | `ket gc --shred-scope <scope> --interactive`, `ket server gc <org> <repo> --shred-scope <scope> --interactive` | Preview with `--dry-run`, then authorize with `--plan <planId>` |
| Closing a dirty lens | `ket lens close <dir> --dry-run` (review) | `ket land`, `ket lens close <dir> --plan <planId>`, or `ket lens close <dir> --force` |
| Selective / change-set revert | — | `ket revert --dry-run <targets\|--change-set ID>`, then `ket revert --plan <previewId> <targets\|--change-set ID>` |

## 2. Output Modes, Stdout/Stderr Separation, and Pipe Behavior

Three mutually exclusive global output flags work before or after any subcommand:

- **`--quiet` / `-q`**: Suppresses non-essential human banners, progress notes, and `Next:` hints on `stdout` and `stderr`. Errors still print a single redacted `ket error [E_...]: <message>` line to `stderr`.
- **`--json`**: Emits exactly one valid JSON document to `stdout` on success (or on typed domain negative reports such as `ket check --json`, `ket land --json`, and `ket lens check-edit --json --fail-on-conflict`). Command/usage/runtime errors emit a single structured JSON error envelope to `stderr` while keeping `stdout` empty.
- **`--jsonl`**: Emits newline-delimited JSON objects (one JSON object per line, flushed immediately) on streaming/list commands:
  - `ket watch [--once] [--sync] --jsonl` (`snapshot`, `sync`, `origin_frontier` events)
  - `ket log --jsonl` (`entry` records followed by `summary`)
  - `ket daemon logs --jsonl` (`log` line records)
  - `ket doctor --jsonl` and `ket doctor --filesystem --jsonl` (`check` records followed by `summary`)
  - `ket readiness --jsonl` (alias `ket preflight --jsonl`, per-category `check` records followed by `summary`)
  - `ket lens list --jsonl` (`lens` records followed by `summary`)
  - Invoking `--jsonl` on non-streaming commands fails with `E_INVALID_INVOCATION` (exit code `2`) and points callers to `--json`.

### Stdout vs. Stderr Separation

| Stream | Contents |
| --- | --- |
| `stdout` | Primary command payload only: human summary, single `--json` document, `--jsonl` event stream, or a command's typed `ok: false` JSON domain report (`check`, `land`, `lens check-edit --fail-on-conflict`). Never contains ANSI errors or interactive prompts. |
| `stderr` | Error diagnostics (human `ket error [E_...]: ...`, `--json` error envelope, or `--jsonl` `{"type":"error",...}` record), non-fatal warnings, and explicit `--interactive` prompts. |

### Pipe and Decoration Suppression

When `stdout` or `stderr` is not a TTY (piped/redirected), or when `NO_COLOR` is set, `CLICOLOR=0`, `TERM=dumb`, or `--quiet` / `--json` / `--jsonl` is active:

- ANSI color escapes and terminal decorations are suppressed (`clap` color output is set to `Never`).
- `ket diff` suppresses side-by-side column tables and defaults to stacked Markdown/plain hunks unless `--format side-by-side` is explicitly requested.

## 2a. Verbose Diagnostics (`-v`, `-vv`) and Decision Provenance (`--explain`)

Normal output stays concise and skips expensive provenance trace collection unless explicitly requested via global flags:

- **`-v` / `--verbose`**: Emits execution details and phase timings (`executionMode`, elapsed milliseconds, projection/typecheck/witness timings, cache hit/miss and evidence reuse counts).
- **`-vv` / `--verbose --verbose`**: Emits `-v` details plus deep operational diagnostics (sandbox isolation telemetry, bounded per-check `#402` evidence decisions, workspace/candidate state, and strictly caller-scoped service/worker/verification-job diagnostics when routed through the per-user service).
- **`--explain`**: Emits structured semantic decision provenance explaining why an operation ran, succeeded, skipped, reused work, or was blocked:
  - `changedNodes` and reverse-dependency `affectedNodes` with shortest graph paths,
  - `testSelection` provenance paths (direct target, reverse-dependency path, global witness, explicit request, or skip reason),
  - `reuseAndInvalidation` reasons from `#402` verification evidence (cache hit, miss, `--fresh`, tool/policy/environment/dependency change, non-determinism, tampered/corrupt rejection, or external attestation),
  - `conflictScope` (superpositions, causal conflicts, structural conflicts, policy denials, contention),
  - `resourceConstraints` (sandbox isolation/limits and caller-scoped service pressure/worker bounds),
  - safe `remediation` commands, and
  - explicit `uncertainties` whenever a cause or input cannot be established with certainty (never inventing causes).

### Interactions with `--quiet`, `--json`, and `--jsonl`

| Flag Combination | `stdout` | `stderr` | Notes |
| --- | --- | --- | --- |
| Default (no `-v`/`--explain`) | Concise human summary | Errors / warnings only | Zero provenance trace overhead; decisions unchanged. |
| `-v` / `-vv` (human) | Concise human summary (unchanged) | Redacted `[verbose]` / `[diagnostic]` lines | Keeps `stdout` pipe-friendly. |
| `--explain` (human) | Concise human summary + `Explanation:` block | Errors + `Explanation:` on failure | Lists real provenance and explicit uncertainties. |
| `--quiet` + `-v` / `-vv` | — | `E_INVALID_INVOCATION` (exit `2`) | Mutually exclusive explicit flags fail fast. |
| `--quiet` + `--explain` | Only the concise `Explanation:` block (no banners/`Next:`) | Error + concise `Explanation:` on failure | Suppresses routine banners while keeping requested provenance. |
| `--json` + `-v`/`-vv`/`--explain` | Single valid JSON document with additive `diagnostics` and/or `explanation` keys | Empty on success; single JSON error envelope with `diagnostics`/`explanation` on failure | Preserves all existing JSON keys when disabled. |
| `--jsonl` + `-v`/`-vv`/`--explain` | Existing JSONL records + `{"type":"explanation",...}` and/or `{"type":"diagnostic",...}` lines | Single `{"type":"error",...}` JSONL line on failure | Every line remains valid single-line JSON. |

### Permission, Redaction, and Invariance Guarantees

- **Unchanged semantic decisions:** Enabling `-v`, `-vv`, or `--explain` (or MCP equivalents) never alters `ok`, `status`, exit code, verification outcome, conflict detection, or committed patches.
- **Actor permissions & redaction:** Provenance and diagnostics enforce live `CapabilityPolicy` / `CertScope` read boundaries. Restricted nodes and dependencies outside caller scope are omitted or masked as `<REDACTED:restricted_dependency>` with a `restricted_dependency_boundary` uncertainty marker; foreign identities are masked as `<REDACTED:identity>` where restricted; absolute host paths are scrubbed to `<REDACTED:host_path>` (or workspace-relative paths); and secrets/tokens pass through `ket_core::RedactionRegistry`.

## 3. Stable Error Identifiers and Exit Categories

Every non-zero exit maps deterministically to a stable exit category (`0..=10`, plus `130` for signal cancellation) and a stable uppercase error identifier (`E_*`):

| Exit Code | Category (`exitCategory`) | Stable Error Identifier(s) (`error.code`) | Meaning |
| ---: | --- | --- | --- |
| `0` | `success` | — | Command completed successfully (including clean `--dry-run` previews). |
| `1` | `general_error` | `E_GENERAL` | Unclassified internal or operational failure. |
| `2` | `invalid_invocation` | `E_INVALID_INVOCATION`, `E_INTERACTIVE_REQUIRED`, `E_CONFIRMATION_REQUIRED` | Bad flags/arguments, clap usage error, `--jsonl` on a non-streaming command, interactive prompt refused without `--interactive`/TTY, or destructive command missing reviewed `--plan <planId>`. |
| `3` | `verification_failed` | `E_VERIFICATION_FAILED` | Typecheck error, witness failure, derived verification failure, verification timeout, or behavioral probe rejection. |
| `4` | `conflict` | `E_CONFLICT` | Structural conflict, causal conflict, active superposition, overlapping revert, already-initialized workspace, or dirty lens close without authorization. |
| `5` | `stale_state` | `E_STALE_STATE`, `E_STALE_PLAN` | Workspace frontier/log tip/revision moved since review, stale `--plan <planId>` digest, or stale daemon metadata. |
| `6` | `permission_denied` | `E_PERMISSION_DENIED` | Policy/capability denial, approval required or self-approval blocked, self-excision blocked, expired/revoked cert or actor, HTTP 401/403, unsafe key permissions. |
| `7` | `service_unavailable` | `E_SERVICE_UNAVAILABLE` | Local daemon startup/shutdown/IPC failure, ownership transition conflict, timeout, unreachable remote `ket-server`, HTTP 5xx, OIDC/network/SSE failure. |
| `8` | `missing_dependency` | `E_MISSING_DEPENDENCY` | Missing `.ket` workspace or `.ket-lens`, missing external tool (`tsc`, `cargo`, `python3`, `git`, test runner, sandbox primitive), missing/unreviewed plugin, missing session/key/target, `deps_changed`. |
| `9` | `integrity_error` | `E_INTEGRITY_ERROR` | `ket fsck` failure, invalid ML-DSA-87 or LMS/HSS signature, SHA-512/Merkle mismatch, corrupt pack/checkpoint/object, unsupported `schemaVersion`, symlink/path escape. |
| `10` | `resource_limit` | `E_RESOURCE_LIMIT` | Asset/text byte budget exceeded (`max_bytes`), storage quota exceeded, workspace lock contention, LMS leaf exhaustion, disk/file descriptor limits. |
| `130` | `cancelled` | `E_CANCELLED` | Command interrupted or cancelled by `SIGINT`/`SIGTERM`; in-flight sandboxed workers are terminated and reaped with zero partial publication. |

For `ket check` (default and `--local`) and `ket land`, gate evaluation precedence is deterministic: authority/policy preflight (`E_PERMISSION_DENIED`, exit `6`) runs first, followed by structural/algebraic dry-run (`E_CONFLICT`, exit `4`, stopping before `verify.run` and `ket:env-contracts`), followed by candidate verification (`verify.run`, test suites, and Loop-1 static witnesses including `ket:env-contracts`; `E_VERIFICATION_FAILED`, exit `3`, or `E_MISSING_DEPENDENCY`, exit `8`). See [Verification & Finality](verification-and-finality.md) for the preexisting-conflict policy.

### Structured Error Envelope (`--json` on `stderr`)

```json
{
  "ok": false,
  "schemaVersion": 1,
  "error": {
    "code": "E_STALE_PLAN",
    "category": "stale_state",
    "exitCode": 5,
    "message": "Stale excise plan 'plan:...': workspace state changed and the current plan is 'plan:...'",
    "nextSteps": [
      "Re-run `ket excise bot --dry-run` to review the updated impact and obtain the current --plan digest."
    ],
    "details": {
      "operation": "excise",
      "suppliedPlanId": "plan:...",
      "currentPlanId": "plan:..."
    }
  }
}
```

In `--jsonl` mode, errors are emitted to `stderr` as a single compact line with `"type": "error"` added to the same envelope.

### Redaction Guarantee

All CLI error messages, `nextSteps`, and structured `details` pass through `ket_core::RedactionRegistry` before printing to `stderr` or `stdout`. Known credential token formats (`Bearer ...`, `ghp_...`, `sk_live_...`, JWTs, PEM keys, `token=...`/`secret=...`/`password=...`) and any non-empty values in `KET_SERVER_ADMIN_TOKEN`, `KET_REMOTE_TOKEN`, `KET_OIDC_TOKEN`, `KET_DAEMON_TOKEN`, and `KET_WEBHOOK_SECRET` are replaced with `<REDACTED:secret>`.

## 4. Plan-Bound Authorization for Destructive Operations

Destructive commands never treat non-interactive mode as implicit consent:

1. **Impact preview (`--dry-run`):** Computes the exact scope of the operation and emits a deterministic cryptographic plan identifier (`plan:<24-hex>` SHA-256 digest) bound to live workspace state (log tip/digest, frontier, target, affected patches/files/scopes/hashes).
2. **Explicit authorization (`--plan <planId>`):** Re-computes the live plan digest immediately before execution.
   - Missing authorization on irreversible operations (`ket excise`, `ket goal abort`, `ket gc --shred-scope`, `ket server gc --shred-scope`) fails with `E_CONFIRMATION_REQUIRED` (exit code `2`) and prints the preview + exact `--plan <planId>` command.
   - A mismatched or outdated `--plan <planId>` fails with `E_STALE_PLAN` (exit code `5`, HTTP `409` on `ket-server`) without mutating any state.
3. **Additional plan-supported commands:** `ket revert`, `ket gc` (all sweeps), `ket lens close` (bound to exact dirty file hashes, frontier, and revocation target), `ket track delete`, `ket actor revoke`, `ket server gc`, `ket server actor revoke`, `ket server token revoke`, `ket server release-root revoke`, `ket server ca revoke`, `ket server org policy`, `ket server org retention`, `ket server repo policy`, and `ket server repo retention` all support `--dry-run` + `--plan <planId>` with atomic stale-plan rejection.
4. **Selective and change-set revert (`ket revert`):**
   - **Target selection:** Accepts one or more patch IDs (`ket revert <patch>...`) or one whole change set (`ket revert --change-set <cs1_...>` or positional `ket revert <cs1_...>`). Scope is never silently widened.
   - **Frontier-pinned preview (`--dry-run`) and plan pinning (`--plan <previewId>`):** `--dry-run` previews affected nodes, siblings, downstream dependencies, unsafe overlaps, persistent invariants, verification scope, and authorization without mutating state, emitting a frontier- and log-tip-pinned `previewId` (`rev_...`). Passing `--plan <previewId>` rejects stale frontiers or changed scope before publication.
   - **Execution options:** `-m`/`--message <text>` sets a custom inverse intent, `--track <name>` overrides the destination track, `--key-file <path>` / `--cert-file <path>` select the reverting actor's ML-DSA-87 signing credentials, and `--cosign-key-file <path>` / `--cosign-cert-file <path>` attach an independent ML-DSA-87 co-signature when required by track or actor policy.

## 5. Compatibility Rules

- **Additive JSON evolution:** Existing JSON keys on `ket status --json`, `ket check --json`, `ket land --json`, `ket diff --json`, `ket log --json`, `ket revert --json`, `ket gc --json`, `ket lens * --json`, `ket secret * --json`, and `ket push`/`ket pull` are preserved. Negative typed domain reports (`check --json`, `land --json`, `lens check-edit --json --fail-on-conflict`) keep their existing `stdout` JSON schema and add `errorCode`, `exitCategory`, `exitCode`, and `nextSteps` additively.
- **Stable exit codes and error codes:** Existing exit codes (`0..=10`) and `E_*` codes are never reassigned; future error codes will only be added within existing exit categories or new unused codes.
- **Coordinated surfaces:** `ket check` / `ket land` parity (#401), standalone CI & ephemeral runner contract ([`ci-standalone-cli-contract.md`](ci-standalone-cli-contract.md), #427), and optional per-user service routing (#410, #411) inherit these exact exit codes, error identifiers, stdout/stderr separation, and JSON schemas.
