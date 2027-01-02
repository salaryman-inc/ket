# <img src="site/ket.svg" width="36" height="36" align="absmiddle" alt=""> ket

**Version control for coding agents working on the same code at the same time.**

ket tracks functions, types, and the code that uses them. One agent can rename a function while another fixes a bug inside it. ket can combine both edits, update callers, and run checks on the result.

When two edits disagree, ket keeps both versions side by side for review. Unrelated changes can still go through.

**Why "ket"?** In quantum physics, a *ket* (`|ψ⟩`) describes a state that can hold multiple possibilities at once until you measure it. In the same way, ket lets competing edits coexist safely until tests and review collapse them into one verified version.

> **Active prototype.** We’re using ket on its own codebase with multi-OS CI (Linux, macOS, Windows), lossless span-indexed AST projection (#39), content-addressed verification caching (#98), OS-level witness sandboxing (#40), capability-based delegation with separation of duties (#102), and automated cross-platform release packaging (#57). Start with the [5-minute Quickstart](docs/quickstart-existing-repo.md) or the included examples.

## Five agents, one payments module

Imagine five agents starting from the same version of a checkout app.

- One renames `processPayment` to `authorizePayment`. Another adds a $10,000 limit inside that function.
- A third moves `calculateFee` into the pricing module. A fourth adds `estimateTotal`, which calls it.
- The fifth adds `refundPayment` at the end of the same file.

With Git, two additions at the same spot can cause a merge conflict. Even a clean merge can leave the new fee calculation calling a function that moved.

In [ket-core](crates/ket-core/src/algebra.rs), ket combines all five edits in one pass. Checkout calls `authorizePayment` with the new limit in place, and the payments module imports `calculateFee` from its new home.

## Why Git hurts with coding agents — and how ket solves it

| Git pain point with coding agents | How ket handles it |
| --- | --- |
| **False conflicts on lines and imports** — Two agents adding functions or imports to the same file collide even when their work is unrelated. | **Function-level tracking.** Code is stored by stable function/type ID rather than line numbers, and imports are generated automatically from references. |
| **Silent broken merges** — Agent A changes a function's contract while Agent B writes a new caller against the old version; Git merges both files cleanly and breaks the build. | **Assumption tracking.** Every edit records the signatures and behavior it relied on, flagging contract breaks automatically before bad code lands. |
| **Conflicts stall the queue** — `<<<<<<<` markers halt rebases and force a serial merge queue while dozens of agents wait. | **Side-by-side conflicts.** True same-function collisions stay isolated for review while all unrelated edits keep landing; merged fixes are verified against both sides' tests. |
| **Silent logic regressions** — An edit compiles and passes a weak test, but subtly breaks edge-case behavior. | **Project tests and behavioral probes.** Opt into a red-to-green gate and run configured suites and behavioral probes in isolated workspaces before publication. Any failure, timeout, cancellation, or missing runner blocks landing while preserving local edits. |
| **Stale branches and merge queues** — Open PRs drift out of date every time `main` moves, and testing two PRs together requires a throwaway integration branch. | **Live auto-rebasing proposals.** Proposals (`proposal:<slug>`) request integration into a destination Track, re-evaluate automatically whenever that Track advances, can be combined to test features together, and integrate cleanly once authorized. |
| **Coarse agent permissions and messy reverts** — Git guards whole repos/branches and spoofs author names easily; reverting one compromised agent causes conflict cascades. | **Scoped agent keys + surgical removal.** Every change is signed client-side, checked against module/effect permissions, and a bad actor's changes (and anything tainted by them) can be excised cleanly without disturbing unrelated work. |

## Install & Quick Start

### Prebuilt binaries (SHA-512 verified)

**Linux & macOS:**

```sh
curl --proto '=https' --tlsv1.2 -fsSL \
  https://raw.githubusercontent.com/salaryman-inc/ket/main/packaging/install.sh | sh
```

**Windows (PowerShell 5.1+):**

```powershell
irm https://raw.githubusercontent.com/salaryman-inc/ket/main/packaging/install.ps1 | iex
```

**`cargo-binstall`:**

```sh
cargo binstall --git https://github.com/salaryman-inc/ket ket-cli
```

**Homebrew:** Use the formula template at [packaging/homebrew/ket.rb](packaging/homebrew/ket.rb) (supports macOS `arm64`/`x86_64` and Linux `arm64`/`x86_64`).

### Build from source (Rust 1.101+)

Requires **Rust 1.101+** (`rust-version = "1.101"`). Build the [standalone language workers](docs/language-plugins.md) before running the workspace tests. The release commands below pin the companion binaries for existing workspaces.

```sh
cargo build --locked -p ket-lang-ts -p ket-lang-rust -p ket-lang-python -p ket-lang-svelte -p ket-lang-blood -p ket-lang-hcl -p ket-lang-container -p ket-lang-kubernetes
cargo test --workspace --locked
cargo build --release --locked -p ket-lang-ts -p ket-lang-rust -p ket-lang-python -p ket-lang-svelte -p ket-lang-blood -p ket-lang-hcl -p ket-lang-container -p ket-lang-kubernetes
KET_BUNDLED_LANGUAGE_DIGESTS="$(python3 packaging/language-digests.py target/release)" \
  cargo build --release --locked -p ket-cli
```

### Onboarding guides

- [Quickstart on an Existing Git Repo](docs/quickstart-existing-repo.md) — adopt `ket` on an existing repo in under 5 minutes
- [Connecting Coding Agents](docs/connecting-coding-agents.md) — configure Claude Code, Cursor, and Codex via MCP (`ket daemon start` + `ket agent-proxy`) and attenuated capability delegation
- [Security & Capability Policy Playbook](docs/security-capability-policy-guide.md) — `.ket/config.json`, separation of duties (`approver != author`), OS witness sandboxing, excision, and release verification

### Explore a repository (TypeScript, Rust, Svelte, Python, or Blood)

```sh
./target/release/ket ingest /path/to/your/repo
./target/release/ket daemon start /path/to/your/repo --port 4173
```

`ket ingest` automatically detects the languages in the directory (TypeScript/TSX via `oxc_parser`, Rust, Svelte SFC, Python, Blood, plus cross-language Tauri `#[tauri::command]` ↔ `invoke()` edges) and lazily loads only the adapters needed.

The example pins port 4173. By default, `ket daemon start` detaches and chooses an available loopback port. Use `--foreground` to stay in the terminal and stop with Ctrl+C. Use `--store <root>` for a separate store.

### Join an existing Ket repository

Ask the repository administrator for its URL, OIDC issuer and public device client ID. The provider must support device authorization through OpenID Connect discovery. Its audience must match the provider configured on `ket-server`. The CA must allow lens landing and remote sync for the repository.

```sh
ket login https://ket.example.com --repo acme/app \
  --issuer https://id.example.com --client-id ket-cli
ket whoami
ket clone https://ket.example.com/v1/repos/acme/app
cd app
ket status
# Edit a file
ket diff
ket land
ket sync
```

Visit the verification URI printed by Ket and enter the user code. The CA requires a repository scope. You can also pass the full repository URL to `login` or set `KET_REPO=acme/app`. Use `KET_OIDC_ISSUER` and `KET_OIDC_CLIENT_ID` for repeat device logins. For CI, pass `--token-file /run/secrets/oidc.jwt` or set `KET_OIDC_TOKEN` to a fresh ID token. File and environment sources take precedence over device login. The default certificate lifetime is 900 seconds. Set `--ttl-secs` to fit your organization’s policy.

Ket pins the server CA and verifies the certificate, key binding, repository scope and signed revocation list. One repository session per server origin lives under `~/.ket/identities/` (or absolute `KET_HOME`). The per-host directory includes an origin digest to separate schemes and ports. Only the public signing key goes to the CA. The ML-DSA-87 key, bound ML-KEM-1024 key and session files use mode 0600 or a current-user ACL. The workspace signer also lives in the external managed key store. Ket keeps a provider refresh token when available, or a reference to the workload token source. It never saves the ID token. Keep token files outside the workspace.

`ket whoami [SERVER]` prints the actor, server, scope and Unix expiry time. Sync, push, pull, daemon reconnects and the local `ket agent-proxy` use matching login credentials. The proxy signs as your login actor. Use explicit delegated `--key` and `--cert` for a less privileged agent. Renewals need a provider refresh token or a fresh workload token. Run login again if your provider does not return refresh tokens. `ket logout https://ket.example.com` removes the cached session and retains the identity and CA pin. Stop running proxies and the daemon to end existing connections. Logout does not revoke issued certificates.

For a shared filesystem remote, supply independently verified public keys for unfamiliar signers. Repeat `--trusted-key` or `--trusted-ca` as needed, including for hosted histories with authors outside the login CA. A filesystem clone can recognize matching local signing keys automatically.

```sh
ket clone /srv/ket/app my-app --actor alex --trusted-key /secure/alice-public.json
```

Clone verifies the signed inventory and history, records `origin`, and projects the default landing track into a new or empty directory. If it reports a required plugin, install the reviewed plugin locally and retry with `--plugin-pin FILE` for each pin. Each JSON file contains `id`, `extensions`, a local `entryPath` and `expectedSha512`. Only IDs and digests travel in the signed inventory. The remote cannot choose an executable path.

### Manage the workspace daemon and origin

Ordinary commands (`ket land`, `ket sync`, `ket lens spawn`, `ket watch`) run standalone in-process by default without starting a background daemon, and release resources on completion. When a daemon is already running for the store, CLI commands automatically respect it and fail safely during startup or shutdown transitions. Start a local daemon explicitly when you want shared HTTP/MCP access, origin `/events` advisories, or the Web Review UI (`ket agent-proxy` without `--daemon` and `ket daemon ui` also start one on demand). From the workspace or a bound lens, use these commands.

```sh
ket daemon status
ket daemon ui
ket daemon logs
ket daemon stop
ket daemon start --profile agent --idle-timeout-secs 900
```

`ui` starts the daemon if needed and prints a private URL with the bearer token in its fragment. Keep the link out of logs and chat. `logs` prints the latest background session from `.ket/daemon.log`. Background daemons exit after 20 idle minutes. Active requests and SSE streams, including MCP streams, keep them alive. Set `KET_DAEMON_IDLE_TIMEOUT_SECS` for managed starts. Use `--idle-timeout-secs 0` or `--foreground` to disable idle shutdown.

```sh
ket remote add origin https://ket.example.com/v1/repos/acme/app
ket remote add backup ../shared-store
ket remote list
ket sync
ket sync --remote backup
ket sync --local
ket remote set-url origin https://ket.example.com/v1/repos/acme/renamed
ket remote remove backup
```

Remote URLs live in the authenticated `.ket/config.json` under `remotes.origin.url` or the chosen name. Filesystem paths become absolute. Use HTTPS or loopback HTTP and keep credentials out of URLs. To override the login, supply `KET_REMOTE_TOKEN` or `KET_REMOTE_CERT` and `KET_REMOTE_KEY` (optionally `KET_REMOTE_CERT_CHAIN`) through the environment. Restart the daemon after changing origin or its credentials.

With a hosted origin, the daemon subscribes to the repository’s `/events` stream at startup. Use `ket daemon start --offline` to skip the subscription. The daemon publishes `upstream.frontier` notifications on local `/events` and exposes the latest notice in `/api/snapshot`. Notifications leave files and lens bases untouched. Run `ket sync` to pull, reconcile and push to origin, preserving local edits. With no origin, bare `ket sync` updates only the local lens. `ket sync --local` and explicit source/lens paths retain that local behavior. An explicit remote URL or `--remote` overrides origin.

### Connect to the HTTP daemon

The daemon records `schemaVersion` (currently `1`), `addr`, `pid`, and a random per-session `token` in the store's `.ket/daemon.json`. Keep this directory private. The descriptor is restricted to the owner on Unix and the current user on Windows. Set `KET_DAEMON_TOKEN` before startup to supply your own high-entropy bearer token. Use a different token for each workspace. Keep the service on loopback and use an authenticated TLS reverse proxy or secure tunnel for remote access. Browser requests with an Origin header must match the daemon's exact loopback origin.

From another terminal, connect with `curl` and `jq` while the daemon is running.

```sh
descriptor=/path/to/your/repo/.ket/daemon.json
addr=$(jq -r .addr "$descriptor")
auth="Authorization: Bearer $(jq -r .token "$descriptor")"
curl -fsS -H "$auth" "$addr/api/snapshot"
curl -fsS -H "$auth" -H 'Content-Type: application/json' "$addr/rpc" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ket_status"}}'
curl -fsSN -H "$auth" "$addr/events"
```

The dashboard (`GET /`), snapshot, UI API (`/api/ui/*`), RPC, lens and event endpoints require the bearer token. `GET /` serves the self-contained, zero-CDN **Interactive Local Web Review UI** with live SSE updates (`/events`), Track and `proposal:<slug>` views (gate status, approval state, and conflict feedback), side-by-side **Superposition Collapse** (with live non-mutating `ket_check`), a **Causal DAG & Audit Log** explorer (per-entry ML-DSA-87 verification badges, `ket_story` timelines, and causal taint preview), and a **Cryptographic Approval & Co-Sign** console for any independent authorized principal (human or permissioned agent). Every state-mutating UI action uses the prepare-sign-submit API (`/api/ui/prepare-resolve`, `/api/ui/prepare-approve`, `/api/ui/submit-signed`) and fails closed without an explicit client-side ML-DSA-87 signature — generate one locally with `ket sign --payload-b64 <payload>` without ever giving private keys to the daemon. During verification, `ket_read`, `ket_status`, `ket_explore`, `ket_tracks` and the dashboard use the last committed snapshot. The event stream starts with `stream.connected` and publishes versioned `KetEvent` envelopes (`frontier.advanced`, `superposition.*`, `finality.*`, `proposal.created`, `proposal.refreshed`, `proposal.approved`, `proposal.integrated`, `proposal.deleted`, `security.excision`, `crl.*`) with `Last-Event-ID` / `?since=<seq>` cursor replay. Fetch a fresh snapshot on reconnect or a `stream.reset` event.

`ket land` signs each lens patch locally and submits it to the running daemon for verification and commit. `ket sync` asks the daemon for the current store revision and checks it under the workspace lock before projecting files locally. Use the same store root for both commands. A stale or unauthenticated submission fails without retrying the write. Inspect `ket log` after a lost response. Without a live daemon, both commands work directly on disk. The lifetime lock on `.ket/daemon.lock` lets the CLI ignore a descriptor left by a crashed process. The daemon also checks for external commits every half second.

Use `--webhook-url` (and optional `--webhook-secret` or `KET_WEBHOOK_SECRET`) to emit outbound HTTPS/HTTP proposal lifecycle notifications (`proposal.created`, `proposal.refreshed`, `proposal.approved`, `proposal.integrated`) signed with HMAC-SHA256 in `X-Ket-Signature: sha256=<hex>` so KetHub, Vercel, Cloudflare, or CI can trigger external builds and track deployment URLs outside Ket core.

### Check a project

`ket check` is the sole dry-run command (`ket land` has no dry-run alias). Inside an initialized lens, `ket check [dir]` plans only changed paths, runs the exact same authority/policy preflight, conflict solver, and required verifiers on the reconciled candidate that `ket land` would submit at the same Frontier under the same actor and options (`--actor`, `--cert-file`, `--key-file`, `--goal`, `--session`, `--meta`), without signing or mutating history, Frontier, lens metadata, or working files.

- Pass `--local` (or the legacy compatibility alias `--no-against-frontier`) to verify local working files without Frontier reconciliation.
- `--against-frontier` remains supported as a compatibility flag and is the default inside an initialized lens.
- Pass `--fresh` to `ket check` or `ket land` (or `fresh: true` in MCP `ket_check` / `ket_land`) to bypass cached verification results and rerun all required checks from scratch.
- Outside an initialized Ket workspace, `ket check <project-dir>` verifies a fresh projection of the directory from a trusted checkout after installing its dependencies. The engine uses the same verifiers for CLI `ket check`/`ket land` and MCP `ket_check`/`ket_land`. Project build scripts and toolchains can execute code with your permissions.

- TypeScript and Svelte scripts use the project's `tsconfig.json` and linked `node_modules`. ket prefers the installed TypeScript compiler. Set `KET_TSC_CMD` to override it.
- Rust projects run `cargo check --workspace` with `--locked` when a lockfile exists. Standalone Rust fixtures still use `rustc`.
- Python checks use the project's `.venv` for compilation, top-level package discovery and witnesses. Use `KET_PYTHON_CMD` for an interpreter managed elsewhere.

Nested `.gitignore` and `.ketignore` files use Git-style patterns. Within each directory ket reads `.ketignore` last. It always skips `.git`, `.ket`, `.ket-lens`, `node_modules`, `target`, `.venv`, common generated directories and symlinks. Other files, including lockfiles and images, pass through as assets. Ket stores binary assets as content-addressed `BlobRef` pointers. [Derived resources](docs/derived-resources.md) let you pin an exporter and block stale generated files during check and land.

### Check or upgrade a workspace

Run these commands from any subdirectory, or pass the directory containing `.ket/` as an argument.

```sh
ket doctor
ket fsck
ket fsck --repair
ket migrate
```

`ket fsck` checks the complete store before any repair. It exits with an error on corrupt objects, invalid signatures, or inconsistent history. Use `--repair` only for damaged or missing checkpoint packs. See [Storage and recovery](STORAGE.md) for signed tip verification, migration backups and recovery limits.

### Local workspace & IDE workflow

Run `ket init` once at the project root. It captures the initial graph and file hashes without overwriting your sources. Keep `.ket/` (including your private key) and `.ket-lens/` out of Git. The following commands work from any subdirectory.

```sh
ket status
ket diff                    # semantic changes and a unified diff
ket diff checkout.ts        # filter by file or symbol
ket diff F1..F3             # compare committed graphs
ket diff prod..dev --stat
ket diff F1..proposal:checkout --json
ket land -m "Fix checkout tax rounding"
ket log
ket show F1                 # or a patch ID printed by land
ket sync
```

See [semantic range diffs](docs/range-diffs.md) for exact refs, authenticated HTTP queries, filters, and text limits.

Run [`ket scan PATH` or `ket scan PATH --rev HEAD`](docs/offline-scan.md) to inspect a local directory or Git revision offline before enrolling it. See [Terraform and OpenTofu evidence](docs/hcl.md) for the trusted HCL worker and an AWS example. See [container and Kubernetes evidence](docs/deployment-evidence.md) for an offline build-to-Ingress trace.

Use [dependency inventory v1](docs/dependency-inventory.md) for paged, permission-aware snapshots and deltas without source bodies.

Use [atomic Goals](docs/goals.md) to bind a lens, submit a complete feature, inspect its inclusion on each Track or discard an experiment. A tagged patch belongs to an open Goal until you explicitly complete it.

Use signed correlation tags to follow a task across tools.

```sh
ket land --goal checkout --session run-17 --meta ticket=SHOP-42 --meta job=build-6
ket log --json
ket show F1 --json
```

The same flags work with `ket resolve` and `ket lens spawn`. Spawning a lens stores defaults in `.ket-lens/manifest.json` under `goalId`, `sessionId` and `metadata`. Explicit flags override the corresponding defaults for one operation. Each `--meta` overrides just its key. The merged map accepts up to 16 distinct keys of 1–64 visible ASCII characters without spaces. Values can contain up to 256 Unicode characters without control characters. The CLI splits at the first `=` and rejects repeated keys.

**Keep secrets out of these fields.** They are public audit data. Ket includes nonempty metadata in the patch digest, signature and audit chain. Older patches omit it and retain their original signed bytes. The session belongs to the patch principal. JSON history returns an `entries` array with `goalId`, `sessionId` and `metadata` on each entry. SLSA audit summaries and patch events carry these fields when present. A batched Frontier event reports the latest patch's tags. Solve and push spans carry goal and session identifiers.

MCP `ket_land` and `ket_resolve` accept the same fields, for example `{"goalId":"checkout","sessionId":"run-17","metadata":{"ticket":"SHOP-42"}}` alongside the edit or resolution. Supply identical fields for preparation and submission. In the full profile, `ket_story` requires `goalId` and can filter the narrative by session and any subset of the tags.

When agents disagree, `ket status` lists the pending patches and conflicts. Run `ket diff <symbol>` to compare variants, then `ket resolve <symbol>` to choose one interactively. You can also use `--take 2`, `--file path/to/definition` or `--editor` (set `VISUAL` or `EDITOR` to an executable). Use the node ID or `module::symbol` to disambiguate names. Ket signs the resolution locally with the active enrolled signing key.

`ket checkout F0` inspects the initial snapshot. Add `--out ../old-snapshot` to export into a **new** directory. `ket revert <patch-id>` lands a signed inverse and refuses overlapping edits or a failed verification. Use `ket excise <actor>` only for a compromised actor. This also removes causally tainted work. After a resolution, revert or excision, run `ket sync` to bring the frontier into your working files.

Use `ket track` or `ket track list` to inspect declared Track frontiers, `integrateFrom` source rules, approval gates, and active proposals (or `ket init --tracks main` / `--tracks dev,qa,prod` to choose a topology at initialization). Submitting a Proposal requests integration into its destination Track, and independent approval authorizes that revision against the Track's gates:

```sh
ket track list
ket integrate dev staging
ket proposal create checkout p_1_operator-local --base prod
ket proposal list                    # shows clean/conflict gate status and approvals
# An independent authorized reviewer (human or permissioned agent) authorizes integration:
ket proposal approve checkout --key-file /path/to/reviewer-key.json
# Today, explicitly invoke integration (automatic integration once the final gate passes is tracked in #230/#231):
ket integrate proposal:checkout prod
```

To contribute from a read-only clone, see [External Proposals on ket-server](docs/hosted-proposals.md). To exchange changes between independently governed stores without a server, see [Signed offline Proposals](docs/tracks-proposals-and-workflows.md#signed-offline-proposals).

See [Tracks, Proposals & Workflows](docs/tracks-proposals-and-workflows.md) for single-Track, staged, and branching Track DAG topologies, selective backports, automatic Proposal integration, and upgrading from pre-Track `environments`/`promote` configs.

For a separate IDE directory, the explicit lens workflow remains available.

```sh
ket init ./src
ket open ./src ./my-workspace
# edit files normally in your IDE
ket land ./my-workspace --src ./src -m "Fix checkout tax rounding"
ket sync ./src ./my-workspace
ket watch ./src ./my-workspace --sync
```

Each successful land refreshes the lens baseline. Config files, stylesheets, and binary assets travel with your code. When you move a function between modules, ket keeps its identity and caller edges if it finds a unique match by name and body or signature.

Sync updates clean symbols in a locally edited file and leaves overlapping edits on disk. It removes files deleted upstream only when their local copies are clean. A partially merged file counts as both updated and preserved.

`ket watch` reports local saves and incoming Frontiers once per second. Add `--sync` to apply incoming changes automatically, `--interval-ms 2000` to change the polling interval, or `--once` for a single check. Watching never lands your edits.

### Format projected files

Formatting is off by default. To enable it, add a `formatters` object to the existing `.ket/config.json` and keep the other settings. Install the tools locally and review their commands, plugins and project configuration before setting `KET_TRUST_PROJECT_RUNNERS=1` for Ket.

```json
{
  "formatters": {
    "commands": {
      "ts": ["npx", "biome", "format", "--write"],
      "rs": ["rustfmt", "--edition", "2021"],
      "py": ["ruff", "format"],
      "svelte": ["npx", "prettier", "--write"]
    },
    "timeoutSeconds": 30
  }
}
```

Ket appends one relative file path to the argument array. The command must edit that file in place. Each invocation gets a disposable directory with the projected file, common ancestor configuration files for the tools above and, for TypeScript and Svelte, read-only access to validated project `node_modules` when available. Commands run with a scrubbed environment and no network access. The timeout defaults to 30 seconds per file and accepts 1–300 seconds. Missing trust, an unavailable OS sandbox, a timeout or a command failure stops projection. The unsafe witness override does not apply. A refresh failure after landing does not undo an accepted patch.

`ket open`, `ket sync`, post-land refresh, `ket git-export` and `ket git-sync` format new or changed code projections. Changing the command alone leaves unchanged files alone. The lens manifest tracks the formatted file and declaration hashes. Git checks the formatted output for leaks before committing. Formatting never runs during graph hashing, patch verification or replay. Only use tools you trust to preserve program behavior.

### Project tests and behavioral probes

Ket discovers TypeScript and JavaScript `*.test` / `*.spec` files (including TSX), Python `test_*.py` / `*_test.py`, and Rust `#[test]` functions, including inline test modules. Small-workspace `ket_explore` and `ket_status` (`<= 256` nodes) inline `testWitnesses` with their target node IDs, while large-workspace (`> 256` nodes) and `summaryOnly` `ket_status` calls return bounded summary counts (`testWitnessCount`, `witnessCount`, `nodeCount`, `moduleCount`, `assetCount`) and bounded recent-10 history slices, with deterministic `limit`/`cursor` node and `section` pagination (`testWitnesses`, `registeredWitnesses`, `finality`, `counterexamples`, `secretAudit`, `secretLifecycle`, etc.) and default 100-node paging on large-workspace `ket_explore` without enumerating all node metadata. Standalone test files are stored as assets to preserve fixture code and registration calls. Selection follows imported symbols, calls and their reverse dependencies on both sides of an edit. Unresolved names may select several matching symbols. Dynamic imports and generated tests can require a full-suite probe.

Project commands are disabled by default. After `ket init`, add a `tests` object to `.ket/config.json`, keeping the existing keys and policies. Include only the runners your project uses.

```json
{
  "tests": {
    "runners": {
      "vitest": ["node", "node_modules/vitest/vitest.mjs", "run"],
      "pytest": ["python", "-m", "pytest", "-q"],
      "cargo": ["cargo", "test", "--offline"]
    },
    "redToGreen": true,
    "probes": [["python", "-m", "pytest", "integration"]],
    "timeoutSeconds": 120
  }
}
```

For Jest use `"jest": ["node", "node_modules/jest/bin/jest.js", "--runInBand", "--runTestsByPath"]` in place of Vitest. Ket appends one selected file path or Cargo test filter to each runner invocation. Use Cargo's normal test output so Ket can confirm a test ran. Probe commands receive no extra arguments. The timeout defaults to 60 seconds per invocation and is bounded to 1 to 3600 seconds.

**Only trust reviewed projects, commands and contributors.** Set `KET_TRUST_PROJECT_RUNNERS=1` in the process running `ket check .`, `ket land`, `ket serve` or `ket daemon start`. Configured commands require this separate opt-in. Both inline witnesses and project runners execute inside Ket's OS-level sandbox (`bwrap`/`unshare` + `prlimit` on Linux, Seatbelt `sandbox-exec` + `ulimit` on macOS, Win32 AppContainer + Job Objects on Windows) with a scrubbed environment, memory/process/CPU caps, wall-clock timeout, filesystem containment to the scratch verification directory, and outbound network denied by default unless `EffectNet` is explicitly authorized by capability policy or an independent co-signer. If host OS sandbox primitives are unavailable (for example, inside a container without unprivileged user namespaces), Ket fails closed unless you explicitly opt in via `--unsafe-unsandboxed-witnesses` or `KET_UNSAFE_UNSANDBOXED_WITNESSES=1`. Run `ket doctor` to inspect live sandbox primitive availability. Install dependencies first and use an absolute interpreter path if the required Python environment is outside `PATH`.

- `ket check .` in an initialized workspace compares local files with the stored frontier. `ket_check` and signed landings check the candidate. Ket runs only affected suites. With runners enabled, `ket land` groups file edits into one signed candidate so a new test can accompany its fix.
- `redToGreen` requires each new inline witness and each new or changed test case to fail against the base and pass on the candidate. Ket transplants the changed test file onto the base and collects per-case machine-readable reports from Vitest (`--reporter=json --outputFile`), Jest (`--json --outputFile`), and pytest (`--junitxml`), using stable case IDs while retaining file-level selection when `redToGreen` is disabled. Setup errors, skipped cases, collection failures, missing reports, missing commands and timeouts fail verification.
- With probes configured, Ket runs all required checks and configured behavioral probes in isolated workspaces (outside `.ket/lock`, permitting parallel execution) **before** advancing the authoritative Frontier, then revalidates the exact candidate and authority under `.ket/lock` and settles immediately (`finality.state: "settled"`). Any probe failure, timeout, cancellation, untrusted runner, or missing executable blocks publication, reports the reason (including any parsed counterexample), preserves local edits, and never makes unverified changes visible to other readers. Legacy `tentative` records from older Ket versions are resolved safely on upgrade; post-compromise security excision (`ket_excise_actor`) and independent asynchronous hosted proposal gates remain intact.
- Inspect `finality`, `counterexamples`, or `finality.*` SSE events in `ket_status` / `ket status`. Captured counterexamples from blocked local landings can be pinned directly as deterministic Layer-1 regression witnesses via `ket witness pin-counterexample`.

### Local dependency updates

Ket assumes the host environment matches the workspace's initial Frontier. It fingerprints tracked manifest paths and contents with SHA-384, separately for each ecosystem. Unchanged inputs and previously installed fingerprints run **zero installer commands**. A new fingerprint stops verification with `deps_changed` by default. Related clean Lens edits land together so a manifest and its lockfile reach the installer in one candidate.

Run `ket deps status` to compare the working copy (`working`) with the current Frontier (`frontier`). The JSON includes `status`, `missing`, `frontierSynced` and `lastSynced`. Ket does not audit the initial host packages. To set up a fresh machine or rebuild a cache, configure the applicable commands in `.ket/config.json`.

```json
{
  "deps": {
    "commands": {
      "npm": ["npm", "ci", "--ignore-scripts"],
      "cargo": ["cargo", "fetch", "--locked"],
      "python": ["uv", "sync", "--frozen", "--no-install-project"]
    },
    "autoUpdateOnCheck": false,
    "timeoutSeconds": 180
  }
}
```

- `npm` covers `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock` and `bun.lockb`. Use your package manager's argv under this key.
- `cargo` covers `Cargo.toml` and `Cargo.lock`. The installer sees empty Rust target files for Cargo discovery. A standalone package receives a staged workspace boundary to prevent ancestor lookup.
- `python` covers `pyproject.toml`, `uv.lock`, `poetry.lock` and `requirements*.txt`.

Review the command and all candidate manifests before enabling `KET_TRUST_PROJECT_RUNNERS=1` in the CLI or daemon process. The actor needs `allowNewNetworkEffect` under the effective capability policy, including any certificate restrictions. Run `ket deps sync` for pending working-copy changes or `ket deps sync --frontier` for the committed version. Sync installs missing ecosystems, or refreshes configured ones if everything already matches. Set `autoUpdateOnCheck` to true to let authorized checks and landings perform missing installs.

Each command runs once at a private staging root with the ecosystem's manifests and lockfiles at their tracked paths. Nested workspaces need a root command that handles their layout. Package scripts that require application sources or private host credentials may fail. Only the installer sandbox receives network access. It fails closed without OS isolation and has a 1–3600 second timeout (default 180). Successful installs under `.ket/deps/` provide `node_modules`, a private Cargo home or `.venv` to offline verification. Ket atomically publishes `.ket/deps-state.json` after success and retains older environments for concurrent checks. Host dependency directories stay untouched.

Daemon `ket_check` requests that start an installer need proof of the actor's identity. Use `ket_daemon::sign_rpc_action` with action `ket_check_deps`, the workspace ID, current Frontier, actor key, original check arguments including `actorId`, a fresh nonce and Unix timestamp in seconds. Add the resulting `depsSignature`, `nonce` and `timestamp` to those arguments. Signed landings use their existing patch authorization.

### Workspace durability

CLI and daemon operations share an advisory lock at `.ket/lock`. The lock is held through verification and publication and released between requests. A busy workspace reports a timeout after 30 seconds. Retry the command after the current writer finishes. Leave the lock file in place, even after a crash. The operating system releases the lock when a process exits.

Ket syncs sibling temporary files before replacing state and syncs parent directories on Unix. On startup it finishes any committed `.ket/transaction.json` publication, checks the audit hash chain, and replays entries after the last matching checkpoint. It repairs an incomplete final JSON record in the audit or metrics log. Malformed complete records and broken chains stop startup. Preserve the store for inspection if an integrity check fails.

## Working with ket

- **Run a swarm.** The [pure MCP example](examples/pure-agent-swarm/) runs parallel agents, resolves a collision and verifies automatic Proposal integration with `examples/pure-agent-swarm/run --mock`.
- **Connect an agent.** Use `ket agent-proxy --profile agent --cert <cert> --key <key>` or `ket serve <src-dir> --profile agent` over foreground stdio with no background HTTP daemon, or connect to an explicitly started daemon at `/mcp` with Streamable HTTP. [The agent guide](AGENTS-MCP.md) covers foreground stdio sessions, recoverable drafts (`ket://drafts`), cancellation, resource subscriptions, local signing, and the Rust and TypeScript clients. The agent profile lists `ket_explore`, `ket_search`, `ket_read`, `ket_changes`, `ket_check`, `ket_land`, and `ket_resolve`.
- **Polyglot & Tauri-aware.** ket unifies TypeScript/TSX (Next.js App Router directives, `tsconfig.json` paths, opaque assets), Rust (`#[tauri::command]` + `rustc` witness runner), Svelte SFC (lossless markup & `<style>` CST), and Python into one semantic graph — catching cross-language Rust ↔ Svelte IPC breaks before `cargo tauri build`.
- **Review changes together.** Auto-rebasing Proposals (`proposal:<slug>`) request integration into a destination Track, refresh automatically when that Track advances, emit vendor-neutral lifecycle webhooks (`--webhook-url`) and versioned `KetEvent` SSE updates (`proposal.*`, including `proposal.integrated`), and integrate cleanly once approved and verified.
- **Manage access.** [Keys and certificates](ACCESS.md) covers user-scoped private keys, actor enrollment, short-lived agent certificates, revocation and policy gates.
- **[Create and recover signed releases](docs/signed-releases.md).** Freeze a Track with `ket release create winter-preview --track stable`, compare releases and check out a version offline.
- **Sign & verify releases offline.** `ket release keygen --pin`, `ket release status`, `ket release sign`, `ket release verify`, `ket release rotate`, and `ket release revoke` attest frozen Frontier snapshots using standards-compliant **RFC 8554 / NIST SP 800-208 LMS/HSS** keypairs with pinned `.ket/config.json` trust roots and atomic WAL-journaled leaf reservation. Keep the key and its reservation journal together outside the workspace.
- **Work with Git.** `ket git-export <src-dir> <git-dir>` exports any verified Frontier into a standard Git commit.
- **Reconcile Git or replicate Ket.** [Sync guide](SYNC.md) covers `git-import`, `git-sync`, and native `push` and `pull` with local filesystem stores or hosted HTTP(S) `ket-server` repositories (`ket push <src> https://host/v1/repos/<org>/<repo> --token ...` or `--cert <cert.json>`).
- **Host multi-tenant teams & fleets (`ket-server`).** Run `ket-server --data-dir ./ket-data --listen 127.0.0.1:4180` (or plug in an S3-compatible object store with `--s3-endpoint` / `--s3-bucket`) for isolated `<org>/<repo>` sync, OIDC/SSO short-lived `ML-DSA-87` CA + signed CRLs, org-wide `CapabilityPolicy` inheritance, multi-tenant MCP & SSE, Prometheus/OTLP observability (`GET /v1/metrics`), and SLSA v1.0 provenance (`ket provenance export` / `ket provenance verify`).

### Signing an edit or conflict resolution

`ket_land`, `ket_edit`, `ket_resolve` and `ket_resolve_superposition` require a registered actor or a valid short-lived certificate. The daemon checks node scope and network/database effects before submitting the patch. Public-key clients sign the complete patch so that history verification, sync and Git export can verify the same signature after restart.

1. Send `actorId`, `nodeId` (or `symbol`), `code`, and `prepareOnly: true`. Include `cert` when using a certificate. Escalated effects, protected witness edits, or approval-gated landings also accept `cosignerId` (and optional `cosignerCert`) for an independent authorized approver principal (human or permissioned agent).
2. Inspect the returned `unsignedPatch` and `authorization` envelope, including the author, base frontier, parents, operations and witnesses. Sign `unsignedPatch` locally with `ket_crypto::sign_patch`, and have the independent co-signer sign `authorization` with `ket_crypto::sign_landing_approval` when required. Preparation never queues a patch or reserves its ID.
3. Repeat the request with `prepareOnly: false`, `clientSignature`, and (when co-signed) `cosignature`. Legacy field names `humanCoSignerId` / `humanCoSignature` remain supported. If the patch changed, review and sign a fresh proposal.

> **Unified signed change sets (`ket-change-set-v1`, `#391`):** Default writes remain strictly gated on `ket-patch-v1:` until all `#387` rollout gates pass (see [`docs/change-sets/rollout-checklist.md`](docs/change-sets/rollout-checklist.md)). On repositories that have explicitly activated `ket-change-set-v1` via a signed `FormatActivationRecord`, both MCP (`ket_land` / `ket_edit` / `ket_resolve`) and filesystem lens (`ket land`, standalone and per-user service) prepare an `unsignedChangeSet` against the pinned Frontier and tracked reads, review and sign one `ML-DSA-87` `SignedChangeSet` locally, run all `#401`/`#403` verification checks atomically before publication, and return `changeSetId`, `memberPatchIds`, `goalId`, `status`, and `finality` (preserving atomic MCP batches, independent lens member patch IDs with zero false sibling dependencies, private intermediate saves/checks/recovery, and idempotent lost-response reconciliation). `ket check` remains the sole dry-run preview command with no dry-run alias on `ket land`.

Legacy signatures over just the actor, module and code are rejected. Withdraw any such queued patches with `ket_withdraw` and resubmit using the steps above. Pending changes and conflicts survive restarts. Withdrawing a queued patch removes it from affected proposals and clears their approvals.

## Repository map

| Path | What you’ll find |
| --- | --- |
| [docs/](docs/README.md) | Plain-English architecture & design docs for the current system plus the [North Star Vision](docs/VISION.md) |
| [crates/ket-core/](crates/ket-core/) | Semantic graph, Patch Algebra, Superpositions, Frontier Solver, Tracks/Proposals & 600-trace Lean 4 oracle verifier |
| [crates/ket-crypto/](crates/ket-crypto/) | `ML-DSA-87` (FIPS 204), `SHA-512` hash-chained log with tip attestations, capability gate, taint excision, short-lived cert TTL/CRL & persistent stateful **RFC 8554 / SP 800-208 LMS/HSS** release signing |
| [crates/ket-lang/](crates/ket-lang/) | Pluggable lazy `LanguageRegistry`, `oxc_parser` TS/TSX + Next.js, Rust (`rustc`), Svelte SFC, Python, Blood & Tauri IPC bridge |
| [crates/ket-daemon/](crates/ket-daemon/) | Shared HTTP/SSE/MCP daemon, offline Interactive Web Review UI (`GET /`, `/api/ui/*`), 5-verb agent profile, outbound proposal lifecycle webhooks, durable `.ket/` store, IDE workspace loop, Git bridge & local/HTTP(S) sync |
| [crates/ket-server/](crates/ket-server/) | Hosted multi-tenant Ket server (`ket-server`), pluggable local/S3 `ObjectStore` & JSON/SQL `MetadataStore`, OIDC/SSO `ML-DSA-87` CA + signed CRLs, org policy inheritance, OpenTelemetry/Prometheus metrics & SLSA v1.0 provenance |
| [crates/ket-cli/](crates/ket-cli/) | Single static `ket` CLI binary |
| [spec/KetSpec/](spec/KetSpec/) | Machine-checked Lean 4 formal specification (including per-patch finality proofs) & compiled oracle |

*(The earlier TypeScript prototype is preserved on the [`prototype-ts`](../../tree/prototype-ts) branch & tag.)*

## Under the hood

- **Zero-dependency native parsing:** TypeScript & TSX use `oxc_parser`; Rust, Svelte SFC, and Python adapters run in-process and only load when their file extensions are detected. [Installable plugins](docs/plugins.md) use signed publisher manifests, SHA-512 pins and sandboxed language workers.
- **Post-quantum cryptography:** Changes and certificates are signed with NIST FIPS 204 `ML-DSA-87`, audit logs are chained with `SHA-512` in `.ket/log.jsonl` (requiring registered signatures on every entry plus signed tip attestations), contracts are hashed with `SHA-384` (internal Merkle trie uses `SHA-256`), and releases are attested with standards-compliant persistent stateful **RFC 8554 / NIST SP 800-208 LMS/HSS** keypairs (default `L=2`, `H=10/H=10`, 1,048,576 leaves, pinned trust roots, and official KAT vectors).
- **Formal verification:** [spec/KetSpec/](spec/KetSpec/) includes Lean 4 proofs covering stale probe results, preservation of settled patches, Patch Algebra commutation (including `ResolveSuperposition`), causal DAG ancestry, namespace-uniqueness preservation, capability isolation, transitive taint-closure completeness, short-lived cert rejection, subgraph dependency security, and `ket-change-set-v1` invariants ([spec/KetSpec/ChangeSet.lean](spec/KetSpec/ChangeSet.lean): membership/serialization-order non-causality, atomic landing vs. explicit subset authorization, surgical excision envelope preservation, and monotonic format activation/downgrade rejection). `cargo test --workspace` differentially tests the Rust implementation directly against the compiled Lean 4 oracle across 600+ traces.

### Development checks

Run `cargo run --release -p ket-cli -- bench --out target/bench` for the agent and scale comparisons. The [benchmark guide](BENCHMARKS.md) covers Git, optional jj with Mergiraf, the million-node ladder, and how to interpret the JSON and Markdown reports.

Build the Lean 4 oracle first if you modify `spec/`:

```sh
cd spec && lake build
cd .. && cargo test --workspace
```

## Website

Open [site/index.html](site/index.html) locally to try the interactive guide. The static site has no build step. It bundles Inter under the [SIL Open Font License](site/Inter-LICENSE.txt).

To publish, select **GitHub Actions** under **Settings → Pages → Build and deployment**. The [Deploy website workflow](.github/workflows/pages.yml) publishes only `site/` when the site or workflow changes on `main`. Run it manually from the Actions tab if Pages was enabled after the push.

## License & Availability

**Source Available — No License Granted (All Rights Reserved).**

This repository is currently shared as source-available while in active prototyping and dogfooding. No open-source license is granted at this time; a formal license will be chosen before public release.
