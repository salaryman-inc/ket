# Per-User Service Installation & Lifecycle Guide (`ket service`)

Ket ships as a single versioned distribution archive (`ket-<tag>-<target>.tar.gz` / `.zip`, installed via `packaging/install.sh`, `packaging/install.ps1`, or Homebrew `packaging/homebrew/ket.rb`) containing:

- `ket` — the standalone and service-aware CLI executable.
- `ket-daemon` — the separate persistent per-user workspace service executable.
- Bundled offline infrastructure evidence workers (`ket-lang-hcl`, `ket-lang-container`, `ket-lang-kubernetes`), pinned by SHA-512 inside both `ket` and `ket-daemon`.

Source language workers (`ket-lang-ts`, `ket-lang-rust`, `ket-lang-python`, `ket-lang-svelte`, `ket-lang-blood`) remain separately published signed language plugin packages (staged as `language-candidates-<target>` in release builds and installed via `ket plugin source add` / `ket plugin install` into `$KET_HOME`; see [Standalone language workers](language-plugins.md)). Release builds embed the same `KET_BUNDLED_LANGUAGE_DIGESTS` SHA-512 pins into both `ket` and `ket-daemon`, and both executables share `$KET_HOME` so users never need a second service download, manual OS registration, or repository migration to switch modes.

## Default Installation (Standalone Mode)

Installing Ket (`packaging/install.sh`, `packaging/install.ps1`, Homebrew `packaging/homebrew/ket.rb`, or release archives) installs `ket`, `ket-daemon`, and bundled workers together, while leaving Ket strictly in **standalone mode**:

- No OS service, LaunchAgent, systemd user unit, or Windows Scheduled Task is registered.
- No loopback listener is created and no background process is left running.
- Ordinary CLI commands (`ket init`, `ket status`, `ket check`, `ket land`, `ket sync`, etc.) never install or launch the service.
- Session-scoped foreground MCP (`ket serve`) continues to work without any persistent daemon.
- Service installation alone **never** opts repositories into remote sync, and required landing verification remains **synchronous** in both standalone and service modes.

## Public CLI Contract

| Command | Behavior |
| --- | --- |
| `ket service install` | Register one unprivileged per-user OS service, enable automatic startup at sign-in, start `ket-daemon` now, switch user config `service.mode = "service"`, and verify authenticated local IPC readiness before reporting success. Explains what changed and points to `ket service status`. |
| `ket service install --disabled` | Register the native OS service artifact with startup disabled and **without** launching `ket-daemon` or changing `service.mode`. Keeps standalone execution active for provisioning. Refuses with `E_CONFLICT` if the service is already enabled or running (run `ket service disable` first). |
| `ket service enable` | Enable automatic sign-in startup on a registered (or partially registered) service, set `service.mode = "service"`, start `ket-daemon`, and verify authenticated readiness. |
| `ket service disable` | Fence and drain in-flight work, release ownership back to `Standalone`, disable automatic sign-in startup, and set `service.mode = "embedded"` while **keeping** the OS registration on disk. |
| `ket service start` | Start an already-enabled service without changing its startup policy (or run in-process with `--foreground`). Fails closed if unregistered or disabled. |
| `ket service stop` | Drain and temporarily stop `ket-daemon` **without** disabling automatic startup or transferring ownership to standalone CLI. Workspace commands fail closed until `ket service start` or `ket service disable`. |
| `ket service restart` | Verify `ket-daemon` protocol/storage compatibility, fence and drain in-flight mutations, stop, start a fresh ownership epoch, and verify authenticated readiness. Supports `--rollback` to restore a saved pre-upgrade snapshot if startup fails. |
| `ket service status` | Report registration health (`unregistered`, `registered`, `partial`), native platform, login startup state, running state, health (`healthy`, `draining`, `intentionally_stopped`, `crashed`, `incompatible_version`, `standalone`), client vs daemon versions, resource use, and actionable next steps. Works even when `ket-daemon` is stopped, crashed, or unavailable. |
| `ket service logs` | Display per-user service diagnostic logs (`<state_dir>/service.log`) with service secrets, bearer tokens, private keys, and sensitive environment values redacted. Supports `-n <N>` and `--json` / `--jsonl`. |
| `ket service workspaces` | List lazily registered managed workspaces and their residency (`resident` / `cold`) without warming cold stores. Alias: `ket service stores`. |
| `ket service sync <enroll\|disable\|status\|list\|trigger\|offline>` | Manage explicitly enrolled per-repository KetKeep background synchronization (`#416`). Opt-in per `(repository, remote)` pair only; automatic publishing and working-file updates default to off. |
| `ket service warmup <enable\|disable\|status\|list\|trigger\|notify\|pause\|resume>` | Manage opt-in speculative verification and workspace cache warming (`#414`). Opt-in per workspace only; lazy discovery never enables warmup, untrusted project runners are blocked fail-closed, drafts stay private, authoritative state is never mutated, and work yields to foreground activity and resource pressure. |
| `ket service uninstall` | Drain and stop, release ownership, disable startup, remove the native OS unit/plist/task and service runtime metadata, and restore standalone mode. Preserves repositories, lenses, user configuration (non-service keys), and credentials (`$KET_HOME/keys`). |

## Interrupted background submissions

If a connection drops after KetKeep accepts a submission, the service can retry the same bundle on restart. KetKeep deduplicates requests from the same actor for the same repository, target and bundle. Disabling the enrollment or going offline pauses delivery.

Retries using bearer credentials require the original token, even when a replacement token file declares the same actor ID. A changed token blocks that retry. Check the proposal in KetKeep before explicitly submitting again. Certificate-backed credentials can renew for the same actor.

## Ownership, Fail-Closed Semantics, and Crash vs. Intentional Stop

When `service.mode = "service"` is active, `ket-daemon` is the **sole** local owner of workspace execution. Ket **never** silently falls back to embedded execution on failure:

- **Intentional stop (`ket service stop`)**: persists `OwnershipPhase::IntentionallyStopped`. Workspace commands fail closed (`service_intentionally_stopped`) and direct you to `ket service start` (resume) or `ket service disable` (explicitly return to standalone).
- **Unexpected crash**: `owner.lock` is released by the OS while `ownership.json` still records `OwnershipPhase::ServiceOwned`. Workspace commands and `ket service status` classify this distinctly as `service_crashed` (`crashDetected: true`) and direct you to `ket service restart` (to recover ownership and reconcile in-flight mutations via `#410` receipts and `#405` commit journals) or `ket service disable`.
- **Single service per user**: concurrent lifecycle invocations serialize under `<state_dir>/lifecycle.lock`, and competing daemons are blocked by `<state_dir>/owner.lock`. One user service multiplexes all local repositories lazily without scanning drives.

## Platform Behavior (Linux, macOS, Windows)

Ket prefers strictly unprivileged per-user installation on all three platforms:

### Linux (`systemd --user`)
- **Artifact**: `$XDG_CONFIG_HOME/systemd/user/ket-daemon.service` (or `~/.config/systemd/user/ket-daemon.service`).
- **Hardening**: `Type=simple`, `After=basic.target`, `UMask=0077`, `NoNewPrivileges=yes`, `Restart=on-failure`, `TimeoutStopSec=15`, `WantedBy=default.target` (no `After=default.target` ordering cycle).
- **Login, logout, and reboot**: starts automatically on user sign-in when enabled; stops cleanly on user session logout/reboot via `SIGTERM` and restarts on next sign-in.
- **Pre-login / headless operation**: intentionally **not** enabled by default. On headless servers where you want the service to start at boot before login, explicitly opt in with `loginctl enable-linger "$USER"` (or run `ket service start --foreground` under your own process manager).
- **Unsupported environments**: containers, minimal WSL distros without systemd, or SSH sessions without a user D-Bus/systemd session (`XDG_RUNTIME_DIR` unset) fail closed with `native_manager_unavailable` and clear guidance to stay in standalone mode or use `--foreground`.

### macOS (`launchd` LaunchAgent)
- **Artifact**: `~/Library/LaunchAgents/inc.salaryman.ket.daemon.plist` (label `inc.salaryman.ket.daemon`, domain `gui/<uid>`).
- **Hardening**: `ProcessType=Background`, `Umask=63` (`0077`), `ExitTimeOut=15`, `RunAtLoad=true` + `KeepAlive={SuccessfulExit: false}` when enabled (`RunAtLoad=false`, `KeepAlive=false` when installed `--disabled` or disabled).
- **Login, logout, and reboot**: launches at GUI user sign-in when enabled; stops cleanly on logout/reboot and restarts on next GUI sign-in.
- **Pre-login / headless operation**: LaunchAgents are bound to an interactive Aqua user session (`gui/<uid>`). Running over headless SSH without an active GUI login fails closed with `native_manager_unavailable`; standalone mode remains unaffected.

### Windows (User-Context Scheduled Task)
- **Artifact**: Scheduled task `KetPerUserService` backed by `<state_dir>/ket-daemon-task.xml` (Task Scheduler 1.2 XML).
- **Hardening**: `<LogonType>InteractiveToken</LogonType>`, `<RunLevel>LeastPrivilege</RunLevel>`, `<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>`, `<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>`, `<LogonTrigger>`. Requires no administrator elevation and stores no user passwords.
- **Login, logout, and reboot**: starts at interactive user sign-in when enabled; stops cleanly on shutdown/logoff and restarts on next sign-in.
- **Pre-login / headless operation**: `InteractiveToken` tasks run only while the user is signed in. Unattended pre-login operation is a separate administrative opt-in outside default per-user setup.
- **Unsupported environments**: hosts where Task Scheduler is disabled or restricted by Group Policy fail closed with `native_manager_unavailable`; standalone mode remains unaffected.

## Diagnostics with `ket doctor`

`ket doctor` (human, `--json`, and `--jsonl`) reports:

- `execution_mode`: `standalone` or `service`.
- `service_state`: registration health, platform, login startup status, running state, crash vs intentional stop health, and client/daemon version compatibility.
- `verification_mode`: `synchronous` (required landing verification stays synchronous in both modes) alongside OS witness sandbox isolation status.
- `background_sync`: `disabled` by default (explicit opt-in per `(repository, remote)` pair via `ket service sync enroll`; installing or starting the service never enables background remote sync, and standalone commands never start ongoing remote connections). When explicitly enrolled, reports enrolled remotes, freshness, offline state, and durable cursor status without dialing remotes.
- `service_resources` (when `ket-daemon` is live): shared cache usage and limit (`service.aggregateCacheBytes`), active/registered/cold workspace counts, connected agent count, and memory use (attributed live bytes and OS process RSS when available).
- `ket doctor --filesystem` (`--cache-dir`, `--projection-dir`, `--lens`, `--force-copy`, `--json`, `--jsonl`): probes actual cache/projection volume boundaries, clone/hardlink/symlink capabilities (`verified`, `unsupported`, `restricted`, `untested`), effective source/dependency/build-output strategies, and fallback reasons without elevated privileges or residual files, redacting sensitive host paths and maintaining standalone (`#399`) / enabled-service (`#411`) parity. See [Native File Cloning](native-file-cloning.md#diagnosing-capabilities-with-ket-doctor---filesystem-354).

## Safe Upgrades, Compatibility Checks, and Rollback

When upgrading a Ket distribution (`ket` + `ket-daemon` + bundled workers):

1. Before stopping a running daemon, `ket service restart` / `ket service install` runs `ket-daemon metadata` and verifies both **IPC protocol version/capability overlap** (`negotiate_contract`) and **workspace storage schema version** (`WORKSPACE_STORAGE_SCHEMA_VERSION`). Incompatible binaries are rejected before touching the live service.
2. When compatible and upgrading, `ket` invokes `/control/drain` with `DrainReason::Upgrade` to stop admitting new mutations immediately and wait up to the bounded drain timeout for in-flight transactions to finish while preserving durable `#410` receipts and `#405` commit journals.
3. `ket` saves the previous binary/version in `<state_dir>/registration.json` (`previousVersion`), updates the native OS registration artifact, restarts `ket-daemon` at a fresh ownership epoch, and verifies authenticated readiness before reporting success.
4. Active agents reconnect via `#410`, reconcile uncertain mutations using their original `requestId` (`/v1/receipts/reconcile`), and resume event subscriptions via `/v1/subscriptions/resume` (`CursorResetReason::EpochRolledOver`).
5. If the new version fails startup or readiness, `ket` fails closed (`upgrade_startup_failed`) with explicit rollback instructions (`ket service restart --rollback`) and safe standalone recovery (`ket service disable`). Overlapping daemon versions are evaluated separately in [#430](https://github.com/salaryman-inc/ket/issues/430).

## Harness Onboarding

External harnesses such as T3 Code may present an explicit user consent prompt and invoke the exact same public CLI (`ket service install` / `ket service status` / `ket service disable`). Declining leaves Ket in default standalone mode with zero background processes. See [#422](https://github.com/salaryman-inc/ket/issues/422) for the provider-independent local integration guide.
