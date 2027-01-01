# Connecting Coding Agents (Claude Code, Cursor & Codex via MCP)

Ket lets multiple coding agents work on the same repository concurrently without branch collisions, while enforcing **client-side post-quantum signing**, **module/node capability boundaries**, and **separation of duties (`approver != author`)**.

Each agent gets its own local `ML-DSA-87` key pair and a short-lived scoped certificate. Standard MCP hosts connect through `ket agent-proxy` (or `ket serve . --profile agent --cert ... --key ...`), which runs a foreground stdio MCP session directly in-process without starting an HTTP daemon or opening any background listener—and signs every edit locally without exposing the private key. When you explicitly start a shared daemon (`ket daemon start`), `ket agent-proxy` delegates to it automatically (or pass `--backend embedded|auto|service` / `--daemon <url>`).

## 1. Provision an Agent Key & Scoped Certificate

From your initialized workspace root, generate a key pair outside the repository and mint a scoped short-lived certificate (TTL defaults to `3600` seconds, max `86400`):

```sh
# Generate key pair outside the repo
ket actor keygen coder-1 --key "$HOME/.ket/agents/coder-1.key" --public-out "$HOME/.ket/agents/coder-1.pub"

# Mint a certificate restricted to the pricing module in dev (no network/DB escalations)
ket cert issue coder-1 \
  --public-key "$HOME/.ket/agents/coder-1.pub" \
  --out "$HOME/.ket/agents/coder-1.cert" \
  --allowed-modules pricing \
  --allowed-tracks dev \
  --ttl 3600
```

Verify the certificate claims before handing it to the agent:

```sh
ket cert inspect "$HOME/.ket/agents/coder-1.cert"
ket cert verify "$HOME/.ket/agents/coder-1.cert"
```

## 2. Choose foreground stdio (default) or an explicit daemon

By default, `ket agent-proxy` runs **foreground stdio in-process** with no background HTTP daemon, no TCP listener, warm session-local caches, cancellation, recoverable drafts (`ket://drafts`), and clean exit on EOF. Multiple agents can run concurrently in foreground mode without causing live daemon promotion; they coordinate safely on `.ket/` through cross-process locks.

Start a shared daemon explicitly only when you want shared Streamable HTTP (`/mcp`), live Web Review UI, or origin SSE subscriptions:

```sh
ket daemon start . --profile agent --port 4173
```

The daemon writes its loopback address and per-session bearer token to `.ket/daemon.json` (mode `0600` on Unix / current-user ACL on Windows). With `--backend auto` (default for `ket agent-proxy`), the proxy delegates to an already-running daemon and otherwise stays in-process without starting one. Pass `--backend embedded` to force in-process foreground stdio, `--backend service` to require an active daemon, or `--daemon http://127.0.0.1:4173` to pin a specific daemon.

*(For a direct stdio server without local proxy credentials—or with local `--cert`/`--key` signing—`ket serve . --profile agent` uses the same foreground engine and defaults to `--backend embedded`.)*

## 3. Configure Your MCP Client

Replace `/abs/path/to/coder-1.{cert,key}` with absolute paths on your machine. Omit `--daemon` to run foreground stdio without an installed service, or add `"--daemon", "http://127.0.0.1:4173"` to pin an explicit daemon.

### Claude Code

Register `ket agent-proxy` as a project MCP server using the Claude CLI (or add it to `.mcp.json` at the repo root):

```sh
claude mcp add --transport stdio ket -- \
  ket agent-proxy \
  --profile agent \
  --cert "$HOME/.ket/agents/coder-1.cert" \
  --key "$HOME/.ket/agents/coder-1.key"
```

Equivalent `.mcp.json`:

```json
{
  "mcpServers": {
    "ket": {
      "command": "ket",
      "args": [
        "agent-proxy",
        "--profile", "agent",
        "--cert", "/abs/path/to/coder-1.cert",
        "--key", "/abs/path/to/coder-1.key"
      ]
    }
  }
}
```

### Cursor

Create or update `.cursor/mcp.json` in your workspace (or `~/.cursor/mcp.json` globally):

```json
{
  "mcpServers": {
    "ket": {
      "command": "ket",
      "args": [
        "agent-proxy",
        "--profile", "agent",
        "--cert", "/abs/path/to/coder-1.cert",
        "--key", "/abs/path/to/coder-1.key"
      ]
    }
  }
}
```

### Codex

Add a `[mcp_servers.ket]` entry to `~/.codex/config.toml` (or `.codex/config.toml` in a trusted workspace):

```toml
[mcp_servers.ket]
command = "ket"
args = [
  "agent-proxy",
  "--profile", "agent",
  "--cert", "/abs/path/to/coder-1.cert",
  "--key", "/abs/path/to/coder-1.key"
]
```

On Windows, use forward slashes or escaped backslashes in paths (e.g. `C:/Users/you/.ket/agents/coder-1.cert`) and ensure `ket.exe` is on `PATH` (or specify the full path to `%LOCALAPPDATA%\ket\bin\ket.exe`).

### Concurrency and Serialized Fallback

By default, `ket agent-proxy` allows up to `4` overlapping independent read-only requests (`--max-concurrent-reads 4`) while enforcing strict ordering barriers around `ket_land`, `ket_resolve`, causal read sets, `resources/subscribe`, credential rotation, and session teardown. Standard JSON-RPC 2.0 MCP hosts (Claude Code, Cursor, Codex, and `@ket/agent`) correlate replies by `id`. For any custom or legacy stdio host that requires strict FIFO request-response ordering, add `"--serialized"` (or `"--max-concurrent-reads", "1"`) to the proxy `args` or set `KET_PROXY_SERIALIZED=1`. See [AGENTS-MCP.md](../AGENTS-MCP.md#bounded-concurrent-reads-and-serialized-fallback) for queue limits, cancellation, progress notifications, and compatibility details.

## 4. How the Agent Workflow Runs

1. **Explore & read:** The agent calls `ket_explore`, `ket_search` (with snapshot-pinned `cursor` pagination), and `ket_read` to inspect the semantic graph and record causal read dependencies. For multi-symbol or cross-file refactors, call `ket_read` with `symbols` / `nodeIds` and bounded `depth` (`0..=3`), `direction` (`both` / `callees` / `callers`), `codeMode` (`all` / `seeds` / `none`), `limit`, and `maxBytes` to fetch related declarations, contracts, callers, and verification context at one consistent Frontier (continuing pages with `cursor`, which fails closed with `status: "stale_cursor"` if the Frontier moves unless `pinSnapshot: true` is passed).
2. **Dry-run check:** The agent calls `ket_check` with the proposed edit or an atomic multi-symbol `changes` batch to typecheck, run affected tests inside Ket's OS sandbox, and verify capability boundaries without mutating state.
3. **Zero-trust signed landing:** The agent calls `ket_land` (with a single target or an atomic `changes` batch pinned to the read `baseFrontier`). Behind the scenes, `ket agent-proxy` requests a `prepareOnly: true` proposal with a minimal frontier-validated `bindingContext`, independently re-parses and verifies the typed patch locally, signs the complete patch with its `ML-DSA-87` key, and submits it. Any invalid edit or stale base fails/holds atomically with no partial application.
4. **Live updates & finality:** Agents (or the Rust/TypeScript SDKs in [AGENTS-MCP.md](../AGENTS-MCP.md)) can subscribe to `ket://frontier`, `ket://status`, and `ket://superpositions` over Streamable HTTP (`/mcp`) to react immediately to incoming frontiers or asynchronous Loop-2 finality results (`tentative` → `settled` or `excised`).

## 5. Multi-Agent Scoping & Delegated Autonomy

Ket has **zero hardcoded human-only gates**. Any workflow—sub-delegating worker certificates, co-signing network/DB effects, approving proposals, or integrating into `prod`—can be delegated to dedicated principals while enforcing **separation of duties (`approver != author`)**:

```sh
# 1. Grant an orchestrator agent narrow certificate-issuance authority over pricing & checkout
ket actor keygen orchestrator --key "$HOME/.ket/agents/orch.key" --public-out "$HOME/.ket/agents/orch.pub"
ket cert issue orchestrator \
  --public-key "$HOME/.ket/agents/orch.pub" \
  --out "$HOME/.ket/agents/orch.cert" \
  --allowed-modules pricing,checkout \
  --allowed-tracks dev \
  --can-issue-certs \
  --ttl 7200

# 2. The orchestrator mints an attenuated 5-minute cert for a worker agent on pricing only
ket actor keygen worker-a --key "$HOME/.ket/agents/worker-a.key" --public-out "$HOME/.ket/agents/worker-a.pub"
ket cert issue worker-a \
  --public-key "$HOME/.ket/agents/worker-a.pub" \
  --out "$HOME/.ket/agents/worker-a.cert" \
  --issuer-key "$HOME/.ket/agents/orch.key" \
  --issuer-cert "$HOME/.ket/agents/orch.cert" \
  --allowed-modules pricing \
  --allowed-tracks dev \
  --ttl 300
```

Attempts to widen modules, nodes, tracks, permissions, or TTL beyond the issuer's own authority fail closed. Revoking `orchestrator` (`ket actor revoke orchestrator`) immediately cascades to every certificate it minted.

For specialized reviewer, security, and release agent setups, see the [Security & Capability Policy Guide](security-capability-policy-guide.md). For full MCP Streamable HTTP headers and Rust/TypeScript SDK examples, see [AGENTS-MCP.md](../AGENTS-MCP.md).
