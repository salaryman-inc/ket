# Connecting Coding Agents (Claude Code, Cursor & Codex via MCP)

Ket lets multiple coding agents work on the same repository concurrently without branch collisions, while enforcing **client-side post-quantum signing**, **module/node capability boundaries**, and **separation of duties (`approver != author`)**.

Each agent gets its own local `ML-DSA-87` key pair and a short-lived scoped certificate. Standard MCP hosts connect through `ket agent-proxy`, which translates stdio MCP calls to the shared loopback `ket daemon` and signs every edit locally—the daemon never sees an agent's private key.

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

## 2. Choose a daemon profile

From an initialized workspace, omit `--daemon` on `ket agent-proxy` to start or discover a daemon automatically. The examples below pin a port and use the focused 5-verb `--profile agent` surface (`ket_explore`, `ket_read`, `ket_check`, `ket_land`, `ket_resolve`):

```sh
ket daemon start . --profile agent --port 4173
```

The daemon writes its loopback address and per-session bearer token to `.ket/daemon.json` (mode `0600` on Unix / current-user ACL on Windows). When `ket agent-proxy` starts from the workspace root, it reads `.ket/daemon.json` automatically; if launched from another working directory, pass the matching `--daemon` address and `KET_DAEMON_TOKEN` in the proxy's environment.

*(For a single-client local setup without HTTP, direct stdio MCP is also available via `ket serve . --profile agent`.)*

## 3. Configure Your MCP Client

Replace `/abs/path/to/coder-1.{cert,key}` with absolute paths on your machine.

### Claude Code

Register `ket agent-proxy` as a project MCP server using the Claude CLI (or add it to `.mcp.json` at the repo root):

```sh
claude mcp add --transport stdio ket -- \
  ket agent-proxy \
  --daemon http://127.0.0.1:4173 \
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
        "--daemon", "http://127.0.0.1:4173",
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
        "--daemon", "http://127.0.0.1:4173",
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
  "--daemon", "http://127.0.0.1:4173",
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
