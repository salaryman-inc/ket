# Connecting coding agents to Ket

From an initialized workspace, `ket agent-proxy --cert <cert> --key <key>` runs a **foreground stdio MCP session directly in-process** with warm session-local caches, scoped local signing, read tracking, cancellation, recoverable drafts, and clean exit on EOF — **without starting an HTTP daemon or opening any background listener**. When an explicit daemon is already running (e.g. `ket daemon start`), `--backend auto` (the default for `ket agent-proxy`) delegates to that active owner; pass `--backend embedded` to stay strictly in-process, `--backend service` to require an active daemon, or `--daemon http://127.0.0.1:4173` to pin an explicit loopback daemon. A second foreground client also runs in-process without causing live daemon promotion. Give each agent its own key pair and short-lived certificate. A standard MCP host can launch `ket agent-proxy` (or `ket serve . --profile agent --cert <cert> --key <key>`) as a stdio server.

## Provision a client

From an initialized workspace, generate the key on the agent's machine. Store it outside the project. Give the operator only the public file.

```sh
ket actor keygen alice --key "$HOME/alice.key" --public-out "$HOME/alice.pub"
```

The workspace operator (or an orchestrator agent granted `--can-issue-certs`) issues the certificate. Replace `pricing` with the module the agent can edit. See [Keys and access](ACCESS.md) for delegating approval, proposal, sync, or sub-delegated certificate capabilities to specialized reviewer, release, or orchestrator agents.

```sh
ket cert issue alice --public-key "$HOME/alice.pub" --out "$HOME/alice.cert" \
  --allowed-modules pricing --allowed-tracks dev --ttl 3600
```

### Foreground stdio (no daemon or HTTP listener)

Run directly against the initialized workspace with no installed service or background listener:

```sh
ket agent-proxy --profile agent --cert "$HOME/alice.cert" --key "$HOME/alice.key"
```

Equivalent direct `ket serve` invocation with local signing:

```sh
ket serve . --profile agent --cert "$HOME/alice.cert" --key "$HOME/alice.key"
```

### Optional explicit daemon delegation

Start a shared daemon explicitly only when you want shared HTTP `/mcp`, Web Review UI, or origin SSE subscriptions:

```sh
ket daemon start . --profile agent --port 4173
ket agent-proxy --daemon http://127.0.0.1:4173 \
  --cert "$HOME/alice.cert" --key "$HOME/alice.key"
```

When connecting to an explicit daemon, run the proxy from the workspace root or provide the matching bearer token via `KET_DAEMON_TOKEN` in its environment. Keep that token private. The proxy accepts a numeric IPv4 loopback origin, ignores ambient HTTP proxies and disables redirects. Use `--backend <embedded|auto|service>` (or `KET_SERVICE_MODE`) to control delegation:

- `embedded` (aliases `foreground`, `standalone`): always run in-process foreground stdio; never probe or connect to a daemon. Default for `ket serve`.
- `auto`: delegate to an already-running healthy daemon if one exists, otherwise run in-process foreground stdio without implicit HTTP startup or live promotion. Default for `ket agent-proxy`.
- `service` (alias `daemon`): require an already-running daemon and fail closed if none is active.

For hosts that use a JSON server configuration (foreground zero-HTTP default), set the working directory to the workspace root and supply absolute file paths:

```json
{
  "mcpServers": {
    "ket": {
      "command": "ket",
      "args": ["agent-proxy", "--profile", "agent",
               "--cert", "/home/alice/alice.cert", "--key", "/home/alice/alice.key"]
    }
  }
}
```

Call `ket_read` before editing so Ket tracks your causal read dependencies at one consistent Frontier. For workspace health, `ket_status` returns bounded summary metadata by default on repositories with more than 256 nodes (`summaryOnly: true`, `nodesOmitted: true`, `nodeCount`, `moduleCount`, `assetCount`, counts, bounded recent-10 history slices for `finality`/`counterexamples`/`pendingPatches`/`quarantinedPatches`/`activeSuperpositions`/`activeCausalConflicts`/`registeredWitnesses`/`secretAudit` with ML-DSA lifecycle signatures omitted, and `logIntegrity`) without enumerating all node metadata; small workspaces (`<= 256` nodes) continue to inline `nodes` and `testWitnesses` unless `summaryOnly: true` or `includeNodes: false` is passed, and any workspace supports bounded pagination via `includeNodes: true` or `section` (`nodes`, `finality`, `counterexamples`, `pendingPatches`, `quarantinedPatches`, `activeSuperpositions`, `activeCausalConflicts`, `registeredWitnesses`, `testWitnesses`, `secretAudit`, `secretLifecycle`), `limit` (1..=1000, default 100), `cursor` (`offset:<n>`), and `includeDetails: true` for untruncated history sections. Likewise, unpaginated `ket_explore` keeps inline `nodes` and `testWitnesses` on small workspaces (`<= 256` nodes) and defaults to a bounded 100-node page (`defaultPaged: true`, `truncated: true`, `nextCursor`, `O(limit)` metadata lookups, bounded recent-10 history slices and goals) on larger workspaces; `ket_explore({ summaryOnly: true })` uses bounded O(1)-meta module-index summaries (`summaryMode: "module_index"`, default 50 modules per page with `limit`/`cursor` pagination) on large workspaces (`> 256` nodes or `> 50` modules), and `ket_list_nodes` (in `--profile full`) follows the same `<= 256` inline / 100-node default page and `O(limit)` module-indexed pagination contract. For a single symbol or file, pass `symbol`, `nodeId`, `file`, or `module`. For multi-symbol or cross-file refactors, prefer a grouped context read (`symbols` / `nodeIds` plus optional bounded `depth: 1..=3`, `direction`, `codeMode`, `limit`, `maxBytes`, and snapshot-pinned `cursor` / `pinSnapshot`) so related declarations, contracts, callers, and verification context arrive in one turn, then dry-run and land atomically with `ket_check({ changes: [...] })` and `ket_land({ changes: [...] })`. Omit `actorId`, `cert`, `prepareOnly`, `readSignature`, `timestamp`, and `clientSignature`. The proxy supplies the identity for read tracking, signs grouped and single reads, and sends the full certificate on checks and writes. It also signs `ket_edit` and `ket_resolve_superposition` in the full profile. Renew an expired certificate with the operator and restart the proxy.

The proxy requests a preparation including the binding graph. It runs the language adapter locally on the requested source, reconstructs the expected typed patch and compares it with the proposal before signing. This depends on the daemon's workspace view, including graph contents, default parents and read history. Use an explicit node ID, base Frontier and parents for a pinned edit. The signer trusts the configured local workspace for that context. The graph is transferred on each preparation, with a 128 MiB response limit. A rejected stale signature allows up to two fresh preparations. A lost response can mean the edit committed. Check history before resubmitting.

## Bounded concurrent reads and serialized fallback

`ket agent-proxy` overlaps independent read-only requests up to `--max-concurrent-reads` (default `4`, max `64`) while preserving exact JSON-RPC `id`s, complete newline-delimited framing, `notifications/progress` (when `params._meta.progressToken` is supplied), `notifications/cancelled` (which drops queued calls before dispatch and forwards cancellation upstream for active calls), and SSE resource subscription notifications.

- **Overlapping reads (`ParallelRead`):** `ping`, `tools/list`, `prompts/*`, `resources/list`, `resources/templates/list`, `resources/read`, and read-only tools (`ket_read` single/file/module and grouped multi-symbol `#300` reads, `ket_changes`, `ket_explore`, `ket_search`, `ket_status`, `ket_list_nodes`, `ket_diff`, `ket_story`, `ket_tracks`, `ket_track_show`, `ket_releases`, `ket_metrics`, and dry-run `ket_check` without `depsSignature`).
- **Strict ordering barriers (`Barrier`):** `initialize`, `resources/subscribe`, `resources/unsubscribe`, all mutating or signed-write tools (`ket_land`, `ket_edit`, `ket_resolve`, `ket_resolve_superposition`, `ket_solve`, `ket_withdraw`, `ket_goal_*`, `ket_proposal_*`, `ket_track_*`, `ket_excise_actor`), unknown tools/methods (fail-closed), credential rotation, and session teardown. Barriers drain all prior in-flight reads (so causal read sets are recorded before any edit prepares) and block subsequent reads until the barrier finishes.
- **Bounds, backpressure, and isolation:** Inbound queue depth (`--max-queued-requests`, default `64`), inbound frame size (`--max-request-bytes`, default `16 MiB`), outbound frame queue (`--max-outbound-messages`, default `128`, `--max-outbound-bytes`, default `32 MiB`), per-request timeout (`--request-timeout-ms`, default `120000`, returning `-32001` and cancelling upstream), and slow-client timeout (`--slow-client-timeout-ms`, default `30000`) are bounded. Excess queued requests return retryable JSON-RPC `-32029` (`data.code = "overloaded"`, `data.status = "backpressure"`) without blocking stdin cancellation handling. The daemon also enforces per-session concurrency limits (`KET_MCP_MAX_CONCURRENT_PER_SESSION`, default `16`, HTTP `429` / `-32029`). Each proxy owns an isolated MCP session, signer, and binding cache cleared on rotation, revocation, or teardown.

### Client compatibility and serialized fallback

| Client / Host | Out-of-order JSON-RPC IDs | Recommended `ket agent-proxy` flag |
| --- | --- | --- |
| `@ket/agent` (`sdk/typescript`) | Supported (`Map<id, Pending>`) | Default (`--max-concurrent-reads 4`); `serialized: true` available |
| Rust `ket_agent::AgentClient` | Supported (`request_shared`) | Direct Streamable HTTP (`request_shared_with_timings`) |
| Claude Code / Cursor / Codex (MCP stdio) | Supported (JSON-RPC 2.0 ID matching) | Default (`--max-concurrent-reads 4`); pass `--serialized` if a host pins 1-in-flight |
| Strict sequential / legacy stdio hosts | Assumes FIFO 1:1 request-response order | `--serialized` (or `--max-concurrent-reads 1` or `KET_PROXY_SERIALIZED=1`) |

To force strict serialized execution for hosts that require FIFO responses, pass `--serialized` (equivalent to `--max-concurrent-reads 1`) or set `KET_PROXY_SERIALIZED=1` in the MCP server environment. See [Authenticated MCP Latency & Concurrency Study](docs/mcp-latency-benchmark.md) for release-mode throughput and tail latency by concurrency level.

## Behavioral verification, finality, and unified signed change sets

When [behavioral probes](README.md#project-tests-and-behavioral-probes) are enabled, `ket_land` runs all required checks and configured behavioral probes in isolation **before** advancing the authoritative Frontier, revalidating both the candidate and actor authority at commit. A successful `ket_land` returns `status: "collapsed"` with `finality.state: "settled"` immediately across standalone, MCP, and daemon/service modes. If any probe fails, times out, is cancelled, or has a missing/untrusted runner, publication is blocked (`ok: false`), the Frontier does not advance, other readers never observe the candidate, and the response reports the exact reason and any parsed counterexample trace (which can be pinned via `ket_pin_counterexample`). Workspaces upgraded from older Ket versions resolve legacy `tentative` records safely on open before permitting new landings; independent asynchronous hosted proposal verification gates continue to report progress on `ket://status` and `proposal.verification` events.

On repositories that have explicitly activated `ket-change-set-v1` via a signed `FormatActivationRecord` (default writes remain gated on `ket-patch-v1:` until all `#387` rollout gates pass), MCP `ket_land`/`ket_edit`/`ket_resolve` and filesystem lens `ket land` share one unified authenticated change-set publication pipeline across standalone foreground and per-user service modes:

- **Single-actor local signing:** `ket agent-proxy` (`AgentSigner` / `ClientChangeSetSigner`) validates `bindingContext` and every member operation locally before signing ONE `ML-DSA-87` `SignedChangeSet` (`signedChangeSet`), keeping private keys strictly in-process and preserving scoped certificates, certificate rotation, ordering barriers, and stale preparation retries.
- **Preserved granularities:** Atomic MCP `changes` batches remain a single member (`memberCount = 1`), while multi-file filesystem lens landings preserve independent per-module/file member `patchId`s without introducing false causal dependencies between independent siblings.
- **Publication response & idempotent reconciliation:** Activated change-set landings return `protocolFormat: "ket-change-set-v1"`, `changeSetId`, `memberPatchIds`, `goalId`, `status`, `finality`, and `memberFinality` (matching `@ket/agent`'s typed `agent.check()`, `agent.land()`, and `agent.resolve()` helpers). Lost responses reconcile idempotently via `operationId` / `expectedChangeSetId` without duplicate commits; conflicting `operationId` reuse fails closed.
- **Private drafts & explicit checkpoints:** Intermediate file saves, `ket_check` / `ket check` dry-runs (no `ket land --dry-run` alias exists), `.ket/recovery/blocked-landings.json`, `.ket/mcp-drafts/`, and encrypted private lenses remain strictly private until explicit publication or authorized declassification. Ket never combines distinct actors or unrelated tasks on a timer.

## Explaining semantic decisions and verbose MCP diagnostics

Operational MCP tools (`ket_check`, `ket_land`, `ket_edit`, `ket_resolve`, `ket_resolve_superposition`, `ket_status`, `ket_explore`, `ket_diff`, `ket_changes`, and `ket_solve`) expose opt-in equivalents of the CLI `-v`, `-vv`, and `--explain` flags across both standalone foreground stdio and per-user service modes:

- `explain: true` (equivalent to CLI `--explain`): attaches an additive `explanation` object (`schemaVersion: 1`) reporting `outcome`, `summary`, capability-filtered `changedNodes` and reverse-dependency `affectedNodes`, `testSelection` provenance paths, `#402` `reuseAndInvalidation` reasons, `conflictScope`, `resourceConstraints`, safe `remediation`, and explicit `uncertainties` (marking unknown/non-deterministic/restricted boundaries rather than inventing causes).
- `verbose: true` or `verbosity: "verbose"` (equivalent to CLI `-v`/`--verbose`): attaches an additive `diagnostics` object with `level: "verbose"`, `executionMode` (`standalone` or `service_mcp`), phase timings, and cache/evidence counters.
- `diagnostics: true`, `verbose: 2`, or `verbosity: "diagnostic"` (equivalent to CLI `-vv`): elevates `diagnostics.level` to `"diagnostic"` and includes bounded `deep` telemetry (sandbox isolation, per-check evidence decisions, workspace state, phase timings, and strictly caller-scoped service/worker/verification-job diagnostics when connected to the per-user service).

When omitted (the default), Ket skips provenance path reconstruction and scoped service diagnostic queries entirely, returning the exact concise payload with unchanged decisions. All `explanation` and `diagnostics` fields enforce live actor permissions and redact secrets, host paths, restricted dependencies (`<REDACTED:restricted_dependency>`), and restricted identities.

## Resources and subscriptions

Direct clients can run `ket serve . --profile agent` over newline-delimited stdio, or use authenticated Streamable HTTP at `http://127.0.0.1:4173/mcp`. For HTTP, send `Authorization: Bearer <token>` on every request. Omit Origin or use the exact daemon origin. Get the token and address from the private `.ket/daemon.json` descriptor.

1. POST a JSON-RPC `initialize` request with `Accept: application/json, text/event-stream` and `Content-Type: application/json`. Save the response's `Mcp-Session-Id` and negotiated protocol version.
2. Include that ID and `MCP-Protocol-Version` on subsequent requests. POST `notifications/initialized` and expect HTTP 202. Open GET on the same endpoint with `Accept: text/event-stream` for live server notifications.
3. Use `resources/list` and `resources/templates/list` for discovery. Pass `{"uri":"ket://frontier"}` to `resources/subscribe`, `resources/read` and `resources/unsubscribe`. Parse the JSON in `result.contents[0].text`.
4. On `notifications/resources/updated`, re-read `params.uri`. Updates invalidate cached data and can be coalesced. A lagging stream invalidates every subscription. DELETE the endpoint to end the session. On HTTP 404, initialize a new session and resubscribe.

| URI | Contents |
| --- | --- |
| `ket://frontier` | Frontier ID, tip patch IDs, graph Merkle root, and resumable event cursor (`cursor`, `cursorSeq`, `streamEpoch`) |
| `ket://status` | Frontier, node/module/asset counts, bounded recent-10 history slices (pending/quarantined patches, conflicts, patch finality, counterexamples, registered witnesses, compact secret audit), audit integrity, and (on small workspaces up to 256 nodes) inline nodes & test witnesses |
| `ket://superpositions` | Bounded recent-10 capability-filtered active superpositions and causal conflicts (supports `limit`, `cursor`, `section`, `includeDetails` via params or URI query) |
| `ket://node/{id}` | Semantic node and rendered code, without changing tracked reads |
| `ket://symbol/{symbol}` | Symbol-scoped node view and push notifications only when that symbol changes |
| `ket://goal/{goalId}` | Goal-scoped status, finality, proposals, and push notifications for that Goal |
| `ket://track/{track}` | Track-scoped state, proposals, and push notifications for that Track |
| `ket://goals` | Goals (legacy JSON array up to 10 visible goals; bounded recent-10 paginated envelope above 10 or with `limit`/`cursor`/`status`/`query`/`includeDetails`) |
| `ket://releases` | Bounded recent-10 signed release summaries and withdrawal status (supports `limit`, `cursor`, `includeDetails`, or `ket_releases` with `label`) |
| `ket://tracks` | Tracks, `integrateFrom` graph, gates, and bounded recent-10 proposals, `emittedEvents`, and per-track `patchIds` (supports `section`, `limit`, `cursor`, `includeDetails`) |
| `ket://drafts` | Recoverable session drafts (`prepared`, `in_flight`, `checked`, `failed`, `cancelled`, `interrupted`) with credential redaction, actor/policy scoping, and `operationId` commit reconciliation (`alreadyCommitted`, `committedPatchId`) |

### Session teardown and recoverable drafts

When a foreground stdio session reaches EOF, encounters a broken pipe, or is killed (`SIGKILL`), Ket releases session-local caches and language workers immediately, escalates any unresolved superpositions owned by that session on clean disconnect, and preserves uncommitted or failed edit/check drafts under private `.ket/mcp-drafts/` files (`0600` on Unix / current-user ACL on Windows, credentials and signatures stripped). On reconnect, read `ket://drafts` to inspect recoverable edit payloads and verify whether an interrupted `operationId` already landed before retrying. Cleanly landed edits retire their drafts automatically.

To resume after missed updates without reloading the repository on every event, subscribe to a scoped URI (`ket://goal/{goalId}`, `ket://track/{track}`, or `ket://symbol/{symbol}`) and call `ket_changes` with your last event `sinceCursor` and semantic `sinceFrontier` / `sinceMerkleRoot`. Event cursors advance on both Frontier changes and non-Frontier verification/Proposal updates (`frontierChanged: false`). On lag, reconnect gaps, cursor expiry, excision, incompatible history, or permission changes, `ket_changes` sets `stale: true` and `resetRequired: true`; reconcile to a fresh authorized snapshot with `includeSnapshot: true`. See [Resumable scoped subscriptions](docs/resumable-subscriptions.md) and the zero-poll headless example in [examples/resumable-scoped-watcher](examples/resumable-scoped-watcher/README.md).

Each HTTP session supports one live GET stream. At most 256 sessions are retained. Idle sessions with no stream are eligible for cleanup after 30 minutes. Direct stdio checks for external commits every half second while subscribed. The legacy `POST /rpc` endpoint supports one-shot reads and tool calls. Use `/mcp` for subscriptions.

## SDKs

Rust callers can depend on [ket-agent](crates/ket-agent) by path. Deserialize the key and certificate as `ket_crypto::ActorKeyPair` and `ket_crypto::ShortLivedCert`. Send MCP requests starting with initialization.

```rust
let signer = ket_agent::AgentSigner::new(key, cert)?;
let mut client = ket_agent::AgentClient::new(&origin, &token, signer, |event| {
    println!("{event}");
})?;
client.request(serde_json::json!({
    "jsonrpc":"2.0","id":1,"method":"initialize",
    "params":{"protocolVersion":"2025-06-18","capabilities":{},
              "clientInfo":{"name":"example","version":"1"}}
}))?;
client.request(serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"}))?;
let context = client.request(serde_json::json!({
    "jsonrpc":"2.0","id":2,"method":"tools/call",
    "params":{"name":"ket_read","arguments":{
        "symbols":["pricing::price","orders::total"],
        "depth":1,"direction":"both","limit":16
    }}
}))?;
let response = client.request(serde_json::json!({
    "jsonrpc":"2.0","id":3,"method":"tools/call",
    "params":{"name":"ket_land","arguments":{
        "changes":[
            {"symbol":"pricing::price","code":"export function price() { return 42; }"},
            {"symbol":"orders::total","edits":[{"old":"price()","new":"price() + 1"}]}
        ],
        "intent":"Update price and caller atomically"
    }}
}))?;
```

Use `AgentSigner::forward` with your own synchronous transport if needed. The callback receives one JSON-RPC message at a time. Return the JSON-RPC response, or JSON null for a notification.

For Node.js 22 or later, run `npm ci --ignore-scripts` and `npm run build` in [sdk/typescript](sdk/typescript). Install that local package in your project. It uses the `ket` executable on PATH or the supplied `ket` option. The key stays in the proxy process.

```ts
import { connectAgent } from "@ket/agent";

const agent = await connectAgent({
  daemon: "http://127.0.0.1:4173",
  key: "/home/alice/alice.key",
  cert: "/home/alice/alice.cert",
  onUpdate: uri => console.log("Changed", uri),
});
try {
  await agent.request("resources/subscribe", { uri: "ket://frontier" });
  const ctx = await agent.readContext({
    symbols: ["pricing::price", "orders::total"],
    depth: 1,
    direction: "both",
    limit: 16,
  });
  if (!ctx.ok) throw new Error(ctx.reason);
  const check = await agent.check({
    changes: [
      { symbol: "pricing::price", code: "export function price() { return 42; }" },
      { symbol: "orders::total", edits: [{ old: "price()", new: "price() + 1" }] },
    ],
    baseFrontier: ctx.frontier,
  });
  if (!check.ok) throw new Error(String(check.summary ?? check.reason));
  const result = await agent.land({
    changes: [
      { symbol: "pricing::price", code: "export function price() { return 42; }" },
      { symbol: "orders::total", edits: [{ old: "price()", new: "price() + 1" }] },
    ],
    baseFrontier: ctx.frontier,
    intent: "Update price and caller atomically",
  });
  if (!result.ok) console.error(result);
  // On ket-change-set-v1 activated repos, result includes changeSetId, memberPatchIds, goalId, status, finality, and memberFinality.
} finally {
  agent.close();
}
```

Run `cargo test -p ket-cli --test agent_proxy` for the two-agent test. Set `KET_BIN` to the built executable when running `npm test` to include the TypeScript signing and event test.

## Resolving a superposition

When a signed `ket_land` returns `status: "superposition"`, check `canSelfResolve` and `resolutionOwner`. Each entry in `activeSuperpositions` gives the exact node, rendered base, variants, author intents, goal and witness IDs, plus a `ket_resolve` hint. The latest colliding actor owns a new conflict. Ownership assigns responsibility and leaves other authorized actors free to help.

If you own the conflict and `canSelfResolve` is true, inspect both variants. Call `ket_resolve` with the returned `nodeId` and a one-based `take`, or use `baseVariant` with surgical `edits`. Supply a `rationale`. Verification includes witnesses from both variants, including the previously landed side. The response identifies the resolver, resolution patch and superseded patch IDs. Only a signed owner submission that fails verification increments `attemptCount`.

If `escalated` is true, every variant author must hand off to an independent authorized resolver. The daemon checks this during preparation and signed submission. A resolver still needs normal read, write, effect, Track and approval permissions. Check `ket status --json`, `ket_explore`, Web Review or LSP diagnostics for the owner, age, attempts and current state. `createdAt` is Unix time in seconds.

### Workspace policy

Save a JSON policy file and run `ket superposition-policy policy.json --src .` to replace the `superposition` section of `.ket/config.json` and refresh its trust anchor. Use `--store` for a separate store. This example requires independent resolution in the pricing module and on the release Track.

```json
{
  "escalationTimeoutSecs": 3600,
  "maxFailedAttempts": 3,
  "independentResolverModules": ["pricing"],
  "independentResolverTracks": ["release"],
  "webhookUrls": []
}
```

The defaults are one hour, three failed attempts and empty lists. Module and Track names match exactly. Use `"*"` for all names. Zero for either limit escalates immediately. Other triggers include insufficient owner scope across the variants, a third variant, a new remote sync conflict and explicit closure of the owning HTTP MCP session. Lost connections rely on the timeout because HTTP sessions can reconnect. The HTTP daemon checks idle conflicts every half second. Offline status and resolution commands also evaluate expiry. Escalation stays in effect until the conflict closes.

Subscribe to authenticated `GET /events` for a `KetEvent` with `type` equal to `superposition_escalated`. Its `payload` contains ownership, reason, rendered base, a resolution hint and variants with code, intent, goal ID, story excerpts and witness IDs. A pending goal without ledger entries uses the submitted intent as its summary. Confidential bodies are redacted and opaque nodes are omitted. Use the snapshot to recover after a stream reset. Only configure trusted resolver endpoints under `superposition.webhookUrls` because they receive source code through the durable webhook outbox. Proposal webhook subscriptions alone do not receive these bundles.
