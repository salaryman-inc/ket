# Connecting coding agents to Ket

From an initialized workspace, `ket agent-proxy --cert <cert> --key <key>` starts or discovers the shared daemon. Omit `--daemon` for automatic discovery. The examples below pin a port and profile explicitly. Give each agent its own key pair and short-lived certificate. A standard MCP host can launch `ket agent-proxy` as a stdio server. The proxy connects to the daemon and signs edits locally.

## Provision a client

From an initialized workspace, generate the key on the agent's machine. Store it outside the project. Give the operator only the public file.

```sh
ket actor keygen alice --key "$HOME/alice.key" --public-out "$HOME/alice.pub"
```

The workspace operator (or an orchestrator agent granted `--can-issue-certs`) issues the certificate and starts the daemon. Replace `pricing` with the module the agent can edit. See [Keys and access](ACCESS.md) for delegating approval, proposal, sync, or sub-delegated certificate capabilities to specialized reviewer, release, or orchestrator agents.

```sh
ket cert issue alice --public-key "$HOME/alice.pub" --out "$HOME/alice.cert" \
  --allowed-modules pricing --allowed-tracks dev --ttl 3600
ket daemon start . --profile agent --port 4173
```

Give the agent the signed certificate. Run the proxy from the workspace root or provide the matching bearer token via `KET_DAEMON_TOKEN` in its environment. Keep that token private. The proxy accepts a numeric IPv4 loopback origin, ignores ambient HTTP proxies and disables redirects.

```sh
ket agent-proxy --daemon http://127.0.0.1:4173 \
  --cert "$HOME/alice.cert" --key "$HOME/alice.key"
```

For hosts that use a JSON server configuration, set the working directory or token as above and supply absolute file paths.

```json
{
  "mcpServers": {
    "ket": {
      "command": "ket",
      "args": ["agent-proxy", "--daemon", "http://127.0.0.1:4173",
               "--cert", "/home/alice/alice.cert", "--key", "/home/alice/alice.key"]
    }
  }
}
```

Call `ket_read` with a `symbol` or `nodeId` before editing. Then call `ket_check`, `ket_land` or `ket_resolve` with that target and the complete declaration in `code`. Omit `actorId`, `cert`, `prepareOnly` and `clientSignature`. The proxy supplies the identity for read tracking and sends the full certificate on checks and writes. It also signs `ket_edit` and `ket_resolve_superposition` in the full profile. Renew an expired certificate with the operator and restart the proxy.

The proxy requests a preparation including the binding graph. It runs the language adapter locally on the requested source, reconstructs the expected typed patch and compares it with the proposal before signing. This depends on the daemon's workspace view, including graph contents, default parents and read history. Use an explicit node ID, base Frontier and parents for a pinned edit. The signer trusts the configured local workspace for that context. The graph is transferred on each preparation, with a 128 MiB response limit. A rejected stale signature allows up to two fresh preparations. A lost response can mean the edit committed. Check history before resubmitting.

## Waiting for behavioral verification

When [behavioral probes](README.md#project-tests-and-behavioral-probes) are enabled, a successful `ket_land` can return `status: "collapsed"` with `finality.state: "tentative"`. Subscribe to `ket://status` before landing. Read it after the response and again on each update. Look up the returned patch ID in `finality`. A `settled` entry passed verification. An `excised` entry has been removed from the active graph, so refresh the affected nodes before continuing. If a worker cannot run, the record stays tentative and its reason describes the problem.

## Resources and subscriptions

Direct clients can run `ket serve . --profile agent` over newline-delimited stdio, or use authenticated Streamable HTTP at `http://127.0.0.1:4173/mcp`. For HTTP, send `Authorization: Bearer <token>` on every request. Omit Origin or use the exact daemon origin. Get the token and address from the private `.ket/daemon.json` descriptor.

1. POST a JSON-RPC `initialize` request with `Accept: application/json, text/event-stream` and `Content-Type: application/json`. Save the response's `Mcp-Session-Id` and negotiated protocol version.
2. Include that ID and `MCP-Protocol-Version` on subsequent requests. POST `notifications/initialized` and expect HTTP 202. Open GET on the same endpoint with `Accept: text/event-stream` for live server notifications.
3. Use `resources/list` and `resources/templates/list` for discovery. Pass `{"uri":"ket://frontier"}` to `resources/subscribe`, `resources/read` and `resources/unsubscribe`. Parse the JSON in `result.contents[0].text`.
4. On `notifications/resources/updated`, re-read `params.uri`. Updates invalidate cached data and can be coalesced. A lagging stream invalidates every subscription. DELETE the endpoint to end the session. On HTTP 404, initialize a new session and resubscribe.

| URI | Contents |
| --- | --- |
| `ket://frontier` | Frontier ID, tip patch IDs and graph Merkle root |
| `ket://status` | Nodes, pending patches, conflicts, test witnesses, patch finality and audit integrity |
| `ket://superpositions` | Active superpositions and causal conflicts |
| `ket://node/{id}` | Semantic node and rendered code, without changing tracked reads |
| `ket://tracks` | Tracks, `integrateFrom` graph, active proposals, gate status, and proposal lifecycle events |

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
let response = client.request(serde_json::json!({
    "jsonrpc":"2.0","id":2,"method":"tools/call",
    "params":{"name":"ket_land","arguments":{
        "symbol":"pricing::price","code":"export function price() { return 42; }"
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
  const result = await agent.call("ket_land", {
    symbol: "pricing::price",
    code: "export function price() { return 42; }",
  });
  if (!result.ok) console.error(result);
} finally {
  agent.close();
}
```

Run `cargo test -p ket-cli --test agent_proxy` for the two-agent test. Set `KET_BIN` to the built executable when running `npm test` to include the TypeScript signing and event test.
