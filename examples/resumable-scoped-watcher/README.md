# Headless Resumable Scoped Watcher (Zero-Poll Example)

This example demonstrates a headless Ket agent using `@ket/agent` (`sdk/typescript`) that watches a scoped MCP resource (`ket://symbol/{symbol}`, `ket://goal/{goalId}`, or `ket://track/{track}`) with **zero polling**, resumes from an event cursor + semantic Frontier via `ket_changes`, ignores irrelevant edits, and exposes explicit stale state until authorized snapshot reconciliation completes.

## How it works

1. Connects over persistent loopback Streamable HTTP + SSE (`connectAgent`).
2. Subscribes to the scoped MCP resource URI (`resources/subscribe`).
3. Bootstraps an authorized paginated snapshot (`ket_changes({ ...scope, includeSnapshot: true })`) and records both the **event cursor** (`cursor`, `cursorSeq`, `streamEpoch`) and the **semantic Frontier** (`frontier`, `merkleRoot`).
4. Waits passively on the SSE push channel (`onUpdate`, `onConnectionStateChange`) with zero `setInterval` or sleep-based polling loops.
5. On relevant push notifications, calls `ket_changes({ ...scope, sinceCursor, sinceFrontier, sinceMerkleRoot })` to fetch only the bounded authorized delta (including verification and Proposal changes that occur without advancing Frontier).
6. On disconnect, lag, cursor expiry, excision, incompatible history, or permission scope changes, marks itself explicitly `stale` until a fresh authorized paginated snapshot reconciliation completes (or `revoked` fail-closed on credential revocation).

## Run the self-contained offline demo

```sh
npm ci --prefix benchmarks --ignore-scripts
KET_BIN=target/debug/ket node examples/resumable-scoped-watcher/watcher.mjs --demo
```

## Attach to a running daemon

```sh
KET_DAEMON_TOKEN="$TOKEN" node examples/resumable-scoped-watcher/watcher.mjs \
  --daemon http://127.0.0.1:4173 \
  --cert "$HOME/watcher.cert" \
  --key "$HOME/watcher.key" \
  --symbol "src__pricing::taxRate"
```

Replace `--symbol` with `--goal <goalId>` or `--track <track>` to watch a Goal or Track instead.
