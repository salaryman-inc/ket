# Ket for VS Code & Cursor

Live Semantic Frontier awareness, zero-polling superposition & contract-conflict diagnostics, hover provenance, CodeLens quick actions, and one-click Local Web Review UI integration powered by `ket-lsp`.

## Features

- **Zero-Polling Push Diagnostics:** Connects via `ket lsp` to your local daemon’s SSE stream (`/events`) and immediately flags active `A ⊕ B` superpositions and causal/contract breaks inline as editor diagnostics.
- **Status Bar Indicator:** Displays `Ket: F<n> | <k> conflicts` in the editor status bar, highlights when conflicts need attention, and opens the local Web Review UI on click.
- **Symbol Hover Provenance:** Hover any tracked function, type, or symbol to inspect its stable `NodeId`, contract signature, active Frontier ID, and latest ML-DSA-87 verified agent provenance.
- **One-Click Superposition Actions (CodeLens & Quick Fixes):**
  - `Open Superposition Diff` — jumps directly to the side-by-side Superposition Collapse view in the local Web Review UI (`ket daemon start`).
  - `ket resolve <symbol>` — opens an integrated terminal to collapse the conflict locally with your ML-DSA-87 signing key.
- **Offline Fallback:** If no daemon is running, `ket-lsp` falls back cleanly to read-only inspection of `.ket/` on disk.

## Prerequisites

1. Install the `ket` CLI (or standalone `ket-lsp` binary) on your `PATH`.
2. Open a trusted, initialized workspace. The default `ket lsp` command starts the daemon automatically. For standalone `ket-lsp`, run `ket daemon start` to enable live updates.

## Development & Typechecking

Typecheck the extension with zero external runtime dependencies:

```sh
cd editors/vscode
tsc --noEmit
```

Compile to `out/extension.js`:

```sh
tsc -p ./
```

## Settings

| Setting | Default | Description |
| --- | --- | --- |
| `ket.serverPath` | `"ket"` | Path to the `ket` or `ket-lsp` executable |
| `ket.serverArgs` | `["lsp"]` | Arguments passed to the language server (use `[]` if `ket.serverPath` points to `ket-lsp`) |
| `ket.webUiUrl` | `""` | Optional override URL for the Web Review UI (auto-discovered from `.ket/daemon.json` when blank) |
