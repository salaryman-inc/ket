# Quickstart: Adopt Ket on an Existing Git Repo (Under 5 Minutes)

This guide walks through adding **Ket** to an existing TypeScript/TSX, Rust, Svelte, or Python repository without changing your source files, directory layout, or Git workflow.

## 1. Install `ket`

### Linux & macOS (SHA-512 verified)

```sh
curl --proto '=https' --tlsv1.2 -fsSL \
  https://raw.githubusercontent.com/salaryman-inc/ket/main/packaging/install.sh | sh
```

Install a specific tag or custom directory:

```sh
curl --proto '=https' --tlsv1.2 -fsSL \
  https://raw.githubusercontent.com/salaryman-inc/ket/main/packaging/install.sh | \
  sh -s -- --version v0.2.0 --dir "$HOME/.local/bin"
```

### Windows (PowerShell 5.1+, SHA-512 verified)

```powershell
irm https://raw.githubusercontent.com/salaryman-inc/ket/main/packaging/install.ps1 | iex
```

Or download and run with explicit flags:

```powershell
.\packaging\install.ps1 -Version v0.2.0 -InstallDir "$env:LOCALAPPDATA\ket\bin"
```

### `cargo-binstall` or From Source (Rust 1.101+)

```sh
# Prebuilt binary via cargo-binstall
cargo binstall --git https://github.com/salaryman-inc/ket ket-cli

# Or build from source (requires Rust 1.101+)
cargo build --release --locked -p ket-cli
```

Confirm the binary and inspect your local toolchain & OS sandbox primitives:

```sh
ket --version
ket doctor
```

## 2. Keep Ket Metadata Out of Git

Ket stores its graph checkpoints, audit log, and daemon descriptor in `.ket/`, and keeps private signing keys **outside** the repository under `~/.ket/keys/` (or `KET_HOME`).

Add Ket's local state directories to `.gitignore` (or `.git/info/exclude` if you prefer not to edit the repo yet):

```gitignore
.ket/
.ket-lens/
```

*(Prefer zero files inside your Git checkout? Pass `--store ../ket-store` to `ket init` and subsequent commands.)*

## 3. Initialize Ket on Your Repo

Run `ket init` from a clean Git checkout at the project root:

```sh
ket init . --actor alice
```

What just happened:
- Ket auto-detected your languages (TypeScript/TSX, Rust, Svelte, Python) and ingested every function, type, edge, and opaque asset losslessly—without rewriting any source files.
- Ket generated a post-quantum **ML-DSA-87** signing keypair for `alice` outside the repo under `~/.ket/keys/<bucket>/signer-key.json` (`0600` on Unix, current-user ACL on Windows).
- Your initial verified snapshot is now Frontier `F0`.

Verify the workspace and run your project's typechecker:

```sh
ket status
ket check .
```

## 4. Make and Land Your First Semantic Edit

Edit a source file normally in your editor, then inspect and land the change:

```sh
ket diff
ket land -m "Add input validation to checkout"
ket log
```

If another collaborator or agent concurrently edited the same symbol:
- Unrelated changes to other symbols commute and land automatically.
- True same-symbol collisions stay isolated as a typed superposition (`A ⊕ B`). Inspect both variants with `ket diff <symbol>`, collapse cleanly with `ket resolve <symbol>`, and update your working tree with `ket sync`.

## 5. Stay in Sync with GitHub / Git

Use the Git bridge whenever you want to import new commits from `origin/main` or push verified Ket Frontiers back to Git:

```sh
# Import committed changes from your Git branch into Ket
ket git-import . . --remote origin --branch main

# Bidirectional sync: import upstream commits, verify Frontier, fast-forward push if changed
ket git-sync . . --remote origin --branch main

# Or export a verified Frontier into a separate Git checkout
ket git-export . ../my-git-export
```

See [SYNC.md](../SYNC.md) for details on Git cursor tracking and native filesystem replication (`ket push` / `ket pull`).

## 6. Next Steps

- **Connect Claude Code, Cursor, or Codex:** Follow [Connecting Coding Agents](connecting-coding-agents.md) to run `ket daemon start` and `ket agent-proxy` with scoped short-lived certificates.
- **Enable project tests & team policies:** Follow [Security & Capability Policy Guide](security-capability-policy-guide.md) to configure `.ket/config.json`, OS-sandboxed test runners, red-to-green gates, and capability delegation.
- **Verify store integrity at any time:** Run `ket fsck` to check every hash-chained audit entry, signature, and checkpoint root.
