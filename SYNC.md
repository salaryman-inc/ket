# Git and native Ket sync

## Working with a Git branch

Use a trusted Git checkout and the same project root for both Git and Ket. For a new Ket store, initialize once from a clean checkout at the common base. Keep `.ket/` out of Git, including the local private key. A separate store outside the checkout is convenient.

```sh
ket init ./project --store ../ket-store
ket git-import ./project ./project --store ../ket-store
ket git-import ./project ./project --store ../ket-store --remote origin --branch main
ket git-sync ./project ./project --store ../ket-store --remote origin --branch main
```

An existing Ket workspace can also use a separate checkout. Omit `--store` when the source directory already contains the Ket store. To start with a new local Git repository, run `ket git-export <src-dir> <git-dir>`. It creates a commit only when the tree changes and fast-forwards the checkout. Configure a remote and publish the initial branch with Git before running `git-sync`.

- `git-import` reads local HEAD by default. Use `--branch` for a local branch or `--remote` to fetch a configured remote branch (default `main`). Git credentials and branch permissions apply.
- The first import compares committed files against Ket genesis. Later imports compare the last synchronized tree with the incoming tip. One cursor per checkout in `.ket/git-*.json` records the SHA, Frontier ID, and Git-side semantic base. Use a separate checkout for each independent branch. Rewritten history stops the import.
- The bridge aligns symbols by language and kind, then unique module/name, name, body and signature matches. Ambiguous unmatched symbols become removals and additions. The bridge remaps references, edges and signatures and records source layout changes in the signed patch. The import intent identifies the Git range and base Frontier. The local signing key (any active enrolled principal holding `canSyncRemote`) signs the import under its existing capability policy.
- Changes to separate symbols advance independently of concurrent body conflicts. Conflicting body or contract edits remain as Ket superpositions. Use [signed resolution](README.md) and repeat the command. Competing renames, moves, additions and delete/edit races return structural errors. Verification failures and pending patches block publication.
- `git-sync` defaults to `origin/main`. It fetches, imports and verifies the Frontier, then pushes only a changed tree with a normal fast-forward push. Git receives the Frontier ID, graph root and signed log tip in the commit message. A rejected push can be retried. The working files, local branch and index stay untouched. Use Git to update the checkout when ready.
- Ket language adapters determine which source files are represented. Only changed projections are written on sync. Other tree entries, including binary files and links, stay in Git. A changed module uses the adapter's formatting. Use UTF-8 paths and keep reserved directories such as `.ket` out of the committed tree.

## Native filesystem transport

```sh
ket push ./src /shared/project.ket
ket pull ./empty-replica /shared/project.ket
ket open ./empty-replica ./review
```

Use a dedicated, trusted directory outside the project. Push requires an active enrolled signing key holding `canSyncRemote` (granted by default to the operator key from `ket init` and delegatable to any agent via `ket policy set <actor> --can-sync-remote true`). Pull into an empty directory to bootstrap a read-only replica. An empty key registry trusts the first signed inventory from this directory. Subsequent pulls require a known signer and reject key substitutions. Protect access to the store as you would protect access to the entire project history. Only public keys are replicated. Local private keys, capability policies, webhook configuration and working files stay local.

Protocol v1 stores immutable JSON objects under `objects/<first two hex digits>/<SHA-384>.json`. A signed `HEAD` contains the signer ID, inventory digest and ML-DSA-87 signature over `ket-sync-v1:<digest>`. The inventory links genesis and latest checkpoint manifests, public keys, frontier boundaries, and the ordered addresses of the signed audit entries. Each entry carries the causal patch ID, parents and operations, so it doubles as the DAG node. Checkpoint headers address individual semantic node blobs. Binary assets use their own SHA-384-addressed .bin objects. Sequential packs are rebuilt locally.

Push serializes writers via exclusive creation of `LOCK` and publishes HEAD last by atomic replacement. After an interrupted process, check that no writer is active before clearing a stale lock. Pull checks object hashes, signatures, the log chain, checkpoint roots and replayed graph before advancing. Both commands require a settled history without excisions and reject divergent histories. The transport supports bootstrap and fast-forward replication on a local or mounted filesystem. Network daemons and merging divergent native logs are outside v1.
