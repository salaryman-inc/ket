# Inspect dependencies offline

Run `ket scan [DIRECTORY]` on a local checkout or exported directory. Add
`--rev HEAD~1` to read an older local Git revision. The default directory is
the current directory. Neither command needs a server, a Ket identity, an
enrolled repository, or a writable checkout.

This example uses the Blood worker and a local Git installation.
Use a Ket build with the matching `ket-lang-blood` companion. All project writes below are explicit
fixture setup commands.

```sh
sample=$(mktemp -d)
git init -q "$sample"
printf 'namespace shop.cart\nfn price() -> u64 { 3 }\n' > "$sample/a.blood"
printf 'namespace checkout\nfn total() -> u64 { shop.cart.price() }\n' > "$sample/z.blood"
git -C "$sample" add a.blood z.blood
git -C "$sample" -c user.name=Example -c user.email=example@example.org commit -qm original
printf 'namespace checkout\nfn total() -> u64 { 9 }\n' > "$sample/z.blood"
ket scan "$sample"
ket scan "$sample" --rev HEAD
```

The directory includes the uncommitted edit. The commit still has the call
from `total` to `price`. In Rust, pass `None` for the directory or `Some(revision)` for Git.

```rust
use ket_daemon::range::inventory::scan::{scan, Report};
use std::path::Path;

fn inspect(root: &Path) -> Report {
    scan(root, Some("HEAD"))
}
```

## Read the report

The command writes one JSON object on stdout. A `complete` or `partial`
report exits successfully. A `fatal` report has a stable error code and exits
with status 1. For example, an absent revision gives
`{"status":"fatal","error":"git_unavailable"}`. Raw parser, Git, and filesystem
errors are withheld because they can contain private data.

* `input.kind` is `directory` for current bytes, including eligible untracked
  files. This mode makes no Git cleanliness claim and never consults the index.
  A `git` input gives the resolved tree and commit IDs. A direct tree ID has
  a null commit. Compare `input.sha256` between directory and HEAD scans to
  detect differences in the selected content. It hashes compact JSON mapping
  sorted relative paths to lowercase SHA-256 file digests, before skipping
  binaries or unavailable workers. Excluded paths and file modes are outside
  this digest.
* `analysisVersion` identifies Ket. `formats` groups files by extension and
  reports the handler, worker SHA-512 where applicable, file and binary counts,
  and analysis scope. `static` covers relationships the parser can resolve.
  Runtime loading, generated code and installed dependency resolution are
  outside its scope. `asset_only` means no source parser claimed the format.
  `worker_unavailable` means the installed worker could not be used.
* `skipped` counts exclusions by reason without printing names. A pruned
  directory counts once. Normal metadata and ignore rules alone do not
  trigger `partial`. Other omissions, limited formats or inventory gaps do.
  A failed whole-graph ingest returns `fatal`.
* `pages` contains all [inventory v1](dependency-inventory.md) pages in order.
  Apply all `put` rows across the array. Each page holds at most 500 changes.
  No cursor request is needed. The shared offline pin identifies the snapshot
  locally and cannot authorize server reads or deltas.

## Trust and limits

Only scan stable local inputs with a trusted Ket installation and system Git.
Release workers must match the distribution pins. Development builds trust
adjacent worker executables. Keep the installation and temporary directory
outside the input. Source files are staged as regular data in private temporary
storage. Ket applies project ignore rules and excludes links, submodules,
special files, unsafe paths, private lenses, common credentials such as
`.env*` and private keys, and `ket.plugins`. It runs no repository handlers,
hooks, builds, probes, downloads, or dependency installers. Reports contain
dependency metadata including eligible names and paths. Review them before
sharing, since arbitrary identifiers can contain private information.

Git mode accepts local SHA-1 and SHA-256 repositories with a regular `.git` directory or
a bare repository, loose or packed refs, and locally available objects.
Use a commit or tree ID, a simple branch or tag, or ancestry such as `HEAD~1`.
Ket resolves refs in a private Git directory with source config, replacements,
credentials, protocols and lazy fetching disabled. It reads raw blobs without
checkout filters. Linked worktrees, alternate object stores and symlinked Git
metadata are unsupported. Fetch any required objects separately. For other
layouts, scan an exported directory. Allow scratch space for eligible files
and memory for the graph. The scanner does not take an atomic filesystem
snapshot of a concurrently changing directory.
