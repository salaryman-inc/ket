# Installable plugins

A single signed release can provide language, resource and storage codec capabilities. The package lifecycle is shared. Language execution uses the sandboxed ABI below. Resource and codec execution are separate protocol work in #240. Installing a package never migrates a graph or changes the representation of an existing asset.

## Local trust and installation

Obtain the publisher's public key independently. Review the publisher before adding a source. Anyone able to sign with that key can publish code processed by your local adapters.

```sh
ket plugin source add team /path/to/releases --public-key "$PUBLISHER_PUBLIC_KEY_B64"
ket plugin source list
ket init . --auto-install-plugins
ket plugin install toy@1.2.3
ket plugin list
ket plugin verify
ket plugin sync --discover --path src
ket plugin bundle ../offline
ket plugin remove toy
ket plugin source remove team
```

Use `--root DIR` on plugin commands for a different workspace. Use `--offline` to require cached artifacts. The default cache is `~/.ket/plugins/<id>/<sha512>/<file>`. An absolute `KET_HOME` overrides `~/.ket`. Keep it outside repositories. Source URLs, public keys and the last verified catalog are local to that home. Removing a workspace pin leaves shared content in place.

A source directory serves `index.json` and the named single-file artifacts. HTTP(S) base URLs work the same way, including GitHub Releases download directories. For OCI, use `oci://host/repository` and a manifest tagged `ket` with SHA-256 layers named by `org.opencontainers.image.title`. For authenticated HTTPS requests set `KET_PLUGIN_TOKEN_team` for the source named `team`. The client uses a bearer token. Avoid credentials in URLs. The reserved name `official` requires the exact publisher public key compiled in via `KET_PUBLISHER_ROOT`. Builds without an official key refuse that name. No test key is trusted by default.

## Resolution and offline use

* Init uses the local catalog, respects pinned requirements first and prompts before installation. Noninteractive runs need explicit approval. Use `ket init --offline --auto-install-plugins` to report missing matches before creating a workspace. Files without a matching handler keep the built-in fallback. Explicitly opaque paths and tracked assets keep their assigned representation.
* `install ID` selects the highest semantic version from a unique publisher. Use `ID@VERSION` to pin an earlier version. Signed extensions, media types and hex prefixes of at most 4096 bytes support discovery without executing candidates. Resolve ambiguous matches by explicitly installing a handler before init. `sync` restores the lock. Repeat `--path` for selected paths and add `--discover` to consider new formats.
* `clone --auto-install-plugins` matches signed remote language requirements against local trusted releases by ID and SHA-512. Existing `--plugin-pin` files remain supported. A checkout uses the registered adapters on demand. Use `ket checkout F0 --out ../snapshot --path src --offline` for a partial export. Supply `--plugin-root ../historical` to select another reviewed lock. The repository-wide distribution and association of locks with historical revisions belong to #242.
* Set `KET_AUTO_INSTALL_PLUGINS=1` only when you want the workspace to consider additional language adapters from all locally trusted catalogs. The adapter factory fetches a missing artifact on first use. Set `KET_OFFLINE=1` to disable package downloads. Runner operators can pass `--plugin-root DIR` to use a reviewed lock with lazy acquisition. Jobs cannot add sources. Hosted push replay uses signed nodes without requiring the adapter.
* A bundle contains the current platform's artifacts, a signed index per publisher and the portable lock. On an isolated machine add each local bundle subdirectory under its original source name with its independently verified key. Run `ket plugin --root /path/to/bundle sync` to populate the shared cache from disk. Future offline operations recheck digests. A corrupt cache entry is an error. Remove the affected cache file before restoring it from a trusted source.

## Publishing

The catalog is an array of objects with `package` and `signature`. Sign the bytes from `ket_daemon::plugins::Package::payload()`, the domain `ket.package/v1` followed by a zero byte and compact Serde JSON in declaration order. Capabilities and platform keys are sorted. Signatures are standard base64. Public keys are ML-DSA-87 base64 or `lms:` followed by base64 LMS public wire bytes. See the synthetic publisher in [the CLI integration tests](../crates/ket-cli/tests/plugins.rs).

```json
{
  "id": "toy",
  "version": "1.2.3",
  "protocol": "ket.plugin/v2",
  "semanticSchema": 1,
  "storageVersion": 1,
  "capabilities": ["language"],
  "extensions": [".toy"],
  "mediaTypes": [],
  "signatures": [],
  "platforms": {
    "any": {"file": "toy.py", "sha512": "<128 lowercase hex digits>"}
  }
}
```

Use Rust OS and architecture names such as `linux-x86_64` before the portable `any` fallback. Implementation version, ABI, semantic schema and storage version are checked independently. The versioned `.ket/plugins.lock.json` holds signed releases and source names. Machine-local paths remain in authenticated workspace configuration. Existing-workspace changes publish both files in the recovery journal.

## Language ABI

Run `ket plugin test ./toy.py --fixture one.toy` with a single lossless, span-indexed declaration. A plugin can instead return a `fixture` string in its handshake. The harness verifies parse, bind, projection and rename under the host sandbox. See the [Python fixture](../crates/ket-lang/tests/fixtures/plugin_v2.py).

Use JSON-RPC 2.0 with numeric IDs. The initial `plugin/capabilities` probe closes stdin and expects one reply. V1 retains EOF framing and the single-file methods. V2 processes one request per line and flushes each reply. Sessions are scoped to an adapter and sandbox policy. They expire after 60 seconds idle. A failed exchange discards the worker and fails the call. The next call starts a newly verified, staged worker. Do not depend on process state between requests.

* `plugin/parse_files` and `plugin/project_files` take and return a `files` array in the same order, up to 32 items. Each item uses its v1 single-file shape. V2 bind context contains the edited module, explicit target and shared resource nodes.
* Advertise `discoverTests: true` to receive `plugin/discover_tests` with language nodes. Return `cases` containing `nodeId` and a `witness` per case, with a stable ID prefixed by the package ID and a colon. The host requires one matching result from `plugin/verify` for each requested case. Changed cases must pass on the candidate and fail on the base with the candidate test node transplanted. Type errors and missing results cannot establish red evidence.
* Advertise `structuralMerge: "ket.merge/v1"` to receive `plugin/merge` with `protocol`, verified `base` and sorted `variants`. Return a `status` of `abstain`, `incompatible` or `candidate`. Candidates include `code` and `units`, one array of ordered, nonempty UTF-8 byte ranges (`start`, exclusive `end`) for the base, each variant and the candidate. The host reconstructs bytes from the inputs, checks boundaries and rebinds the declaration before resolution. Unsupported or invalid replies leave the conflict unresolved.

Measure steady-state IPC with `cargo test -p ket-lang --test plugin_v2 -- --nocapture`. It prints the mean of 500 bind calls on a generated 500-file repository after warmup.
