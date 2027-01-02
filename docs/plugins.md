# Installable plugins

A single signed release can provide language, resource, storage codec and test runner (`test_runner`) capabilities. The package lifecycle is shared. Language execution uses the sandboxed ABI below. See [resource plugins](resource-plugins.md) for bounded reads, semantic edits and recoverable chunk recipes, and [test runner plugins](test-runner-plugins.md) for the independent `ket.test-runner/v1` contract, conformance testing, batching, warm workers and Cargo artifact reuse. Installing a package never migrates a graph or changes the representation of an existing asset.

## Local trust and installation

Obtain the publisher's public key independently. Review the publisher before adding a source. Anyone able to sign with that key can publish code processed by your local adapters.

```sh
ket plugin source add team /path/to/releases --public-key "$PUBLISHER_PUBLIC_KEY_B64"
ket plugin source list
ket init . --auto-install-plugins
ket plugin install toy@1.2.3
ket diff
ket land -m "Declare toy"
ket plugin list
ket plugin verify
ket plugin sync --discover --path src
ket plugin bundle ../offline
ket plugin remove toy
ket plugin source remove team
```

Use `--root DIR` on plugin commands for a different workspace. Use `--offline` to require cached artifacts. The default cache is `~/.ket/plugins/<id>/<sha512>/<file>`. An absolute `KET_HOME` overrides `~/.ket`. Keep it outside repositories. Source URLs, public keys and the last verified catalog are local to that home. Removing a workspace pin leaves shared content in place.

A source directory serves `index.json` and the named single-file artifacts. HTTP(S) base URLs work the same way, including GitHub Releases download directories. For OCI, use `oci://host/repository` and a manifest tagged `ket` with SHA-256 layers named by `org.opencontainers.image.title`. For authenticated HTTPS requests set `KET_PLUGIN_TOKEN_team` for the source named `team`. The client uses a bearer token. Avoid credentials in URLs. The reserved name `official` requires the exact publisher public key compiled in via `KET_PUBLISHER_ROOT`. Builds without an official key refuse that name. No test key is trusted by default.

## Review requirements

An initialized workspace tracks a single UTF-8 file named `ket.plugins`. It combines the manifest with the resolved lock so they land together. It is an ordinary inline Asset in the Frontier graph. The graph root, signed changes, Track approval rules, audit log, recovery and repository read permissions cover it. Keep it out of ignore rules. A workspace without the file keeps its existing built-in handlers and authenticated legacy pins.

```sh
ket plugin install toy@1.2.3
ket diff ket.plugins
ket land -m "Use toy 1.2.3"
ket plugin show
ket plugin show --track stable
ket plugin resolve verify --path src
ket plugin resolve project --frontier F0 --path src --offline
ket checkout track:stable --out ../stable --path src
```

* Use `install` again for an upgrade or `remove ID` for removal. These write a proposal into the working tree. Review all pending edits before landing. `list` shows the draft and `show` reads committed data. To migrate `externalPlugins`, run `ket plugin import` with trusted catalogs available. It requires an exact local artifact digest, language capability and extensions. Review and land the resulting file. Keep the legacy pins available for older revisions.
* Before init, `install` and `sync --discover` can seed the local v1 lock. Init prompts before activating discovered packages or accepts `--auto-install-plugins`. A supplied portable file fixes selection. After init, discovery suggests install commands. Adding a catalog never changes a reviewed assignment. An existing Asset stays an Asset. Removing a required language needs an explicit representation change first.
* Use `ket plugin sync --path src` to warm projection dependencies. `ket plugin verify` checks the complete active lock offline. Clone, sync projection, checkout and runner jobs read the selected graph. `--plugin-root` is a legacy fallback. An offline checkout can omit unrelated packages. `KET_OFFLINE=1` disables artifact retrieval. Generic graph transfer and server replay do not need package execution.
* `ket plugin bundle ../bundle` exports the committed contract, v1 lock, signed indexes and verified host artifacts. On a disconnected machine, register each local `../bundle/SOURCE` with its independently verified key and original name, then run `ket plugin --root ../bundle sync` to copy from disk. Subsequent operations can use `--offline`. A corrupt cache entry fails verification. Remove that file before restoring it.
* See [the client protocol](plugin-requirements.md) for operation selection, trust policy, event cursors and authorized mirrors.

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

Use Rust OS and architecture names such as `linux-x86_64` before the portable `any` fallback. Implementation version, ABI, semantic schema and storage version are checked independently. The legacy `.ket/plugins.lock.json` stores bootstrap requirements. Portable workspaces read the tracked contract for each revision.

## Language ABI

See [standalone language workers](language-plugins.md) for the source model, compatibility, test registry and migration procedure.

Run `ket plugin test ./toy.py --fixture one.toy` with a single lossless, span-indexed declaration. A plugin can instead return a `fixture` string in its handshake. The harness verifies parse, bind, projection and rename under the host sandbox. See the [Python fixture](../crates/ket-lang/tests/fixtures/plugin_v2.py).

Use JSON-RPC 2.0 with numeric IDs. The initial `plugin/capabilities` probe closes stdin and expects one reply. V1 retains EOF framing and the single-file methods. V2 processes one request per line and flushes each reply. Sessions are scoped to an adapter and sandbox policy. They expire after 60 seconds idle. A failed exchange discards the worker and fails the call. The next call starts a newly verified, staged worker. Do not depend on process state between requests.

* `plugin/parse_files` and `plugin/project_files` take and return a `files` array in the same order, up to 32 items. Each item uses its v1 single-file shape. V2 bind context contains the edited module, explicit target and shared resource nodes.
* Advertise `discoverTests: true` to receive `plugin/discover_tests` with language nodes. Return `cases` containing `nodeId` and a `witness` per case, with a stable ID prefixed by the package ID and a colon. The host requires one matching result from `plugin/verify` for each requested case. Changed cases must pass on the candidate and fail on the base with the candidate test node transplanted. Type errors and missing results cannot establish red evidence.
* Advertise `structuralMerge: "ket.merge/v1"` to receive `plugin/merge` with `protocol`, verified `base` and sorted `variants`. Return a `status` of `abstain`, `incompatible` or `candidate`. Candidates include `code` and `units`, one array of ordered, nonempty UTF-8 byte ranges (`start`, exclusive `end`) for the base, each variant and the candidate. The host reconstructs bytes from the inputs, checks boundaries and rebinds the declaration before resolution. Unsupported or invalid replies leave the conflict unresolved.

Measure steady-state IPC with `cargo test -p ket-lang --test plugin_v2 -- --nocapture`. It prints the mean of 500 bind calls on a generated 500-file repository after warmup.

See [Changing a tracked handler](plugin-migrations.md) for preview, schema upgrades, retirement and compensating rollback.

See [Reading history across plugin changes](plugin-history.md) for historical diffs, attribution and disposable indexing.
