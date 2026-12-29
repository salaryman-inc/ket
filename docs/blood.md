# Native Blood support

Ket loads the built-in Blood adapter when a project contains `.blood` files. Parsing and projection run in Rust without a compiler or additional parser dependencies. An explicit [Tier-2 pin](../plugins/blood/README.md) still selects the reviewed plugin, including its verification and test discovery. Keep the same adapter selection across replicas. Re-ingest when switching adapters because the span and namespace metadata differ.

## Compatibility

Tested on Apple Silicon macOS with [Blood 0.0.26](https://github.com/anomalyco/blood/releases/tag/v0.0.26), its adjacent standard library and clang. Install the complete release in a sandbox-readable directory on PATH. The verifier needs a POSIX `sh` to enter a project subdirectory while keeping Blood's compiler store outside the checkout. Windows verification without that shell is unsupported. Blood is pre-alpha. The adapter expects the [0.0.26 grammar](https://github.com/anomalyco/blood/blob/v0.0.26/docs/guide/language.md) and query-v2 JSON. Unsupported output, unavailable tools and refused cases block verification.

Each file is a Ket module. Its namespace directives can change within the file. The adapter retains UTF-8 byte spans, comments, whitespace, line endings and the original order. It indexes direct references, qualified paths, types and explicit dot-path functions. A move appends the declaration to the last namespace in the destination file and requalifies bound references in both directions. Use an existing destination with a namespace. A private dependency crossing namespaces, a detected local capture or a duplicate destination binding stops projection. Use a target ID to disambiguate a symbol edit. Whole-file edits match declarations by name and kind.

This is a structural parser. It does not infer receiver types for instance calls, expand macros, or bind names within interpolated strings or arbitrary destructuring patterns. Review those uses when refactoring. Impl blocks and package manifests retain their source as a unit. Use an explicit `@export("total")` and a direct `instance.exports.total(...)` call in TypeScript or Svelte for the web bridge. Ket links the caller to the exported function and records a contract assumption. Aliased exports, dynamic lookups and inferred HTTP routes are outside this bridge.

Signature hashes cover visibility, attributes, ownership, parameters, return types, constraints, `needs`, `fails`, and type definitions including `where`. The declared service mappings follow [the plugin table](../plugins/blood/README.md#editing-and-policy). Network and database effects require the respective author grant or an independent effect approver. The current policy has no separate filesystem grant, so filesystem effects require independent effect approval. A lexical `provide` block alone adds no effect.

## Verification and finality

Include `package.blood` or `workspace.blood` and local Blood dependencies. Ket supplies a minimal package for manifest-free fixtures. Verification projects Blood sources only and runs offline with the local toolchain. A warm session updates Merkle-dirty modules, removes stale files and retains the compiler store. Ket disables Blood's verdict cache to demand execution evidence on a miss in Ket's own verification cache.

Every `test "label"` and `prop "label"`, including hermetic tests with `provide`, runs synchronously unless configured as a background case. Synchronous `prop` cases use 100 seeds starting at zero for reproducible comparisons. With red-to-green enabled, Ket transplants the new or changed test onto the base. The compiler must report exactly one matching executed failure there and one matching pass on the candidate. Build errors, skipped tests, mismatched paths or names and incomplete observations cannot supply red evidence.

To run a seeded property and a model in Loop 2, configure the following under `tests` in the trusted workspace configuration. Use each fully qualified Blood case name as its ID and exactly one repository-relative path in `specFiles`. Review the project before enabling `KET_TRUST_PROJECT_RUNNERS=1`.

```json
{
  "behavioralProbes": [
    {
      "id": "demo.limit",
      "kind": "blood-property",
      "specFiles": ["value_tests.blood"],
      "targetPaths": ["value.blood"],
      "seed": 123,
      "maxExamples": 8,
      "runAsBackgroundProbe": true
    },
    {
      "id": "probe.count",
      "kind": "blood-model",
      "specFiles": ["probe/count_tests.blood"],
      "runAsBackgroundProbe": true,
      "requireOnIntegrateTracks": ["prod"],
      "allowCache": true,
      "seed": 1
    }
  ]
}
```

Configured spec files participate in protected-witness authorization. Include any separate model implementation files in the actor's `protectedWitnesses` patterns. The finality worker settles a passing patch or rolls it back on failure. A property failure can include a seed, reduced tape and replay command. For the shortest model path, emit Blood's formatted proof from an asserting `verify.spec` driver as in [the model example](../plugins/blood/README.md#verification-and-witnesses). Ket preserves reported transitions and cannot recover states from a summary alone.

Property seeds select `--seeds START:COUNT`. Model bounds belong in the spec. A model seed is a cache discriminator only. Custom commands and `maxSteps` are unsupported for these two runner kinds. Normal Loop 2 bypasses the verification cache. Seeded, cache-enabled integration gates may reuse a verdict and trace under Ket's existing isolation and network rules.

## Reproduction

With the release on PATH and `BLOOD_VERIFY_DIR` pointing at the matching source checkout's `pkg/verify`, run the compiler tests serially to avoid concurrent clang process limits.

```sh
cargo test -p ket-lang --lib blood
cargo test -p ket-lang --test blood -- --include-ignored --test-threads=1
cargo test -p ket-daemon --test blood -- --include-ignored --test-threads=1
cargo test -p ket-cli --test behavioral_probes blood_property -- --ignored
```
