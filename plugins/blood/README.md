# Blood for Ket

This Tier-2 adapter runs as an isolated Python 3 script over `ket.plugin/v2`. It targets Blood **0.0.26**. Blood is pre-alpha. Review the [language guide](https://github.com/anomalyco/blood/blob/11baf5341b77ca33f3b8c3b06b41556ec37f63e9/docs/guide/language.md), [package format](https://github.com/anomalyco/blood/blob/11baf5341b77ca33f3b8c3b06b41556ec37f63e9/docs/guide/packages.md) and [test CLI](https://github.com/anomalyco/blood/blob/11baf5341b77ca33f3b8c3b06b41556ec37f63e9/docs/guide/testing.md) before upgrading.

## Load a reviewed copy

From the Ket checkout, inspect [the script](blood.py) and [the pin](pin.json). Keep the checkout available after cloning. The CLI resolves the entry path relative to the working directory and persists an absolute local path.

```sh
shasum -a 512 plugins/blood/blood.py
ket plugin test plugins/blood/blood.py
ket clone "$ORIGIN" "$DESTINATION" --plugin-pin plugins/blood/pin.json
```

Compare the checksum with the reviewed `expectedSha512`. Conformance checks a single declaration. Clone verifies the supplied digest before activation. Embedders can pass the same `ExternalLanguagePluginPin` with an absolute entry path to `LanguageRegistry::register_external_plugin` or `ket_daemon::workspace::init_with_plugins`. Changes to the script require a new reviewed pin. No publisher or registry installation is required.

Install the [Blood release](https://github.com/anomalyco/blood/releases/tag/v0.0.26) with its adjacent standard library in a sandbox-readable location on PATH. On Apple Silicon the complete toolchain under `/opt/homebrew` worked with Seatbelt. A symlink to a restricted home or temporary directory can leave the compiler unable to read its own files. The pin authenticates the plugin script. Python and Blood are local toolchain dependencies. The host includes Blood's executable digest or absence in the adapter cache key.

## Editing and policy

Ket modules follow filenames. A file can contain multiple dotted namespaces. Parsing preserves source order, comments, CRLF, UTF-8 byte spans and a missing final newline. Edit one named declaration at a time. Use the target node ID to rename or disambiguate. The adapter indexes declarations, direct calls and type references across files. It skips comments and literal contents. It does not infer receiver types, resolve interpolation expressions or expand generated code. Ambiguous references can remain unbound. Manifests and impl blocks round-trip as source nodes.

Function contracts include parameter and return types, `needs`, `fails` and any signature predicates. Type contracts include fields, enum variants and refinements such as `type Percent = u64 where self <= 100`. The plugin normalizes trivia and substitutes the declaration name with `$self`. Caller edits carry contract assumptions. A concurrent contract change can therefore raise a causal conflict while an independent body edit preserves that assumption.

Only declared service paths produce capability edges. Ket applies its existing author and independent co-signer policies to those edges.

| Service in a function's needs list | Edge |
| --- | --- |
| `std.sys.Net`, `http.Client`, `std.net.*` | EffectNet |
| `sql.Db`, `std.sys.Db`, `std.sql.*`, `std.db.*` | EffectDb |
| `std.sys.Fs`, `std.sys.Env` | EffectFs, EffectEnv respectively |

The prefix families are policy mappings. Blood determines which services exist in the package. No effects are inferred from function names, strings, body calls or unrelated custom services.

## Verification and witnesses

The adapter stages projected `.blood` files in fresh scratch space and runs `blood check` with local toolchain selection. Include a root `package.blood` or `workspace.blood` and local dependencies. For a manifest-free fixture it supplies a minimal package named `ket`. External dependency downloads and non-Blood build inputs are unavailable. Missing tools, timeouts and compiler failures block verification.

Ket discovers each `test "…"` as a separate witness. For each requested case the adapter adds a unique tag in scratch and runs `blood test --tag TAG`. It requires a single executed pass or failure with matching exit status. Skipped, refused or ambiguous results cannot satisfy red-to-green. With that policy enabled, Ket transplants a new or changed test node onto the base and requires it to fail there and pass on the candidate. A base that cannot compile provides no red evidence.

Seeded tests retain Blood's reported seed, reduced tape and replay command. For [finite models](https://github.com/anomalyco/blood/tree/11baf5341b77ca33f3b8c3b06b41556ec37f63e9/pkg/verify), use an asserting driver or explicitly assert the verdict. To include the shortest reported state path, use a Statechart model and emit the proof on failure.

```blood
let g = sp.try_explore(.{ name: "limit" })
if g.verdict is verify.Proof.Violated { .. } {
    std.test.fail_msg(sp.format_proof("limit", g.verdict.clone(), .None))
}
g.verdict.assert_proved()
```

Ket preserves the raw diagnostic and parses numbered transitions into counterexample steps. A summary-only assertion cannot supply missing states. These cases use Ket's witness path. No separate probe scheduler is installed.

## Reproduce

```sh
python3 -B plugins/blood/test_blood.py
cargo test -p ket-lang --test blood
cargo test -p ket-daemon --test blood
# With Blood 0.0.26 on PATH and its source checkout available
export BLOOD_VERIFY_DIR="$BLOOD_CHECKOUT/pkg/verify"
cargo test -p ket-lang --test blood -- --ignored
cargo test -p ket-daemon --test blood -- --ignored
```

The Python tests simulate malformed runner summaries and remove PATH for the missing-tool case. Default Rust tests exercise real Ket with source fixtures, including synthetic service paths. The ignored tests execute Blood in Ket's sandbox, including a local copy of the upstream verify library and signed landing attempts.
