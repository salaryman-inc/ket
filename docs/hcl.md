# Review Terraform and OpenTofu declarations offline

## Install once

Install `ket` and `ket-lang-hcl` together from the same [verified release archive](signed-releases.md). On Windows keep both `.exe` files together. Put the worker beside `ket-server` as well if serving inventory. Release binaries verify the adjacent worker against the SHA-512 digest embedded at build time. The scan reports that digest in `formats`. The evidence worker uses the sandboxed `ket.plugin/v2` analysis operation. It needs no project registration or repository-provided executable.

To build the pair from trusted sources on Unix with Rust and the locked crates available locally, run these commands from the Ket source tree.

```sh
cargo build --offline --locked --release -p ket-lang-hcl
digest=$(shasum -a 512 target/release/ket-lang-hcl | cut -d ' ' -f1)
KET_BUNDLED_LANGUAGE_DIGESTS="hcl=$digest" cargo build --offline --locked --release -p ket-cli
export PATH="$PWD/target/release:$PATH"
```

This minimal build pins HCL only. For all workers use the [workspace build](../README.md#build-from-source-rust-1101). Development builds trust adjacent executables. Keep the installation outside the input.

## Compare declared actions

With the trusted pair on PATH, use the [AWS fixture](../plugins/languages/hcl/fixtures/aws) and Python 3. This copies only the two configuration files to a fresh directory. No Git metadata, Ket workspace, credentials, Terraform installation or network connection is needed.

```sh
sample=$(mktemp -d)
cp plugins/languages/hcl/fixtures/aws/*.tf "$sample/"
python3 - "$sample" <<'PY'
import json, pathlib, subprocess, sys
root = pathlib.Path(sys.argv[1])
def statement():
    report = json.loads(subprocess.check_output(["ket", "scan", str(root)]))
    assert report["status"] == "complete"
    return next(c for page in report["pages"] for c in page["changes"]
                if c["value"].get("kind") == "statement")
before = statement()
policy = root / "policy.tf"
policy.write_text(policy.read_text().replace(', "kms:Sign"', ''))
after = statement()
assert before["id"] == after["id"]
print(after["value"]["address"], before["value"]["actions"], after["value"]["actions"])
PY
```

The statement changes from `["kms:Sign", "kms:Verify"]` to `["kms:Verify"]`. Follow relationship IDs from `aws_ecs_task_definition.api` via `task_role` to the signer role, `has_policy` to the inline role policy, `has_statement` to statement 0, and `policy_resource` to the signing key. Walk the incoming edges from the changed statement to find consumers. This establishes a change to the declaration only. Effective access depends on other policies and deployment state.

For an enrolled repository use `ket inventory --at F0` then `ket inventory --from F0 --base-pin "$PIN" --at F1` with the first result's pin. The [inventory protocol](dependency-inventory.md) returns a put for the same statement ID. Restricted views omit all HCL evidence.

## Coverage

* The worker reads UTF-8 Terraform-style declarations in `.tf`, `.tofu` and `.hcl` assets, excluding `.terraform.lock.hcl`. Source stays byte-for-byte in the asset. Derived `infrastructure` rows carry a root directory, address, file and half-open UTF-8 byte offsets. IDs use the root and qualified address, independent of offsets. Statements use a zero-based ordinal, so reordering statements can change their correspondence.
* Each directory outside locally referenced children is a root. Local module paths resolve only against snapshot files. The [module fixture](../plugins/languages/hcl/fixtures/modules) shows separate call sites, variable-to-input and output references, a network rule and an unavailable remote. Traversals describe possible references. Conditions, dynamic blocks, indexed lookups, computed expressions and expansion stay in `unknown`. The worker never evaluates Terraform, initializes providers, fetches modules, or consults cloud APIs, plans or state. Scan excludes conventional state and plan names and the `.terraform` directory. Keep arbitrarily named plan files outside scan inputs.
* Statement extraction covers `aws_iam_role_policy.policy` with a direct `jsonencode` object. It exports only Allow/Deny and an allowlist of KMS actions and wildcards. Other actions, arbitrary literals, defaults, module URLs, comments and parser diagnostics stay out of evidence. Review identifiers and paths before sharing.
* Unsupported files, duplicate declarations, missing links and unknown expressions produce `hcl_unresolved`. Missing or rejected workers give `worker_unavailable` in scan or `hcl_unavailable` in inventory. Input is limited to 8 MiB per snapshot, 32 module levels and 20,000 combined module visits, declarations and references. Treat any gap as incomplete coverage.
