# Security & Capability Policy Playbook

This playbook covers practical configuration for `.ket/config.json`, capability delegation with separation of duties (`approver != author`), OS-level witness sandboxing, post-compromise excision, and signed release verification.

## 1. Capability Delegation & Separation of Duties

Ket authorizes actions by **explicit capabilities**, never by hardcoded human-only checks. Every enrolled principal (`human`, `agent`, or `ci`) or short-lived certificate carries a least-privilege capability set, and **no principal may co-sign its own patch or approve its own preview (`approver != author`)**.

### Recommended Team Role Profiles

| Principal | Suggested Capabilities | What It Can Do |
| --- | --- | --- |
| **Coding agent** (`coder-*`) | `--allowed-modules <mod>`, `--allowed-envs dev`, effect/approval gates closed | Read, check, and land pure changes inside its module scope; cannot add `EffectNet`/`EffectDb` or touch protected witnesses without an independent co-signer. |
| **Orchestrator agent** (`orch-*`) | `--allowed-modules <subset>`, `--can-issue-certs` | Mint strictly attenuated, shorter-TTL certificates for ephemeral coding workers within its own scope. |
| **Security/policy reviewer** (`sec-reviewer`) | `--can-approve-effects`, `--can-approve-protected-witnesses` | Audit and co-sign another actor's `EffectNet`/`EffectDb` additions or protected-witness changes within its scope. |
| **QA / release agent** (`release-bot`) | `--can-approve-previews`, `--can-approve-envs staging,prod` | Approve another actor's verified preview (`ket preview approve`) and promote across `staging` → `prod`. |
| **Bootstrap / team admin** | Full capabilities (initially created by `ket init`) | Enroll principals, manage policies, rotate keys, and revoke/excise compromised actors. |

### Configuring Policies via CLI

```sh
# Inspect active policy for all actors or one principal
ket policy show
ket policy show coder-1

# Enroll a dedicated security co-signer (agent or human)
ket actor keygen sec-reviewer --key ~/.ket/sec-reviewer.key --public-out sec-reviewer.pub
ket actor add sec-reviewer --role agent --public-key sec-reviewer.pub
ket policy set sec-reviewer \
  --can-approve-effects true \
  --can-approve-protected-witnesses true

# Enroll a dedicated release/QA approver for staging and prod
ket actor keygen release-bot --key ~/.ket/release-bot.key --public-out release-bot.pub
ket actor add release-bot --role ci --public-key release-bot.pub
ket policy set release-bot \
  --can-approve-previews true \
  --can-approve-envs staging,prod

# Require an independent approver before promoting into prod (enabled by default)
ket env set-approval prod true
```

Co-signing never widens a proposer's `allowedNodes`, `allowedModules`, or `allowedEnvs`. Pending patches and co-signer approvals are re-verified against live policies and revocations right before solving.

## 2. Configuring `.ket/config.json` Test Runners & Probes

Project test runners are **disabled by default** so opening an untrusted repository never executes arbitrary build scripts. After auditing the repository, add a `tests` section to `.ket/config.json` while preserving existing keys:

```json
{
  "tests": {
    "runners": {
      "vitest": ["node", "node_modules/vitest/vitest.mjs", "run"],
      "pytest": ["python", "-m", "pytest", "-q"],
      "cargo": ["cargo", "test", "--offline"]
    },
    "redToGreen": true,
    "probes": [["python", "-m", "pytest", "integration"]],
    "timeoutSeconds": 120
  }
}
```

To opt in to running configured project commands in a trusted session, set `KET_TRUST_PROJECT_RUNNERS=1` in the process running `ket check`, `ket land`, `ket serve`, or `ket serve-http`:

```sh
KET_TRUST_PROJECT_RUNNERS=1 ket serve-http . --profile agent --port 4173
```

Key guarantees:
- **`redToGreen: true`:** Requires every new inline witness and every new/modified test case (collected via structured JSON/JUnit reports from Vitest, Jest, and pytest) to fail on the base frontier and pass on the candidate.
- **`probes`:** Run asynchronously outside the workspace lock; a failing probe automatically excises the tentative patch and replays surviving changes cleanly.

## 3. OS-Level Witness Sandboxing

Both inline witnesses and configured project test runners execute inside Ket's OS-level sandbox:

| OS | Isolation Primitives |
| --- | --- |
| **Linux** | `bwrap` (bubblewrap) / `unshare -r -n` network & mount namespaces + `prlimit` memory/CPU/process caps |
| **macOS** | Seatbelt (`sandbox-exec`) filesystem & network profile + `ulimit` resource caps |
| **Windows** | Win32 AppContainer (zero network capabilities by default) + Win32 Job Objects |

Check sandbox primitive availability on your host with:

```sh
ket doctor
```

Security invariants:
- **Scrubbed environment & secret containment:** Ambient secrets and `~/.ket` private key directories are hidden from sandboxed witness processes; writes are confined to the scratch verification directory.
- **Capability-threaded network gating:** Outbound network access is blocked at the OS level unless the patch touches `EffectNet` **and** is authorized by effective capability policy (including `CertScope` attenuation) or a verified independent co-signer.
- **Fail-closed fallback:** If OS sandbox primitives are unavailable (for example, inside a locked-down container without user namespaces), Ket refuses to run witnesses rather than silently downgrading. Only bypass this in a disposable, already-isolated container using `--unsafe-unsandboxed-witnesses` or `KET_UNSAFE_UNSANDBOXED_WITNESSES=1`.

## 4. Incident Response: Revocation & Surgical Excision

If an agent or operator key is leaked or behaves maliciously:

```sh
# 1. Immediately disable the actor, withdraw pending patches, strip preview approvals,
#    and cascade-revoke every child certificate it minted
ket actor revoke compromised-agent

# 2. Surgically excise all patches authored by the actor AND every downstream patch
#    causally tainted by them, while preserving 100% of unrelated work
ket excise compromised-agent

# 3. Sync clean working files and audit store integrity
ket sync
ket fsck
```

The immutable `SHA-512` hash-chained audit log (`.ket/log.jsonl`) retains the historical public key and forensic record so `ket fsck` continues verifying the full chain offline.

## 5. Release Signing & Verification

Tagging a release (`git tag v0.2.0 && git push origin v0.2.0`) runs [`.github/workflows/release.yml`](../.github/workflows/release.yml), which builds binaries for Linux (`x86_64`, `aarch64`), macOS (`aarch64`, `x86_64`), and Windows (`x86_64`), computes `SHA512SUMS`, and supports dogfooded post-quantum **RFC 8554 / NIST SP 800-208 LMS/HSS** release attestations via `ket release keygen`, `ket release status`, `ket release sign`, `ket release verify`, `ket release rotate`, and `ket release revoke`.

### Generating, Pinning & Managing Release Keys

```sh
# Generate an RFC 8554 / SP 800-208 HSS release keypair (default: L=2, H=10/H=10, 1,048,576 leaves)
# and pin its public root into .ket/config.json
ket release keygen . --pin --out release.pub

# Inspect pinned trust roots, remaining leaf capacity, and low-leaf warnings
ket release status .

# Sign a frozen release snapshot (atomic locked + WAL-journaled leaf reservation)
ket release sign . --tag v0.2.0 --out ket-v0.2.0-attestation.json --pubkey-out release.pub

# Rotate to a fresh HSS keypair (archives old root) or revoke a compromised root
ket release rotate . --out release-v2.pub --attestation-out rotation-attestation.json
ket release revoke <key-id> .
```

### Verifying a Downloaded Release Offline

1. Verify archive integrity against `SHA512SUMS` (done automatically by `packaging/install.sh` and `packaging/install.ps1`):

   ```sh
   sha512sum -c SHA512SUMS --ignore-missing
   ```

2. Verify a signed RFC 8554 LMS/HSS release attestation completely offline—either against trust roots pinned in `.ket/config.json` or against an explicit out-of-band public key file (`--pubkey`):

   ```sh
   # Verify against pinned trust roots in .ket/config.json (rejects revoked roots)
   ket release verify ket-v0.2.0-attestation.json --repo .

   # Or verify against an explicit pinned public key file
   ket release verify ket-v0.2.0-attestation.json --pubkey release.pub
   ```

### Maintainer Notes on `KET_RELEASE_SIGNING_KEY`

- **Dry-run without a secret:** If the `KET_RELEASE_SIGNING_KEY` repository secret is not configured, `.github/workflows/release.yml` still publishes `SHA512SUMS` and runs an ephemeral `ket release keygen --levels 1 --heights 5 --lmots w8 --pin` + `ket release sign` + `ket release verify` (both `--repo` and `--pubkey`) smoke test without uploading the ephemeral key as a production signature.
- **Stateful LMS/HSS key discipline:** LMS/HSS is a **stateful** hash-based signature scheme—each one-time leaf index may be used **at most once**. Never reuse the same static `KET_RELEASE_SIGNING_KEY` JSON across two CI runs without advancing or rotating the persisted key state. Maintainers should either update/rotate `KET_RELEASE_SIGNING_KEY` immediately after each release or run `ket release sign` offline on a dedicated persistent signing host (which maintains the atomic WAL leaf reservation journal) and attach the resulting attestation and public key to the GitHub Release.
