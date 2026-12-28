# Keys and access

## Local identity

Run `ket init --actor alice` at the project root. The CLI prints the path of a new ML-DSA-87 private key under `~/.ket/keys/<checkout-hash>/signer-key.json` (legacy `human-key.json` files continue to be read automatically). The hash identifies the canonical store path. To choose a different user directory, set `KET_HOME` to an absolute path outside the workspace before initializing and use the same setting for future commands. The default store is the project directory. With a separate store, pass `--store <store-dir>` to actor, certificate and policy commands.

Key files contain plaintext secrets. Ket restricts them to mode `0600` on Unix and a current-user ACL on Windows before writing any secret bytes. Keep them on a trusted local filesystem. Use a separate OS account for untrusted tools. Processes running as you can read your files.

The repository config holds public keys, issuer trust, revocation records and policy. Protect write access to the store. Operators with that access can change trust. Native sync transfers public audit keys and history. It leaves local policy and private keys in place.

CLI land, resolve, revert, approvals, Git import and push use the local signing key. Set `KET_SIGNING_KEY` to an explicit key file for any active enrolled principal (human, agent, or CI) holding the required capabilities (`canLandLens`, `canSyncRemote`, `canApproveProposals`, etc.). New checkouts record an opaque `keyId` bucket identifier in `.ket/config.json` so moving a checkout preserves access to its enrolled key. For older checkouts moved to a new path, run `ket actor reconnect-key` (or `ket actor reconnect-key --key <path>`) to verify and bind the enrolled key without overwriting secrets.

If `ket init` finds an existing key in the default bucket (from an interrupted `ket init` or a previously moved checkout at the same path), it refuses to overwrite or silently reuse it:
- Recover an interrupted init with the existing key: `ket init --recover-key <path> --actor <actor>`
- Initialize a distinct new project at the old path without disturbing the original key: `ket init --new-identity --actor <actor>`

Ket checks the key against an active enrolled principal. Older workspaces can still read `.ket/human-key.json` or `.ket/signer-key.json` when no external key exists. Move that file to a private user directory, restrict access and set `KET_SIGNING_KEY`. Rotate any key that may have leaked.

## Enroll a principal

Generate the pair on its owner's host. Exchange only the public JSON file and confirm its contents over a trusted channel. Key generation refuses to overwrite existing files.

```sh
ket actor keygen reviewer-bot --key ~/.ket/reviewer.key --public-out reviewer.pub
ket actor add reviewer-bot --role agent --public-key reviewer.pub
ket actor list
```

The roles are `human`, `agent` and `ci`. Authorization is governed by **explicit, least-privilege capabilities** and **separation of duties (`approver != author`)**, not by role alone:

- Newly enrolled `agent` and `ci` principals start with all nodes in scope, local lens landing enabled, and effect/approval/delegation gates closed until granted via `ket policy set` or a scoped certificate.
- Newly enrolled `human` principals start with operator approval/delegation capabilities enabled and effect gates closed on their own patches.
- The initial operator created by `ket init` starts with full bootstrap capabilities and can delegate narrow permissions to any human, agent, or CI principal.
- Any independent active principal holding the matching capability (`canApproveEffects`, `canApproveProtectedWitnesses`, `canApproveProposals`, `canApproveTracks`) can co-sign patches or approve proposals—whether it is a human or a dedicated reviewer, security, QA, or release agent. Self-cosigning and self-approval are always rejected.

## Issue a scoped certificate and sub-delegate

Generate the private key on the principal's host. Transfer its public key to an authorized issuer (any active principal holding `canIssueCerts`) and the resulting certificate back to the subject. For a certificate-only principal, skip `actor add`.

```sh
ket actor keygen bot --key ~/.ket/bot.key --public-out bot.pub
ket cert issue bot --public-key bot.pub --out bot.cert --ttl 900 \
  --allowed-modules pricing,checkout --allowed-tracks dev --allowed-nodes fn_pricing_computeTax
ket cert inspect bot.cert
ket cert verify bot.cert
```

Issuing a certificate registers the issuer's public key as a trusted CA and pins the subject's public key. The signed JSON uses `ShortLivedCert` with a signed `scope` for module, track, effect, approval, and delegation limits. Existing unscoped certificates retain their original signature encoding. Inspection only decodes the claims. Verification checks issuer trust, signature, time window, revocation, pinned identity, and any ancestor certificate chain.

TTL is measured in seconds and defaults to 3600, with a maximum of 86400. Node and module lists default to `*`. The default track is the workspace's configured `tracks.defaultLanding` (for example `dev` or `main`). Use comma-separated exact IDs or module names. Scope flags include `--allow-network-effects`, `--allow-db-effects`, `--require-approval`, `--allow-protected-witness-edits`, `--can-approve-effects`, `--can-approve-protected-witnesses`, `--can-approve-proposals`, `--can-approve-tracks`, `--can-issue-certs`, `--can-land-lens`, `--can-sync-remote`, and `--can-excise-actors`. A certificate cannot widen the repository policy or its issuer's authority.

### Attenuated agent sub-delegation

An orchestrator agent granted `--can-issue-certs` can mint narrower, shorter-TTL certificates for worker agents using `--issuer-key` (and `--issuer-cert` when the orchestrator itself authenticates via certificate):

```sh
ket cert issue worker-1 --public-key worker-1.pub --out worker-1.cert --ttl 300 \
  --issuer-key orchestrator.key --issuer-cert orchestrator.cert \
  --allowed-modules pricing --allowed-tracks dev
```

Attempts to widen nodes, modules, tracks, permissions, or TTL beyond the issuer's own policy or certificate fail closed. Revoking the issuer immediately cascades to all certificates it issued.

Send the certificate with both steps of [client signing](README.md#signing-an-edit-or-conflict-resolution). The private key stays with the client. Once a certificate has been issued, even a previously enrolled principal must present the current certificate. Renew with `ket cert issue <actor> --out <actor>.cert` and repeat all desired scope flags. Renewal immediately invalidates the previous certificate. Withdraw any outstanding patches signed under an expired or superseded certificate and submit a fresh signed proposal.

## Policy, track gates, and revocation

```sh
ket policy show
ket policy set bot --allow-network-effects false --allow-db-effects false --require-approval true
ket policy set reviewer-bot --can-approve-effects true --can-approve-proposals true --can-approve-tracks staging,prod
ket policy show reviewer-bot
ket track update prod --require-approval true
ket actor revoke bot
```

Only the supplied gates change. `--allowed-nodes` accepts comma-separated IDs or a quoted `"*"`. Closed effect gates require a verified co-signature from an independent principal holding `canApproveEffects` covering the mutated nodes. Removing a protected witness requires either direct `allowProtectedWitnessEdits` or a verified co-signature from an independent principal holding `canApproveProtectedWitnesses`. Requiring approval (`--require-approval true`, legacy alias `--require-human-approval`) applies to every patch by that actor. Co-signing never overrides node, module, or track scope.

Track approval gates, `integrateFrom` source restrictions, minimum verification tiers, and secret scopes are declared under `tracks.definitions` in `.ket/config.json` and updated with `ket track create` / `ket track update <track> ...` (for example `ket track update prod --require-approval true --integrate-from staging`). Unsupported legacy policy keys such as `canApproveEnvs` or `allowedEnvs` are rejected fail-closed rather than silently ignored.

Revocation disables the actor ID, removes its active policy, invalidates issuer trust, cascade-revokes any delegated certificates it issued, withdraws its pending work, and removes its proposal approvals. The public audit key remains available for historical signatures. Enroll a new ID for a replacement key. Use `ket excise` separately if you need to remove compromised changes from the Frontier.

## Stateful release signing

```sh
ket release sign . --tag v1 --out v1.json --pubkey-out release.pub
ket release verify v1.json --pubkey release.pub
```

The default state is `lms-release-key.json` under the checkout's private key directory. Use `--key-file <path>` to share one state file across local workspaces. With legacy `.ket/lms-release-key.json` state, stop all signers, move the state and any sibling `.lock` journal together to a protected location, then specify the new path explicitly.

Ket locks the stable sibling `<key-file>.lock`, rereads the current state and durably journals the next unused leaf before atomically publishing the advanced key state. Only then can a signature be emitted. Failed output can consume a leaf. Keep the journal in place, including after crashes. Never copy, roll back, hard-link or concurrently move state, or use separate paths for the same seed. If state is uncertain, rotate to a fresh key file and distribute its trusted public key. This custom height-4 LMS demo profile has 16 leaves per key.
