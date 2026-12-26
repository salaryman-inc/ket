# Keys and access

## Local identity

Run `ket init --actor alice` at the project root. The CLI prints the path of a new ML-DSA-87 private key under `~/.ket/keys/<checkout-hash>/human-key.json`. The hash identifies the canonical store path. To choose a different user directory, set `KET_HOME` to an absolute path outside the workspace before initializing and use the same setting for future commands. The default store is the project directory. With a separate store, pass `--store <store-dir>` to actor, certificate and policy commands.

Key files contain plaintext secrets. Ket restricts them to mode `0600` on Unix and a current-user ACL on Windows before writing any secret bytes. Keep them on a trusted local filesystem. Use a separate OS account for untrusted tools. Processes running as you can read your files.

The repository config holds public keys, issuer trust, revocation records and policy. Protect write access to the store. Operators with that access can change trust. Native sync transfers public audit keys and history. It leaves local policy and private keys in place.

CLI land, resolve, revert, approvals, Git import and push use the local human signer. Set `KET_SIGNING_KEY` to an explicit key file for another enrolled human. New checkouts record an opaque `keyId` bucket identifier in `.ket/config.json` so moving a checkout preserves access to its enrolled key. For older checkouts moved to a new path, run `ket actor reconnect-key` (or `ket actor reconnect-key --key <path>`) to verify and bind the enrolled key without overwriting secrets.

If `ket init` finds an existing key in the default bucket (from an interrupted `ket init` or a previously moved checkout at the same path), it refuses to overwrite or silently reuse it:
- Recover an interrupted init with the existing key: `ket init --recover-key <path> --actor <actor>`
- Initialize a distinct new project at the old path without disturbing the original key: `ket init --new-identity --actor <actor>`

Ket checks the key against the enrolled human identity. Older workspaces can still read `.ket/human-key.json` when no external key exists. Move that file to a private user directory, restrict access and set `KET_SIGNING_KEY`. Rotate any key that may have leaked.

## Enroll a person or service

Generate the pair on its owner's machine. Exchange only the public JSON file and confirm its contents over a trusted channel. Key generation refuses to overwrite existing files.

```sh
ket actor keygen bob --key ~/.ket/bob.key --public-out bob.pub
ket actor add bob --role human --public-key bob.pub
ket actor list
```

The roles are `human`, `agent` and `ci`. Only enrolled humans can co-sign patches or approve previews. CI uses agent privileges. Direct enrollment permits client-signed edits without a certificate. New enrollments start with all nodes in scope and both effect gates closed. The initial human created by `ket init` has both gates open.

## Issue a scoped certificate

Generate the private key on the agent host. Transfer its public key to the operator and the resulting certificate back to the agent. For a certificate-only agent, skip `actor add`.

```sh
ket actor keygen bot --key ~/.ket/bot.key --public-out bot.pub
ket cert issue bot --public-key bot.pub --out bot.cert --ttl 900 \
  --allowed-modules pricing,checkout --allowed-envs dev --allowed-nodes fn_pricing_computeTax
ket cert inspect bot.cert
ket cert verify bot.cert
```

Issuing a certificate registers the local human's public key as an issuer and pins the agent's public key. The signed JSON uses `ShortLivedCert` with a signed `scope` for module, environment, effect and approval limits. Existing unscoped certificates retain their original signature encoding. Inspection only decodes the claims. Verification checks issuer trust, signature, time window, revocation and the pinned identity.

TTL is measured in seconds and defaults to 3600, with a maximum of 86400. Node and module lists default to `*`. The default environment is `dev`. Use comma-separated exact IDs or module names. The flags `--allow-network-effects`, `--allow-db-effects` and `--require-human-approval` apply to this certificate. A certificate cannot widen the repository policy. Resolution targets `dev`. The server checks the actual bound nodes and modules and rechecks pending certificates before solving.

Send the certificate with both steps of [client signing](README.md#signing-an-edit-or-conflict-resolution). The private key stays with the client. Once a certificate has been issued, even a previously enrolled agent must present the current certificate. Renew with `ket cert issue bot --out bot.cert` and repeat all desired scope flags. Renewal immediately invalidates the previous certificate. Withdraw any outstanding patches signed under an expired or superseded certificate and submit a fresh signed proposal.

## Policy and revocation

```sh
ket policy show
ket policy set bot --allow-network-effects false --allow-db-effects false --require-human-approval true
ket policy show bot
ket actor revoke bot
```

Only the supplied gates change. `--allowed-nodes` accepts comma-separated IDs or a quoted `"*"`. Closed effect gates require a verified human co-signature for the corresponding network or database edge. Requiring human approval applies to every patch. Co-signing never overrides node, module or environment scope.

Revocation disables the actor ID, removes its active policy, invalidates issuer trust, withdraws its pending work and removes its preview approvals. The public audit key remains available for historical signatures. Enroll a new ID for a replacement key. Use `ket excise` separately if you need to remove compromised changes from the Frontier.

## Stateful release signing

```sh
ket release sign . --tag v1 --out v1.json --pubkey-out release.pub
ket release verify v1.json --pubkey release.pub
```

The default state is `lms-release-key.json` under the checkout's private key directory. Use `--key-file <path>` to share one state file across local workspaces. With legacy `.ket/lms-release-key.json` state, stop all signers, move the state and any sibling `.lock` journal together to a protected location, then specify the new path explicitly.

Ket locks the stable sibling `<key-file>.lock`, rereads the current state and durably journals the next unused leaf before atomically publishing the advanced key state. Only then can a signature be emitted. Failed output can consume a leaf. Keep the journal in place, including after crashes. Never copy, roll back, hard-link or concurrently move state, or use separate paths for the same seed. If state is uncertain, rotate to a fresh key file and distribute its trusted public key. This custom height-4 LMS demo profile has 16 leaves per key.
