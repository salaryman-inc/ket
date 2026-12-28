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

## Enterprise scope custody

Scope managers can add external recipients or configure recovery while they can still open the current epoch. These features are optional for both secrets and confidential code scopes. Keep a trusted backup of the signed keyring and public registry. An actor-only manifest retains its original signed representation until a lifecycle change. Older clients cannot verify manifests with new signed fields.

### External recipients and workload execution

An administrator supplies a trusted local adapter. Use an absolute path outside the checkout. Ket never resolves executable paths from the keyring. A public recipient descriptor such as `{"kind":"awsKms","keyId":"production-root"}` selects a locally pinned key. Other kinds are `gcpKms`, `azureKeyVault`, `vaultTransit`, `pkcs11` and `fido2`. Key IDs must be unique within a scope and appear in audit exports. Keep tokens, PINs and credential-bearing URLs out of descriptors.

```sh
ket secret grant-external secrets/prod --recipient /etc/ket/prod.json --provider /opt/ket/wrap
ket secret run --track prod --external-key production-root --provider /opt/ket/wrap \
  --key-file /run/ket/workload-signing.json -- ./deploy
ket secret revoke-external secrets/prod production-root --provider /opt/ket/wrap
```

Ket supplies a Rust `DekProvider` trait and a subprocess protocol. Deploy your own adapter for your vendor SDK or token. The adapter is trusted with plaintext DEKs. Restrict its permissions, pin the recipient kind and key ID, set request timeouts, and avoid logging inputs or outputs. Use an ephemeral OIDC or SPIFFE identity inside the adapter for the organization’s KMS policy. Ket independently requires an active enrolled signing identity with effective scope permission for the audit signature. A workload can use a short-lived enrolled identity without a local ML-KEM private key. The store must be writable to record successful unwraps. The server holds no provider credentials.

Each invocation reads one JSON object from stdin until EOF. The fields are `version` (1), `operation` (`wrap` or `unwrap`), `recipient` (the descriptor), `aad` and `input` (standard base64). Authenticate the exact AAD bytes using the provider’s authenticated encryption or encryption context on both operations. They bind workspace, scope, epoch, kind and key reference. If the device cannot authenticate this context, fail closed or use a hardware-protected authenticated envelope. On wrap, return an opaque ciphertext for the 32-byte input. On unwrap, authenticate before returning the 32-byte DEK. Write only the base64 result to stdout and exit zero on success. Errors must exit nonzero. Ket checks the context before dispatch and verifies a context-bound key commitment after unwrap.

Supply `--provider` to `secret revoke`, `secret revoke-external` and `secret recover` when any external recipients remain. Rotation rewraps a fresh key for those recipients. A missing or failing provider leaves the prior keyring intact. Provider-based execution accepts only current-epoch values.

### Prepare and perform recovery

Enroll each officer’s signing identity and register their bound public encryption key with `ket secret register-key`. The scope manager must have current key access and `canManageScopes`. Choose between 2 and 255 distinct custodians and a threshold of at least 2. Custodians need no ordinary read grant.

```sh
ket secret configure-recovery secrets/prod --threshold 2 --custodian bob,carol,dave
```

Ket uses Shamir sharing over GF(256) through `vsss-rs`. It independently seals each indexed share to its custodian’s ML-KEM-1024 key. Custodians should verify the workspace, scope and intended operator before approving. When an operator loses their encryption key, they need their enrolled signing identity, current scope membership, read permission and `canRotateDeks`. Generate a replacement key outside the workspace and send only the public file to the custodians.

```sh
ket secret keygen alice --signing-key /secure/alice.sign \
  --key /secure/replacement.key --public-out /secure/replacement.pub
```

Each officer runs the following command independently using their own local signing and encryption keys. Change the output filename for each officer. Share only the signed approval file with the operator.

```sh
ket secret approve-recovery secrets/prod --target-public-key /secure/replacement.pub \
  --out /secure/bob.approval
ket secret recover secrets/prod --encryption-key /secure/replacement.key \
  --approval /secure/bob.approval --approval /secure/carol.approval
```

Approvals contain a share sealed to the target and an ML-DSA-87 signature over that envelope and the active scope context. They expire when the epoch or recipient configuration changes. Protect and delete them after use. Recovery verifies distinct active custodians and the reconstructed key commitment, restores the operator’s wrap for the recovered epoch, and commits a new epoch with fresh shares in the same atomic keyring write. Keep using the replacement key via `--encryption-key` or `KET_ENCRYPTION_KEY`. Other scopes retain their prior wraps. Recover them separately if needed. This operation cannot restore a lost signing identity or recover a scope that had no recovery group.

Rotate underlying credentials and set their new values promptly. Existing ciphertext stays on its original epoch and appears as `NeedsRotation`. A DEK rotation cannot undo earlier disclosure. Replace departing custodians before revocation if removing them would leave fewer than the threshold.

### Offline verification and audit

`ket fsck` and `ket doctor` check the signed manifest, genesis workspace, public key bindings, recipient consistency, recovery parameters and lifecycle signatures without invoking an adapter. Offline checks cannot establish that a hardware key is available or that an encrypted share decrypts. Test recovery in an isolated synthetic workspace.

`ket secret audit --json` includes `lifecycle`. Workspace SLSA exports include the same signed events under `ketAudit.keyLifecycle`. Events record scope creation, grants, revocations, rotations, recovery configuration, recovery, external unwrap references and shredding. They contain public identifiers and signatures, with no shares, provider credentials or DEKs. Older changes are not backfilled. Archive signed exports independently to detect rollback of an entire local store.

## Private hosted lenses and proposals

A private lens is a proposal with a random `lenses/<id>` handle. The title,
intent, paths, code and Frontier bases live inside signed AES-256-GCM
checkpoints. Keep local drafts, private keys and checkout directories outside
public source trees. Anyone with access to the local plaintext can copy it.

1. Enroll the participants' ML-DSA-87 public keys and policies locally and on
   the hosted repository. Give the creator `canManageScopes` and, for agent
   grants, `canIssueCerts`. Configure a repository token in `KET_REMOTE_TOKEN`.
   Use a separate identity, read-only repository token and fresh key pair for
   each agent assignment. Restrict the agent's readable modules and nodes.
2. On each recipient's host, use `ket secret keygen bob --signing-key bob.key
   --key bob.kem --public-out bob.kem.pub` with that recipient's own identity.
   Share only the public file. Use `--kem bob.kem` before the subcommand on
   Bob's client. The creator can use the checkout's default encryption key.
3. Prepare a local draft using the same text changes as `ket_check`. For example,
   save the following as `../draft.json` for a project containing `a.py`.

```json
{
  "name": "Pricing review",
  "intent": "Check rounding before launch",
  "changes": [{"file":"a.py","code":"def price():\n    return 42\n"}]
}
```

Run these commands from a synced store. Replace the shell variables with the
scope and revision returned by the corresponding command.

```sh
url=https://ket.example/v1/repos/acme/app
ket private-lens --url "$url" create ../draft.json --recipient bob.kem.pub --agent qa.kem.pub --ttl 900
ket private-lens --url "$url" list
ket private-lens --url "$url" show "$scope"
ket private-lens --url "$url" --kem qa.kem checkout "$scope" ../qa-view
ket private-lens --url "$url" --kem qa.kem checkpoint "$scope" ../qa-view
ket pull . "$url"
ket private-lens --url "$url" rebase "$scope"
ket private-lens --url "$url" integrate "$scope" --expected "$revision" --cosigner-key ../reviewer.key
ket push . "$url"
```

Each command uses the current participant's credentials. Edit the text files
between checkout and checkpoint. The checkout uses the actor's filtered graph,
interface stubs and redacted environment schema. Ordinary lens landing rejects
private checkouts. For surgical or multi-file edits, submit the complete revised
draft with `rebase "$scope" --draft ../draft.json --expected "$revision"`.
Creation and rebase run local `ket_check`. Repeat pull and rebase after each
public advance. Conflicting public targets, stale private revisions and failed
checks stop publication. Reconcile conflicts against the latest public source
before creating a replacement proposal. The text workflow excludes deletion-only
drafts and direct changes to secret or confidential nodes.

Integration requires an active permanent recipient with `canDeclassify` and
ordinary landing permissions. Use `ket policy set alice --can-declassify true`
and grant the corresponding hosted policy within the organization ceiling.
Older policies default to denied. An independent co-signature is mandatory when
approval policy requires it. Omit `--cosigner-key` when approval is optional.
Use a trusted signing environment for co-signing. The default releases one
verified patch. `--no-squash` releases each independent final change in order,
so a later verification failure can leave earlier changes landed locally.
Both modes keep exploratory checkpoints encrypted. The public signature covers
the terminal envelope digest, which links to the signed author history.

The dedicated `GET/POST /v1/repos/{org}/{repo}/private-lenses` endpoint transfers
the signed chain and its single-scope keyring. The host sees random handles,
participants, public keys, wrapped keys, sizes and timing. It verifies the
issuer, recipient bindings, expiration, signatures, tenant and parent digests.
Public sync, object indexes, proposals, MCP and SSE omit these records.
Agent certificates use the issuer-signed keyring to bind the tenant, scope,
ML-DSA and ML-KEM keys and deadlines. They convey no general repository or
secret-scope authority. TTL is capped by organization policy and 24 hours.
A successful public sync seals the encrypted archive and ends hosted agent
access atomically. Permanent recipients retain audit access. Expiry cannot
recall copies of keys or plaintext previously obtained by an authorized client.
