# Signed repository releases

A release freezes one Track or numbered Frontier under a permanent label. You can reproduce it without a running server, the source Track, or a hosting account. Publishing artifacts and managing deployments remain separate steps.

## Create and recover a release

Run these commands inside an initialized repository as an enrolled operator with `canManagePolicy`. Keep the stateful signing key and its reservation journal on durable storage outside the workspace. Give replicas the public key through an independent trusted channel.

```sh
ket release keygen --pin --out ../release.pub
ket release create winter-preview --track stable --title "Winter preview" \
  --metadata '{"channel":"preview"}' --sha512sums ../SHA512SUMS
ket release create v1.2.0 --frontier F142 --notes "Maintenance baseline"
ket release list
ket release show winter-preview
ket release verify winter-preview --sha512sums ../SHA512SUMS
ket checkout release:winter-preview --out ../preview
ket diff release:winter-preview..release:v1.2.0 --stat
ket track create lts --from release:v1.2.0
```

Omit the source to select the current repository Frontier. A Track is resolved once under the workspace writer lock. Creation verifies the audit chain and runs the existing graph, suite and applicable Track integration gates on the selected state. A Track requiring verification evidence fails closed when that evidence is unavailable.

Labels accept non-SemVer strings up to 256 UTF-8 bytes. Avoid control characters, leading or trailing whitespace and the range delimiter `..`. Use `release:<label>` to disambiguate a reference from a Track, numbered Frontier or file. An explicit Track reference uses `track:<name>`. The list, show, create and withdraw commands take literal labels. Metadata is a JSON object of strings. Treat labels and signer identities as public repository information. Keep secrets out of release records.

## Verify trust and withdraw

Registry verification checks the enrolled actor signature, HSS signature, signed history and reconstructed graph. The JSON result separates `signatureValid`, `signerTrust`, `withdrawn`, `withdrawalTrust` and `artifactVerification`. A missing or revoked trust root fails verification. Archived roots can verify historical signatures. Registry verification defaults to local pins. Use `--trust-roots FILE` or `--pubkey FILE` for independent verification. Passing `--sha512sums` checks the digest of that exact manifest file. Verify individual artifacts against the manifest separately.

```sh
ket release withdraw winter-preview --reason "Incorrect artifact bundle"
ket release verify winter-preview
ket sync
```

Withdrawal signs the original proof and reason using an active release key and an authorized enrolled actor. The label stays reserved. Recovery and verification remain available for audit. A valid signature alone says nothing about whether the version has been withdrawn. An offline replica can report only withdrawals it has received. Key rotation, revocation and capacity remain available via `release rotate`, `release revoke` and `release status`.

Existing detached `release manifest`, `release sign` and `release verify FILE` workflows retain their wire format and trust options. For an external signer, pin its public key with `ket release pin ../release.pub`, set `KET_RELEASE_SIGNING_ENDPOINT` and `KET_RELEASE_SIGNING_TOKEN`, then pass `--external-pubkey ../release.pub` on create or withdraw. The HTTPS service receives the manifest at `/v1/release/sign` with the graph digest as `commitSha` and a digest of the canonical manifest as its idempotency key. Ket verifies an exact manifest match and the returned HSS signature.

## Replication and retention

```sh
ket clone ../shared replica --trusted-key ../operator.json --release-root ../release.pub
cd replica
ket release verify winter-preview
ket checkout release:winter-preview --out ../recovered
```

Use `--release-root` once per trusted release public key. Existing replicas can use `ket release pin FILE` before pulling. The server administrator pins active signing roots independently through the repository release-roots API. An embedded public key never establishes trust. Native sync checks issuer enrollment, explicit policy restrictions, revocations and local pins. The hosted server checks the issuer's effective repository policy and active root before accepting a new proof.

The authenticated workspace state and signed sync inventory contain the registry. The repository identity is the genesis Merkle root. A domain-separated commitment in the HSS manifest's `logTipSha512` binds that identity, the selected ordered patch batches, a SHA-512 digest of the audited patches, source Track, metadata, issuer and public key. A withdrawal additionally binds the complete original proof and reason. The actor countersigns the HSS attestation. Replay starts from genesis and verifies the resulting graph digest. Cleanup retains the audit objects and chunk dependencies needed for offline replay, including after withdrawal. Security excision takes precedence and recovery fails if it requires an excised patch.

Identical records merge without duplicate events. Distinct offline claims on the same label stop sync and leave both sides intact. A stale push cannot erase a release or withdrawal. Resolve conflicting claims administratively before synchronizing those histories.

## Discovery

Authenticated hosted clients can use `GET /v1/repos/{org}/{repo}/releases` and `?label=winter-preview`. The existing POST route still accepts detached attestations. The hosted registry requires unrestricted module and secret-scope read access. Filtered sync inventories omit releases. Both the daemon and hosted MCP expose `ket_releases` with an optional `label` and the `ket://releases` resource. Local discovery returns summaries without notes, metadata or withdrawal reasons. Subscribe to daemon resource updates or replay `release.created` and `release.withdrawn` from the authenticated event stream. On a stream reset, read the registry again.
