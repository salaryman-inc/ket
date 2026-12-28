# Verification attestations and outbound workers

Ket runs locally without any verifier service. Existing unsigned verification histories export as `unattested`. An operator selects a minimum under each entry in `.ket/config.json` → `tracks.definitions`. For example, a Track named `eu-prod` might use

```json
{
  "requireApproval": true,
  "minVerificationTier": "runner_attested",
  "allowedBuilderIds": ["ket-runner://acme/*"]
}
```

The three policy values are `none`, `self_attested` and `runner_attested`. Empty builder lists impose no extra constraint. Patterns use Ket capability matching, including a single trailing path segment `/*` and descendants `/**`. Org `trackPolicies` can impose a minimum on `*-prod`. Use policy administration to relax a hosted gate. An ordinary push cannot lower it. A release without an explicit Track must satisfy all applicable minima. Use an explicit Track for registry releases in gated hosted repositories.

## Solo use and offline audits

```sh
ket provenance export . --self-attest --repo-uri ket://acme/shop --out evidence.json
ket provenance verify evidence.json --repo .
```

Export reruns local checks and signs only a successful result with a local author key. Local integration and release checks also produce evidence when the Track requires it. To register a self-attestation for hosted use, POST `{"proof": <verificationAttestation from evidence.json>}` to `/v1/repos/acme/shop/verifier/v1/self` as the enrolled author. Matching checks apply to the exact Frontier. With default hosted test policy a matching full-Frontier self-attestation can satisfy a self-attested Track push. External contributions require upstream verification.

```sh
ket provenance export --remote "$REPO" --token "$READ_TOKEN" --out hosted.json
ket provenance verify hosted.json --trusted-key ca.json --trusted-key authors.json --trusted-runner worker-public.json
```

Pin all public keys independently. A trusted signing key alone confers no runner authority. Supply only currently authorized verifier keys to `--trusted-runner`. Offline verification cannot discover revocations without updated trust material. The statement signature covers the tier and evidence together when present. The nested ML-DSA-87 signature covers `ket.verifier/v1:` followed by the lowercase SHA-512 hex digest of the compact JSON `Statement` in Rust field order. The subject binds repository, Frontier, Merkle root, author set and audit tip or evaluated state digest. Checks record typecheck success, passing witness IDs, suite transition and probe results when applicable, outages and sandbox violations. The environment fingerprint uses SHA-384 over toolchain and dependency inputs.

## Enroll and operate a worker

1. Create a dedicated ML-DSA-87 key outside the submitted workspace. Permit `canAttestVerification` in the org baseline and repository ceiling. Enroll the worker public key with an explicit actor policy granting this permission and read access to all ordinary modules. Leave author policies without it. Never share a signing key with an author. Identity and public key comparisons both apply.
2. Issue the worker a repository-scoped read-only bearer token. Keep the key and token outside dependency roots. Set `REPO` to the HTTPS repository URL including `/v1/repos/acme/shop` and inject `KET_RUNNER_TOKEN` through the service supervisor. Only loopback supports HTTP.
3. Run one worker per trust boundary on a machine with full Ket OS isolation and the required compilers.

```sh
ket runner --remote "$REPO" --key /run/ket/worker.json \
  --builder-id ket-runner://acme/linux --toolchain "$IMAGE_DIGEST"
```

Use `--once` for a single poll. The process keeps warm compiler pools and an in-memory verification cache. Optional `--dependencies DIR` uses preinstalled read-only trees under each Ket dependency fingerprint. No network installation runs. Optional `--plugins FILE` reads worker-controlled JSON language pins with SHA-512 digests. Optional `--formatters FILE` checks projected modules against worker-controlled formatter commands. Only enable `KET_TRUST_PROJECT_RUNNERS=1` after reviewing the upstream commands. Configure suites and Loop-2 probes with a policy-management token using POST `configure` and a `{"tests": ...}` body in Ket test-policy format. Reconfiguration invalidates queued evidence. A synthetic `KET_SYNTHETIC_CANARY` of at least 16 characters enables canary detection.

The worker receives projected graph data and check definitions. It refuses confidential, opaque and secret nodes. Tests run with scrubbed environments, denied networking, filesystem isolation and resource limits. Missing isolation or unavailable dependencies block required verification. The worker never needs permission to push. Set a supervisor restart policy for transport or authentication errors. Rotate tokens before expiry.

For a disconnected daemon, copy an authorized `.ket/verification/<digest>.job` to a separate worker, run `ket runner --job FILE --key KEY --builder-id ID --toolchain IMAGE`, then return the sibling `.proof` file to the same directory. Use an authenticated channel and only process jobs from the upstream operator. The daemon verifies the full input digest, current key and policy when reconciling proposals, including on reopen. A failed or missing proof leaves the gate closed.

## Hosted protocol and review

All worker operations are authenticated JSON POSTs under the repository's `/verifier/v1/`. Register and heartbeat with `{}` at `register` and `heartbeat`, then POST `{}` to `claim`. A response contains `job: null` or an ID and immutable job. Submit `{"id": "...", "proof": ...}` to `submit`. Liveness lasts 60 seconds, a lease 600 seconds, and unclaimed jobs one hour. Reclaimed leases invalidate prior signatures. Queue limits are 32 entries and 16 MiB per job. Stored jobs older than one day are pruned on enqueue.

Use the repository MCP endpoint with `tools/call`. To check a Frontier call `ket_check` with empty arguments. For changes, upload content-addressed objects through ordinary sync and pass the signed sync push envelope as `arguments.push` to `ket_check` or `ket_resolve`. Repeat while pending. Call `ket_land` with the same push to publish after all required jobs pass. The server replays and authorizes the push again before atomic publication. No compiler, witness or probe runs in the server. A plain sync push remains available for standalone workflows subject to configured gates.

An independent upstream reviewer with proposal and destination permissions can begin checks during review with `ket_check` and `{"slug":"change"}`. Only admitted patches are eligible. The server rejects stale leases and results after a revision or destination change. Completed checks can survive an append-only advance when the base and candidate graphs, selected patches, authors, policy, witnesses and tests remain identical. The response identifies the evaluated Frontier. A fresh independent approval and successful evidence on a gated hosted proposal trigger Track integration in the same metadata transaction as the last gate. The signed sync inventory remains the last client-published snapshot.

Subscribe to authenticated repository events and reconnect with `Last-Event-ID`. The `proposal.verification` event reports the evaluated subject, revision, result and retryability. `checks_failed` identifies a code or sandbox failure. Restore capacity and retry after `infrastructure_unavailable`. Security subscribers receive `security.sandbox_violation` or `security.canary_leak` without raw process output. The daemon's existing proposal journal carries local feedback and review history.
