# External Proposals on ket-server

A contributor needs a repository read credential, a grant for the destination Track and a local signing key. The upstream operator keeps all write, review, policy and verifier credentials. The server accepts the same canonical public bytes as [offline exchange](tracks-proposals-and-workflows.md#signed-offline-proposals). It never checks out the contributor's repository or executes its code.

## Set up an upstream

Publish the initial signed inventory and Track topology first. Choose a review Track such as `prod` that accepts direct Proposals. The default landing Track and Tracks requiring lineage through another Track cannot accept a new external patch directly. Use a repository containing only material the outside principal may read for a full clone. Set explicit enrolled read policies for restricted agents. A read token alone inherits repository read permissions.

Use HTTPS and set `REPO=https://ket.example/v1/repos/acme/app`. All paths below are relative to that URL. Except for the event stream, intake requests use POST with JSON and standard repository authentication. Use a separate actor for each person or agent.

1. As server administrator, issue a short-lived repository token at `/tokens` with `{"actorId":"alice","canWrite":false,"canManagePolicy":false,"ttlSecs":3600}`. Explicitly set both permissions. Give Alice only this token and a separately authenticated public key or CA pin for the published history.
2. Enroll an upstream reviewer with full repository read access, `canApproveProposals`, matching `canApproveTracks`, and `canLandLens` for admission. Use a write token for this actor. The upstream approver signs locally with an enrolled long-lived key. The owner, source signer and patch authors cannot approve the contribution.
3. [Enroll an independent outbound worker](verifier.md#enroll-and-operate-a-worker) and configure upstream tests. Keep worker keys and credentials out of project directories. Use a separate worker per trust boundary with OS isolation and no upstream secrets in test commands. Restricted graphs fail closed.
4. With a repository write token that also has policy-management authority, replace the grant map. Intake starts disabled. Each actor receives only the listed destinations. An empty map disables new submissions and contributor feedback. Reject outstanding work separately to close it.

```sh
curl -fsS "$REPO/intake/configure" -H "Authorization: Bearer $POLICY_TOKEN" \
  --json '{"grants":{"alice":["prod"],"agent-a":["prod"]}}'
```

## Contribute from an independent checkout

Set `KET_REMOTE_TOKEN` to the read credential in the contributor environment. Use an independent key home. The explicit actor and trust pin let the clone create a local signer without logging in as an upstream writer.

```sh
ket clone "$REPO" checkout --actor alice --trusted-key upstream.pub.json
cd checkout
# Edit public files, then record the change locally.
ket land
ket proposal create rates --base prod p_1_alice
ket proposal submit rates --to origin --target prod
```

Use actual landed patch IDs. Save the returned hosted `slug`, `revision` and `cursor`. A repository URL also works for `--to`. To replace the revision, land the follow-up locally, then submit the complete selection in signed order.

```sh
ket proposal revise rates --expected-revision 1 p_1_alice p_2_alice
ket proposal submit rates --to origin --target prod
```

An exact retry returns the current receipt. Only the original authenticated actor may advance the same source key and slug on the original destination. A higher signed revision cancels the old review and worker lease. A closed submission requires a new local slug.

## Agent and HTTP clients

Export with `ket proposal export rates --out rates.json`. Keep the string byte-for-byte intact. A registered agent can forward another author's signed offer with its own scoped read token and grant. The agent owns the submission. The patch author and key fingerprint remain separate. An unenrolled contributor uses its own actor name as the bundle source.

```ts
import { readFile } from "node:fs/promises";
import { hostedProposals } from "@ket/agent";

const client = hostedProposals(process.env.REPO!, process.env.KET_REMOTE_TOKEN!);
const receipt = await client.submit(await readFile("rates.json", "utf8"), "prod");
const update = await client.status(receipt.slug, receipt.cursor);
```

Use `tools/call` on `/mcp` with the same arguments as these HTTP operations.

| MCP tool | HTTP path | JSON arguments |
| --- | --- | --- |
| `ket_proposal_submit` | `/intake/submit` | `{"repository":"acme/app","target":"prod","bundle":"<canonical JSON string>"}` |
| `ket_proposal_status` | `/intake/status` | `{"slug":"external-…","after":3}` |

For live feedback, GET `/intake/{slug}/events` with the same credential. Supply `Last-Event-ID: 3` or `?since=3` to resume after sequence 3. The server permits 32 simultaneous intake streams per repository per process, wakes scoped subscribers promptly on committed changes (including across SQL replicas via transaction-safe intake wake sequences without entering the bounded repository event outbox) with a bounded reconciliation fallback (one second by default for SQL stores and five seconds for local JSON storage, configurable via `KET_INTAKE_FALLBACK_MS`), and rechecks the credential and grant before delivery and after reconnect. Events include revision and gate status without raw test output, reviewer identities, upstream diffs or secrets. Only the owner with a current grant and authorized upstream reviewers can read them. POST `/intake/events` or `/intake/status` to recover a snapshot and up to 64 events. When `reset` is true use the snapshot and resume from its cursor.

## Admit, review and integrate

Use a reviewer credential for these calls. Inspect the actual diff, authors, submitted witnesses, conflicts and target before admitting. Only admission authorizes execution on a separate worker.

```sh
review() {
  curl -fsS "$REPO/$1" -H "Authorization: Bearer $REVIEW_TOKEN" --json "$2"
}
review intake/list '{}'
# Set SLUG from the list.
query=$(jq -nc --arg slug "$SLUG" '{slug:$slug}')
offer=$(review intake/inspect "$query")
printf '%s\n' "$offer" | jq .
```

After reviewing, bind admission to that exact bundle, revision and target.

```sh
decision=$(printf '%s' "$offer" | jq -c '{slug:.review.slug,revision:.review.sourceRevision,bundle:.review.bundle,targetHash}')
review intake/admit "$decision"
```

Review and verification can now proceed concurrently. Repeat admission for the same inspected revision to retry when a worker becomes available. A target change requires fresh inspection and admission. To decline or request a replacement, POST `{"slug":"external-…","revision":1}` to `/intake/reject` or `/intake/request_changes`. Neither advances a Track.

For approval, inspect again and confirm that the bundle and target still match the reviewed inputs. Check the canonical approval payload against the expected repository, actor, Track, Frontier and revision digest before signing. The existing hosted approval endpoint verifies the signature, timestamp and single-use nonce.

```sh
prepared=$(review intake/inspect "$query")
printf '%s' "$prepared" | jq -e --argjson d "$decision" \
  '.review.bundle == $d.bundle and .targetHash == $d.targetHash and .approval != null' || exit 1
payload=$(printf '%s' "$prepared" | jq -r .canonicalPayloadB64)
signature=$(ket sign --payload-b64 "$payload" --key-file "$REVIEW_KEY")
body=$(printf '%s' "$prepared" | jq -c --arg sig "$signature" '.approval + {approverSignature:$sig}')
review "proposals/$SLUG/approve" "$body"
```

The last successful gate integrates atomically into the hosted Track. Independent approval and a passing runner attestation are always required, even on Tracks with lower minimums. Missing workers report `infrastructure_unavailable`. Failed checks, stale evidence and rejected revisions cannot integrate. The hosted Track stores normalized patches with original authors, key fingerprints, submitter, source revision and bundle digest. Contributor keys confer no upstream authority. As with other [hosted integrations](verifier.md#hosted-protocol-and-review), the signed sync inventory remains the last client publication.

## Limits and maintenance

The repository holds at most 64 submissions and 32 MiB of serialized intake state. A canonical bundle is limited to 8 MiB, 128 patches and 4,096 counted objects. Direct intake HTTP bodies are capped at 12 MiB including JSON escaping. The server serializes admission per repository and charges up to 10 attempts per actor and 60 per repository per rolling minute before signature checks. HTTP 507 indicates a quota, 409 a stale decision and 403 a missing grant or unauthorized operation. The verifier has its own queue limits.

Each signed replacement starts a seven-day retention window. Rejection and integration discard the staged bytes immediately. Expired records and their pending jobs are removed on intake access or a non-dry-run repository GC. Schedule regular GC for idle repositories. Integrated Track history and its author identities survive expiry.
