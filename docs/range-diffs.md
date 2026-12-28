# Semantic range diffs

Use `ket diff FROM..TO` to review two committed states without changing the lens. Local edits and pending patches are excluded. With no range, `ket diff` still inspects the working tree.

```sh
ket diff F0..F3
ket diff prod..dev --stat
ket diff dev..proposal:checkout --json
```

## Choosing endpoints

- `F0` is genesis. `F3` means the third committed Frontier, which can include several patches. Numbers must be canonical. Reverse ranges work and equal states produce no changes.
- `dev` and `track:dev` select the current Track head. `dev@F3` requires that head to still be at Track revision 3. Track revisions are independent of repository Frontier numbers.
- `proposal:checkout` uses the exact base Track and the current clean Proposal patch set. Its resolved label includes the base and patch-list digest. A stale base, missing patch, conflict, or inconsistent audit boundary fails the comparison.
- Release lookup is reserved for #222. The shared resolver accepts a repository-scoped mapping from a release label to a canonical numbered Frontier. Until configured, `release:label` fails.

## HTTP

Send a repository read credential to the hosted endpoint or the workspace daemon token to the loopback endpoint. For certificate authentication, sign the full request path including the query.

```sh
curl -H "Authorization: Bearer $KET_TOKEN" \
  "$SERVER/v1/repos/acme/shop/diff?from=prod&to=dev&module=checkout"
curl -H "Authorization: Bearer $DAEMON_TOKEN" \
  "$DAEMON/api/diff?from=F1&to=F4&file=src%2Fcheckout.ts"
```

Both routes return the same object as `--json`. Invalid or unavailable refs return HTTP 400. Optional `module` and `file` values match exactly on either side of a move. When combined, both must match the same side. `goalId` selects nodes touched by a matching patch and restricts attribution to that goal. The change still compares the two complete endpoints.

## Reading the result

`from` and `to` are resolved labels. `changes` is sorted by stable `nodeId`. Each entry has old and new surfaces and a list of changes. A rename, move, and modification can coincide. Missing sides are null. Contract changes include `oldContract` and `newContract`. A newly stale contract or behavior assumption or dangling call appears in `brokenCallers`. Changed surviving callers without a detected break appear in `updatedCallers`. These results describe graph observations. Run language verification separately. Edge additions and removals carry the target ID, kind, and language when known, including cross-language dependency and effect edges.

Patch IDs come from the symmetric difference of the two histories, restricted to direct writes to reported nodes. The top-level `patchIds`, `authors`, `intents`, and `goalIds` are sorted and deduplicated. Nodes hidden by read policy, private lenses, encrypted nodes, and secrets are withheld, as are references and patch attribution involving those identities. `restrictedContentOmitted` signals withheld changes without listing protected identities.

Assets include path, SHA-512, byte lengths, and signed `byteDelta`. Each `hunks` element is a unified hunk with three lines of context and no file header. Human output adds the old and new paths. `--stat` suppresses hunk and contract detail. A real empty file can produce an insertion or deletion. An unavailable side never stands in for empty text.

For changed two-sided assets, only unclaimed UTF-8 without NULs is eligible. Hunk generation honors protected names, registered handlers, secret-pattern checks and opaque path settings. New pushes include an optional signed set of SHA-512 path hashes for opaque overrides. Hosted comparisons use the latest pushed settings. Repush after changing them. Opaque display settings do not encrypt an asset or change sync permissions.

The comparison limits each side to 4 MiB, 100,000 lines and 256 KiB per line. A range allows 256 text comparisons, 8 MiB of input, 8 million units of work (squared changed line span after trimming common ends), and 256 KiB of unified output with up to 128 hunks per asset. Blob reconstruction also bounds delta depth and total chain bytes. If a check fails, `omitted` describes why, for example `singleSide`, `unavailable`, `binary`, `opaque`, `restricted`, `handler`, `inputLimit`, `lineLimit`, `workLimit`, or `outputLimit`. No partial hunks are emitted for that asset.
