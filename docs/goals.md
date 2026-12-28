# Atomic Goals

Use a Goal for a feature that must travel together. Leave the Goal unset for an independent patch. Goal slugs are repository-local and use ASCII letters, digits, dots, underscores and hyphens.

## Start work

```sh
ket goal create eu-vat --title "Apply EU VAT" --metadata '{"ticket":"PAY-42"}'
ket goal switch eu-vat
ket land -m "Add rates"
ket goal list --status open --query VAT
ket goal show eu-vat
```

The optional repeatable `--target-track` records intent. The default is `tracks.defaultProposalBase`. Each destination still applies its configured source, verification and review requirements.

By default the first landing with an unknown slug creates an open Goal. A policy manager can run `ket goal policy explicit` to require prior creation or `ket goal policy implicit` to restore the default. This setting is stored as `requireExplicitGoals` in the workspace configuration. Like other local authority settings, the setting stays local when pulling a remote.

`ket goal switch` updates the current lens manifest. To start a new lens bound to a Goal, use `ket lens spawn alice --goal eu-vat ../alice`. The one-off `--goal` override on a landing leaves that binding intact.

For MCP, use `ket agent-proxy --goal eu-vat` with the usual credentials. To enforce the binding outside the proxy, pass `--pinned-goal-id eu-vat` to `ket cert issue`. The signed certificate scope binds edits and resolutions to that Goal. Direct clients must include the pinned ID. Delegation and renewal must preserve it.

## Submit and integrate

```sh
ket goal complete eu-vat
ket proposal create vat-review --goal eu-vat --base staging
ket goal show eu-vat
```

Alternatively, `ket proposal create vat-review --goal eu-vat --complete` signs completion together with the submission. Completion requires live, settled members and no pending edits, unresolved variants or outstanding repair. A late landing reopens the Goal and invalidates review of its earlier selection. Complete it again, then use `ket proposal revise vat-review --expected-revision 1 --goal eu-vat` and obtain fresh review.

Direct Track integration checks all selected Goals. A selective Proposal can omit unrelated work. Selecting explicit patch IDs still requires every member of each selected Goal and all unpromoted dependencies. Parents, tracked reads, assumptions and node references can establish dependencies. Promote a blocking Goal first or select the complete sets together.

Completion persists across destinations. Check `tracks` for current inclusion and `integrationHistory` for the accepted set, destination and resulting Frontier of each integration. A signed `ket goal revert eu-vat --track staging` removes the Goal from that destination only. It refuses the default landing Track, Tracks requiring approval or an attestation, dependent work and failed verification. The Goal remains complete and can be integrated again.

## Repair or discard

Probe rollback and security excision degrade affected Goals. The excised IDs stay in history. Land replacement work under the same Goal and explicitly complete the surviving set after it settles. A new patch alone cannot restore completion.

```sh
ket goal abort eu-vat --dry-run
ket goal abort eu-vat
ket sync
```

An authorized exciser can also use `ket excise --goal eu-vat`. The preview lists the seeds, transitively tainted patches and clean work. Only the first two sets are removed. For a compromised actor use `ket excise alice --whole-goals --dry-run` to include independent contributions to all of Alice's Goals. Drop `--dry-run` to commit the signed excision. Actor excision requires an independent signing key. Aborted Goals cannot accept more patches.

## Discovery and sync

Read `ket://goals` or call `ket_explore` with `goalQuery` and `goalStatus`. The full daemon profile supports signed `ket_goal_create`, `ket_goal_complete` and `ket_goal_revert`. The hosted HTTP endpoint is `GET /v1/repos/{org}/{repo}/goals?status=complete&query=VAT`. Subscribe to repository events for `goal.updated`. Keep secrets out of titles, descriptions and metadata.

Goal records live in the workspace state and travel inside the signed sync inventory. Explicit completion additionally signs the member IDs and patch digests. Sync checks these against the audit and rejects conflicting versions of the same Goal. The normal settled-history and signed-excision requirements for native sync still apply.

The external Proposal admission helper evaluates contributor selections against the contributor registry and audit. It returns unsigned patches with the contributor Goal binding removed for upstream admission. A matching slug conveys no upstream identity or approval. The caller must verify the source audit and establish the destination's included patch identities before selection.
