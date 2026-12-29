# Changing a tracked handler

Run the commands from the workspace whose landing Track you intend to advance. Commit or reconcile outstanding edits to affected files first. Keep the old publisher trusted and its artifact available. A missing executable, invalid signature or policy revocation blocks migration, including retirement.

```sh
ket plugin show
ket plugin install toy@3.0.0
ket plugin migrate
ket plugin migrate --apply PLAN
ket plugin show --track frozen
ket plugin migrate --rollback PATCH
ket plugin migrate --rollback PATCH --apply ROLLBACK_PLAN
```

Replace PLAN with the preview's `plan` digest and PATCH with the apply result's `patch`. Rollback has its own preview and digest. Use the same options on both calls. To change publishers or handler IDs, remove the old declaration and install the replacement before previewing. To return an unsupported language to generic text, remove its declaration and review the projection and dependent checks with the same commands. Never uninstall the executable as a way to demote files.

## Review

The input is the committed graph at the reported Frontier and the working copy of `ket.plugins`. A Track created before the transition retains its own contract. The report lists old and proposed implementations and artifact digests, protocol, semantic schema, storage version, files, byte counts, recovery method, identities, lineage, operation count, witnesses and both roots. A successful preview has zero byte differences. A changed projection or a parse failure reports the affected path and stops without an applicable plan.

* Original bytes come from Assets or lossless plugin partitions. Language source and other structured projections must reproduce consistently. Verified projections and checksummed per-file results in `.ket/schema-prep` are disposable local preparation data. Repeat preview to resume, or pass `--refresh` to regenerate. The cache contains source material and should receive the same protection as the checkout.
* Direct target ingestion skips intermediate schemas. The v2 protocol supports positive semantic versions. Physical storage stays at version 1. Repacking is a separate operation. Content-addressed chunks can be reused locally. The command does not push blobs.
* A compatible implementation change reports `pinOnly`. An implementation that gives existing bytes a different interpretation requires migration even if its schema number stayed the same. An ordinary pin edit compares both implementations on assigned files.
* For an unsupported file that cannot parse, pass `--exclude relative/path` to explicitly add an opaque override to the proposed contract. Local and organization policy can veto new exclusions with `{"denyMigrationExclusions":true}`. Resolve a conflicting outstanding line edit against its original base. Ket does not translate the old operation into a semantic edit.
* For an unresolved mapping, supply `--lineage mapping.json`. Map old IDs to arrays of target IDs. A split has several targets, a merge shares a target, and an explicit retirement has an empty array. Core checks preimages, same-file targets, retained identities, references and asset roots. An opaque document promoted to a plugin resource keeps its original Asset ID.

Apply regenerates the candidate offline under the workspace lock and checks the reviewed digest. It repeats policy, artifact and verification checks. A signed patch carries graph operations, lineage and the tracked lock. The transaction journal also updates the bootstrap lock. A local lens refresh follows publication and can report `lensWarning` if the lens changed concurrently. Preserve dirty files and reconcile them with `ket sync`. A compensating patch requires the affected files and contract to match the migration result. Unrelated subsequent edits remain in place and the resulting graph must verify again.

## Adapter fixtures and history

Run `ket plugin test BINARY --fixture PATH` on a lossless example. Language fixtures check repeated ingestion, stable identities, projection, binding and rename. Resource fixtures check repeated partitioning, contracts, verification and offline reconstruction. Run `cargo test -p ket-cli --test plugins migration` for the signed upgrade matrix. It uses the v2 toy worker and the records worker, including a replacement with a sandboxed hook.

A signed v2 target with the locally approved `migrate` capability may implement `plugin/migrate`. It receives `path`, `sha512`, `before` and `after` for one file. Its result is the lineage map described above. This allows an adapter to carry historical identity knowledge across renamed or regrouped entities. The hook cannot write source, submit operations or change the lock. If information beyond recoverable bytes and lineage is required, stop and extend the protocol before migrating.

For historical readers (#244), recognize the signed `ket.schema/v1 ` intent followed by a JSON receipt. Read `before` as node digests, `content` as file digests, `lineage` as directional relationships and `rollbackOf` as an optional patch ID. Replay with core's patch algebra and host relinking. Attribute earlier edits to the original signed authors. Resolve projections using the selected revision's contract. Never infer an inverse translation from split or merge lineage.

Before switching first-party languages (#207) or structured data and Markdown (#241), run these fixtures with the outgoing and incoming implementations, including cross-file consumers, skipped releases, revoked packages and independent Tracks. Keep old binaries available for historical projections. This workflow does not change built-in routing defaults.
