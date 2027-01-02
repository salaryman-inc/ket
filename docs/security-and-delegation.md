# Security, Identity & Capability Delegation

Git's security model relies on coarse branch permissions and spoofable author metadata, and squashes or rebases routinely destroy provenance. When autonomous coding agents are writing, testing, and reviewing code at machine speed, security must be **cryptographic**, **fine-grained**, and **delegatable without creating human bottlenecks**.

Ket's security design follows three core principles:

1. **Zero-trust client-side cryptography:** The daemon holds *only* public keys and cannot forge patches for any actor.
2. **Capabilities and separation of duties — not "human-only" gates:** Any action in Ket (co-signing escalations, approving proposals, integrating into `prod`, landing local lenses, syncing remotes, excising compromised actors, or minting sub-delegated certificates) can be performed by **any** active principal — human, agent, or CI — that has been explicitly granted the matching capability, while strictly enforcing **separation of duties (`approver != author`)**.
3. **Fail-closed defaults & surgical recovery:** New principals start with least privilege, every change is recorded in an immutable hash-chained audit log, and a compromised actor's work (plus everything causally tainted by it) can be excised cleanly without breaking unrelated work.

## 1. Post-Quantum Cryptographic Suite

Ket uses post-quantum primitives natively across identities, audit trails, and release attestations (`crates/ket-crypto/src/lib.rs`):

| Surface | Algorithm | Purpose |
| --- | --- | --- |
| **Patch, approval & certificate signatures** | **ML-DSA-87** (NIST FIPS 204, Category 5) | Stateless post-quantum signatures for every `CausalPatch`, `LandingAuthorization`, proposal approval, sync `HEAD`, and `ShortLivedCert`. |
| **Audit log chain & patch digests** | **SHA-512** | Hash-chains `.ket/log.jsonl` entries, signs detached `LogTipAttestation`s, and binds `LandingAuthorization` digests. |
| **Content-addressed blobs & contracts** | **SHA-384** | Addresses immutable semantic node objects, binary assets, and contract digests (Merkle trie internal nodes use `SHA-256`). |
| **Offline release attestations** | Stateful **RFC 8554 / NIST SP 800-208 LMS + HSS** | Signs frozen Frontier release manifests (`ket release keygen` / `status` / `sign` / `verify` / `rotate` / `revoke`) using standard IANA/SP 800-208 SHA-256 and SHAKE256 parameter sets (`L=1..3`, default `L=2` `H=10/H=10` with `1,048,576` leaves and automatic lower-tree rotation), official RFC 8554 Appendix F & RFC 9858 KAT vectors, pinned `releaseTrustRoots` in `.ket/config.json`, low-leaf warnings, and atomic locked + WAL-journaled leaf reservation so a one-time leaf can never be reused across crashes or concurrent signers. |

### True Client-Side Signing & Binding Authorization

Private keys live strictly outside the repository (under `~/.ket/keys/<bucket>/signer-key.json`, or `KET_HOME` / `KET_SIGNING_KEY`, protected with `0600` on Unix and a current-user ACL on Windows). Legacy `human-key.json` paths continue to work seamlessly.

Remote and agent edits follow a two-step zero-trust signing protocol:

1. **Prepare (`prepareOnly: true`):** The daemon binds the edit, returns the complete `unsignedPatch`, a `LandingAuthorization` envelope (binding `workspaceId`, `targetTrack`, `solveMode`, and `patchDigestSha512`), and a minimal frontier-validated `bindingContext` (only target nodes + dependency signature stubs, so agents never receive unrelated secret files). Preparation never mutates state or reserves a patch ID.
2. **Verify locally & sign:** The client (or `ket agent-proxy`) independently re-binds the source locally against `bindingContext`, confirms the prepared patch matches the requested edit, signs the full patch with its local `ML-DSA-87` key, and submits it (`prepareOnly: false`).

Altering `targetTrack`, `solveMode`, `parents`, `workspaceId`, `intent`, or code after signing fails signature verification immediately.

### Concurrent signed edits

For `ket_land` and `ket_edit`, use a unique `operationId` per logical edit and keep it across retries. The Rust SDK and agent proxy generate one automatically. The server and signer derive the same opaque `p_op_` patch ID from the actor and operation ID. Publication order comes from the log. Never infer it from the patch ID.

Submit the prepared `baseFrontier` unchanged. A compatible publication by another writer can then advance the current frontier without changing the signed edit. The server still checks current permissions, dependencies and conflicts. For a single-patch submission, a mismatched `expectedPatchId` or `expectedPatchDigest` returns `stale_preparation`. Review and sign the newly prepared candidate before retrying. A matching digest with an invalid signature is a security rejection.

Upgrade numeric-only signers before upgrading the server. The current signer also accepts legacy numeric IDs from older servers. Raw clients omitting an operation ID retain counter-based IDs and can still need fresh preparation after a competing write.

## 2. Capability-Based Authorization & Separation of Duties

Rather than checking whether a signer is a human vs. an agent, Ket enforces an explicit **`CapabilityPolicy`** (and optional **`CertScope`** on short-lived certificates) on every principal:

| Capability | What It Authorizes |
| --- | --- |
| `allowedNodes` / `allowedModules` / `allowedTracks` | Restricts which nodes, modules, and tracks the principal may touch. Co-signing never widens scope. |
| `allowNewNetworkEffect` / `allowNewDbEffect` | Allows introducing new `EffectNet` / `EffectDb` edges directly without an independent co-signer. |
| `allowProtectedWitnessEdits` | Allows modifying, weakening, or removing `protectedWitnesses` (witness IDs, glob patterns, and configured model/property `specFiles`) directly (e.g., for a dedicated verifier/maintainer agent). |
| `protectedWitnesses` | Lists witness IDs, spec file paths, or glob patterns (e.g. `specs/**/*.qnt`, `*.tla`, `pinned:*`, `w_core_invariant`) that fail closed on unauthorized modification, weakening, or deletion. Configured `tests.behavioralProbes[*].specFiles` are also protected automatically. Manage via `ket policy set <actor> --protected-witnesses ...`. |
| `requireApproval` | Requires an independent authorized co-signer on every patch submitted by this principal. |
| `canApproveEffects` | Authorizes co-signing *another* actor's `EffectNet` / `EffectDb` escalation within this approver's node/module scope. |
| `canApproveProtectedWitnesses` | Authorizes co-signing *another* actor's edit to protected witnesses within scope. |
| `canApproveProposals` | Authorizes approving a `proposal:<slug>` authored by *another* actor (`ket_proposal_approve`). |
| `canApproveTracks` | Lists tracks (e.g., `["staging", "prod"]` or `["*"]`) this principal can co-sign direct landings into or authorize proposal integrations for. |
| `canIssueCerts` | Authorizes minting attenuated short-lived certificates for other actors. |
| `canLandLens` | Authorizes landing local filesystem lens edits (`ket land`) with this principal's signing key. |
| `canSyncRemote` | Authorizes `ket push`, `ket git-import`, and `ket recover-legacy apply`. |
| `canExciseActors` | Authorizes excising a compromised actor (`ket_excise_actor`). |
| `canManagePolicy` | Authorizes managing actor enrollment and policies. |

### How Least Privilege & Separation of Duties Work Together

- **No self-approval or self-cosigning:** Even an actor holding `canApproveEffects` or `canApproveProposals` **cannot** co-sign its own patch (`cosigner_id == author_id`) or approve its own proposal (`approver_id == proposal.author`).
- **Capability-matched co-signing:** Co-signing is not a blank check. A `qa-bot` with only `canApproveProposals: true, canApproveTracks: ["staging"]` cannot co-sign a `coder-bot`'s `EffectNet` addition, cannot co-sign edits to a protected `.qnt`/`.tla`/property spec file, and cannot approve a proposal targeting `prod`. A `sec-bot` with `canApproveEffects: true` can co-sign the network effect, a `verifier-bot` with `canApproveProtectedWitnesses: true` (or `allowProtectedWitnessEdits: true`) can co-sign or author protected invariant updates (`approver != author`), and a `release-bot` with `canApproveProposals: true, canApproveTracks: ["prod"]` can authorize and integrate the proposal into `prod` — with zero human bottleneck required.
- **Bootstrap operator:** `ket init` creates one initial operator key with full capabilities (which can belong to a person or an automation bootstrap) that delegates narrow, task-specific capabilities to specialized agents and collaborators.
- **No-bypass pending re-checks:** Queued patches and co-signer approvals are re-verified against current policies, active certificates, and revocations right before solving.
- **Runtime OS sandbox enforcement:** Static `EffectNet` authorization flows directly into the OS-level witness sandbox (`crates/ket-lang/src/sandbox.rs`). Outbound sockets are blocked at the kernel level (Linux `bwrap --unshare-net` / `unshare -r -n`, macOS Seatbelt `(deny network*)`, Windows AppContainer with zero network capabilities) unless the patch declares/touches `EffectNet` and is authorized by effective capability policy (including `CertScope.allowNetworkEffects` attenuation) or an independent co-signer. Filesystem isolation hides host secrets such as `$HOME/.ket` and restricts writes to the scratch verification directory, while resource caps (`prlimit` / `ulimit` / Win32 Job Objects) terminate memory and fork bombs cleanly. Missing OS sandbox primitives fail closed unless explicitly overridden with `--unsafe-unsandboxed-witnesses` or `KET_UNSAFE_UNSANDBOXED_WITNESSES=1`.

## 3. Short-Lived Certificates & Attenuated Sub-Delegation

Instead of enrolling every ephemeral worker agent permanently, any active principal holding `canIssueCerts` can mint a signed **`ShortLivedCert`** (TTL 1s–86400s) with an explicit `CertScope`:

- **Strict attenuation (`verify_cert_attenuation`):** When an orchestrator agent granted `canIssueCerts` mints a child certificate for a worker agent (`--issuer-key` + `--issuer-cert`), Ket verifies that:
  - The child's `allowedNodes`, `allowedModules`, `allowedTracks`, and `canApproveTracks` are subsets of the issuer's authority.
  - No boolean capability can be `true` on the child unless held by the issuer (and its parent cert, if cert-authenticated).
  - An approval-gated issuer cannot mint an ungated child.
  - The child's validity window (`notBefore..notAfter`) fits strictly inside the issuer's certificate TTL.
- **Cert-authenticated approvers:** Even reviewer, security, and release agents can authenticate with short-lived scoped certificates (`cosignerCert` / `approverCert`) rather than permanent static keys.
- **Cascading revocation:** Revoking an actor (`ket actor revoke <id>`) removes its active policy, withdraws its pending patches, strips its proposal approvals, revokes its active cert, and **transitively revokes every child certificate it issued** across the delegation chain. Its public audit key is retained solely to verify historical log entries.

### OIDC/SSO Short-Lived CA, Signed CRLs & Org-Wide Policy Inheritance (`ket-server`)

For teams and ephemeral CI/cloud coding agents, `ket-server` operates a zero-trust **`ML-DSA-87` Certificate Authority** (`crates/ket-server/src/oidc.rs`) that never sees or stores client private keys:

- **Cryptographic OIDC/SSO JWT verification:** Validates `EdDSA` (Ed25519), `ES256` (P-256), and `RS256` JWTs against pinned or HTTP-fetched JWKS endpoints (`iss`, `aud`, `exp`, `nbf`, `sub`), mapping GitHub Actions OIDC, GitHub SSO, Google SSO, and Okta SSO claims onto scoped `<org>/<repo>` identities.
- **Org-wide `CapabilityPolicy` inheritance (`OrgCapabilityPolicy::merge_repo_override`):** Organizations define a baseline policy ceiling, mandatory `protectedWitnesses`, optional `requireApproval` lock, max certificate TTL, and explicit repo allowlists for `EffectNet`/`EffectDb`. Per-repository overrides (`RepoCapabilityOverride`) can attenuate permissions or add extra protected witnesses, and fail closed on any unauthorized escalation.
- **Signed CRL distribution & emergency excision:** `GET /v1/ca/crl` publishes `ML-DSA-87`-signed `SignedCrl` documents (`ket-crl-v1:`), and `POST /v1/ca/revoke` increments the CRL sequence and broadcasts `excision` events over live SSE. Both `ket-server` and local `KetWorkspaceServer` instances (`sync_crl_from_url` / `import_signed_crl`) verify CRL signatures offline and immediately reject revoked certificates and actors.
- **SLSA v1.0 / Audit Provenance Bundles:** `GET /v1/repos/{org}/{repo}/provenance` and `ket provenance export` / `ket provenance verify` produce and offline-verify in-toto SLSA v1.0 provenance statements binding the `SHA-512` audit hash chain to RFC 8554 / NIST SP 800-208 LMS/HSS release attestations.

## 4. Post-Compromise Causal Taint Tracing & Surgical Excision

If an agent or operator key is compromised after landing malicious work while innocent work continued landing concurrently:

1. **Transitive taint closure (`partition_for_excision`):** Starting from every patch authored by the compromised actor, Ket traverses the immutable audit log along:
   - Explicit `parents` edges
   - Superposition `supersedes` edges
   - Node write/read/assumption dependencies (`read_deps`, `assumes`, mutated nodes, and referencing edges)
2. **Clean partition into `M / T / C`:**
   - **Malicious (`M`):** Patches authored by the compromised actor.
   - **Tainted (`T`):** Innocent patches that read, depended on, or merged with `M`.
   - **Clean (`C`):** All unrelated patches with zero causal overlap with `M`.
3. **Algebraic Frontier rebuild (`ket excise <actor>`):** Ket excises `M ∪ T`, rebuilds the Frontier cleanly from genesis by replaying `C` in causal order, updates all Track heads and proposals, and preserves the immutable audit log for forensics. Because unrelated patches commute mathematically, **100% of independent work survives with zero revert conflicts**.

This taint-closure completeness property — proving zero tainted patches can ever escape into `C` — is machine-checked in Lean 4 (`spec/KetSpec/Security.lean`).

## 5. Confidentiality, Redaction & Security Signals/Actuators

### Shipped on `main` (#166, #167, #170, #171)
- **Post-Quantum Envelope Encryption (`ML-KEM-1024` + `AES-256-GCM`, #166):** Principals pair `ML-DSA-87` signing keys with bound `ML-KEM-1024` encryption keys. Named confidentiality scopes (`secrets/<track>`, code scopes) wrap versioned `DEK`s in signed keyrings so `ket-server` and `ket fsck` verify signatures and Merkle roots over ciphertexts with zero decryption keys. Revoking an actor rotates the scope DEK and flags exposed secrets as `NeedsRotation`, while GC (#171) supports immediate DEK crypto-shredding.
- **Granular Read Access Control (#167):** `CapabilityPolicy` enforces `allowed_read_modules` and `allowed_secret_scopes` with `BodyOnly` / `OpaqueScope` contract-stub lenses and server-side read filtering so agents can call across protected module boundaries without ever seeing restricted implementation bodies or secrets.
- **Fail-Closed Git Export & Telemetry Redaction (#170):** Enforces a no-write-down confidentiality lattice across `ket git-export` / `ket git-sync` and redacts sensitive fields across OTLP/telemetry exports.

### Planned Security Architecture (M1–M3)
- **Zero-Downtime Automatic Short-Lived Cert Refresh ([#192](https://github.com/salaryman-inc/ket/issues/192)):** `ket agent-proxy` and `ket-agent` proactively renew expiring certs in memory (via `/v1/ca/issue` or `--renew-cmd`) without dropping MCP sessions or SSE streams.
- **Honest 3-Tier `VerificationAttestation` & Optional `ket runner` ([#199](https://github.com/salaryman-inc/ket/issues/199)):** Distinguishes `unattested`, `self_attested` (local edge `ket daemon`), and `runner_attested` (independent enrolled runner holding `canAttestVerification` with `verifier != author`) in `SlsaProvenanceBundle` and per-Track integration gates (#211).
- **Deterministic Security Signals & Graduated Actuators ([#200](https://github.com/salaryman-inc/ket/issues/200), [#201](https://github.com/salaryman-inc/ket/issues/201)):** Ket stays deterministic and heuristic-free—exposing unified `SecurityEvent` signals (`capability_denial`, `sandbox_violation`, `canary_leak`, `effect_path_introduced`, `read_probe`, `cert_lifecycle`) over the versioned `KetEvent` envelope plus signed actuators (`quarantine`, `step-up`, `revoke` + CRL, `excise --dry-run` / `M/T/C` excision). Behavioral anomaly scoring, autonomous Security Sentinel agents, SOAR playbooks, and multi-repo dashboards live cleanly on top of Ket (in KetHub or external SIEMs).
- **Whole-Goal Excision ([#209](https://github.com/salaryman-inc/ket/issues/209)):** Extends `ket excise` with `ket goal abort <goal_id>` and `ket excise <actor> --whole-goals` so abandoned experiments and half-completed compromised goals can be cleanly removed as one atomic unit.

## Security events and signed response

Subscribe to the daemon's authenticated `GET /events` with the workspace bearer token. Hosted clients use `GET /v1/repos/{org}/{repo}/events` with a repo token that grants policy management and unrestricted reads. The effective repo policy must also grant policy management. The same access filter runs for live and replayed events. Reconnect with `Last-Event-ID` set to the last numeric SSE ID. Filtered events can leave gaps in the sequence. Handle `stream.reset` by refreshing state.

Each `security.*` record is a versioned `KetEvent`. The envelope contains the tenant, event ID, sequence, time and available actor identity. The payload contains kind, severity, certificate and issuer certificate IDs, Frontier and patch IDs, target modules and nodes, and a short detail code. IDs can be absent or null when identity or context is unavailable. An actor attached to a check or preparation identifies the requested policy context. Only successful signature verification establishes authorship.

Signals include `auth_failure`, `capability_denial`, `protected_witness_attempt`, `read_probe`, `cert_lifecycle`, `probe_excision`, `effect_escalation`, `effect_path_introduced`, `sandbox_violation`, `canary_leak` and `response`. The check and landing paths compare the current graph with the relinked candidate. The hosted service compares a verified push with its previous tip. Calls, reads, resource uses and references can cross language boundaries. The detector follows dependencies and reverse dependencies separately, records source and network sink pairs, and reports newly reachable pairs. This is graph reachability, without a claim of runtime data transfer.

| Operator setting | Behavior |
| --- | --- |
| `KET_SENSITIVE_SOURCES` | Comma-separated exact node IDs or module names, including table IDs. Environment effects and language adapter environment references are always sources. |
| `KET_SYNTHETIC_CANARY` | Use a unique synthetic string of at least 16 bytes. The child receives `KET_WITNESS_CANARY`. Matching captured stdout, stderr or sandbox artifacts fails verification. Never supply a real credential. |
| `KET_SECURITY_TENANT` | Select exactly one export tenant, either `local` or `org/repo`. No external delivery occurs by default. |
| `KET_SECURITY_OTLP_LOGS_URL` | Full OTLP/HTTP JSON logs endpoint, including `/v1/logs`. Each record body holds the serialized event. |
| `KET_SECURITY_WEBHOOK_URL` and `KET_SECURITY_WEBHOOK_SECRET` | Both are required. Verify `X-Ket-Signature` as `sha256=<hex>` using HMAC-SHA256 over the exact request bytes. Deduplicate by event ID. Use HTTPS outside local fixtures. |

Export runs on a bounded 256-event background queue with finite delivery retries. Saturation or shutdown can lose deliveries. Use the shared SSE replay window for recovery. Keep operator credentials out of repository configuration. Runner integrations can pass typed sandbox telemetry to `ket_daemon::security::Forwarder::sandbox` with trusted actor and certificate context. A hosted caller obtains the repo-bound forwarder from `TenantManager::security_forwarder`. No runner process or external receiver is required.

The sandbox distinguishes timeouts, resource limits and isolated filesystem or network denial diagnostics from ordinary failed assertions. A child can fabricate diagnostic text. Treat reported denials as evidence for review, and rely on OS isolation for enforcement. Canary checks cover literal tokens within captured output and a bounded scan of regular files under the working directory (16 MiB budget, depth 12, up to 4096 entries per directory). Use fresh scratch directories. Encoded, truncated, deleted and out-of-budget data can evade detection.

### Responding to a signal

```sh
ket security quarantine PATCH_ID --key-file reviewer.json
ket security release PATCH_ID --key-file reviewer.json
ket security step-up ACTOR --expires-at UNIX_SECONDS --key-file reviewer.json
ket security step-up-cert CERT_ID --expires-at UNIX_SECONDS --key-file reviewer.json
ket excise ACTOR --dry-run --key-file reviewer.json
```

The local full-profile HTTP RPC tools are `ket_security_response` with `requesterId`, `action`, `target` and optional `expiresAt`, and `ket_excise_actor` with `requesterId`, `actorId` and `dryRun: true`. The UI also accepts signed previews at `POST /api/ui/taint-preview`. Submit `prepareOnly: true`, inspect the returned target and workspace, sign the decoded `canonicalPayloadB64` locally with ML-DSA-87, and repeat the original arguments with `prepareOnly: false`, `nonce`, `timestamp` and `signature`. Preview signatures cannot authorize execution.

Hosted responders POST to `/v1/repos/{org}/{repo}/security` with the same two-step protocol. Use an enrolled reviewer key and a write-enabled policy management token. The caller supplies `action` and `target`. Choose `preview` for an actor's blast radius. A pre-push quarantine includes the author's signed `patch` when the target is absent from the hosted catalog. Hosted actions also bind the repository version, so prepare again after concurrent changes.

Holds and step-up require `canManagePolicy`. The reviewer must be independent of the target. A local hold retains a signed pending patch outside the solver. Release lets normal verification resume. Hosted holds block incoming patches, proposal selection and approval. A hold does not undo committed history. Step-up requires a valid independent co-signature until the exclusive Unix expiry. Omit expiry for an indefinite restriction. Repeated actions only extend the restriction.

Preview requires `canExciseActors` and returns the exact audit partition in `malicious`, `tainted` and `clean`, with `affectedTracks` and `affectedProposals`. Pending patches are outside the committed audit partition. Only replay bookkeeping changes. Local preview nonces live in `.ket/preview-nonces.json`. Hosted previews require an outstanding single-use challenge on the same server instance. Restarting the instance invalidates its outstanding challenges.
