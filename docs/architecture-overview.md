# Ket Architecture Overview

Ket is organized as a modular Rust workspace (`#![forbid(unsafe_code)]`) paired with a machine-checked Lean 4 specification (`spec/KetSpec/`). Every layer enforces zero-trust client-side cryptography, deterministic algebraic merging, and fail-closed verification.

Ket is **local-first and standalone**: a single developer or multi-agent machine needs zero servers. Teams and remote agent fleets can optionally add a self-hosted `ket-server` (and, when server-enforced cloud verification or env-less remote MCP is desired, an optional outbound `ket runner`, #199).

## Workspace Crates

| Crate | Role |
| --- | --- |
| [`crates/ket-core/`](../crates/ket-core/) | Persistent Merkle-indexed `SemanticGraph`, typed `GraphOp` Patch Algebra, `SuperpositionNode` representation, connected-component `KetRepo` Frontier Solver, `TrackManager` (declarative Tracks, `integrateFrom` DAGs & auto-rebasing proposals), two-stage `FinalityController`, typed `SecretNode` & information-flow / redaction lattices (#166, #167, #170), and OpenTelemetry-compatible `TelemetryCollector` + `KetTelemetryLayer`. |
| [`crates/ket-crypto/`](../crates/ket-crypto/) | Post-quantum `ML-DSA-87` (NIST FIPS 204) patch/cert/CRL signing, `ML-KEM-1024` (NIST FIPS 203) + `AES-256-GCM` envelope encryption & scope DEK keyrings (#166), `SHA-512` hash-chained `PatchLogStore` + `LogTipAttestation`, `CapabilityPolicy` (write + granular read capabilities, #167) & `OrgCapabilityPolicy` inheritance (`merge_repo_override`), `ShortLivedCert` attenuation & `SignedCrl` offline verification, `M/T/C` causal taint excision, standards-compliant RFC 8554 / NIST SP 800-208 LMS/HSS release signing, and SLSA v1.0 provenance bundle export & offline verification. |
| [`crates/ket-lang/`](../crates/ket-lang/) | Lazy `LanguageRegistry`, Tier-1 lossless span-indexed adapters (`oxc_parser` TS/TSX, `syn` Rust, Svelte SFC, Python), pluggable `ResourceAdapter` registry with Tier-1 structured data (JSON/YAML/TOML/CSV) & Markdown adapters (#161), pointer-only `BlobRef` + FastCDC/Zstd `StorageCodec` chunk store (#160), `.env`/secret contract linking (#166), contract-stub generation for opaque scopes (#167), polyglot resource & contract linkers (Tauri IPC, REST/OpenAPI, SQL/Prisma, GraphQL), Tier-2 `SHA-512`-pinned external plugin ABI (`ket.plugin/v1`), warm incremental verification pools, content-addressed verification cache, and OS-level witness sandboxing. |
| [`crates/ket-workspace/`](../crates/ket-workspace/) | Reusable, transport-independent workspace engine (`KetWorkspaceServer`, `HostedWorkspaceEngine`, `ReadOnlyWorkspaceSnapshot`, `ProposalReviewContext`, and common transaction, history, authorization, reconciliation, and verification traits). Owns durable `.ket/` storage, crash-safe suffix-journaled transactions, delta-packed `SHA-384` object store, concurrent mark-and-sweep GC + DEK crypto-shredding (#171), local IDE lenses, fail-closed bidirectional Git bridge (#170), and non-fast-forward algebraic remote sync (#172) with zero local listener or daemon service dependency. |
| [`crates/ket-workspace-host/`](../crates/ket-workspace-host/) | Shared multi-repository workspace host (`WorkspaceHost`, `LocalWorkspaceHost`, `CanonicalStoreId`, `DisposableRegistry`, `LeaseGuard`, `ScopedStoreState`, `HostEvictionPolicy`, and shared `lifecycle` primitives) providing canonical store identity, non-scanning lazy discovery, single-flight open/recovery, lease-protected residency, scoped isolation, and zero-resource cold eviction for both the optional local per-user service (#408) and hosted `ket-server` without coupling their deployments or trust models. |
| [`crates/ket-daemon/`](../crates/ket-daemon/) | Local edge transport & residency host (`ket daemon`, `KetHttpDaemon`, `DaemonClient`, `serve_stdio`, `WorkspaceLifecyclePolicy`) wrapping `ket-workspace` to serve loopback HTTP/SSE, MCP Streamable HTTP, foreground stdio MCP, upstream SSE forwarding, and the offline Interactive Web Review UI (`GET /`, `/api/ui/*`). |
| [`crates/ket-server/`](../crates/ket-server/) | **Optional hosted multi-tenant Ket server (`ket-server`)** managing isolated `<org>/<repo>` namespaces over pluggable `ObjectStore` (local durable filesystem or S3-compatible `SigV4` HTTP adapter with streaming chunks & batch GC, #160/#171) and `MetadataStore` (atomic local JSON, SQLite WAL, or PostgreSQL, #173). Hosts the OIDC/SSO short-lived `ML-DSA-87` CA, signed CRL distribution, org-wide `CapabilityPolicy` inheritance, read-filtered authenticated HTTP(S) `push`/`pull` with incremental `O(new_entries)` verification (#167/#174), read-only multi-tenant MCP Streamable HTTP, per-repo live SSE, shared proposals, redacted Prometheus/JSON/OTLP observability (#170), and SLSA v1.0 provenance export. |
| [`crates/ket-agent/`](../crates/ket-agent/) | Client SDK for connecting coding agents with local client-side signing over MCP Streamable HTTP. |
| [`crates/ket-cli/`](../crates/ket-cli/) | Single static `ket` CLI binary covering local workflows, secrets, GC, actor/cert/policy administration, `ket server` admin CLI, releases, provenance export/verification, benchmarking, and remote sync. |

## System Topology & Responsibilities

Ket enforces a strict separation between **client/edge execution**, **multi-tenant control-plane hosting**, and **external platform tooling (e.g., KetHub)**:

| Component | Holds Private Keys? | Runs Repo Code / Tests? | Primary Responsibilities |
| --- | --- | --- | --- |
| **Client (`ket` CLI, `ket agent-proxy`)** | **Yes** (locally outside repo under `~/.ket/`) | Via local daemon/sandbox | Signs every patch, resolution, approval, and sync `HEAD` client-side; decrypts authorized confidentiality scopes (`ML-KEM-1024`); projects local lenses. |
| **Local Edge Daemon (`ket daemon`)** | **No** (public keys only) | **Yes** (inside OS sandbox) | Coordinates local concurrent agents (Setup A MCP & Setup B disk lenses), runs warm incremental typechecks/tests/Loop-2 probes, serves local SSE & offline Web Review UI, forwards upstream frontier notifications. |
| **Hosted Control Plane (`ket-server`, optional)** | **No** (CA key only; zero client/secret decryption keys) | **Never** | Multi-tenant `<org>/<repo>` object/chunk & audit storage, OIDC/SSO CA & CRLs, org/repo policy enforcement, cryptographic & algebraic push replay, cross-machine SSE fanout, read filtering (#167), SLSA provenance. Works standalone with zero runners. |
| **Outbound Verifier (`ket runner`, planned #199)** | Runner cert key only (never author keys) | **Yes** (inside OS sandbox) | Optional self-hostable worker connecting outbound to `ket-server` to run Loop-1/Loop-2 checks, remote Setup A MCP verification, and sign independent `runner_attested` `VerificationAttestation`s (`verifier != author`). |
| **External Platforms (KetHub, CI, Sentinel Agents, Deployers)** | Own service identities only | Optional (managed microVMs / deploy pipelines) | Consumes Ket's unified `KetEvent` stream (#201), `SecurityEvent` signals & actuators (#200), semantic Frontier diffs (#203), and `ket.verifier/v1` protocol (#199) for hosted microVM fleets, deployment preview URLs (#210), billing, anomaly detection, and multi-repo web UI. |

### Plugin distribution and execution (planned)

The [repository lock](https://github.com/salaryman-inc/ket/issues/242) belongs to the selected Frontier and works offline. Clients and authorized runners verify platform artifacts against the lock and current trust policy. A repository cannot grant itself permission to execute a new publisher’s code.

`ket-server` distributes requirements and may mirror signed packages under access and retention policies. Push replay validates recorded operations without loading handlers. When the server lacks the bytes for a text merge, an authorized client can submit an explicit resolution. The server cannot infer one from digests alone.

External platforms such as KetHub can use the same interfaces to propose upgrades and request analysis in isolated workers. Apply source permissions to worker inputs, cached results and historical indexes. See the [plugin lifecycle](languages-and-polyglot.md#plugin-lifecycle-roadmap) for fallback and migration behavior.

## Hosted Multi-Tenant Server (`ket-server`)

`ket-server` extends Ket from single-repo local workspaces to multi-developer teams and cloud agent fleets while preserving every zero-trust invariant:

1. **Zero-Trust Storage, Confidentiality & Incremental Sync:**
   - The server **never** holds client private signing keys or scope decryption DEKs, and **never** executes untrusted repository code or community language plugins in-process.
   - Content-addressed objects (`SHA-384`), streaming `BlobRef` chunks (#160), and signed audit entries (`SHA-512` chain + `ML-DSA-87` patch signatures) are isolated per `<org>/<repo>` namespace inside any `ObjectStore` (`LocalFsObjectStore` or `S3ObjectStore` with AWS `SigV4`) and managed by safe concurrent GC (#171).
   - On `POST /v1/repos/{org}/{repo}/sync/push`, `ket-server` verifies caller credentials (repo token or CA-signed `ShortLivedCert` + PoP + CRL), `SyncHead` signature, fast-forward history continuity, every new `LogEntry`'s `ML-DSA-87` signature and `SHA-512` link, capability policies, and incremental algebraic replay (`O(new_entries)`, #174) before advancing the head and broadcasting a tenant-scoped SSE event.
   - On reads and pulls, `ket-server` enforces granular read capabilities (#167) and central telemetry redaction (#170).
2. **OIDC/SSO Short-Lived CA & Signed CRLs:**
   - `POST /v1/ca/issue` verifies real cryptographic JWT signatures (`EdDSA` / `ES256` / `RS256`) against static or HTTP-fetched JWKS documents (GitHub Actions OIDC, GitHub/Google/Okta SSO), enforces `OrgCapabilityPolicy::merge_repo_override`, and mints short-lived `ML-DSA-87` `ShortLivedCert`s bound to the client's public key and `<org>/<repo>` scope.
   - `POST /v1/ca/delegate` validates attenuated agent sub-delegation chains (`canIssueCerts`, zero hardcoded human-only gates).
   - `GET /v1/ca/crl` and `POST /v1/ca/revoke` distribute `ML-DSA-87`-signed `SignedCrl` documents verifiable offline by both hosted and local verifiers and broadcast emergency excision updates over SSE.
3. **Observability & SLSA v1.0 Provenance:**
   - `ket-core`, `ket-lang`, `ket-daemon`, and `ket-server` emit redacted structured `tracing` spans (`ket.solve`, `ket.verify`, `ket.server.sync_push`) and telemetry events capturing Frontier solve latency, witness verification timings, cache hit/miss rates, superposition/conflict rates, and categorized security denials.
   - `GET /v1/metrics` exports structured JSON + OTLP traces or Prometheus text exposition (`?format=prometheus`), and `export_otlp_traces_http` pushes standard OTLP/JSON `ExportTraceServiceRequest` payloads to external OpenTelemetry collectors.
   - `GET /v1/repos/{org}/{repo}/provenance` and `ket provenance export` produce in-toto / SLSA v1.0 provenance bundles linking the verified `SHA-512` audit chain with RFC 8554 / SP 800-208 LMS/HSS release attestations (extending to 3-tier `VerificationAttestation`s in #199).

See [North Star Vision & Target Architecture](VISION.md) for the active M1–M4 roadmap and planned clean-break upgrades such as automatic Proposal integration.
