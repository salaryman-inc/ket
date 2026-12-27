# Ket Architecture Overview

Ket is organized as a modular Rust workspace (`#![forbid(unsafe_code)]`) paired with a machine-checked Lean 4 specification (`spec/KetSpec/`). Every layer enforces zero-trust client-side cryptography, deterministic algebraic merging, and fail-closed verification.

## Workspace Crates

| Crate | Role |
| --- | --- |
| [`crates/ket-core/`](../crates/ket-core/) | Persistent Merkle-indexed `SemanticGraph`, typed `GraphOp` Patch Algebra, `SuperpositionNode` representation, connected-component `KetRepo` Frontier Solver, `EnvironmentManager` (environments & auto-rebasing previews), two-stage `FinalityController`, and OpenTelemetry-compatible `TelemetryCollector` + `KetTelemetryLayer`. |
| [`crates/ket-crypto/`](../crates/ket-crypto/) | Post-quantum `ML-DSA-87` (NIST FIPS 204) patch/cert/CRL signing, `SHA-512` hash-chained `PatchLogStore` + `LogTipAttestation`, `CapabilityPolicy` & `OrgCapabilityPolicy` inheritance (`merge_repo_override`), `ShortLivedCert` attenuation & `SignedCrl` offline verification, `M/T/C` causal taint excision, standards-compliant RFC 8554 / NIST SP 800-208 LMS/HSS release signing, and SLSA v1.0 provenance bundle export & offline verification. |
| [`crates/ket-lang/`](../crates/ket-lang/) | Lazy `LanguageRegistry`, Tier-1 lossless span-indexed adapters (`oxc_parser` TS/TSX, `syn` Rust, Svelte SFC, Python), polyglot resource & contract linkers (Tauri IPC, REST/OpenAPI, SQL/Prisma, GraphQL), Tier-2 `SHA-512`-pinned external plugin ABI, warm incremental verification pools, content-addressed verification cache, and OS-level witness sandboxing. |
| [`crates/ket-daemon/`](../crates/ket-daemon/) | Local durable `.ket/` workspace server, delta-packed `SHA-384` object store, local IDE lens (`open`/`land`/`sync`/`watch`), loopback HTTP/SSE/MCP daemon (`ket serve-http`) with offline Interactive Web Review UI (`GET /`, `/api/ui/*`), bidirectional Git bridge, and native `ket push`/`ket pull` sync over both local directories and hosted HTTP(S) `ket-server` endpoints. |
| [`crates/ket-lsp/`](../crates/ket-lsp/) | Zero-`unsafe` JSON-RPC 2.0 Language Server (`ket lsp` / `ket-lsp`) delivering zero-polling SSE conflict diagnostics, hover provenance, CodeLens/CodeActions, and `ket/status` notifications to VS Code/Cursor (`editors/vscode/`). |
| [`crates/ket-server/`](../crates/ket-server/) | **Hosted multi-tenant Ket server (`ket-server`)** managing isolated `<org>/<repo>` namespaces over pluggable `ObjectStore` (local durable filesystem or S3-compatible `SigV4` HTTP adapter) and `MetadataStore` (atomic local JSON or SQL-compatible structured table store). Hosts the OIDC/SSO short-lived `ML-DSA-87` CA, signed CRL distribution, org-wide `CapabilityPolicy` inheritance, authenticated HTTP(S) `push`/`pull`, multi-tenant MCP Streamable HTTP, per-repo live SSE, shared preview environments, Prometheus/JSON/OTLP observability, and SLSA v1.0 provenance export. |
| [`crates/ket-agent/`](../crates/ket-agent/) | Client SDK for connecting coding agents with local client-side signing over MCP Streamable HTTP. |
| [`crates/ket-cli/`](../crates/ket-cli/) | Single static `ket` CLI binary covering local workflows, actor/cert/policy administration, releases, provenance export/verification, benchmarking, and remote sync. |

## Hosted Multi-Tenant Server (`ket-server`)

`ket-server` extends Ket from single-repo local workspaces to multi-developer teams and autonomous cloud agent fleets while preserving every zero-trust invariant:

1. **Zero-Trust Storage & Sync:**
   - The server **never** holds client private signing keys.
   - Content-addressed objects (`SHA-384`) and signed audit entries (`SHA-512` chain + `ML-DSA-87` patch signatures) are isolated per `<org>/<repo>` namespace inside any `ObjectStore` (`LocalFsObjectStore` or `S3ObjectStore` with AWS `SigV4`).
   - On `POST /v1/repos/{org}/{repo}/sync/push`, `ket-server` independently verifies the caller's tenant credential (repo-scoped token or CA-signed `ShortLivedCert` + CRL), the `SyncHead` signature, fast-forward history continuity, every new `LogEntry`'s `ML-DSA-87` signature and `SHA-512` link, and the checkpoint Merkle root before advancing the repository head and broadcasting a tenant-scoped `frontier` SSE event.
2. **OIDC/SSO Short-Lived CA & Signed CRLs:**
   - `POST /v1/ca/issue` verifies real cryptographic JWT signatures (`EdDSA` / `ES256` / `RS256`) against static or HTTP-fetched JWKS documents (GitHub Actions OIDC, GitHub/Google/Okta SSO), enforces `OrgCapabilityPolicy::merge_repo_override`, and mints short-lived `ML-DSA-87` `ShortLivedCert`s bound to the client's public key and `<org>/<repo>` scope.
   - `POST /v1/ca/delegate` validates attenuated agent sub-delegation chains (`canIssueCerts`, zero hardcoded human-only gates).
   - `GET /v1/ca/crl` and `POST /v1/ca/revoke` distribute `ML-DSA-87`-signed `SignedCrl` documents verifiable offline by both hosted and local verifiers and broadcast emergency excision updates over SSE.
3. **Observability & SLSA v1.0 Provenance:**
   - `ket-core`, `ket-lang`, `ket-daemon`, and `ket-server` emit structured `tracing` spans (`ket.solve`, `ket.verify`, `ket.server.sync_push`) and telemetry events capturing Frontier solve latency, witness verification timings, cache hit/miss rates, superposition/conflict rates, and categorized security denials.
   - `GET /v1/metrics` exports structured JSON + OTLP traces or Prometheus text exposition (`?format=prometheus`), and `export_otlp_traces_http` pushes standard OTLP/JSON `ExportTraceServiceRequest` payloads to external OpenTelemetry collectors.
   - `GET /v1/repos/{org}/{repo}/provenance` and `ket provenance export` produce in-toto / SLSA v1.0 provenance bundles linking the verified `SHA-512` audit chain with RFC 8554 / SP 800-208 LMS/HSS release attestations.
