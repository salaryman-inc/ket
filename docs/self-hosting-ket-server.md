# Self-Hosting `ket-server`

`ket-server` is Ket's hosted multi-tenant repository server, OIDC/SSO short-lived `ML-DSA-87` Certificate Authority, and observability hub.

This guide covers deploying `ket-server` on a single VPS with SQLite (WAL mode) or across multiple replicas with PostgreSQL + S3/MinIO, migrating existing JSON metadata stores, and provisioning organizations, repositories, actors, and tokens with the `ket server` CLI.

---

## 1. Choose a Metadata & Storage Topology

| Deployment Profile | Metadata Store (`--database-url`) | Object Store | Recommended Use |
| --- | --- | --- | --- |
| **Single-node VPS** | `sqlite:///var/lib/ket-server/metadata.sqlite` (WAL mode, zero external DB) | Local disk (`--data-dir`) or S3/R2/MinIO | Small/medium teams, self-hosted VPS |
| **Multi-replica Cloud / HA** | `postgres://user:pass@host:5432/ket` | S3-compatible (`--s3-endpoint` + `--s3-bucket`) | Multi-tenant cloud, agent fleets |
| **Local dev / quick test** | Default sharded JSON (`<data-dir>/meta`) | Local disk (`<data-dir>/objects`) | Local testing and CI |

Schema migrations run automatically at startup via `ket_schema_migrations` (using `BEGIN IMMEDIATE` on SQLite and a PostgreSQL advisory lock so concurrent replicas never race DDL).

---

## 2. Option A: Single-Node Linux VPS (`systemd` + SQLite WAL)

1. Download the verified `ket` and `ket-server` binaries from GitHub Releases (or build with `cargo build --release --locked -p ket-cli -p ket-server`).
2. Create a dedicated system user and private data directory:

   ```sh
   sudo useradd --system --home-dir /var/lib/ket-server --create-home --shell /usr/sbin/nologin ket
   sudo install -m 0755 ket-server /usr/local/bin/ket-server
   sudo install -d -o ket -g ket -m 0700 /var/lib/ket-server /etc/ket-server
   ```

3. Configure an admin bearer token (keep permissions `0600`):

   ```sh
   printf 'KET_SERVER_ADMIN_TOKEN=%s\n' "$(openssl rand -hex 32)" | sudo tee /etc/ket-server/ket-server.env >/dev/null
   sudo chown root:ket /etc/ket-server/ket-server.env
   sudo chmod 0640 /etc/ket-server/ket-server.env
   ```

4. Install and start the hardened unit from `packaging/server/ket-server.service`:

   ```sh
   sudo install -m 0644 packaging/server/ket-server.service /etc/systemd/system/ket-server.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now ket-server
   ```

5. Terminate TLS in front of `127.0.0.1:4180` with Caddy or Nginx (remember `flush_interval -1` / `proxy_buffering off` so live SSE `/events` streams flush immediately).

---

## KetHub deployment

Build from the repository root with `docker build -f packaging/server/Dockerfile -t ket-server:local .`. Run `bash packaging/server/smoke-cell.sh ket-server:local` to check SQLite startup, a shared CA, two TLS-connected replicas and rejection of an untrusted database issuer. The image includes the checksum-pinned AWS global RDS CA bundle at `/etc/ket/rds.pem`. When AWS rotates the bundle, review the new bundle and update its checksum before rebuilding. The private tailnet node uses persistent SQLite, an OIDC file and a private CA file on its data volume. Read its generated admin token from the protected volume.

For replicas, configure these values through the cell task definition.

- Set `KET_SERVER_CELL_ID`, `KET_SERVER_ADMIN_TOKEN` and `KET_SERVER_CA_KEY_JSON`. Store the same private ML-DSA-87 ActorKeyPair JSON for every replica in the cell. Preserve the original CA when migrating. The secret stays in process memory and is never written to the local CA file. A P-256 signing key cannot substitute for this key.
- Set `KET_SERVER_DB_HOST`, `KET_SERVER_DB_PORT`, `KET_SERVER_DB_NAME` and `KET_SERVER_DB_SECRET_JSON` with RDS-managed username and password fields. Set `KET_SERVER_DB_CA_FILE=/etc/ket/rds.pem`. Omit `KET_SERVER_DATABASE_URL`. Restart tasks after secret rotation.
- Set `KET_SERVER_OIDC_ISSUER` to the exact HTTPS issuer, `KET_SERVER_OIDC_AUDIENCE=kethub-api`, and `KET_SERVER_OIDC_DEFAULT_ORG` to the pilot organization. The issuer serves `/.well-known/jwks.json`. Supply JSON string arrays in `KET_SERVER_OIDC_SUBJECTS` and `KET_SERVER_OIDC_REPOS` for exact subject IDs and full org/repo names. Every listed subject is eligible for every listed repository, subject to policy. Empty lists deny issuance. An explicit OIDC file takes precedence.

## 3. Option B: Docker Compose (Caddy TLS + PostgreSQL + MinIO/S3)

From the repository root:

```sh
export KET_DOMAIN=ket.example.com
export KET_SERVER_ADMIN_TOKEN="$(openssl rand -hex 32)"
export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
export MINIO_ROOT_PASSWORD="$(openssl rand -hex 24)"

docker compose -f packaging/server/docker-compose.yml up -d
```

The container image (`packaging/server/Dockerfile`) uses a minimal non-root `distroless/cc-debian12:nonroot` runtime with a read-only root filesystem and `no-new-privileges`.

### Sharing a deployment across replicas

Set the same `KET_SERVER_DATABASE_URL` (PostgreSQL), S3 endpoint, bucket, prefix, admin token and identity provider configuration on every replica. Provision the same private `<data-dir>/ca-key.json` on each host before startup. A replica rejects a shared CRL signed by a different CA. Keep clocks synchronized. All PostgreSQL connections verify the host and certificate, including reconnects and advisory locks. Set `KET_SERVER_DB_CA_FILE` to a PEM trust bundle for private issuers. Otherwise Ket uses public WebPKI roots. Only an explicit `sslmode=disable` permits plaintext, as in the isolated Compose database. That option is incompatible with a configured CA file. Allow connections for the metadata client plus one additional session per concurrent advisory lock. Some admin operations hold both an organization and a repository lock.

PostgreSQL activates shared coordination automatically. The startup migration creates the nonce, upload lease, event and pack revision tables. Certificate proofs and signed proposal approvals claim one nonce per principal after signature verification. A unique constraint arbitrates simultaneous claims. Expired entries are removed on subsequent claims. Writers take transaction-scoped advisory locks in organization then repository order when both are needed. The existing conditional metadata commits still check repository versions. Automatic upload leases protect objects from GC on other replicas.

Each repository has a durable, bounded event outbox (`ket_event_heads` and `ket_event_outbox`) storing versioned `KetEvent` envelopes and their read-scope metadata in the same transaction as authoritative mutations. Active replicas poll for committed outbox records every 50 ms when local SSE subscribers are attached, and also relay immediately after local commits. Configure the same `KET_EVENT_REPLAY_CAPACITY` (and optional `KET_EVENT_RETENTION_SECS`) on every host. Reconnect to any replica with `Last-Event-ID` or `?since=<seq>`. The server applies the subscriber's current permissions and revocation state on both replay and live delivery. On `stream.reset`, reset to an authorized snapshot via `GET /v1/repos/{org}/{repo}/sync/refs` and resume from its `eventSeq` / `X-Ket-Event-Seq` cursor. SQLite WAL and local JSON deployments also persist durable per-repository outboxes and survive process restarts without resetting sequence numbers.

### Atomic Repository Event Outbox, Retention & Recovery

`ket-server` commits outbox records atomically with authoritative state mutations so a crash immediately after commit and before broadcast cannot drop notifications, and a rolled-back or CAS-conflicted mutation publishes nothing and leaves no sequence gaps.

#### Authoritative Events vs. Ephemeral Progress

| Category | Persisted in Durable Outbox | Event Types |
| --- | --- | --- |
| **Frontier & History** | Yes (atomic with `commit_sync_atomic`) | `frontier.advanced`, `superposition.resolved`, `finality.excised`, `release.created`, `release.withdrawn`, `goal.updated`, `security.effect_*` |
| **Proposals** | Yes (atomic with repo CAS) | `proposal.created`, `proposal.approved`, `proposal.integrated`, `proposal.deleted` |
| **Verification & Attestations** | Yes (atomic with repo CAS) | `proposal.verification`, `attestation.recorded`, `attestation.policy_updated`, `security.canary_leak`, `security.sandbox_violation` |
| **Access & Trust Changes** | Yes (atomic with policy/token/cert/CRL write) | `security.access_changed`, `security.cert_lifecycle`, `security.response`, `crl.excision` |
| **Ephemeral Progress & Coordination** | No (explicitly excluded) | Verifier `register`/`heartbeat`/`claim`, job queueing, advisory leases, S3 upload leases, read-only security `preview`, OTLP spans, SSE `stream.connected`/`stream.reset` frames |

SQLite WAL and PostgreSQL execute metadata table updates and outbox writes inside a single ACID transaction (using `BEGIN IMMEDIATE` on SQLite and row-locked `ket_event_heads` on PostgreSQL so concurrent writers serialize cleanly in commit order). `LocalJsonMetadataStore` persists per-repository state, audit indices, and outbox history in one atomic file rename (`repos/<org>/<repo>/state.json`).

#### Delivery Semantics, Deduplication & Bounded Fanout

- **Wire compatibility:** Every SSE frame preserves `id: <seq>`, `event: <type>`, and `data: <KetEvent>` (`schemaVersion: 1`) with a stable `eventId` (`evt_<hex>`) persisted at commit time.
- **At-least-once delivery & deduplication:** Reconnecting after a disconnect, restart, or replica switch replays `(Last-Event-ID, latest]` in strict per-repository `seq` order. Clients should persist the highest processed `seq` per repository and ignore any duplicate delivery where `seq <= lastProcessedSeq` (or deduplicate by `eventId` when overlapping cursors are intentionally re-read).
- **Non-blocking bounded delivery:** Live fanout uses a fixed 128-slot in-memory broadcast channel per repository and bounded replay pages (128 events per batch). Slow, stalled, or failed subscribers lag and recover from the durable outbox without blocking writers or inflating memory.
- **Current permissions & revocation:** Live delivery and replay always evaluate the caller's current organization, repository, actor, certificate/CRL, and tenant-token authorization. Narrowed policies filter historical events during replay without leaking restricted modules, `OpaqueScope`, or `security.*` records. Token or certificate revocation commits an access/CRL event that wakes active streams and closes revoked connections immediately.

#### Retention Configuration

- `KET_EVENT_REPLAY_CAPACITY` (default `1024`, minimum `1`): maximum retained outbox events per repository. Set identically across all replicas.
- `KET_EVENT_RETENTION_SECS` (optional, unset by default): maximum retained event age in seconds. When set, expired outbox rows are pruned on subsequent commits and explicit maintenance prunes while preserving `ket_event_heads.seq`.

#### Schema & JSON-to-SQL Migration

- Schema migration `v2` runs automatically at startup via `ket_schema_migrations` (advisory-locked on PostgreSQL, `BEGIN IMMEDIATE` on SQLite) and creates `ket_event_heads`, `ket_event_outbox`, and `ket_event_outbox_ns_created_idx`.
- Schema migration `v3` creates `ket_intake_wake_heads`, `ket_intake_wakes`, and `ket_intake_wakes_ns_seq_idx` so external proposal intake updates (`submit`, `admit`, `reject`, `request_changes`, expiry, verification, approval, integration, and track updates) wake remote SQL replicas transactionally without consuming slots in the bounded repository outbox.
- Upgrading PostgreSQL from `v1` automatically copies retained rows from legacy `ket_events` into `ket_event_outbox` (`ON CONFLICT DO NOTHING`) while keeping existing `ket_event_heads` cursors continuous.
- Running `--migrate-from-json` copies retained outbox entries and `latest_seq` heads from `<data-dir>/meta` into SQL (`eventOutboxEntries` in the migration summary) so existing SSE cursors remain valid after cutover.

#### Backlog & Delivery Metrics (`/v1/metrics`)

Admin `GET /v1/metrics` (JSON `eventOutbox`, `intakeStreams`, `caches`, and `workspaceHost` objects) and `GET /v1/metrics?format=prometheus` expose aggregate, tenant-redacted operational telemetry (never waking cold repositories or emitting tenant/repo/actor names or source content):

| Prometheus Metric | Type | Meaning |
| --- | --- | --- |
| `ket_event_outbox_retained_events` | Gauge | Current events retained across all repository outboxes |
| `ket_event_outbox_repositories` | Gauge | Repositories with recorded outbox state |
| `ket_event_outbox_pending_relay_events` | Gauge | Committed events ahead of this replica's local live relay cursor (alert if sustained > 0 while subscribers are active) |
| `ket_event_outbox_committed_total` | Counter | Total events committed atomically to the durable outbox on this replica |
| `ket_event_outbox_relayed_total` | Counter | Total committed events pushed into local live broadcast channels |
| `ket_event_outbox_replayed_total` | Counter | Total events served via bounded outbox replay |
| `ket_event_outbox_stream_resets_total` | Counter | Total `stream.reset` frames emitted (evicted, invalid, or ahead cursors; sustained spikes indicate `KET_EVENT_REPLAY_CAPACITY` or `KET_EVENT_RETENTION_SECS` is too small for client downtime) |
| `ket_event_outbox_subscriber_lags_total` | Counter | Live subscribers that fell behind the 128-slot live ring and recovered via outbox replay |
| `ket_event_outbox_active_subscribers` | Gauge | Active live SSE subscribers attached to this replica |
| `ket_event_outbox_oldest_event_age_secs` | Gauge | Age in seconds of the oldest retained outbox event |
| `ket_intake_active_streams` | Gauge | Active live intake SSE streams attached to this replica (aggregate only, no tenant/slug/actor identifiers) |
| `ket_intake_stream_reads_total` | Counter | Total read-only intake snapshots performed by live intake SSE streams |
| `ket_server_workspace_host_registered_repos` | Gauge | Repositories tracked in this replica's in-memory `HostedWorkspaceRegistry` |
| `ket_server_workspace_host_resident_repos` | Gauge | Repositories currently resident in memory (active tip caches/scopes) |
| `ket_server_workspace_host_cold_repos` | Gauge | Registered repositories currently cold/dormant (`0 B` attributed live memory) |
| `ket_server_workspace_host_active_leases` | Gauge | Active RAII operation and SSE stream leases protecting resident repositories |
| `ket_server_workspace_host_attributed_live_bytes` | Gauge | Attributed live memory bytes across resident hosted repositories |
| `ket_server_workspace_host_opens_total` | Counter | Total hosted repository activations across this replica |
| `ket_server_workspace_host_unloads_total` | Counter | Total idle or capacity unloads across this replica |

#### Hosted Workspace Residency Configuration

`ket-server` adopts `ket-workspace-host` (`HostedWorkspaceRegistry`) for per-repository in-process residency, single-flight activation, RAII lease protection, and idle tip-cache reclamation without any `ket-daemon`, per-user IPC, or local `.ket/` workspace dependency. Optional tuning uses `KET_SERVER_WORKSPACE_*` environment variables (local `KET_DAEMON_*` variables are ignored):

- `KET_SERVER_WORKSPACE_UNLOAD_SECS` (default `60`, `0` disables idle unload): idle window before reclaiming an unprotected repository's in-memory tip cache and scoped metadata.
- `KET_SERVER_WORKSPACE_PRESSURE_IDLE_SECS` (default `10`): accelerated idle unload window under per-tenant `#349` cache pressure.
- `KET_SERVER_MAX_RESIDENT_REPOS` (optional): soft (or strict with `KET_SERVER_WORKSPACE_STRICT_RESIDENT_CAP=1`) cap on simultaneously resident hosted repositories.
- `KET_SERVER_WORKSPACE_MAX_LIVE_BYTES` (optional): aggregate attributed live-byte cap triggering LRU cache reclamation/eviction.
- `KET_SERVER_WORKSPACE_SWEEP_INTERVAL_SECS` (default `5`, clamped to `1..=300`): periodic background idle-sweep interval.

See [Multi-Repository Workspace Host (`docs/workspace-host.md`)](workspace-host.md#hosted-server-adoption-ket-server-421--retained-differences) for the full shared vs. server-specific architecture boundary and retained differences.

#### Recovery Procedures

1. **Transient disconnect, process restart, or replica switch:** Reconnect to `GET /v1/repos/{org}/{repo}/events` on any replica with `Last-Event-ID: <last_seq>` (or `?since=<last_seq>`). All committed changes after `<last_seq>` replay in order with their original `eventId` and `seq`.
2. **Crash between commit and broadcast:** No manual intervention is required. Remaining replicas pick up committed outbox records on the next relay cycle, and a restarted replica serves them on reconnect.
3. **Retention expiry (`stream.reset` with `reason: "cursor_evicted"` or `"broadcast_lagged"`):**
   - Call `GET /v1/repos/{org}/{repo}/sync/refs` (or `POST /v1/repos/{org}/{repo}/sync/pull`) using the same authorized credentials. The server reads repository metadata and the outbox head atomically (repeatable-read snapshot on PostgreSQL, transaction on SQLite, single shard read on JSON) and returns an authorized, read-filtered snapshot together with its consistent cursor in `eventSeq` and the `X-Ket-Event-Seq` response header.
   - Reconcile local workspace/daemon state from the returned snapshot (and re-fetch proposals/releases if consumed).
   - Reconnect to `GET /v1/repos/{org}/{repo}/events` with `Last-Event-ID: <eventSeq>` so any mutations committed concurrently after the snapshot are replayed without gaps.

### S3 chunk packs and direct transfers

Upgrade all servers before accepting writes with packing enabled. Older servers cannot read packs. Existing loose chunks remain readable. An S3 server advertises `X-Ket-Chunk-Pack: 1` on the missing-chunks response. Current clients batch chunks smaller than 256 KiB into packs of up to 8 MiB or 8,192 members and POST them to `/v1/repos/{org}/{repo}/sync/packs`. Older clients can still PUT individual chunks. Each standalone small PUT produces a one-member pack.

The immutable `kcp-<count>-<digest>` key commits to the SHA-512 of the `KCP1` index. Its little-endian count is followed by raw SHA-512 hashes and 32-bit exclusive end offsets. Range reads fetch the index. Full reads verify all members before returning bytes. Quotas and GC count logical members. Sweeping part of a pack writes verified survivors before deleting the old pack. Keep the bucket private, enable range requests and conditional writes, and grant the server list, read, write and delete access. Avoid mixing unrelated deployments in one prefix.

Large chunks normally travel over the existing authenticated server connection. To opt into direct transfers, set `KET_SERVER_S3_PRESIGN=1` on every S3 server and use a client-reachable HTTPS S3 endpoint. Set the exact object origin on the client, including a nonstandard port if applicable.

```sh
export KET_S3_ORIGIN=https://objects.example.com
ket push
ket pull
```

Only loopback fixtures may use plain HTTP. The client rejects redirects and other origins and sends Ket credentials only to the repository. The authenticated `POST /v1/repos/{org}/{repo}/sync/chunks/{sha512}/direct` endpoint issues two-minute SigV4 URLs. GET requires unrestricted repository read scope and targets one loose chunk. The client verifies SHA-512 before installation. PUT requires write permission and signs the exact length and `x-amz-checksum-sha256` for a staging object. Finalization rechecks authorization and quota, streams the staged object through SHA-256 and SHA-512 verification, then requests an ETag-conditional S3 copy to its canonical address. This costs a server-side verification read. A failed transfer never falls back to an unverified upload. Small members still use the server. Unset the client variable for servers without direct transfer support.

Grant the server access to the bucket-level `ket-staging/` prefix as well as its repository prefix. Set a lifecycle rule to expire abandoned staging objects after one day. Treat signed query strings as credentials and redact them from logs. The object store must support checksum headers and conditional copy. Use a dedicated bucket or coordinate the staging rule across deployments.

### Local integration checks

Use a disposable PostgreSQL database URL without query parameters. The replica test creates an isolated schema. For storage tests, create a private `ket-test` bucket on a loopback S3 fixture using test-only credentials `test` and `test-secret` in `us-east-1`. The tests use random prefixes. Discard the fixtures after the run.

```sh
KET_TEST_POSTGRES_URL='postgres://ket@127.0.0.1:5432/ket_test?sslmode=disable' \
  cargo test -p ket-server --test multi_tenant_e2e postgres_two -- --ignored
KET_S3_ORIGIN=http://127.0.0.1:9000 \
  cargo test -p ket-server --test streaming_chunk_sync -- --ignored
```

---

## 4. Migrating from `LocalJsonMetadataStore` to SQLite or PostgreSQL

If you previously ran `ket-server` with default local JSON metadata under `--data-dir ./ket-data`, pass `--migrate-from-json` alongside `--database-url` on startup:

```sh
ket-server \
  --data-dir ./ket-data \
  --database-url sqlite:///var/lib/ket-server/metadata.sqlite \
  --migrate-from-json
```

Migration is idempotent: organizations, repositories (including versions and enrolled keys/policies), audit index rows, tenant tokens, delegated certificates, the latest signed CRL, and retained repository outbox events/sequence heads are copied into SQL before HTTP traffic starts.

---

## 5. Provisioning with `ket server` Admin CLI

Export your server URL and admin token (or pass `--url` / `--token-file`):

```sh
export KET_SERVER_URL="https://ket.example.com"
export KET_SERVER_ADMIN_TOKEN="<your-admin-token>"
```

Provision an organization, repository, enrolled actor public key, and scoped bearer token without hand-writing `curl` commands:

```sh
# 1. Verify server health
ket server health

# 2. Create organization & repository
ket server org create acme --display-name "Acme Engineering" --allow-sync-remote
ket server repo create acme payments
ket server repo list acme

# 3. Enroll an actor's ML-DSA-87 public key (private keys are never transmitted)
ket server actor enroll acme payments --key-file ~/.ket/keys/<key-id>.json --allow-sync-remote

# 4. Issue a scoped repo write token (24h default TTL)
ket server token issue acme payments --actor alice --write --ttl-secs 86400

# 5. Pin or revoke an RFC 8554 LMS/HSS release trust root (supports --dry-run / --plan <planId>)
ket server release-root pin acme payments --root-file release-root.json
ket server release-root revoke acme payments <key-id> --dry-run
ket server release-root revoke acme payments <key-id> --plan <planId>

# 6. Revoke a token, actor, or CA certificate immediately (supports --dry-run / --plan <planId>, rejects stale plans with HTTP 409 / E_STALE_PLAN)
ket server token revoke acme payments --token-id <token-id> --dry-run
ket server token revoke acme payments --token-id <token-id> --plan <planId>
ket server actor revoke acme payments alice --dry-run
ket server actor revoke acme payments alice --plan <planId>
ket server ca revoke <cert-id> --org acme --dry-run
ket server ca revoke <cert-id> --org acme --plan <planId>

# 7. Preview and authorize org/repo policy and retention updates (versioned CAS + --dry-run / --plan <planId>)
ket server org policy acme --policy-file org-policy.json --dry-run
ket server org policy acme --policy-file org-policy.json --plan <planId>
ket server org retention acme --max-storage-bytes 104857600 --dry-run
ket server org retention acme --max-storage-bytes 104857600 --plan <planId>
ket server repo policy acme payments --override-file repo-override.json --dry-run
ket server repo policy acme payments --override-file repo-override.json --plan <planId>
ket server repo retention acme payments --gc-grace-secs 300 --dry-run
ket server repo retention acme payments --gc-grace-secs 300 --plan <planId>

# 8. Preview and authorize irreversible scope crypto-shredding during hosted GC
ket server gc acme payments --grace-secs 0 --shred-scope secrets/retired --dry-run
ket server gc acme payments --grace-secs 0 --shred-scope secrets/retired --plan <planId>
```

---

## 6. Syncing Workspaces (`ket sync`)

Once enrolled, developers and coding agents can pull, algebraically reconcile diverged offline patches, verify, and push in one command with automatic CAS retries:

```sh
export KET_REMOTE_TOKEN="<repo-scoped-token>"
ket sync https://ket.example.com/v1/repos/acme/payments
```

- Disjoint edits commute automatically and push cleanly.
- Same-symbol collisions materialize as typed `A ⊕ B` superpositions for `ket resolve` without losing either side's work.
