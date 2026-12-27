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

---

## 4. Migrating from `LocalJsonMetadataStore` to SQLite or PostgreSQL

If you previously ran `ket-server` with default local JSON metadata under `--data-dir ./ket-data`, pass `--migrate-from-json` alongside `--database-url` on startup:

```sh
ket-server \
  --data-dir ./ket-data \
  --database-url sqlite:///var/lib/ket-server/metadata.sqlite \
  --migrate-from-json
```

Migration is idempotent: organizations, repositories (including versions and enrolled keys/policies), audit index rows, tenant tokens, delegated certificates, and the latest signed CRL are copied into SQL before HTTP traffic starts.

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

# 5. Pin or revoke an RFC 8554 LMS/HSS release trust root
ket server release-root pin acme payments --root-file release-root.json
ket server release-root revoke acme payments <key-id>

# 6. Revoke a token or actor immediately
ket server token revoke acme payments --token-id <token-id>
ket server actor revoke acme payments alice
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
