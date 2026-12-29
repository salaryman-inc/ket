#!/usr/bin/env bash
# Disposable Docker rehearsal. Requires OpenSSL 3+, Python 3 and curl.
set -euo pipefail
image=${1:-ket-server:local}
tmp=$(mktemp -d)
prefix="ket-smoke-$$-$RANDOM"
db="$prefix-db"
cleanup() {
    docker rm -fv "$prefix-local" "$prefix-a" "$prefix-b" "$prefix-negative" "$db" >/dev/null 2>&1 || true
    docker network rm "$prefix" >/dev/null 2>&1 || true
    rm -rf "$tmp"
}
trap cleanup EXIT
cd "$tmp"
docker network create "$prefix" >/dev/null
run_server() {
    local name="$prefix-$1"
    shift
    docker run -d --network "$prefix" --name "$name" --read-only --tmpfs /tmp \
        -p 127.0.0.1::4180 -e KET_SERVER_ALLOW_INSECURE_HTTP=1 "$@" "$image" >/dev/null
    local url="http://$(docker port "$name" 4180/tcp)"
    curl -fsS --retry 6 --retry-all-errors --retry-delay 1 "$url/healthz"
    curl -fsS "$url/v1/ca/public-key" > "$name.pub"
}
run_server local -e KET_SERVER_DATABASE_URL=sqlite:///var/lib/ket-server/pilot.db
docker cp "$prefix-local:/var/lib/ket-server/ca-key.json" ca.json
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=pilot-root \
    -keyout root.key -out root.pem 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$db" -keyout leaf.key -out leaf.csr 2>/dev/null
echo "subjectAltName=DNS:$db" > ext
openssl x509 -req -in leaf.csr -CA root.pem -CAkey root.key -days 1 -extfile ext -out leaf.pem
docker run -d --network "$prefix" --name "$db" -e POSTGRES_PASSWORD=pilot-only \
    -v "$tmp/leaf.key:/tmp/leaf.key:ro" -v "$tmp/leaf.pem:/tmp/leaf.pem:ro" \
    postgres:16-alpine sh -ec '
        cp /tmp/leaf.key /var/lib/postgresql/key
        chown postgres /var/lib/postgresql/key
        chmod 600 /var/lib/postgresql/key
        exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/leaf.pem -c ssl_key_file=/var/lib/postgresql/key
    ' >/dev/null
for _ in {1..30}; do
    if docker exec "$db" pg_isready -h 127.0.0.1 -U postgres >/dev/null; then break; fi
    sleep 1
done
export KET_SERVER_CA_KEY_JSON
KET_SERVER_CA_KEY_JSON=$(python3 -c 'import json; print(json.dumps(json.load(open("ca.json"))))')
args=(-e KET_SERVER_CA_KEY_JSON -e KET_SERVER_ADMIN_TOKEN=pilot-only -e KET_SERVER_CELL_ID=pilot
    -e KET_SERVER_DB_HOST="$db" -e KET_SERVER_DB_PORT=5432 -e KET_SERVER_DB_NAME=postgres
    -e 'KET_SERVER_DB_SECRET_JSON={"username":"postgres","password":"pilot-only"}'
    -e KET_SERVER_OIDC_ISSUER=https://kethub.dev -e KET_SERVER_OIDC_AUDIENCE=kethub-api
    -e KET_SERVER_OIDC_DEFAULT_ORG=pilot)
for id in a b; do
    run_server "$id" "${args[@]}" -v "$tmp/root.pem:/tmp/root.pem:ro" -e KET_SERVER_DB_CA_FILE=/tmp/root.pem
    cmp "$prefix-local.pub" "$prefix-$id.pub"
    docker logs "$prefix-$id" 2>&1 | grep 'OIDC providers: 1 configured'
done
test "$(docker exec "$db" psql -U postgres -Atc "SELECT count(*) >= 2 AND bool_and(ssl) FROM pg_stat_ssl JOIN pg_stat_activity USING (pid) WHERE client_addr IS NOT NULL")" = t
# The AWS trust bundle must load but reject this unrelated test issuer.
docker run -d --name "$prefix-negative" --network "$prefix" "${args[@]}" \
    -e KET_SERVER_ALLOW_INSECURE_HTTP=1 -e KET_SERVER_DB_CA_FILE=/etc/ket/rds.pem "$image" >/dev/null
for _ in {1..20}; do
    if [ "$(docker inspect -f '{{.State.Running}}' "$prefix-negative")" = false ]; then break; fi
    sleep 1
done
test "$(docker inspect -f '{{.State.Status}}' "$prefix-negative")" = exited
test "$(docker wait "$prefix-negative")" != 0
docker logs "$prefix-negative" >negative.log 2>&1
grep -qi 'TLS handshake' negative.log
echo "Cell smoke test passed"
