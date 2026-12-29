#!/usr/bin/env bash
# Exercise the actual npm tarballs in an isolated application and disposable DBs.
set -euo pipefail
cd "$(dirname "$0")/../.."
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/beacon-node-dbm.XXXXXXXX")
export TMPDIR="$work"
containers=()
cleanup() {
  for id in "${containers[@]}"; do docker rm -f "$id" >/dev/null || true; done
  rm -rf "$work"
}
trap cleanup EXIT

export DBM_PASSWORD
DBM_PASSWORD=$(openssl rand -hex 24)
export POSTGRES_PASSWORD="$DBM_PASSWORD" MYSQL_ROOT_PASSWORD="$DBM_PASSWORD"
postgres=$(docker run -d --rm -p 127.0.0.1::5432 -e POSTGRES_PASSWORD postgres:16.15)
containers+=("$postgres")
for image in mysql:8.4 mariadb:11.4; do
  id=$(docker run -d --rm -p 127.0.0.1::3306 -e MYSQL_ROOT_PASSWORD \
    -e MYSQL_DATABASE=dbm -e MYSQL_ROOT_HOST=% "$image" --general-log=ON --log-output=TABLE)
  containers+=("$id")
done
redis=$(docker run -d --rm -p 127.0.0.1::6379 redis:6.2.3-alpine)
containers+=("$redis")
export DBM_REDIS_PORT
DBM_REDIS_PORT=$(docker port "$redis" 6379/tcp | cut -d: -f2)
export DBM_PG_PORT DBM_MYSQL_PORT DBM_MARIA_PORT
DBM_PG_PORT=$(docker port "$postgres" 5432/tcp | cut -d: -f2)
DBM_MYSQL_PORT=$(docker port "${containers[1]}" 3306/tcp | cut -d: -f2)
DBM_MARIA_PORT=$(docker port "${containers[2]}" 3306/tcp | cut -d: -f2)

npm pack -w @beacon-observability/nodejs -w @beacon-observability/profiler-nodejs \
  -w @beacon-observability/security-nodejs --pack-destination "$work" --silent
cp beacon/dbm/{aliases.cjs,live.cjs,verify.mjs} "$work/"
# Resolve the AWS clients from the repository lockfile while preloading the packed SDK.
ln -s "$PWD/beacon/dbm/aws.cjs" "$work/aws.cjs"
# Flush the public Security runtime before the existing fixture reads its file.
sed 's|await globalThis.__securityQaShutdown?.({ timeoutMillis: 2_000 });|await (await import("@beacon-observability/security-nodejs")).shutdown();|' \
  packages/security-nodejs/tests/integration/database/query.mjs > "$work/security.mjs"
cd "$work"
printf '%s\n' '{"name":"dbm-live","private":true}' > package.json
npm install --prefer-offline --no-audit --no-fund ./*.tgz pg@8.7.1 ioredis@5.6.1 mysql2@3.22.0 express@4
for attempt in {1..90}; do
  if docker exec "$postgres" pg_isready -h 127.0.0.1 -U postgres >/dev/null &&
    docker exec "$redis" redis-cli ping | grep -q PONG &&
    docker exec "${containers[1]}" mysqladmin ping -h 127.0.0.1 --silent &&
    docker exec "${containers[2]}" mariadb-admin ping -h 127.0.0.1 --silent; then
    break
  fi
  if [[ "$attempt" == 90 ]]; then echo 'Database readiness timeout' >&2; exit 1; fi
  sleep 1
done
node verify.mjs
