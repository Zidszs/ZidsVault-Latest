#!/usr/bin/env bash
# Apply deploy/sql/roles.sql as the Postgres bootstrap administrator.
# Intended to run inside the postgres:16 image. Does not need host psql.
# Idempotent: roles.sql uses IF NOT EXISTS / GRANT / ALTER ROLE.
set -euo pipefail

ROLES_SQL="${ROLES_SQL:-/roles.sql}"
PGHOST="${PGHOST:-postgres}"
PGPORT="${PGPORT:-5432}"
PGUSER="${PGUSER:-${POSTGRES_USER:-zidsvault}}"
PGDATABASE="${PGDATABASE:-${POSTGRES_DB:-zidsvault}}"
PGPASSWORD="${PGPASSWORD:-${POSTGRES_PASSWORD:-}}"
OWNER_PASSWORD="${ZIDSVAULT_OWNER_PASSWORD:-}"
APP_PASSWORD="${ZIDSVAULT_APP_PASSWORD:-}"

if [[ -z "$PGPASSWORD" ]]; then
  echo "POSTGRES_PASSWORD is required to apply roles.sql" >&2
  exit 1
fi
if [[ -z "$OWNER_PASSWORD" || -z "$APP_PASSWORD" ]]; then
  echo "ZIDSVAULT_OWNER_PASSWORD and ZIDSVAULT_APP_PASSWORD are required" >&2
  exit 1
fi
if [[ "$OWNER_PASSWORD" == REPLACE_WITH_* || "$APP_PASSWORD" == REPLACE_WITH_* ]]; then
  echo "replace ZIDSVAULT_OWNER_PASSWORD and ZIDSVAULT_APP_PASSWORD placeholders before first boot" >&2
  exit 1
fi
if [[ ! "$PGDATABASE" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
  echo "POSTGRES_DB must be a simple identifier" >&2
  exit 1
fi
if [[ ! -f "$ROLES_SQL" ]]; then
  echo "roles file not found: $ROLES_SQL" >&2
  exit 1
fi

sql_quote() {
  local value=$1
  printf "%s" "${value//\'/\'\'}"
}

owner_esc=$(sql_quote "$OWNER_PASSWORD")
app_esc=$(sql_quote "$APP_PASSWORD")

tmp="${TMPDIR:-/tmp}/zidsvault-roles.$$.sql"
trap 'rm -f "$tmp"' EXIT

while IFS= read -r line || [[ -n "$line" ]]; do
  line=${line//REPLACE_WITH_OWNER_DB_PASSWORD/$owner_esc}
  line=${line//REPLACE_WITH_APP_DB_PASSWORD/$app_esc}
  line=${line//DATABASE zidsvault/DATABASE $PGDATABASE}
  printf '%s\n' "$line"
done < "$ROLES_SQL" > "$tmp"

export PGPASSWORD PGHOST PGPORT PGUSER PGDATABASE

ready=0
for _ in $(seq 1 30); do
  if pg_isready -q; then
    ready=1
    break
  fi
  sleep 1
done
if [[ "$ready" -ne 1 ]]; then
  echo "postgres is not ready at ${PGHOST}:${PGPORT}" >&2
  exit 1
fi

psql -v ON_ERROR_STOP=1 -f "$tmp"
