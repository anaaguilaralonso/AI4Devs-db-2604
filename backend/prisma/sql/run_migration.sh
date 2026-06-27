#!/usr/bin/env bash
# Migración BD v4 SIN cambiar backend/src ni schema.prisma
# Capa de compatibilidad: vistas "Candidate", "Education", etc.
#
# Uso: ./prisma/sql/run_migration.sh
# Requiere: ENCRYPTION_KEY en backend/.env (mín. 32 chars)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
PROJECT_DIR="$(cd "$BACKEND_DIR/.." && pwd)"

cd "$BACKEND_DIR"

if [[ -f .env ]]; then
  set -a
  # shellcheck disable=SC1091
  source .env
  set +a
fi

if [[ -z "${DATABASE_URL:-}" ]]; then
  echo "ERROR: DATABASE_URL no definida en backend/.env"
  exit 1
fi

if [[ -z "${ENCRYPTION_KEY:-}" ]]; then
  export ENCRYPTION_KEY="change-me-use-secrets-manager-in-prod-32ch"
  echo "AVISO: usando ENCRYPTION_KEY por defecto de desarrollo. Configúrala en .env para producción."
fi

if [[ ${#ENCRYPTION_KEY} -lt 32 ]]; then
  echo "ERROR: ENCRYPTION_KEY debe tener al menos 32 caracteres (actual: ${#ENCRYPTION_KEY})"
  exit 1
fi

DB_USER="${DB_USER:-LTIdbUser}"
DB_NAME="${DB_NAME:-LTIdb}"

detect_pg_container() {
  if [[ -n "${PG_CONTAINER:-}" ]]; then echo "$PG_CONTAINER"; return 0; fi
  local cid=""
  [[ -f "$PROJECT_DIR/docker-compose.yml" ]] && cid=$(cd "$PROJECT_DIR" && docker compose ps -q db 2>/dev/null | head -1 || true)
  [[ -z "$cid" ]] && cid=$(docker ps --filter "publish=5432" --format '{{.ID}}' 2>/dev/null | head -1 || true)
  [[ -n "$cid" ]] && echo "$cid"
}

run_pg_dump() {
  local outfile="$1"
  if command -v pg_dump >/dev/null 2>&1; then
    pg_dump -Fc "$DATABASE_URL" -f "$outfile"
    return
  fi
  local container
  container=$(detect_pg_container) || { echo "ERROR: pg_dump no disponible"; exit 1; }
  echo "   (docker exec ${container:0:12})"
  docker exec "$container" pg_dump -Fc -U "$DB_USER" -d "$DB_NAME" > "$outfile"
}

run_psql_file() {
  local file="$1"
  shift
  if command -v psql >/dev/null 2>&1; then
    psql "$DATABASE_URL" "$@" -f "$file"
    return
  fi
  local container
  container=$(detect_pg_container) || { echo "ERROR: psql no disponible"; exit 1; }
  echo "   (docker exec ${container:0:12})"
  docker exec -i "$container" psql -U "$DB_USER" -d "$DB_NAME" "$@" < "$file"
}

run_psql_inline() {
  if command -v psql >/dev/null 2>&1; then
    psql "$DATABASE_URL" "$@"
    return
  fi
  local container
  container=$(detect_pg_container) || exit 1
  docker exec "$container" psql -U "$DB_USER" -d "$DB_NAME" "$@"
}

BACKUP_FILE="backup_pre_compat_$(date +%Y%m%d_%H%M%S).dump"

echo "==> 1/9 Backup → ${BACKUP_FILE}"
run_pg_dump "$BACKUP_FILE"

echo "==> 2/9 Verificación pre-migración"
run_psql_file prisma/sql/00_verify_pre_migration.sql

echo "==> 3/9 Crear tablas v4 (paralelo a legacy)"
run_psql_file prisma/sql/01_create_v4_tables.sql

echo "==> 4/9 Funciones de cifrado"
run_psql_file prisma/sql/00_crypto_functions.sql

echo "==> 5/9 Migrar datos legacy → v4"
run_psql_file prisma/sql/migrate_legacy_data.sql -v "encryption_key=$ENCRYPTION_KEY"

echo "==> 6/9 Extensiones v4 (triggers, RLS, vistas internas)"
run_psql_file prisma/sql/v4_extensions.sql

echo "==> 7/9 Permisos app (BYPASSRLS + contexto en rol)"
run_psql_file prisma/sql/02_app_compat_grants.sql -v "encryption_key=$ENCRYPTION_KEY"

echo "==> 8/9 Capa compatibilidad (vistas Candidate, Education...)"
run_psql_file prisma/sql/03_legacy_compat_views.sql

echo "==> 9/9 Verificación post-migración"
run_psql_inline -c "SELECT COUNT(*) AS candidates_compat FROM \"Candidate\";" \
  -c "SELECT COUNT(*) AS candidates_v4 FROM candidate;" \
  -c "SELECT id, \"firstName\", email FROM \"Candidate\" ORDER BY id LIMIT 3;"

echo ""
echo "Migración compat completada."
echo "  Backup: ${BACKUP_FILE}"
echo "  Source de la app: SIN CAMBIOS"
echo "  Prueba: cd backend && npm run dev"
echo "          curl http://localhost:3010/candidates/2  # si existe ruta GET"
