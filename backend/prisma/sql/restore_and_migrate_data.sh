#!/usr/bin/env bash
# Restaura tablas legacy desde el backup y migra los datos al schema v4.
# Usar cuando prisma migrate ya corrió pero migrate_legacy_data no pudo (tablas legacy borradas).
#
# Uso:
#   ./prisma/sql/restore_and_migrate_data.sh
#   ./prisma/sql/restore_and_migrate_data.sh backend/backup_pre_v4_20260627_122636.dump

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

DB_USER="${DB_USER:-LTIdbUser}"
DB_NAME="${DB_NAME:-LTIdb}"
BACKUP_FILE="${1:-$(ls -t backup_pre_v4_*.dump 2>/dev/null | head -1)}"

if [[ -z "${BACKUP_FILE}" || ! -f "${BACKUP_FILE}" ]]; then
  echo "ERROR: No se encontró backup_pre_v4_*.dump"
  echo "Uso: $0 [ruta/al/backup.dump]"
  exit 1
fi

if [[ -z "${ENCRYPTION_KEY:-}" ]]; then
  echo "ERROR: ENCRYPTION_KEY no definida en backend/.env"
  exit 1
fi

detect_pg_container() {
  if [[ -n "${PG_CONTAINER:-}" ]]; then echo "$PG_CONTAINER"; return 0; fi
  local cid=""
  [[ -f "$PROJECT_DIR/docker-compose.yml" ]] && cid=$(cd "$PROJECT_DIR" && docker compose ps -q db 2>/dev/null | head -1 || true)
  [[ -z "$cid" ]] && cid=$(docker ps --filter "publish=5432" --format '{{.ID}}' 2>/dev/null | head -1 || true)
  [[ -n "$cid" ]] && echo "$cid"
}

CONTAINER=$(detect_pg_container) || { echo "ERROR: contenedor Postgres no encontrado"; exit 1; }

echo "==> Backup: ${BACKUP_FILE}"
echo "==> Contenedor: ${CONTAINER:0:12}"

docker cp "$BACKUP_FILE" "${CONTAINER}:/tmp/legacy_backup.dump"

echo "==> Convirtiendo backup a SQL..."
docker exec "$CONTAINER" pg_restore -f /tmp/legacy_tables.sql --no-owner --no-acl /tmp/legacy_backup.dump

echo "==> Restaurando tablas legacy (Candidate, Education, WorkExperience, Resume)..."
docker exec "$CONTAINER" psql -U "$DB_USER" -d "$DB_NAME" -v ON_ERROR_STOP=1 -c \
  'DROP TABLE IF EXISTS "Resume","WorkExperience","Education","Candidate" CASCADE;'

# pg_restore -t falla con dumps de pg_dump 18 (\restrict); importamos por SQL filtrado
docker exec "$CONTAINER" bash -c \
  'sed -n "30,161p;181,203p;210,435p" /tmp/legacy_tables.sql | psql -U '"$DB_USER"' -d '"$DB_NAME"' -v ON_ERROR_STOP=1'

echo "==> Migrando datos legacy → v4..."
docker exec -i "$CONTAINER" psql -U "$DB_USER" -d "$DB_NAME" \
  -v encryption_key="$ENCRYPTION_KEY" < prisma/sql/migrate_legacy_data.sql

echo ""
echo "Datos migrados. Verifica:"
docker exec "$CONTAINER" psql -U "$DB_USER" -d "$DB_NAME" -c \
  "SELECT 'candidate' AS tabla, COUNT(*) FROM candidate
   UNION ALL SELECT 'education', COUNT(*) FROM education
   UNION ALL SELECT 'work_experience', COUNT(*) FROM work_experience
   UNION ALL SELECT 'resume', COUNT(*) FROM resume
   UNION ALL SELECT 'application', COUNT(*) FROM application;"
