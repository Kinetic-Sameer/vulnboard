#!/usr/bin/env bash
# Nightly database dump, kept for 14 days. Run by vulnboard-backup.timer.
set -euo pipefail
BACKUP_DIR="${BACKUP_DIR:-/var/backups/vulnboard}"
cd "${APP_DIR:-/opt/vulnboard}"
mkdir -p "$BACKUP_DIR"
file="$BACKUP_DIR/vulnboard-$(date +%F).sql.gz"
docker compose -f docker-compose.yml -f deploy/compose.server.yml \
  exec -T db pg_dump -U vulnboard vulnboard | gzip >"$file"
find "$BACKUP_DIR" -name 'vulnboard-*.sql.gz' -mtime +14 -delete
echo "[backup] wrote $file"
