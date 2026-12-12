#!/usr/bin/env bash
# Puts the public demo back to its starting state. Run nightly by vulnboard-demo-reset.timer.
set -euo pipefail
cd "${APP_DIR:-/opt/vulnboard}"
docker compose -f docker-compose.yml -f deploy/compose.server.yml \
  exec -T api node apps/api/dist/db/seed.js --reset
