#!/usr/bin/env bash
# Pull-based deploy. Run by vulnboard-deploy.timer every 5 minutes.
#
# 1. Fetch origin/main.
# 2. If there is a new commit, wait until its GitHub checks have all passed.
# 3. Check it out, rebuild, start, and wait for /api/health.
# 4. If the new version is not healthy, go back to the previous commit.
#
# Nothing connects in to this machine: it only makes outbound requests to GitHub.
set -euo pipefail

APP_DIR="${APP_DIR:-/opt/vulnboard}"
BRANCH="${BRANCH:-main}"
REPO="${REPO:-Kinetic-Sameer/vulnboard}"
HEALTH_URL="${HEALTH_URL:-http://127.0.0.1:8080/api/health}"
COMPOSE=(docker compose -f docker-compose.yml -f deploy/compose.server.yml)

log() { echo "[deploy] $*"; }

cd "$APP_DIR"
exec 9>"$APP_DIR/.deploy.lock"
flock -n 9 || { log "another deploy is running"; exit 0; }

git fetch --quiet origin "$BRANCH"
current=$(git rev-parse HEAD)
target=$(git rev-parse "origin/$BRANCH")
if [[ "$current" == "$target" && "${1:-}" != "--force" ]]; then
  exit 0
fi
if [[ -f .deploy-failed && "$(cat .deploy-failed)" == "$target" && "${1:-}" != "--force" ]]; then
  exit 0 # already tried this commit and rolled back; push a fix or run with --force
fi
log "new commit ${target:0:7} (running ${current:0:7})"

# Only deploy commits whose checks have all finished and passed. Public repo,
# so this needs no token (60 unauthenticated requests an hour is plenty).
checks=$(curl -fsS -H 'Accept: application/vnd.github+json' \
  "https://api.github.com/repos/$REPO/commits/$target/check-runs?per_page=100")
total=$(jq '.total_count' <<<"$checks")
pending=$(jq '[.check_runs[] | select(.status != "completed")] | length' <<<"$checks")
failed=$(jq '[.check_runs[] | select(.status == "completed" and (.conclusion | IN("success","skipped","neutral") | not))] | length' <<<"$checks")
if (( total == 0 || pending > 0 )); then
  log "checks not finished yet ($pending pending of $total), will try again"
  exit 0
fi
if (( failed > 0 )); then
  log "checks failed on ${target:0:7}, not deploying"
  exit 0
fi

healthy() {
  for _ in $(seq 1 30); do
    curl -fsS --max-time 2 "$HEALTH_URL" >/dev/null 2>&1 && return 0
    sleep 2
  done
  return 1
}

up() {
  git checkout --quiet --detach "$1"
  "${COMPOSE[@]}" up -d --build --remove-orphans
}

up "$target"
if healthy; then
  log "deployed ${target:0:7}"
  rm -f .deploy-failed
  docker image prune -f >/dev/null
  exit 0
fi

# Note: migrations only go forward. If the failed commit added one, the old
# version may not like the new schema; check the logs before anything else.
log "${target:0:7} is not healthy, rolling back to ${current:0:7}"
echo "$target" >.deploy-failed
"${COMPOSE[@]}" logs --tail=50 api >&2 || true
up "$current"
if healthy; then log "rolled back"; else log "rollback is not healthy either, needs a look"; fi
exit 1
