#!/usr/bin/env bash
# One-time server setup. Safe to run again: every step checks before it acts.
#
#   sudo ./deploy/install.sh vulnboard.example.com
#
# Creates the vulnboard user, clones the repo to /opt/vulnboard, writes .env
# with random secrets (first run only), starts the stack, loads the demo data
# and turns on the deploy, backup and demo-reset timers.
# Firewall and SSH hardening stay manual (deploy/README.md step 7), so this
# script can never lock you out.
set -euo pipefail

HOSTNAME_ARG="${1:-}"
REPO_URL="${REPO_URL:-https://github.com/Kinetic-Sameer/vulnboard.git}"
APP_DIR=/opt/vulnboard
BACKUP_DIR=/var/backups/vulnboard
APP_USER=vulnboard
APP_HOME=/var/lib/vulnboard

say() { echo "==> $*"; }
die() { echo "error: $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run with sudo"
[[ -n "$HOSTNAME_ARG" ]] || die "usage: sudo $0 <public hostname, e.g. vulnboard.example.com>"
command -v docker >/dev/null || die "install Docker Engine first: https://docs.docker.com/engine/install/ubuntu/"
docker compose version >/dev/null 2>&1 || die "the docker compose plugin is missing"

say "packages"
apt-get install -y -qq git jq curl openssl >/dev/null

say "user $APP_USER"
if ! id "$APP_USER" >/dev/null 2>&1; then
  adduser --system --group --no-create-home --shell /usr/sbin/nologin "$APP_USER"
fi
usermod -aG docker "$APP_USER"
# Docker keeps its client config in ~/.docker, so the user needs a real home.
usermod -d "$APP_HOME" "$APP_USER"
mkdir -p "$APP_DIR" "$BACKUP_DIR" "$APP_HOME"
chown "$APP_USER:$APP_USER" "$APP_DIR" "$BACKUP_DIR" "$APP_HOME"

as_app() { sudo -u "$APP_USER" -H "$@"; }

say "code in $APP_DIR"
if [[ ! -d "$APP_DIR/.git" ]]; then
  as_app git clone --quiet "$REPO_URL" "$APP_DIR"
else
  as_app git -C "$APP_DIR" fetch --quiet origin
fi

say ".env"
if [[ ! -f "$APP_DIR/.env" ]]; then
  demo_password=$(openssl rand -base64 18 | tr -dc 'A-Za-z0-9' | head -c 16)
  umask 077
  cat >"$APP_DIR/.env" <<EOF
POSTGRES_PASSWORD=$(openssl rand -hex 24)
JWT_SECRET=$(openssl rand -base64 48 | tr -d '\n')
APP_ORIGINS=https://$HOSTNAME_ARG
DEMO_MODE=true
DEMO_PASSWORD=$demo_password
EOF
  chown "$APP_USER:$APP_USER" "$APP_DIR/.env"
  chmod 600 "$APP_DIR/.env"
  say "demo password (also in $APP_DIR/.env): $demo_password"
else
  say ".env already exists, left as it is"
fi

say "building and starting (the first build takes a few minutes)"
cd "$APP_DIR"
as_app docker compose -f docker-compose.yml -f deploy/compose.server.yml up -d --build --remove-orphans

say "waiting for the API"
for _ in $(seq 1 60); do
  if curl -fsS --max-time 2 http://127.0.0.1:8080/api/health >/dev/null 2>&1; then break; fi
  sleep 2
done
curl -fsS --max-time 2 http://127.0.0.1:8080/api/health >/dev/null || die "the API did not come up; check: docker compose logs api"

say "demo data"
as_app "$APP_DIR/deploy/demo-reset.sh"

say "timers"
cp "$APP_DIR"/deploy/systemd/vulnboard-* /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now vulnboard-deploy.timer vulnboard-backup.timer vulnboard-demo-reset.timer >/dev/null

cat <<EOF

Done. VulnBoard is running on http://127.0.0.1:8080
Next:
  1. Point the tunnel at it: hostname $HOSTNAME_ARG -> http://localhost:8080 (deploy/README.md step 6)
  2. Harden the box if you have not yet (step 7)
  3. From now on, just git push: the server deploys green commits within 5 minutes.
     Watch it with: journalctl -u vulnboard-deploy -f
EOF
