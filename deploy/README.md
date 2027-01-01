# Deploying to a home Ubuntu server

The code lives on the server as a normal git clone. The server talks to GitHub,
and GitHub never talks to the server:

```mermaid
flowchart LR
  dev[git push] --> gh[GitHub<br/>CI + CodeQL]
  subgraph server [Ubuntu server]
    timer[systemd timer<br/>every 5 min] --> script[deploy.sh]
    script -- "git fetch, check-runs API" --> gh
    script --> compose[docker compose<br/>db, api, web, edge]
    cf[cloudflared] --> compose
  end
  visitor([Visitor]) --> cfe[Cloudflare edge<br/>TLS, HSTS] --> cf
```

Every 5 minutes `deploy.sh` fetches `main`. When there is a new commit it asks
the GitHub API whether all of that commit's checks have passed. If they have,
it checks the commit out, rebuilds the images on the server, starts them and
waits for `/api/health`. If the new version doesn't come up, it goes back to
the previous commit and skips the broken one until a newer commit arrives.

**Why not a self-hosted GitHub Actions runner?** The repo is public. A runner
on this machine could end up running code from someone else's pull request
inside my home network. Pulling means the only connections are outbound, there
are no secrets stored in GitHub, and there are no inbound ports.

## Quick setup

Steps 1 to 5 below are scripted. With Docker installed and the repo on GitHub:

```bash
curl -fsSLO https://raw.githubusercontent.com/Kinetic-Sameer/vulnboard/main/deploy/install.sh
less install.sh                                  # read it before running it
sudo bash install.sh vulnboard.example.com
```

It is safe to run again. Then do steps 6 and 7 by hand. The rest of this page
explains what the script does.

## 1. Install the basics

```bash
sudo apt update && sudo apt install -y git jq curl ca-certificates
# Docker Engine and the compose plugin: https://docs.docker.com/engine/install/ubuntu/
```

## 2. A user for the app

```bash
sudo adduser --system --group --no-create-home --shell /usr/sbin/nologin vulnboard
sudo usermod -aG docker vulnboard        # note: docker group is root-equivalent
sudo mkdir -p /opt/vulnboard /var/backups/vulnboard
sudo chown vulnboard:vulnboard /opt/vulnboard /var/backups/vulnboard
sudo -u vulnboard git clone https://github.com/Kinetic-Sameer/vulnboard.git /opt/vulnboard
```

The repo is public, so the clone needs no credentials. If it ever goes
private, add a read-only deploy key for the clone, and give `curl` in
`deploy.sh` a fine-grained token with read access to checks.

## 3. Secrets

```bash
sudo -u vulnboard cp /opt/vulnboard/.env.example /opt/vulnboard/.env
sudo chmod 600 /opt/vulnboard/.env
sudo -u vulnboard nano /opt/vulnboard/.env
```

| Variable | Value |
| --- | --- |
| `POSTGRES_PASSWORD` | long random string |
| `JWT_SECRET` | `node -e "console.log(require('crypto').randomBytes(48).toString('base64url'))"` or `openssl rand -base64 48` |
| `APP_ORIGINS` | `https://vulnboard.example.com` (your real hostname) |
| `NVD_API_KEY` | optional, raises NVD's limit from 5 to 50 requests in 30 seconds ([request one](https://nvd.nist.gov/developers/request-an-api-key)) |
| `GITHUB_TOKEN` | optional, a token with no permissions, raises the limit for reading public advisories |
| `DEMO_MODE` | `true` for the public demo (allows the nightly reset, and stops visitors changing the shared passwords) |
| `DEMO_PASSWORD` | the password you will show on the README for the demo accounts |

`DATABASE_URL` in `.env` is only for running outside Docker; Compose builds its
own.

## 4. First start

```bash
cd /opt/vulnboard
sudo -u vulnboard docker compose -f docker-compose.yml -f deploy/compose.server.yml up -d --build
curl -s http://127.0.0.1:8080/api/health          # {"status":"ok"}
sudo -u vulnboard ./deploy/demo-reset.sh           # loads the demo data
```

The edge is published on `127.0.0.1:8080` only. Docker-published ports bypass
ufw, so publishing on `0.0.0.0` would expose the app to the whole LAN (and
the internet, if the router forwards anything).

## 5. Timers

```bash
sudo cp /opt/vulnboard/deploy/systemd/vulnboard-* /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now vulnboard-deploy.timer vulnboard-demo-reset.timer vulnboard-backup.timer
systemctl list-timers 'vulnboard-*'
```

| Timer | When | What |
| --- | --- | --- |
| `vulnboard-deploy` | every 5 min | deploy new green commits from `main` |
| `vulnboard-backup` | 02:30 | `pg_dump` to `/var/backups/vulnboard`, kept 14 days |
| `vulnboard-demo-reset` | 03:00 | wipe and re-seed the demo (needs `DEMO_MODE=true`) |

The unit files are copied, not linked, so copy them again if they change in
the repo.

## 6. Cloudflare Tunnel

If `cloudflared` runs as a service on the host (`cloudflared service install`),
add a public hostname to the tunnel, either in the Zero Trust dashboard
(Networks > Tunnels > your tunnel > Public Hostname) or in its `config.yml`:

```yaml
ingress:
  - hostname: vulnboard.example.com
    service: http://localhost:8080
  # ...other hostnames (Panelverse)...
  - service: http_status:404
```

If `cloudflared` runs in a container instead, give it `network_mode: host` so
`localhost:8080` reaches the edge.

In the Cloudflare dashboard for the domain:

- SSL/TLS: **Full**, **Always Use HTTPS** on, **HSTS** on.
- Security: a rate limiting rule on `/api/auth/login` is a cheap extra layer on
  top of the app's own limiter.

nginx takes the visitor's address from `CF-Connecting-IP`, so the app's login
rate limit works per visitor rather than treating everyone as one tunnel IP.

## 7. Harden the box

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow from 192.168.0.0/16 to any port 22 proto tcp   # SSH from the LAN only
sudo ufw enable

sudo apt install -y unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades
```

In `/etc/ssh/sshd_config`: `PasswordAuthentication no` and
`PermitRootLogin no`, then `sudo systemctl restart ssh`.

Add an Uptime Kuma HTTP monitor for `https://vulnboard.example.com/api/health`.

## Day to day

```bash
journalctl -u vulnboard-deploy -n 50          # what the deploy timer did
sudo -u vulnboard /opt/vulnboard/deploy/deploy.sh --force   # deploy now, even a commit that failed before
docker compose -f docker-compose.yml -f deploy/compose.server.yml logs -f api
```

Rollback limits: migrations only go forward. If a broken commit added a
migration, the previous version starts against the newer schema. Keep
migrations additive (new columns nullable, no renames in the same release)
and this stays safe.
