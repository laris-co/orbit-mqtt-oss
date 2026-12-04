#!/usr/bin/env bash
# Orbit MQTT on a fresh Ubuntu server (a DigitalOcean droplet, or any Ubuntu 22.04 / 24.04 box), one command:
#
#   curl -fsSL https://raw.githubusercontent.com/laris-co/orbit-mqtt-oss/main/deploy/digitalocean/install.sh | sudo bash
#
# With a domain (its A record already pointing here) you also get HTTPS and WSS on 443 from Let's Encrypt:
#
#   curl -fsSL .../install.sh | sudo ORBIT_DOMAIN=mqtt.example.com ORBIT_ADMIN_EMAIL=you@example.com bash
#
# It installs Docker if missing, puts the stack in /opt/orbit, writes /opt/orbit/.env with random
# secrets (kept on later runs), pulls the prebuilt images from ghcr.io, starts everything, makes the
# first admin and prints where to go. Running it again upgrades to the newest images.
#
# Settings (environment):
#   ORBIT_DOMAIN       host name for HTTPS (empty = plain HTTP on port 8084)
#   ORBIT_MQTT_PORT, ORBIT_WS_PORT, ORBIT_HTTP_PORT  host ports on first install (default 1883, 8083, 8084)
#   ORBIT_ADMIN_EMAIL  first admin's email (default admin@<domain> or admin@orbit.local)
#   ORBIT_DIR          install directory (default /opt/orbit)
#   ORBIT_REF          git branch or tag of the files (default main); ORBIT_TAG picks the image tag
#   ORBIT_METRICS      1 = also run telegraf for host CPU, memory and disk in the web UI (default 1)
#   ORBIT_SRC          a local checkout to copy the files from instead of GitHub (for testing)
set -euo pipefail

REPO=laris-co/orbit-mqtt-oss
REF=${ORBIT_REF:-main}
DIR=${ORBIT_DIR:-/opt/orbit}
DOMAIN=${ORBIT_DOMAIN:-}
METRICS=${ORBIT_METRICS:-1}
RAW="https://raw.githubusercontent.com/$REPO/$REF"

say() { printf '\n==> %s\n' "$*"; }
die() { printf 'orbit install: %s\n' "$*" >&2; exit 1; }
# random letters and digits; reads a fixed 4 KB so no pipe is cut early (pipefail + SIGPIPE)
rand() { head -c 4096 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9' | cut -c1-"$1"; }

[ "$(id -u)" = 0 ] || [ -n "${ORBIT_SRC:-}" ] || die "run as root (sudo bash)"

# ── 1. Docker ───────────────────────────────────────────────────────────────────────────────
if ! command -v docker >/dev/null 2>&1; then
  say "Installing Docker (get.docker.com)"
  curl -fsSL https://get.docker.com | sh
fi
docker compose version >/dev/null 2>&1 || die "docker compose plugin missing; install docker-compose-plugin"

# ── 2. Files ────────────────────────────────────────────────────────────────────────────────
say "Files in $DIR"
mkdir -p "$DIR"
cd "$DIR"
fetch() {  # fetch <repo path> <local name>
  if [ -n "${ORBIT_SRC:-}" ]; then cp "$ORBIT_SRC/$1" "$2"; else curl -fsSL "$RAW/$1" -o "$2"; fi
}
fetch docker-compose.yml docker-compose.yml
fetch deploy/digitalocean/compose.https.yml compose.https.yml
fetch deploy/digitalocean/Caddyfile Caddyfile

# ── 3. Settings: made once, kept on later runs ──────────────────────────────────────────────
if [ ! -f .env ]; then
  say "Writing .env with new random secrets"
  sock_gid=$(stat -c %g /var/run/docker.sock 2>/dev/null || echo 0)
  umask 077
  {
    echo "# Orbit settings, written by install.sh on $(date -u +%Y-%m-%dT%H:%MZ). Keep this file private."
    echo "ORBIT_MQTT_PORT=${ORBIT_MQTT_PORT:-1883}"
    echo "ORBIT_WS_PORT=${ORBIT_WS_PORT:-8083}"
    if [ -n "$DOMAIN" ]; then
      echo "ORBIT_DOMAIN=$DOMAIN"
      echo "# plain HTTP stays on the box; people use https://$DOMAIN"
      echo "ORBIT_HTTP_PORT=127.0.0.1:8084"
      echo "ORBIT_PASSKEY_RP_ID=$DOMAIN"
      echo "ORBIT_PASSKEY_ORIGINS=https://$DOMAIN"
      echo "# OAuth for MCP: claude.ai connectors sign in at https://$DOMAIN/mcp"
      echo "ORBIT_PUBLIC_URL=https://$DOMAIN"
    else
      echo "ORBIT_HTTP_PORT=${ORBIT_HTTP_PORT:-8084}"
    fi
    echo "ORBIT_METRICS_PASSWORD=$(rand 32)"
    echo "ORBIT_METRICS_CONTAINERS=orbit-*"
    echo "DOCKER_GID=$sock_gid"
    echo "ORBIT_LOGIN_FAILS=10"
    echo "ORBIT_MSG_LIMIT=0"
    if [ -n "${ORBIT_TAG:-}" ]; then echo "ORBIT_TAG=$ORBIT_TAG"; fi
  } > .env
  umask 022
fi
DOMAIN=$(sed -n 's/^ORBIT_DOMAIN=//p' .env)

FILES=(-f docker-compose.yml)
[ -n "$DOMAIN" ] && FILES+=(-f compose.https.yml)
PROFILE=()
[ "$METRICS" = 1 ] && PROFILE=(--profile metrics)
dc() { docker compose -p orbit "${FILES[@]}" "${PROFILE[@]}" "$@"; }

# ── 4. Start ────────────────────────────────────────────────────────────────────────────────
say "Pulling images from ghcr.io/$REPO"
dc pull --quiet
say "Starting"
dc up -d --no-build --remove-orphans

for _ in $(seq 60); do
  dc exec -T orbit orbit --help >/dev/null 2>&1 && break
  sleep 2
done

# ── 5. First admin (only when there is none yet) ────────────────────────────────────────────
CRED="$DIR/admin.txt"
if [ ! -f "$CRED" ]; then
  EMAIL=${ORBIT_ADMIN_EMAIL:-admin@${DOMAIN:-orbit.local}}
  PW=$(rand 24)
  dc exec -T orbit orbit superuser upsert "$EMAIL" "$PW" >/dev/null
  umask 077
  printf 'email: %s\npassword: %s\n' "$EMAIL" "$PW" > "$CRED"
  umask 022
fi

# ── 6. Where to go ──────────────────────────────────────────────────────────────────────────
IP=$(curl -fsS --max-time 2 http://169.254.169.254/metadata/v1/interfaces/public/0/ipv4/address 2>/dev/null \
  || hostname -I 2>/dev/null | awk '{print $1}' || echo "<server-ip>")
HTTP_PORT=$(sed -n 's/^ORBIT_HTTP_PORT=//p' .env)
MQTT_PORT=$(sed -n 's/^ORBIT_MQTT_PORT=//p' .env)
WS_PORT=$(sed -n 's/^ORBIT_WS_PORT=//p' .env)
if [ -n "$DOMAIN" ]; then WEB="https://$DOMAIN"; else WEB="http://$IP:$HTTP_PORT"; fi

cat <<MSG

  Orbit MQTT is running in $DIR

  Admin       $WEB/_/        sign in with $CRED, then add a passkey
  Web UI      $WEB/orbit
  MQTT        mqtt://$IP:$MQTT_PORT
  WebSocket   ws://$IP:$WS_PORT$( [ -n "$DOMAIN" ] && printf '\n  Secure WS   wss://%s/mqtt' "$DOMAIN")
  MCP         $WEB/mcp       tokens: web UI, MCP tab$( [ -n "$DOMAIN" ] && printf "; claude.ai connector: add %s/mcp (OAuth)" "$WEB")

  First device:
    cd $DIR && docker compose -p orbit exec orbit orbit device add sensor1 "first device"
    cd $DIR && docker compose -p orbit exec orbit orbit rule add sensor1 'sensors/%u/#' readwrite

MSG
if [ -z "$DOMAIN" ]; then
  echo "  Note: without ORBIT_DOMAIN the admin page is plain HTTP. Passwords cross the network unencrypted;"
  echo "  set a domain and run this script again (keeps your data), or reach the admin through an ssh tunnel."
  echo
fi
