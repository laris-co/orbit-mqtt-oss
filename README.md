# Orbit MQTT

An MQTT broker where every device gets its own login and only its own topics. Mosquitto moves the
messages; [mosquitto-go-auth](https://github.com/iegomez/mosquitto-go-auth) asks **orbit**, a small Go
service built on [PocketBase](https://pocketbase.io), whether a login is good and whether it may use a
topic. Adding a customer is one command, not a password file edit and a broker restart.

```
  device ── MQTT       :1884 ─────────────────────► broker :1883 ─┐
  device ── WebSocket  :8085 ─────────────────────► broker :8083 ─┤ go-auth asks orbit /goauth/*
  people ── HTTP       :8084 /_/ /api ──► kong ───► orbit  :8090 ◄┘ (kong refuses /goauth from outside)
  agents ── MCP        :8084 /mcp ──────► kong ───► orbit  :8090    (Bearer token)
```

MQTT goes straight to Mosquitto, over TCP and WebSocket: Mosquitto does both itself, and a TCP relay in
front of it adds a hop and a second idle timeout. Kong is the gateway for HTTP only. orbit publishes no
port.

## Quick start

```
cp .env.example .env
docker compose up -d            # pulls the images from ghcr.io; --build builds them here
docker compose exec orbit orbit device add sensor1 "first device"
docker compose exec orbit orbit rule add sensor1 'acme/%u/#' readwrite
docker compose exec orbit orbit list
```

`device add` prints a random 24-character password once. Orbit keeps only a bcrypt hash.

```
mosquitto_sub -h localhost -p 1884 -u sensor1 -P '<password>' -t 'acme/sensor1/#'
```

Admin UI: `http://localhost:8084/_/`. Create the first admin with
`docker compose exec orbit orbit superuser upsert you@example.com '<password>'`.

## Commands

| command | what it does |
|---|---|
| `device add <name> [note] [--superuser]` | new device, or a new password for an existing one |
| `device remove <name>` | removes the device and its rules |
| `device enable\|disable <name>` | off = logins refused within 60 s; rules stay |
| `rule add <name\|*> <pattern> <read\|write\|readwrite\|deny>` | `*` = every login; `deny` wins |
| `rule remove <id>` | ids are shown by `list` |
| `list` | devices, wallets and their rules |
| `wallet add\|remove\|enable\|disable <0x address>` | web3 whitelist (only used when `ORBIT_WEB3=1`) |
| `proof <client-id>` | print a web3 username + password, key in `ORBIT_DEVICE_KEY` |
| `mcp` | the same admin as MCP tools on stdin/stdout |
| `serve`, `superuser` | PocketBase's own |

## Topic rules

Patterns are MQTT filters with `+` and `#`, plus `%u` (username) and `%c` (client id), e.g.
`acme/%u/#`. A subscribe filter must not ask for more than the rule gives: `acme/+/cmd` allows
subscribing to `acme/+/cmd` but not `acme/#`. Any matching `deny` wins over every allow. A changed rule
or removed device takes effect within 60 s (go-auth caches answers).

## Two kinds of login

| | username | password |
|---|---|---|
| password (default) | device name | the password from `device add` |
| web3 (`ORBIT_WEB3=1`) | wallet address `0x…` | `<unix time>.<nonce>.<0x signature>` |

The web3 password is an EIP-191 `personal_sign` of:

```
<ORBIT_LOGIN_DOMAIN> login
address: <lowercase address>
client: <mqtt client id>
time: <unix seconds>
nonce: <8-64 letters or digits>
```

Orbit accepts it within 5 minutes of `time`, once per nonce, and only for a wallet on the whitelist.
Any EVM chain's keys work: nothing here talks to a chain.

## MCP

Agents call `POST /mcp` with `Authorization: Bearer <token>`. The HTTP transport is stateless: no
session, every POST stands alone, plain JSON answers. `orbit mcp` serves the same tools over stdio
(inside the container, no token).

**Who gets a token, and what it may do**

```
 admin signs in at /_/ (passkey) ──► /orbit#mcp ──► "Make token": name + scopes ──► shown once
     Claude Code:  claude mcp add --transport http orbit https://<host>/mcp --header "Authorization: Bearer <token>"

 claude.ai connector ──► https://<host>/mcp ──► 401 + resource metadata ──► OAuth 2.1
     dynamic registration ──► /oauth/authorize: consent page, an admin signed in at /_/ picks scopes
     ──► code + PKCE (S256) ──► access token (1 h) + refresh token (30 d, rotated on every use)
```

| scope | tools |
|---|---|
| (every token) | `orbit_list`, `orbit_stats`, `orbit_clients`, `orbit_topics`, `orbit_rates`, `orbit_history`, `orbit_telemetry`, `retained_list`, `blocked_list`, `user_activity`, `client_history`, `orbit_config`, `orbit_version`, `acl_check` without a password |
| `users` | `device_add`, `device_remove`, `user_enable`, `client_kick`, `wallet_add`, `wallet_remove`, `acl_check` with a password |
| `acl` | `rule_add`, `rule_remove`, `retained_clear` |

- Tokens and OAuth grants sit in one list in the MCP tab: kind, scopes, calls, last use. Off or removed
  = 401 at once. Orbit keeps only a token's SHA-256. No MCP tool can make a token.
- Every call is logged (token, client IP, tool, arguments with passwords masked, answer, time), refused
  calls too. The MCP tab shows the history, filterable by token. Kept `ORBIT_MCP_LOG_DAYS` (30) days.
- OAuth is on when `ORBIT_PUBLIC_URL` is set. Public clients only, PKCE S256 required, redirect URIs
  https (or http on localhost), each code once within 10 minutes.
- `ORBIT_MCP_TOKEN` (every scope) and `ORBIT_MCP_TOKEN_READONLY` are optional fixed tokens from the
  environment, for scripts; their calls are logged as `env:full` and `env:read`.

| tool | what it does |
|---|---|
| `orbit_list` | devices, wallets and their rules |
| `device_add` / `device_remove` | add a device (returns its password once) / remove it |
| `user_enable` | turn a device or wallet on or off |
| `wallet_add` / `wallet_remove` | web3 whitelist |
| `rule_add` / `rule_remove` | topic rules |
| `acl_check` | dry run: username, optional password, client id, topic, access, answered as the broker would |
| `orbit_stats` | broker traffic, login and ACL counts, usernames locked right now, host and container CPU/memory (HTTP only) |
| `orbit_clients` | client ids seen: online or offline (from the broker's connect and disconnect log lines), since when, address, username, last login answer, last topic orbit was asked about (the broker answers most from its ACL file); `state` filters (HTTP only) |
| `orbit_telemetry` | what orbit spends its time on: calls, errors and avg / p50 / p95 / p99 / max ms per HTTP route, slow function and MCP call (HTTP only) |
| `retained_list` | retained messages the broker stores, per topic root: stale (stored, no live message since orbit started watching) or active; `filter` and `state` narrow it. With an MQTT filter (`site/#`) Orbit asks the broker for that filter alone and the list is complete; with no filter it is what Orbit saw on `#`, which the broker cuts at `max_queued_messages`. Orbit keeps topic -> last live message in its database, so `idle` (`12h`, `2d`) lists only topics silent that long, also after a restart (HTTP only) |
| `retained_clear` | clear retained messages under a topic filter; `idle` narrows to topics silent that long; `dry_run` is true unless set to false, `$` topics and an empty filter are refused (HTTP only) |
| `user_activity` | per login: client ids, online now, logins ok and refused, connects and drops, last seen, kept in orbit's database; with `username`, that login's client ids (HTTP only) |
| `client_history` | stored events (login ok, wrong password, locked, connect, disconnect with the reason) by username, client id or kind; kept `ORBIT_CLIENT_EVENTS_DAYS` (14) days (HTTP only) |
| `blocked_list` | what the broker refused, counted at the broker (cached answers too): publishes dropped, deliveries and subscriptions refused, per login and rule per day, and the topics refused most since orbit started (HTTP only) |
| `orbit_topics` | topics seen, last payload, size, count, messages in the last minute (HTTP only) |
| `orbit_rates` | messages per minute per login and the busiest topics; flags logins over `ORBIT_MSG_LIMIT` (HTTP only) |
| `orbit_history` | the broker's numbers stored each minute: connections, subscriptions, retained, topics seen and active, messages in and out per second, dropped per minute; `range` 1h, 24h, 7d, 30d; kept `ORBIT_METRICS_DAYS` (7) days |
| `client_kick` | end one client's connection: orbit connects once with its client id and a clean session (which also clears a kept session); a device that reconnects comes back, `user_enable` keeps it out (HTTP only) |
| `orbit_config` | orbit's settings from the environment, secrets only as on/off (HTTP only) |
| `orbit_version` | CalVer version, git commit, build time, Go and PocketBase versions, uptime |

`GET /api/orbit/stats` returns the same numbers with a PocketBase superuser token.

## Web UI

Open `/orbit` (for example `http://localhost:8084/orbit`). Sign in once at `/_/`
(the PocketBase admin, password or passkey); the page reuses that session.

| Tab | What it does |
|---|---|
| Overview | broker `$SYS` numbers, host CPU / memory / load / disk and each container (1 h, 24 h, 7 d, 30 d), logins, ACL answers |
| Clients | who is online and who went offline (and how the connection ended), from the broker's connect and disconnect log lines; address, username, last login, last topic orbit was asked about (the broker answers most from its ACL file) |
| Timings | what orbit spends its time on: calls, errors and times per HTTP route, slow function and MCP call |
| Topics | last message on each topic, messages per minute, live; filter and pause. Retained panel: stored messages per topic root, stale or active, and clearing them by filter (preview first) |
| Rates | messages per minute per login and the busiest topics; logins over `ORBIT_MSG_LIMIT` flagged |
| Users | every login with online now, client ids, logins ok / refused, connects / drops and last seen (kept in the database); a row opens its client ids and stored events. Add a device (password shown once), enable/disable, remove |
| ACL | topic rules per login, add/delete; dry run: would this login, client id and topic be allowed; Blocked: what the broker refused, per rule (publishes dropped, deliveries refused) and the topics refused most |
| Config | orbit settings (no secrets) and the Mosquitto config files, read-only |

One HTML file, no build step: React 18 and htm from esm.sh, Tailwind v4 browser build from
jsdelivr, fonts from Google Fonts, versions pinned, and the page's CSP allows only those hosts. The API behind it
is `/api/orbit/*`, superusers only.

The Config tab reads `ORBIT_BROKER_CONF` (default `/etc/orbit/broker`): mount
`mosquitto/mosquitto.conf` and any `conf.d/` there read-only, as `deploy/tls-example` does.
The Topics tab subscribes to `#` as orbit's internal superuser; set `ORBIT_WATCH_TOPICS=0`
to turn it off.

## Host metrics (optional)

`docker compose --profile metrics up -d` adds telegraf. It reads the host's own `/proc` and `/`
(mounted read-only) and the Docker socket, and every 10 s publishes the host's CPU, memory, load
and disk, and CPU and memory of this stack's containers (`ORBIT_METRICS_CONTAINERS`, default
`orbit*`), to `orbit/metrics/<measurement>/<container>`, **retained**: orbit, or any MQTT client,
has the latest reading the moment it subscribes.

- Login: `orbit-metrics` with `ORBIT_METRICS_PASSWORD` (16+ chars). It may only write
  `orbit/metrics/#`; it is never a stored device and never a superuser.
- Orbit keeps 1 h of 10 s readings in memory and 1-minute averages in `data.db` for
  `ORBIT_METRICS_DAYS` (7), shown in Overview and in `orbit_stats`, and logs a summary every 5 min.
- The Docker socket can drive Docker even mounted read-only: that is why the service is behind a
  profile. Set `DOCKER_GID` to the socket's group.

## Message rates

Mosquitto 2.0 has no per-client publish rate limit. Orbit measures instead: from the topic watch
it counts messages per topic per minute, and sums them per login over the topics that login's
write rules cover (`orbit_rates`, the Rates tab). `ORBIT_MSG_LIMIT` flags logins above that many
messages a minute; it does not drop or disconnect them. Per-connection limits the broker does
enforce: `max_inflight_messages`, `max_queued_messages`, `max_packet_size` (see mosquitto.conf).

## Stats and limits

Traffic comes from Mosquitto's `$SYS/broker/#` (clients, messages, bytes, 1-minute load), which orbit
reads with an MQTT login it makes up at start and never stores. Mosquitto does not count per client, so
there are no per-device bytes.

| where | limit |
|---|---|
| kong (HTTP: admin, API, MCP) | 600 requests per minute per IP |
| broker | 5000 connections per listener, 256 KiB packets, 20 in flight, 1000 queued per client |
| orbit, MQTT login | `ORBIT_LOGIN_FAILS` wrong logins per username per minute (10), then that name is refused for the minute; at most one bcrypt per CPU at once |
| orbit, `/api` | PocketBase's own per-IP rate limits, on |

Mosquitto has no per-client message rate limit.

## One-command install (DigitalOcean droplet or any Ubuntu server)

On a fresh Ubuntu 22.04 or 24.04 box, as root:

```
curl -fsSL https://raw.githubusercontent.com/laris-co/orbit-mqtt-oss/main/deploy/digitalocean/install.sh | bash
```

It installs Docker if missing, puts the stack in `/opt/orbit`, writes `.env` with random secrets (the
telegraf password), pulls the prebuilt images, starts everything with host metrics on, makes the first
admin (`/opt/orbit/admin.txt`), and prints the addresses. Running it again upgrades the images and keeps
the data, `.env` and the admin.

For HTTPS, point a domain's A record at the server first, then pass it in. Caddy gets a Let's Encrypt
certificate and serves the admin, web UI and MCP on `https://<domain>` and MQTT over WSS on
`wss://<domain>/mqtt`. Kong's plain HTTP port then listens on 127.0.0.1 only. MCP OAuth is on
(`ORBIT_PUBLIC_URL`), so a claude.ai connector can point at `https://<domain>/mcp`. Without a domain
there is no fixed MCP token: make one in the MCP tab over an ssh tunnel.

```
curl -fsSL https://raw.githubusercontent.com/laris-co/orbit-mqtt-oss/main/deploy/digitalocean/install.sh \
  | ORBIT_DOMAIN=mqtt.example.com ORBIT_ADMIN_EMAIL=you@example.com bash
```

Without a domain the admin is plain HTTP on port 8084, so passwords cross the network unencrypted. Use it
for a trial, or reach the admin through `ssh -L 8084:127.0.0.1:8084 root@<ip>` and open `http://localhost:8084`
(passkeys work on `localhost`).

**New droplet in one step** (`doctl`, the DigitalOcean CLI). `deploy/digitalocean/cloud-init.yml` runs
the installer on first boot:

```
doctl compute droplet create orbit --region sgp1 --size s-1vcpu-1gb --image ubuntu-24-04-x64 \
  --ssh-keys <your-key-id> --user-data-file deploy/digitalocean/cloud-init.yml --wait
ssh root@<droplet-ip> 'cat /opt/orbit/admin.txt; tail -20 /var/log/orbit-install.log'
```

In the web console, paste the same file into Create Droplet, Advanced options, Add initialization scripts.
Set `ORBIT_DOMAIN=` inside it for HTTPS. 1 GB of RAM is enough: the whole stack uses about 350 MB.

Open these ports in the droplet's Cloud Firewall: 22, 1883 (MQTT), 8083 (WebSocket), and 8084, or 80 and 443
with a domain. App Platform does not fit: MQTT needs raw TCP.

## Behind Cloudflare (WSS on 443)

Cloudflare proxies WebSockets on 443, not raw MQTT TCP (that needs Spectrum). A proxied record pointing at
the broker's TLS WebSocket listener works: `deploy/tls-example` adds one on 443 with a self-signed cert, and a
Cloudflare Configuration Rule sets SSL to Full for that host only.

Measured on a test deploy with `mosquitto_pub`/`mosquitto_sub` round trips:

| | result |
|---|---|
| WSS round trips through Cloudflare | 45/45 over three runs |
| wrong password through Cloudflare | `not authorised` (a real CONNACK, not a timeout) |
| idle 130 s, keepalive 60 | one connection, never cut |
| idle 130 s, keepalive 300 | cut by Cloudflare after about 125 s, then reconnected |

Clients behind Cloudflare should use a keepalive of 60 s or less. `max_keepalive` (600) is broker-wide, so
it is not lowered for them: a v3.1.1 device asking for more than the maximum is refused outright.

## Moving from Mosquitto

Users keep their passwords: Orbit reads Mosquitto's hashes (`$7$` PBKDF2-SHA512 from mosquitto 2,
`$6$` from mosquitto 1), checks a login the Mosquitto way once, and saves it as bcrypt.

```
docker compose exec -T orbit sh -c 'umask 077; cat > /tmp/passwd' < passwd
docker compose exec -T orbit sh -c 'umask 077; cat > /tmp/acl' < acl.conf
docker compose exec orbit orbit import-mosquitto --passwd /tmp/passwd --acl /tmp/acl --dry-run
docker compose exec orbit orbit import-mosquitto --passwd /tmp/passwd --acl /tmp/acl
docker compose exec orbit rm /tmp/passwd /tmp/acl
```

- `user` / `topic` / `pattern` lines become rules (`pattern` = every user). Lines for anonymous
  clients, `%u`/`%c` on a `topic` line (literal in Mosquitto), and duplicates are skipped and listed
  with their line number. Devices already in Orbit are left alone unless `--replace`.
- Set `ORBIT_SUBSCRIBE=mosquitto` to answer subscribes the way Mosquitto's acl_file does: every
  subscribe is granted and each delivered message is checked. The default, `strict`, refuses a
  filter wider than the rules (SUBACK 0x87), which some clients treat as an error.
- `scripts/acl-compare.py` checks every publish and delivery decision against a real Mosquitto with
  the same acl.conf, before you switch.

## Version

Orbit uses CalVer: `v{yy}.{m}.{d}` for a stable cut, `v{yy}.{m}.{d}-alpha.{HMM}` in between (Bangkok
time; HMM = hour × 100 + minute, so 09:37 is `937`). The version lives in
`orbit/internal/version/VERSION`; the binary embeds it and the image workflow tags images with it.

```
just calver                    # current, newest tag, next target; writes nothing
just calver --apply            # write the next alpha to VERSION (no commit, no tag)
just calver --stable --apply   # a stable cut
```

Which Orbit is running:

| Where | What |
|---|---|
| `GET /version` | public: `{"name":"orbit","version":"…"}` |
| `GET /api/orbit/about` | admins: version, commit, build time, Go and PocketBase versions, uptime |
| `orbit_version` (MCP) | the same as /about, for every token |
| `orbit version` | the same, on the command line |
| web UI | under the side rail, and Config, About |

## Configuration

| variable | default | meaning |
|---|---|---|
| `ORBIT_MQTT_PORT` | `1884` | host port for MQTT |
| `ORBIT_WS_PORT` | `8085` | host port for MQTT over WebSocket |
| `ORBIT_HTTP_PORT` | `8084` | host port for admin `/_/`, API, MCP (through kong) |
| `ORBIT_WEB3` | `0` | `1` turns on wallet logins |
| `ORBIT_LOGIN_DOMAIN` | `orbit` | first line of the signed web3 login |
| `ORBIT_MCP_TOKEN` | empty | optional fixed MCP token, 32+ chars, every scope |
| `ORBIT_MCP_TOKEN_READONLY` | empty | optional fixed MCP token, 32+ chars, read only |
| `ORBIT_PUBLIC_URL` | empty | the https address people use; set = OAuth for MCP (claude.ai connectors) |
| `ORBIT_SUBSCRIBE` | `strict` | `mosquitto` = grant every subscribe, check each delivered message (as Mosquitto's acl_file) |
| `ORBIT_MCP_LOG_DAYS` | 30 | MCP call history kept |
| `ORBIT_PASSKEY_RP_ID` | empty | host name for fingerprint (passkey) sign-in to `/_/` |
| `ORBIT_PASSKEY_ORIGINS` | empty | its full origin, e.g. `https://mqtt.example.com` |
| `ORBIT_LOGIN_FAILS` | `10` | wrong logins per username per minute before a lockout |
| `ORBIT_BROKER` | `tcp://broker:1883` in compose | where orbit reads `$SYS` for stats; empty = no traffic numbers |
| `ORBIT_WATCH_TOPICS` | on | `0` = the web UI's Topics tab does not subscribe to `#` |
| `ORBIT_BROKER_CONF` | `/etc/orbit/broker` | broker config files shown read-only in the web UI |
| `ORBIT_METRICS_PASSWORD` | empty | 16+ chars = the telegraf login (`orbit-metrics`) |
| `ORBIT_METRICS_DAYS` | 7 | days of CPU/memory and broker history (Overview → History) kept in data.db |
| `ORBIT_TOPIC_SEEN_DAYS` | 90 | days a topic's last-message time is kept after its last message (at most 50,000 topics) |
| `ORBIT_BLOCKED_DAYS` | 30 | days of refusal counts kept (one row per day, login, rule and kind) |
| `ORBIT_LOG_DAYS` | 3 | days of PocketBase's request log (auxiliary.db); only failed requests are logged; 0 = none |
| `ORBIT_CLIENT_EVENTS_DAYS` | 14 | days of login / connect / disconnect events kept |
| `ORBIT_CLIENT_EVENTS_MAX` | 200000 | and never more event rows than this (about 30 MB) |
| `ORBIT_DISK_MIN_FREE_MB` | 1024 | free disk floor: under it orbit stops storing client events and says so in `orbit_stats` (`storage.low`) and Overview |
| `ORBIT_MSG_LIMIT` | 0 | flag logins above this many messages a minute; 0 = off |
| `ORBIT_AUTH_LOG` | `0` | `1` logs every auth and ACL answer (never the password) |
| `ORBIT_DATA` | `/pb_data` in the image | PocketBase data directory |

## Development

```
cd orbit
go test ./...
./scripts/e2e-local.sh        # 27 checks against a real orbit, no Docker
cd ..
./scripts/smoke-compose.sh    # the whole stack in Docker: MQTT, WebSocket, refusals, MCP stats
```

Or `just` for the list: `just smoke`, `just load`, `just bridge`, `just keepalive`, `just all`.

All state is one SQLite directory (`/pb_data`): back it up by copying it, or from the admin UI.

## License

MIT, see [LICENSE](LICENSE).
