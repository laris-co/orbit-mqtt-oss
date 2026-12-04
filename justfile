# Orbit MQTT. `just` lists everything.

default:
    @just --list --unsorted

# ── run ──────────────────────────────────────────────────────────────────────

# start the whole stack (kong, broker, orbit) in Docker
up:
    docker compose up -d --build --wait

# stop it (data volumes kept)
down:
    docker compose down

# follow logs: just logs [orbit|broker|kong]
logs *service:
    docker compose logs -f --tail 100 {{service}}

# run an orbit command in the container: just orbit device add sensor1 "note"
orbit *args:
    docker compose exec orbit orbit {{args}}

# devices, wallets and rules
list:
    docker compose exec orbit orbit list

# ── test ─────────────────────────────────────────────────────────────────────

# Go unit tests
test:
    cd orbit && go test ./...

# 27 checks against a real orbit, no Docker
e2e:
    cd orbit && ./scripts/e2e-local.sh

# whole stack in Docker: MQTT + WebSocket through kong, refusals, MCP stats
smoke:
    ./scripts/smoke-compose.sh

# rough messages/s and logins/s: just rate [messages] [logins]
rate messages="20000" logins="200":
    ./scripts/rate-compose.sh {{messages}} {{logins}}

# concurrent clients, client id takeover, MQTT 5, disable TTL: just load [clients] [users] [msgs]
load clients="1000" users="200" msgs="20":
    ./scripts/load-compose.sh {{clients}} {{users}} {{msgs}}

# a stock Mosquitto bridges in as a device (v3.1.1 and v5), ACL drop, v5 message/session expiry
bridge:
    ./scripts/bridge-compose.sh

# keepalive: idle 100 s, frozen client gets its Will, keepalive above max (~2 min)
keepalive:
    ./scripts/keepalive-compose.sh

# login cost: bcrypt vs web3 signature
bench:
    cd orbit && go test ./internal/bench -bench . -run '^$'

# every check, fastest first
all: test e2e smoke bridge keepalive

# CalVer v{yy}.{m}.{d}[-alpha.{HMM}] (Bangkok): check by default; --apply writes orbit/internal/version/VERSION, --stable, --beta
calver *args:
    ./scripts/calver.sh {{args}}

# ── build ────────────────────────────────────────────────────────────────────

# orbit and orbit-load binaries into orbit/bin
build:
    cd orbit && go build -o bin/orbit . && go build -o bin/orbit-load ./cmd/orbit-load

# orbit on this machine, no Docker: just dev [port]
dev port="8090":
    cd orbit && go build -o bin/orbit . && ORBIT_AUTH_LOG=1 ./bin/orbit serve --http 127.0.0.1:{{port}} --dir pb_data
