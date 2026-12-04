#!/usr/bin/env bash
# Load test of the whole stack through kong.
# Usage: scripts/load-compose.sh [clients] [users] [msgs-per-client]     (default 1000 200 20)
#
#   1. concurrent: <clients> MQTT clients connect at once, each with its own client id, spread over
#      <users> devices (made through MCP), then each publishes <msgs> messages at QoS 1.
#   2. client id: a second login with an already-used client id (MQTT: the first is disconnected).
#   3. MQTT 5: one v5 publish and subscribe through kong.
#   4. ttl: disable a device, then try a NEW connection every 2 s until it is refused. go-auth caches a
#      good login for auth_opt_auth_cache_seconds (60 s + jitter), so this measures that window.
#   5. stats from orbit_stats.
set -u
cd "$(dirname "$0")/.."
C=${1:-1000}; U=${2:-200}; M=${3:-20}
P=orbit-load
MQ=${ORBIT_MQTT_PORT:-1884}; HT=${ORBIT_HTTP_PORT:-8084}
TOK=$(head -c 32 /dev/urandom | xxd -p -c 64)
WS=${ORBIT_WS_PORT:-8085}
export ORBIT_WS_PORT=$WS ORBIT_MQTT_PORT=$MQ ORBIT_HTTP_PORT=$HT ORBIT_MCP_TOKEN=$TOK
DC="docker compose -p $P"
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT

(cd orbit && go build -o "$W/orbit-load" ./cmd/orbit-load) || exit 1
$DC up -d --build --wait --wait-timeout 180 >/dev/null || { echo "compose up failed"; exit 1; }
until [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HT/api/health")" = 200 ]; do sleep 1; done
mcp() { curl -s --max-time 30 -X POST "http://127.0.0.1:$HT/mcp" -H "Authorization: Bearer $TOK" \
  -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
  -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"$1\",\"arguments\":$2}}"; }

echo "== making $U devices"
for i in $(seq 1 "$U"); do
  PW=$(mcp device_add "{\"username\":\"load$i\"}" | rg -o '"password":"[A-Za-z0-9]+"' | head -1 | cut -d'"' -f4)
  echo "load$i $PW" >> "$W/creds.txt"
done
mcp rule_add '{"who":"*","pattern":"acme/%u/#","access":"readwrite"}' >/dev/null
echo "   $(wc -l < "$W/creds.txt" | tr -d ' ') devices, rule * readwrite acme/%u/#"

echo "== 1+2. concurrent connect, publish, client id takeover"
"$W/orbit-load" -broker "tcp://127.0.0.1:$MQ" -creds "$W/creds.txt" -clients "$C" -msgs "$M" -rate 10 -qos 1
R1=$?

echo "== 3. MQTT 5"
read -r U1 P1 < "$W/creds.txt"
mosquitto_sub -V mqttv5 -h 127.0.0.1 -p "$MQ" -u "$U1" -P "$P1" -i v5sub -t "acme/$U1/v5" -C 1 -W 10 -F '%t %p (v5 props: %P)' > "$W/v5" 2>&1 &
S=$!; sleep 1
mosquitto_pub -V mqttv5 -h 127.0.0.1 -p "$MQ" -u "$U1" -P "$P1" -i v5pub -t "acme/$U1/v5" -m hello-v5 -D publish user-property orbit yes
wait $S; echo "   $(cat "$W/v5")"
mosquitto_pub -V mqttv5 -h 127.0.0.1 -p "$MQ" -u "$U1" -P wrong -i v5bad -t "acme/$U1/v5" -m x 2>&1 | sed 's/^/   wrong password: /'

echo "== 4. ttl: how long a disabled device can still make NEW connections"
read -r U2 P2 < <(sed -n 2p "$W/creds.txt")
mosquitto_pub -h 127.0.0.1 -p "$MQ" -u "$U2" -P "$P2" -i ttl0 -t "acme/$U2/t" -m warm   # cache the good login
mcp user_enable "{\"name\":\"$U2\",\"enabled\":false}" >/dev/null
T0=$(date +%s); N=0
while mosquitto_pub -h 127.0.0.1 -p "$MQ" -u "$U2" -P "$P2" -i "ttl$N" -t "acme/$U2/t" -m x 2>/dev/null; do
  N=$((N+1)); [ $(( $(date +%s) - T0 )) -gt 120 ] && break; sleep 2
done
echo "   refused after $(( $(date +%s) - T0 )) s ($N new connections still got in)"

echo "== 5. orbit_stats"
mcp orbit_stats '{}' | rg -o '"(clients/maximum|messages/received|messages/sent|bytes/received|load/connections/1min)":"[0-9.]+"|"(OK|Denied|Locked|Allow|Deny)":[0-9]+' | sed 's/^/   /'
docker stats --no-stream --format '   {{.Name}}  cpu {{.CPUPerc}}  mem {{.MemUsage}}' $($DC ps -q)

$DC down -v >/dev/null 2>&1
exit $R1
