#!/usr/bin/env bash
# Keepalive (MQTT goes straight to Mosquitto).
# Usage: scripts/keepalive-compose.sh
#
#   1. idle:   a client with keepalive 90 s sits idle 100 s, then must still get a message, with no
#              reconnect in the broker log (mosquitto_sub reconnects quietly, so the log is the proof).
#   2. dead:   a client with keepalive 5 s (the client minimum) and a Will freezes (SIGSTOP).
#              Mosquitto must drop it after 1.5 x keepalive and publish the Will.
#   3. limit:  keepalive 900 s is above max_keepalive 600: v3.1.1 is refused; v5 is accepted and told
#              to use 600 (Server Keep Alive).
set -u
cd "$(dirname "$0")/.."
P=orbit-ka
MQ=${KA_MQTT_PORT:-1904}; HT=${KA_HTTP_PORT:-8104}
TOK=$(head -c 32 /dev/urandom | xxd -p -c 64)
export ORBIT_WS_PORT=${KA_WS_PORT:-8105} ORBIT_MQTT_PORT=$MQ ORBIT_HTTP_PORT=$HT ORBIT_MCP_TOKEN=$TOK
DC="docker compose -p $P"
W=$(mktemp -d)
trap 'kill $IDLE $DEAD 2>/dev/null; kill -CONT $DEAD 2>/dev/null; $DC down -v >/dev/null 2>&1; rm -rf "$W"' EXIT
IDLE=; DEAD=
FAIL=0
check() { if [ "$2" = "$3" ]; then printf '  ok    %-36s %s\n' "$1" "$3"; else printf '  FAIL  %-36s want %s got %s\n' "$1" "$2" "$3"; FAIL=1; fi; }

$DC up -d --build --wait --wait-timeout 180 >/dev/null || { echo "compose up failed"; exit 1; }
until [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HT/api/health")" = 200 ]; do sleep 1; done
mcp() { curl -s --max-time 30 -X POST "http://127.0.0.1:$HT/mcp" -H "Authorization: Bearer $TOK" \
  -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
  -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"$1\",\"arguments\":$2}}"; }
PW=$(mcp device_add '{"username":"ka1"}' | rg -o '"password":"[A-Za-z0-9]+"' | head -1 | cut -d'"' -f4)
mcp rule_add '{"who":"ka1","pattern":"acme/ka1/#","access":"readwrite"}' >/dev/null
S=(-h 127.0.0.1 -p "$MQ" -u ka1 -P "$PW")

echo "== 2. dead client: keepalive 5 s + Will, frozen"
mosquitto_sub "${S[@]}" -i will-watch -t acme/ka1/will -C 1 -W 20 > "$W/will" 2>&1 &
WW=$!
mosquitto_sub "${S[@]}" -i frozen -k 5 -t acme/ka1/x --will-topic acme/ka1/will --will-payload gone >/dev/null 2>&1 &
DEAD=$!
sleep 2; kill -STOP $DEAD; T0=$(date +%s)
wait $WW; T1=$(date +%s)
check "Will published for frozen client" "gone" "$(cat "$W/will")"
echo "        after $((T1-T0)) s (keepalive 5 s x 1.5 = 7.5 s)"
kill -CONT $DEAD 2>/dev/null; kill $DEAD 2>/dev/null

echo "== 3. keepalive above max_keepalive (600)"
mosquitto_pub "${S[@]}" -i big3 -k 900 -t acme/ka1/y -m x >/dev/null 2>&1
check "v3.1.1 keepalive 900 refused" "refused" "$([ $? -ne 0 ] && echo refused || echo accepted)"
mosquitto_pub -V mqttv5 "${S[@]}" -i big5 -k 900 -t acme/ka1/y -m x -d > "$W/v5" 2>&1
check "v5 keepalive 900 accepted" "0" "$?"
echo "        $(rg -i 'server.keep|keep.alive|CONNACK' "$W/v5" | head -2 | tr '\n' ' ')"

echo "== 1. idle 100 s with keepalive 90 s (takes ~2 min)"
mosquitto_sub "${S[@]}" -i idler -k 90 -t acme/ka1/idle -C 1 > "$W/idle" 2>&1 &
IDLE=$!
sleep 100
mosquitto_pub "${S[@]}" -i waker -t acme/ka1/idle -m still-here
sleep 2
check "idle client still connected" "still-here" "$(cat "$W/idle")"
kill $IDLE 2>/dev/null
check "idler connected once (no reconnect)" 1 "$($DC logs broker 2>&1 | rg -c 'connected.* as idler ' || echo 0)"

[ $FAIL = 0 ] && echo PASS || echo FAILED
exit $FAIL
