#!/usr/bin/env bash
# Full stack smoke test: kong + broker + orbit with docker compose. MQTT straight to Mosquitto, HTTP via kong.
# Usage: scripts/smoke-compose.sh        (needs docker and mosquitto_pub/mosquitto_sub)
# Leaves the stack running on failure for a look; KEEP=1 leaves it running on success too.
set -u
cd "$(dirname "$0")/.."
P=orbit-smoke
MQ=${ORBIT_MQTT_PORT:-1884}
HT=${ORBIT_HTTP_PORT:-8084}
MCP_TOKEN=$(head -c 32 /dev/urandom | xxd -p -c 64)
WS=${ORBIT_WS_PORT:-8085}
export ORBIT_WS_PORT=$WS ORBIT_MQTT_PORT=$MQ ORBIT_HTTP_PORT=$HT ORBIT_AUTH_LOG=1 ORBIT_MCP_TOKEN=$MCP_TOKEN
DC="docker compose -p $P"
FAIL=0
check() { if [ "$2" = "$3" ]; then printf '  ok    %-26s %s\n' "$1" "$3"; else printf '  FAIL  %-26s want %s got %s\n' "$1" "$2" "$3"; FAIL=1; fi; }

$DC up -d --build --wait --wait-timeout 180 || { echo "compose up failed"; $DC ps; exit 1; }

# wait for orbit through kong
for i in $(seq 1 60); do
  [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HT/api/health")" = 200 ] && break
  sleep 1
done
check "api health via kong"   200 "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HT/api/health")"
check "no /mqtt on kong"     404 "$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "http://127.0.0.1:$HT/mqtt")"
check "/goauth blocked"       404 "$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:$HT/goauth/user" -d '{}')"
check "admin UI"              200 "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HT/_/")"
check "orbit web UI"          200 "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HT/orbit")"
check "orbit API needs admin" 401 "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HT/api/orbit/stats")"

PW=$($DC exec -T orbit orbit device add smoke1 "smoke test" | rg -o '[A-Za-z0-9]{24}' | tail -1)
$DC exec -T orbit orbit rule add smoke1 'acme/%u/#' readwrite >/dev/null
check "device password made"  24 "${#PW}"

# allowed: subscribe then publish on own topic
OUT=$(mktemp)
mosquitto_sub -h 127.0.0.1 -p "$MQ" -u smoke1 -P "$PW" -i sub1 -t 'acme/smoke1/#' -C 1 -W 10 >"$OUT" 2>&1 &
SUB=$!
sleep 2
mosquitto_pub -h 127.0.0.1 -p "$MQ" -u smoke1 -P "$PW" -i pub1 -t acme/smoke1/hello -m hi-orbit
wait $SUB
check "pub/sub own topic"     hi-orbit "$(cat "$OUT")"

# refused: wrong password, anonymous, other topic
mosquitto_pub -h 127.0.0.1 -p "$MQ" -u smoke1 -P wrong -i bad1 -t acme/smoke1/x -m no >/dev/null 2>&1
check "wrong password"        refused "$([ $? -ne 0 ] && echo refused || echo accepted)"
mosquitto_pub -h 127.0.0.1 -p "$MQ" -i anon1 -t acme/smoke1/x -m no >/dev/null 2>&1
check "anonymous"             refused "$([ $? -ne 0 ] && echo refused || echo accepted)"
mosquitto_sub -h 127.0.0.1 -p "$MQ" -u smoke1 -P "$PW" -i sub2 -t 'acme/other/#' -C 1 -W 4 >"$OUT" 2>&1
check "subscribe other topic" refused "$(rg -q -i 'denied|refused|fail|not authorised|timed out' "$OUT" && echo refused || echo "$(cat "$OUT")")"

# WebSocket straight to Mosquitto (-L would read a URL path as the topic, so --ws)
mosquitto_sub --ws -h 127.0.0.1 -p "$WS" -u smoke1 -P "$PW" -t 'acme/smoke1/#' -i wsub -C 1 -W 10 >"$OUT" 2>&1 &
SUB=$!
sleep 2
mosquitto_pub -h 127.0.0.1 -p "$MQ" -u smoke1 -P "$PW" -i pub2 -t acme/smoke1/ws -m hi-ws
wait $SUB
check "websocket"             hi-ws "$(cat "$OUT")"
rm -f "$OUT"

# MCP through kong: orbit_stats shows broker traffic read from $SYS (published every 10 s)
sleep 11
ST=$(curl -s --max-time 10 -X POST "http://127.0.0.1:$HT/mcp" -H "Authorization: Bearer $MCP_TOKEN" \
  -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"orbit_stats","arguments":{}}}')
check "stats: broker watched" '"watching":true' "$(echo "$ST" | rg -o '"watching":true' | head -1)"
check "stats: traffic"        'clients/connected' "$(echo "$ST" | rg -o 'clients/connected' | head -1)"
echo "$ST" | rg -o '"(messages|bytes)/(received|sent)":"[0-9]+"' | sed 's/^/        /'

if $DC logs orbit 2>&1 | rg -q "$PW"; then echo "  FAIL  password in orbit log"; FAIL=1; else echo "  ok    no password in orbit log"; fi

if [ $FAIL = 0 ] && [ "${KEEP:-0}" != 1 ]; then $DC down -v >/dev/null 2>&1; echo "PASS (stack removed)"; fi
[ $FAIL = 0 ] || echo "FAILED (stack left up: $DC logs)"
exit $FAIL
