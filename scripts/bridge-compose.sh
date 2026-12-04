#!/usr/bin/env bash
# Bridge compatibility: a stock Mosquitto ("edge", eclipse-mosquitto:2) bridges into Orbit through kong,
# logged in as an ordinary Orbit device, the way a customer's site broker would.
# Usage: scripts/bridge-compose.sh           (needs docker, mosquitto_pub/mosquitto_sub)
#
#   edge  site/up/<x>    ──out──►  orbit  acme/bridge1/up/<x>       allowed by the rule
#   edge  site/down/<x>  ◄──in───  orbit  acme/bridge1/down/<x>     allowed by the rule
#   edge  site/bad/<x>   ──out──►  orbit  other/<x>                 must be DROPPED by the ACL
#
# Runs once with bridge_protocol_version mqttv311 and once with mqttv50.
set -u
cd "$(dirname "$0")/.."
P=orbit-bridge
MQ=${BRIDGE_MQTT_PORT:-1894}; HT=${BRIDGE_HTTP_PORT:-8094}; EDGE=${BRIDGE_EDGE_PORT:-18830}
TOK=$(head -c 32 /dev/urandom | xxd -p -c 64)
export ORBIT_WS_PORT=${BRIDGE_WS_PORT:-8095} ORBIT_MQTT_PORT=$MQ ORBIT_HTTP_PORT=$HT ORBIT_MCP_TOKEN=$TOK ORBIT_AUTH_LOG=1
DC="docker compose -p $P"
W=$(mktemp -d)
cleanup() { docker rm -f orbit-edge >/dev/null 2>&1; $DC down -v >/dev/null 2>&1; rm -rf "$W"; }
trap cleanup EXIT
FAIL=0
check() { if [ "$2" = "$3" ]; then printf '  ok    %-34s %s\n' "$1" "$3"; else printf '  FAIL  %-34s want %s got %s\n' "$1" "$2" "$3"; FAIL=1; fi; }

$DC up -d --build --wait --wait-timeout 180 >/dev/null || { echo "compose up failed"; exit 1; }
until [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HT/api/health")" = 200 ]; do sleep 1; done
mcp() { curl -s --max-time 30 -X POST "http://127.0.0.1:$HT/mcp" -H "Authorization: Bearer $TOK" \
  -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
  -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"$1\",\"arguments\":$2}}"; }
pw() { mcp device_add "{\"username\":\"$1\"}" | rg -o '"password":"[A-Za-z0-9]+"' | head -1 | cut -d'"' -f4; }

BPW=$(pw bridge1)                                   # the edge broker's login
mcp rule_add '{"who":"bridge1","pattern":"acme/bridge1/#","access":"readwrite"}' >/dev/null
APW=$(pw app1)                                      # an app on the orbit side
mcp rule_add '{"who":"app1","pattern":"acme/bridge1/#","access":"readwrite"}' >/dev/null
WPW=$(pw watch1)                                    # watches other/# to prove the ACL drop
mcp rule_add '{"who":"watch1","pattern":"other/#","access":"read"}' >/dev/null

for V in mqttv311 mqttv50; do
  echo "== bridge_protocol_version $V"
  cat > "$W/edge.conf" <<EOF
listener 1883
allow_anonymous true
log_dest stdout
log_type error
log_type warning
log_type notice

connection orbit
address host.docker.internal:$MQ
bridge_protocol_version $V
remote_clientid edge-bridge-1
remote_username bridge1
remote_password $BPW
cleansession true
start_type automatic
restart_timeout 2
topic # out 1 site/up/ acme/bridge1/up/
topic # in 1 site/down/ acme/bridge1/down/
topic # out 1 site/bad/ other/
EOF
  docker rm -f orbit-edge >/dev/null 2>&1
  # the conf goes in by `docker cp`, not a bind mount (Docker Desktop may not share this path)
  docker create --name orbit-edge -p "$EDGE:1883" --add-host host.docker.internal:host-gateway eclipse-mosquitto:2 >/dev/null
  docker cp "$W/edge.conf" orbit-edge:/mosquitto/config/mosquitto.conf
  docker start orbit-edge >/dev/null
  for i in $(seq 1 20); do docker logs orbit-edge 2>&1 | rg -q 'Connecting bridge' && break; sleep 0.5; done
  sleep 3   # bridge connects and subscribes

  # out: edge -> orbit
  mosquitto_sub -h 127.0.0.1 -p "$MQ" -u app1 -P "$APW" -i "app-$V" -t 'acme/bridge1/up/#' -C 1 -W 10 -v > "$W/out" 2>&1 &
  S=$!; sleep 1
  mosquitto_pub -h 127.0.0.1 -p "$EDGE" -i "edgepub-$V" -t site/up/temp -m "21.5-$V"
  wait $S
  check "out  site/up/temp -> orbit" "acme/bridge1/up/temp 21.5-$V" "$(cat "$W/out")"

  # in: orbit -> edge
  mosquitto_sub -h 127.0.0.1 -p "$EDGE" -i "edgesub-$V" -t 'site/down/#' -C 1 -W 10 -v > "$W/in" 2>&1 &
  S=$!; sleep 1
  mosquitto_pub -h 127.0.0.1 -p "$MQ" -u app1 -P "$APW" -i "apppub-$V" -t acme/bridge1/down/led -m "on-$V"
  wait $S
  check "in   orbit -> site/down/led" "site/down/led on-$V" "$(cat "$W/in")"

  # ACL: edge publishes to a topic bridge1 may not write; orbit must drop it
  mosquitto_sub -h 127.0.0.1 -p "$MQ" -u watch1 -P "$WPW" -i "watch-$V" -t 'other/#' -C 1 -W 5 > "$W/bad" 2>&1 &
  S=$!; sleep 1
  mosquitto_pub -h 127.0.0.1 -p "$EDGE" -i "edgebad-$V" -t site/bad/x -m leak
  wait $S
  check "acl  site/bad/x -> other/x dropped" "dropped" "$(rg -q leak "$W/bad" && echo LEAKED || echo dropped)"

  check "edge bridge connected" "yes" "$(docker logs orbit-edge 2>&1 | rg -qi 'connection refused|not authori' && echo refused || echo yes)"
  docker logs orbit-edge 2>&1 | rg -i 'bridge|refused|error' | tail -3 | sed 's/^/        edge: /'
done

echo "== MQTT 5 time fields (direct, no bridge)"
# Message Expiry Interval: a retained message with expiry 3 s is gone for a subscriber who comes at 5 s
mosquitto_pub -V mqttv5 -h 127.0.0.1 -p "$MQ" -u app1 -P "$APW" -i exp-pub -t acme/bridge1/exp/a -m short -r -D publish message-expiry-interval 3
mosquitto_pub -V mqttv5 -h 127.0.0.1 -p "$MQ" -u app1 -P "$APW" -i exp-pub2 -t acme/bridge1/exp/b -m long -r -D publish message-expiry-interval 60
sleep 5
GOT=$(mosquitto_sub -V mqttv5 -h 127.0.0.1 -p "$MQ" -u app1 -P "$APW" -i exp-sub -t 'acme/bridge1/exp/#' -W 3 -v 2>/dev/null | tr '\n' ' ')
check "message expiry: 3 s gone, 60 s kept" "acme/bridge1/exp/b long " "$GOT"

# Session Expiry Interval: an offline QoS 1 message waits for a session that is still alive, not a dead one
sess() { # client-id expiry: make a session subscribed at QoS 1, then go offline
  mosquitto_sub -V mqttv5 -h 127.0.0.1 -p "$MQ" -u app1 -P "$APW" -i "$1" -c -x "$2" -q 1 -t "acme/bridge1/s/$1" -W 1 >/dev/null 2>&1; }
back() { mosquitto_sub -V mqttv5 -h 127.0.0.1 -p "$MQ" -u app1 -P "$APW" -i "$1" -c -x 60 -q 1 -t "acme/bridge1/s/$1" -C 1 -W 3 2>/dev/null; }
sess s-short 2; sess s-long 60
mosquitto_pub -V mqttv5 -h 127.0.0.1 -p "$MQ" -u app1 -P "$APW" -i sp1 -q 1 -t acme/bridge1/s/s-short -m queued
mosquitto_pub -V mqttv5 -h 127.0.0.1 -p "$MQ" -u app1 -P "$APW" -i sp2 -q 1 -t acme/bridge1/s/s-long -m queued
sleep 4
check "session expiry 2 s: queue gone"  "" "$(back s-short)"
check "session expiry 60 s: queue kept" "queued" "$(back s-long)"

$DC logs orbit 2>&1 | rg -o 'mqtt acl bridge1 \S+ \d \S+ (true|false)' | sort | uniq -c | sed 's/^/        orbit: /'
[ $FAIL = 0 ] && echo PASS || echo FAILED
exit $FAIL
