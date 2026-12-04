#!/usr/bin/env bash
# End-to-end check of the /mqtt/* routes go-auth calls (/goauth/*), without Docker or a broker:
# builds orbit, makes a throwaway pb_data, adds a password device, a wallet and rules, then asks the
# routes the same questions mosquitto-go-auth would. Uses Anvil's public test key #0 (no funds anywhere).
set -u
cd "$(dirname "$0")/.."
W=$(mktemp -d)
PID=
trap 'kill ${PID:-} 2>/dev/null; rm -rf "$W"' EXIT
go build -o "$W/orbit" . || exit 1
O() { "$W/orbit" "$@" --dir "$W/pb_data"; }
PORT=${PORT:-8099}

ORBIT_PASSWORD=test-pass-123 O device add acme "Acme LED" >/dev/null
O rule add acme 'Acme/#' readwrite
O rule add acme 'Acme/+/secret' deny
export ORBIT_DEVICE_KEY=ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
ADDR=0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266
O rule add "$ADDR" 'dev/%u/#' readwrite

if lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; then echo "port $PORT is busy"; exit 1; fi
MCP_TOKEN=$(head -c 32 /dev/urandom | xxd -p -c 64)
ORBIT_WEB3=1 ORBIT_MCP_TOKEN=$MCP_TOKEN "$W/orbit" serve --http "127.0.0.1:$PORT" --dir "$W/pb_data" >"$W/serve.log" 2>&1 &
PID=$!   # the binary itself, so the trap really stops it

code() {
  curl -s -o /dev/null -w '%{http_code}' --max-time 5 --retry-connrefused --retry 20 --retry-delay 1 \
    -X POST -H 'content-type: application/json' "http://127.0.0.1:$PORT$1" -d "$2"
}
FAIL=0
check() { # name want got
  if [ "$2" = "$3" ]; then printf '  ok    %-22s %s\n' "$1" "$3"; else printf '  FAIL  %-22s got %s want %s\n' "$1" "$3" "$2"; FAIL=1; fi
}
proof() { "$W/orbit" proof "$1" | sed -n 's/^password //p'; }

check "password ok"        200 "$(code /goauth/user '{"username":"acme","password":"test-pass-123","clientid":"led1"}')"
check "password wrong"     403 "$(code /goauth/user '{"username":"acme","password":"nope","clientid":"led1"}')"
check "unknown user"       403 "$(code /goauth/user '{"username":"ghost","password":"x","clientid":"c"}')"
check "acl write cmd"      200 "$(code /goauth/acl '{"username":"acme","clientid":"led1","topic":"Acme/led1/cmd","acc":2}')"
check "acl deny wins"      403 "$(code /goauth/acl '{"username":"acme","clientid":"led1","topic":"Acme/led1/secret","acc":1}')"
check "acl subscribe #"    200 "$(code /goauth/acl '{"username":"acme","clientid":"led1","topic":"Acme/#","acc":4}')"
check "acl other topic"    403 "$(code /goauth/acl '{"username":"acme","clientid":"led1","topic":"Other/x","acc":1}')"
PW=$(proof led7)
check "web3 not listed"    403 "$(code /goauth/user "{\"username\":\"$ADDR\",\"password\":\"$PW\",\"clientid\":\"led7\"}")"
O wallet add "$ADDR" "anvil test key 0"
PW=$(proof led7)
check "web3 ok"            200 "$(code /goauth/user "{\"username\":\"$ADDR\",\"password\":\"$PW\",\"clientid\":\"led7\"}")"
check "web3 replay"        403 "$(code /goauth/user "{\"username\":\"$ADDR\",\"password\":\"$PW\",\"clientid\":\"led7\"}")"
PW=$(proof led7)
check "web3 other client"  403 "$(code /goauth/user "{\"username\":\"$ADDR\",\"password\":\"$PW\",\"clientid\":\"led8\"}")"
check "web3 acl own topic" 200 "$(code /goauth/acl "{\"username\":\"$ADDR\",\"clientid\":\"led7\",\"topic\":\"dev/$ADDR/t\",\"acc\":2}")"
check "not superuser"      403 "$(code /goauth/superuser '{"username":"acme"}')"
check "REST needs admin"   403 "$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://127.0.0.1:$PORT/api/collections/devices/records")"
# MCP over HTTP: no token = 401; with the token, initialize answers with the server name.
check "mcp no token"       401 "$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -X POST "http://127.0.0.1:$PORT/mcp" -d '{}')"
INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"e2e","version":"0"}}}'
NAME=$(curl -s --max-time 5 -X POST "http://127.0.0.1:$PORT/mcp" -H "Authorization: Bearer $MCP_TOKEN" \
  -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' -d "$INIT" | rg -o '"name":"orbit"' | head -1)
check "mcp initialize"     '"name":"orbit"' "$NAME"

# MCP v2 is stateless: a tools/call needs no initialize and no session header.
mcp() { curl -s --max-time 10 -X POST "http://127.0.0.1:$PORT/mcp" -H "Authorization: Bearer $MCP_TOKEN" \
  -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
  -d "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"$1\",\"arguments\":$2}}"; }
NT=$(curl -s --max-time 10 -X POST "http://127.0.0.1:$PORT/mcp" -H "Authorization: Bearer $MCP_TOKEN" \
  -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/list"}' | rg -o '"name":"[a-z_]+"' | wc -l | tr -d ' ')
check "mcp tools, no session" 14 "$NT"
check "mcp acl_check login"  '"login":"ok"' "$(mcp acl_check '{"username":"acme","password":"test-pass-123","clientid":"led1","topic":"Acme/led1/cmd","access":"write"}' | rg -o '"login":"ok"' | head -1)"
check "mcp acl_check topic"  '"allowed":false' "$(mcp acl_check '{"username":"acme","clientid":"led1","topic":"Acme/led1/secret","access":"read"}' | rg -o '"allowed":false' | head -1)"
mcp user_enable '{"name":"acme","enabled":false}' >/dev/null
check "disabled login"       403 "$(code /goauth/user '{"username":"acme","password":"test-pass-123","clientid":"led1"}')"
mcp user_enable '{"name":"acme","enabled":true}' >/dev/null
check "enabled again"        200 "$(code /goauth/user '{"username":"acme","password":"test-pass-123","clientid":"led1"}')"
check "mcp orbit_stats"      '"logins"' "$(mcp orbit_stats '{}' | rg -o '"logins"' | head -1)"
check "stats API needs admin" 401 "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/api/orbit/stats")"

# Phase 1 default: web3 off. A second server without ORBIT_WEB3 must refuse a valid wallet proof.
kill $PID; wait $PID 2>/dev/null
"$W/orbit" serve --http "127.0.0.1:$PORT" --dir "$W/pb_data" >>"$W/serve.log" 2>&1 &
PID=$!
PW=$(proof led7)
check "web3 off by default" 403 "$(code /goauth/user "{\"username\":\"$ADDR\",\"password\":\"$PW\",\"clientid\":\"led7\"}")"
check "password still ok"  200 "$(code /goauth/user '{"username":"acme","password":"test-pass-123","clientid":"led1"}')"

# Login guard: after 10 wrong passwords in a minute even the right one is refused (no bcrypt spent).
for i in $(seq 1 10); do code /goauth/user '{"username":"acme","password":"guess","clientid":"x"}' >/dev/null; done
check "locked after 10 wrong" 403 "$(code /goauth/user '{"username":"acme","password":"test-pass-123","clientid":"led1"}')"

if rg -q 'test-pass-123|0x[0-9a-f]{130}' "$W/serve.log"; then echo "  FAIL  a password or signature reached the log"; FAIL=1; else echo "  ok    no password or signature in the log"; fi
exit $FAIL
