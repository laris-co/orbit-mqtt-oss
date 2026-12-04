#!/usr/bin/env bash
# MCP auth end to end against a running orbit: scoped tokens from the admin API, OAuth 2.1 the way
# claude.ai does it (discovery, dynamic registration, consent approve, PKCE code exchange, refresh
# with rotation), revocation, and the call log (passwords masked, refusals logged).
#   usage: ADMIN_EMAIL=.. ADMIN_PW=.. scripts/mcp-auth-test.sh <base-url>     e.g. http://localhost:18090
# Needs ORBIT_PUBLIC_URL set on that orbit for the OAuth half. Removes what it makes.
set -uo pipefail
BASE=${1:?base url}
FAIL=0
check() { if [[ "$3" == *"$2"* ]]; then printf '  ok    %-34s %s\n' "$1" "$2"; else printf '  XX    %-34s want %s, got %s\n' "$1" "$2" "${3:0:200}"; FAIL=1; fi; }
j() { python3 -c "import sys,json; d=json.load(sys.stdin); print($1)"; }
rpc() { curl -s --max-time 15 -X POST "$BASE/mcp" -H "Authorization: Bearer $1" -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' -d "$2"; }
tools() { rpc "$1" '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | rg -o '"name":"[a-z_]+"' | wc -l | tr -d ' '; }
call() { rpc "$1" "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"$2\",\"arguments\":$3}}"; }

ADM=$(curl -s -X POST "$BASE/api/collections/_superusers/auth-with-password" -H 'content-type: application/json' \
  -d "{\"identity\":\"$ADMIN_EMAIL\",\"password\":\"$ADMIN_PW\"}" | j 'd.get("token","")')
[ ${#ADM} -gt 20 ] || { echo "admin sign-in failed"; exit 2; }
api() { curl -s -X "$1" "$BASE/api/orbit$2" -H "Authorization: $ADM" -H 'content-type: application/json' ${3:+-d "$3"}; }

H=$(curl -s -D - -o /dev/null -X POST "$BASE/mcp" -d '{}')
check "no token: 401"                    "401" "$H"
check "401 names resource metadata"      "resource_metadata=" "$H"

N=probe-$RANDOM
RO=$(api POST /mcp/tokens "{\"name\":\"$N-read\",\"scopes\":[]}" | j 'd["token"]')
RW=$(api POST /mcp/tokens "{\"name\":\"$N-rules\",\"scopes\":[\"acl\"]}" | j 'd["token"]')
check "read token: 12 read tools"        "12" "$(tools "$RO")"
check "acl token: 15 tools"              "15" "$(tools "$RW")"
check "read token: no device_add"        'unknown tool' "$(call "$RO" device_add '{"username":"x1"}')"
check "read token: acl_check no password" '"isError":true' "$(call "$RO" acl_check '{"username":"x","password":"secret-pw","topic":"a","access":"write"}')"
check "read token: orbit_version"        '"version":"' "$(call "$RO" orbit_version '{}')"
check "public /version"                  '"name":"orbit"' "$(curl -s "$BASE/version")"
check "/api/orbit/about needs admin"     "401" "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/api/orbit/about")"
check "read token: orbit_config"         '"wrong_logins_per_minute"' "$(call "$RO" orbit_config '{}')"
check "acl token: rule_add"              '"ok":true' "$(call "$RW" rule_add "{\"who\":\"$N\",\"pattern\":\"p/#\",\"access\":\"read\"}")"
api POST /mcp/tokens/enable "{\"name\":\"$N-read\",\"enabled\":false}" >/dev/null
check "token off: 401"                   "401" "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/mcp" -H "Authorization: Bearer $RO" -d '{}')"

# OAuth, as claude.ai does it
PRM=$(curl -s "$BASE/.well-known/oauth-protected-resource")
check "protected-resource metadata"      '"authorization_servers"' "$PRM"
ASM=$(curl -s "$BASE/.well-known/oauth-authorization-server")
check "authorization-server metadata"    '"S256"' "$ASM"
# the metadata must name the address it is served from (ORBIT_PUBLIC_URL); a placeholder there breaks
# claude.ai quietly: it reads the metadata, then never registers. ISSUER overrides (localhost vs 127.0.0.1).
check "issuer is this server"            "\"issuer\":\"${ISSUER:-$BASE}\"" "$ASM"
check "resource is this /mcp"            "\"resource\":\"${ISSUER:-$BASE}/mcp\"" "$PRM"
CB=http://localhost:9/callback
CID=$(curl -s -X POST "$BASE/oauth/register" -H 'content-type: application/json' \
  -d "{\"client_name\":\"probe $N\",\"redirect_uris\":[\"$CB\"],\"token_endpoint_auth_method\":\"none\"}" | j 'd.get("client_id","")')
check "dynamic registration"             "orbc_" "$CID"
check "bad redirect refused"             'invalid_redirect_uri' "$(curl -s -X POST "$BASE/oauth/register" -H 'content-type: application/json' -d '{"redirect_uris":["http://evil.example/cb"]}')"
check "consent page"                     "200" "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/oauth/authorize?client_id=$CID&redirect_uri=$CB&response_type=code")"
check "consent page, wrong redirect"     "400" "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/oauth/authorize?client_id=$CID&redirect_uri=https://evil.example/cb")"
VER=$(python3 -c 'import secrets;print(secrets.token_urlsafe(48))')
CH=$(python3 -c "import hashlib,base64,sys;print(base64.urlsafe_b64encode(hashlib.sha256(sys.argv[1].encode()).digest()).rstrip(b'=').decode())" "$VER")
RED=$(api POST /oauth/approve "{\"client_id\":\"$CID\",\"redirect_uri\":\"$CB\",\"code_challenge\":\"$CH\",\"code_challenge_method\":\"S256\",\"state\":\"st1\",\"scopes\":[\"users\"],\"allow\":true}" | j 'd["redirect"]')
check "approve gives code + state"       "state=st1" "$RED"
CODE=$(python3 -c "import sys,urllib.parse as u;print(u.parse_qs(u.urlparse(sys.argv[1]).query)['code'][0])" "$RED")
check "wrong verifier refused"           'invalid_grant' "$(curl -s -X POST "$BASE/oauth/token" -d grant_type=authorization_code -d code="$CODE" -d client_id="$CID" -d redirect_uri="$CB" -d code_verifier=nope)"
RED=$(api POST /oauth/approve "{\"client_id\":\"$CID\",\"redirect_uri\":\"$CB\",\"code_challenge\":\"$CH\",\"code_challenge_method\":\"S256\",\"scopes\":[\"users\"],\"allow\":true}" | j 'd["redirect"]')
CODE=$(python3 -c "import sys,urllib.parse as u;print(u.parse_qs(u.urlparse(sys.argv[1]).query)['code'][0])" "$RED")
TOK=$(curl -s -X POST "$BASE/oauth/token" -d grant_type=authorization_code -d code="$CODE" -d client_id="$CID" -d redirect_uri="$CB" -d code_verifier="$VER")
AT=$(echo "$TOK" | j 'd.get("access_token","")'); RT=$(echo "$TOK" | j 'd.get("refresh_token","")')
check "code exchange"                    '"expires_in":3600' "$TOK"
check "code works once"                  'invalid_grant' "$(curl -s -X POST "$BASE/oauth/token" -d grant_type=authorization_code -d code="$CODE" -d client_id="$CID" -d redirect_uri="$CB" -d code_verifier="$VER")"
check "oauth users token: 17 tools"      "17" "$(tools "$AT")"
NEW=$(curl -s -X POST "$BASE/oauth/token" -d grant_type=refresh_token -d refresh_token="$RT" -d client_id="$CID")
AT2=$(echo "$NEW" | j 'd.get("access_token","")')
check "refresh"                          '"refresh_token":"orbr_' "$NEW"
check "old access token dead"            "401" "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/mcp" -H "Authorization: Bearer $AT" -d '{}')"
check "old refresh token dead"           'invalid_grant' "$(curl -s -X POST "$BASE/oauth/token" -d grant_type=refresh_token -d refresh_token="$RT" -d client_id="$CID")"
check "new access token works"           "17" "$(tools "$AT2")"
GRANT=$(api GET /mcp/tokens | j "[t['name'] for t in d if t.get('client')=='$CID'][0]")
check "grant listed as oauth"            "probe $N" "$GRANT"

LOG=$(api GET "/mcp/calls?limit=300")
check "call log: tool + token"           "\"token\":\"$N-rules\"" "$LOG"
check "call log: password masked"        '\"password\":\"***\"' "$LOG"
check "call log: no password in clear"   'clean' "$([[ "$LOG" == *secret-pw* ]] && echo leaked || echo clean)"
check "call log: refusals"               '"token":"(refused)"' "$LOG"

# clean up
for id in $(curl -s "$BASE/api/collections/rules/records?filter=$(python3 -c 'import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1]))' "who='$N'")" -H "Authorization: $ADM" | j '" ".join(r["id"] for r in d["items"])'); do
  call "$RW" rule_remove "{\"id\":\"$id\"}" >/dev/null
done
for t in "$N-read" "$N-rules" "$GRANT"; do api DELETE "/mcp/tokens/$(python3 -c 'import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1]))' "$t")" >/dev/null; done
[ $FAIL = 0 ] && echo PASS || { echo FAIL; exit 1; }
