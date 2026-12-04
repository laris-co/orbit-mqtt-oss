#!/usr/bin/env bash
# Rough rate check through kong: how many MQTT logins and messages per second this box takes.
# Usage: scripts/rate-compose.sh [messages] [logins]    (default 20000 messages, 200 logins)
# Brings the stack up (project orbit-rate), measures, takes it down.
set -u
cd "$(dirname "$0")/.."
N=${1:-20000}
L=${2:-200}
P=orbit-rate
MQ=${ORBIT_MQTT_PORT:-1884}
HT=${ORBIT_HTTP_PORT:-8084}
WS=${ORBIT_WS_PORT:-8085}
export ORBIT_WS_PORT=$WS ORBIT_MQTT_PORT=$MQ ORBIT_HTTP_PORT=$HT
DC="docker compose -p $P"
$DC up -d --build --wait --wait-timeout 180 >/dev/null || { echo "compose up failed"; exit 1; }
until [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HT/api/health")" = 200 ]; do sleep 1; done
PW=$($DC exec -T orbit orbit device add rate1 | rg -o '[A-Za-z0-9]{24}' | tail -1)
$DC exec -T orbit orbit rule add rate1 'rate/#' readwrite >/dev/null
ms() { python3 -c 'import time;print(int(time.time()*1000))'; }

# 1. messages: one publisher, one subscriber, QoS 0, payload 64 bytes
mosquitto_sub -h 127.0.0.1 -p "$MQ" -u rate1 -P "$PW" -i rsub -t rate/x -C "$N" -W 120 >/dev/null &
SUB=$!
sleep 1
T0=$(ms)
python3 -c "print(('x'*64+'\n')*$N, end='')" | mosquitto_pub -h 127.0.0.1 -p "$MQ" -u rate1 -P "$PW" -i rpub -t rate/x -l
wait $SUB; RC=$?
T1=$(ms)
echo "messages   $N in $((T1-T0)) ms = $(( N*1000/(T1-T0+1) )) msg/s   (subscriber rc=$RC, 0 = got all)"

# 2. logins: L connect+disconnect with distinct client ids. go-auth caches a good login 60 s,
#    so the first one costs a bcrypt and the rest are cache hits; that is the real-world case.
T0=$(ms)
for i in $(seq 1 "$L"); do mosquitto_pub -h 127.0.0.1 -p "$MQ" -u rate1 -P "$PW" -i "c$i" -t rate/y -m 1 || echo "login $i failed"; done
T1=$(ms)
echo "logins     $L in $((T1-T0)) ms = $(( L*1000/(T1-T0+1) )) login/s  (sequential, one client at a time)"

$DC down -v >/dev/null 2>&1
