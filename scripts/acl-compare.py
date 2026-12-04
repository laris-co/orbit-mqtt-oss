#!/usr/bin/env python3
"""Compare Orbit's ACL answers with a real Mosquitto's, for every user and every topic its ACL file names.

Runs in a container that can reach both:
  ORACLE  a throwaway Mosquitto (same version as production) with the same acl.conf and a test
          password file: same usernames, test password ORACLE_PW for all (never the real ones)
  ORBIT   Orbit's /goauth/acl (what the broker asks), with the same rules imported

Cases per user: each rule pattern (user's own, and every `pattern` line) with %u/%c filled in,
  as a concrete topic (+ -> x, # -> x/y) and as a filter; plus every other user's topics.
Ops:
  pub   may the user publish to the topic (Mosquitto: PUBACK reason; Orbit acc 2)
  read  is a message on the topic delivered to the user subscribed to it (Mosquitto: the user
        subscribes, PUBLISHER publishes, did it arrive; Orbit: acc 4 on the filter and acc 1)
  sub   the SUBACK alone, for filters. Mosquitto 2 grants every subscribe and filters at delivery;
        Orbit refuses a filter the rules do not cover. Differences here are listed apart: they
        change what a client sees (SUBACK 0x87), not what it receives.
The oracle's acl gets one extra user, PUBLISHER (env, default cmp-pub), with `topic write #`.
Prints totals and every mismatch. Exit 1 on a pub or read mismatch.

usage: acl-compare.py ACL_FILE USERS_FILE   (USERS_FILE: one username per line)
env:   ORACLE_HOST, ORACLE_PW, ORBIT_URL (http://orbit:8090), CLIENT (client id, default cmp1)
"""
import json, os, subprocess, sys, urllib.request

acl_file, users_file = sys.argv[1], sys.argv[2]
OH, OPW = os.environ["ORACLE_HOST"], os.environ["ORACLE_PW"]
ORBIT = os.environ.get("ORBIT_URL", "http://orbit:8090")
CID = os.environ.get("CLIENT", "cmp1")
PUB = os.environ.get("PUBLISHER", "cmp-pub")
users = [u.strip() for u in open(users_file) if u.strip()]

own, pats, cur = {}, [], None
for line in open(acl_file):
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    kw, _, rest = line.partition(" ")
    rest = rest.strip()
    first, _, after = rest.partition(" ")
    topic = after.strip() if first in ("read", "write", "readwrite", "deny") and after.strip() else rest
    if kw == "user":
        cur = rest
    elif kw == "pattern":
        pats.append(topic)
    elif kw == "topic" and cur is not None:
        own.setdefault(cur, []).append(topic)

def concrete(t):
    return "/".join("x" if l == "+" else ("x/y" if l == "#" else l) for l in t.split("/"))

def fill(t, u):
    return t.replace("%u", u).replace("%c", CID)

alltopics = sorted({t for ts in own.values() for t in ts})

def orbit(u, topic, acc):
    req = urllib.request.Request(ORBIT + "/goauth/acl", data=json.dumps(
        {"username": u, "clientid": CID, "topic": topic, "acc": acc}).encode(), headers={"content-type": "application/json"})
    try:
        return urllib.request.urlopen(req, timeout=5).status == 200
    except urllib.error.HTTPError:
        return False

def oracle_pub(u, topic):
    r = subprocess.run(["mosquitto_pub", "-h", OH, "-V", "5", "-q", "1", "-d", "-u", u, "-P", OPW, "-i", CID,
                        "-t", topic, "-m", "x"], capture_output=True, text=True, timeout=10)
    out = r.stdout + r.stderr
    if "PUBACK" not in out:
        return None
    return "rc:135" not in out.lower() and "reason code: 135" not in out.lower() and "not authorized" not in out.lower()

def oracle_sub(u, filt):
    r = subprocess.run(["mosquitto_sub", "-h", OH, "-V", "5", "-d", "-u", u, "-P", OPW, "-i", CID,
                        "-t", filt, "-W", "1", "-C", "1"], capture_output=True, text=True, timeout=10)
    out = r.stdout + r.stderr
    for l in out.splitlines():
        if l.startswith("Subscribed"):
            return l.rstrip().endswith(": 0") or l.rstrip().endswith(": 1") or l.rstrip().endswith(": 2")
    return None

def oracle_read(u, topic):
    sub = subprocess.Popen(["mosquitto_sub", "-h", OH, "-V", "5", "-u", u, "-P", OPW, "-i", CID,
                            "-t", topic, "-W", "3", "-C", "1"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    import time; time.sleep(0.4)
    subprocess.run(["mosquitto_pub", "-h", OH, "-V", "5", "-q", "1", "-u", PUB, "-P", OPW, "-i", "cmp-pub",
                    "-t", topic, "-m", "probe"], capture_output=True, timeout=10)
    out, _ = sub.communicate(timeout=10)
    return out.strip() == "probe"

total, bad, unknown, subdiff = 0, [], 0, []
for u in users:
    cases = set()
    for t in own.get(u, []) + [fill(p, u) for p in pats] + alltopics:
        t = fill(t, u)
        cases.add(("pub", concrete(t)))
        cases.add(("read", concrete(t)))
        if t != concrete(t):
            cases.add(("sub", t))
    for op, topic in sorted(cases):
        if op == "pub":
            o, m = orbit(u, topic, 2), oracle_pub(u, topic)
        elif op == "read":
            o, m = orbit(u, topic, 4) and orbit(u, topic, 1), oracle_read(u, topic)
        else:
            o, m = orbit(u, topic, 4), oracle_sub(u, topic)
            if m is not None and o != m:
                subdiff.append((u, topic, o, m))
                total += 1
                continue
        total += 1
        if m is None:
            unknown += 1
            bad.append((u, op, topic, o, "no answer"))
        elif o != m:
            bad.append((u, op, topic, o, m))
print(f"users {len(users)}  checks {total}  pub/read mismatches {len(bad)}  (no answer from mosquitto: {unknown})  subscribe-only differences {len(subdiff)}")
for u, op, topic, o, m in bad:
    print(f"  XX {u:24} {op} {topic:40} orbit={'allow' if o else 'deny'} mosquitto={m if isinstance(m, str) else ('allow' if m else 'deny')}")
for u, topic, o, m in subdiff:
    print(f"  sub {u:24} {topic:40} orbit={'granted' if o else 'refused (0x87)'} mosquitto={'granted' if m else 'refused'}")
sys.exit(1 if bad else 0)
