#!/usr/bin/env python3
"""Give the relay's Xray one exit-db outbound per hop (idempotent). Writes CONFIG.new.

usage: relay-hops.py [CONFIG]   (default config.json; the hops come from PG_UPSTREAM in the
                                 .env next to it: HOP_IP:5432[,HOP_IP:5432...])

pg-tls serves the n-th hop of PG_UPSTREAM (from 0) on its --listen port + n. This keeps the
exit-db* outbound with the lowest port as the template and writes exit-db-1 (dialling pg-tls's
first port, 15432), exit-db-2 (15433), ... one per hop, in place of any exit-db* there (the
first was plain exit-db until 2026-12-18); extra ones from an earlier, longer list are removed. The users' balancer ("rest") selects them all by the prefix exit-db
and spreads new connections over every hop that answers its health check in time (leastLoad
"expected" = the number of hops): each hop carries a share, as an application's primary and
replica do. steer.py takes a hop that stalls out of the balancer and puts it back.

Then, as after any change to the exit-* outbounds: xray-monitoring.py (twins mon-db-1, mon-db-2,
...), make-probe-client.py (a probe copy per hop; reads PG_UPSTREAM for steering) and a
collector peer per hop (see vless-hop/pg/README.md). Prints tags and ports only, no addresses.
"""
import copy
import json
import os
import re
import sys

CONF = sys.argv[1] if len(sys.argv) > 1 else "config.json"
c = json.load(open(CONF))
env = dict(l.strip().split("=", 1) for l in open(os.path.join(os.path.dirname(os.path.abspath(CONF)), ".env"))
           if "=" in l and not l.lstrip().startswith("#"))
hops = [u.strip() for u in env.get("PG_UPSTREAM", "").split(",") if u.strip()]
if not hops:
    sys.exit("PG_UPSTREAM is not set in .env")

DB = re.compile(r"^exit-db(-\d+)?$")
obs = c["outbounds"]
dbs = [o for o in obs if DB.match(o["tag"])]
template = min(dbs, key=lambda o: o["settings"]["vnext"][0]["port"]) if dbs else None
if template is None:
    sys.exit("no exit-db outbound to copy (see vless-relay/config.json.example)")
base = template["settings"]["vnext"][0]["port"]
at = obs.index(template)
new = []
for n in range(len(hops)):
    o = copy.deepcopy(template)
    o["tag"] = f"exit-db-{n + 1}"
    o["settings"]["vnext"][0]["port"] = base + n
    new.append(o)
rest = [o for o in obs if not DB.match(o["tag"])]
at = sum(1 for o in obs[:at] if not DB.match(o["tag"]))
c["outbounds"] = rest[:at] + new + rest[at:]

bal = next((b for b in c["routing"]["balancers"] if b["tag"] == "rest"), None)
if bal is not None and any(s.startswith("exit-db") or "exit-db".startswith(s) for s in bal["selector"]):
    bal.setdefault("strategy", {"type": "leastLoad"}).setdefault("settings", {})["expected"] = len(hops)

old = os.umask(0o077)
json.dump(c, open(CONF + ".new", "w"), indent=2)
os.umask(old)
print(f"wrote {CONF}.new: {[(o['tag'], o['settings']['vnext'][0]['port']) for o in new]}"
      + (f"; balancer rest expects {len(hops)}" if bal is not None else ""))
