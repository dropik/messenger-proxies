#!/usr/bin/env python3
"""Build the probe's Xray client config from the relay's live config.

Writes /etc/monitoring/probe-client.json (mode 600): two local HTTP proxies,
127.0.0.1:18081 (probe@relay, routed like forward) and 127.0.0.1:18082 (probe-direct@relay,
routed like direct). Both connect to the relay's public address the way the client links
do. Prints no secrets.

Also one proxy per path the relay uses (127.0.0.1:18090 and up): a copy of the relay's own
exit-cdn* outbound, dialling that Cloudflare address directly, so the probe can push real
tunnel traffic through each address on its own connections; and a copy of exit-db (and of
exit-db-2, ... one per hop), which dials pg-tls on 127.0.0.1 like the relay does (compose
publishes pg-tls's ports there). The
list goes to /etc/monitoring/probe-addresses.json (outbound tag -> port, the address the
relay's TCP connection goes to and its port) for probe.py and steer.py.

usage: make-probe-client.py RELAY_CONFIG SUBS_JSON [OUT]
"""
import copy
import json
import os
import re
import subprocess
import sys

conf, subs = sys.argv[1], sys.argv[2]
out = sys.argv[3] if len(sys.argv) > 3 else "/etc/monitoring/probe-client.json"
c = json.load(open(conf))
address = os.environ.get("PROBE_ADDRESS") or json.load(open(subs))["address"]   # override for tests
vin = next(i for i in c["inbounds"] if i["tag"] == "vless-in")
rs, xs = vin["streamSettings"]["realitySettings"], vin["streamSettings"]["xhttpSettings"]
ids = {x["email"]: x["id"] for x in vin["settings"]["clients"]}
for e in ("probe@relay", "probe-direct@relay"):
    if e not in ids:
        sys.exit(f"{e} is not a client in {conf}; run xray-monitoring.py and apply it first")

o = subprocess.run(["docker", "exec", "vless-relay", "xray", "x25519", "-i", rs["privateKey"]],
                   capture_output=True, text=True, check=True).stdout
m = re.search(r"(?:Public key|PublicKey|Password)[^:]*:\s*(\S+)", o)
if not m:
    sys.exit("could not derive the REALITY public key")


def outbound(tag, uid):
    return {
        "tag": tag, "protocol": "vless",
        "settings": {"vnext": [{"address": address, "port": vin["port"],
                                "users": [{"id": uid, "encryption": "none"}]}]},
        "streamSettings": {
            "network": "xhttp", "security": "reality",
            "realitySettings": {"serverName": rs["serverNames"][0], "fingerprint": "chrome",
                                "publicKey": m.group(1), "shortId": rs["shortIds"][0]},
            "xhttpSettings": {"path": xs["path"], "host": xs.get("host", ""),
                              "mode": xs.get("mode", "auto")},
        },
    }


client = {
    "log": {"loglevel": "warning", "access": "none"},
    "inbounds": [
        {"tag": "forward", "listen": "127.0.0.1", "port": 18081, "protocol": "http"},
        {"tag": "direct", "listen": "127.0.0.1", "port": 18082, "protocol": "http"},
    ],
    "outbounds": [outbound("as-forward", ids["probe@relay"]),
                  outbound("as-direct", ids["probe-direct@relay"])],
    "routing": {"rules": [
        {"type": "field", "inboundTag": ["forward"], "outboundTag": "as-forward"},
        {"type": "field", "inboundTag": ["direct"], "outboundTag": "as-direct"},
    ]},
}

# One proxy per Cloudflare address. The relay resolves the CDN hostname through its pinned
# hosts entries; this client runs outside that container, so it gets the address itself
# (never a DNS lookup of the hostname).
env = dict(l.strip().split("=", 1) for l in open(os.path.join(os.path.dirname(os.path.abspath(conf)), ".env"))
           if "=" in l and not l.startswith("#"))
addresses = {}
for o in c["outbounds"]:
    if not o["tag"].startswith(("exit-cdn", "exit-db")):
        continue
    ip = o["settings"]["vnext"][0]["address"]
    if ip == env.get("CDN_HOSTNAME"):
        ip = env["CDN_IP_1"]
    dport = o["settings"]["vnext"][0]["port"]
    port = 18090 + len(addresses)
    x = copy.deepcopy(o)
    x["tag"] = "cf-" + o["tag"]
    x["settings"]["vnext"][0]["address"] = ip
    client["outbounds"].append(x)
    client["inbounds"].append({"tag": "in-" + o["tag"], "listen": "127.0.0.1", "port": port, "protocol": "http"})
    client["routing"]["rules"].append({"type": "field", "inboundTag": ["in-" + o["tag"]], "outboundTag": x["tag"]})
    addresses[o["tag"]] = {"port": port, "ip": ip, "dport": dport}
    # An outbound that pins a certificate goes to the exit through a forwarding hop, not
    # through the CDN: steering judges it against its own limits, and probe.py skips it in
    # the Cloudflare edge checks.
    if (o.get("streamSettings", {}).get("tlsSettings", {}).get("pinnedPeerCertSha256")):
        addresses[o["tag"]]["hop"] = True
    # exit-db's TCP connection to the hop is pg-tls's (same network namespace), not Xray's.
    # With several hops, pg-tls serves the n-th of PG_UPSTREAM on its first port + n (exit-db
    # on 15432, exit-db-2 on 15433, ...: vless-hop/pg/relay-hops.py).
    if o["tag"].startswith("exit-db"):
        hops = [u.strip() for u in env["PG_UPSTREAM"].split(",") if u.strip()]
        first = next(x for x in c["outbounds"] if x["tag"] == "exit-db")["settings"]["vnext"][0]["port"]
        n = dport - first
        if not 0 <= n < len(hops):
            sys.exit(f"{o['tag']} dials port {dport}, but PG_UPSTREAM has {len(hops)} hop(s): run relay-hops.py")
        h, p = hops[n].rsplit(":", 1)
        addresses[o["tag"]].update(ip=h, dport=int(p))

old = os.umask(0o077)
json.dump(client, open(out, "w"), indent=2)
json.dump(addresses, open(os.path.join(os.path.dirname(out), "probe-addresses.json"), "w"), indent=2)
os.umask(old)
print(f"wrote {out}: path proxies {[(t, a['port']) for t, a in addresses.items()]}")
