#!/usr/bin/env python3
"""End-to-end probe: fetch a few sites through the relay exactly like a client does.

The mon-probe container runs a real Xray client that connects to the relay's public
address over REALITY. It has two local HTTP proxies: forward (127.0.0.1:18081) and direct
(127.0.0.1:18082), each with its own probe user.
Writes node_exporter textfile metrics. Every 15 minutes it also measures download speed.

The same client has one more proxy per Cloudflare address the relay uses (see
make-probe-client.py): real tunnel traffic through each address, on its own connections.
"""
import argparse
import os
import re
import json
import statistics
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

GROUPS = {"forward": "http://127.0.0.1:18081", "direct": "http://127.0.0.1:18082"}
TARGETS = {
    "forward": {
        "generate_204": "https://www.gstatic.com/generate_204",
        "youtube": "https://www.youtube.com/",
        "telegram": "https://web.telegram.org/",
        "instagram": "https://www.instagram.com/",
    },
    # Only a Russian site. Google from a Russian address is degraded on the Russian side (since
    # 2026-12-07, 1-6% of connections have every packet after the TLS handshake dropped, from
    # the relay host as much as through Xray), which says nothing about our direct path.
    "direct": {
        "yandex": "https://ya.ru/",
    },
}
# OVH's test file. speed.cloudflare.com answers HTTP 429 once an address has fetched too
# often, and it refuses single downloads over 25 MB.
SPEED_URL = "https://proof.ovh.net/files/10Mb.dat"
# Per-address tunnel tests. On bad evenings a tunnel through one Cloudflare address at a time
# stops dead after 3-8 MB for a few minutes while the others run at full speed; health-check
# pings and small pages often still get through, so only a multi-MB download shows it.
TUNNEL_PAGE = "https://www.gstatic.com/generate_204"
TUNNEL_PAGES = 3
EVENING_MSK = (17, 1)      # downloads run 17:00-01:00 Moscow time, when the stalls happen


def curl(proxy, url, timeout, detail=False):
    """-> (http_code, seconds, bytes_per_second); code 0 means the request failed.
    detail=True adds (time_to_first_byte, transfer_bytes_per_second): the transfer phase alone,
    without connection setup, which takes a large share of a short download."""
    r = subprocess.run(
        ["curl", "-s", "-o", "/dev/null", "--proxy", proxy, "--max-time", str(timeout),
         "-w", "%{http_code} %{time_total} %{speed_download} %{time_starttransfer} %{size_download}", url],
        capture_output=True, text=True)
    try:
        code, t, speed, ttfb, size = r.stdout.split()
        code, t, speed, ttfb, size = int(code), float(t), float(speed), float(ttfb), float(size)
    except ValueError:
        code, t, speed, ttfb, size = 0, float(timeout), 0.0, 0.0, 0.0
    # curl still reports the HTTP code when the headers arrived but the body then stalled
    # until --max-time (exit 28): that is a failure, not a slow success.
    if r.returncode != 0:
        code = 0
    if not detail:
        return code, t, speed
    xfer = size / (t - ttfb) if t - ttfb > 0.001 else 0.0
    return code, t, speed, ttfb, xfer


def load_addresses(path):
    """Outbound tag -> {"port", "ip", "dport", "hop"} as written by make-probe-client.py, in config order."""
    try:
        return json.load(open(path))
    except (OSError, ValueError):
        return {}


def cf_edges(env_file, addresses, tries=3):
    """Which Cloudflare data centre each address reaches, and the TCP connect time there.
    The relay's provider spreads connections over several routes (one IP reaches FRA, AMS or ARN
    depending on the connection), and a bad route makes only the connections on it stall.
    ip="1".."6" is the address's position (exit-cdn, exit-cdn-2, ...). Hops are skipped: they
    reach the exit directly, so a trace request through them only fails at the exit."""
    try:
        env = dict(l.strip().split("=", 1) for l in open(env_file) if "=" in l and not l.startswith("#"))
        host = env["CDN_HOSTNAME"]
    except (OSError, KeyError):
        return []
    ips = [a["ip"] for a in addresses.values() if not a.get("hop")] or \
        [env[f"CDN_IP_{n}"] for n in (1, 2) if env.get(f"CDN_IP_{n}")]
    lines = ["# HELP cloudflare_edge_ok Trace requests through this Cloudflare address that succeeded (of 3)",
             "# TYPE cloudflare_edge_ok gauge",
             "# HELP cloudflare_edge_connect_seconds Fastest TCP connect to this data centre via the address",
             "# TYPE cloudflare_edge_connect_seconds gauge",
             "# HELP cloudflare_edge_hits Trace requests that landed in this data centre (of 3)",
             "# TYPE cloudflare_edge_hits gauge"]
    for n, ip in enumerate(ips, 1):
        seen, ok = {}, 0
        for _ in range(tries):
            r = subprocess.run(["curl", "-s", "--max-time", "10", "--resolve", f"{host}:443:{ip}",
                                f"https://{host}/cdn-cgi/trace", "-w", "\n@ %{time_connect}\n"],
                               capture_output=True, text=True)
            colo = re.search(r"^colo=([A-Z]{3})$", r.stdout, re.M)
            conn = re.search(r"^@ ([\d.]+)$", r.stdout, re.M)
            if colo and conn:
                ok += 1
                c = seen.setdefault(colo.group(1), [9e9, 0])
                c[0] = min(c[0], float(conn.group(1)))
                c[1] += 1
        lines.append(f'cloudflare_edge_ok{{ip="{n}"}} {ok}')
        for colo, (t, hits) in seen.items():
            lines.append(f'cloudflare_edge_connect_seconds{{ip="{n}",colo="{colo}"}} {t:.3f}')
            lines.append(f'cloudflare_edge_hits{{ip="{n}",colo="{colo}"}} {hits}')
    return lines


def _pages(port):
    """A few small requests through one address's proxy -> (succeeded, median seconds)."""
    times, ok = [], 0
    for _ in range(TUNNEL_PAGES):
        code, t, _ = curl(f"http://127.0.0.1:{port}", TUNNEL_PAGE, 10)
        ok += 1 if 200 <= code < 400 else 0
        times.append(t)
    return ok, statistics.median(times)


def cf_tunnels(addresses, side_file, every=5):
    """Real tunnel traffic through each Cloudflare address. Every minute: a few small requests
    per address (in parallel). In the evening window, every `every` minutes: a 10 MB download
    through one address, taking turns, so each is measured about every 20 minutes (~1 GB a
    day). The last download per address is kept in side_file so its gauges keep a value."""
    if not addresses:
        return []
    tags = list(addresses)
    with ThreadPoolExecutor(len(tags)) as pool:
        pages = dict(zip(tags, pool.map(lambda t: _pages(addresses[t]["port"]), tags)))
    try:
        last = json.load(open(side_file))
    except (OSError, ValueError):
        last = {}
    now = time.gmtime()
    hour = (now.tm_hour + 3) % 24
    start, end = EVENING_MSK
    if (hour >= start or hour < end) and now.tm_min % every == 0:
        tag = tags[((now.tm_hour * 60 + now.tm_min) // every) % len(tags)]
        # A stalled download still counts, with whatever arrived: the stall is what we look for.
        r = subprocess.run(
            ["curl", "-s", "-o", "/dev/null", "--proxy", f"http://127.0.0.1:{addresses[tag]['port']}",
             "--max-time", "30", "-w", "%{size_download} %{time_starttransfer} %{time_total}", SPEED_URL],
            capture_output=True, text=True)
        try:
            size, first, total = (float(x) for x in r.stdout.split())
        except ValueError:
            size, first, total = 0.0, 0.0, 0.0
        bps = size / (total - first) if total - first > 0.001 else 0.0
        last[tag] = [round(bps), round(size), int(time.time())]
        try:
            with open(side_file, "w") as f:
                json.dump(last, f)
        except OSError:
            pass
    lines = ["# HELP cloudflare_tunnel_page_ok Small requests through this Cloudflare address that succeeded",
             "# TYPE cloudflare_tunnel_page_ok gauge",
             "# HELP cloudflare_tunnel_page_seconds Median time of those requests (failures count as 10 s)",
             "# TYPE cloudflare_tunnel_page_seconds gauge"]
    for tag, (ok, med) in pages.items():
        lines += [f'cloudflare_tunnel_page_ok{{addr="{tag}"}} {ok}',
                  f'cloudflare_tunnel_page_seconds{{addr="{tag}"}} {med:.3f}']
    lines += ["# HELP cloudflare_tunnel_download_bytes_per_second Last 10 MB download through this address",
              "# TYPE cloudflare_tunnel_download_bytes_per_second gauge",
              "# HELP cloudflare_tunnel_download_bytes Bytes that arrived in that download (10 MB = complete)",
              "# TYPE cloudflare_tunnel_download_bytes gauge",
              "# HELP cloudflare_tunnel_download_timestamp_seconds When that download ran",
              "# TYPE cloudflare_tunnel_download_timestamp_seconds gauge"]
    for tag in tags:
        if tag in last:
            bps, size, ts = last[tag]
            lines += [f'cloudflare_tunnel_download_bytes_per_second{{addr="{tag}"}} {bps}',
                      f'cloudflare_tunnel_download_bytes{{addr="{tag}"}} {size}',
                      f'cloudflare_tunnel_download_timestamp_seconds{{addr="{tag}"}} {ts}']
    return lines


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", required=True)
    p.add_argument("--speed-every", type=int, default=15, help="minutes between speed tests")
    p.add_argument("--cdn-env", help="the relay's .env (CDN_HOSTNAME, CDN_IP_1/2): trace Cloudflare edges")
    p.add_argument("--addresses", help="probe-addresses.json from make-probe-client.py: per-address tunnel tests")
    a = p.parse_args()

    lines = [
        "# HELP probe_success Fetch through the relay succeeded (2xx/3xx)",
        "# TYPE probe_success gauge",
    ]
    durations = ["# HELP probe_duration_seconds Total fetch time", "# TYPE probe_duration_seconds gauge"]
    for group, proxy in GROUPS.items():
        for target, url in TARGETS[group].items():
            code, t, _ = curl(proxy, url, 15)
            ok = 1 if 200 <= code < 400 else 0
            lines.append(f'probe_success{{group="{group}",target="{target}"}} {ok}')
            durations.append(f'probe_duration_seconds{{group="{group}",target="{target}"}} {t:.3f}')
    lines += durations

    # The speed result is kept between runs so the gauge always has a value.
    speed_file = a.out + ".speed"
    if time.gmtime().tm_min % a.speed_every == 0 or not os.path.exists(speed_file):
        code, _, bps, ttfb, xfer = curl(GROUPS["forward"], SPEED_URL, 60, detail=True)
        lines += ["# HELP probe_download_ok Last speed test got the file (HTTP 200)",
                  "# TYPE probe_download_ok gauge", f'probe_download_ok{{group="forward"}} {1 if code == 200 else 0}']
        # A refused or failed download is not a speed: keep the previous value then.
        if code == 200 or not os.path.exists(speed_file):
            ok = code == 200
            with open(speed_file, "w") as f:
                f.write(f"{bps if ok else 0} {int(time.time())} {ttfb if ok else 0:.3f} {xfer if ok else 0:.0f}\n")
    try:
        v = open(speed_file).read().split() + ["0", "0"]       # older files have two fields
        bps, ts, ttfb, xfer = v[:4]
        lines += [
            "# HELP probe_download_bytes_per_second 10 MB download speed through forward, setup included",
            "# TYPE probe_download_bytes_per_second gauge",
            f'probe_download_bytes_per_second{{group="forward"}} {bps}',
            "# HELP probe_download_transfer_bytes_per_second Same download, transfer phase only",
            "# TYPE probe_download_transfer_bytes_per_second gauge",
            f'probe_download_transfer_bytes_per_second{{group="forward"}} {xfer}',
            "# HELP probe_download_ttfb_seconds Same download, time to first byte",
            "# TYPE probe_download_ttfb_seconds gauge",
            f'probe_download_ttfb_seconds{{group="forward"}} {ttfb}',
            "# HELP probe_download_timestamp_seconds When the speed was last measured",
            "# TYPE probe_download_timestamp_seconds gauge",
            f'probe_download_timestamp_seconds{{group="forward"}} {ts}',
        ]
    except (OSError, ValueError):
        pass
    addresses = load_addresses(a.addresses) if a.addresses else {}
    if a.cdn_env:
        lines += cf_edges(a.cdn_env, addresses)
    lines += cf_tunnels(addresses, a.out + ".tunnels")
    lines += ["# HELP probe_last_run_timestamp_seconds Last probe run",
              "# TYPE probe_last_run_timestamp_seconds gauge",
              f"probe_last_run_timestamp_seconds {int(time.time())}"]

    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(a.out), prefix=".tmp-")
    with os.fdopen(fd, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, a.out)


if __name__ == "__main__":
    main()
