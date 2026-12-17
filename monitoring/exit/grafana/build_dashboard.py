#!/usr/bin/env python3
"""Generate the provisioned Grafana dashboard (provisioning/dashboards/json/vpn.json).

Edit here, run `python build_dashboard.py`, commit both. Colors follow fixed roles:
- Categorical series take slots in a fixed order: dark-mode steps, validated on Grafana's
  dark panel surface with all adjacent pairs passing.
- Status colors are only used for state (OK/UP vs FAILING/DOWN), always with a text label.
"""
import json
import os

DS = {"type": "prometheus", "uid": "vm"}
SLOT = ["#3987e5", "#d95926", "#199e70", "#c98500", "#d55181", "#0ca30c", "#9085e9"]
GOOD, WARN, CRIT = "#0ca30c", "#fab219", "#d03b3b"

panels = []
_id = [0]
_y = [0]


def nid():
    _id[0] += 1
    return _id[0]


def target(expr, legend="", instant=False, fmt="time_series", ref="A", interval=""):
    t = {"datasource": DS, "expr": expr, "legendFormat": legend, "refId": ref,
         "instant": instant, "range": not instant, "format": fmt}
    if interval:
        t["interval"] = interval
    return t


def row(title):
    panels.append({"type": "row", "title": title, "id": nid(), "collapsed": False,
                   "gridPos": {"h": 1, "w": 24, "x": 0, "y": _y[0]}, "panels": []})
    _y[0] += 1


def fixed_colors(names):
    """Override: series name -> categorical slot, in the given order."""
    return [{"matcher": {"id": "byName", "options": n},
             "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": SLOT[i]}}]}
            for i, n in enumerate(names)]


def updown_mappings(up="UP", down="DOWN"):
    return [{"type": "value", "options": {
        "1": {"text": up, "color": GOOD, "index": 0},
        "0": {"text": down, "color": CRIT, "index": 1}}},
        {"type": "special", "options": {"match": "null", "result": {"text": "NO DATA", "color": WARN}}}]


def stat(title, expr, x, w, h=4, mappings=None, unit="none", thresholds=None, color_mode="background",
         desc="", decimals=None):
    p = {"type": "stat", "title": title, "id": nid(), "description": desc, "datasource": DS,
         "gridPos": {"h": h, "w": w, "x": x, "y": _y[0]},
         "targets": [target(expr, instant=True)],
         "options": {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                     "colorMode": color_mode, "graphMode": "none", "textMode": "value",
                     "justifyMode": "center", "orientation": "auto", "wideLayout": True},
         "fieldConfig": {"defaults": {"unit": unit, "mappings": mappings or [],
                                      "color": {"mode": "thresholds"},
                                      "thresholds": thresholds or {"mode": "absolute", "steps": [
                                          {"color": "text", "value": None}]}},
                         "overrides": []}}
    if decimals is not None:
        p["fieldConfig"]["defaults"]["decimals"] = decimals
    panels.append(p)


def timeseries(title, targets, x, w, h=8, unit="none", names=None, bars=False, stack=False, desc="",
               min0=True, interval="", palette=False):
    custom = {"drawStyle": "bars" if bars else "line", "lineWidth": 2, "fillOpacity": 80 if bars else 0,
              "pointSize": 8, "showPoints": "never", "spanNulls": False,
              "axisSoftMin": 0 if min0 else None, "gradientMode": "none",
              "stacking": {"mode": "normal" if stack else "none", "group": "A"}}
    p = {"type": "timeseries", "title": title, "id": nid(), "description": desc, "datasource": DS,
         "gridPos": {"h": h, "w": w, "x": x, "y": _y[0]}, "targets": targets,
         "options": {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
                     "tooltip": {"mode": "multi", "sort": "desc"}},
         "fieldConfig": {"defaults": {"unit": unit, "custom": custom,
                                      "color": {"mode": "palette-classic"} if palette
                                      else {"mode": "fixed", "fixedColor": SLOT[0]}},
                         "overrides": fixed_colors(names or [])}}
    if interval:
        p["interval"] = interval
    panels.append(p)


def state_timeline(title, expr, legend, x, w, h=8, up="UP", down="DOWN", desc=""):
    panels.append({"type": "state-timeline", "title": title, "id": nid(), "description": desc,
                   "datasource": DS, "gridPos": {"h": h, "w": w, "x": x, "y": _y[0]},
                   "targets": [target(expr, legend)],
                   "options": {"showValue": "never", "mergeValues": True, "rowHeight": 0.8,
                               "alignValue": "left", "legend": {"showLegend": False},
                               "tooltip": {"mode": "single"}},
                   "fieldConfig": {"defaults": {"mappings": updown_mappings(up, down),
                                                "color": {"mode": "thresholds"},
                                                "thresholds": {"mode": "absolute", "steps": [
                                                    {"color": CRIT, "value": None}, {"color": GOOD, "value": 1}]},
                                                "custom": {"fillOpacity": 85, "lineWidth": 0}},
                                   "overrides": []}})


def nextrow(h):
    _y[0] += h


# ---------------------------------------------------------------- is it working?
row("Is it working?")
stat("Forward", 'min(probe_success{host="relay",group="forward",target="generate_204"})', 0, 3,
     mappings=updown_mappings("OK", "FAILING"),
     desc="Probe: a real Xray client on the relay fetches a test page as the forward group, every minute.")
stat("Direct", 'min(probe_success{host="relay",group="direct",target="yandex"})', 3, 3,
     mappings=updown_mappings("OK", "FAILING"), desc="Probe as the direct group (exits in Russia): fetches ya.ru.")
stat("Cloudflare", 'max(xray_observatory_alive{host="relay",tag=~"exit-cdn.*"})', 6, 3,
     mappings=updown_mappings(), desc="Relay health check through Cloudflare (UP if any of the Cloudflare "
     "addresses works).")
stat("RTT to Cloudflare", 'max(tcp_peer_rtt_median_ms{host="relay",name=~"cloudflare-.*"})', 9, 6, unit="ms",
     decimals=0, desc="Median round trip of the relay's busy connections to Cloudflare (worst of the "
     "addresses). Normally ~70 ms; on the slow evenings since 2026-11-29 it reached 400-480 ms.",
     thresholds={"mode": "absolute", "steps": [{"color": GOOD, "value": None},
                                               {"color": WARN, "value": 150}, {"color": CRIT, "value": 250}]})
stat("Data age", 'time() - max(timestamp(up{host="relay",job="node"}))', 15, 3, unit="s",
     decimals=0, desc="Seconds since the relay's metrics last arrived at the exit through the tunnel.",
     thresholds={"mode": "absolute", "steps": [{"color": GOOD, "value": None},
                                               {"color": WARN, "value": 120}, {"color": CRIT, "value": 300}]})
stat("Speed", 'probe_download_transfer_bytes_per_second{host="relay",group="forward"}', 18, 3,
     unit="Bps", decimals=1, desc="Probe download speed: 10 MB through forward, every 15 minutes, transfer "
     "phase only (connection setup excluded; see the probe row for both).",
     thresholds={"mode": "absolute", "steps": [{"color": CRIT, "value": None},
                                               {"color": WARN, "value": 1e6}, {"color": GOOD, "value": 3e6}]})
stat("Alerts", 'count(ALERTS{alertstate="firing",alertname!="Watchdog"}) or vector(0)', 21, 3,
     desc="Alerts firing now (vmalert). Details in the table at the bottom.",
     thresholds={"mode": "absolute", "steps": [{"color": GOOD, "value": None}, {"color": CRIT, "value": 1}]})
nextrow(4)

# ---------------------------------------------------------------- paths
row("Paths (health checks from the relay, every minute)")
state_timeline("Path health", 'xray_observatory_alive{host="relay",tag=~"exit-.*|mon-.*"}',
               "{{tag}}", 0, 12, desc="exit-cdn / exit-cdn-2 = Cloudflare via the zone's two pinned IPs, "
               "exit-cdn-3 via a second address in pinned IP 1's /24 (188.114.98.1 until 2026-12-15), exit-cdn-4 via 188.114.96.1, exit-cdn-5/-6 via 104.24.53.57 / 104.21.110.57 (since 2026-12-16), mon-* = the monitoring push paths "
               "(until 2026-12-03, YouTube had its own yt-cf-* outbounds).")
CF_TAGS = 'exit-cdn.*|exit-db.*|yt-cf-.*'   # every path to the exit (exit-db: through the hop)
timeseries("Health check response time", [
    target(f'min(xray_observatory_delay_ms{{host="relay",tag=~"{CF_TAGS}"}} > 0)', "Exit paths, fastest", ref="A"),
    target(f'max(xray_observatory_delay_ms{{host="relay",tag=~"{CF_TAGS}"}})', "Exit paths, slowest", ref="B")],
    12, 12, unit="ms", names=["Cloudflare, fastest", "Cloudflare, slowest"],
    desc="Every Cloudflare outbound has its own connections. A gap between fastest and slowest means "
         "single connections are stalling while others work.")
nextrow(8)

# ---------------------------------------------------------------- probe
row("Probe (a real client through the relay)")
state_timeline("Probe results", 'probe_success{host="relay"}', "{{group}} → {{target}}", 0, 8,
               up="OK", down="FAIL")
timeseries("Page fetch time (forward)", [
    target('probe_duration_seconds{host="relay",group="forward"}', "{{target}}")],
    8, 8, unit="s", names=["generate_204", "youtube", "telegram", "instagram"])
timeseries("Download speed (forward, every 15 min)", [
    target('probe_download_transfer_bytes_per_second{host="relay",group="forward"}', "transfer", ref="A"),
    target('probe_download_bytes_per_second{host="relay",group="forward"}', "setup included", ref="B")],
    16, 8, unit="Bps", names=["transfer", "setup included"],
    desc="10 MB through forward. The file is short, so connection setup (~0.3 s) weighs heavily on "
         "the setup-included figure.")
nextrow(8)

# ---------------------------------------------------------------- TCP to/from Cloudflare
row("TCP: relay → Cloudflare, exit ← CDNs (every 30 s)")
timeseries("Stuck connections", [
    target('tcp_peer_stuck_conns', "{{name}}: unacked 2+ s", ref="A"),
    target('tcp_peer_backoff_conns', "{{name}}: backoff", ref="B")],
    0, 8, palette=True,
    desc="cloudflare-1..6: the relay's connections to each Cloudflare address (1/2 = pinned IPs, "
         "3 = a second address in pinned IP 1's /24, 188.114.98.1 until 2026-12-15, 4 = 188.114.96.1, 5/6 = 104.24.53.57 / 104.21.110.57). from-cdns: the "
         "exit's connections from Cloudflare. Stuck = sent data unacknowledged for 2+ s.")
timeseries("Loss signals per minute", [
    target('60 * rate(tcp_peer_retrans_segments_total[5m])', "{{name}}: retransmits", ref="A"),
    target('60 * rate(tcp_peer_rcv_ooo_packets_total[5m])', "{{name}}: out of order in", ref="B")],
    8, 8, palette=True,
    desc="Retransmits = loss on the way out; out of order in = loss on the way in. Loss on the "
         "relay's side and clean exit = the problem is between the relay and Cloudflare.")
timeseries("RTT", [
    target('tcp_peer_rtt_median_ms', "{{name}}: median", ref="A"),
    target('tcp_peer_rtt_max_ms', "{{name}}: max", ref="B")],
    16, 8, unit="ms", palette=True,
    desc="Connections that carried data in the last minute only (an idle connection keeps its last "
         "RTT for hours).")
nextrow(8)
timeseries("Cloudflare data centres reached from the relay (TCP connect)", [
    target('1000 * cloudflare_edge_connect_seconds', "{{colo}} via IP {{ip}}")],
    0, 12, unit="ms", palette=True,
    desc="Every minute the probe connects 3 times through each Cloudflare address (IP 1-4 as in "
         "the TCP panels). The relay's provider sends "
         "connections over different routes, so one IP reaches several data centres; a bad route shows "
         "up here as one data centre slowing down or appearing/disappearing.")
timeseries("Which data centre answered (of 3 tries per IP)", [
    target('cloudflare_edge_hits', "{{colo}} via IP {{ip}}")],
    12, 12, bars=True, stack=True, palette=True, interval="5m",
    desc="Shifts here mean the provider changed routes to Cloudflare.")
nextrow(8)
TUNNEL_DESC = ("The probe's own Xray client sends real tunnel traffic through each Cloudflare address, "
               "on its own connections (exit-cdn/-2 = pinned IPs, -3 = a second address in pinned IP 1's /24, -4 = 188.114.96.1, -5/-6 = 104.24.53.57 / 104.21.110.57). "
               "On bad evenings one address at a time stops dead after 3-8 MB for a few minutes while the "
               "others stay fast; small requests and health checks often still pass.")
timeseries("Tunnel per Cloudflare address: small requests", [
    target('cloudflare_tunnel_page_seconds{host="relay"}', "{{addr}}")],
    0, 8, unit="s", palette=True,
    desc=TUNNEL_DESC + " Here: median of 3 requests per address, every minute (failures count as 10 s).")
timeseries("Tunnel per Cloudflare address: 10 MB download", [
    target('cloudflare_tunnel_download_bytes_per_second{host="relay"}', "{{addr}}")],
    8, 8, unit="Bps", palette=True,
    desc=TUNNEL_DESC + " Here: 17:00-01:00 MSK, every 5 minutes one address in turn (each about every "
         "20 minutes); the line holds the last result.")
timeseries("Tunnel per Cloudflare address: MB that arrived (of 10)", [
    target('cloudflare_tunnel_download_bytes{host="relay"} / 1e6', "{{addr}}")],
    16, 8, palette=True,
    desc=TUNNEL_DESC + " Under 10 = the download stalled before finishing (30 s limit).")
nextrow(8)

# ---------------------------------------------------------------- steering
row("Steering by user traffic (steer.py on the relay, every 5 s)")
STEER_DESC = ("From the kernel's TCP stats of the relay's own connections to each Cloudflare address "
              "(users' traffic) and the probe's per-address check.")
state_timeline("In the balancer", '1 - steer_excluded{host="relay"}', "{{addr}}", 0, 8, up="IN", down="OUT",
               desc=STEER_DESC + " OUT = taken out of the running Xray because it looked bad (high round trip, "
               "no answers, or two failed or slow probe checks); it comes back after at least 5 min, once "
               "the probe's check through it has been fine 3 minutes in a row. In shadow mode (steer_mode 0) "
               "OUT only means it would have been.")
timeseries("Round trip per address (median, last 60 s)", [
    target('steer_rtt_ms{host="relay"}', "{{addr}}")], 8, 8, unit="ms", palette=True,
    desc=STEER_DESC + " Bad when above 150 ms and twice the median of the other addresses.")
timeseries("Connections waiting for an answer (share of samples, last 60 s)", [
    target('steer_waiting_share{host="relay"}', "{{addr}}")], 16, 8, unit="percentunit", palette=True,
    desc=STEER_DESC + " A waiting connection: the relay sent data and nothing came back for 3+ s. "
         "Bad when 75% or more of the last 60 s of samples had one.")
nextrow(8)

# ---------------------------------------------------------------- traffic
row("Traffic through the relay")
PATHS = [("Via Cloudflare or the hop", CF_TAGS), ("Direct (from Russia)", 'direct')]
for i, (direction, title) in enumerate((("downlink", "Download to users, by path"),
                                        ("uplink", "Upload from users, by path"))):
    timeseries(title, [
        target(f'sum(rate(xray_traffic_bytes_total{{host="relay",kind="outbound",direction="{direction}",'
               f'tag=~"{rx}"}}[5m]))', name, ref=chr(65 + j)) for j, (name, rx) in enumerate(PATHS)],
        12 * i, 12, unit="Bps", names=[n for n, _ in PATHS],
        desc="Bytes per second per outbound group on the relay (5-minute average).")
nextrow(8)

# ---------------------------------------------------------------- clients
row("Clients and disconnects")
CLASSES = ["client_closed", "vanished", "reset_active", "stalled", "relay_closed", "other", "injected?"]
timeseries("Disconnects per hour, by how they ended", [
    target('sum by (class) (increase(disconnect_episodes_total{host="relay"}[1h]))', "{{class}}",
           interval="1h")], 0, 10, bars=True, stack=True, names=CLASSES, interval="1h",
    desc="A disconnect = a client address with no connection for 10 s. client_closed: VPN off / app "
         "stopped. vanished: network gone (~2 min to detect). reset_active: app killed during traffic. "
         "stalled: path broke during traffic. Real clients only (session moved 20 KB or held a "
         "connection 2+ min) since 2026-11-22; before that, scanners dominate. Lab-checked on a Linux "
         "client only; see PHASE1.md.")
timeseries("Connections on 443", [
    target('tcp_conns_established{host="relay"}', "open", ref="A"),
    target('tcp_conns_silent_30m{host="relay"}', "silent 30+ min", ref="B"),
    target('tcp_conns_backoff{host="relay"}', "peer not answering", ref="C")],
    10, 6, names=["open", "silent 30+ min", "peer not answering"],
    desc="All TCP connections on 443, scanners included.")
timeseries("Scanners and probes per hour", [
    target('increase(classifier_nonclient_episodes_total{host="relay"}[1h])', "scanners and probes",
           interval="1h")], 16, 4, bars=True, names=["scanners and probes"], interval="1h",
    desc="Addresses that touched 443 without acting like a client (internet scanners, censorship "
         "probes): REALITY hands them to the decoy page.")
stat("Clients connected", 'classifier_clients_connected{host="relay"}', 20, 4, h=8, color_mode="none",
     desc="Distinct real client addresses with an open connection right now (probe and scanners excluded).")
nextrow(8)

# ---------------------------------------------------------------- hosts
row("Servers")
HOSTS = ["relay", "exit"]
timeseries("CPU busy", [target('100 * (1 - avg by (host) (rate(node_cpu_seconds_total{mode="idle"}[5m])))',
                               "{{host}}")], 0, 6, unit="percent", names=HOSTS)
timeseries("Memory available", [target('100 * node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes',
                                        "{{host}}")], 6, 6, unit="percent", names=HOSTS)
timeseries("Xray memory (Go heap)", [target('xray_go_heap_bytes', "{{host}}")], 12, 6, unit="bytes",
           names=HOSTS)
timeseries("Errors per hour", [
    target('increase(log_matches_total{host="relay",name="xray_health_fail"}[1h])', "relay: failed health checks",
           ref="A"),
    target('increase(log_matches_total{host="exit",name="xray_dns_error"}[1h])', "exit: failed DNS lookups", ref="B"),
    target('increase(log_matches_total{host="exit",name="xray_dns_nxdomain"}[1h])', "exit: no such domain", ref="C")],
    18, 6, names=["relay: failed health checks", "exit: failed DNS lookups", "exit: no such domain"],
    desc="No such domain (NXDOMAIN) is normal: apps looking up domains that don't exist. Only failed "
         "lookups (timeouts, server errors) alert.")
nextrow(8)
stat("Disk used: relay", '100 * (1 - node_filesystem_avail_bytes{host="relay",mountpoint="/"} / '
     'node_filesystem_size_bytes{host="relay",mountpoint="/"})', 0, 4, unit="percent", decimals=0,
     thresholds={"mode": "absolute", "steps": [{"color": GOOD, "value": None}, {"color": WARN, "value": 75},
                                               {"color": CRIT, "value": 85}]})
stat("Disk used: exit", '100 * (1 - node_filesystem_avail_bytes{host="exit",mountpoint="/"} / '
     'node_filesystem_size_bytes{host="exit",mountpoint="/"})', 4, 4, unit="percent", decimals=0,
     thresholds={"mode": "absolute", "steps": [{"color": GOOD, "value": None}, {"color": WARN, "value": 75},
                                               {"color": CRIT, "value": 85}]})
stat("Cloudflare origin cert", '(cert_not_after_seconds{name="cloudflare_origin"} - time()) / 86400', 8, 4,
     unit="suffix: days", decimals=0,
     thresholds={"mode": "absolute", "steps": [{"color": CRIT, "value": None}, {"color": WARN, "value": 14},
                                               {"color": GOOD, "value": 30}]})
stat("CDN ranges age", '(time() - file_mtime_seconds{name="cdn_ranges"}) / 86400', 12, 4, unit="suffix: days",
     decimals=0, desc="Days since the exit firewall's CDN address list was refreshed (update-ranges.sh).",
     thresholds={"mode": "absolute", "steps": [{"color": GOOD, "value": None}, {"color": WARN, "value": 30},
                                               {"color": CRIT, "value": 35}]})
stat("Monitoring push path", 'max(xray_observatory_alive{host="relay",tag=~"mon-.*"})', 16, 8,
     mappings=updown_mappings(), desc="At least one path for the relay's metrics is up.")
nextrow(4)

# ---------------------------------------------------------------- alerts
row("Alerts firing now")
panels.append({"type": "table", "title": "Firing alerts", "id": nid(), "datasource": DS,
               "gridPos": {"h": 5, "w": 24, "x": 0, "y": _y[0]},
               "targets": [target('ALERTS{alertstate="firing",alertname!="Watchdog"}', instant=True,
                                  fmt="table")],
               "transformations": [{"id": "organize", "options": {
                   "excludeByName": {"Time": True, "Value": True, "__name__": True, "alertstate": True,
                                     "job": True, "instance": True},
                   "indexByName": {"alertname": 0, "host": 1, "severity": 2}}}],
               "fieldConfig": {"defaults": {"noValue": "Nothing firing"}, "overrides": []},
               "options": {"showHeader": True}})
nextrow(5)

dashboard = {
    "uid": "vpn-overview", "title": "VPN overview", "tags": ["vpn"], "timezone": "browser",
    "schemaVersion": 39, "version": 1, "editable": True, "refresh": "1m",
    "time": {"from": "now-24h", "to": "now"},
    "annotations": {"list": [
        {"builtIn": 1, "datasource": {"type": "grafana", "uid": "-- Grafana --"}, "enable": True,
         "hide": True, "iconColor": "rgba(0, 211, 255, 1)", "name": "Annotations & Alerts", "type": "dashboard"},
        {"datasource": DS, "enable": True, "iconColor": "#c3c2b7", "name": "Container restarts",
         "expr": 'changes(container_started_time_seconds[2m]) > 0', "step": "60s",
         "titleFormat": "{{host}}: {{name}} restarted", "textFormat": "all its connections dropped"}]},
    "panels": panels,
}

out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "provisioning", "dashboards", "json", "vpn.json")
os.makedirs(os.path.dirname(out), exist_ok=True)
with open(out, "w", encoding="utf-8", newline="\n") as f:
    json.dump(dashboard, f, indent=1, ensure_ascii=False)
print(f"wrote {out}: {len([p for p in panels if p['type'] != 'row'])} panels")
