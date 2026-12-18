#!/usr/bin/env python3
"""Steer the relay's Cloudflare balancer by what the users' own traffic shows.

Since 2026-12-17 the balancer holds only the paths through the hop; the Cloudflare
addresses are probed only, and steering looks only at the balancer's members (--balancer).

Every 5 s it reads the kernel's TCP stats for the relay's connections to each Cloudflare
address and hop (the exit-* outbounds' addresses and ports, from probe-addresses.json; for
exit-db these are pg-tls's connections to the hop, in the same network namespace). It sends no probes:
the signals come from the connections users are already using.

  waiting  connections where the relay sent data at least 1 s after it last received any,
           and nothing has come back for 3+ s since. On a healthy HTTP/2 connection something
           comes back within a round trip (a response, a WINDOW_UPDATE, a PING ack). A stall
           of the kind seen on bad evenings (tunnel stops dead after a few MB) looks like this.
  rtt      median smoothed round trip of connections active in the last 10 s. High latency
           on one address, as on the evening of 2026-12-04, shows up here.

It also reads the probe's per-address check (probe.py, once a minute: 3 small requests through
each address on the probe's own connections, so it keeps measuring an address that is out of
the balancer). No extra traffic: the probe runs anyway.

  probe    the check failed or took more than --page-bad seconds (median of the 3 requests).

An address is bad when, over the last 60 s, at least --wait-share of the samples had a waiting
connection, or its RTT is above --rtt-floor and --rtt-ratio times the median of the other
addresses, for --confirm evaluations in a row; or when its probe check was bad --probe-bad-runs
minutes in a row. If the probe check is bad on all but one address at once, the trouble is not
about addresses (exit down, probe broken), and the probe signal is ignored, unless the one
that is fine is a hop (below): then the CDN is what failed.

Hops (outbounds marked "hop" in probe-addresses.json: they reach the exit through a forwarding
server instead of the CDN, since 2026-12-17; exit-db-1, exit-db-2, ... one per hop) have a longer
path, so they are never compared with the CDN addresses or with each other (hops in different
countries have different round trips): a hop is bad on RTT only above --hop-rtt-floor, and its
probe limits are --page-bad/--page-good plus --hop-page-extra. CDN addresses are compared only
with each other. On 2026-12-17, with every Cloudflare address frozen, the RTT comparison took the only
working path (the KZ hop) out within seconds.

Shadow mode (the default) only reports what it would do. With --act it removes the excluded
address's outbound from the running Xray through its API: new connections avoid it, open ones
carry on. It puts the outbound back once the address has been out at least --min-out minutes and
its probe check has been fine (all 3 requests, median under --page-good s) --probe-good-runs
minutes in a row. On 2026-12-08 a fixed hold re-admitted two addresses while they were still
failing and kept two others out 20 minutes after they had recovered. Without fresh probe results
(probe not running), it falls back to a hold time (--hold minutes, doubled each time the address
turns bad again within 30 minutes of coming back, up to --hold-max). It never leaves fewer than
--min-keep outbounds in the balancer; at that minimum, an address the probe confirms bad is
swapped for an excluded one whose probe check is fine now. When Xray restarts, every outbound is
back from config.json, so the state resets.

Writes node_exporter textfile metrics labelled by outbound tag. These are the relay's own
connections to Cloudflare, so no client addresses are involved, and no Cloudflare address is
written out either.
"""
import argparse
import hashlib
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from collections import deque

INTERVAL = 5          # seconds between samples
API = "--server=127.0.0.1:10085"


def run(cmd, input_=None, timeout=20):
    return subprocess.run(cmd, input=input_, capture_output=True, text=True, timeout=timeout,
                          encoding="utf-8", errors="replace")


def field(info, name):
    """Value of `name:NUMBER` in an ss -i line, or None."""
    i = info.find(" " + name + ":")
    if i < 0:
        return None
    v = info[i + len(name) + 2:].split(None, 1)[0]
    try:
        return float(v.split("/")[0])
    except ValueError:
        return None


class Steer:
    def __init__(self, a):
        self.a = a
        self.pid = None
        self.addrs = {}                     # (ip, port) -> tag
        self.tags = []
        self.load_addresses()
        n = a.window // INTERVAL
        self.win = {t: deque(maxlen=n) for t in self.tags}   # (waiting>0, rtt or None)
        self.prev = {}                      # socket hash -> bytes_received
        self.recv = {t: 0 for t in self.tags}
        self.samples = {t: 0 for t in self.tags}
        self.wait_samples = {t: 0 for t in self.tags}
        self.probe = {t: deque(maxlen=10) for t in self.tags}  # (ts, ok, median s), one per run
        self.probe_ts = 0
        self.reset_state()
        self.api_errors = 0

    def load_addresses(self):
        d = json.load(open(self.a.addresses))
        # Steer only the balancer's members. Paths outside it (the Cloudflare addresses since
        # 2026-12-17) are probed only: counting them would let --min-keep be met by paths no
        # user traffic can take.
        try:
            c = json.load(open(self.a.config))
            sel = next(b["selector"] for b in c["routing"]["balancers"] if b["tag"] == self.a.balancer)
            d = {t: v for t, v in d.items() if any(t.startswith(x) for x in sel)}
        except (OSError, ValueError, KeyError, StopIteration):
            pass
        self.addrs = {(v["ip"], int(v.get("dport", 443))): t for t, v in d.items()}   # (ip, port) -> tag
        ports = sorted({p for _, p in self.addrs}) or [443]
        self.ss_filter = "( " + " or ".join(f"dport = :{p}" for p in ports) + " )"
        self.tags = sorted(d)
        self.hops = {t for t, v in d.items() if v.get("hop")}

    def reset_state(self):
        self.bad_run = {t: 0 for t in self.tags}
        self.excluded = {}                  # tag -> (time taken out, hold-time fallback)
        self.hold = {t: self.a.hold for t in self.tags}
        self.back_at = {}                   # tag -> time it came back
        self.exclusions = getattr(self, "exclusions", {t: 0 for t in self.tags})

    # ---------------------------------------------------------------- sampling
    def container_pid(self):
        r = run(["docker", "inspect", "-f", "{{.State.Pid}}", self.a.container])
        pid = r.stdout.strip()
        return pid if pid.isdigit() and pid != "0" else None

    def sample(self):
        pid = self.container_pid()
        if pid is None:
            return None
        if pid != self.pid:
            if self.pid is not None:        # Xray restarted: every outbound is back
                self.reset_state()
            self.pid = pid
        r = run(["nsenter", "-t", pid, "-n", "ss", "-Htin", "state", "established", self.ss_filter])
        if r.returncode != 0:
            return None
        socks, cur = [], None
        for line in r.stdout.splitlines():
            if not line.startswith(("\t", " ")):
                f = line.split()
                peer, port = f[-1].rsplit(":", 1)
                tag = self.addrs.get((peer.strip("[]").removeprefix("::ffff:"), int(port)))
                cur = [tag, hashlib.sha256(" ".join(f[-2:]).encode()).hexdigest()[:16], ""] if tag else None
                if cur:
                    socks.append(cur)
            elif cur:
                cur[2] += " " + line.strip()
        now = {t: {"conns": 0, "active": 0, "waiting": 0, "rtts": []} for t in self.tags}
        seen = {}
        for tag, key, info in socks:
            s = now[tag]
            s["conns"] += 1
            snd, rcv = field(info, "lastsnd"), field(info, "lastrcv")
            got = field(info, "bytes_received") or 0
            self.recv[tag] += max(got - self.prev.get(key, got), 0)
            seen[key] = got
            if snd is None or rcv is None:
                continue
            if min(snd, rcv) < 10000:
                s["active"] += 1
                rtt = field(info, "rtt")
                if rtt is not None:
                    s["rtts"].append(rtt)
            if rcv - snd >= 1000 and 3000 <= snd <= 120000:
                s["waiting"] += 1
        self.prev = seen
        return now

    def read_probe(self):
        """Pick up a new run of the probe's per-address check from its textfile."""
        try:
            text = open(self.a.probe_file).read()
        except OSError:
            return
        vals, ts = {}, 0
        for line in text.splitlines():
            if line.startswith("probe_last_run_timestamp_seconds "):
                ts = int(float(line.split()[1]))
            for name in ("cloudflare_tunnel_page_ok", "cloudflare_tunnel_page_seconds"):
                if line.startswith(name + '{addr="'):
                    tag = line[len(name) + 7:].split('"', 1)[0]
                    vals.setdefault(tag, {})[name] = float(line.rsplit(None, 1)[1])
        if ts <= self.probe_ts:
            return
        self.probe_ts = ts
        for tag in self.tags:
            v = vals.get(tag, {})
            if len(v) == 2:
                self.probe[tag].append((ts, v["cloudflare_tunnel_page_ok"], v["cloudflare_tunnel_page_seconds"]))

    def probe_runs(self, tag, n, t0):
        """The last n probe checks of this address, or None if there aren't n fresh ones."""
        p = self.probe[tag]
        if len(p) < n or t0 - p[-1][0] > 180:
            return None
        return list(p)[-n:]

    def extra(self, tag):
        return self.a.hop_page_extra if tag in self.hops else 0.0

    def probe_bad(self, run, tag):
        return run[1] < 3 or run[2] > self.a.page_bad + self.extra(tag)

    def probe_good(self, run, tag):
        return run[1] >= 3 and run[2] <= self.a.page_good + self.extra(tag)

    # ---------------------------------------------------------------- decisions
    def evaluate(self, now):
        t0 = time.time()
        self.read_probe()
        for tag, s in now.items():
            if self.a.act and tag in self.excluded:
                self.win[tag].clear()       # not carrying new traffic: nothing to judge
                continue
            rtt = statistics.median(s["rtts"]) if s["rtts"] else None
            self.win[tag].append((s["waiting"] > 0, rtt))
            self.samples[tag] += 1
            self.wait_samples[tag] += s["waiting"] > 0
        stats = {}
        for tag in self.tags:
            w = self.win[tag]
            rtts = [r for _, r in w if r is not None]
            stats[tag] = {
                "share": sum(x for x, _ in w) / len(w) if w else 0.0,
                "rtt": statistics.median(rtts) if len(rtts) >= 3 else None,
                "full": len(w) == w.maxlen,
            }
        bad = {}
        for tag, st in stats.items():
            b_wait = st["full"] and st["share"] >= self.a.wait_share
            if tag in self.hops:
                ref = None
                b_rtt = st["rtt"] is not None and st["rtt"] > self.a.hop_rtt_floor
            else:
                others = [o["rtt"] for t, o in stats.items() if t != tag and o["rtt"] is not None
                          and t not in self.excluded and t not in self.hops]
                ref = statistics.median(others) if others else None
                b_rtt = (st["rtt"] is not None and ref is not None and st["rtt"] > self.a.rtt_floor
                         and st["rtt"] > self.a.rtt_ratio * ref)
            st["ref"] = ref
            bad[tag] = [b_wait, b_rtt, False]
            self.bad_run[tag] = self.bad_run[tag] + 1 if (b_wait or b_rtt) else 0
        # The probe's check: bad several runs in a row. If it is bad on all but one address at
        # once, the trouble is elsewhere (exit, probe) and says nothing about addresses.
        pbad = {}
        for tag in self.tags:
            runs = self.probe_runs(tag, self.a.probe_bad_runs, t0)
            pbad[tag] = bool(runs) and all(self.probe_bad(r, tag) for r in runs)
        fine = [t for t in self.tags if not pbad[t]]
        if len(fine) <= 1 and not any(t in self.hops for t in fine):
            pbad = {t: False for t in self.tags}
        for tag in self.tags:
            bad[tag][2] = pbad[tag]
            st = stats[tag]
            st["probe"] = self.probe[tag][-1][2] if self.probe[tag] else None

        # Re-admit: once out for min_out minutes and the probe check has been fine for a few
        # runs; without fresh probe results, after the hold time.
        for tag, (since, until) in list(self.excluded.items()):
            runs = self.probe_runs(tag, self.a.probe_good_runs, t0)
            if runs is not None:
                ready = t0 - since >= self.a.min_out * 60 and all(self.probe_good(r, tag) for r in runs)
            else:
                ready = t0 >= until
            if ready and self.apply("add", tag):
                self.readmitted(tag, t0)
        # Exclude, worst first, keeping at least min_keep.
        cands = [t for t in self.tags if t not in self.excluded
                 and (self.bad_run[t] >= self.a.confirm or pbad[t])]
        cands.sort(key=lambda t: (-pbad[t], -stats[t]["share"], -(stats[t]["rtt"] or 0)))
        for tag in cands:
            if len(self.tags) - len(self.excluded) <= self.a.min_keep:
                # At the minimum. If the probe confirms this address is bad and an excluded one
                # checks fine now, swap them. On 2026-12-09 an address with 1.5-2.5 s probe checks
                # stayed in for 4 minutes while one that checked fine was out on the RTT signal.
                swap = self.swap_candidate(t0) if pbad[tag] else None
                if swap is None or not self.apply("add", swap):
                    break
                print(f"{'swapping in' if self.a.act else 'would swap in'} {swap} for {tag}", flush=True)
                self.readmitted(swap, t0)
            back = self.back_at.get(tag)
            if back and t0 - back < 1800:
                self.hold[tag] = min(self.hold[tag] * 2, self.a.hold_max)
            elif back and t0 - back > 7200:
                self.hold[tag] = self.a.hold
            if self.apply("remove", tag):
                self.excluded[tag] = (t0, t0 + self.hold[tag] * 60)
                self.exclusions[tag] += 1
                why = "+".join(n for n, b in zip(("waiting", "rtt", "probe"), bad[tag]) if b)
                print(f"{'excluding' if self.a.act else 'would exclude'} {tag} ({why}); back once "
                      f"the probe check is fine (fallback: {self.hold[tag]} min)", flush=True)
        return stats, bad

    def readmitted(self, tag, t0):
        del self.excluded[tag]
        self.back_at[tag] = t0
        self.bad_run[tag] = 0
        self.win[tag].clear()

    def swap_candidate(self, t0):
        """An excluded address whose last --probe-good-runs probe checks were all fine, fastest
        first; None if there is none. --min-out does not apply: the swap is for a worse one."""
        best = None
        for tag in self.excluded:
            runs = self.probe_runs(tag, self.a.probe_good_runs, t0)
            if runs and all(self.probe_good(r, tag) for r in runs):
                if best is None or runs[-1][2] < best[1]:
                    best = (tag, runs[-1][2])
        return best and best[0]

    def apply(self, action, tag):
        if not self.a.act:
            if action == "add":
                print(f"would re-admit {tag}", flush=True)
            return True
        if action == "remove":
            r = run(["docker", "exec", self.a.container, "xray", "api", "rmo", API, tag])
        else:
            ob = self.outbound(tag)
            if ob is None:
                self.api_errors += 1
                return False
            r = run(["docker", "exec", "-i", self.a.container, "sh", "-c",
                     f"umask 077; f=$(mktemp); cat > $f; xray api ado {API} $f; s=$?; rm -f $f; exit $s"],
                    input_=json.dumps({"outbounds": [ob]}))
        if r.returncode != 0:
            self.api_errors += 1
            print(f"api {action} {tag} failed (exit {r.returncode})", file=sys.stderr, flush=True)
            return False
        print(f"{'removed' if action == 'remove' else 're-added'} {tag}", flush=True)
        return True

    def outbound(self, tag):
        try:
            c = json.load(open(self.a.config))
        except Exception:
            return None
        return next((o for o in c["outbounds"] if o.get("tag") == tag), None)

    def reconcile(self):
        """With --act at start: put back any outbound a previous run left removed."""
        r = run(["docker", "exec", self.a.container, "xray", "api", "lso", API])
        if r.returncode != 0:
            sys.exit("cannot reach the Xray API (is the api block in config.json?)")
        for tag in self.tags:
            if f'"{tag}"' not in r.stdout:
                self.apply("add", tag)

    # ---------------------------------------------------------------- output
    def write(self, now, stats, bad):
        lines, seen = [], set()

        def add(metric, value, help_, type_="gauge", **labels):
            if metric not in seen:
                seen.add(metric)
                lines.append(f"# HELP {metric} {help_}")
                lines.append(f"# TYPE {metric} {type_}")
            lab = ",".join(f'{k}="{v}"' for k, v in labels.items())
            lines.append(f"{metric}{{{lab}}} {value}" if lab else f"{metric} {value}")

        add("steer_mode", 1 if self.a.act else 0, "1 = steering the balancer, 0 = shadow (report only)")
        add("steer_last_run_timestamp_seconds", int(time.time()), "Last steer sample")
        add("steer_api_errors_total", self.api_errors, "Failed Xray API calls", "counter")
        for tag in self.tags:
            s, st = now[tag], stats[tag]
            add("steer_conns", s["conns"], "Relay connections to this Cloudflare address", addr=tag)
            add("steer_active_conns", s["active"], "Of those, active in the last 10 s", addr=tag)
            add("steer_waiting_conns", s["waiting"],
                "Connections where the relay sent data and nothing came back for 3+ s", addr=tag)
            add("steer_waiting_share", round(st["share"], 3),
                "Share of the last 60 s of samples with a waiting connection", addr=tag)
            if st["rtt"] is not None:
                add("steer_rtt_ms", round(st["rtt"], 1), "Median RTT of active connections, last 60 s", addr=tag)
            add("steer_samples_total", self.samples[tag], "Samples taken", "counter", addr=tag)
            add("steer_waiting_samples_total", self.wait_samples[tag],
                "Samples with at least one waiting connection", "counter", addr=tag)
            add("steer_received_bytes_total", int(self.recv[tag]), "Bytes received from this address",
                "counter", addr=tag)
            add("steer_bad", int(bad[tag][0]), "Address judged bad right now", addr=tag, signal="waiting")
            add("steer_bad", int(bad[tag][1]), "Address judged bad right now", addr=tag, signal="rtt")
            add("steer_bad", int(bad[tag][2]), "Address judged bad right now", addr=tag, signal="probe")
            add("steer_excluded", int(tag in self.excluded),
                "Taken out of the balancer (in shadow mode: would be)", addr=tag)
            add("steer_exclusions_total", self.exclusions[tag], "Times taken out", "counter", addr=tag)
        d = os.path.dirname(self.a.out)
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-")
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(lines) + "\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, self.a.out)

    def dump(self, now, stats, bad):
        print(time.strftime("%H:%M:%S"), " | ".join(
            f"{t}: conns {now[t]['conns']} active {now[t]['active']} waiting {now[t]['waiting']} "
            f"share {stats[t]['share']:.2f} rtt {stats[t]['rtt'] if stats[t]['rtt'] is None else round(stats[t]['rtt'])} "
            f"probe {stats[t]['probe']}"
            f"{' BAD' if any(bad[t]) else ''}{' OUT' if t in self.excluded else ''}"
            for t in self.tags), flush=True)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--addresses", default="/etc/monitoring/probe-addresses.json")
    p.add_argument("--config", default="/root/messenger-proxies/vless-relay/config.json")
    p.add_argument("--container", default="vless-relay")
    p.add_argument("--balancer", default="rest", help="steer only this balancer's members")
    p.add_argument("--out", default="/var/lib/node_exporter/textfile/steer.prom")
    p.add_argument("--act", action="store_true", help="really change the balancer (default: shadow)")
    p.add_argument("--window", type=int, default=60, help="seconds of samples judged")
    p.add_argument("--wait-share", type=float, default=0.75)
    p.add_argument("--rtt-floor", type=float, default=150)
    p.add_argument("--rtt-ratio", type=float, default=2.0)
    p.add_argument("--confirm", type=int, default=3, help="bad evaluations in a row before excluding")
    # 1 since the balancer holds only the hops: with two hops, one that stalls goes out and the
    # other carries everyone (with 2, nothing could ever be taken out of a two-hop balancer).
    p.add_argument("--min-keep", type=int, default=1)
    p.add_argument("--hold", type=int, default=10,
                   help="minutes out before trying again, when there are no fresh probe results")
    p.add_argument("--hold-max", type=int, default=60)
    p.add_argument("--probe-file", default="/var/lib/node_exporter/textfile/probe.prom")
    p.add_argument("--page-bad", type=float, default=1.0, help="probe check slower than this (s) is bad")
    p.add_argument("--page-good", type=float, default=0.5, help="probe check at most this (s) is fine")
    p.add_argument("--hop-rtt-floor", type=float, default=400, help="a hop is bad on RTT above this (ms)")
    p.add_argument("--hop-page-extra", type=float, default=0.4,
                   help="added to --page-bad/--page-good for hops (longer path)")
    p.add_argument("--probe-bad-runs", type=int, default=2, help="bad probe checks in a row to exclude")
    p.add_argument("--probe-good-runs", type=int, default=3, help="fine probe checks in a row to re-admit")
    p.add_argument("--min-out", type=int, default=5, help="minutes an excluded address stays out at least")
    p.add_argument("--dump", action="store_true", help="print each sample (tags only)")
    p.add_argument("--count", type=int, default=0, help="stop after N samples (testing)")
    p.add_argument("--restore", action="store_true",
                   help="put back every steered outbound and exit (the service's ExecStopPost)")
    a = p.parse_args()

    s = Steer(a)
    if a.restore:
        a.act = True
        s.reconcile()
        return
    if a.act:
        s.reconcile()
    print(f"steer: {'acting' if a.act else 'shadow mode'} on {', '.join(s.tags)}", flush=True)
    n = 0
    while True:
        t = time.monotonic()
        now = s.sample()
        if now is not None:
            stats, bad = s.evaluate(now)
            s.write(now, stats, bad)
            if a.dump:
                s.dump(now, stats, bad)
        n += 1
        if a.count and n >= a.count:
            break
        time.sleep(max(INTERVAL - (time.monotonic() - t), 0.5))


if __name__ == "__main__":
    main()
