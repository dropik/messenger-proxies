#!/usr/bin/env python3
"""Steer the relay's Cloudflare balancer by what the users' own traffic shows.

Every 5 s it reads the kernel's TCP stats for the relay's connections to each Cloudflare
address (the exit-cdn* outbounds' addresses, from probe-addresses.json). It sends no probes:
the signals come from the connections users are already using.

  waiting  connections where the relay sent data at least 1 s after it last received any,
           and nothing has come back for 3+ s since. On a healthy HTTP/2 connection something
           comes back within a round trip (a response, a WINDOW_UPDATE, a PING ack). A stall
           of the kind seen on bad evenings (tunnel stops dead after a few MB) looks like this.
  rtt      median smoothed round trip of connections active in the last 10 s. High latency
           on one address, as on the evening of 2026-12-04, shows up here.

An address is bad when, over the last 60 s, at least --wait-share of the samples had a waiting
connection, or its RTT is above --rtt-floor and --rtt-ratio times the median of the other
addresses. Bad for --confirm evaluations in a row -> excluded.

Shadow mode (the default) only reports what it would do. With --act it removes the excluded
address's outbound from the running Xray through its API: new connections avoid it, open ones
carry on. It adds the outbound back after a hold time (--hold minutes, doubled each time the
address turns bad again within 30 minutes of coming back, up to --hold-max). It never leaves
fewer than --min-keep outbounds in the balancer. When Xray restarts, every outbound is back
from config.json, so the state resets.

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
        self.addrs = {}                     # ip -> tag
        self.tags = []
        self.load_addresses()
        n = a.window // INTERVAL
        self.win = {t: deque(maxlen=n) for t in self.tags}   # (waiting>0, rtt or None)
        self.prev = {}                      # socket hash -> bytes_received
        self.recv = {t: 0 for t in self.tags}
        self.samples = {t: 0 for t in self.tags}
        self.wait_samples = {t: 0 for t in self.tags}
        self.reset_state()
        self.api_errors = 0

    def load_addresses(self):
        d = json.load(open(self.a.addresses))
        self.addrs = {v["ip"]: t for t, v in d.items()}
        self.tags = sorted(d)

    def reset_state(self):
        self.bad_run = {t: 0 for t in self.tags}
        self.excluded = {}                  # tag -> readmit time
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
        r = run(["nsenter", "-t", pid, "-n", "ss", "-Htin", "state", "established",
                 "( dport = :443 )"])
        if r.returncode != 0:
            return None
        socks, cur = [], None
        for line in r.stdout.splitlines():
            if not line.startswith(("\t", " ")):
                f = line.split()
                peer = f[-1].rsplit(":", 1)[0].strip("[]").removeprefix("::ffff:")
                tag = self.addrs.get(peer)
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

    # ---------------------------------------------------------------- decisions
    def evaluate(self, now):
        t0 = time.time()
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
            others = [o["rtt"] for t, o in stats.items() if t != tag and o["rtt"] is not None
                      and t not in self.excluded]
            ref = statistics.median(others) if others else None
            b_wait = st["full"] and st["share"] >= self.a.wait_share
            b_rtt = (st["rtt"] is not None and ref is not None and st["rtt"] > self.a.rtt_floor
                     and st["rtt"] > self.a.rtt_ratio * ref)
            st["ref"] = ref
            bad[tag] = (b_wait, b_rtt)
            self.bad_run[tag] = self.bad_run[tag] + 1 if (b_wait or b_rtt) else 0

        # Re-admit after the hold time.
        for tag, until in list(self.excluded.items()):
            if t0 >= until:
                if self.apply("add", tag):
                    del self.excluded[tag]
                    self.back_at[tag] = t0
                    self.bad_run[tag] = 0
                    self.win[tag].clear()
        # Exclude, worst first, keeping at least min_keep.
        cands = [t for t in self.tags if t not in self.excluded and self.bad_run[t] >= self.a.confirm]
        cands.sort(key=lambda t: (-stats[t]["share"], -(stats[t]["rtt"] or 0)))
        for tag in cands:
            if len(self.tags) - len(self.excluded) <= self.a.min_keep:
                break
            back = self.back_at.get(tag)
            if back and t0 - back < 1800:
                self.hold[tag] = min(self.hold[tag] * 2, self.a.hold_max)
            elif back and t0 - back > 7200:
                self.hold[tag] = self.a.hold
            if self.apply("remove", tag):
                self.excluded[tag] = t0 + self.hold[tag] * 60
                self.exclusions[tag] += 1
                why = "+".join(n for n, b in zip(("waiting", "rtt"), bad[tag]) if b)
                print(f"{'excluding' if self.a.act else 'would exclude'} {tag} ({why}) for "
                      f"{self.hold[tag]} min", flush=True)
        return stats, bad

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
        """With --act at start: put back any exit-cdn* outbound a previous run left removed."""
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
            f"share {stats[t]['share']:.2f} rtt {stats[t]['rtt'] if stats[t]['rtt'] is None else round(stats[t]['rtt'])}"
            f"{' BAD' if any(bad[t]) else ''}{' OUT' if t in self.excluded else ''}"
            for t in self.tags), flush=True)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--addresses", default="/etc/monitoring/probe-addresses.json")
    p.add_argument("--config", default="/root/messenger-proxies/vless-relay/config.json")
    p.add_argument("--container", default="vless-relay")
    p.add_argument("--out", default="/var/lib/node_exporter/textfile/steer.prom")
    p.add_argument("--act", action="store_true", help="really change the balancer (default: shadow)")
    p.add_argument("--window", type=int, default=60, help="seconds of samples judged")
    p.add_argument("--wait-share", type=float, default=0.75)
    p.add_argument("--rtt-floor", type=float, default=150)
    p.add_argument("--rtt-ratio", type=float, default=2.0)
    p.add_argument("--confirm", type=int, default=3, help="bad evaluations in a row before excluding")
    p.add_argument("--min-keep", type=int, default=2)
    p.add_argument("--hold", type=int, default=10, help="minutes out before trying again")
    p.add_argument("--hold-max", type=int, default=60)
    p.add_argument("--dump", action="store_true", help="print each sample (tags only)")
    p.add_argument("--count", type=int, default=0, help="stop after N samples (testing)")
    p.add_argument("--restore", action="store_true",
                   help="put back every exit-cdn* outbound and exit (the service's ExecStopPost)")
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
