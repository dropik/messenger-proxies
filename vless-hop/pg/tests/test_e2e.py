#!/usr/bin/env python3
"""End-to-end test (Docker) of the whole disguised leg on loopback, nothing leaves the machine:

  HTTP client -> Xray client (exit-db-1's settings) -> pg-tls (the relay's flags)
     -> recorder (notes every TLS record) -> pg-front -> PostgreSQL (login) / Xray server
     -> a local HTTP server

    python3 -m unittest -v test_e2e             (or ./run.sh)

Xray's settings come from vless-relay/config.json.example (outbound exit-db-1) and
vless-exit/config.json.example (inbound cdn-in), pg-tls's flags from vless-relay/docker-compose.yml
(shorter schedule linger and pool timings where a test needs them), the images from the compose
files. What it pins:
- data goes through intact both ways, also several requests at once;
- the opening of a pooled connection is psql's login, record for record (sizes differ only in the
  StartupMessage, by exactly psql's extra parameters, and in the server's answer to them);
- records toward the server carry at most 8196 bytes of data (libpq's size);
- a 20 MB download sends few records upstream (merged flow control, no beat while the exit sends);
- while an answer is outstanding a PING beat goes out every 120-220 ms, and the exit answers it;
- after use, then the linger, the connection is silent (no keepalives);
- the pool: two connections opened ahead, a request takes one without a new opening, the pool
  keeps one opening per window for requests, an unused connection is closed as libpq closes one
  (Terminate, close_notify, FIN) and pg-front answers as PostgreSQL does (close_notify, FIN);
- pg-tls --check: ok with the right password and pin, refuses a wrong pin, and a wrong password
  gets PostgreSQL's own refusal.
"""
import hashlib
import http.client
import http.server
import json
import os
import random
import socket
import statistics
import sys
import threading
import time
import unittest
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness as h                                  # noqa: E402

B = h.BASE + 10
DB, FRONT, XSRV, REC, PGTLS, PROXY, HTTP, REC2, PGTLS2, CATCH = range(B, B + 10)
REC3, PGTLS3, PROXY3 = B + 21, B + 22, B + 23
LINGER = 3
ONE_WAY = 0.08                  # the delay line's: a 160 ms round trip, about relay-hop-exit


def setUpModule():
    if not h.docker_available():
        raise unittest.SkipTest("docker is not available")


def blob(n):
    return random.Random(n).randbytes(n)


class Target(http.server.BaseHTTPRequestHandler):
    """GET /bytes/N: N known bytes; GET /paced/N: the same at about 8 MB/s in 16 KB writes, as from
    a real network (on loopback Go's HTTP/2 reads in large chunks and acknowledges little);
    GET /slow/S: 204 after S seconds; POST /sha: the body's sha256."""
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        kind, _, arg = self.path.strip("/").partition("/")
        if kind in ("bytes", "paced"):
            body = blob(int(arg))
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if kind == "bytes":
                self.wfile.write(body)
                return
            for i in range(0, len(body), 16384):
                self.wfile.write(body[i:i + 16384])
                self.wfile.flush()
                time.sleep(0.002)
        elif kind == "slow":
            time.sleep(float(arg))
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self.send_error(404)

    def do_POST(self):
        n = int(self.headers["Content-Length"])
        digest = hashlib.sha256()
        while n:
            d = self.rfile.read(min(n, 1 << 16))
            digest.update(d)
            n -= len(d)
        body = digest.hexdigest().encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def fetch(method, path, body=None, timeout=90, proxy=PROXY):
    c = http.client.HTTPConnection("127.0.0.1", proxy, timeout=timeout)
    try:
        c.request(method, f"http://127.0.0.1:{HTTP}{path}", body=body)
        r = c.getresponse()
        return r.status, r.read()
    finally:
        c.close()


def xray_configs(uid, path, pin, pgtls=PGTLS, proxy=PROXY):
    relay, exit_ = (h.read_json(p) for p in ("vless-relay/config.json.example", "vless-exit/config.json.example"))
    out = next(o for o in relay["outbounds"] if o["tag"] == "exit-db-1")
    out["settings"]["vnext"][0].update(address="127.0.0.1", port=pgtls)
    out["settings"]["vnext"][0]["users"][0]["id"] = uid
    st = out["streamSettings"]
    st["tlsSettings"]["pinnedPeerCertSha256"] = pin
    st["xhttpSettings"].update(path=path, host="db.example")
    client = {"log": {"loglevel": "warning"},
              "inbounds": [{"listen": "127.0.0.1", "port": proxy, "protocol": "http"}],
              "outbounds": [out]}
    inb = next(i for i in exit_["inbounds"] if i["tag"] == "cdn-in")
    inb.update(listen="127.0.0.1", port=XSRV)
    inb["settings"]["clients"] = [{"id": uid}]
    st = inb["streamSettings"]
    st.pop("sockopt", None)
    st["tlsSettings"]["certificates"] = [{"certificateFile": "/w/xray.crt", "keyFile": "/w/xray.key"}]
    st["xhttpSettings"]["path"] = path
    # Xray's freedom refuses private and loopback targets by default; the test's target is local
    server = {"log": {"loglevel": "warning"}, "inbounds": [inb], "outbounds": [
        {"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]}}]}
    return client, server


class E2ETest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        h.remove_all()
        cls.w = w = h.Workdir()
        cls.httpd = None
        cls.rec = cls.rec2 = cls.rec3 = None
        try:
            w.cert("server", "pg-01")
            local_pin = w.cert("local", "localhost")
            w.cert("xray", "exit")
            w.file("bad-password", "wrong-password\n")
            cls.tunnel_pw = h.start_postgres(w, DB)
            uid, path = str(uuid.uuid4()), "/" + uuid.uuid4().hex[:12]
            cls.xray_ids = (uid, path, local_pin)
            client, server = xray_configs(uid, path, local_pin)
            w.file("client.json", json.dumps(client))
            w.file("server.json", json.dumps(server))
            h.run_container("xray-server", h.IMAGES["xray"], volumes=[
                f"{w.path}/server.json:/etc/xray/config.json:ro", f"{w.path}:/w:ro"])
            h.wait_log("xray-server", "started")
            h.start_pg_front(w, FRONT, DB, XSRV)
            cls.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", HTTP), Target)
            threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
            cls.rec = h.Recorder(REC, FRONT)
            h.start_pg_tls(w, "tls", PGTLS, f"127.0.0.1:{REC}", extra=["--schedule-linger", str(LINGER)])
            h.run_container("xray-client", h.IMAGES["xray"], volumes=[f"{w.path}/client.json:/etc/xray/config.json:ro"])
            h.wait_log("xray-client", "started")
            time.sleep(3)                                  # the pool's two logins
        except Exception:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        if os.environ.get("PGTEST_KEEP_LOGS"):
            for n in ("tls", "front", "xray-client", "xray-server", "tls2", "tls3", "xray-client3"):
                print(f"--- {n}\n{h.logs(n)[-2000:]}")
        h.remove_all()
        for x in (cls.rec, cls.rec2, cls.rec3):
            if x:
                x.close()
        if cls.httpd:
            cls.httpd.shutdown()
        cls.w.cleanup()

    # -- the opening (runs first: it needs the pool's connections untouched)

    def test_1_opening_is_psqls_login(self):
        pooled = self.rec.conns[0]
        ours = [r for r in pooled.records]
        self.assertEqual(pooled.plain, {"c": h.SSL_REQUEST, "s": b"S"})
        catcher = h.HelloCatcher(CATCH)
        try:
            h.run_once(h.IMAGES["postgres"], "psql",
                       f"hostaddr=127.0.0.1 port={CATCH} user=app dbname=app sslmode=disable connect_timeout=5",
                       "-c", "select 1")
            time.sleep(0.5)
        finally:
            catcher.close()
        psql_startup = catcher.got[0][0]
        n = len(self.rec.conns)
        h.run_once(h.IMAGES["postgres"], "psql",
                   f"hostaddr=127.0.0.1 port={REC} user=app dbname=app sslmode=require connect_timeout=5",
                   "-c", "select 1", env=[f"PGPASSWORD={self.tunnel_pw}"])
        time.sleep(1)
        theirs = self.rec.conns[n].records
        self.assertEqual(self.rec.conns[n].plain["c"], h.SSL_REQUEST)
        shape = lambda rs: [(d, t, ln) for _, d, t, ln in rs]          # noqa: E731
        a, b = shape(ours), shape(theirs[:len(ours)])
        self.assertEqual([x[:2] for x in a], [x[:2] for x in b], "record directions or types differ")
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        ours_startup = 4 + 4 + len(b"user\0app\0database\0app\0\0")
        delta = len(psql_startup) - ours_startup
        app_c = [i for i, x in enumerate(a) if x[0] == "c" and x[1] == 23]
        startup_i = app_c[1]                    # after the client's Finished
        self.assertEqual(b[startup_i][2] - a[startup_i][2], delta,
                         "StartupMessage record: differs from psql's by more than psql's extra parameters")
        last_s = max(i for i, x in enumerate(a) if x[0] == "s")
        self.assertLessEqual(set(diff), {startup_i, last_s},
                             f"records differ beyond the StartupMessage and its answer: {[(a[i], b[i]) for i in diff]}")

    # -- data

    def test_2_data_both_ways(self):
        t0 = time.monotonic()
        status, body = fetch("GET", "/paced/20000000")
        self.__class__.download = (t0, time.monotonic())
        self.assertEqual(status, 200)
        self.assertEqual(hashlib.sha256(body).hexdigest(), hashlib.sha256(blob(20000000)).hexdigest())
        status, body = fetch("GET", "/bytes/20000000")
        self.assertEqual((status, body == blob(20000000)), (200, True))
        up = os.urandom(5_000_000)
        t1 = time.monotonic()
        status, body = fetch("POST", "/sha", up)
        self.__class__.upload = (t1, time.monotonic())
        self.assertEqual((status, body.decode()), (200, hashlib.sha256(up).hexdigest()))
        results = []
        threads = [threading.Thread(target=lambda: results.append(fetch("GET", "/bytes/2000000"))) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(120)
        self.assertEqual(len(results), 8)
        self.assertTrue(all(s == 200 and b == blob(2000000) for s, b in results))

    def records_between(self, t0, t1, d=None):
        return [r for c in self.rec.conns for r in c.records if t0 <= r[0] <= t1 and (d is None or r[1] == d)]

    def test_3_records_toward_server(self):
        t0, t1 = self.upload
        sizes = [r[3] for r in self.records_between(t0, t1, "c") if r[2] == 23]
        self.assertTrue(sizes)
        # 8196 bytes of data + TLS 1.3's content type and tag (17)
        self.assertEqual(max(sizes), 8196 + 17, "records toward the server are not libpq's 8196")

    def test_4_download_sends_little_upstream(self):
        t0, t1 = self.download
        up = self.records_between(t0, t1, "c")
        down = self.records_between(t0, t1, "s")
        # measured 2026-12-18: 42 records with merging, 2125 without (Go acknowledges every 16 KB)
        self.assertLess(len(up), 150, f"{len(up)} records upstream during a 20 MB download ({len(down)} down)")

    def test_5_beat_while_waiting(self):
        t0 = time.monotonic()
        status, _ = fetch("GET", "/slow/2.5")
        self.assertEqual(status, 204)
        up = [r[0] for r in self.records_between(t0 + 0.6, t0 + 2.3, "c")]
        down = self.records_between(t0 + 0.6, t0 + 2.4, "s")
        self.assertGreaterEqual(len(up), 6, "no PING beat while the answer was outstanding")
        gaps = [b - a for a, b in zip(up, up[1:])]
        self.assertTrue(0.1 <= statistics.median(gaps) <= 0.25, f"beat every {statistics.median(gaps):.3f} s")
        self.assertLessEqual(max(gaps), 0.3)
        self.assertGreaterEqual(len(down), len(up) - 2, "the exit did not answer the beat")

    def test_6_silent_after_linger(self):
        fetch("GET", "/bytes/1000")
        time.sleep(LINGER + 0.5)
        t0 = time.monotonic()
        time.sleep(4)
        late = self.records_between(t0, time.monotonic())
        self.assertEqual(late, [], "the connection was not silent after the linger")
        self.assertTrue(any(not c.closed for c in self.rec.conns), "no connection kept open")

    # -- the pool, with short timings on a second pg-tls

    def test_7_pool(self):
        self.__class__.rec2 = rec = h.Recorder(REC2, FRONT)
        t0 = time.monotonic()
        h.start_pg_tls(self.w, "tls2", PGTLS2, f"127.0.0.1:{REC2}", local=False,
                       extra=["--pool", "2", "--max-opens", "3", "--open-window", "8", "--pool-idle", "4-5"])
        time.sleep(1.5)
        self.assertEqual(len(rec.conns), 2, "the pool did not open two ahead")
        s = socket.create_connection(("127.0.0.1", PGTLS2), timeout=5)
        s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + bytes.fromhex("000000040000000000"))
        self.assertTrue(s.recv(100), "no answer from the exit's Xray through a pooled connection")
        time.sleep(max(0.0, t0 + 6 - time.monotonic()))
        self.assertEqual(len(rec.conns), 2, "a request or the refill opened a connection within the window")
        time.sleep(max(0.0, t0 + 11 - time.monotonic()))
        s.close()
        opens = [c.t0 - t0 for c in rec.conns]
        self.assertGreater(len(opens), 2, "the pool did not refill after the window")
        for i, t in enumerate(opens):          # the pool alone: at most 2 per window, 1 left for requests
            self.assertLessEqual(sum(t <= u < t + 7.8 for u in opens), 2, f"openings at {opens}")
        retired = [c for c in rec.conns if "c" in c.closed and c.closed["c"][1] == "fin"]
        self.assertTrue(retired, "no unused connection was retired")
        c = retired[0]
        age = c.closed["c"][0] - c.t0
        self.assertTrue(3.9 <= age <= 6.5, f"retired after {age:.1f} s (pool-idle 4-5)")
        mine = [r[3] for r in c.records if r[1] == "c"]
        self.assertEqual(mine[-2:], [5 + 17, 2 + 17], "not Terminate then close_notify")
        theirs = [r[3] for r in c.records if r[1] == "s"]
        self.assertEqual(theirs[-1], 2 + 17, "pg-front did not answer with close_notify")
        # (then a reset or FIN, as PostgreSQL: test_timing.py)

    # -- pg-tls --check

    def test_8_check(self):
        def check(**kw):
            return h.run_once(h.IMAGES["pg-tls"], *h.pg_tls_args(B + 30, f"127.0.0.1:{FRONT}", local=False,
                                                                  extra=["--check"], **kw),
                              volumes=h.pg_tls_volumes(self.w))
        rc, out = check()
        self.assertEqual(rc, 0, out)
        self.assertIn("hop-1: login and pin ok", out)
        rc, out = check(pin_file="/w/local.sha256")
        self.assertEqual(rc, 1)
        self.assertIn("does not match the pin", out)
        rc, out = check(password_file="/w/bad-password")
        self.assertEqual(rc, 1)
        self.assertIn("28P01", out)                  # PostgreSQL's own: invalid password

    # -- what a passive observer times, over a delay line (after the --check test: own pg-tls)

    def test_9_answer_delay(self):
        """The published cross-layer RTT detector compares the delay from a client's request to
        the server's answer with the round trip: a database answers within it, a tunnel to
        websites only when the site does. With --instant-replies and --schedule the exit's Xray
        answers at once, so answers come at the round trip whatever the sites take. A browser's
        way: two kept-alive connections through the proxy, requests one after another, some
        answered at once, some after up to a second. Measured as an observer next to the relay
        sees it: each client burst after 30 ms of quiet both ways, the delay to the first server
        record on that connection, minus the round trip. PGTEST_DEBUG=1 prints each."""
        self.__class__.rec3 = rec = h.Recorder(REC3, FRONT, delay=ONE_WAY)
        h.start_pg_tls(self.w, "tls3", PGTLS3, f"127.0.0.1:{REC3}")
        client, _ = xray_configs(*self.xray_ids, pgtls=PGTLS3, proxy=PROXY3)
        self.w.file("client3.json", json.dumps(client))
        h.run_container("xray-client3", h.IMAGES["xray"], volumes=[f"{self.w.path}/client3.json:/etc/xray/config.json:ro"])
        h.wait_log("xray-client3", "started")
        time.sleep(4)                                       # the pool's logins, at 160 ms a round trip
        t0 = time.monotonic()
        rnd = random.Random(7)
        tabs = []
        for _ in range(2):
            c = http.client.HTTPConnection("127.0.0.1", PROXY3, timeout=30)
            c.set_tunnel("127.0.0.1", HTTP)
            tabs.append(c)
        try:
            for n, path in enumerate(["/bytes/3000", "/slow/0.3", "/bytes/50000", "/slow/1.0", "/slow/0.15",
                                      "/bytes/3000", "/slow/0.5"] * 4):
                c = tabs[n % 2]
                c.request("GET", path)
                r = c.getresponse()
                r.read()
                self.assertIn(r.status, (200, 204))
                time.sleep(rnd.uniform(0.2, 0.6))           # a user reading
        finally:
            for c in tabs:
                c.close()
        t1 = time.monotonic()
        excess = []
        for c in rec.conns:
            recs = [r for r in c.records if t0 <= r[0] <= t1]
            for i, (t, d, _, _) in enumerate(recs):
                if d != "c" or (i and t - recs[i - 1][0] < 0.03):
                    continue
                answer = next((r[0] for r in recs[i + 1:] if r[1] == "s"), None)
                if answer is not None:
                    excess.append(answer - t - 2 * ONE_WAY)
                    if os.environ.get("PGTEST_DEBUG"):
                        burst = [r[3] for r in recs[i:] if r[1] == "c" and r[0] - t < 0.03]
                        print(f"\n      {t - t0:7.3f} burst {burst} answer +{(answer - t) * 1000:.0f} ms", end="")
        self.assertGreater(len(excess), 25, "too few client bursts to measure")
        median = statistics.median(excess)
        late = sum(e > 0.05 for e in excess) / len(excess)
        early = sum(e < -0.005 for e in excess) / len(excess)
        print(f"\n    {len(excess)} answers: median {median * 1000:.1f} ms after the round trip, "
              f"{late:.0%} over 50 ms later, {early:.0%} sooner", end="")
        self.assertLess(abs(median), 0.015, f"median answer {median * 1000:.0f} ms after the round trip")
        self.assertLess(late, 0.3, f"{late:.0%} of {len(excess)} answers over 50 ms after the round trip")
        # Sooner than a round trip: the answer to a PING sent before. A user's request still goes
        # out while a beat PING is unanswered (about a third); two PINGs never (it was over half).
        self.assertLess(early, 0.5, f"{early:.0%} of {len(excess)} answers sooner than a round trip")

if __name__ == "__main__":
    unittest.main(verbosity=2)
