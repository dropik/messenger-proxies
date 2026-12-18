#!/usr/bin/env python3
"""Timing parity (Docker): what a prober can time on the exit's 5432, pg-front against the
PostgreSQL behind it (as in test_parity.py), on 127.0.0.1.

    python3 -m unittest -v test_timing          (or ./run.sh; about two minutes)

1. Stalled connections. PostgreSQL closes a connection that has not sent a complete
   StartupMessage 60 s (authentication_timeout) after it connected, whatever it sent meanwhile,
   and one that stalls during the password exchange 60 s after the StartupMessage. A server
   with its own timers (60 s per read, say) shows itself to a prober that waits a while before
   each step. Twelve cases run at once against both; what comes back, how the connection ends
   and when (to a second) must match.
2. Answer latency. The median time from the SSLRequest to 'S', from the ClientHello to the
   server's first flight, from the StartupMessage to the password request, and from a wrong
   password to the error, over 25 tries each; pg-front may differ from PostgreSQL by a few
   milliseconds (it adds a hop to PostgreSQL, PostgreSQL starts a process per connection).
3. Leaving unused. pg-tls retires a pooled connection it did not use as libpq leaves: Terminate,
   close_notify. PostgreSQL answers with its close_notify and exits with the client's unread:
   nearly always a reset. pg-tls's pool against each, retiring every 2-3 s for half a minute;
   the share of resets must match.

The timing a passive observer sees while the tunnel is used is in test_e2e.py (test_9).
"""
import os
import socket
import ssl
import statistics
import struct
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness as h                                  # noqa: E402

DB, FRONT, REC_DB, REC_FRONT, TLS_DB, TLS_FRONT = range(h.BASE + 20, h.BASE + 26)
HELLO_PART = bytes.fromhex("1603010040") + bytes(10)          # a ClientHello's start, then nothing


def setUpModule():
    if not h.docker_available():
        raise unittest.SkipTest("docker is not available")


def ssl_tls(p, after=b""):
    p.s.sendall(h.SSL_REQUEST)
    p.recv()
    p.tls(["postgresql"], after)


def later(seconds, step):
    def run(p):
        time.sleep(seconds)
        step(p)
    return run


STALLS = {
    "connect, send nothing": lambda p: None,
    "connect, 20 s, SSLRequest, nothing": later(20, lambda p: (p.s.sendall(h.SSL_REQUEST), p.recv())),
    "SSLRequest, part of a ClientHello": lambda p: (p.s.sendall(h.SSL_REQUEST), p.recv(), p.s.sendall(HELLO_PART)),
    "connect, 20 s, part of a ClientHello (direct TLS)": later(20, lambda p: p.s.sendall(HELLO_PART)),
    "TLS, then nothing": lambda p: ssl_tls(p),
    "connect, 20 s, TLS, then nothing": later(20, ssl_tls),
    "TLS, half a StartupMessage": lambda p: ssl_tls(p, h.STARTUP[:10]),
    "TLS, StartupMessage, no password": lambda p: ssl_tls(p, h.STARTUP),
    "connect, 20 s, TLS, StartupMessage, no password": later(20, lambda p: ssl_tls(p, h.STARTUP)),
    "plain, half a StartupMessage": lambda p: p.s.sendall(h.STARTUP[:10]),
    "connect, 20 s, plain, half a StartupMessage": later(20, lambda p: p.s.sendall(h.STARTUP[:10])),
    "GSSENCRequest, then nothing": lambda p: (p.s.sendall(struct.pack("!II", 8, 80877104)), p.recv()),
}


def stall(port, steps, out, key):
    p = h.Probe(port)
    try:
        steps(p)
    except (OSError, ssl.SSLError) as e:
        p.note = p.note or f"client error {e.__class__.__name__}"
    p.drain(wait=110)
    p.s.close()
    out[key] = (f"{' '.join(h.records(p.got)) or '(nothing)'} | {p.end} | {p.note}", p.end_time)


# --------------------------------------------------------------------------- latency

def tls_client():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    ctx.set_alpn_protocols(["postgresql"])
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    return ctx.wrap_bio(inc, out), inc, out


def timed_login(port):
    """Seconds: SSLRequest -> 'S', ClientHello -> server flight, StartupMessage -> password
    request, wrong password -> error."""
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        time.sleep(0.05)                                   # as a client that just connected
        t = time.perf_counter()
        s.sendall(h.SSL_REQUEST)
        assert s.recv(1) == b"S"
        t_s = time.perf_counter() - t
        o, inc, out = tls_client()
        try:
            o.do_handshake()
        except ssl.SSLWantReadError:
            pass
        t = time.perf_counter()
        s.sendall(out.read())
        first = s.recv(65536)
        t_hello = time.perf_counter() - t
        inc.write(first)
        while True:
            try:
                o.do_handshake()
                break
            except ssl.SSLWantReadError:
                d = out.read()
                if d:
                    s.sendall(d)
                inc.write(s.recv(65536))
        s.sendall(out.read())

        def exchange(msg):
            o.write(msg)
            t0 = time.perf_counter()
            s.sendall(out.read())
            buf = b""
            while len(buf) < 5 or len(buf) < 1 + struct.unpack("!I", buf[1:5])[0]:
                try:
                    buf += o.read(65536)
                except ssl.SSLWantReadError:
                    inc.write(s.recv(65536))
            return time.perf_counter() - t0, buf

        t_auth, _ = exchange(h.STARTUP)
        first_msg = b"n,,n=,r=" + b"A" * 24
        _, sf = exchange(b"p" + struct.pack("!I", 4 + len(b"SCRAM-SHA-256\0") + 4 + len(first_msg)) +
                         b"SCRAM-SHA-256\0" + struct.pack("!I", len(first_msg)) + first_msg)
        nonce = dict(x.split(b"=", 1) for x in sf[9:].split(b","))[b"r"]
        final = b"c=biws,r=" + nonce + b",p=" + b"A" * 43 + b"="
        t_err, err = exchange(b"p" + struct.pack("!I", 4 + len(final)) + final)
        assert err[:1] == b"E", err[:20]
        return t_s, t_hello, t_auth, t_err
    finally:
        s.close()


class TimingTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        h.remove_all()
        cls.w = h.Workdir()
        try:
            cls.w.cert("server", "pg-01")
            # more connections than on the exit: the stalls run at once (their limits are the same)
            h.start_postgres(cls.w, DB, max_connections=60)
            h.start_pg_front(cls.w, FRONT, DB, h.BASE + 29)
        except Exception:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        h.remove_all()
        cls.w.cleanup()

    def test_stalled_connections(self):
        out, threads = {}, []
        for name, steps in STALLS.items():
            for port in (DB, FRONT):
                threads.append(threading.Thread(target=stall, args=(port, steps, out, (name, port))))
        for t in threads:
            t.start()
        for t in threads:
            t.join(150)
        for name in STALLS:
            with self.subTest(name):
                (real, t_real), (ours, t_ours) = out[(name, DB)], out[(name, FRONT)]
                msg = f"{name}\n  PostgreSQL: {real} after {t_real} s\n  pg-front  : {ours} after {t_ours} s"
                self.assertEqual(ours, real, msg)
                if t_real is not None or t_ours is not None:
                    self.assertIsNotNone(t_real, msg)
                    self.assertIsNotNone(t_ours, msg)
                    self.assertLess(abs(t_ours - t_real), 1.5, msg)

    def test_leaving_unused(self):
        recs = {DB: h.Recorder(REC_DB, DB), FRONT: h.Recorder(REC_FRONT, FRONT)}
        try:
            for name, listen, rec in (("tls-db", TLS_DB, REC_DB), ("tls-front", TLS_FRONT, REC_FRONT)):
                h.start_pg_tls(self.w, name, listen, f"127.0.0.1:{rec}", local=False,
                               extra=["--pool", "2", "--max-opens", "20", "--open-window", "2", "--pool-idle", "2-3"])
            time.sleep(30)
        finally:
            h.docker("rm", "-f", h.PREFIX + "tls-db", h.PREFIX + "tls-front", check=False)
            for r in recs.values():
                r.close()
        share, ends = {}, {}
        for port, rec in recs.items():
            left = [c for c in rec.conns if c.closed.get("c", (0, ""))[1] == "fin"]
            ends[port] = [c.closed.get("s", (0, "open"))[1] for c in left]
            self.assertGreaterEqual(len(left), 10, f"only {len(left)} retirements")
            for c in left:
                self.assertEqual([r[3] for r in c.records if r[1] == "s"][-1], 2 + 17, "no close_notify")
            share[port] = ends[port].count("rst") / len(left)
        print(f"\n    resets: PostgreSQL {share[DB]:.0%} of {len(ends[DB])}, pg-front {share[FRONT]:.0%} of {len(ends[FRONT])}", end="")
        self.assertLess(abs(share[FRONT] - share[DB]), 0.25, f"PostgreSQL {ends[DB]}\npg-front {ends[FRONT]}")

    def test_answer_latency(self):
        times = {DB: [], FRONT: []}
        for _ in range(25):
            for port in (DB, FRONT):                       # interleaved: the same load for both
                times[port].append(timed_login(port))
        names = ["SSLRequest -> S", "ClientHello -> server flight", "StartupMessage -> password request",
                 "wrong password -> error"]
        limits = [0.005, 0.005, 0.005, 0.005]
        for i, name in enumerate(names):
            with self.subTest(name):
                real = statistics.median(t[i] for t in times[DB])
                ours = statistics.median(t[i] for t in times[FRONT])
                print(f"\n    {name}: PostgreSQL {real * 1000:.2f} ms, pg-front {ours * 1000:.2f} ms", end="")
                self.assertLess(abs(ours - real), limits[i],
                                f"{name}: median PostgreSQL {real * 1000:.2f} ms, pg-front {ours * 1000:.2f} ms")


if __name__ == "__main__":
    unittest.main(verbosity=2)
