#!/usr/bin/env python3
"""Unit tests for pg-tls, pg-front and h2_window: no network beyond loopback, no Docker, stdlib only.

    python3 -m unittest -v test_units          (from this folder; Python 3.12+)

What they pin (see ../README.md for why each matters):
- h2_window.WindowMerger: WINDOW_UPDATEs held and summed, sent in front of the next other frame
  or once a share of the window is owed; never more granted than the receiver granted; other
  frames unchanged and in order; result independent of how the bytes are chunked.
- instant replies: a PING in front of a frame after 30 ms of quiet, at most one per 100 ms, a
  chain of at most four while the answer is outstanding; PingAckStripper removes only the ACKs
  to our own PINGs.
- pg-tls: libpq's StartupMessage (user and database only), SCRAM-SHA-256-PLUS with
  tls-server-end-point binding and an 18-byte nonce, the server's signature checked; records of
  at most 8196 bytes toward the server; the pool's pacing (openings within --max-opens per
  --open-window, one kept for Xray's requests, which never wait), idle connections retired with
  a Terminate; the traffic schedule (a PING per 120-220 ms while in use, silent after the linger,
  paused while the exit sends).
- pg-front: the ALPN list read from a ClientHello, the StartupMessage parsing that picks the
  tunnel role.
"""
import asyncio
import base64
import hashlib
import hmac
import os
import random
import ssl
import struct
import sys
import time
import types
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import h2_window                                    # noqa: E402
import pg_front                                     # noqa: E402
import pg_tls                                       # noqa: E402
from h2_window import PREFACE, PingAckStripper, WindowMerger   # noqa: E402

DATA, HEADERS, SETTINGS, PING, WINDOW_UPDATE = 0, 1, 4, 6, 8


# ---------------------------------------------------------------- HTTP/2 helpers

def frame(kind, sid, payload, flags=0):
    return len(payload).to_bytes(3, "big") + bytes([kind, flags]) + sid.to_bytes(4, "big") + payload


def wu(sid, inc):
    return frame(WINDOW_UPDATE, sid, inc.to_bytes(4, "big"))


def settings(initial_window=None, max_frame=None):
    p = b""
    if initial_window is not None:
        p += struct.pack("!HI", 4, initial_window)
    if max_frame is not None:
        p += struct.pack("!HI", 5, max_frame)
    return frame(SETTINGS, 0, p)


def parse(b, preface=False):
    """bytes -> [(type, flags, stream, payload)]; asserts whole frames."""
    if preface:
        assert b.startswith(PREFACE)
        b = b[len(PREFACE):]
    out, p = [], 0
    while p < len(b):
        n = int.from_bytes(b[p:p + 3], "big")
        out.append((b[p + 3], b[p + 4], int.from_bytes(b[p + 5:p + 9], "big"), b[p + 9:p + 9 + n]))
        p += 9 + n
    assert p == len(b), "partial frame"
    return out


def feed_chunked(m, stream, chunk):
    out, p = b"", 0
    while p < len(stream):
        k = chunk()
        out += m.feed(stream[p:p + k])
        p += k
    return out


def increments(frames):
    tot = {}
    for t, _, sid, pl in frames:
        if t == WINDOW_UPDATE:
            tot[sid] = tot.get(sid, 0) + int.from_bytes(pl, "big")
    return tot


def download_stream(mb=10):
    """What Go's HTTP/2 client (Xray's) sends while downloading: preface, SETTINGS (4 MB
    windows), the connection window raised, a request, then a WINDOW_UPDATE pair per 16 KB."""
    s = PREFACE + settings(4 << 20, 16384) + wu(0, (1 << 30) - 65535) + frame(HEADERS, 1, b"h" * 300, 4)
    for _ in range(mb * 64):
        s += wu(1, 16384) + wu(0, 16384)
    return s + frame(HEADERS, 3, b"h" * 200, 4)       # the next request


class WindowMergerTest(unittest.TestCase):

    def check(self, stream, preface=False, seed=0):
        """Chunking does not matter, other frames unchanged and in order, never grants more."""
        rnd = random.Random(seed)
        outs = [feed_chunked(WindowMerger(preface), stream, c) for c in
                (lambda: len(stream), lambda: 1, lambda: rnd.randint(1, 50), lambda: rnd.randint(1, 20000))]
        for o in outs[1:]:
            self.assertEqual(o, outs[0], "chunking changed the output")
        fin, fout = parse(stream, preface), parse(outs[0], preface)
        self.assertEqual([f for f in fin if f[0] != WINDOW_UPDATE], [f for f in fout if f[0] != WINDOW_UPDATE])
        tin, tout = increments(fin), increments(fout)
        for sid, n in tout.items():
            self.assertLessEqual(n, tin[sid], f"granted more on stream {sid}")
        return fin, fout

    def test_download_merged(self):
        s = download_stream(10)
        fin, fout = self.check(s, preface=True)
        n_in = sum(f[0] == WINDOW_UPDATE for f in fin)
        n_out = sum(f[0] == WINDOW_UPDATE for f in fout)
        self.assertEqual(n_in, 1281)
        self.assertLessEqual(n_out, n_in // 20, f"{n_out} of {n_in} WINDOW_UPDATEs went out")
        # everything owed on stream 1 is out before the next request's HEADERS
        i = next(k for k, f in enumerate(fout) if f[0] == HEADERS and f[2] == 3)
        self.assertEqual(increments(fout[:i])[1], 640 * 16384)

    def test_most_owed_bounded(self):
        """At no time is more than 512 KB owed on a stream (1/8 of Xray's 4 MB window)."""
        s = download_stream(10)
        m = WindowMerger(True)
        m.feed(s[:len(PREFACE)])
        owed = worst = 0
        for t, fl, sid, pl in parse(s, preface=True):
            if t == WINDOW_UPDATE and sid == 1:
                owed += int.from_bytes(pl, "big")
            for t2, _, sid2, pl2 in parse(m.feed(frame(t, sid, pl, fl))):
                if t2 == WINDOW_UPDATE and sid2 == 1:
                    owed -= int.from_bytes(pl2, "big")
            worst = max(worst, owed)
        self.assertLessEqual(worst, 512 << 10)
        self.assertGreater(worst, 256 << 10)          # and it does hold back (1/8 of 4 MB)

    def test_upload_small_window(self):
        """Xray's server's 1 MB windows: updates go at 1/16, so uploads keep moving."""
        s = settings(1 << 20, 16384) + wu(0, 983041) + frame(HEADERS, 1, b"h" * 50, 4)
        for _ in range(320):
            s += wu(1, 16384) + wu(0, 16384)
        fin, fout = self.check(s)
        n_in = sum(f[0] == WINDOW_UPDATE for f in fin)
        n_out = sum(f[0] == WINDOW_UPDATE for f in fout)
        # every 64 KB owed (1/16 of 1 MB) both streams' sums go out together: ~80 times 2 of 641
        self.assertLessEqual(n_out, 200)
        self.assertGreaterEqual(n_out, 150)
        self.assertEqual(n_in, 641)

    def test_data_passes_at_once(self):
        m = WindowMerger(False)
        self.assertEqual(len(m.feed(frame(DATA, 1, b"x" * 100000)[:5000])), 5000)
        self.assertEqual(len(m.feed(b"x" * 7000)), 7000)

    def test_random_streams(self):
        rnd = random.Random(1)
        for t in range(200):
            s = settings(rnd.choice([65535, 1 << 20, 4 << 20])) if rnd.random() < 0.5 else b""
            for _ in range(rnd.randint(1, 60)):
                r, sid = rnd.random(), rnd.choice([0, 1, 3, 5])
                if r < 0.6:
                    s += wu(sid, rnd.randint(1, 300000))
                elif r < 0.8:
                    s += frame(DATA, sid or 1, os.urandom(rnd.randint(0, 3000)))
                elif r < 0.9:
                    s += frame(SETTINGS, 0, b"", 1)
                else:
                    s += frame(3, sid or 1, b"\0\0\0\x08")
            self.check(s, seed=t)

    def test_counts(self):
        m = WindowMerger(True)
        m.feed(download_stream(2))
        self.assertEqual(m.held, 257)
        self.assertLessEqual(m.sent, 20)


class InstantRepliesTest(unittest.TestCase):
    TOKEN = b"\x01\x02\x03\x04\x05\x06\x07\x08"

    def pings(self, out):
        return [f for f in parse(out) if f[0] == PING]

    def test_ping_after_quiet_only(self):
        m = WindowMerger(ping=self.TOKEN)
        out = m.feed(frame(HEADERS, 1, b"h" * 10, 4))
        f = parse(out)
        self.assertEqual((f[0][0], f[0][1], f[0][2], f[0][3]), (PING, 0, 0, self.TOKEN))   # PING first
        self.assertEqual(f[1][0], HEADERS)
        m.acked()                                                              # the exit answered
        self.assertEqual(self.pings(m.feed(frame(DATA, 1, b"d" * 10))), [])   # no quiet: none
        # (time moved by hand: the clock's resolution is coarse on some systems)
        m.last_feed -= 0.04                                                    # 40 ms quiet, but
        m.last_ping -= 0.04                                                    # a PING 40 ms ago
        self.assertEqual(self.pings(m.feed(frame(DATA, 1, b"d" * 10))), [])
        m.last_feed -= 0.04
        m.last_ping -= 0.11
        self.assertEqual(len(self.pings(m.feed(frame(DATA, 1, b"d" * 10)))), 1)
        m.acked()
        m.last_feed -= 0.02                                                    # 20 ms: not quiet
        m.last_ping -= 0.2
        self.assertEqual(self.pings(m.feed(frame(DATA, 1, b"d" * 10))), [])
        self.assertEqual(m.pings, 2)

    def test_chain_limit(self):
        m = WindowMerger(ping=self.TOKEN)
        m.feed(frame(HEADERS, 1, b"h", 4))
        more = []
        for _ in range(6):
            m.acked()                                   # each answer asks for one more
            more.append(m.next_ping())
        self.assertEqual(sum(bool(x) for x in more), h2_window.PING_CHAIN)
        self.assertTrue(all(parse(x)[-1][0] == PING for x in more if x))

    def test_no_ping_inside_a_frame(self):
        m = WindowMerger(ping=self.TOKEN)
        m.feed(frame(DATA, 1, b"x" * 1000)[:100])      # in the middle of a DATA frame
        self.assertEqual(m.next_ping(), b"")
        self.assertEqual(m.scheduled_ping(), b"")
        m.feed(b"x" * 909)
        m.acked()                                       # (the PING in front of the frame)
        self.assertNotEqual(m.scheduled_ping(), b"")

    def test_no_ping_before_first_frame(self):
        m = WindowMerger(preface=True, ping=self.TOKEN)
        m.feed(PREFACE)
        self.assertEqual(m.scheduled_ping(), b"")

    def test_owed_updates_go_with_the_ping(self):
        m = WindowMerger(ping=self.TOKEN)
        m.feed(frame(HEADERS, 1, b"h", 4))
        self.assertEqual(m.feed(wu(1, 100)), b"")
        m.acked()
        f = parse(m.scheduled_ping())
        self.assertEqual([x[0] for x in f], [WINDOW_UPDATE, PING])

    def test_one_unanswered_at_most(self):
        """A PostgreSQL client waits for an answer before its next query: no PING of any kind
        while one is unanswered; one lost for PING_LOST no longer counts."""
        m = WindowMerger(ping=self.TOKEN)
        self.assertEqual(len(self.pings(m.feed(frame(HEADERS, 1, b"h", 4)))), 1)
        m.last_feed -= 1
        m.last_ping -= 1
        self.assertEqual(self.pings(m.feed(frame(DATA, 1, b"d"))), [], "a second PING in front")
        self.assertEqual(m.next_ping(), b"")
        self.assertEqual(m.scheduled_ping(), b"")
        m.acked()
        self.assertNotEqual(m.scheduled_ping(), b"")
        self.assertEqual(m.scheduled_ping(), b"")
        m.last_ping -= h2_window.PING_LOST + 0.1                   # never answered
        self.assertNotEqual(m.scheduled_ping(), b"")

    def test_stripper_reports_every_ack(self):
        got = []
        st = PingAckStripper(self.TOKEN, lambda: got.append("more"), lambda: got.append("acked"))
        st.feed(frame(PING, 0, self.TOKEN, 1) + frame(DATA, 1, b"z") + frame(PING, 0, self.TOKEN, 1))
        self.assertEqual(got, ["acked", "more", "acked"])

    def test_stripper(self):
        acks = []
        s = PingAckStripper(self.TOKEN, lambda: acks.append(1))
        ours = frame(PING, 0, self.TOKEN, 1)
        theirs = frame(PING, 0, b"\x09" * 8, 1)
        plain_ping = frame(PING, 0, self.TOKEN, 0)      # not an ACK: passes
        data = frame(DATA, 1, b"z" * 3000)
        stream = ours + data + ours + ours + theirs + plain_ping + data
        for chunk in (len(stream), 1, 7):
            acks.clear()
            st = PingAckStripper(self.TOKEN, lambda: acks.append(1))
            out = b"".join(st.feed(stream[i:i + chunk]) for i in range(0, len(stream), chunk))
            self.assertEqual(out, data + theirs + plain_ping + data)
            self.assertEqual(st.dropped, 3)
            # the first ACK and the third (nothing else since the second) ask for more PINGs;
            # the second came after DATA: the answer is arriving, no more
            self.assertEqual(len(acks), 2)
        self.assertEqual(s.dropped, 0)


# ---------------------------------------------------------------- pg-front parsing

def client_hello(alpn):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    if alpn is not None:
        ctx.set_alpn_protocols(alpn)
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    o = ctx.wrap_bio(inc, out)
    try:
        o.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


class PgFrontParsingTest(unittest.TestCase):

    def test_client_alpn(self):
        self.assertEqual(pg_front.client_alpn(client_hello(["postgresql"])), [b"postgresql"])
        self.assertEqual(pg_front.client_alpn(client_hello(["h2", "http/1.1"])), [b"h2", b"http/1.1"])
        self.assertIsNone(pg_front.client_alpn(client_hello(None)))
        self.assertIsNone(pg_front.client_alpn(b"\x16\x03\x01\x00\x05" + b"\0" * 5))
        self.assertIsNone(pg_front.client_alpn(b"GET / HTTP/1.1\r\n"))
        self.assertIsNone(pg_front.client_alpn(client_hello(["postgresql"])[:60]))   # cut short

    def test_startup(self):
        body = struct.pack("!I", 196608) + b"user\0app\0database\0app\0\0"
        msg = struct.pack("!I", len(body) + 4) + body
        self.assertEqual(pg_front.startup_user(msg), b"app")
        self.assertFalse(pg_front.startup_incomplete(msg))
        self.assertTrue(pg_front.startup_incomplete(msg[:10]))
        self.assertTrue(pg_front.startup_incomplete(msg[:3]))
        self.assertIsNone(pg_front.startup_user(struct.pack("!II", 16, 80877102) + b"\0" * 8))  # CancelRequest
        self.assertIsNone(pg_front.startup_user(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
        self.assertFalse(pg_front.startup_incomplete(struct.pack("!I", 99999) + b"\0" * 8))   # too long: no wait


# ---------------------------------------------------------------- pg-tls login

class FakeScramServer:
    """The server side of PostgreSQL's SCRAM-SHA-256-PLUS login, strict about what libpq sends."""

    def __init__(self, password, der, mechanisms=(b"SCRAM-SHA-256-PLUS", b"SCRAM-SHA-256"),
                 bad_signature=False, rfq_first=False):
        self.password, self.der = password, der
        self.mechanisms, self.bad_signature, self.rfq_first = mechanisms, bad_signature, rfq_first
        self.startup = self.client_first = None
        self.error = None

    @staticmethod
    def msg(kind, body):
        return kind + struct.pack("!I", len(body) + 4) + body

    async def serve(self, r, w):
        try:
            n = struct.unpack("!I", await r.readexactly(4))[0]
            self.startup = await r.readexactly(n - 4)
            if self.rfq_first:
                w.write(self.msg(b"Z", b"I"))
                return
            w.write(self.msg(b"R", struct.pack("!I", 10) + b"".join(m + b"\0" for m in self.mechanisms) + b"\0"))
            kind, body = await pg_tls.read_message(r)
            assert kind == b"p"
            mech, rest = body.split(b"\0", 1)
            assert mech == b"SCRAM-SHA-256-PLUS", mech
            first = rest[4:4 + struct.unpack("!I", rest[:4])[0]]
            self.client_first = first
            gs2, bare = first[:24], first[24:]
            assert gs2 == b"p=tls-server-end-point,,", gs2
            cnonce = bare.split(b",r=")[1]
            salt, iters = os.urandom(16), 4096
            snonce = cnonce + base64.b64encode(os.urandom(18))
            server_first = b"r=" + snonce + b",s=" + base64.b64encode(salt) + b",i=" + str(iters).encode()
            w.write(self.msg(b"R", struct.pack("!I", 11) + server_first))
            kind, body = await pg_tls.read_message(r)
            assert kind == b"p"
            final_bare, proof = body.rsplit(b",p=", 1)
            attrs = dict(x.split(b"=", 1) for x in final_bare.split(b","))
            assert attrs[b"c"] == base64.b64encode(gs2 + hashlib.sha256(self.der).digest()), "channel binding"
            assert attrs[b"r"] == snonce
            salted = hashlib.pbkdf2_hmac("sha256", self.password, salt, iters)
            client_key = hmac.digest(salted, b"Client Key", "sha256")
            stored = hashlib.sha256(client_key).digest()
            auth = bare + b"," + server_first + b"," + final_bare
            sig = hmac.digest(stored, auth, "sha256")
            got = bytes(a ^ b for a, b in zip(base64.b64decode(proof), sig))
            if hashlib.sha256(got).digest() != stored:
                w.write(self.msg(b"E", b"SFATAL\0C28P01\0Mpassword authentication failed for user \"app\"\0\0"))
                return
            server_key = hmac.digest(salted, b"Server Key", "sha256")
            v = hmac.digest(server_key, auth, "sha256")
            if self.bad_signature:
                v = bytes(32)
            w.write(self.msg(b"R", struct.pack("!I", 12) + b"v=" + base64.b64encode(v)))
            w.write(self.msg(b"R", struct.pack("!I", 0)))
            w.write(self.msg(b"S", b"server_version\x0018.7\0"))
            w.write(self.msg(b"K", struct.pack("!II", 1, 2)))
            w.write(self.msg(b"Z", b"I"))
        except Exception as e:                      # noqa: BLE001 - reported by the test
            self.error = e
        finally:
            await w.drain()
            w.close()


class LoginTest(unittest.IsolatedAsyncioTestCase):
    DER = b"0\x82fake certificate bytes"

    async def login(self, server, password=b"secret"):
        srv = await asyncio.start_server(server.serve, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        r, w = await asyncio.open_connection("127.0.0.1", port)
        try:
            await asyncio.wait_for(pg_tls.login(r, w, b"app", b"app", password, self.DER), 10)
        finally:
            w.close()
            srv.close()
        return server

    async def test_login_ok(self):
        s = await self.login(FakeScramServer(b"secret", self.DER))
        self.assertIsNone(s.error)
        # libpq's StartupMessage: protocol 3.0, user and database, nothing else (no application_name)
        self.assertEqual(s.startup, struct.pack("!I", 196608) + b"user\0app\0database\0app\0\0")
        nonce = s.client_first.split(b",r=")[1]
        self.assertEqual(len(nonce), 24)              # 18 random bytes, as libpq
        self.assertTrue(s.client_first.startswith(b"p=tls-server-end-point,,n=,r="))

    async def test_wrong_password(self):
        with self.assertRaisesRegex(pg_tls.LoginError, "28P01"):
            await self.login(FakeScramServer(b"secret", self.DER), password=b"wrong")

    async def test_server_without_password(self):
        with self.assertRaisesRegex(pg_tls.LoginError, "not our server"):
            await self.login(FakeScramServer(b"secret", self.DER, bad_signature=True))

    async def test_no_channel_binding(self):
        with self.assertRaisesRegex(pg_tls.LoginError, "SCRAM-SHA-256-PLUS"):
            await self.login(FakeScramServer(b"secret", self.DER, mechanisms=(b"SCRAM-SHA-256",)))

    async def test_ready_before_auth(self):
        with self.assertRaises(pg_tls.LoginError):
            await self.login(FakeScramServer(b"secret", self.DER, rfq_first=True))


# ---------------------------------------------------------------- pg-tls records, pool, schedule

class FakeWriter:
    def __init__(self):
        self.writes, self.times, self.closed = [], [], False

    def write(self, b):
        self.writes.append(bytes(b))
        self.times.append(time.monotonic())

    async def drain(self):
        pass

    def close(self):
        self.closed = True

    def is_closing(self):
        return self.closed

    def get_extra_info(self, _):
        return None


class RecordSizeTest(unittest.IsolatedAsyncioTestCase):

    async def test_records_toward_server(self):
        r = asyncio.StreamReader()
        data = os.urandom(100000)
        r.feed_data(data)
        r.feed_eof()
        w = FakeWriter()
        await pg_tls.pipe(r, w, pg_tls.CLIENT_RECORD)
        self.assertEqual(b"".join(w.writes), data)
        self.assertLessEqual(max(map(len, w.writes)), 8196)
        self.assertEqual(pg_tls.CLIENT_RECORD, 8196)
        self.assertTrue(w.closed)


def pool_args(**kw):
    a = dict(max_opens=3, open_window=0.6, pool=2, pool_idle=(30, 30), instant_replies=False,
             schedule=(), schedule_linger=60, schedule_busy=False, sni="", password=None)
    a.update(kw)
    return types.SimpleNamespace(**a)


class PoolTest(unittest.IsolatedAsyncioTestCase):

    async def asyncSetUp(self):
        self.opened = []
        self.real_open = pg_tls.open_upstream

        async def fake_open(a, ctx, pin, host, port):
            r, w = asyncio.StreamReader(), FakeWriter()
            self.opened.append((time.monotonic(), w))
            return r, w
        pg_tls.open_upstream = fake_open

    async def asyncTearDown(self):
        pg_tls.open_upstream = self.real_open

    async def test_pacing(self):
        """The pool opens two at once and keeps one opening per window for Xray: a request
        takes a pooled connection, and the refill waits for the window to move on."""
        p = pg_tls.Pool(pool_args(), None, None, "127.0.0.1", 1)
        t0 = time.monotonic()
        p.fill()
        await asyncio.sleep(0.1)
        self.assertEqual(len(self.opened), 2)
        await p.take()
        await asyncio.sleep(0.2)
        self.assertEqual(len(self.opened), 2, "refilled within the window")
        await asyncio.sleep(0.6)
        self.assertEqual(len(self.opened), 3)
        self.assertGreaterEqual(self.opened[2][0] - t0, 0.6)
        self.assertEqual(p.stats["from-pool"], 1)

    async def test_requests_never_wait(self):
        p = pg_tls.Pool(pool_args(pool=0), None, None, "127.0.0.1", 1)
        t0 = time.monotonic()
        for _ in range(5):
            await p.take()
        self.assertLess(time.monotonic() - t0, 0.1)
        self.assertEqual(p.stats["opened-on-demand"], 5)
        self.assertEqual(p.stats["over-pace"], 2)

    async def test_idle_retired_with_terminate(self):
        p = pg_tls.Pool(pool_args(pool=1, pool_idle=(0.1, 0.15), open_window=0.05), None, None, "127.0.0.1", 1)
        p.fill()
        await asyncio.sleep(0.4)
        first = self.opened[0][1]
        self.assertEqual(first.writes, [pg_tls.TERMINATE])
        self.assertTrue(first.closed)
        self.assertGreaterEqual(p.stats["retired-idle"], 1)
        self.assertGreaterEqual(len(self.opened), 2)                    # replaced


class ScheduleTest(unittest.IsolatedAsyncioTestCase):
    TOKEN = b"\x08" * 8

    async def run_schedule(self, seconds, busy_until=0.0, beat=(0.02, 0.03), rtt=0.002, think=(0.001, 0.002),
                           **kw):
        a = pool_args(schedule=beat, schedule_linger=0.3, **kw)
        saved, pg_tls.THINK = pg_tls.THINK, think
        self.addCleanup(setattr, pg_tls, "THINK", saved)
        up, down = WindowMerger(ping=self.TOKEN), PingAckStripper(self.TOKEN)
        loop = asyncio.get_running_loop()
        self.max_unanswered = 0

        class Exit(FakeWriter):                                       # answers PINGs after rtt
            def write(w, b):
                super().write(b)
                self.max_unanswered = max(self.max_unanswered, up.unanswered)
                loop.call_later(rtt, up.acked)
        w = Exit()
        up.feed(frame(HEADERS, 1, b"h", 4))                           # the tunnel is in use
        up.acked()                                                    # (its PING answered)
        t0 = time.monotonic()
        down.last_real = t0

        async def exit_sends():                                       # the exit keeps sending
            while time.monotonic() < t0 + busy_until:
                down.last_real = time.monotonic()
                await asyncio.sleep(0.001)
        busy = asyncio.create_task(exit_sends())
        task = asyncio.create_task(pg_tls.schedule(w, up, down, a))
        await asyncio.sleep(seconds)
        task.cancel()
        busy.cancel()
        return [t - t0 for t in w.times], w

    async def test_beat_then_silence(self):
        times, w = await self.run_schedule(0.8)
        self.assertTrue(all(parse(x)[-1][0] == PING for x in w.writes))
        active = [t for t in times if t < 0.3]
        self.assertGreaterEqual(len(active), 8)                       # ~ every 20-30 ms
        gaps = [b - a for a, b in zip(active, active[1:])]
        self.assertLess(max(gaps), 0.06)
        self.assertEqual([t for t in times if t > 0.36], [], "kept beating after the linger")

    async def test_paused_while_exit_sends(self):
        # a slower beat than the busy loop's sleep (timers can be 15 ms coarse)
        times, _ = await self.run_schedule(0.5, busy_until=0.25, beat=(0.06, 0.07))
        self.assertEqual([t for t in times if t < 0.24], [])
        self.assertTrue(any(0.25 < t < 0.5 for t in times), "no beat after the exit stopped")

    async def test_waits_for_the_answer(self):
        """A round trip longer than the beat: the next PING only 5-50 ms after the answer."""
        times, _ = await self.run_schedule(0.3, beat=(0.01, 0.01), rtt=0.06, think=pg_tls.THINK)
        gaps = [b - a for a, b in zip(times, times[1:])]
        self.assertGreaterEqual(len(times), 3)
        self.assertEqual(self.max_unanswered, 1)
        self.assertGreaterEqual(min(gaps), 0.06 - 0.002)            # (timers can be 15 ms coarse)
        self.assertLess(max(gaps), 0.06 + 0.05 + 0.035)

    async def test_busy_flag_keeps_beat(self):
        times, _ = await self.run_schedule(0.3, busy_until=0.3, schedule_busy=True)
        self.assertGreaterEqual(len(times), 6)


if __name__ == "__main__":
    unittest.main(verbosity=2)
