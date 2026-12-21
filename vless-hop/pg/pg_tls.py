#!/usr/bin/env python3
"""pg-tls: the relay side of the PostgreSQL disguise.

Accepts plain TCP on a local port (Xray's hop outbound dials it, without TLS) and, for each
connection, opens a connection to the hop that starts exactly like a PostgreSQL client with
TLS: SSLRequest (8 bytes), the server's 'S', then a TLS handshake made by OpenSSL with the
settings libpq uses (OpenSSL's default ciphers and groups, TLS 1.2 minimum, ALPN
"postgresql", no SNI when connecting by IP). The server is authenticated by the SHA-256 of
its certificate (a pin), not by name.

Then it logs in to the real PostgreSQL behind pg-front as libpq does: StartupMessage (user,
database), SCRAM-SHA-256-PLUS with tls-server-end-point channel binding, which also proves
the server knows the password, then waits for ReadyForQuery. pg-front switches the connection
to the tunnel only after that login succeeded, so the opening is a real PostgreSQL login and
only a client with the password reaches Xray. Then bytes are piped both ways.

Python's ssl module is OpenSSL; the only defaults it changes that show in a ClientHello are
the cipher list (set back to OpenSSL's DEFAULT here). Compare with a real psql before use:
the ClientHello must match byte for byte except random values and key shares (checked
2026-12-17: identical to psql 18 / libpq 18 / OpenSSL 3.5).

With --local-cert/--local-key the local side is TLS too: Xray's xhttp keeps its own TLS
(HTTP/2, multiplexed) as far as here, and only the plain HTTP/2 goes inside the PostgreSQL
connection. Without TLS, xhttp falls back to HTTP/1.1, one connection per request.

On the wire it also keeps to libpq's habits where the tunnel would differ: data toward the
server goes in TLS records of at most 8196 bytes of plaintext (8218 on the wire, the size psql
uses for uploads; a server sends 16 KB records, a libpq client never does). Xray's HTTP/2
keepalive ping is turned off in the outbound (xmux hKeepAlivePeriod -1: an idle PostgreSQL
connection sends nothing), so a dead path is noticed by TCP_USER_TIMEOUT instead, which puts
nothing on the wire: a connection whose data stays unacknowledged for 30 s is dropped. Xray's
HTTP/2 flow-control messages toward the server are merged (h2_window.py): a few per transfer
instead of one per 16 KB received.

Connections to the hop come from a pool, as an application's database pool keeps them: a few
are opened and logged in ahead (--pool), so the login is not followed at once by tunnel data
and a new request does not wait for a login (about five round trips). The pool's own openings are
paced: it tops up only while all new connections, Xray's included, stay within --max-opens in
any --open-window seconds (three per 60 s by default: four identical TLS handshakes to one
server within a minute is a reported blocking trigger), keeping one of those for Xray. Xray's
requests never wait: when the pool is empty a connection is opened at once (a hard cap made
requests wait up to two minutes, as Xray asks for several connections at a time). A pooled
connection left unused for 5-7 minutes is closed the way libpq closes one (Terminate,
close_notify) and replaced: idle connections stay short of middlebox state timeouts (8 min
measured for TSPU in 2022), and a dead path is noticed before a request is put on it.

With --instant-replies the exit answers each request at once, as a fast database would: a
client burst that starts a new HTTP/2 frame after 30 ms of quiet carries a PING in front, which
the exit's Xray answers with a PING ACK one round trip later; while the real answer is still
outstanding, each returning ACK sends one more PING (at most four). The ACKs are removed here,
so Xray's client never sees them. A published detector compares the TCP round trip with the
delay between requests and answers (the exit still has to reach the site); this puts answers at
the TCP round trip.

With --schedule 120-220 as well, a PING also goes out whenever nothing else did for 120-220 ms
(about the TCP round trip) while the tunnel is in use: the steady beat of instant answers, not
the sites' delays, then sets the timing the detector sees (the traffic schedule the paper
proposes). Like every PING here it waits for the previous one's answer (5-50 ms after it), as
a client running one query after another: an answer never comes back sooner than a round trip. It stops 60 s after the last real traffic, so an idle connection stays silent;
in use it costs about 1.3 KB/s (both directions together).

Several hops: --upstream takes a comma-separated list. The n-th hop (counting from 0) is served
on the --listen port + n, so the relay has one Xray outbound per hop (exit-db-1 on 15432, exit-db-2
on 15433, ...: relay-hops.py writes them) and its balancer and steering treat each hop as a path
of its own. Every hop forwards to the same pg-front, so the pin and the login are the same; each
hop has its own pool and its own pacing, as an application keeps one pool per database server.

Memory: a closed connection's asyncio TLS objects reference each other, so only Python's full
garbage collection frees them, with their 256 KB buffer and OpenSSL state (about 0.4 MB each).
Python runs one only once long-lived objects have grown by a quarter: here, after hundreds of
closed connections, hours apart. Until 2026-12-21 pg-tls grew about 6 MB an hour to its
container's limit and was killed every 4-6 hours; once, after a reboot, it crawled at the limit
for 25 minutes instead (both hops timed out). So a full collection runs every minute (a few ms).
"""
import argparse
import asyncio
import base64
import hashlib
import hmac
import logging
import collections
import gc
import os
import random
import socket
import time
import ssl
import struct

from h2_window import PingAckStripper, WindowMerger, ping_payload

SSL_REQUEST = struct.pack("!II", 8, 80877103)
CLIENT_RECORD = 8196            # plaintext per TLS record toward the server (libpq's size)
USER_TIMEOUT_MS = 30000
TERMINATE = b"X\0\0\0\x04"
THINK = (0.005, 0.05)           # --schedule: seconds after a PING's answer before the next
GC_EVERY = 60                   # seconds between full garbage collections (see Memory above)
log = logging.getLogger("pg-tls")


class LoginError(Exception):
    pass


async def read_message(r):
    head = await r.readexactly(5)
    kind, length = head[:1], struct.unpack("!I", head[1:])[0]
    if not 4 <= length <= 1 << 20:
        raise LoginError(f"bad message length {length}")
    return kind, await r.readexactly(length - 4)


def message(kind, body):
    return kind + struct.pack("!I", len(body) + 4) + body


def error_text(body):
    fields = {f[:1]: f[1:].decode(errors="replace") for f in body.split(b"\0") if f}
    return f"{fields.get(b'C', '?')} {fields.get(b'M', '')}"


async def login(r, w, user, database, password, der):
    """libpq's login with SCRAM-SHA-256-PLUS (tls-server-end-point), up to ReadyForQuery."""
    body = struct.pack("!I", 196608) + b"user\0" + user + b"\0database\0" + database + b"\0\0"
    w.write(struct.pack("!I", len(body) + 4) + body)
    await w.drain()
    kind, body = await read_message(r)
    if kind == b"E":
        raise LoginError(error_text(body))
    if kind != b"R" or struct.unpack("!I", body[:4])[0] != 10:
        raise LoginError(f"server did not offer SASL ({kind!r})")
    mechanisms = body[4:].split(b"\0")
    if b"SCRAM-SHA-256-PLUS" not in mechanisms:
        raise LoginError("server did not offer SCRAM-SHA-256-PLUS")
    nonce = base64.b64encode(os.urandom(18))                  # libpq: 18 random bytes
    gs2 = b"p=tls-server-end-point,,"
    first_bare = b"n=,r=" + nonce                             # libpq leaves the name empty
    first = gs2 + first_bare
    w.write(message(b"p", b"SCRAM-SHA-256-PLUS\0" + struct.pack("!I", len(first)) + first))
    await w.drain()
    kind, body = await read_message(r)
    if kind == b"E":
        raise LoginError(error_text(body))
    if kind != b"R" or struct.unpack("!I", body[:4])[0] != 11:
        raise LoginError(f"unexpected answer to SASLInitialResponse ({kind!r})")
    server_first = body[4:]
    attrs = dict(x.split(b"=", 1) for x in server_first.split(b","))
    if not attrs[b"r"].startswith(nonce):
        raise LoginError("server nonce does not extend ours")
    salted = hashlib.pbkdf2_hmac("sha256", password, base64.b64decode(attrs[b"s"]), int(attrs[b"i"]))
    client_key = hmac.digest(salted, b"Client Key", "sha256")
    # tls-server-end-point: the certificate's hash with its signature hash (SHA-256 here)
    cbind = gs2 + hashlib.sha256(der).digest()
    final_bare = b"c=" + base64.b64encode(cbind) + b",r=" + attrs[b"r"]
    auth = first_bare + b"," + server_first + b"," + final_bare
    signature = hmac.digest(hashlib.sha256(client_key).digest(), auth, "sha256")
    proof = bytes(a ^ b for a, b in zip(client_key, signature))
    w.write(message(b"p", final_bare + b",p=" + base64.b64encode(proof)))
    await w.drain()
    authenticated = False
    while True:
        kind, body = await read_message(r)
        if kind == b"E":
            raise LoginError(error_text(body))
        if kind == b"R":
            code = struct.unpack("!I", body[:4])[0]
            if code == 12:
                server_key = hmac.digest(salted, b"Server Key", "sha256")
                expected = base64.b64encode(hmac.digest(server_key, auth, "sha256"))
                if not hmac.compare_digest(body[4:], b"v=" + expected):
                    raise LoginError("server signature does not match: not our server")
            elif code == 0:
                authenticated = True
            else:
                raise LoginError(f"unexpected authentication request {code}")
        elif kind == b"Z":
            if not authenticated:
                raise LoginError("ReadyForQuery before AuthenticationOk")
            return


def client_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE            # authenticated by the pin after the handshake
    ctx.set_ciphers("DEFAULT")                 # libpq leaves OpenSSL's list; Python narrows it
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_alpn_protocols(["postgresql"])
    return ctx


def local_context(cert, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    ctx.set_alpn_protocols(["h2"])             # what Xray's xhttp asks for
    return ctx


def nodelay(writer):
    s = writer.get_extra_info("socket")
    if s is not None:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)   # libpq sets it too


async def pipe(reader, writer, record=0, merger=None):
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            if merger:
                data = merger.feed(data)
                if not data:
                    continue
            if record:
                # one write per record: asyncio's TLS transport hands each write to OpenSSL
                # separately, so each becomes its own TLS record
                for i in range(0, len(data), record):
                    writer.write(data[i:i + record])
            else:
                writer.write(data)
            await writer.drain()
    except (ConnectionError, ssl.SSLError, asyncio.IncompleteReadError):
        pass
    finally:
        writer.close()


async def open_upstream(a, ctx, pin, host, port):
    """A connection to a hop that opens as libpq does, logged in; (reader, writer)."""
    w = None
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(host, port), 10)
        nodelay(w)
        w.get_extra_info("socket").setsockopt(socket.IPPROTO_TCP, socket.TCP_USER_TIMEOUT, USER_TIMEOUT_MS)
        w.write(SSL_REQUEST)
        await w.drain()
        answer = await asyncio.wait_for(r.readexactly(1), 10)
        if answer != b"S":
            raise ConnectionError(f"server answered {answer!r} to SSLRequest")
        await asyncio.wait_for(w.start_tls(ctx, server_hostname=a.sni or None), 15)
        der = w.get_extra_info("ssl_object").getpeercert(binary_form=True)
        if pin and hashlib.sha256(der).hexdigest() != pin:
            raise ConnectionError("server certificate does not match the pin")
        if a.password:
            await asyncio.wait_for(login(r, w, a.db_user.encode(), a.db_name.encode(), a.password, der), 20)
        return r, w
    except BaseException:
        if w:
            w.close()
        raise


UPSTREAM_ERRORS = (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, ssl.SSLError, LoginError)


class Pool:
    """Logged-in connections to one hop, opened ahead and paced (see the module docstring)."""

    def __init__(self, a, ctx, pin, host, port, name="hop-1"):
        self.a, self.ctx, self.pin = a, ctx, pin
        self.host, self.port, self.name = host, int(port), name   # name: for logs, no address
        self.ready = collections.deque()        # (reader, writer, watch task, retire handle)
        self.opens = collections.deque()        # monotonic times of recent opens
        self.filling = None
        self.stats = collections.Counter()

    def recent(self):
        now = time.monotonic()
        while self.opens and self.opens[0] <= now - self.a.open_window:
            self.opens.popleft()
        return now

    async def slot(self, reserve=1):
        """Wait until opening one more keeps all openings within --max-opens per --open-window,
        with `reserve` of them left for Xray's requests."""
        while True:
            now = self.recent()
            if len(self.opens) < self.a.max_opens - reserve:
                self.opens.append(now)
                return
            await asyncio.sleep(self.opens[0] + self.a.open_window - now + 0.05)

    async def take(self):
        """A logged-in connection: a pooled one if one is alive, else a new one."""
        while self.ready:
            r, w, watch, retire = self.ready.popleft()
            retire.cancel()
            if not watch.done():
                watch.cancel()
                try:
                    await watch
                except asyncio.CancelledError:
                    pass
            if watch.cancelled():
                self.stats["from-pool"] += 1
                self.fill()
                return r, w
            w.close()                           # the server closed it, or sent something
            self.stats["pool-dead"] += 1
        self.opens.append(self.recent())        # Xray's request does not wait
        if len(self.opens) > self.a.max_opens:
            self.stats["over-pace"] += 1
        self.fill()
        r, w = await open_upstream(self.a, self.ctx, self.pin, self.host, self.port)
        self.stats["opened-on-demand"] += 1
        return r, w

    def fill(self):
        if self.a.pool and (self.filling is None or self.filling.done()):
            self.filling = asyncio.create_task(self._fill())

    async def _fill(self):
        while len(self.ready) < self.a.pool:
            await self.slot()                   # leave a slot for a request that finds none
            try:
                r, w = await open_upstream(self.a, self.ctx, self.pin, self.host, self.port)
            except UPSTREAM_ERRORS as e:
                self.stats["failed"] += 1
                log.warning("%s pool: upstream failed: %s", self.name, e.__class__.__name__ if not str(e) else e)
                await asyncio.sleep(10)
                continue
            self.stats["opened-ahead"] += 1
            entry = [r, w, asyncio.create_task(r.read(1)), None]
            entry[3] = asyncio.get_running_loop().call_later(
                random.uniform(*self.a.pool_idle), lambda e=entry: asyncio.create_task(self.retire(e)))
            self.ready.append(entry)

    async def retire(self, entry):
        """Close an unused pooled connection as libpq closes one, then replace it."""
        try:
            self.ready.remove(entry)
        except ValueError:
            return                              # taken meanwhile
        r, w, watch, _ = entry
        watch.cancel()
        try:
            w.write(TERMINATE)
            await w.drain()
        except (ConnectionError, ssl.SSLError):
            pass
        w.close()                               # close_notify, then FIN
        self.stats["retired-idle"] += 1
        self.fill()

    async def report(self):
        while True:
            await asyncio.sleep(600)
            log.info("%s: upstream connections in the last 10 min: %s", self.name, dict(self.stats) or "none")
            self.stats.clear()


async def handle(lr, lw, pool, lctx):
    try:
        nodelay(lw)
        if lctx:
            await asyncio.wait_for(lw.start_tls(lctx), 10)
        r, w = await pool.take()
    except UPSTREAM_ERRORS as e:
        pool.stats["failed"] += 1
        log.warning("%s: upstream failed: %s", pool.name, e.__class__.__name__ if not str(e) else e)
        lw.close()
        return
    # Xray's client's flow-control messages are merged (h2_window.py); with --instant-replies a
    # client burst after quiet carries a PING, answered at once by the exit's Xray
    token = ping_payload() if pool.a.instant_replies else None
    up = WindowMerger(preface=True, ping=token)

    def again():                    # our PING came back and the answer has not: one more
        more = up.next_ping()
        if more:
            w.write(more)
    down = PingAckStripper(token, again, up.acked) if token else None
    sched = asyncio.create_task(schedule(w, up, down, pool.a)) if token and pool.a.schedule else None
    try:
        await asyncio.gather(pipe(lr, w, CLIENT_RECORD, up), pipe(r, lw, merger=down))
    finally:
        if sched:
            sched.cancel()
    if token:
        pool.stats["instant-replies"] += down.dropped
        pool.stats["scheduled-pings"] += up.scheduled


async def schedule(w, up, down, a):
    """--schedule: while the tunnel is in use, something goes out at least every 120-220 ms
    (about the TCP round trip): a PING when nothing else did, answered at once by the exit's
    Xray. Answers then come at the TCP round trip on a steady beat, whatever the sites behind
    the exit take (the traffic schedule proposed in the cross-layer RTT paper, NDSS 2025). As
    a client running one query after another: never while a PING is unanswered, and 5-50 ms
    after the answer at the earliest (tests/test_e2e.py, test_9).
    Stops --schedule-linger seconds after the last real frame either way, so an idle
    connection stays silent. Pauses while the exit is sending (unless --schedule-busy): a
    PostgreSQL client reading a large result sends nothing, and the merged flow control
    (h2_window.py) keeps Xray's client nearly as quiet."""
    lo, hi = a.schedule
    gap, think = random.uniform(lo, hi), random.uniform(*THINK)
    while not w.is_closing():
        now = time.monotonic()
        due = max(up.last_out + gap, up.last_ack + think)
        if now < due:
            await asyncio.sleep(due - now)
            continue
        if now - max(up.last_real, down.last_real) > a.schedule_linger:
            await asyncio.sleep(gap)                  # idle: silent until real traffic again
            continue
        if not a.schedule_busy and now - down.last_real < gap:
            await asyncio.sleep(down.last_real + gap - now)   # the exit is sending: no beat
            continue
        if up.waiting(now):
            await asyncio.sleep(0.005)                # our last PING is unanswered: after its answer
            continue
        frame = up.scheduled_ping()
        if frame:
            w.write(frame)
            gap, think = random.uniform(lo, hi), random.uniform(*THINK)
        else:
            await asyncio.sleep(0.005)                # a frame is passing: right after it


async def check(a, ctx, pin, upstreams):
    """--check: log in through each hop once, as pg-tls would, and close like libpq. Nothing
    goes through the tunnel. Exit status 0 only if every hop worked."""
    ok = True
    for n, (host, port) in enumerate(upstreams):
        name = f"hop-{n + 1}"
        t = time.monotonic()
        try:
            r, w = await open_upstream(a, ctx, pin, host, int(port))
        except UPSTREAM_ERRORS as e:
            print(f"{name}: FAILED: {e.__class__.__name__ if not str(e) else e}", flush=True)
            ok = False
            continue
        took = time.monotonic() - t
        w.write(TERMINATE)
        await w.drain()
        w.close()
        print(f"{name}: login {'and pin ' if pin else ''}ok in {took:.2f} s", flush=True)
    return ok


async def collect_garbage():
    """Free closed connections (see Memory in the module docstring)."""
    while True:
        await asyncio.sleep(GC_EVERY)
        gc.collect()


async def watch_netns():
    """Exit once the network namespace has only loopback left. pg-tls shares vless-relay's
    namespace (compose network_mode service:vless-relay); when vless-relay restarts, Docker
    gives it a new namespace and this one loses its interface. Docker's restart policy then
    starts pg-tls again inside the new one."""
    while True:
        await asyncio.sleep(5)
        if all(name == "lo" for _, name in socket.if_nameindex()):
            log.warning("network namespace gone (vless-relay restarted?): exiting to be restarted")
            os._exit(1)


async def main():
    p = argparse.ArgumentParser()
    p.add_argument("--listen", default="127.0.0.1:15432")
    p.add_argument("--upstream", required=True, help="HOST:PORT of the hop; several comma-separated: "
                   "the n-th (from 0) is served on the --listen port + n")
    p.add_argument("--pin-file", help="file with the hex SHA-256 of the server certificate (DER)")
    p.add_argument("--sni", default="", help="server name to send; empty = none, as psql by IP")
    p.add_argument("--local-cert", help="unwrap TLS from the local side (Xray) with this cert")
    p.add_argument("--local-key")
    p.add_argument("--db-user", default="app", help="role to log in as before the tunnel")
    p.add_argument("--db-name", help="database (default: the role's name)")
    p.add_argument("--db-password-file", help="the role's password; without it, no login (old pg-front)")
    p.add_argument("--pool", type=int, default=2, help="logged-in connections kept ready (0: none)")
    p.add_argument("--max-opens", type=int, default=3, help="new connections at most per --open-window")
    p.add_argument("--open-window", type=float, default=60.0, help="seconds")
    p.add_argument("--pool-idle", default="300-420", help="seconds an unused pooled connection is kept (range)")
    p.add_argument("--instant-replies", action="store_true",
                   help="a client burst after quiet gets an HTTP/2 PING the exit answers at once")
    p.add_argument("--schedule", default="", help="with --instant-replies: a PING whenever nothing "
                   "went out for this many ms (range, e.g. 120-220) while the tunnel is in use")
    p.add_argument("--schedule-linger", type=float, default=60,
                   help="seconds after the last real frame that the schedule keeps going")
    p.add_argument("--schedule-busy", action="store_true",
                   help="keep the schedule going while the exit is sending, too")
    p.add_argument("--check", action="store_true",
                   help="log in through each hop once, report, and exit (status 0 if all worked)")
    p.add_argument("--watch-netns", action="store_true",
                   help="exit when the network namespace is gone (when sharing vless-relay's)")
    a = p.parse_args()
    upstreams = [u.strip().rsplit(":", 1) for u in a.upstream.split(",") if u.strip()]
    if not upstreams or any(len(u) != 2 or not u[1].isdigit() for u in upstreams):
        p.error("--upstream: HOST:PORT[,HOST:PORT...]")
    pin = open(a.pin_file).read().strip().lower() if a.pin_file else None
    a.db_name = a.db_name or a.db_user
    a.password = open(a.db_password_file, "rb").read().strip() if a.db_password_file else None
    lo, _, hi = a.pool_idle.partition("-")
    a.pool_idle = (float(lo), float(hi or lo))
    if a.schedule:
        lo, _, hi = a.schedule.partition("-")
        a.schedule = (float(lo) / 1000, float(hi or lo) / 1000)
    a.max_opens = max(a.max_opens, 1)
    if not pin:
        log.warning("no pin: the server is not authenticated (testing only)")
    ctx = client_context()
    lctx = local_context(a.local_cert, a.local_key) if a.local_cert else None
    if a.check:
        raise SystemExit(0 if await check(a, ctx, pin, upstreams) else 1)
    lhost, lport = a.listen.rsplit(":", 1)
    servers = []
    for n, (host, port) in enumerate(upstreams):
        pool = Pool(a, ctx, pin, host, port, f"hop-{n + 1}")   # as the collector peers
        servers.append(await asyncio.start_server(
            lambda r, w, pool=pool: handle(r, w, pool, lctx), lhost, int(lport) + n))
        pool.fill()
        asyncio.create_task(pool.report())
    ports = lport if len(upstreams) == 1 else f"{lport}-{int(lport) + len(upstreams) - 1}"
    log.info("listening on %s:%s for %d hop(s), %s; pool %d per hop, at most %d new connections "
             "per %g s per hop", lhost, ports, len(upstreams), ssl.OPENSSL_VERSION, a.pool,
             a.max_opens, a.open_window)                                   # no addresses
    if a.watch_netns:
        asyncio.create_task(watch_netns())
    collector = asyncio.create_task(collect_garbage())     # noqa: F841 (kept referenced)
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    asyncio.run(main())
