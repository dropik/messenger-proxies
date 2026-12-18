#!/usr/bin/env python3
"""pg-front: the exit side of the PostgreSQL disguise.

Listens where the hop forwards to and behaves like PostgreSQL 18 with ssl=on. TLS is made by
OpenSSL with PostgreSQL's server settings (ssl_ciphers HIGH:MEDIUM:+3DES:!aNULL, server cipher
preference, no session tickets, TLS 1.2 minimum, ALPN "postgresql"), driven through memory BIOs
so the edge cases match PostgreSQL's too (checked byte for byte against PostgreSQL 18.7):

  SSLRequest            -> 'S', then TLS
  direct TLS (0x16)     -> TLS at once (PostgreSQL 17+ sslnegotiation=direct); without ALPN
                           "postgresql" PostgreSQL closes right after the handshake
  ALPN offered without  -> the fatal no_application_protocol alert PostgreSQL sends
  "postgresql"
  TLS that fails        -> OpenSSL's own alert, if any; a reset if bytes that arrived after TLS
                           began were left unread (PostgreSQL's OpenSSL reads only what it needs)

Inside TLS, everything goes to a real PostgreSQL server (local), which answers in its own words:
password challenge, "password authentication failed". pg-front reaches it over TLS (SSLRequest)
and it uses the same certificate, so it offers SCRAM-SHA-256-PLUS as a real server with TLS
does, and the channel binding (a hash of the certificate) checks out.

Our tunnel is a login like any other: pg-tls logs in as the tunnel role (--tunnel-user), with
its password, against that PostgreSQL. Once PostgreSQL has accepted it (AuthenticationOk, then
ReadyForQuery), pg-front ends that session with a Terminate and passes the rest of the
connection to the exit's Xray inbound (TLS, ALPN h2) when the client sends its first bytes,
which may be minutes later: pg-tls logs in ahead and keeps connections in a pool. A client
that leaves without using its connection (Terminate, as libpq sends) gets what PostgreSQL does
then: close_notify, and a reset for the client's close_notify that PostgreSQL leaves unread. Without the password nobody gets past PostgreSQL. Xray's flow-control messages toward the client are merged (h2_window.py).

Any other opening (plain StartupMessage, GSSENCRequest, CancelRequest, garbage) goes to the real
PostgreSQL as it is. No addresses are logged.

Timing as PostgreSQL's: the connection to the real PostgreSQL is opened when the client connects
(PostgreSQL starts its process then), so its own timers run from the client's connection and its
TLS handshake with pg-front is done before the client's StartupMessage arrives. Until that
message is complete, one deadline from the connection (--authentication-timeout, 60 s as
PostgreSQL's) covers every step, and at it the connection ends as PostgreSQL's process exiting
does: no close_notify. Checked by tests/test_timing.py.
"""
import argparse
import asyncio
import logging
import socket
import ssl
import struct
import tempfile

from h2_window import WindowMerger

SSL_REQUEST = 80877103
# What PostgreSQL 18 (OpenSSL 3.5) sends when the client's ALPN list lacks "postgresql":
# a plaintext fatal alert, no_application_protocol (120).
ALERT_NO_APP_PROTOCOL = bytes.fromhex("15030300020278")
TERMINATE = b"X\0\0\0\x04"
POOLED_IDLE_MAX = 3600          # how long a logged-in tunnel connection may wait for its first use
log = logging.getLogger("pg-front")
stats = {"tunnel": 0, "tunnel-unused": 0, "postgres-tls": 0, "postgres-raw": 0, "refused-alpn": 0,
         "failed": 0, "window-updates-in": 0, "window-updates-out": 0}


# PostgreSQL's built-in group for TLS 1.2 DHE ciphers when ssl_dh_params_file is unset (2048-bit
# MODP, RFC 3526 group 14). Without it OpenSSL leaves the DHE ciphers out, which nmap lists.
DH_PARAMS = """\
-----BEGIN DH PARAMETERS-----
MIIBCAKCAQEA///////////JD9qiIWjCNMTGYouA3BzRKQJOCIpnzHQCC76mOxOb
IlFKCHmONATd75UZs806QxswKwpt8l8UN0/hNW1tUcJF5IW1dmJefsb0TELppjft
awv/XLb0Brft7jhr+1qJn6WunyQRfEsf5kkoZlHs5Fs9wgB8uKFjvwWY2kg2HFXT
mmkWP6j9JM9fg2VdI9yjrZYcYvNWIIVSu57VKQdwlpZtZww1Tkq8mATxdGwIyhgh
fDKQXkYuNs474553LBgOhgObJ4Oi7Aeij7XFXfBvTFLJ3ivL9pVYFxg5lUl86pVq
5RXSJhiY+gUQFXKOWoqsqmj//////////wIBAg==
-----END DH PARAMETERS-----
"""


def server_context(cert, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    ctx.set_ciphers("HIGH:MEDIUM:+3DES:!aNULL")       # PostgreSQL's ssl_ciphers default
    ctx.options |= ssl.OP_CIPHER_SERVER_PREFERENCE     # ssl_prefer_server_ciphers = on
    ctx.options |= ssl.OP_NO_TICKET                    # PostgreSQL turns tickets off
    ctx.num_tickets = 0
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2       # ssl_min_protocol_version default
    ctx.set_alpn_protocols(["postgresql"])
    with tempfile.NamedTemporaryFile("w", suffix=".pem") as f:
        f.write(DH_PARAMS)
        f.flush()
        ctx.load_dh_params(f.name)
    return ctx


def backend_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE                    # local PostgreSQL with our own certificate
    ctx.set_alpn_protocols(["postgresql"])
    return ctx


def tunnel_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE                    # local hop to our own Xray
    ctx.set_alpn_protocols(["h2"])
    return ctx


def nodelay(writer):
    s = writer.get_extra_info("socket")
    if s is not None:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


def reset(writer):
    """Close with a TCP reset, as the kernel does when a socket closes with unread data."""
    s = writer.get_extra_info("socket")
    if s is not None:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    writer.transport.abort()


def client_alpn(record):
    """ALPN protocols offered in a TLS record holding a ClientHello; None if there is no ALPN
    extension or the record cannot be parsed (then OpenSSL decides)."""
    try:
        if record[0] != 0x16 or record[5] != 1:
            return None
        p = 5 + 4 + 2 + 32
        p += 1 + record[p]                                       # session id
        p += 2 + struct.unpack("!H", record[p:p + 2])[0]         # cipher suites
        p += 1 + record[p]                                       # compression methods
        end = p + 2 + struct.unpack("!H", record[p:p + 2])[0]
        p += 2
        while p + 4 <= end:
            t, n = struct.unpack("!HH", record[p:p + 4])
            if t == 16:
                d, q, out = record[p + 6:p + 4 + n], 0, []
                while q < len(d):
                    out.append(bytes(d[q + 1:q + 1 + d[q]]))
                    q += 1 + d[q]
                return out
            p += 4 + n
    except (IndexError, struct.error):
        pass
    return None


class TLS:
    """Server-side TLS over a stream, through memory BIOs."""

    def __init__(self, ctx, reader, writer, pre):
        self.inc, self.out = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.obj = ctx.wrap_bio(self.inc, self.out, server_side=True)
        self.r, self.w = reader, writer
        self.pre = pre              # bytes received before TLS began (PostgreSQL has them buffered)
        self.after = 0              # bytes received since
        self.eof = False            # the client ended the stream (close_notify or TCP close)
        self.notified = False       # by close_notify

    async def flush(self):
        data = self.out.read()
        if data:
            self.w.write(data)
            await self.w.drain()

    async def more(self):
        d = await self.r.read(65536)
        if not d:
            raise ConnectionError("closed")
        self.after += len(d)
        return d

    async def first_record(self):
        """Gather the first TLS record (the ClientHello) before OpenSSL sees anything. Only a
        header OpenSSL would wait on: one it refuses at once (major version not 3, longer than
        18432) goes to it as it is, so the connection ends as PostgreSQL's does (tests/)."""
        buf = self.pre
        while len(buf) < 5 or (buf[0] == 0x16 and buf[1] == 3 and len(buf) < 5 + struct.unpack("!H", buf[3:5])[0]
                                and struct.unpack("!H", buf[3:5])[0] <= 18432):
            buf += await self.more()
        return buf

    async def handshake(self, data):
        self.inc.write(data)
        while True:
            try:
                self.obj.do_handshake()
                await self.flush()
                return
            except ssl.SSLWantReadError:
                await self.flush()
                self.inc.write(await self.more())

    def unread_after(self):
        """Bytes OpenSSL left unread that arrived after TLS began."""
        return min(self.inc.pending, self.after)

    async def recv(self):
        """Plaintext, b'' at the end of the stream (close_notify or TCP close)."""
        chunks = []
        while not self.eof:
            try:
                d = self.obj.read(65536)
            except ssl.SSLWantReadError:
                if chunks:
                    break
                await self.flush()
                try:
                    self.inc.write(await self.more())
                except ConnectionError:
                    self.eof = True
                continue
            except ssl.SSLZeroReturnError:
                d = b""
            if not d:               # close_notify: Python returns b"" here, again on every call
                self.eof = self.notified = True
                break
            chunks.append(d)
        await self.flush()
        return b"".join(chunks)

    async def send(self, data):
        self.obj.write(data)
        await self.flush()

    async def close(self):
        """close_notify, then FIN, as PostgreSQL does when it ends a session."""
        try:
            self.obj.unwrap()
        except ssl.SSLError:
            pass
        try:
            await self.flush()
        except ConnectionError:
            pass
        self.w.close()

    async def exit(self):
        """As PostgreSQL's process ending after a client's Terminate: close_notify, and the
        process exits a moment later. OpenSSL there reads no further than the Terminate's record,
        so what the client sent after it (libpq and pg-tls send their close_notify at once) is
        left unread, and the kernel answers it with a reset; FIN only if nothing came."""
        try:
            self.obj.unwrap()
        except ssl.SSLError:
            pass
        try:
            await self.flush()
        except ConnectionError:
            pass
        await asyncio.sleep(0.002)
        if self.notified or self.inc.pending or self.r._buffer:
            reset(self.w)
        else:
            self.w.close()


async def connect(addr, tls=None):
    host, port = addr.rsplit(":", 1)
    r, w = await asyncio.wait_for(asyncio.open_connection(host, int(port), ssl=tls), 10)
    nodelay(w)
    return r, w


async def pipe(reader, writer):
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, ssl.SSLError):
        pass
    finally:
        writer.close()


async def from_tls(tls, writer):
    try:
        while True:
            data = await tls.recv()
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, ssl.SSLError):
        pass
    finally:
        writer.close()


async def to_tls(reader, tls, merger=None):
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            if merger:
                data = merger.feed(data)
                if not data:
                    continue
            await tls.send(data)
    except (ConnectionError, ssl.SSLError):
        pass
    finally:
        await tls.close()


class Backend:
    """The connection to the real PostgreSQL, opened when the client connects: PostgreSQL starts
    a process per connection then too, so its own timers (authentication_timeout) run from the
    client's connection, and its TLS handshake with us happens while the client's does, instead
    of adding milliseconds to the client's first message (tests/test_timing.py)."""

    def __init__(self, addr):
        self.conn = asyncio.create_task(connect(addr))
        self.tls = None

    def start_tls(self, ctx):
        """SSLRequest and TLS toward PostgreSQL, in the background; plain if it has TLS off."""
        async def run():
            r, w = await self.conn
            w.write(struct.pack("!II", 8, SSL_REQUEST))
            await w.drain()
            answer = await asyncio.wait_for(r.readexactly(1), 10)
            if answer == b"S":
                await asyncio.wait_for(w.start_tls(ctx), 10)
            return r, w
        self.tls = asyncio.create_task(run())

    async def plain(self):
        return await self.conn

    async def secure(self):
        return await self.tls

    def drop(self):
        """Give up the connection (the client left or timed out before its StartupMessage)."""
        def close(t):
            if not t.cancelled() and t.exception() is None:
                t.result()[1].close()
        for t in (self.tls, self.conn):
            if t is not None and not t.done():
                t.cancel()
        if self.tls is not None:
            self.tls.add_done_callback(lambda t: t.cancelled() or t.exception())   # retrieved
        self.conn.add_done_callback(close)


async def handle(cr, cw, a, sctx, tctx, bctx):
    # Until the StartupMessage is complete everything shares one deadline from the connection, as
    # PostgreSQL's authentication_timeout does; at it PostgreSQL's process exits: the connection
    # ends without a close_notify (FIN, or a reset if it left bytes unread).
    loop = asyncio.get_running_loop()
    deadline = loop.time() + a.authentication_timeout

    def left():
        return max(0.0, deadline - loop.time())
    backend = Backend(a.postgres)
    try:
        nodelay(cw)
        first = await asyncio.wait_for(cr.readexactly(8), left())
        length, code = struct.unpack("!II", first)
        if length == 8 and code == SSL_REQUEST:
            backend.start_tls(bctx)
            cw.write(b"S")
            await cw.drain()
            pre = first[8:]
        elif first[0] == 0x16:
            backend.start_tls(bctx)
            pre = first
        else:
            ur, uw = await backend.plain()
            uw.write(first)
            await uw.drain()
            stats["postgres-raw"] += 1
            await asyncio.gather(pipe(cr, uw), pipe(ur, cw))
            return
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
        stats["failed"] += 1
        backend.drop()
        cw.close()
        return

    # Bytes that came with the opening are buffered by PostgreSQL too (they never cause a reset).
    pre += bytes(cr._buffer)                    # StreamReader's buffer: no public way to take it
    cr._buffer.clear()
    tls = TLS(sctx, cr, cw, pre)
    try:
        hello = await asyncio.wait_for(tls.first_record(), left())
        alpn = client_alpn(hello)
        if alpn is not None and b"postgresql" not in alpn:
            cw.write(ALERT_NO_APP_PROTOCOL)
            await cw.drain()
            cw.close()
            backend.drop()
            stats["refused-alpn"] += 1
            return
        await asyncio.wait_for(tls.handshake(hello), left())
    except ssl.SSLError:
        try:
            await tls.flush()                   # OpenSSL's alert, if it made one
        except ConnectionError:
            pass
        reset(cw) if tls.unread_after() else cw.close()
        backend.drop()
        stats["failed"] += 1
        return
    except (OSError, asyncio.TimeoutError):
        reset(cw) if tls.unread_after() else cw.close()
        backend.drop()
        stats["failed"] += 1
        return

    if first[0] == 0x16 and tls.obj.selected_alpn_protocol() != "postgresql":
        await tls.close()                       # PostgreSQL requires ALPN with direct TLS
        backend.drop()
        stats["failed"] += 1
        return

    # Inside TLS everything goes to the real PostgreSQL, as it arrives. pg-front only reads along
    # the StartupMessage for the role the client asks for.
    try:
        head = await asyncio.wait_for(tls.recv(), left())
        if not head:
            raise ConnectionError("closed")
        while startup_incomplete(head):
            d = await asyncio.wait_for(tls.recv(), left())
            if not d:
                break
            head += d
        ur, uw = await asyncio.wait_for(backend.secure(), left())
        uw.write(head)
        await uw.drain()
    except asyncio.TimeoutError:
        reset(cw) if tls.unread_after() else cw.close()      # as PostgreSQL's process exiting
        backend.drop()
        stats["failed"] += 1
        return
    except (OSError, asyncio.IncompleteReadError, ssl.SSLError):
        await tls.close()
        backend.drop()
        stats["failed"] += 1
        return
    if a.tunnel_user and startup_user(head) == a.tunnel_user.encode():
        await login_then_tunnel(tls, ur, uw, a, tctx)
        return
    stats["postgres-tls"] += 1
    await asyncio.gather(from_tls(tls, uw), to_tls(ur, tls))


def startup_incomplete(head):
    """True while a StartupMessage of a valid length is not complete yet."""
    if len(head) < 4:
        return True
    n = struct.unpack("!I", head[:4])[0]
    return 8 <= n <= 10000 and len(head) < n          # PostgreSQL's limits for the packet


def startup_user(head):
    """The user parameter of a protocol 3 StartupMessage, else None."""
    if len(head) < 8 or struct.unpack("!I", head[4:8])[0] != 196608:
        return None
    n = struct.unpack("!I", head[:4])[0]
    fields = head[8:n].split(b"\0")
    params = dict(zip(fields[0::2], fields[1::2]))
    return params.get(b"user")


async def login_then_tunnel(tls, ur, uw, a, tctx):
    """The tunnel role's login runs against the real PostgreSQL, passed through unchanged. Once it
    has answered AuthenticationOk and then ReadyForQuery, PostgreSQL gets a Terminate as from a
    client leaving, and what the client sends next is the tunnel. A failed login ends as
    PostgreSQL ends it."""
    switched = asyncio.Event()

    async def client_side():
        while True:
            d = await tls.recv()
            if not d:
                uw.close()                     # PostgreSQL sees the client leave and ends too
                return b""
            if switched.is_set():
                return d                       # the tunnel's first bytes
            uw.write(d)
            await uw.drain()

    reader = asyncio.create_task(client_side())
    buf, pos, authenticated = b"", 0, False
    try:
        while not switched.is_set():
            d = await asyncio.wait_for(ur.read(65536), 60)
            if not d:
                break
            buf += d
            if len(buf) > 1 << 16:
                raise ConnectionError("login too long")
            cut = None
            while len(buf) - pos >= 5:
                kind, n = buf[pos:pos + 1], struct.unpack("!I", buf[pos + 1:pos + 5])[0]
                if len(buf) - pos < 1 + n:
                    break
                if kind == b"R" and n >= 8 and buf[pos + 5:pos + 9] == b"\0\0\0\0":
                    authenticated = True
                pos += 1 + n
                if kind == b"Z" and authenticated:
                    cut = pos
                    break
            if cut is None:
                await tls.send(d)
            else:
                switched.set()
                await tls.send(d[:len(d) - (len(buf) - cut)])
        if not switched.is_set():              # failed login: PostgreSQL closed, so do we
            reader.cancel()
            uw.close()
            await tls.close()
            stats["postgres-tls"] += 1
            return
        uw.write(b"X\0\0\0\x04")              # Terminate
        await uw.drain()
        uw.close()
        first = await asyncio.wait_for(reader, POOLED_IDLE_MAX)
        if not first:
            raise ConnectionError("closed")
        if first == TERMINATE:                # a pool closing a connection it did not use
            await tls.exit()
            stats["tunnel-unused"] += 1
            return
        tr, tw = await connect(a.tunnel, tctx)
        tw.write(first)
        await tw.drain()
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, ssl.SSLError, struct.error):
        reader.cancel()
        uw.close()
        await tls.close()
        stats["failed"] += 1
        return
    stats["tunnel"] += 1
    merger = WindowMerger()             # Xray's server's flow-control messages (h2_window.py)
    await asyncio.gather(from_tls(tls, tw), to_tls(tr, tls, merger))
    stats["window-updates-in"] += merger.held
    stats["window-updates-out"] += merger.sent


async def report():
    while True:
        await asyncio.sleep(600)
        log.info("connections in the last 10 min: %s", stats)
        for k in stats:
            stats[k] = 0


async def main():
    p = argparse.ArgumentParser()
    p.add_argument("--listen", default="0.0.0.0:5432")
    p.add_argument("--cert", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--tunnel", default="127.0.0.1:8443", help="the exit's Xray inbound (TLS, h2)")
    p.add_argument("--tunnel-user", help="the role whose successful login opens the tunnel")
    p.add_argument("--postgres", default="127.0.0.1:55432",
                   help="the real PostgreSQL (ssl=on with the same certificate)")
    p.add_argument("--authentication-timeout", type=float, default=60,
                   help="seconds from the connection to a complete StartupMessage: the real "
                        "PostgreSQL's authentication_timeout")
    a = p.parse_args()
    sctx, tctx, bctx = server_context(a.cert, a.key), tunnel_context(), backend_context()
    host, port = a.listen.rsplit(":", 1)
    server = await asyncio.start_server(lambda r, w: handle(r, w, a, sctx, tctx, bctx), host, int(port))
    log.info("listening on %s, %s", a.listen, ssl.OPENSSL_VERSION)
    asyncio.create_task(report())
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    asyncio.run(main())
