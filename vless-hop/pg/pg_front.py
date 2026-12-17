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

Inside TLS, the first bytes decide:

  HTTP/2 connection preface  -> our tunnel: the stream goes into a TLS connection to the exit's
                                existing Xray inbound (ALPN h2), unchanged.
  anything else              -> a real PostgreSQL server (local), which answers in its own words:
                                password challenge, "password authentication failed". pg-front
                                reaches it over TLS (SSLRequest) and it uses the same certificate,
                                so it offers SCRAM-SHA-256-PLUS as a real server with TLS does, and
                                the channel binding (a hash of the certificate) checks out.

Any other opening (plain StartupMessage, GSSENCRequest, CancelRequest, garbage) goes to the real
PostgreSQL as it is. No addresses are logged.
"""
import argparse
import asyncio
import logging
import socket
import ssl
import struct

SSL_REQUEST = 80877103
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
# What PostgreSQL 18 (OpenSSL 3.5) sends when the client's ALPN list lacks "postgresql":
# a plaintext fatal alert, no_application_protocol (120).
ALERT_NO_APP_PROTOCOL = bytes.fromhex("15030300020278")
log = logging.getLogger("pg-front")
stats = {"tunnel": 0, "postgres-tls": 0, "postgres-raw": 0, "refused-alpn": 0, "failed": 0}


def server_context(cert, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    ctx.set_ciphers("HIGH:MEDIUM:+3DES:!aNULL")       # PostgreSQL's ssl_ciphers default
    ctx.options |= ssl.OP_CIPHER_SERVER_PREFERENCE     # ssl_prefer_server_ciphers = on
    ctx.options |= ssl.OP_NO_TICKET                    # PostgreSQL turns tickets off
    ctx.num_tickets = 0
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2       # ssl_min_protocol_version default
    ctx.set_alpn_protocols(["postgresql"])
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
        """Gather the first TLS record (the ClientHello) before OpenSSL sees anything."""
        buf = self.pre
        while len(buf) < 5 or (buf[0] == 0x16 and len(buf) < 5 + struct.unpack("!H", buf[3:5])[0]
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
                self.eof = True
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


async def connect(addr, tls=None):
    host, port = addr.rsplit(":", 1)
    r, w = await asyncio.wait_for(asyncio.open_connection(host, int(port), ssl=tls), 10)
    nodelay(w)
    return r, w


async def connect_pg_tls(addr, ctx):
    """The local PostgreSQL over TLS, opened the way libpq does; plain if it has TLS off."""
    r, w = await connect(addr)
    w.write(struct.pack("!II", 8, SSL_REQUEST))
    await w.drain()
    answer = await asyncio.wait_for(r.readexactly(1), 10)
    if answer == b"S":
        await asyncio.wait_for(w.start_tls(ctx), 10)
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


async def to_tls(reader, tls):
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            await tls.send(data)
    except (ConnectionError, ssl.SSLError):
        pass
    finally:
        await tls.close()


async def handle(cr, cw, a, sctx, tctx, bctx):
    try:
        nodelay(cw)
        first = await asyncio.wait_for(cr.readexactly(8), 60)
        length, code = struct.unpack("!II", first)
        if length == 8 and code == SSL_REQUEST:
            cw.write(b"S")
            await cw.drain()
            pre = first[8:]
        elif first[0] == 0x16:
            pre = first
        else:
            ur, uw = await connect(a.postgres)
            uw.write(first)
            await uw.drain()
            stats["postgres-raw"] += 1
            await asyncio.gather(pipe(cr, uw), pipe(ur, cw))
            return
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
        stats["failed"] += 1
        cw.close()
        return

    # Bytes that came with the opening are buffered by PostgreSQL too (they never cause a reset).
    pre += bytes(cr._buffer)                    # StreamReader's buffer: no public way to take it
    cr._buffer.clear()
    tls = TLS(sctx, cr, cw, pre)
    try:
        hello = await asyncio.wait_for(tls.first_record(), 60)
        alpn = client_alpn(hello)
        if alpn is not None and b"postgresql" not in alpn:
            cw.write(ALERT_NO_APP_PROTOCOL)
            await cw.drain()
            cw.close()
            stats["refused-alpn"] += 1
            return
        await asyncio.wait_for(tls.handshake(hello), 30)
    except ssl.SSLError:
        try:
            await tls.flush()                   # OpenSSL's alert, if it made one
        except ConnectionError:
            pass
        reset(cw) if tls.unread_after() else cw.close()
        stats["failed"] += 1
        return
    except (OSError, asyncio.TimeoutError):
        cw.close()
        stats["failed"] += 1
        return

    if first[0] == 0x16 and tls.obj.selected_alpn_protocol() != "postgresql":
        await tls.close()                       # PostgreSQL requires ALPN with direct TLS
        stats["failed"] += 1
        return

    try:
        buf = b""
        while len(buf) < len(PREFACE) and PREFACE.startswith(buf[:len(PREFACE)]):
            d = await asyncio.wait_for(tls.recv(), 60)
            if not d:
                raise ConnectionError("closed")
            buf += d
        if buf.startswith(PREFACE):
            kind = "tunnel"
            ur, uw = await connect(a.tunnel, tctx)
        else:
            kind = "postgres-tls"
            ur, uw = await connect_pg_tls(a.postgres, bctx)
        uw.write(buf)
        await uw.drain()
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, ssl.SSLError):
        await tls.close()
        stats["failed"] += 1
        return
    stats[kind] += 1
    await asyncio.gather(from_tls(tls, uw), to_tls(ur, tls))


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
    p.add_argument("--postgres", default="127.0.0.1:55432",
                   help="the real PostgreSQL (ssl=on with the same certificate)")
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
