#!/usr/bin/env python3
"""pg-front: the exit side of the PostgreSQL disguise.

Listens where the hop forwards to. Before TLS it behaves like PostgreSQL for the one opening
our relay uses: SSLRequest -> 'S', then a TLS handshake made by OpenSSL with PostgreSQL's
server settings (ssl_ciphers HIGH:MEDIUM:+3DES:!aNULL, server cipher preference, no session
tickets, TLS 1.2 minimum, ALPN "postgresql"). Inside TLS, it looks at the first bytes:

  HTTP/2 connection preface  -> our tunnel: the stream goes into a TLS connection to the exit's
                                existing Xray inbound (ALPN h2), unchanged.
  anything else              -> a real PostgreSQL server (plain TCP, local), which answers in its
                                own words: password challenge, "password authentication failed".

Any other opening (plain StartupMessage, GSSENCRequest, CancelRequest, direct TLS) goes to the
real PostgreSQL as it is, so every case gets real behaviour. No addresses are logged.
"""
import argparse
import asyncio
import logging
import socket
import ssl
import struct

SSL_REQUEST = 80877103
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
log = logging.getLogger("pg-front")
stats = {"tunnel": 0, "postgres-tls": 0, "postgres-raw": 0, "failed": 0}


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


async def pipe(reader, writer):
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, ssl.SSLError, asyncio.IncompleteReadError):
        pass
    finally:
        writer.close()


async def connect(addr, tls=None):
    host, port = addr.rsplit(":", 1)
    r, w = await asyncio.wait_for(asyncio.open_connection(host, int(port), ssl=tls,
                                                          server_hostname=None if tls else None), 10)
    nodelay(w)
    return r, w


async def handle(cr, cw, a, sctx, tctx):
    kind = "failed"
    try:
        nodelay(cw)
        first = await asyncio.wait_for(cr.readexactly(8), 60)
        length, code = struct.unpack("!II", first)
        if length == 8 and code == SSL_REQUEST:
            cw.write(b"S")
            await cw.drain()
            await asyncio.wait_for(cw.start_tls(sctx), 30)
            buf = b""
            while len(buf) < len(PREFACE) and PREFACE.startswith(buf):
                chunk = await asyncio.wait_for(cr.read(len(PREFACE) - len(buf)), 60)
                if not chunk:
                    raise ConnectionError("closed")
                buf += chunk
            if buf == PREFACE:
                kind = "tunnel"
                ur, uw = await connect(a.tunnel, tctx)
            else:
                kind = "postgres-tls"
                ur, uw = await connect(a.postgres)
        else:
            kind, buf = "postgres-raw", first
            ur, uw = await connect(a.postgres)
        uw.write(buf)
        await uw.drain()
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, ssl.SSLError, struct.error):
        stats["failed"] += 1
        cw.close()
        return
    stats[kind] += 1
    await asyncio.gather(pipe(cr, uw), pipe(ur, cw))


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
    p.add_argument("--postgres", default="127.0.0.1:55432", help="the real PostgreSQL (plain)")
    a = p.parse_args()
    sctx, tctx = server_context(a.cert, a.key), tunnel_context()
    host, port = a.listen.rsplit(":", 1)
    server = await asyncio.start_server(lambda r, w: handle(r, w, a, sctx, tctx), host, int(port))
    log.info("listening on %s, %s", a.listen, ssl.OPENSSL_VERSION)
    asyncio.create_task(report())
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    asyncio.run(main())
