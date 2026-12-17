#!/usr/bin/env python3
"""pg-tls: the relay side of the PostgreSQL disguise.

Accepts plain TCP on a local port (Xray's hop outbound dials it, without TLS) and, for each
connection, opens a connection to the hop that starts exactly like a PostgreSQL client with
TLS: SSLRequest (8 bytes), the server's 'S', then a TLS handshake made by OpenSSL with the
settings libpq uses (OpenSSL's default ciphers and groups, TLS 1.2 minimum, ALPN
"postgresql", no SNI when connecting by IP). The server is authenticated by the SHA-256 of
its certificate (a pin), not by name. Then bytes are piped both ways.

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
nothing on the wire: a connection whose data stays unacknowledged for 30 s is dropped.
"""
import argparse
import asyncio
import hashlib
import logging
import os
import socket
import ssl
import struct

SSL_REQUEST = struct.pack("!II", 8, 80877103)
CLIENT_RECORD = 8196            # plaintext per TLS record toward the server (libpq's size)
USER_TIMEOUT_MS = 30000
log = logging.getLogger("pg-tls")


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


async def pipe(reader, writer, record=0):
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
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


async def handle(lr, lw, a, ctx, pin, lctx):
    peer = None
    try:
        nodelay(lw)
        if lctx:
            await asyncio.wait_for(lw.start_tls(lctx), 10)
        r, w = await asyncio.wait_for(asyncio.open_connection(a.host, a.port), 10)
        peer = w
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
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, ssl.SSLError) as e:
        log.warning("upstream failed: %s", e.__class__.__name__ if not str(e) else e)
        lw.close()
        if peer:
            peer.close()
        return
    await asyncio.gather(pipe(lr, w, CLIENT_RECORD), pipe(r, lw))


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
    p.add_argument("--upstream", required=True, help="HOST:PORT of the hop")
    p.add_argument("--pin-file", help="file with the hex SHA-256 of the server certificate (DER)")
    p.add_argument("--sni", default="", help="server name to send; empty = none, as psql by IP")
    p.add_argument("--local-cert", help="unwrap TLS from the local side (Xray) with this cert")
    p.add_argument("--local-key")
    p.add_argument("--watch-netns", action="store_true",
                   help="exit when the network namespace is gone (when sharing vless-relay's)")
    a = p.parse_args()
    a.host, a.port = a.upstream.rsplit(":", 1)
    pin = open(a.pin_file).read().strip().lower() if a.pin_file else None
    if not pin:
        log.warning("no pin: the server is not authenticated (testing only)")
    ctx = client_context()
    lctx = local_context(a.local_cert, a.local_key) if a.local_cert else None
    lhost, lport = a.listen.rsplit(":", 1)
    server = await asyncio.start_server(lambda r, w: handle(r, w, a, ctx, pin, lctx), lhost, int(lport))
    log.info("listening on %s, %s", a.listen, ssl.OPENSSL_VERSION)   # no addresses in the log
    if a.watch_netns:
        asyncio.create_task(watch_netns())
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    asyncio.run(main())
