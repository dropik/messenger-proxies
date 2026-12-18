#!/usr/bin/env python3
"""Parity tests (Docker): our two ends against the real programs, in the pinned images.

    python3 -m unittest -v test_parity          (or ./run.sh)

1. pg-tls's opening (SSLRequest) and ClientHello are byte for byte psql's, after masking the
   random value, session id and key shares (psql from the pinned postgres image, pg-tls in the
   pinned python image).
2. pg-front answers like PostgreSQL itself: the same throwaway PostgreSQL is probed directly and
   through pg-front (which forwards to it, as on the exit), and every server byte (as TLS records)
   and how each connection ends (FIN, reset, still open) must match:
   - wire probes: SSLRequest or direct TLS with various ALPN lists, garbage, a ClientHello in the
     same packet as the SSLRequest, HTTP or an HTTP/2 preface inside TLS, a wrong password;
   - psql with TLS, without, with direct TLS, with GSS encryption required (error texts);
   - openssl s_client: groups, TLS 1.2 ciphers, TLS 1.3 suites, ALPN (protocol, cipher, group,
     alerts);
   - nmap 7.98 (pinned in harness.py): service detection with every probe (-sV, intensity 9),
     and its TLS scripts (ssl-enum-ciphers: every cipher per TLS version and the grade;
     ssl-cert).
   - With PGTEST_SLOW=1 also an idle connection (PostgreSQL drops it after 60 s).
Run after changing pg_tls.py, pg_front.py, openssl-pg.cnf or any of the pinned images.
"""
import hashlib
import os
import random
import re
import socket
import ssl
import struct
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness as h                                  # noqa: E402

DB, FRONT, CATCH, DEAD = h.BASE, h.BASE + 1, h.BASE + 2, h.BASE + 9
STARTUP = h.STARTUP


def setUpModule():
    if not h.docker_available():
        raise unittest.SkipTest("docker is not available")


# --------------------------------------------------------------------------- wire probes

def wrong_password(p):
    p.s.sendall(h.SSL_REQUEST)
    p.recv()
    p.tls(["postgresql"], STARTUP)
    p.msg()                                                  # AuthenticationSASL
    first = b"n,,n=,r=" + b"A" * 24
    p.send(b"p", b"SCRAM-SHA-256\0" + struct.pack("!I", len(first)) + first)
    server_first = p.msg()[9:]
    nonce = dict(x.split(b"=", 1) for x in server_first.split(b","))[b"r"]
    p.send(b"p", b"c=biws,r=" + nonce + b",p=" + b"A" * 43 + b"=")


def ssl_then(p, alpn, after=b""):
    p.s.sendall(h.SSL_REQUEST)
    p.recv()
    p.tls(alpn, after)


WIRE = {
    "SSLRequest, ALPN postgresql, startup": lambda p: ssl_then(p, ["postgresql"], STARTUP),
    "SSLRequest, ALPN postgresql, HTTP/2 preface inside":
        lambda p: ssl_then(p, ["postgresql"], b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
    "SSLRequest, startup app, wrong password": wrong_password,
    "SSLRequest, ALPN h2,http/1.1": lambda p: ssl_then(p, ["h2", "http/1.1"]),
    "SSLRequest, ALPN h2+postgresql": lambda p: ssl_then(p, ["h2", "postgresql"], STARTUP),
    "SSLRequest, no ALPN, HTTP inside": lambda p: ssl_then(p, None, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
    "direct TLS, ALPN postgresql, startup": lambda p: p.tls(["postgresql"], STARTUP),
    "direct TLS, no ALPN": lambda p: p.tls(None),
    "direct TLS, ALPN h2": lambda p: p.tls(["h2"]),
    "SSLRequest, then 64 zero bytes": lambda p: (p.s.sendall(h.SSL_REQUEST), p.recv(), p.s.sendall(b"\0" * 64)),
    "SSLRequest + 64 zero bytes in one send": lambda p: p.s.sendall(h.SSL_REQUEST + b"\0" * 64),
    "SSLRequest + ClientHello in one send": lambda p: p.tls(["postgresql"], first=h.SSL_REQUEST),
    "direct, TLS header then zeros": lambda p: p.s.sendall(bytes.fromhex("1603010005") + b"\0" * 59),
    "raw: HTTP GET": lambda p: p.s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
    # TLS record headers that OpenSSL waits on, or refuses at once (found 2026-12-18: pg-front
    # waited for a whole record behind a header PostgreSQL's OpenSSL refuses)
    "direct, record header, 4 bytes only": lambda p: p.s.sendall(bytes.fromhex("16030100")),
    "direct, record incomplete": lambda p: p.s.sendall(bytes.fromhex("1603010010") + bytes(11)),
    "direct, record version 3.0, incomplete": lambda p: p.s.sendall(bytes.fromhex("1603000010") + bytes(11)),
    "direct, record version 3.9, incomplete": lambda p: p.s.sendall(bytes.fromhex("1603090010") + bytes(11)),
    "direct, record version 2.1, incomplete": lambda p: p.s.sendall(bytes.fromhex("1602010010") + bytes(11)),
    "direct, record version 0x9999, incomplete": lambda p: p.s.sendall(bytes.fromhex("1699990010") + bytes(11)),
    "direct, record version 0x9999, complete": lambda p: p.s.sendall(bytes.fromhex("1699990005") + bytes(5)),
    "direct, record 16000 B announced": lambda p: p.s.sendall(bytes.fromhex("1603013e80") + bytes(11)),
    "direct, record too long": lambda p: p.s.sendall(bytes.fromhex("1603014e20") + bytes(11)),
    "SSLRequest, then a bad record header": lambda p: (p.s.sendall(h.SSL_REQUEST), p.recv(),
                                                       p.s.sendall(bytes.fromhex("1699990010") + bytes(11))),
    "raw: app data record first": lambda p: p.s.sendall(bytes.fromhex("1703030005") + bytes(5)),
    "raw: CancelRequest": lambda p: p.s.sendall(struct.pack("!IIII", 16, 80877102, 1234, 5678)),
    "raw: GSSENCRequest": lambda p: p.s.sendall(struct.pack("!II", 8, 80877104)),
    "raw: plain StartupMessage": lambda p: p.s.sendall(STARTUP),
}


for _k in range(1, 7):                  # random bytes, the same for both (seeded)
    WIRE[f"raw: random 16 bytes #{_k}"] = (lambda b: lambda p: p.s.sendall(b))(random.Random(_k).randbytes(16))
WIRE["raw: random 16 bytes after 0x16"] = lambda p: p.s.sendall(b"\x16" + random.Random(99).randbytes(15))


def wire(port, probe):
    p = h.Probe(port)
    try:
        probe(p)
    except (OSError, ssl.SSLError) as e:
        p.note = p.note or f"client error {e.__class__.__name__}"
    p.drain()
    p.s.close()
    return f"{' '.join(h.records(p.got)) or '(nothing)'} | {p.end} | {p.note}"


# --------------------------------------------------------------------------- psql, s_client

PSQL = {
    "TLS (sslmode=require)": "sslmode=require",
    "no TLS (sslmode=disable)": "sslmode=disable",
    "direct TLS (sslnegotiation=direct)": "sslmode=require sslnegotiation=direct",
    "GSS encryption required": "gssencmode=require sslmode=disable",
    "TLS, channel binding required": "sslmode=require channel_binding=require",
}

S_CLIENT = {
    "defaults": "",
    "groups P-256": "-groups P-256",
    "groups P-384": "-groups P-384",
    "groups X25519MLKEM768": "-groups X25519MLKEM768",
    "TLS 1.2": "-tls1_2",
    "TLS 1.2 AES128-SHA": "-tls1_2 -cipher AES128-SHA",
    "TLS 1.2 ECDHE-RSA-CHACHA20-POLY1305": "-tls1_2 -cipher ECDHE-RSA-CHACHA20-POLY1305",
    "TLS 1.2 DES-CBC3-SHA": "-tls1_2 -cipher DES-CBC3-SHA@SECLEVEL=0",
    "TLS 1.3 AES-128-GCM": "-tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256",
    "TLS 1.3 CHACHA20": "-tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256",
    "ALPN postgresql": "-alpn postgresql",
    "ALPN h2": "-alpn h2",
}
S_CLIENT_LINES = re.compile(r"^(Protocol version|Ciphersuite|Negotiated TLS1.3 group|Peer Temp Key|Signature type|"
                            r"Hash used|ALPN protocol|CONNECTION ESTABLISHED)|:error:|alert|errno", re.I)


def psql(port, opts):
    _, out = h.run_once(h.IMAGES["postgres"], "psql",
                        f"hostaddr=127.0.0.1 port={port} user=app dbname=app connect_timeout=10 {opts}",
                        "-c", "select 1", env=["PGPASSWORD=wrong-password"])
    out = out.replace(str(port), "PORT")
    return " / ".join(line.split("failed: ")[-1] for line in out.strip().splitlines())


def s_client(port, opts):
    _, out = h.run_once(h.IMAGES["postgres"], "-c",
                        f"timeout 20 openssl s_client -brief -starttls postgres -connect 127.0.0.1:{port} {opts} "
                        "</dev/null 2>&1", entrypoint="sh")
    lines = [re.sub(r"^[0-9A-F]+:error:", "error:", ln.strip()) for ln in out.splitlines()
             if S_CLIENT_LINES.search(ln)]
    return " / ".join(lines) or out.strip()[-200:]


def nmap(port, args):
    """The port's part of nmap's report, with what changes between runs masked."""
    _, out = h.run_once(h.IMAGES["nmap"], "-Pn", "-n", *args, "-p", str(port), "127.0.0.1", timeout=900)
    lines, keep = [], False
    for ln in out.splitlines():
        if ln.startswith("PORT "):
            keep = True
        elif keep and (not ln.strip() or ln.startswith(("Service detection", "Nmap done", "MAC Address"))):
            break
        if keep:
            ln = ln.replace(str(port), "PORT")
            ln = re.sub(r"Time=[0-9A-F]+|D=\d+/\d+", "", ln)
            lines.append(" ".join(ln.split()))
    # script blocks ("| name: ..." to "|_ ...") in a fixed order: nmap prints them as they finish
    head = [ln for ln in lines if not ln.startswith("|")]
    blocks, cur = [], []
    for ln in (ln for ln in lines if ln.startswith("|")):
        cur.append(ln)
        if ln.startswith("|_"):                     # a block's last line
            blocks.append(cur)
            cur = []
    if cur:
        blocks.append(cur)
    return "\n".join(head + [ln for b in sorted(blocks) for ln in b]) or out[-500:]


def dhe_group(port):
    """The finite-field Diffie-Hellman group (p, g) the server sends in a TLS 1.2 DHE handshake."""
    _, out = h.run_once(h.IMAGES["postgres"], "-c",
                        f"timeout 20 openssl s_client -msg -starttls postgres -connect 127.0.0.1:{port} -tls1_2 "
                        "-cipher DHE-RSA-AES128-GCM-SHA256 </dev/null 2>&1", entrypoint="sh")
    m = re.search(r"<<< TLS 1.2, Handshake \[length [0-9a-f]+\], ServerKeyExchange\n((?:\s+[0-9a-f ]+\n)+)", out)
    if not m:
        return "no ServerKeyExchange: " + " / ".join(ln for ln in out.splitlines() if "error" in ln or "Cipher" in ln)
    b = bytes.fromhex("".join(m.group(1).split()))
    n = int.from_bytes(b[4:6], "big")
    p, rest = b[6:6 + n], b[6 + n:]
    g = rest[2:2 + int.from_bytes(rest[:2], "big")]
    return f"p ({len(p) * 8} bits) sha256 {hashlib.sha256(p).hexdigest()[:16]}, g {g.hex()}"


def both(f, *args):
    """f(DB, *args) and f(FRONT, *args) at the same time (nmap takes a while)."""
    res = {}
    ts = [threading.Thread(target=lambda port: res.__setitem__(port, f(port, *args)), args=(port,)) for port in (DB, FRONT)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return res[DB], res[FRONT]


NMAP = {
    "service detection (-sV, all probes)": ["-sV", "--version-intensity", "9"],
    "TLS: ciphers per version, certificate (ssl-enum-ciphers, ssl-cert)":
        ["-sV", "--script", "ssl-enum-ciphers,ssl-cert"],
}


class ParityTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        h.remove_all()
        cls.w = h.Workdir()
        try:
            cls.w.cert("server", "pg-01")
            h.start_postgres(cls.w, DB)
            h.start_pg_front(cls.w, FRONT, DB, DEAD)
        except Exception:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        h.remove_all()
        cls.w.cleanup()

    def compare(self, name, real, ours):
        self.assertEqual(ours, real, f"{name}\n  PostgreSQL: {real}\n  pg-front  : {ours}")

    def test_client_hello_matches_psql(self):
        catcher = h.HelloCatcher(CATCH)
        try:
            h.run_once(h.IMAGES["postgres"], "psql",
                       f"hostaddr=127.0.0.1 port={CATCH} user=app dbname=app sslmode=require connect_timeout=5",
                       "-c", "select 1")
            h.run_once(h.IMAGES["pg-tls"], *h.pg_tls_args(DEAD, f"127.0.0.1:{CATCH}", local=False,
                                                          extra=["--check"]),
                       volumes=h.pg_tls_volumes(self.w))
            end = time.time() + 10
            while len(catcher.got) < 2 and time.time() < end:
                time.sleep(0.2)
        finally:
            catcher.close()
        self.assertEqual(len(catcher.got), 2, "did not catch both ClientHellos")
        (o1, psql_hello), (o2, ours) = catcher.got
        self.assertEqual(o1, h.SSL_REQUEST)
        self.assertEqual(o2, h.SSL_REQUEST)
        m1, e1 = h.mask_client_hello(psql_hello)
        m2, e2 = h.mask_client_hello(ours)
        self.assertEqual(e2, e1, "extensions differ")
        self.assertEqual(len(ours), len(psql_hello), "ClientHello length differs")
        self.assertEqual(m2, m1, "ClientHello differs after masking random values")
        self.assertNotIn(0, e1, "psql sent SNI: connecting by address should not")

    def test_wire_probes(self):
        for name, probe in WIRE.items():
            with self.subTest(name):
                self.compare(name, wire(DB, probe), wire(FRONT, probe))

    def test_psql(self):
        for name, opts in PSQL.items():
            with self.subTest(name):
                self.compare(name, psql(DB, opts), psql(FRONT, opts))

    def test_s_client(self):
        for name, opts in S_CLIENT.items():
            with self.subTest(name):
                self.compare(name, s_client(DB, opts), s_client(FRONT, opts))

    def test_dhe_group(self):
        self.compare("TLS 1.2 DHE: the server's group", dhe_group(DB), dhe_group(FRONT))

    def test_nmap(self):
        for name, args in NMAP.items():
            with self.subTest(name):
                real, ours = both(nmap, args)
                self.assertIn("PORT/tcp open", real)         # (nmap 7.98 calls PostgreSQL with TLS ssl/unknown)
                self.compare(name, real, ours)

    @unittest.skipUnless(os.environ.get("PGTEST_SLOW"), "set PGTEST_SLOW=1 (takes over a minute)")
    def test_idle_connection(self):
        def idle(port):
            p = h.Probe(port)
            t = time.time()
            p.drain(wait=75)
            return f"{p.end} after {round(time.time() - t, -1):.0f} s, {len(p.got)} B"
        self.compare("connect, send nothing", idle(DB), idle(FRONT))


if __name__ == "__main__":
    unittest.main(verbosity=2)
