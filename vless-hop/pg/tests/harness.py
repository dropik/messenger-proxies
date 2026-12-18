"""Shared pieces of the Docker tests (test_parity.py, test_e2e.py).

Everything runs on 127.0.0.1 with the host network, in throwaway containers named pgtest-*,
with throwaway keys and passwords made here; nothing from a live configuration is read. The
images are the ones pinned in the compose files, so a test run checks exactly what would be
deployed. Ports: PGTEST_PORT_BASE (default 56400) and the next 39.

Needs: docker (PGTEST_DOCKER="sudo docker" if the user is not in the docker group), openssl,
Python 3.11+.
"""
import hashlib
import json
import os
import re
import shlex
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PG_DIR = os.path.dirname(HERE)                               # vless-hop/pg
REPO = os.path.dirname(os.path.dirname(PG_DIR))
DOCKER = shlex.split(os.environ.get("PGTEST_DOCKER", "docker"))
BASE = int(os.environ.get("PGTEST_PORT_BASE", "56400"))
PREFIX = "pgtest-"
SSL_REQUEST = struct.pack("!II", 8, 80877103)
TUNNEL_USER = "app"


def read_json(path):
    with open(os.path.join(REPO, path), encoding="utf-8") as f:
        return json.load(f)


def compose_image(path, service):
    """The image line of `service` in a compose file (they pin exact versions)."""
    with open(os.path.join(REPO, path), encoding="utf-8") as f:
        text = f.read()
    m = re.search(rf"^  {re.escape(service)}:\n(?:    .*\n)*?    image: (\S+)", text, re.M)
    if not m:
        raise RuntimeError(f"no image for {service} in {path}")
    return m.group(1)


IMAGES = {
    "pg-tls": compose_image("vless-relay/docker-compose.yml", "pg-tls"),
    "xray": compose_image("vless-relay/docker-compose.yml", "vless-relay"),
    "pg-front": compose_image("vless-hop/pg/exit/docker-compose.yml", "pg-front"),
    "postgres": compose_image("vless-hop/pg/exit/docker-compose.yml", "pg-db"),
    "nmap": "instrumentisto/nmap:7.98",                     # pinned here: only the tests use it
}


def docker_available():
    try:
        return subprocess.run(DOCKER + ["info"], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def docker(*args, check=True, timeout=300, input=None):
    r = subprocess.run(DOCKER + list(args), capture_output=True, text=True, timeout=timeout, input=input)
    if check and r.returncode:
        raise RuntimeError(f"docker {args[0]} failed: {(r.stderr or r.stdout)[-500:]}")
    return r


def run_container(name, image, *args, env=(), volumes=(), entrypoint=None):
    cmd = ["run", "-d", "--name", PREFIX + name, "--network", "host"]
    for e in env:
        cmd += ["-e", e]
    for v in volumes:
        cmd += ["-v", v]
    if entrypoint:
        cmd += ["--entrypoint", entrypoint]
    docker(*cmd, image, *args)


def run_once(image, *args, env=(), volumes=(), entrypoint=None, timeout=120):
    """A short-lived container; returns (exit code, stdout + stderr)."""
    cmd = ["run", "--rm", "--network", "host"]
    for e in env:
        cmd += ["-e", e]
    for v in volumes:
        cmd += ["-v", v]
    if entrypoint:
        cmd += ["--entrypoint", entrypoint]
    r = docker(*cmd, image, *args, check=False, timeout=timeout)
    return r.returncode, r.stdout + r.stderr


def logs(name):
    r = docker("logs", PREFIX + name, check=False)
    return r.stdout + r.stderr


def remove_all():
    names = docker("ps", "-aq", "--filter", f"name=^{PREFIX}", check=False).stdout.split()
    if names:
        docker("rm", "-f", *names, check=False)


def wait_log(name, text, timeout=60):
    """Wait for a line in a container's log: a test connection to pg-tls's port would take one
    of its pooled connections (and to pg-front's or Xray's, would show in their counts)."""
    end = time.time() + timeout
    while time.time() < end:
        if text in logs(name):
            return
        time.sleep(0.3)
    raise RuntimeError(f"{name}: no '{text}' after {timeout} s:\n" + logs(name)[-1500:])


class Workdir:
    """Throwaway keys, passwords and configs, readable by the containers."""

    def __init__(self):
        self.path = tempfile.mkdtemp(prefix="pgtest-")
        os.chmod(self.path, 0o755)

    def file(self, name, content, mode=0o644):
        p = os.path.join(self.path, name)
        with open(p, "w" if isinstance(content, str) else "wb") as f:
            f.write(content)
        os.chmod(p, mode)
        return p

    def cert(self, name, cn):
        """RSA 2048 self-signed, as exit/setup.sh and relay-setup.sh make them; returns the pin."""
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "30",
                        "-subj", f"/CN={cn}", "-addext", f"subjectAltName=DNS:{cn}",
                        "-keyout", os.path.join(self.path, name + ".key"),
                        "-out", os.path.join(self.path, name + ".crt")],
                       check=True, capture_output=True)
        for ext in (".key", ".crt"):
            os.chmod(os.path.join(self.path, name + ext), 0o644)
        with open(os.path.join(self.path, name + ".crt")) as f:
            der = ssl.PEM_cert_to_DER_cert(f.read())
        pin = hashlib.sha256(der).hexdigest()
        self.file(name + ".sha256", pin + "\n")
        return pin

    def cleanup(self):
        shutil.rmtree(self.path, ignore_errors=True)


def start_postgres(w, port, cert="server", max_connections=20):
    """PostgreSQL as on the exit (exit/docker-compose.yml, pg-db): scram-sha-256 for every
    connection, ssl=on with pg-front's certificate, the tunnel role made by initdb/tunnel-role.sh.
    The key is copied in for the postgres user (it must own it), so no root is needed here."""
    w.file("pg-password", os.urandom(24).hex() + "\n")
    tunnel_pw = os.urandom(24).hex()
    w.file("tunnel-password", tunnel_pw + "\n")
    run_container(
        "db", IMAGES["postgres"], "-c",
        f"install -o postgres -m 600 /w/{cert}.key /tmp/server.key && exec docker-entrypoint.sh postgres "
        f"-c listen_addresses=127.0.0.1 -c port={port} -c shared_buffers=32MB -c max_connections={max_connections} "
        f"-c ssl=on -c ssl_cert_file=/w/{cert}.crt -c ssl_key_file=/tmp/server.key",
        entrypoint="bash",
        env=["POSTGRES_PASSWORD_FILE=/run/secrets/pg-password", "POSTGRES_INITDB_ARGS=--auth=scram-sha-256",
             f"TUNNEL_USER={TUNNEL_USER}"],
        volumes=[f"{w.path}:/w:ro", f"{w.path}/pg-password:/run/secrets/pg-password:ro",
                 f"{w.path}/tunnel-password:/run/secrets/tunnel-password:ro",
                 f"{PG_DIR}/exit/initdb/tunnel-role.sh:/docker-entrypoint-initdb.d/tunnel-role.sh:ro"])
    end = time.time() + 120
    while time.time() < end:
        r = docker("exec", PREFIX + "db", "pg_isready", "-q", "-h", "127.0.0.1", "-p", str(port), check=False)
        if r.returncode == 0:
            break
        time.sleep(1)
    else:
        raise RuntimeError("PostgreSQL did not start:\n" + logs("db")[-1500:])
    if "tunnel role ready" not in logs("db"):
        raise RuntimeError("tunnel role not made:\n" + logs("db")[-1500:])
    return tunnel_pw


def start_pg_front(w, port, postgres_port, tunnel_port, cert="server"):
    """pg-front as in exit/docker-compose.yml."""
    run_container(
        "front", IMAGES["pg-front"], "python3", "-u", "/pg_front.py", "--listen", f"127.0.0.1:{port}",
        "--cert", f"/w/{cert}.crt", "--key", f"/w/{cert}.key", "--tunnel", f"127.0.0.1:{tunnel_port}",
        "--postgres", f"127.0.0.1:{postgres_port}", "--tunnel-user", TUNNEL_USER,
        env=["OPENSSL_CONF=/openssl-pg.cnf"],
        volumes=[f"{w.path}:/w:ro", f"{PG_DIR}/pg_front.py:/pg_front.py:ro",
                 f"{PG_DIR}/h2_window.py:/h2_window.py:ro", f"{PG_DIR}/openssl-pg.cnf:/openssl-pg.cnf:ro"])
    wait_log("front", "listening on")


def pg_tls_args(listen, upstream, pin_file="/w/server.sha256", password_file="/w/tunnel-password", local=True,
                extra=()):
    """pg-tls's command as in vless-relay/docker-compose.yml (minus --watch-netns)."""
    a = ["python3", "-u", "/pg_tls.py", "--listen", f"127.0.0.1:{listen}", "--upstream", upstream,
         "--pin-file", pin_file, "--db-user", TUNNEL_USER, "--db-password-file", password_file,
         "--instant-replies", "--schedule", "120-220"]
    if local:
        a += ["--local-cert", "/w/local.crt", "--local-key", "/w/local.key"]
    return a + list(extra)


def pg_tls_volumes(w):
    return [f"{w.path}:/w:ro", f"{PG_DIR}/pg_tls.py:/pg_tls.py:ro", f"{PG_DIR}/h2_window.py:/h2_window.py:ro"]


def start_pg_tls(w, name, listen, upstream, **kw):
    run_container(name, IMAGES["pg-tls"], *pg_tls_args(listen, upstream, **kw), volumes=pg_tls_volumes(w))
    wait_log(name, "listening on")


# ------------------------------------------------------------------------- probing a server

STARTUP = (lambda b: struct.pack("!I", len(b) + 4) + b)(struct.pack("!I", 196608) + b"user\0app\0database\0app\0\0")


def records(b):
    """Server bytes as 'S' and TLS records (alerts in full, others by type and size)."""
    out, p = [], 0
    if b[:1] in (b"S", b"N"):
        out, p = [b[:1].decode()], 1
    while p + 5 <= len(b) and b[p] in (20, 21, 22, 23):
        n = struct.unpack("!H", b[p + 3:p + 5])[0]
        rec = b[p:p + 5 + n]
        name = {20: "ccs", 21: "alert", 22: "hs", 23: "app"}[b[p]]
        out.append(f"{name}{n}" + (f"[{rec.hex()}]" if b[p] == 21 else ""))
        p += 5 + n
    if p < len(b):
        out.append(f"raw{len(b) - p}[{b[p:p + 48].hex()}]")
    return out


class Probe:
    WAIT = 2.0

    def __init__(self, port):
        self.t0 = time.monotonic()
        self.s = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.got, self.end, self.note, self.end_time = b"", None, "", None

    def recv(self, wait=None):
        self.s.settimeout(wait or self.WAIT)
        try:
            d = self.s.recv(65536)
            if not d and not self.end:
                self.end, self.end_time = "FIN", time.monotonic() - self.t0
            self.got += d
            return d
        except socket.timeout:
            return None
        except ConnectionResetError:
            if not self.end:
                self.end, self.end_time = "RST", time.monotonic() - self.t0
            return b""

    def drain(self, wait=None):
        while self.end is None and self.recv(wait) is not None:
            pass
        if self.end is None:
            self.end = "open"

    def tls(self, alpn, after=b"", first=b""):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        if alpn:
            ctx.set_alpn_protocols(alpn)
        inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
        o = ctx.wrap_bio(inc, out)
        first_flight, skipped = True, False
        while True:
            try:
                o.do_handshake()
                break
            except ssl.SSLWantReadError:
                data = out.read()
                if data:
                    self.s.sendall((first + data) if first_flight else data)
                    first_flight = False
                d = self.recv()
                if not d:
                    self.note = "handshake failed (closed)"
                    return
                if first and not skipped and d[:1] == b"S":
                    d, skipped = d[1:], True
                inc.write(d)
            except ssl.SSLError as e:
                self.note = f"handshake failed: {e.reason}"
                return
        data = out.read()
        if data:
            self.s.sendall(data)
        self.note = f"alpn={o.selected_alpn_protocol()}"
        if after:
            o.write(after)
            self.s.sendall(out.read())
        self.obj, self.inc, self.out = o, inc, out

    # inside an established TLS session
    def msg(self):
        buf = b""
        while True:
            try:
                buf += self.obj.read(65536)
                if len(buf) >= 5 and len(buf) >= 1 + struct.unpack("!I", buf[1:5])[0]:
                    return buf
            except ssl.SSLWantReadError:
                d = self.recv()
                if not d:
                    return buf
                self.inc.write(d)

    def send(self, kind, body):
        self.obj.write(kind + struct.pack("!I", len(body) + 4) + body)
        self.s.sendall(self.out.read())


# ------------------------------------------------------------------------- the TLS recorder

class Conn:
    def __init__(self, n, t0):
        self.n, self.t0 = n, t0
        self.records = []           # (time, "c"|"s", content type, length of the record body)
        self.plain = {"c": b"", "s": b""}   # plaintext bytes before TLS (SSLRequest, 'S')
        self.closed = {}            # "c"|"s" -> (time, "fin"|"rst")

    def tls(self, d=None):
        return [r for r in self.records if d is None or r[1] == d]


class _Parser:
    def __init__(self, conn, d):
        self.c, self.d, self.buf, self.started = conn, d, b"", False

    def feed(self, data, now):
        self.buf += data
        if not self.started:
            if self.d == "c" and self.buf[:1] != b"\x16":           # SSLRequest (or plaintext)
                if len(self.buf) < 8:
                    return
                self.c.plain["c"] += self.buf[:8]
                self.buf = self.buf[8:]
                if self.c.plain["c"] != SSL_REQUEST:
                    self.c.plain["c"] += self.buf
                    self.buf = b""
                    self.started = None                             # not PostgreSQL TLS: stop
                    return
            elif self.d == "s" and self.buf[:1] in (b"S", b"N"):
                self.c.plain["s"] += self.buf[:1]
                self.buf = self.buf[1:]
            if not self.buf:
                return
            self.started = True
        if self.started is None:
            return
        while len(self.buf) >= 5:
            n = struct.unpack("!H", self.buf[3:5])[0]
            if len(self.buf) < 5 + n:
                break
            self.c.records.append((now, self.d, self.buf[0], n))
            self.buf = self.buf[5 + n:]


class _Line:
    """Passes data on to `dst` after `delay` s (at once without one), in order; the server's
    records are noted when passed on, as the client sees them."""

    def __init__(self, dst, parser, delay):
        self.dst, self.parser, self.delay = dst, parser, delay
        if delay:
            import queue
            self.q = queue.Queue()
            threading.Thread(target=self._run, daemon=True).start()

    def put(self, item):
        if self.delay:
            self.q.put((time.monotonic() + self.delay, item))
        else:
            self._send(item)

    def _run(self):
        while True:
            due, item = self.q.get()
            time.sleep(max(0.0, due - time.monotonic()))
            if self._send(item) is False:
                return

    def _send(self, item):
        try:
            if item == "fin":
                self.dst.shutdown(socket.SHUT_WR)
                return False
            if item == "rst":
                self.dst.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                self.dst.close()
                return False
            if self.parser:
                self.parser.feed(item, time.monotonic())
            self.dst.sendall(item)
        except OSError:
            return False


class Recorder:
    """A TCP relay between pg-tls (or psql) and pg-front that notes every TLS record's direction,
    type, length and time, and how each side closed. Half-closes and resets are passed on.

    With `delay` (seconds) it is also a delay line: everything is passed on that much later in
    each direction, as over a path with a round trip of 2 * delay. Times are then as an observer
    on the client's side sees them: records from the client when sent, from the server when they
    arrive."""

    def __init__(self, listen, upstream, delay=0.0):
        self.upstream, self.delay = upstream, delay
        self.conns, self.t0 = [], time.monotonic()
        self.lock = threading.Lock()
        self.socks = []
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", listen))
        self.srv.listen(64)
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                a, _ = self.srv.accept()
            except OSError:
                return
            try:
                b = socket.create_connection(("127.0.0.1", self.upstream), timeout=5)
                b.settimeout(None)
            except OSError:
                a.close()
                continue
            self.socks += [a, b]
            for s in (a, b):
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            with self.lock:
                c = Conn(len(self.conns), time.monotonic())
                self.conns.append(c)
            threading.Thread(target=self._copy, args=(a, b, c, "c"), daemon=True).start()
            threading.Thread(target=self._copy, args=(b, a, c, "s"), daemon=True).start()

    def _copy(self, src, dst, c, d):
        p = _Parser(c, d)
        out = _Line(dst, p if d == "s" else None, self.delay)
        try:
            while True:
                data = src.recv(65536)
                now = time.monotonic()
                if not data:
                    c.closed[d] = (now + (self.delay if d == "s" else 0), "fin")
                    out.put("fin")
                    return
                if d == "c":
                    p.feed(data, now)
                out.put(data)
        except ConnectionResetError:
            c.closed[d] = (time.monotonic(), "rst")
            out.put("rst")
        except OSError:
            c.closed.setdefault(d, (time.monotonic(), "error"))
            out.put("rst")

    def close(self):
        self.srv.close()
        for s in self.socks:
            try:
                s.close()
            except OSError:
                pass


def mask_client_hello(rec):
    """A ClientHello record with random, session id and key shares zeroed; (bytes, extensions)."""
    b = bytearray(rec)
    p = 5 + 4 + 2
    b[p:p + 32] = bytes(32)
    p += 32
    sid = b[p]
    b[p + 1:p + 1 + sid] = bytes(sid)
    p += 1 + sid
    p += 2 + struct.unpack("!H", b[p:p + 2])[0]
    p += 1 + b[p]
    end = p + 2 + struct.unpack("!H", b[p:p + 2])[0]
    p += 2
    exts = []
    while p < end:
        t, n = struct.unpack("!HH", b[p:p + 4])
        exts.append(t)
        if t == 51:                                         # key_share
            q = p + 4 + 2
            while q < p + 4 + n:
                _, kl = struct.unpack("!HH", b[q:q + 4])
                b[q + 4:q + 4 + kl] = bytes(kl)
                q += 4 + kl
        p += 4 + n
    return bytes(b), exts


class HelloCatcher:
    """Answers 'S' to an SSLRequest and keeps the opening and the first TLS record, then closes."""

    def __init__(self, port):
        self.got = []
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", port))
        self.srv.listen(8)
        threading.Thread(target=self._run, daemon=True).start()

    def _recv(self, c, n):
        b = b""
        while len(b) < n:
            x = c.recv(n - len(b))
            if not x:
                raise EOFError
            b += x
        return b

    def _run(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            c.settimeout(10)
            try:
                opening = self._recv(c, 8)
                if opening == SSL_REQUEST:
                    c.sendall(b"S")
                    hdr = self._recv(c, 5)
                    self.got.append((opening, hdr + self._recv(c, struct.unpack("!H", hdr[3:5])[0])))
                else:                                       # a plaintext StartupMessage
                    n = struct.unpack("!I", opening[:4])[0]
                    self.got.append((opening + self._recv(c, n - 8), b""))
            except (OSError, EOFError):
                pass
            c.close()

    def close(self):
        self.srv.close()
