"""Merge HTTP/2 flow-control messages inside the PostgreSQL disguise.

Go's HTTP/2 (in Xray) has the receiving side send a WINDOW_UPDATE ("send me more") after every
few KB it reads: a steady stream of small TLS records against the direction of a transfer,
where a PostgreSQL client receiving a large result, or a server receiving an upload, stays
silent. pg-tls (for what Xray's client sends) and pg-front (for what Xray's server sends) run
the receiver's outgoing HTTP/2 through a WindowMerger:

- WINDOW_UPDATE frames are held, and their increments added up per stream;
- the sums go out in front of the next other frame the receiver sends (so frames keep their
  order), or as soon as a share of a window is owed on a stream or on the connection: 1/8
  (at most 512 KB) of a window over 1 MB, 1/16 of a smaller one.

It only delays what the receiver granted and never grants more. Holding back shrinks what the
sender may have in flight by that share: with Xray's server's 1 MB windows, holding a quarter
slowed uploads over the hop by about 20 %, an eighth by about 12 %; Xray's client's 4 MB
windows leave downloads unaffected at an eighth. Window sizes come from the receiver's own SETTINGS
(INITIAL_WINDOW_SIZE) and its largest single increments. Frames are parsed by their 9-byte
headers only; other frames pass through as they arrive, payloads included, without waiting.

pg-tls also uses it for instant replies (WindowMerger(ping=...), PingAckStripper): a PING in
front of a client frame that follows quiet, more while the server's answer is outstanding, and
the server's PING ACKs to them removed (see pg_tls.py). Never two PINGs unanswered at once: a
PostgreSQL client waits for a query's answer before it sends the next, so an observer never
sees an answer come back sooner than a round trip after a request.
"""
import os
import struct
import time

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
SETTINGS, PING, WINDOW_UPDATE = 4, 6, 8
PING_QUIET = 0.03           # a client burst after this much quiet gets a PING in front
PING_GAP = 0.1              # and at most one PING per this long
PING_CHAIN = 4              # PINGs more while the server's answer is still outstanding
PING_LOST = 2.0             # a PING unanswered this long counts as lost
DEFAULT_WINDOW = 65535
MAX_THRESHOLD = 512 << 10


def threshold(window):
    """Owed bytes that send the updates on: 1/8 of a large window (Xray's client: 4 MB), 1/16
    of a small one (Xray's server: 1 MB, which already limits an upload over the hop)."""
    return min(window // 8 if window > 1 << 20 else window // 16, MAX_THRESHOLD)


class WindowMerger:
    def __init__(self, preface=False, ping=None):
        self.ping = ping                              # 8-byte PING payload to send, or None
        self.started = False                          # a frame has passed after the preface
        self.last_feed = self.last_ping = 0.0
        self.last_out = 0.0                           # when anything was last sent on
        self.last_real = 0.0                          # when a frame other than flow control passed
        self.pings = self.scheduled = 0
        self.chain = 0
        self.unanswered = 0                           # our PINGs the server has not answered yet
        self.last_ack = 0.0                           # when the last answer to one came
        self.skip = len(PREFACE) if preface else 0    # the client's connection preface
        self.head = b""                               # partial frame header
        self.need = 0                                 # payload bytes of a passing frame
        self.frame = None                             # [header, payload] of a frame being parsed
        self.stream_window = DEFAULT_WINDOW
        self.conn_window = DEFAULT_WINDOW
        self.pending = {}                             # stream id -> increment owed
        self.held = self.sent = 0                     # WINDOW_UPDATE frames in, frames out

    def feed(self, data):
        """Bytes the receiver sent -> bytes to send on now (may be empty)."""
        if self.need >= len(data) and not self.skip:      # inside a passing frame: as it is
            self.need -= len(data)
            if self.ping:
                self.last_feed = self.last_out = self.last_real = time.monotonic()
            return data
        out = bytearray()
        now = time.monotonic() if self.ping else 0.0
        i, n = 0, len(data)
        while i < n:
            if self.skip:
                k = min(self.skip, n - i)
                out += data[i:i + k]
                i += k
                self.skip -= k
            elif self.need:
                k = min(self.need, n - i)
                out += data[i:i + k]
                i += k
                self.need -= k
            elif self.frame is not None:
                h, buf = self.frame
                k = min(int.from_bytes(h[:3], "big") - len(buf), n - i)
                buf += data[i:i + k]
                i += k
                if len(buf) == int.from_bytes(h[:3], "big"):
                    self.frame = None
                    self._complete(h, bytes(buf), out)
            else:
                k = min(9 - len(self.head), n - i)
                self.head += data[i:i + k]
                i += k
                if len(self.head) < 9:
                    continue
                h, self.head = self.head, b""
                self.started = True
                length, kind = int.from_bytes(h[:3], "big"), h[3]
                if kind in (SETTINGS, WINDOW_UPDATE) and length <= 1 << 16:
                    self.frame = [h, bytearray()]
                    if length == 0:
                        self.frame = None
                        self._complete(h, b"", out)
                else:
                    out += self._owed()                   # owed updates before the next frame
                    if (self.ping and now - self.last_feed >= PING_QUIET
                            and now - self.last_ping >= PING_GAP and not self.waiting(now)):
                        out += (8).to_bytes(3, "big") + bytes([PING, 0]) + bytes(4) + self.ping
                        self.last_ping = now
                        self.pings += 1
                        self.unanswered += 1
                        self.chain = 0
                    if self.ping:
                        self.last_feed = self.last_real = now
                    out += h
                    self.need = length
        if out and self.ping:
            self.last_out = now
        return bytes(out)

    def waiting(self, now):
        """One of our PINGs is still unanswered."""
        if self.unanswered and now - self.last_ping > PING_LOST:
            self.unanswered = 0
        return self.unanswered > 0

    def acked(self):
        """The server answered one of our PINGs."""
        self.unanswered = max(0, self.unanswered - 1)
        self.last_ack = time.monotonic()

    def next_ping(self):
        """Another PING (with any owed updates) while waiting for the server, if the stream
        is at a frame boundary, no PING is unanswered and the chain is not used up; else b""."""
        now = time.monotonic()
        if not (self.ping and self.started and not self.need and not self.head
                and self.frame is None and self.chain < PING_CHAIN and not self.waiting(now)):
            return b""
        self.chain += 1
        self.pings += 1
        self.unanswered += 1
        self.last_ping = self.last_out = now
        return self._owed() + (8).to_bytes(3, "big") + bytes([PING, 0]) + bytes(4) + self.ping

    def scheduled_ping(self):
        """A PING (with any owed updates) for the traffic schedule, if the stream is at a frame
        boundary and no PING is unanswered; else b"" (the caller tries again shortly)."""
        now = time.monotonic()
        if not (self.ping and self.started and not self.need and not self.head
                and self.frame is None and not self.waiting(now)):
            return b""
        self.scheduled += 1
        self.unanswered += 1
        self.last_ping = self.last_out = now
        return self._owed() + (8).to_bytes(3, "big") + bytes([PING, 0]) + bytes(4) + self.ping

    def _complete(self, h, payload, out):
        kind, flags = h[3], h[4]
        sid = int.from_bytes(h[5:9], "big") & 0x7FFFFFFF
        if kind == WINDOW_UPDATE and len(payload) == 4:
            inc = int.from_bytes(payload, "big") & 0x7FFFFFFF
            if inc:
                self.held += 1
                self.pending[sid] = self.pending.get(sid, 0) + inc
                if sid == 0:
                    self.conn_window = max(self.conn_window, inc)
                    due = self.pending[0] >= threshold(self.conn_window + DEFAULT_WINDOW)
                else:
                    window = max(self.stream_window, inc)
                    due = self.pending[sid] >= threshold(window)
                if due:
                    out += self._owed()
                return
        if kind == SETTINGS and not flags & 1:
            for j in range(0, len(payload) - 5, 6):
                ident, value = struct.unpack("!HI", payload[j:j + 6])
                if ident == 4:                            # SETTINGS_INITIAL_WINDOW_SIZE
                    self.stream_window = value
        out += self._owed()
        out += h + payload

    def _owed(self):
        if not self.pending:
            return b""
        frames = bytearray()
        for sid in sorted(self.pending):                  # the connection's (0) first
            inc = self.pending[sid]
            while inc:
                k = min(inc, 0x7FFFFFFF)
                frames += (4).to_bytes(3, "big") + bytes([WINDOW_UPDATE, 0]) + sid.to_bytes(4, "big") + k.to_bytes(4, "big")
                self.sent += 1
                inc -= k
        self.pending.clear()
        return bytes(frames)


class PingAckStripper:
    """Drops the PING ACKs answering a WindowMerger's own PINGs (payload `ping`) from what the
    server sends, so Xray's client never sees them. Everything else passes as it arrives."""

    def __init__(self, ping, on_ack=None, acked=None):
        self.ping = ping
        self.on_ack = on_ack        # called for each of our ACKs, after the server sent nothing else
        self.acked = acked          # called for each of our ACKs
        self.last_real = 0.0        # when the server last sent a frame other than our ACKs
        self.other = False          # the server sent another frame since our last ACK
        self.head = b""
        self.need = 0
        self.hold = None            # [header, payload] of a PING frame being read
        self.dropped = 0

    def feed(self, data):
        if self.need >= len(data):
            self.need -= len(data)
            return data
        out = bytearray()
        i, n = 0, len(data)
        while i < n:
            if self.need:
                k = min(self.need, n - i)
                out += data[i:i + k]
                i += k
                self.need -= k
            elif self.hold is not None:
                h, buf = self.hold
                k = min(8 - len(buf), n - i)
                buf += data[i:i + k]
                i += k
                if len(buf) == 8:
                    self.hold = None
                    if h[4] & 1 and bytes(buf) == self.ping:
                        self.dropped += 1
                        if self.acked:
                            self.acked()
                        if self.on_ack and not self.other:
                            self.on_ack()
                        self.other = False
                    else:
                        self.other = True
                        out += h + buf
            else:
                k = min(9 - len(self.head), n - i)
                self.head += data[i:i + k]
                i += k
                if len(self.head) < 9:
                    continue
                h, self.head = self.head, b""
                length = int.from_bytes(h[:3], "big")
                if h[3] == PING and length == 8:
                    self.hold = [h, bytearray()]
                else:
                    self.other = True
                    self.last_real = time.monotonic()
                    out += h
                    self.need = length
        return bytes(out)


def ping_payload():
    return os.urandom(8)
