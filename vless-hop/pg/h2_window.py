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
"""
import struct

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
SETTINGS, WINDOW_UPDATE = 4, 8
DEFAULT_WINDOW = 65535
MAX_THRESHOLD = 512 << 10


def threshold(window):
    """Owed bytes that send the updates on: 1/8 of a large window (Xray's client: 4 MB), 1/16
    of a small one (Xray's server: 1 MB, which already limits an upload over the hop)."""
    return min(window // 8 if window > 1 << 20 else window // 16, MAX_THRESHOLD)


class WindowMerger:
    def __init__(self, preface=False):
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
            return data
        out = bytearray()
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
                length, kind = int.from_bytes(h[:3], "big"), h[3]
                if kind in (SETTINGS, WINDOW_UPDATE) and length <= 1 << 16:
                    self.frame = [h, bytearray()]
                    if length == 0:
                        self.frame = None
                        self._complete(h, b"", out)
                else:
                    out += self._owed()                   # owed updates before the next frame
                    out += h
                    self.need = length
        return bytes(out)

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
