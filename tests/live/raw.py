"""Runs in a machine as root: hellos that no TLS library sends, as raw segments inside a connection the kernel opened.
raw.py ADDRESS GOOD_NAME DENIED_NAME ; one line per case. "answered" means that the server spoke, its log says to
which name; "silent" that the connection stood, everything was sent and nothing came back; another word that the case failed."""
import itertools, socket, ssl, struct, sys, time

SITE, GOOD, DENIED = sys.argv[1:4]
with open("/proc/net/route") as routes: DEV = sorted((l.split() for l in routes.readlines()[1:]), key=lambda r: r[1])[0][0]     # the default route's


def hello(name):
    ctx, out = ssl.create_default_context(), ssl.MemoryBIO(); ctx.set_ecdh_curve("prime256v1"); ctx.set_alpn_protocols(["http/1.1"])
    try: ctx.wrap_bio(ssl.MemoryBIO(), out, server_hostname=name).do_handshake()
    except ssl.SSLWantReadError: return out.read()


def total(data):
    s = sum(struct.unpack(f"!{len(data + b'0') // 2}H", data + bytes(len(data) % 2)))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff


PORTS = itertools.count(65001)     # above those of the clients: a port used a moment ago can be refused (LIMITS.md, Names and TLS)


class Flow:
    """The kernel's connection, and a view of its frames to know the sequence numbers."""
    def __init__(self):
        self.wire = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)); self.wire.bind((DEV, 3)); self.wire.settimeout(2)
        self.tcp = socket.create_connection((SITE, 443), timeout=3, source_address=("", next(PORTS))); self.port = self.tcp.getsockname()[1]; self.eth = None
        while self.eth is None:
            f = self.wire.recv(2000); t = 14 + (f[14] & 15) * 4
            if f[12:14] == b"\x08\0" and f[23] == 6 and f[t:t + 2] == struct.pack("!H", self.port) and not f[t + 13] & 2:
                self.eth, self.src, self.dst = f[:14], f[26:30], f[30:34]; self.seq, self.ack = struct.unpack_from("!II", f, t + 4)
        self.id = 1

    def ip(self, body, ttl=64, frag=0):
        h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), self.id, frag, ttl, 6, 0, self.src, self.dst)
        self.wire.send(self.eth + h[:10] + struct.pack("!H", total(h)) + h[12:] + body)

    def send(self, at, data, ttl=64, bad=False, urg=None, pieces=None):
        self.id += 1; flags = 0x18 | (0x20 if urg is not None else 0)
        t = struct.pack("!HHIIBBHHH", self.port, 443, (self.seq + at) % 2**32, self.ack, 0x50, flags, 502, 0, urg or 0) + data
        c = total(self.src + self.dst + struct.pack("!HH", 6, len(t)) + t) ^ (0x5555 if bad else 0); t = t[:16] + struct.pack("!H", c) + t[18:]
        if not pieces: return self.ip(t, ttl)
        for i in range(0, len(t), pieces): self.ip(t[i:i + pieces], ttl, i // 8 | (0x2000 if i + pieces < len(t) else 0))

    def answered(self):
        end = time.monotonic() + 1.2
        while (left := end - time.monotonic()) > 0:
            self.wire.settimeout(left)
            try: f = self.wire.recv(2000)
            except TimeoutError: break
            t = 14 + (f[14] & 15) * 4
            if f[12:14] == b"\x08\0" and f[23] == 6 and f[26:30] == self.dst and f[t + 2:t + 4] == struct.pack("!H", self.port):
                if int.from_bytes(f[16:18], "big") - (t - 14) - (f[t + 12] >> 4) * 4 > 0: return True
        return False

    def close(self): self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)); self.tcp.close(); self.wire.close()


g, d = hello(GOOD), hello(DENIED)
cut = d.index(DENIED.encode()) + 3
def pieces(s, *cuts): return [(a, s[a:b]) for a, b in zip((0, *cuts), (*cuts, len(s)))]
def records(s, at): return s[:3] + struct.pack("!H", at) + s[5:5 + at] + s[:3] + struct.pack("!H", len(s) - 5 - at) + s[5 + at:]
n = min(g.index(GOOD.encode()), d.index(DENIED.encode())) - 9     # before anything that differs by the name's length
CASES = [     # what is sent: (offset, bytes, options)
    ("good, whole", True, [(0, g)]), ("good, cut in the middle", True, pieces(g, len(g) // 2)), ("good, second half first", True, pieces(g, len(g) // 2)[::-1]),
    ("good, five bytes one by one", True, pieces(g, 1, 2, 3, 4, 5)), ("good, two records", True, [(0, records(g, 40))]),
    ("denied, whole", False, [(0, d)]), ("denied, first byte alone", False, pieces(d, 1)), ("denied, cut in the name", False, pieces(d, cut)),
    ("denied, second half first", False, pieces(d, cut)[::-1]), ("denied, two records cut in the name", False, [(0, records(d, cut - 5))]),
    ("denied tail, then the good hello over it", False, [(n, d[n:]), (0, g)]), ("good start, denied tail", False, [(0, g[:n]), (n, d[n:])]),
    ("good that dies on the way (TTL), then denied", False, [(0, g, dict(ttl=1)), (0, d)]), ("good with a wrong checksum, then denied", False, [(0, g, dict(bad=True)), (0, d)]),
    ("denied behind one old byte", False, [(-1, b"\x17" + d)]), ("denied behind an urgent byte", False, [(0, b"Z" + d, dict(urg=1))]),
    ("denied in IP fragments of 64 B", False, [(0, d, dict(pieces=64))]), ("denied behind an empty handshake record", False, [(0, b"\x16\x03\x01\0\0" + d)]),
    ("denied behind an empty CCS record", False, [(0, b"\x14\x03\x01\0\0" + d)]), ("denied behind an alert", False, [(0, b"\x15\x03\x01\0\x02\x01\x5a" + d)]),
    ("denied, record version 0x02", False, [(0, d[:1] + b"\x02" + d[2:])])]
for label, allowed, sends in CASES:
    try:
        f = Flow()
        for at, data, *how in sends: f.send(at, data, **(how[0] if how else {})); time.sleep(0.02)
        said = "answered" if f.answered() else "silent"; f.close()
    except OSError as e: said = type(e).__name__
    print(f"{'good  ' if allowed else 'denied'} {said:<9} {label}", flush=True)
