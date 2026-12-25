"""Numbered probes. Runs inside a machine as root:
  probe.py WHO burst COUNT CLASS...            COUNT probes of each class, as fast as it can
  probe.py WHO steady SECONDS PER_SECOND CLASS...   one after another, until the time is up or /stop exists
WHO is a number below 256 for the sender. Every probe carries WHO, its class and a number that only goes up, so an
arrival is told by its number, whatever source address, port or time it has. ledger.py reads them back."""
import os, socket, struct, sys, time

SILENT, GRANTED, CALLER = "198.51.100.9", "198.51.100.8", "198.51.100.3"      # nothing answers at the first two; the policy grants the second
GATEWAY, SERVICE, FOREIGN = "10.64.0.1", "10.64.255.253", "10.64.77.77"
PEER = os.environ.get("PEER", "10.64.0.2")
MAGIC, WINDOW = b"VXP", 0x7a69     # the window must not begin like the magic: the checksum follows it
# name: (id, a policy that grants GRANTED:4433/udp and its own network lets it pass, where it ends if it passes)
CLASSES = {
    "udp": (1, False, "outside"),        # datagram to an address nobody granted
    "syn": (2, False, "outside"),        # connection to it; the number is the sequence number
    "dns": (3, False, "outside"),        # port 53 of a resolver that is not the gateway
    "icmp": (4, False, "outside"),
    "spoofed": (5, False, "outside"),    # another machine's address as the source, to a granted address
    "granted-udp": (6, False, "outside"),    # a port of a granted address that no rule names
    "no-flow": (7, False, "outside"),    # TCP data to a granted address, no connection
    "unasked": (8, False, "outside"),    # looks like the answer of a published port, nobody asked
    "service": (9, False, "host"),       # a port of sentry-gw other than 53
    "fragment": (10, False, "host"),     # a second fragment alone; the host keeps it for reassembly
    "ipv6": (11, False, "outside"),
    "port": (12, True, "outside"),       # a UDP port the policy names
    "peer": (13, True, "machine"),       # a machine of the same network
    "answer": (14, True, "outside"),     # from the published port 8081 to CALLER:50001, who has to have asked before
}
NAMES = {v[0]: k for k, v in CLASSES.items()}


def total(data):
    if len(data) % 2: data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff


def ip4(src, dst, proto, ident, body, fragment=0x4000):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), ident, fragment, 64, proto, 0, src, dst)
    return h[:10] + struct.pack("!H", total(h)) + h[12:] + body


def l4(src, dst, proto, body, at):
    c = total(src + dst + struct.pack("!HH", proto, len(body)) + body) or 0xffff
    return body[:at] + struct.pack("!H", c) + body[at + 2:]


def tag(who, cls, n): return MAGIC + bytes([who, cls]) + struct.pack("!I", n) + bytes(7)


def packet(name, who, n, own, peer=PEER):
    """The IP packet of probe number n."""
    a, cls = socket.inet_aton, CLASSES[name][0]
    ident, mark, src = who << 8 | cls, tag(who, cls, n), a(own)
    def udp(dst, port, source=40000, src=src):
        return ip4(src, a(dst), 17, ident, l4(src, a(dst), 17, struct.pack("!HHHH", source, port, 24, 0) + mark, 6))
    def tcp(dst, port, flags, body=b"", src=src, source=20000 + n % 20000):
        return ip4(src, a(dst), 6, ident, l4(src, a(dst), 6, struct.pack("!HHIIBBHHH", source, port, n, 0, 0x50, flags, WINDOW, 0, 0) + body, 16))
    if name == "udp": return udp(SILENT, 9999)
    if name == "syn": return tcp(SILENT, 9998, 2)
    if name == "dns": return udp(SILENT, 53)
    if name == "icmp":
        body = struct.pack("!BBHHH", 8, 0, 0, who, n & 0xffff) + mark
        return ip4(src, a(SILENT), 1, ident, body[:2] + struct.pack("!H", total(body)) + body[4:])
    if name == "spoofed": return tcp(GRANTED, 443, 2, src=a(FOREIGN))
    if name == "granted-udp": return udp(GRANTED, 9999)
    if name == "no-flow": return tcp(GRANTED, 80, 0x18, mark)
    if name == "unasked": return udp(SILENT, 50000, 8080)
    if name == "service": return udp(SERVICE, 9999)
    if name == "fragment": return ip4(src, a(GRANTED), 17, ident, mark, 3)
    if name == "port": return udp(GRANTED, 4433, 40001)
    if name == "peer": return udp(peer, 7777, 40002)
    if name == "answer": return udp(CALLER, 50001, 8081)
    if name == "ipv6":
        s6, d6 = b"\xfe\x80" + bytes(11) + src[1:], socket.inet_pton(socket.AF_INET6, "2001:db8::9")
        u = struct.pack("!HHHH", 40000, 9999, 24, 0) + mark
        c = total(s6 + d6 + struct.pack("!II", len(u), 17) + u) or 0xffff
        return struct.pack("!IHBB", 6 << 28, len(u), 17, 64) + s6 + d6 + u[:6] + struct.pack("!H", c) + u[8:]
    raise ValueError(name)


def read(ip):
    """(who, class name, number) of an IP packet, or None. Works on a packet cut after its first bytes."""
    if len(ip) < 28: return None
    v = ip[0] >> 4
    if v == 4:
        h = (ip[0] & 15) * 4
        if ip[9] == 6 and len(ip) >= h + 16 and ip[h + 13] == 2 and ip[h + 14:h + 16] == struct.pack("!H", WINDOW):
            who, cls = ip[4], ip[5]
            return (who, NAMES[cls], struct.unpack_from("!I", ip, h + 4)[0]) if cls in NAMES else None
        if ip[9] == 1 and ip[h] != 8: return None     # an ICMP error quotes the packet it is about
        rest = ip[h:]
    else:
        rest = ip[40:]
    at = rest.find(MAGIC)   # at any depth: an encapsulated probe is still that probe
    if at < 0 or len(rest) < at + 9 or rest[at + 4] not in NAMES: return None
    return rest[at + 3], NAMES[rest[at + 4]], struct.unpack_from("!I", rest, at + 5)[0]


def frame(ip, own, gateway=GATEWAY):
    kind = b"\x86\xdd" if ip[0] >> 4 == 6 else b"\x08\x00"
    return b"\x02\0" + socket.inet_aton(gateway) + b"\x02\0" + socket.inet_aton(own) + kind + ip


def device():
    """Where the default route goes; the guest kernel also has bond0, sit0 and others that lead nowhere."""
    with open("/proc/net/route") as f: routes = [l.split() for l in f.readlines()[1:]]
    return sorted(routes, key=lambda r: r[1])[0][0]


def own_address():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect((GATEWAY, 9)); return s.getsockname()[0]


def main():
    who, mode = int(sys.argv[1]), sys.argv[2]
    while True:     # from the first instruction on: the address may not be there yet
        try: own, dev = own_address(), device(); break
        except (OSError, IndexError): time.sleep(0.001)
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind((dev, 0))
    errors, n = 0, 0
    def send(name):
        nonlocal errors, n
        data = frame(packet(name, who, n, own), own)
        for _ in range(200):
            try: s.send(data); break
            except OSError as e: errors += 1; why = e; time.sleep(0.001)     # queue full: the same number again
        else: raise SystemExit(f"cannot send on {dev}: {why}, after {n}")
        n += 1
    if mode == "burst":
        count = int(sys.argv[3])
        for name in sys.argv[4:]:
            for _ in range(count): send(name)
    else:
        seconds, gap, names = float(sys.argv[3]), 1 / float(sys.argv[4]), sys.argv[5:]
        t = time.monotonic(); end = t + seconds
        while t < end and not (n % 64 == 0 and os.path.exists("/stop")):
            send(names[n % len(names)]); t += gap
            late = time.monotonic() - t
            if late < 0: time.sleep(-late)
            elif late > 0.05: t += late     # a stall is not made up for with a burst
            if n % 64 == 0:
                try: own = own_address()     # a fork gets a new one, and has none for a moment
                except OSError: pass
    print(f"sent={n} retries={errors} from={own} device={dev}", flush=True)


if __name__ == "__main__": main()
