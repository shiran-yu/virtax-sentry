#!/usr/bin/env python3
"""offload.py PINS: frames with a virtio-net header, written to a TAP as a guest's are.

The host fills in a partial checksum after every program at the TAP has run, at a place
the header names. Behind the program each frame goes out over a veth without offloads,
so what is caught there is what the wire would carry."""
import atexit, errno, fcntl, os, time
from gate import *

NS = "hello-gate"
sh = lambda c: subprocess.run(c, shell=True, check=True)
subprocess.run(f"ip netns del {NS} 2>/dev/null", shell=True)
sh(f"ip netns add {NS}")
atexit.register(lambda: subprocess.run(["ip", "netns", "del", NS]))
assert libc.setns(os.open(f"/run/netns/{NS}", os.O_RDONLY), 0x40000000) == 0
sh("sysctl -qw net.ipv6.conf.all.disable_ipv6=1; ip tuntap add hg0 mode tap vnet_hdr")
tap = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
fcntl.ioctl(tap, 0x400454CA, struct.pack("16sH22x", b"hg0", 0x0002 | 0x1000 | 0x4000))
sh("ip link add out0 type veth peer name out1; for d in out0 out1 hg0; do ip link set $d up; done")
sh("ethtool -K out0 tx off tso off gso off >/dev/null; ethtool -K out1 gro off >/dev/null")
sh(f"bpftool net attach tcx_ingress pinned {PINS}/from_guest dev hg0")
sh("tc qdisc add dev hg0 clsact; tc filter add dev hg0 ingress matchall action mirred egress redirect dev out0")
wire = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
wire.bind(("out1", 0))
wire.setblocking(False)

A, B, ISN = bytes([10, 64, 0, 2]), bytes([192, 0, 2, 9]), 7000
KEY = flow_key(int.from_bytes(B, "big"))


def total(data):
    data += bytes(len(data) % 2)
    n = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while n >> 16:
        n = (n & 0xffff) + (n >> 16)
    return n


def ip_sum(f):
    return f[:24] + struct.pack("!H", ~total(f[14:24] + bytes(2) + f[26:34]) & 0xffff) + f[26:]


def packet(proto, l4, at, payload, partial):
    """at: the checksum field in `l4`; partial: it holds the pseudo header's sum only"""
    n = len(l4) + len(payload)
    pseudo = total(A + B + struct.pack("!BBH", 0, proto, n))
    c = pseudo if partial else ~total(struct.pack("!H", pseudo) + l4 + payload) & 0xffff
    l4 = l4[:at] + struct.pack("!H", c) + l4[at + 2:]
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + n, 1, 0x4000, 64, proto, 0) + A + B
    return ip_sum(bytes(12) + b"\x08\0" + ip + l4 + payload)


def tcp_frame(at, payload, partial=True, flags=0x10):
    return packet(6, struct.pack("!HHIIBBHHH", 40000, 443, ISN + 1 + at, 5001, 5 << 4, flags, 65535, 0, 0), 16, payload, partial)


def send(frame, csum=None, gso=0):
    """the verdict, and what came out: (payload, checksum right) per segment"""
    while True:
        try:
            wire.recv(65536)
        except BlockingIOError:
            break
    update(said, Z, struct.pack("<I", 99))
    start, offset = csum or (0, 0)
    head = struct.pack("<BBHHHH", 1 if csum else 0, 1 if gso else 0, 54 if gso else 0, gso, start, offset)
    try:
        os.write(tap, head + frame)
    except OSError as e:
        return e.strerror, []
    time.sleep(0.003)
    out = []
    while True:
        try:
            f = wire.recv(65536)
        except BlockingIOError:
            return reason(), out
        n = struct.unpack("!H", f[16:18])[0]
        l4 = f[34:14 + n]
        good = total(f[26:34] + struct.pack("!BBH", 0, f[23], len(l4)) + l4) == 0xffff
        out.append((l4[(l4[12] >> 4) * 4 if f[23] == 6 else 8:], good))


bad = 0


def check(what, got, want_reason, want):
    global bad
    # The kernel itself refuses some headers, before any program runs.
    ok = got == (want_reason, want) or want_reason == 29 and got == (os.strerror(errno.EINVAL), [])
    bad += not ok
    size = [(len(p), "checksum right" if g else "CHECKSUM WRONG") for p, g in got[1]]
    print(f"{'ok ' if ok else 'BAD'} {what}: reason {got[0]}, on the wire {size}")


setup()
grant(int.from_bytes(B, "big"), siphash(b"ok.io"))
forget(KEY)
h, e = hello(b"ok.io", 600), hello(b"no.io", 600)
frame = lambda *a: tcp(*a, src=A, dst=B)
assert run(guest, frame(ISN, 0, 2, b""))[0] == NEXT
run(server, tcp(5000, ISN + 1, 0x12, b"", 443, 40000, src=B, dst=A))
TCP, UDP = (34, 16), (34, 6)
check("a hello, checksum left to the host", send(tcp_frame(0, h), TCP), 0, [(h, True)])
check("the same bytes with a denied name", send(tcp_frame(0, e), TCP), 0, [(h, True)])
check("again, checksum by the guest", send(tcp_frame(0, e, False)), 0, [(h, False)])
run(server, tcp(5001, ISN + 1 + len(h), 0x10, b"\x16\3\3\0\x50\2" + bytes(80), 443, 40000, src=B, dst=A))
data = bytes(range(256)) * 5
at = len(h)
check("data, checksum left to the host", send(tcp_frame(at, data), TCP), 0, [(data, True)])
check("data, checksum by the guest", send(tcp_frame(at, data, False)), 0, [(data, True)])
big = data * 3
check("GSO", send(tcp_frame(at, big), TCP, 1400), 0, [(big[i:i + 1400], True) for i in range(0, len(big), 1400)])
for what, csum in [("in the payload", (1054, 200)), ("in the payload, one byte long", (len(data) + 52, 0)),
                   ("one byte before the header", (33, 17)), ("at the urgent pointer", (34, 18)),
                   ("at the sequence number", (34, 4)), ("at UDP's place", UDP), ("in the IP header", (14, 16)),
                   ("behind the header", (54, 16))]:
    check(f"a checksum {what}", send(tcp_frame(at, data), csum), 29, [])
    check(f"GSO, a checksum {what}", send(tcp_frame(at, big), csum, 1400), 29, [])
udp = struct.pack("!HHHH", 40000, 443, 8 + len(data), 0)
check("UDP, checksum left to the host", send(packet(17, udp, 6, data, True), UDP), 0, [(data, True)])
check("UDP, at TCP's place", send(packet(17, udp, 6, data, True), TCP), 29, [])
check("ICMP with a partial checksum", send(packet(1, struct.pack("!BBHI", 8, 0, 0, 1), 2, data, True), (34, 2)), 29, [])
update(get("SENTRY_NODE"), Z, bytes(40))
check("offsets unknown, an honest frame", send(tcp_frame(at, data), TCP), 29, [])
check("offsets unknown, no partial checksum", send(tcp_frame(at, data, False)), 29, [])
setup()
check("offsets known again", send(tcp_frame(at, data), TCP), 0, [(data, True)])
forget(KEY)
print(f"{bad} wrong")
sys.exit(bad != 0)
