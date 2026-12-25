#!/usr/bin/env python3
"""datapath.py PINS [WORD...]: sends frames through the loaded programs with BPF_PROG_TEST_RUN and checks
verdict, frame, maps and events. PINS holds the pinned maps and programs of sentry-ebpf, loaded for this
test alone: it writes every map. WORD: only the cases whose name has it. Root, Linux 6.6 or later, bpftool."""
import ctypes, json, mmap, os, struct, subprocess, sys, threading, time

libc = ctypes.CDLL(None, use_errno=True)
PINS = sys.argv[1]
DEV = "sentryck0"
NEXT, DROP = -1, 2
GRANTED, OTHER, PEER = "93.184.216.34", "198.51.100.2", "203.0.113.9"
ME, PARENT, GW, SGW, NEAR, FAR, SVC = ("10.64.0.7", "10.64.0.3", "10.64.0.1", "10.64.255.253", "10.64.0.8",
                                       "10.64.0.9", "10.64.255.20")
FQDN, SNI, REDIRECT, NO_DNS, CLOSED, ALL = 1, 2, 4, 8, 16, 31
FIN, SYN, RST, ACK, URG = 1, 2, 4, 16, 32
S = 10**9


def bpf(cmd, attr):
    b = ctypes.create_string_buffer(attr, max(len(attr), 128))
    r = libc.syscall(321, cmd, b, len(b))
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e), f"bpf {cmd}")
    return r, b.raw


def pinned(name):
    n = ctypes.create_string_buffer(f"{PINS}/{name}".encode())
    return bpf(7, struct.pack("<QII", ctypes.addressof(n), 0, 0))[0]


class Map:
    def __init__(self, name):
        self.fd = pinned(name)
        info = ctypes.create_string_buffer(88)
        bpf(15, struct.pack("<IIQ", self.fd, 88, ctypes.addressof(info)))
        self.kind, _, self.key, self.val, self.most = struct.unpack_from("<IIIII", info.raw)
        self.room = (self.val + 7) // 8 * 8 * CPUS if self.kind in (5, 6, 10) else self.val

    def elem(self, cmd, key, val=None, flags=0):
        assert len(key) == self.key, (len(key), self.key)
        k = ctypes.create_string_buffer(key, self.key)
        v = ctypes.create_string_buffer(val or bytes(self.room), self.room)
        bpf(cmd, struct.pack("<IIQQQ", self.fd, 0, ctypes.addressof(k), ctypes.addressof(v), flags))
        return v.raw

    def get(self, key):
        try:
            return self.elem(1, key)
        except FileNotFoundError:
            return None

    def set(self, key, val):
        assert len(val) == self.room, (len(val), self.room)
        self.elem(2, key, val)

    def keys(self):
        k, more = ctypes.create_string_buffer(self.key), ctypes.create_string_buffer(self.key)
        at = 0
        while True:
            try:
                bpf(4, struct.pack("<IIQQ", self.fd, 0, at, ctypes.addressof(more)))
            except FileNotFoundError:
                return
            yield more.raw
            k.raw, at = more.raw, ctypes.addressof(k)

    def rm(self, key):
        try:
            k = ctypes.create_string_buffer(key, self.key)
            bpf(3, struct.pack("<IIQ", self.fd, 0, ctypes.addressof(k)))
        except FileNotFoundError:
            pass


class Ring:
    def __init__(self, name):
        m = Map(name)
        self.size = m.most
        self.mine = mmap.mmap(m.fd, 4096, offset=0)
        self.data = mmap.mmap(m.fd, 4096 + 2 * self.size, prot=mmap.PROT_READ, offset=4096)

    def drain(self):
        out = []
        at, end = struct.unpack("<Q", self.mine[:8])[0], struct.unpack("<Q", self.data[:8])[0]
        while at < end:
            o = 4096 + at % self.size
            n = struct.unpack("<I", self.data[o:o + 4])[0]
            if not n >> 30 & 1:
                out.append(Event(self.data[o + 8:o + 8 + (n & 0x3fffffff)]))
            at += (8 + (n & 0x3fffffff) + 7) // 8 * 8
        self.mine[:8] = struct.pack("<Q", at)
        return out


class Event:
    def __init__(self, b):
        (self.ts, self.vm, self.dst, self.sport, self.dport, self.proto, self.kind, self.reason, self.action, self.bytes,
         self.sni, self.expected, self.vid, self.suppressed, self.reset, _) = struct.unpack("<QIIHHBBBBQQQIIII", b)


def num(ip):
    return int.from_bytes(bytes(map(int, ip.split("."))), "big")


def raw(ip):
    return bytes(map(int, ip.split(".")))


def total(b):
    b += b"\0" * (len(b) & 1)
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return s


def frame(src, dst, proto, l4, frag=0x4000, options=b"", length=None, ether=0x0800):
    ip = struct.pack("!BBHHHBBH", 0x45 + len(options) // 4, 0, 20 + len(options) + len(l4) if length is None else length,
                     1, frag, 64, proto, 0) + raw(src) + raw(dst) + options
    ip = ip[:10] + struct.pack("!H", ~total(ip) & 0xffff) + ip[12:]
    return bytes(12) + struct.pack("!H", ether) + ip + l4


def tcp(src, dst, sport, dport, flags, data=b"", seq=1000, ack=2000, options=b"", **k):
    h = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 + len(options) // 4 << 4, flags, 65535, 0, 0) + options + data
    c = ~total(raw(src) + raw(dst) + struct.pack("!HH", 6, len(h)) + h) & 0xffff
    return frame(src, dst, 6, h[:16] + struct.pack("!H", c) + h[18:], **k)


def udp(src, dst, sport, dport, data=b"x", check=True, **k):
    h = struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data
    c = ~total(raw(src) + raw(dst) + struct.pack("!HH", 17, len(h)) + h) & 0xffff or 0xffff
    return frame(src, dst, 17, h[:6] + struct.pack("!H", c if check else 0) + h[8:], **k)


def ping(src, dst, kind, id=77):
    h = struct.pack("!BBHHH", kind, 0, 0, id, 1) + b"ping"
    return frame(src, dst, 1, h[:2] + struct.pack("!H", ~total(h) & 0xffff) + h[4:])


def sums_right(f):
    ip, l4 = f[14:34], f[34:]
    if ip[9] == 17 and l4[6:8] == b"\0\0":
        return total(ip) == 0xffff
    return total(ip) == 0xffff and total(ip[12:20] + struct.pack("!HH", ip[9], len(l4)) + l4) == 0xffff


def addresses(f):
    return ".".join(map(str, f[26:30])), ".".join(map(str, f[30:34]))


def siphash(k0, k1, data):
    M = 2**64 - 1
    rot = lambda x, b: (x << b | x >> 64 - b) & M
    v = [k0 ^ 0x736f6d6570736575, k1 ^ 0x646f72616e646f6d, k0 ^ 0x6c7967656e657261, k1 ^ 0x7465646279746573]

    def rounds(n):
        a, b, c, d = v
        for _ in range(n):
            a = a + b & M; b = rot(b, 13) ^ a; a = rot(a, 32)
            c = c + d & M; d = rot(d, 16) ^ c
            a = a + d & M; d = rot(d, 21) ^ a
            c = c + b & M; b = rot(b, 17) ^ c; c = rot(c, 32)
        v[:] = a, b, c, d
    data += bytes(7 - len(data) % 8) + bytes([len(data) & 255])
    for i in range(0, len(data), 8):
        m = int.from_bytes(data[i:i + 8], "little")
        v[3] ^= m; rounds(2); v[0] ^= m
    v[2] ^= 255; rounds(4)
    return v[0] ^ v[1] ^ v[2] ^ v[3]


assert siphash(0x0706050403020100, 0x0f0e0d0c0b0a0908, bytes(range(15))) == 0xa129ca6149be45e5
name = lambda n: siphash(7, 9, n.encode())
now = lambda: time.clock_gettime_ns(1)
u32 = lambda *a: struct.pack(f"<{len(a)}I", *a)


def skb_at():
    """`SkbAt` of this kernel. Without it the Hello Gate's rule on checksums drops every IPv4 frame."""
    raw = subprocess.run(["bpftool", "-j", "btf", "dump", "file", "/sys/kernel/btf/vmlinux"], capture_output=True, check=True).stdout
    types, at = {t["id"]: t for t in json.loads(raw)["types"]}, {}

    def walk(t, base):
        for m in t.get("members", []):
            if m["name"] in ("(anon)", "", "headers"):
                walk(types[m["type_id"]], base + m["bits_offset"])
            else:
                at.setdefault(m["name"], base + m["bits_offset"])
    walk(next(t for t in types.values() if t["kind"] == "STRUCT" and t["name"] == "sk_buff"), 0)
    return struct.pack("<HHHHHBB", *(at[n] // 8 for n in ("head", "data", "csum_start", "csum_offset", "ip_summed")), at["ip_summed"] % 8, 0)


SKB = skb_at()
CPUS = int(open("/sys/devices/system/cpu/possible").read().strip().split("-")[-1]) + 1
subprocess.run(["ip", "link", "del", DEV], stderr=subprocess.DEVNULL)
subprocess.run(["ip", "link", "add", DEV, "type", "dummy"], check=True)
IF = int(open(f"/sys/class/net/{DEV}/ifindex").read())
TAPS, NODE, GRANTS, PORTS, FLOWS, MADE, BUDGET, SPENT, RATE, COUNTERS, NETS, SERVICES, KEY, VIRTAX_TAPS, DEVICES, GONE, LIMITER, HELLOS, CALLS = (Map(n) for n in (
    "SENTRY_TAPS_V2", "SENTRY_NODE", "SENTRY_GRANTS", "SENTRY_PORTS", "SENTRY_FLOWS", "SENTRY_FLOWS_MADE", "SENTRY_BUDGET",
    "SENTRY_SPENT", "SENTRY_RATE_V2", "SENTRY_COUNTERS", "VIRTAX_NETS", "VIRTAX_SERVICES", "SENTRY_HASH_KEY", "VIRTAX_TAPS", "SENTRY_DEVICES",
    "SENTRY_FLOWS_GONE", "SENTRY_EVENT_RL", "SENTRY_HELLO", "SENTRY_CALLS"))
ASKED = Map("SENTRY_ASKED")
EVENTS, BREACH = Ring("SENTRY_EVENTS"), Ring("SENTRY_BREACH")
INGRESS, EGRESS = pinned("sentry_ingress"), pinned("sentry_egress")
try:   # the program behind the tail call, once there is one
    Map("SENTRY_JUMP").set(u32(0), u32(pinned("sentry_hello")))
except FileNotFoundError:
    pass


def ready(prog, data, gso=0, repeat=1, mark=0, came_by=0):
    """A call that does nothing but the run: verdict, frame, mark after `repeat` runs, and the ns one took."""
    i, o = ctypes.create_string_buffer(data, len(data)), ctypes.create_string_buffer(65536)
    skb = bytearray(192)
    struct.pack_into("<I", skb, 8, mark)
    struct.pack_into("<II", skb, 36, came_by, IF)
    struct.pack_into("<I", skb, 176, gso)
    c, d = ctypes.create_string_buffer(bytes(skb), 192), ctypes.create_string_buffer(192)
    a = struct.pack("<IIIIQQIIIIQQIIII", prog, 0, len(data), 65536, ctypes.addressof(i), ctypes.addressof(o), repeat, 0,
                    192, 192, ctypes.addressof(c), ctypes.addressof(d), 0, 0, 0, 0)
    b = ctypes.create_string_buffer(a, 128)

    def go():
        if libc.syscall(321, 10, b, 128) < 0:
            e = ctypes.get_errno()
            raise OSError(e, os.strerror(e), "test run")
        f = struct.unpack("<IIIIQQIIIIQQIIII", b.raw[:80])
        return ctypes.c_int32(f[1]).value, o.raw[:f[3]], struct.unpack_from("<I", d.raw, 8)[0], f[7]
    go.keep = i, c
    return go


def run(*a, **k):
    return ready(*a, **k)()


class Vm:
    """A machine of its own for every case, always behind the same device."""
    last = 100

    def __init__(self, flags=ALL & ~SNI, state=2, east_west=1, known=True, mode=0, root=None, sgw=SGW):
        Vm.last += 1
        self.vid, self.epoch = Vm.last, 1
        self.root = root or self.vid
        self.meta(flags, state, east_west, known)
        NODE.set(u32(0), u32(num(GW), num(sgw) if sgw else 0, num("255.255.0.0"), 0x5000, 0xf000, mode, 0) + SKB)
        COUNTERS.set(u32(self.vid), bytes(COUNTERS.room))
        if BUDGET.get(u32(self.root)) is None:     # sentryd writes one also without a limit
            BUDGET.set(u32(self.root), bytes(24))
        EVENTS.drain(), BREACH.drain()

    def meta(self, flags, state=2, east_west=1, known=True):
        self.args = flags, state, east_west, known
        if known:
            TAPS.set(u32(IF), u32(self.vid, num(ME), flags, self.epoch, self.root) + bytes([state, east_west]) + bytes(10))
        else:
            TAPS.rm(u32(IF))

    def bump(self):
        self.epoch += 1
        self.meta(*self.args)

    def grant(self, ip=GRANTED, names=("example.com",), secs=60):
        s = b"".join(struct.pack("<QQ", name(n), now() + secs * S) for n in names)
        GRANTS.set(u32(self.vid, num(ip)), s.ljust(64, b"\0"))

    def port(self, port, proto):
        PORTS.set(struct.pack("<IHBB", self.vid, port, proto, 0), b"\1")

    def budget(self, tx=0, rx=0, action=2, spent=True):
        BUDGET.set(u32(self.root), struct.pack("<QQQ", tx, rx, action))
        if spent:
            SPENT.set(u32(self.root), bytes(24))

    def spent(self):
        return struct.unpack("<QQII", SPENT.get(u32(self.root)))

    def out(self, f, **k):
        return run(INGRESS, f, **k)[0]

    def to(self, f, **k):
        return run(EGRESS, f, **k)[0]

    def count(self, vid=None):
        b = COUNTERS.get(u32(self.vid if vid is None else vid))
        size = COUNTERS.room // CPUS
        return [sum(c) for c in zip(*(struct.unpack_from(f"<{size // 8}Q", b, i * size) for i in range(CPUS)))]

    def drops(self):
        return {i: n for i, n in enumerate(self.count()[6:70]) if n}

    def would_drop(self):
        return {i: n for i, n in enumerate(self.count()[73:]) if n}

    def key(self, peer, vm_port, peer_port, proto=6):
        return struct.pack("<IIHHBxxx", self.vid, num(peer), vm_port, peer_port, proto)

    def entry(self, *a):
        """Of the guest's flow, else of the peer's call."""
        return FLOWS.get(self.key(*a)) or CALLS.get(self.key(*a))

    def flow(self, *a):
        """opener, kind, guest_done, peer_done, epoch; None without an entry."""
        v = self.entry(*a)
        return v and (*v[68:70], *v[76:78], struct.unpack_from("<I", v, 64)[0])

    def age(self, secs, peer, vm_port, peer_port, proto=6):
        key = self.key(peer, vm_port, peer_port, proto)
        while now() < secs * S:   # right after boot
            time.sleep(1)
        table = FLOWS if FLOWS.get(key) else CALLS
        table.set(key, struct.pack("<Q", now() - secs * S) + table.get(key)[8:])

    def sweep(self, *a):
        """What sentryd does with a flow that is over."""
        FLOWS.rm(self.key(*a))
        GONE.set(u32(self.vid), struct.pack("<Q", struct.unpack("<Q", GONE.get(u32(self.vid)) or bytes(8))[0] + 1))

    def connect(self, peer, sport, dport=8080):
        """A peer's whole handshake; the verdict on the guest's answer."""
        said = self.to(tcp(peer, ME, sport, dport, SYN)), self.out(tcp(ME, peer, dport, sport, SYN | ACK))
        self.to(tcp(peer, ME, sport, dport, ACK))
        return said

    def made(self):
        return struct.unpack("<Q", MADE.get(u32(self.vid)) or bytes(8))[0]


def net(ip, network):
    NETS.set(raw(ip), struct.pack("<QQIBBxx", network, 1, 0, 1, 0))


net(ME, 1), net(NEAR, 1), net(FAR, 2)
SERVICES.set(raw(SVC), b"\1"), SERVICES.set(raw(GW), b"\1"), SERVICES.set(raw(SGW), b"\1")
KEY.set(u32(0), struct.pack("<QQ", 7, 9))
COUNTERS.set(u32(0), bytes(COUNTERS.room))
GONE.set(u32(0), bytes(8))
CASES = []
case = lambda f: CASES.append(f) or f


def eq(got, want, what=""):
    assert got == want, f"{what}: got {got}, want {want}"


# ---- whose frame

@case
def unknown_tap_drops_both_ways():
    before = Vm(known=False).count(0)[6 + 12]
    vm = Vm(known=False)
    eq(vm.out(tcp(ME, GRANTED, 40000, 443, SYN)), DROP)
    eq(vm.to(tcp(PEER, ME, 40000, 80, SYN)), DROP)
    eq(vm.count(0)[6 + 12] - before, 2, "counted under vid 0")


@case
def unresolved_drops_both_ways():
    vm = Vm(state=0)
    vm.grant()
    eq((vm.out(tcp(ME, GRANTED, 40000, 443, SYN)), vm.to(tcp(PEER, ME, 40000, 80, SYN))), (DROP, DROP))
    eq(vm.drops(), {28: 2})


@case
def parents_address_is_dropped_before_everything():
    vm = Vm()
    vm.grant(), vm.budget(tx=10**6)
    for f in (tcp(PARENT, GRANTED, 40000, 443, SYN), udp(PARENT, GW, 40000, 53), udp(PARENT, NEAR, 1, 2),
              ping(PARENT, GRANTED, 8), tcp(PARENT, GRANTED, 40000, 443, ACK, b"x" * 100)):
        verdict, left, *_ = run(INGRESS, f)
        eq((verdict, left), (DROP, f))
    eq(vm.drops(), {41: 5})
    eq(vm.spent()[0], 0, "spent")
    eq(vm.count()[:3], [0, 0, 0], "tx")
    eq(vm.count()[71], 0, "DNS redirects")
    eq(vm.made(), 0, "flows made")


@case
def arp_and_dhcp_pass_from_any_address_and_cost_nothing():
    vm = Vm()
    vm.budget(tx=1), SPENT.set(u32(vm.vid), struct.pack("<QQII", 5, 0, 1, 0))
    arp = bytes(12) + b"\x08\x06" + bytes(46)
    for src in ("0.0.0.0", PARENT, ME):
        eq(vm.out(udp(src, "255.255.255.255", 68, 67)), NEXT, src)
    eq(vm.out(arp), NEXT, "ARP")
    eq((vm.to(arp), vm.to(udp(GW, ME, 67, 68))), (0, 0), "answers")
    eq(vm.spent()[:2], (5, 0), "spent")
    eq(vm.made(), 0, "flows made")
    vm.to(udp(NEAR, ME, 67, 68))
    eq(vm.spent()[1], 43, "a neighbour's are no DHCP")


@case
def malformed_frames_drop():
    vm = Vm()
    vm.grant(), vm.port(53, 17)
    good = tcp(ME, GRANTED, 40000, 443, SYN)
    for reason, f in ((10, udp(ME, GRANTED, 1, 53, frag=0x2000)), (10, udp(ME, GRANTED, 1, 53, frag=0x0003)),
                      (26, udp(ME, GRANTED, 1, 53, options=b"\x83\x07\x04" + raw(PEER) + b"\0")),
                      (26, good[:40]), (26, good[:46]), (26, tcp(ME, GRANTED, 40000, 443, SYN, length=60)),
                      (26, tcp(ME, GRANTED, 40000, 443, SYN, length=0)), (26, tcp(ME, GRANTED, 40000, 443, SYN, length=39)),
                      (26, good[:46] + b"\x40" + good[47:]), (11, bytes(12) + b"\x86\xdd" + bytes(60)),
                      (11, bytes(12) + b"\x81\0" + bytes(60))):
        before = vm.drops().get(reason, 0)
        eq(vm.out(f), DROP, f"reason {reason}")
        eq(vm.drops().get(reason, 0), before + 1, f"reason {reason}")


@case
def observing_counts_and_passes():
    for how in (dict(state=1), dict(mode=1), dict(mode=1, state=0)):
        vm = Vm(**how)
        vm.budget(tx=1)
        eq(vm.out(tcp(ME, OTHER, 40000, 443, SYN)), NEXT)
        eq(vm.out(tcp(ME, OTHER, 40000, 443, ACK, b"x" * 500)), NEXT)
        assert vm.would_drop(), "nothing counted"
        eq(vm.drops(), {}, "nothing was dropped")
        eq(vm.to(tcp(OTHER, ME, 443, 40000, SYN | ACK)), 0)
    eq(Vm(mode=1, known=False).out(tcp(ME, OTHER, 40000, 443, SYN)), NEXT)
    vm = Vm(mode=1, state=0)
    BUDGET.rm(u32(vm.vid))  # sentryd writes none for an unresolved machine
    eq((vm.out(tcp(ME, OTHER, 40000, 443, SYN)), vm.would_drop()), (NEXT, {28: 1}))


@case
def observing_goes_on_with_the_rest_after_a_refusal():
    vm = Vm(mode=1)
    vm.budget(tx=100, rx=100)
    RATE.set(u32(vm.vid), struct.pack("<QQQQ", 1, 1, 0, now()))
    f = udp(ME, OTHER, 1, 2, b"x" * 958)
    for _ in range(3):
        eq(vm.out(f), NEXT)
    eq((vm.count()[0], vm.spent()[0]), (3000, 3000), "all that went out")


@case
def observing_dns_works_past_the_limit():
    vm = Vm(mode=1)
    vm.budget(rx=100)
    for _ in range(3):
        verdict, left, *_ = run(EGRESS, udp(SGW, ME, 53, 40000, b"x" * 958))
        eq((verdict, addresses(left)), (0, (GW, ME)), "DNS works past the limit")
    eq((vm.count()[3], vm.spent()[1]), (3000, 3000), "all that came in")


@case
def a_frame_longer_than_the_mtu_is_dropped():
    vm = Vm(flags=0)   # the device's is 1500
    for f, gso, want in ((udp(ME, OTHER, 1, 2, b"x" * 1472, frag=0), 0, NEXT), (udp(ME, OTHER, 1, 2, b"x" * 1473, frag=0), 0, DROP),
                         (tcp(ME, OTHER, 1, 2, ACK, b"x" * 3000), 1460, NEXT), (tcp(ME, OTHER, 1, 2, ACK, b"x" * 3000), 1461, DROP),
                         (tcp(ME, OTHER, 1, 2, ACK, b"x" * 3000), 0, DROP)):
        eq(vm.out(f, gso=gso), want, f"{len(f)} B in segments of {gso}")
    eq(vm.drops(), {26: 3})


# ---- the exit gate's stamp

@case
def what_leaves_is_stamped_and_nothing_else():
    vm = Vm(flags=ALL)
    vm.grant()
    for f in (bytes(12) + b"\x08\x06" + bytes(46), udp("0.0.0.0", "255.255.255.255", 68, 67), udp(ME, GW, 1, 53),
              tcp(ME, GRANTED, 40000, 443, SYN), tcp(ME, NEAR, 40000, 443, SYN)):
        eq(run(INGRESS, f, mark=0xabc)[0:3:2], (NEXT, 0x5abc), "other bits stay")
    eq(run(INGRESS, tcp(ME, OTHER, 1, 443, SYN))[0:3:2], (DROP, 0))
    seen = Vm(state=1)
    eq(run(INGRESS, tcp(ME, OTHER, 1, 443, SYN))[0:3:2], (NEXT, 0x5000), "observing")
    before = seen.count(0)[6 + 13]
    VIRTAX_TAPS.set(u32(999), raw(NEAR))
    f = tcp(NEAR, ME, 40000, 80, SYN)
    eq(run(EGRESS, f, came_by=999)[0], DROP, "from a TAP, unjudged")
    eq(seen.count(0)[6 + 13] - before, 1)
    eq(run(EGRESS, f, came_by=999, mark=0x5abc)[0:3:2], (0, 0xabc), "judged; the stamp comes off")
    eq(run(EGRESS, f, came_by=998)[0], DROP, "from a device that nobody has listed, by a machine's address")
    DEVICES.set(u32(998), b"\1")
    eq(run(EGRESS, f, came_by=998)[0], 0, "from no machine")
    DEVICES.rm(u32(998))


# ---- DNS

@case
def questions_go_to_sentry_gw_and_answers_come_from_the_gateway():
    vm = Vm()
    vm.budget()
    for ask, answer in ((udp(ME, GW, 40000, 53, b"odd"), udp(SGW, ME, 53, 40000, b"even")),
                        (udp(ME, GW, 40000, 53, check=False), udp(SGW, ME, 53, 40000, check=False)),
                        (tcp(ME, GW, 40000, 53, SYN), tcp(SGW, ME, 53, 40000, SYN | ACK)),
                        (tcp(ME, GW, 40000, 53, ACK, b"question"), tcp(SGW, ME, 53, 40000, ACK, b"answer!"))):
        for prog, f, want, verdict in ((INGRESS, ask, (ME, SGW), NEXT), (EGRESS, answer, (GW, ME), 0)):
            said, left, *_ = run(prog, f)
            eq((said, addresses(left)), (verdict, want))
            eq(left[34:40] + left[42:50], f[34:40] + f[42:50], "ports and data")
            assert sums_right(left), "checksums"
            eq(left[40:42] == b"\0\0" and f[23] == 17, f[40:42] == b"\0\0" and f[23] == 17, "no checksum stays none")
    eq(vm.count()[71], 4, "redirects")
    assert vm.spent()[0] > 0 and vm.spent()[1] > 0, "DNS costs budget"


@case
def other_resolvers_and_service_ports_are_shut():
    vm = Vm()
    vm.grant(), vm.grant("8.8.8.8"), vm.port(53, 17), vm.port(853, 6)
    for f, reason in ((udp(ME, "8.8.8.8", 1, 53), 4), (tcp(ME, "8.8.8.8", 1, 53, SYN), 4), (tcp(ME, "8.8.8.8", 1, 853, SYN), 4),
                      (udp(ME, NEAR, 1, 53), 4), (tcp(ME, SGW, 1, 22, SYN), 15), (tcp(ME, GW, 1, 80, SYN), 15),
                      (udp(ME, SGW, 1, 8053), 15), (ping(ME, GW, 8), 42)):
        before = vm.drops().get(reason, 0)
        eq((vm.out(f), vm.drops().get(reason, 0)), (DROP, before + 1), addresses(f))
    eq(vm.would_drop(), {}, "each was dropped")
    eq(Vm(sgw=None).out(udp(ME, GW, 1, 53)), DROP, "no sentry-gw, no answer")


@case
def a_guest_may_ask_sentry_gw_itself():
    vm = Vm()
    eq(vm.out(udp(ME, SGW, 40000, 53)), NEXT)
    verdict, left, *_ = run(EGRESS, udp(SGW, ME, 53, 40000))
    eq((verdict, addresses(left)), (0, (SGW, ME)), "the answer keeps its source")
    eq(addresses(run(EGRESS, udp(SGW, ME, 53, 40001))[1]), (GW, ME), "another port's was redirected")


@case
def the_last_question_says_whose_the_answer_is():
    vm = Vm()
    for old in (0, 131):
        eq(vm.out(udp(ME, SGW, 40000, 53)), NEXT)
        if old:
            vm.age(old, SGW, 40000, 53, 17)
        eq(vm.out(udp(ME, GW, 40000, 53)), NEXT)
        eq(addresses(run(EGRESS, udp(SGW, ME, 53, 40000))[1]), (GW, ME), f"the older question {old} s ago")
        eq(vm.made(), 1, "flows")
        if not old:
            eq(vm.out(udp(ME, SGW, 40000, 53)), NEXT)
            eq(addresses(run(EGRESS, udp(SGW, ME, 53, 40000))[1]), (SGW, ME), "sentry-gw itself, asked again")


@case
def a_tripped_budget_stops_dns_and_answers_of_published_ports():
    vm = Vm()
    vm.budget(tx=2000)
    eq(vm.to(tcp(PEER, ME, 5000, 8080, SYN)), 0)
    eq(vm.out(tcp(ME, PEER, 8080, 5000, SYN | ACK)), NEXT)
    eq(vm.out(tcp(ME, PEER, 8080, 5000, ACK, b"x" * 1400)), NEXT)
    eq(vm.out(tcp(ME, PEER, 8080, 5000, ACK, b"x" * 1400)), DROP, "past the limit")
    eq(vm.out(tcp(ME, PEER, 8080, 5000, ACK)), DROP, "small ones too")
    eq(vm.out(udp(ME, GW, 40000, 53)), DROP, "DNS")
    eq(vm.drops(), {1: 3})


# ---- the rate of questions

ASK = udp(ME, GW, 40000, 53)
RATE_DROP, GAP = 43, S // 100


def flood(vm, frame, runs):
    """The same frame from four CPUs: how many passed, how many the rate stopped, and the most it may let by."""
    start = now()
    pushers = [threading.Thread(target=run, args=(INGRESS, frame), kwargs=dict(repeat=runs)) for _ in range(4)]
    [t.start() for t in pushers], [t.join() for t in pushers]
    return vm.count()[2], vm.drops().get(RATE_DROP, 0), 200 + (now() - start) // GAP + 1


@case
def a_hundred_questions_a_second_lose_nothing():
    vm = Vm()
    said = [vm.out(ASK) for _ in range(400)]
    assert said[:200] == [NEXT] * 200 and DROP in said, "200 at once and no more"
    start = now()
    for n in range(1, 301):   # with nothing left of the burst
        while now() < start + n * GAP:
            time.sleep(0.001)
        eq(vm.out(ASK), NEXT, f"question {n}")


@case
def a_flood_of_questions_gets_the_burst_and_the_rate():
    direct = udp(ME, SGW, 40000, 53)
    for what, flags, f in (("a policy", ALL, ASK), ("a budget only", REDIRECT, ASK), ("asks sentry-gw itself", 0, direct),
                           ("the same with a policy", ALL, direct), ("TCP", ALL, tcp(ME, GW, 40000, 53, SYN))):
        vm = Vm(flags=flags)
        vm.budget(tx=1 << 40)
        passed, dropped, most = flood(vm, f, 200_000)
        eq(passed + dropped, 800_000, what)
        assert 200 <= passed <= most, f"{what}: {passed} passed, at most {most} may"
        eq(vm.spent()[0], passed * len(f), f"{what}: only what passed costs budget")
        seen = EVENTS.drain()
        eq({(e.vid, e.reason, e.dport) for e in seen}, {(vm.vid, RATE_DROP, 53)}, what)
        assert len(seen) <= 3, f"{what}: {len(seen)} events"


@case
def a_neighbour_asks_on_during_a_flood():
    loud = Vm()
    [loud.out(ASK) for _ in range(300)]
    near = Vm()
    for n in range(150):
        loud.meta(*loud.args)
        [loud.out(ASK) for _ in range(5)]
        eq(loud.out(tcp(ME, NEAR, 1, 8080, SYN)), NEXT, "what is no question passes")
        near.meta(*near.args)
        eq(near.out(ASK), NEXT, f"the neighbour's question {n + 1}")
    eq(near.drops(), {})
    assert loud.drops().get(RATE_DROP, 0) > 500, loud.drops()


@case
def lookups_over_tcp_pass_and_count_by_the_segment():
    vm = Vm()
    for n in range(33):   # 198 segments
        for flags, data in ((SYN, b""), (ACK, b""), (ACK, b"question"), (ACK, b""), (ACK | FIN, b""), (ACK, b"")):
            eq(vm.out(tcp(ME, GW, 40000 + n, 53, flags, data)), NEXT, f"lookup {n + 1}")
    eq(vm.drops(), {})
    assert DROP in [vm.out(tcp(ME, GW, 50000, 53, SYN)) for _ in range(200)], "no limit"
    time.sleep(0.05)
    eq(vm.out(tcp(ME, GW, 50000, 53, SYN)), NEXT, "sent again")


@case
def a_gso_frame_of_questions_counts_each():
    vm = Vm()
    f = udp(ME, GW, 40000, 53, b"question" * 150)
    eq((vm.out(f, gso=8), vm.out(f, gso=8), vm.drops()), (NEXT, DROP, {RATE_DROP: 1}), "150 questions in each")
    eq(vm.out(ASK), NEXT, "the refused ones took nothing")


@case
def observing_a_flood_of_questions_all_are_redirected():
    vm = Vm(mode=1)
    for n in range(400):
        verdict, left, *_ = run(INGRESS, ASK)
        eq((verdict, addresses(left)), (NEXT, (ME, SGW)), f"question {n + 1}")
    eq(vm.count()[71], 400, "redirects")
    assert 100 < vm.would_drop().get(RATE_DROP, 0) <= 200, vm.would_drop()
    eq(vm.drops(), {}, "nothing was dropped")


# ---- flows

@case
def answers_to_a_published_port_pass_and_nothing_else_from_it():
    vm = Vm()
    eq(vm.to(tcp(PEER, ME, 5000, 8080, SYN)), 0)
    for f in (tcp(ME, PEER, 8080, 5000, SYN | ACK), tcp(ME, PEER, 8080, 5000, ACK, b"HTTP/1.0 200"),
              tcp(ME, PEER, 8080, 5000, ACK | FIN), tcp(ME, PEER, 8080, 5000, ACK)):
        eq(vm.out(f), NEXT)
    eq(vm.to(udp(PEER, ME, 6000, 8080)), 0)
    eq(vm.out(udp(ME, PEER, 8080, 6000)), NEXT)
    for f in (tcp(ME, PEER, 8080, 9998, SYN), udp(ME, PEER, 8080, 9999), udp(ME, OTHER, 8080, 6000), udp(ME, PEER, 8081, 6000),
              udp(ME, PEER, 8080, 5000), tcp(ME, PEER, 8080, 5000, SYN)):
        eq(vm.out(f), DROP, "unasked")


@case
def a_ping_from_outside_is_answered_but_none_goes_out():
    vm = Vm()
    vm.grant()
    eq((vm.to(ping(PEER, ME, 8)), vm.out(ping(ME, PEER, 0))), (0, NEXT))
    eq((vm.out(ping(ME, PEER, 0, id=78)), vm.out(ping(ME, GRANTED, 8)), vm.out(ping(ME, OTHER, 8))), (DROP,) * 3)
    eq(vm.to(ping(PEER, ME, 3)), 0)
    eq(vm.out(ping(ME, PEER, 3)), DROP, "an error message opens nothing")
    vm = Vm()
    eq(vm.to(ping(PEER, ME, 8, id=0)), 0)
    eq([vm.out(ping(ME, PEER, kind, id=0)) for kind in (3, 8, 11, 13, 0)], [DROP] * 4 + [NEXT], "only the reply answers")


@case
def what_a_peer_sends_by_another_protocol_opens_nothing():
    vm = Vm()
    for proto in (2, 47, 50, 132):
        eq(vm.to(frame(PEER, ME, proto, bytes(24))), 0, f"protocol {proto} arrives")
        eq(vm.out(frame(ME, PEER, proto, bytes(24))), DROP, f"the guest's own, protocol {proto}")
    eq((vm.drops(), vm.made()), ({42: 4}, 0))


@case
def machines_of_the_same_network_and_services():
    vm = Vm()
    for f, want in ((tcp(ME, NEAR, 1, 8080, SYN), NEXT), (udp(ME, NEAR, 1, 8080), NEXT), (tcp(ME, SVC, 1, 80, SYN), NEXT),
                    (tcp(ME, FAR, 1, 8080, SYN), DROP), (udp(ME, FAR, 1, 8080), DROP)):
        eq(vm.out(f), want, addresses(f))
    vm = Vm(east_west=0)
    for to in (NEAR, SVC):
        eq(vm.out(tcp(ME, to, 1, 8080, SYN)), DROP, "east_west off")
    eq((vm.to(tcp(NEAR, ME, 5000, 80, SYN)), vm.out(tcp(ME, NEAR, 80, 5000, SYN | ACK))), (DROP, DROP), "nor the other way")
    eq((vm.to(udp(NEAR, ME, 5000, 80)), vm.out(udp(ME, NEAR, 80, 5000))), (DROP, DROP), "nor by UDP")
    eq(vm.connect(PEER, 5000), (0, NEXT), "others may ask")


@case
def expiry_stops_new_flows_only():
    vm = Vm()
    vm.grant()
    eq(vm.out(tcp(ME, GRANTED, 40000, 443, SYN)), NEXT)
    vm.grant(secs=-1)
    eq(vm.out(tcp(ME, GRANTED, 40000, 443, ACK, b"data")), NEXT, "the open one goes on")
    eq((vm.out(tcp(ME, GRANTED, 40001, 443, SYN)), vm.drops()), (DROP, {6: 1}), "a new one does not start")
    eq(vm.out(tcp(ME, GRANTED, 40000, 443, SYN)), DROP, "nor on the old port")
    eq(vm.out(tcp(ME, GRANTED, 40000, 443, ACK, b"data")), NEXT)


@case
def tcp_without_a_syn_opens_nothing():
    vm = Vm()
    vm.grant()
    for flags in (ACK, ACK | FIN, RST, SYN | ACK, 0):
        eq(vm.out(tcp(ME, GRANTED, 40000, 443, flags)), DROP)
    eq((vm.drops(), vm.made()), ({14: 5}, 0))
    eq(vm.out(tcp(ME, OTHER, 40000, 443, SYN)), DROP)
    eq((vm.drops().get(5), vm.made()), (1, 0))


@case
def udp_needs_a_grant_and_a_listed_port():
    vm = Vm()
    vm.grant(), vm.port(123, 17), vm.port(80, 6)
    for f, want in ((udp(ME, GRANTED, 1, 443), DROP), (udp(ME, GRANTED, 1, 80), DROP), (udp(ME, GRANTED, 1, 123), NEXT),
                    (udp(ME, OTHER, 1, 123), DROP)):
        eq(vm.out(f), want, addresses(f))
    eq(vm.drops(), {17: 2, 5: 1})


@case
def a_new_epoch_asks_again_and_expiry_does_not_count():
    vm = Vm()
    vm.grant(), vm.grant(OTHER)
    for to in (GRANTED, OTHER):
        eq(vm.out(tcp(ME, to, 40000, 443, SYN)), NEXT)
    vm.grant(secs=-1), GRANTS.rm(u32(vm.vid, num(OTHER)))
    eq(vm.out(tcp(ME, OTHER, 40000, 443, ACK, b"x")), NEXT, "same epoch")
    eq(vm.to(tcp(PEER, ME, 5000, 80, SYN)), 0)
    vm.bump()
    eq(vm.out(tcp(ME, GRANTED, 40000, 443, ACK, b"x")), NEXT, "still named by the policy")
    eq(vm.flow(GRANTED, 40000, 443)[4], 2, "the flow has the new epoch")
    eq(vm.out(tcp(ME, OTHER, 40000, 443, ACK, b"x")), DROP, "taken out of the policy")
    eq(vm.out(tcp(ME, PEER, 80, 5000, SYN | ACK)), NEXT, "answers are no matter of policy")


@case
def neither_side_takes_over_a_live_flow():
    vm = Vm()
    vm.grant()
    vm.out(tcp(ME, GRANTED, 40000, 443, SYN)), vm.to(tcp(GRANTED, ME, 443, 40000, SYN | ACK))
    vm.to(tcp(GRANTED, ME, 443, 40000, SYN))
    eq(vm.flow(GRANTED, 40000, 443)[0], 1, "opened by the guest")
    vm.out(tcp(ME, GRANTED, 40000, 443, ACK | FIN)), vm.to(tcp(GRANTED, ME, 443, 40000, ACK | FIN))
    eq(vm.flow(GRANTED, 40000, 443)[2:4], (1, 1), "both done")
    for secs in (0, 121):   # conntrack's time for it
        vm.age(secs, GRANTED, 40000, 443)
        vm.to(tcp(GRANTED, ME, 443, 40000, SYN))
        eq(vm.flow(GRANTED, 40000, 443)[0], 1, f"still the guest's after {secs} s")
    vm.age(131, GRANTED, 40000, 443)
    vm.sweep(GRANTED, 40000, 443)
    vm.to(tcp(GRANTED, ME, 443, 40000, SYN))
    eq(vm.flow(GRANTED, 40000, 443)[0], 2, "a call of the peer's, once the flow is gone")
    eq(vm.out(tcp(ME, GRANTED, 40000, 443, SYN | ACK)), NEXT)


@case
def a_dead_flow_is_left_alone_until_sentryd_removes_it():
    for flags, proto, port in ((ALL, 6, 443), (ALL & ~SNI, 6, 443), (ALL, 17, 123)):
        vm, at = Vm(flags=flags), (GRANTED, 1, port, proto)
        vm.grant(), vm.port(123, 17)
        ask = lambda: vm.out(tcp(ME, GRANTED, 1, port, SYN, seq=900_000_000) if proto == 6 else udp(ME, GRANTED, 1, port))
        eq(ask(), NEXT)
        vm.age(131, *at)
        dead = vm.entry(*at)
        eq((ask(), vm.drops()), (DROP, {40: 1}), "the guest's next is told that it is busy")
        if proto == 6:
            eq((vm.out(tcp(ME, GRANTED, 1, port, ACK)), vm.drops()), (DROP, {40: 1, 14: 1}), "the rest of the old one")
        answers = [tcp(GRANTED, ME, port, 1, flags) for flags in (SYN, SYN | ACK, ACK, FIN | ACK)] if proto == 6 else [udp(GRANTED, ME, port, 1)]
        eq([vm.to(f) for f in answers], [0] * len(answers), "the peer's arrive")
        eq((vm.entry(*at) == dead, CALLS.get(vm.key(*at)), vm.made()), (True, None, 1), "nobody writes to it or opens another")
        reply = tcp(ME, GRANTED, 1, port, SYN | ACK) if proto == 6 else udp(ME, GRANTED, 1, port)
        eq(vm.out(reply), DROP, "nor does the guest's answer to them leave")
        eq(vm.connect(PEER, 5000), (0, NEXT), "a published port meanwhile")
        vm.sweep(*at)
        eq((ask(), vm.flow(*at)[0]), (NEXT, 1), "once it is gone")


@case
def what_the_guest_opens_ends_the_peers_call():
    vm, at = Vm(), (GRANTED, 1, 443)
    vm.grant()
    eq(vm.to(tcp(GRANTED, ME, 443, 1, SYN)), 0)
    eq((FLOWS.get(vm.key(*at)), vm.flow(*at)[0], vm.made()), (None, 2, 1), "a call")
    for _ in range(2):
        eq(vm.out(tcp(ME, GRANTED, 1, 443, SYN)), NEXT)
        eq((CALLS.get(vm.key(*at)), vm.flow(*at)[0], vm.made()), (None, 1, 1), "a flow")
        eq(vm.to(tcp(GRANTED, ME, 443, 1, SYN)), 0, "the peer asks once more")


@case
def a_fin_with_a_syn_ends_nothing():
    vm = Vm()
    vm.grant()
    vm.out(tcp(ME, GRANTED, 40000, 443, SYN | FIN)), vm.to(tcp(GRANTED, ME, 443, 40000, SYN | FIN))
    eq(vm.flow(GRANTED, 40000, 443)[2:4], (0, 0))


@case
def a_syn_from_both_sides_at_once_leaves_the_flow_the_guests():
    for first in ("nothing", "a call of the peer's"):
        vm = Vm()
        vm.grant()
        turn = mmap.mmap(-1, 16)   # shared with the child: [0:8] whose turn, [8:16] the child's last
        at = lambda i: struct.unpack_from("<Q", turn, i)[0]
        ports = range(2000, 5000)
        child = os.fork()
        if not child:
            for i, port in enumerate(ports, 1):
                go = ready(EGRESS, tcp(GRANTED, ME, 443, port, SYN))
                if first != "nothing":
                    go()
                struct.pack_into("<Q", turn, 8, 2 * i - 1)
                while at(0) < i:
                    pass
                go()
                struct.pack_into("<Q", turn, 8, 2 * i)
            os._exit(0)
        for i, port in enumerate(ports, 1):
            go = ready(INGRESS, tcp(ME, GRANTED, port, 443, SYN))
            while at(8) < 2 * i - 1:
                pass
            struct.pack_into("<Q", turn, 0, i)
            go()
            while at(8) < 2 * i:
                pass
        eq(os.waitpid(child, 0)[1], 0)
        lost = sum(vm.flow(GRANTED, port, 443)[0] != 1 for port in ports)
        eq(lost, 0, f"flows that became the peer's, with {first} there before")
        eq((sum(CALLS.get(vm.key(GRANTED, port, 443)) is not None for port in ports), vm.made()), (0, 3000), "calls beside them, and the sum")


@case
def a_flow_is_counted_once_and_capped():
    vm = Vm()
    vm.grant()
    for _ in range(3):
        vm.out(tcp(ME, GRANTED, 40000, 443, SYN))
    eq(vm.made(), 1)
    MADE.set(u32(vm.vid), struct.pack("<Q", 7000))
    eq(vm.out(tcp(ME, GRANTED, 40001, 443, SYN)), NEXT)
    MADE.set(u32(vm.vid), struct.pack("<Q", 8192))
    eq(vm.out(tcp(ME, GRANTED, 40002, 443, SYN)), DROP)
    eq(vm.connect(PEER, 5000), (0, NEXT), "the guest's flows do not shut it to peers")
    MADE.set(u32(vm.vid), struct.pack("<Q", 8192 + 3072))
    eq(vm.to(tcp(PEER, ME, 5001, 80, SYN)), DROP)
    eq(vm.drops(), {27: 2})
    eq(vm.out(tcp(ME, GRANTED, 40001, 443, ACK)), NEXT, "the open ones go on")
    GONE.set(u32(vm.vid), struct.pack("<Q", 5000))
    eq(vm.out(tcp(ME, GRANTED, 40002, 443, SYN)), NEXT, "room again")


@case
def without_a_policy_no_flow_takes_room():
    vm = Vm(flags=0)
    eq((vm.out(tcp(ME, OTHER, 1, 443, SYN)), vm.out(udp(ME, OTHER, 1, 443)), vm.connect(PEER, 5000)), (NEXT, NEXT, (0, NEXT)))
    eq((vm.made(), vm.flow(OTHER, 1, 443), vm.flow(PEER, 8080, 5000)), (0, None, None))


@case
def closed_connections_do_not_shut_a_published_port():
    vm = Vm()
    for n in range(4000):
        eq(vm.connect(PEER, 1000 + n), (0, NEXT), f"connection {n + 1}")
        vm.out(tcp(ME, PEER, 8080, 1000 + n, FIN | ACK)), vm.to(tcp(PEER, ME, 1000 + n, 8080, FIN | ACK))


@case
def a_flood_at_a_published_port_replaces_only_its_own():
    vm = Vm()
    for n in range(300):
        eq(vm.connect(PEER, 1000 + n), (0, NEXT))
    for n in range(5000):   # a third unanswered, a third answered, a third refused by the guest
        a = f"198.18.{n >> 8}.{n & 255}"
        eq(vm.to(tcp(a, ME, 7, 8080, SYN)), 0, f"SYN {n + 1}")
        if n % 3:
            vm.out(tcp(ME, a, 8080, 7, SYN | ACK if n % 3 == 1 else RST | ACK))
        eq((vm.to(udp(a, ME, 7, 53)), vm.out(udp(ME, a, 53, 7))), (0, NEXT), f"datagram {n + 1}")
    assert 3000 <= vm.made() <= 3072, f"{vm.made()} flows"
    eq(sum(k[:4] == u32(vm.vid) for k in CALLS.keys()), vm.made(), "calls that are there, and the sum")
    eq(sum(vm.flow(PEER, 8080, 1000 + n) is None for n in range(300)), 0, "live connections lost")
    eq(vm.connect(PEER, 999), (0, NEXT), "a new one")


@case
def a_flood_with_sentryd_stopped_shuts_neither_the_port_nor_the_guest():
    vm = Vm()
    vm.grant()
    flows = [(GRANTED, n, 443) for n in range(1, 201)]
    for n, at in enumerate(flows):
        eq(vm.out(tcp(ME, GRANTED, at[1], 443, SYN)), NEXT)
        if n % 2:
            vm.age(131, *at)
    before = [vm.entry(*at) for at in flows]
    for n in range(8000):
        a = f"198.18.{n >> 8}.{n & 255}"
        eq(vm.to(tcp(a, ME, 7, 8080, SYN)), 0, f"SYN {n + 1}")
        if n % 500 == 0:
            eq(vm.connect(PEER, 1000 + n), (0, NEXT), f"a caller after {n + 1}")
    eq([vm.entry(*at) for at in flows] == before, True, "the guest's flows as they were")
    eq(vm.out(tcp(ME, GRANTED, 999, 443, SYN)), NEXT, "and a new one of its own")
    assert vm.made() <= 3072 + 201, vm.made()


@case
def a_flood_on_four_processors_leaves_no_call_without_a_place():
    vm = Vm()
    vm.grant()
    each, rounds, cpus = 15_000, 4, min(4, os.cpu_count())
    assert cpus > 1, "needs two processors"
    line, kids = mmap.mmap(-1, 4), []
    for c in range(cpus):
        kids.append(os.fork())
        if not kids[-1]:
            try:
                os.sched_setaffinity(0, {c})
                d = ctypes.create_string_buffer(bytes(36) + u32(0, IF) + bytes(148), 192)
                keep = [ctypes.create_string_buffer(tcp(f"198.{18 + c}.{n >> 8}.{n & 255}", ME, 7, 8080, SYN)) for n in range(each)]
                calls = [ctypes.create_string_buffer(struct.pack("<IIIIQQIIIIQQIIII", EGRESS, 0, len(f) - 1, 0, ctypes.addressof(f), 0, 1, 0,
                                                                 192, 0, ctypes.addressof(d), 0, 0, 0, 0, 0), 128) for f in keep]
                line[c] = 1
                while line[:cpus] != b"\1" * cpus:
                    pass
                failed = sum(libc.syscall(321, 10, b, 128) < 0 for _ in range(rounds) for b in calls)
                os._exit(failed != 0)
            finally:
                os._exit(2)
    eq([os.waitpid(pid, 0)[1] for pid in kids], [0] * cpus, "the callers")
    mine = lambda keys: {k for k in keys if k[:4] == u32(vm.vid)}
    there, placed = mine(CALLS.keys()), {ASKED.get(at) for at in mine(ASKED.keys())}
    lost = vm.drops().get(40, 0)
    print(f"      {cpus * each * rounds} SYNs on {cpus} processors: {len(there)} calls, {len(there - placed)} without a place, {lost} SYNs did not get the lock")
    eq(len(there - placed), 0, "calls without a place")
    assert 3000 <= len(there) <= 3072, f"{len(there)} calls"
    eq(vm.made(), len(there), "the sum")
    assert lost < cpus * each * rounds // 100, f"{lost} lost their try"
    locks = Map("SENTRY_PLACE_LOCKS")
    eq(sum(locks.get(u32(n)) != u32(0) for n in range(locks.most)), 0, "locks still held")
    eq((vm.out(tcp(ME, GRANTED, 999, 443, SYN)), vm.connect(PEER, 999)), (NEXT, (0, NEXT)), "the guest's own, and the next caller")


@case
def a_caller_that_comes_back_leaves_no_place_behind():
    vm, sums = Vm(), [MADE.get(u32(0)) or bytes(8), bytes(8)]
    vm.grant()
    for n in range(8000):     # sentryd has removed it each time, and does not know of places
        eq(vm.connect(PEER, 1000), (0, NEXT), f"time {n}")
        if n < 7999:
            CALLS.rm(vm.key(PEER, 8080, 1000))
            MADE.set(u32(0), sums[0]), MADE.set(u32(vm.vid), sums[1])
    others = [vm.connect(PEER, 2000 + n)[0] for n in range(1000)]
    assert others.count(DROP) < 10, f"{others.count(DROP)} of 1000 new callers found no place"


@case
def connections_that_live_are_never_replaced():
    vm = Vm()
    said = [vm.connect(PEER, 1000 + n)[0] for n in range(6000)]
    live = [n for n, verdict in enumerate(said) if verdict == 0]
    assert 2500 <= len(live) <= 3072 and DROP in said, len(live)
    eq(sum(vm.flow(PEER, 8080, 1000 + n) is None for n in live), 0, "lost")


@case
def the_fuller_the_table_the_less_for_each():
    vm, used = Vm(), MADE.get(u32(0)) or bytes(8)
    vm.grant()
    MADE.set(u32(vm.vid), struct.pack("<Q", 100))
    try:
        MADE.set(u32(0), struct.pack("<Q", 262144 - 32 * 100))
        eq(vm.out(tcp(ME, GRANTED, 1, 443, SYN)), DROP, "has its 32nd of what is left")
        vm = Vm()
        vm.grant()
        eq((vm.out(tcp(ME, GRANTED, 1, 443, SYN)), vm.connect(PEER, 5000)), (NEXT, (0, NEXT)), "another machine")
    finally:
        MADE.set(u32(0), used)


@case
def a_flow_that_cannot_be_counted_is_refused():
    vm = Vm()
    vm.grant()
    filler = []
    try:
        for vid in range(1 << 30, (1 << 30) + 20000):
            MADE.set(u32(vid), bytes(8))
            filler.append(vid)
    except OSError:
        pass
    try:
        eq((vm.out(tcp(ME, GRANTED, 1, 443, SYN)), vm.to(tcp(PEER, ME, 1, 80, SYN)), vm.drops()), (DROP, DROP, {27: 2}))
    finally:
        [MADE.rm(u32(vid)) for vid in filler]


@case
def a_flow_without_an_answer_has_to_open_again():
    vm = Vm()
    vm.grant(), vm.port(123, 17)
    eq(vm.out(udp(ME, GRANTED, 1, 123)), NEXT)
    vm.age(131, GRANTED, 1, 123, 17)
    vm.grant(secs=-1)
    eq((vm.out(udp(ME, GRANTED, 1, 123)), vm.drops()), (DROP, {40: 1}))     # over, and still there
    vm.sweep(GRANTED, 1, 123, 17)
    eq((vm.out(udp(ME, GRANTED, 1, 123)), vm.drops()), (DROP, {40: 1, 6: 1}))     # new, and the grant has ended


# ---- TLS names

def hello(host, more=b""):
    sni = struct.pack("!HBH", len(host) + 3, 0, len(host)) + host.encode()
    ext = struct.pack("!HH", 0, len(sni)) + sni + more
    body = b"\x03\x03" + bytes(32) + b"\0" + b"\0\x02\x13\x01" + b"\x01\0" + struct.pack("!H", len(ext)) + ext
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


@case
def only_a_granted_name_opens_the_flow():
    vm = Vm(flags=ALL)
    vm.grant(names=("a.test", "example.com")), vm.port(5432, 6)
    for sport, host, want in ((1, "example.com", NEXT), (2, "evil.test", DROP), (3, "A.test", NEXT)):
        eq(vm.out(tcp(ME, GRANTED, sport, 443, SYN, seq=999)), NEXT)
        eq(vm.to(tcp(GRANTED, ME, 443, sport, SYN | ACK, seq=1999, ack=1000)), 0)
        eq(vm.out(tcp(ME, GRANTED, sport, 443, ACK, hello(host))), want, host)
    eq(vm.out(tcp(ME, NEAR, 4, 443, SYN, seq=999)), NEXT)
    eq(vm.out(tcp(ME, NEAR, 4, 443, ACK, hello("evil.test"))), NEXT, "no names within the network")
    eq(vm.out(tcp(ME, GRANTED, 5, 5432, SYN, seq=999)), NEXT)
    eq(vm.out(tcp(ME, GRANTED, 5, 5432, ACK, hello("evil.test"))), NEXT, "a listed port needs no hello")
    eq(vm.to(tcp(PEER, ME, 5000, 443, SYN)), 0)
    eq(vm.out(tcp(ME, PEER, 443, 5000, ACK, b"\x16\x03\x03\0\x01\x02")), NEXT, "a server's own TLS")


@case
def a_hello_in_two_segments_is_judged_as_one():
    vm = Vm(flags=ALL)
    vm.grant()
    for sport, host, want in ((1, "example.com", NEXT), (2, "evil.test", DROP)):
        eq(vm.out(tcp(ME, GRANTED, sport, 443, SYN, seq=999)), NEXT)
        eq(vm.to(tcp(GRANTED, ME, 443, sport, SYN | ACK, seq=1999, ack=1000)), 0)
        whole = hello(host)
        eq(vm.out(tcp(ME, GRANTED, sport, 443, ACK, whole[:20])), NEXT, "the first part")
        eq(vm.out(tcp(ME, GRANTED, sport, 443, ACK, whole[20:], seq=1020)), want, host)
    eq(vm.drops(), {7: 1})


@case
def without_the_offsets_of_sk_buff_nothing_passes():
    vm = Vm(flags=0)
    eq(vm.out(tcp(ME, GRANTED, 1, 443, SYN)), NEXT)
    NODE.set(u32(0), NODE.get(u32(0))[:28] + bytes(12))
    eq(vm.out(tcp(ME, GRANTED, 1, 443, SYN)), DROP)
    eq(vm.drops(), {29: 1})


@case
def a_port_taken_out_of_the_policy_ends_its_connections():
    for flags, want in ((ALL, DROP), (ALL & ~SNI, NEXT)):
        vm = Vm(flags=flags)
        vm.grant(), vm.port(5432, 6)
        eq(vm.out(tcp(ME, GRANTED, 5, 5432, SYN)), NEXT)
        eq(vm.out(tcp(ME, GRANTED, 5, 5432, ACK, b"select 1")), NEXT)
        PORTS.rm(struct.pack("<IHBB", vm.vid, 5432, 6, 0))
        vm.bump()
        for _ in range(2):
            eq(vm.out(tcp(ME, GRANTED, 5, 5432, ACK, b"select 1")), want, "no hello was read" if want == DROP else "names are no matter")
        eq(vm.drops(), {16: 2} if want == DROP else {})


# ---- a frame that is dropped writes no flow

def talk(vm, sport=1, host="example.com"):
    """A connection up to its hello; the number of its next byte."""
    eq(vm.out(tcp(ME, GRANTED, sport, 443, SYN, seq=999)), NEXT)
    eq(vm.to(tcp(GRANTED, ME, 443, sport, SYN | ACK, seq=1999, ack=1000)), 0)
    eq(vm.out(tcp(ME, GRANTED, sport, 443, ACK, hello(host))), NEXT, host)
    return 1000 + len(hello(host))


def opened(vm, sport=1):
    """The same up to its first data."""
    at = talk(vm, sport)
    eq(vm.to(tcp(GRANTED, ME, 443, sport, ACK, b"\x16\x03\x03\0\x50\x02" + bytes(80), seq=2000, ack=at)), 0)
    eq(vm.out(tcp(ME, GRANTED, sport, 443, ACK, b"\x17" * 10, seq=at)), NEXT)
    return at + 10


# How a SYN asks for Multipath TCP.
MULTIPATH = bytes([30, 12]) + bytes(10)


@case
def a_syn_that_the_gate_refuses_leaves_the_old_flow_as_it_was():
    for how in (dict(options=MULTIPATH), dict(data=b"early"), dict(seq=1000)):
        vm = Vm(flags=ALL)
        vm.grant(names=("a.test", "b.test"))
        at = talk(vm, host="a.test")
        vm.grant(names=("b.test",)), vm.bump()
        before = vm.entry(GRANTED, 1, 443)
        eq(vm.out(tcp(ME, GRANTED, 1, 443, SYN, **{"seq": 900_000_000, **how})), DROP, f"the SYN, {how}")
        eq(vm.entry(GRANTED, 1, 443), before, f"the flow after it, {how}")
        eq(vm.out(tcp(ME, GRANTED, 1, 443, ACK, seq=at)), DROP, "a.test is no longer in the policy")


@case
def segments_that_the_gate_refuses_neither_end_nor_renew_a_flow():
    vm = Vm(flags=ALL)
    vm.grant()
    at = opened(vm)
    vm.age(100, GRANTED, 1, 443)
    vm.bump()
    before = vm.entry(GRANTED, 1, 443)
    for flags, data, seq in ((RST, b"x", at), (RST | ACK, b"x", at), (ACK | URG, b"x", at), (ACK, b"x", 990), (ACK | FIN, b"", at + (1 << 31)),
                             (0, b"x", at), (FIN, b"", at)):
        eq(vm.out(tcp(ME, GRANTED, 1, 443, flags, data, seq=seq)), DROP, f"flags {flags:#x}")
        eq(vm.entry(GRANTED, 1, 443), before, f"the flow after flags {flags:#x}")
    eq((vm.out(tcp(ME, GRANTED, 1, 443, RST, seq=at)), vm.flow(GRANTED, 1, 443)[2]), (NEXT, 2), "one that passes")


@case
def a_syn_that_the_gate_refuses_makes_no_flow():
    vm = Vm(flags=ALL)
    vm.grant()
    for how in (dict(options=MULTIPATH), dict(data=b"early")):
        eq(vm.out(tcp(ME, GRANTED, 1, 443, SYN, **how)), DROP)
        eq((vm.flow(GRANTED, 1, 443), vm.made()), (None, 0), f"{how}")
    eq((vm.out(tcp(ME, GRANTED, 1, 443, SYN)), vm.made()), (NEXT, 1), "a plain one")


def spend(vm):
    SPENT.set(u32(vm.vid), struct.pack("<QQII", 10**9, 0, 1, 0))


def wait(vm):
    RATE.set(u32(vm.vid), struct.pack("<QQqQ", 1, 1, -10**9, now()))


@case
def what_the_rate_or_the_budget_stops_writes_no_flow():
    for stop in (spend, wait):
        vm = Vm()
        vm.grant(), vm.port(123, 17), vm.budget(tx=10**6)
        eq(vm.out(tcp(ME, GRANTED, 1, 443, SYN)), NEXT)
        vm.age(100, GRANTED, 1, 443)
        vm.bump()
        before = vm.entry(GRANTED, 1, 443)
        stop(vm)
        spent = vm.spent()
        for f in (tcp(ME, GRANTED, 1, 443, ACK, b"x"), tcp(ME, GRANTED, 1, 443, FIN | ACK), tcp(ME, GRANTED, 1, 443, RST),
                  tcp(ME, GRANTED, 1, 443, SYN), tcp(ME, GRANTED, 2, 443, SYN), udp(ME, GRANTED, 1, 123)):
            eq(vm.out(f), DROP)
            eq(vm.entry(GRANTED, 1, 443), before, "the flow that was there")
        eq((vm.flow(GRANTED, 2, 443), vm.flow(GRANTED, 1, 123, 17), vm.made()), (None, None, 1), "new ones")
        eq(vm.spent(), spent, "what does not leave costs nothing")


@case
def a_hello_that_the_rate_or_the_budget_stops_is_a_lost_segment():
    first = hello("example.com")
    for stop in (spend, wait):
        for then in (first, hello("example.org")):   # not granted, as long as the first
            vm = Vm(flags=ALL)
            vm.grant(), vm.budget(tx=10**6)
            eq(vm.out(tcp(ME, GRANTED, 1, 443, SYN, seq=999)), NEXT)
            eq(vm.to(tcp(GRANTED, ME, 443, 1, SYN | ACK, seq=1999, ack=1000)), 0)
            stop(vm)
            eq(vm.out(tcp(ME, GRANTED, 1, 443, ACK, first)), DROP, "the hello")
            vm.budget(tx=10**6), RATE.set(u32(vm.vid), bytes(32))
            verdict, left, *_ = run(INGRESS, tcp(ME, GRANTED, 1, 443, ACK, then))
            assert verdict == DROP or left[54:] == first, "another hello left in its place"
            eq(run(INGRESS, tcp(ME, GRANTED, 1, 443, ACK, first))[:2], (NEXT, tcp(ME, GRANTED, 1, 443, ACK, first)), "sent again")
            eq(vm.count()[72], 1, "read and counted once")


@case
def observing_a_refused_frame_goes_on_and_writes_no_flow():
    vm = Vm(flags=ALL, mode=1)
    vm.grant()
    at = opened(vm)
    vm.age(100, GRANTED, 1, 443)
    vm.bump()
    before = vm.entry(GRANTED, 1, 443)
    for flags, how in ((SYN, dict(seq=900_000_000, options=MULTIPATH)), (SYN, dict(seq=900_000_000, data=b"early")), (SYN, dict(seq=1000)),
                       (RST, dict(seq=at, data=b"x")), (RST | ACK, dict(seq=at, data=b"x")), (FIN, dict(seq=at)), (ACK, dict(seq=990, data=b"x"))):
        eq(vm.out(tcp(ME, GRANTED, 1, 443, flags, **how)), NEXT, f"flags {flags:#x}, {how}")
        eq(vm.entry(GRANTED, 1, 443), before, f"the flow after flags {flags:#x}, {how}")
    eq(vm.out(tcp(ME, GRANTED, 2, 443, SYN, options=MULTIPATH)), NEXT)
    eq((vm.flow(GRANTED, 2, 443), vm.made()), (None, 1), "no new one either")
    eq((sum(vm.would_drop().values()), vm.drops()), (8, {}))


@case
def a_question_that_does_not_leave_keeps_the_direct_ones_flow():
    vm = Vm()
    vm.budget(tx=10**6)
    eq(vm.out(udp(ME, SGW, 40000, 53)), NEXT)
    SPENT.set(u32(vm.vid), struct.pack("<QQII", 10**9, 0, 1, 0))
    eq(vm.out(udp(ME, GW, 40000, 53)), DROP)
    eq(vm.entry(SGW, 40000, 53, 17)[70], 0, "the answer belongs to the gateway")
    eq(vm.count()[71], 0, "redirects")


# ---- the Hello Gate's lock and slots

def together(rounds, *jobs):
    """Two processes in step: `job(k)` makes ready what both then call at once, after both calls of the round before.
    The sum of what the calls returned."""
    line = mmap.mmap(-1, 48)
    at = lambda i: struct.unpack_from("<Q", line, 8 * i)[0]

    def side(me):
        said = 0
        try:
            for k in range(1, rounds + 1):
                go = jobs[me](k)
                struct.pack_into("<Q", line, 8 * me, k)
                while at(1 - me) < k:
                    pass
                said += go()
                struct.pack_into("<Q", line, 32 + 8 * me, k)
                while at(5 - me) < k:
                    pass
        finally:
            struct.pack_into("<Q", line, 16 + 8 * me, said)
            for i in (me, 4 + me):
                struct.pack_into("<Q", line, 8 * i, 1 << 62)
    child = os.fork()
    if not child:
        try:
            side(1)
        finally:
            os._exit(0)
    side(0)
    eq(os.waitpid(child, 0)[1], 0)
    return at(2) + at(3)


def behind(got, want):
    """Whether a sequence number lies before another."""
    return (got - want) % (1 << 32) >= 1 << 31


@case
def two_segments_at_once_never_lead_the_gate_back():
    vm = Vm(flags=ALL)
    vm.grant()
    first = opened(vm)

    def job(me):
        def ready_for(k):
            seq = first + (2 * k + me) * 10
            go = ready(INGRESS, tcp(ME, GRANTED, 1, 443, ACK, b"\x17" * 10, seq=seq))
            # `Gate::top`
            return lambda: go()[0] == NEXT and behind(struct.unpack_from("<I", vm.entry(GRANTED, 1, 443), 20)[0], seq + 10)
        return ready_for
    eq(together(20_000, job(0), job(1)), 0, "segments that passed and that the gate forgot")


@case
def two_answers_at_once_are_both_noted():
    vm = Vm(flags=ALL)
    vm.grant()
    first = opened(vm)

    def job(me):
        def ready_for(k):
            ack = first + 2 * k + me
            go = ready(EGRESS, tcp(GRANTED, ME, 443, 1, ACK, seq=2086, ack=ack))
            # `Peer::acked`
            return lambda: go()[0] == 0 and behind(struct.unpack_from("<I", vm.entry(GRANTED, 1, 443), 52)[0], ack)
        return ready_for
    eq(together(20_000, job(0), job(1)), 0, "answers that the guest got and that the gate forgot")


def lock(vm, held, peer=GRANTED, sport=1, dport=443):
    """Takes the flow's lock or gives it back: bit 0 of `FlowVal::lock`."""
    key, v = vm.key(peer, sport, dport), vm.entry(peer, sport, dport)
    FLOWS.set(key, v[:72] + u32(struct.unpack_from("<I", v, 72)[0] & ~1 | held) + v[76:])


@case
def what_does_not_get_the_lock_is_dropped_and_noted_nowhere():
    for mode in (0, 1):
        vm = Vm(flags=ALL, mode=mode)
        vm.grant()
        at = opened(vm)
        theirs = tcp(GRANTED, ME, 443, 1, ACK, b"\x17" * 100, seq=2086, ack=at)
        mine = tcp(ME, GRANTED, 1, 443, ACK, b"\x17" * 10, seq=at, ack=2086)
        vm.age(100, GRANTED, 1, 443)
        lock(vm, True)
        before = vm.entry(GRANTED, 1, 443)
        for n, (send, f, passes) in enumerate(((vm.to, theirs, 0), (vm.out, mine, NEXT)), 1):
            eq((send(f), vm.would_drop() if mode else vm.drops()), (passes if mode else DROP, {40: n}), f"mode {mode}, segment {n}")
            # Observing, the time of a frame that arrives is noted, but nothing of the gate's.
            part = slice(8, 76) if mode else slice(None)
            eq(vm.entry(GRANTED, 1, 443)[part], before[part], f"mode {mode}, the flow after segment {n}")
        lock(vm, False)
        eq((vm.to(theirs), vm.out(mine)), (0, NEXT), "the same once the lock is free")
        # `Gate::top`, `Peer::top`
        v = vm.entry(GRANTED, 1, 443)
        eq((struct.unpack_from("<I", v, 20)[0], struct.unpack_from("<I", v, 48)[0]), (at + 10, 2186))


@case
def a_flow_without_names_needs_no_lock():
    vm = Vm(flags=ALL)
    vm.grant(), vm.port(5432, 6)
    eq(vm.out(tcp(ME, GRANTED, 5, 5432, SYN)), NEXT)
    lock(vm, True, sport=5, dport=5432)
    eq((vm.to(tcp(GRANTED, ME, 5432, 5, SYN | ACK)), vm.out(tcp(ME, GRANTED, 5, 5432, ACK, b"select 1"))), (0, NEXT))


@case
def of_two_first_syns_at_once_only_the_one_that_is_noted_leaves():
    vm = Vm(flags=ALL)
    vm.grant()

    def job(me):
        # Neither may follow the other.
        seq = 1000 + 500 * me

        def ready_for(k):
            go = ready(INGRESS, tcp(ME, GRANTED, 1000 + k, 443, SYN, seq=seq))
            # `Gate::start`
            return lambda: go()[0] == NEXT and struct.unpack_from("<I", vm.entry(GRANTED, 1000 + k, 443), 16)[0] != seq + 1
        return ready_for
    eq(together(3_000, job(0), job(1)), 0, "SYNs that left and that the gate knows nothing of")
    eq((sum(vm.drops().values()), vm.made()), (3_000, 3_000), "one of two is dropped")
    assert vm.drops().get(40), "the two never met"


@case
def a_new_connection_is_not_cut_for_what_the_old_one_said():
    vm = Vm(flags=ALL)
    vm.grant()
    seq = lambda k: 1000 + k * 70_000

    def servers(k):
        go = ready(EGRESS, tcp(GRANTED, ME, 443, 1, SYN | ACK, seq=1999, ack=seq(k)))
        return lambda: go() and 0

    def guests(k):
        # The connection before ends with a server that spoke plain text and reset it, and a minute passes.
        if k > 1:
            vm.to(tcp(GRANTED, ME, 443, 1, SYN | ACK, seq=1999, ack=seq(k - 1)))
            vm.to(tcp(GRANTED, ME, 443, 1, ACK, b"220 ready", seq=2000, ack=seq(k - 1)))
            vm.to(tcp(GRANTED, ME, 443, 1, RST, seq=2009))
            clock(vm, 61)
        eq(vm.out(tcp(ME, GRANTED, 1, 443, SYN, seq=seq(k) - 1)), NEXT, f"SYN {k}")
        go = ready(INGRESS, tcp(ME, GRANTED, 1, 443, ACK, seq=seq(k)))
        # `Gate::phase`: denied or closed
        return lambda: go()[0] == DROP and vm.entry(GRANTED, 1, 443)[36] > 5
    eq(together(25_000, guests, servers), 0, "connections cut")


# ---- the old connection's numbers, and what ends it

def clock(vm, secs, sport=1):
    """Moves the gate's last segment into the past: `Gate::since`."""
    key, v = struct.pack("<IIHHBxxx", vm.vid, num(GRANTED), sport, 443, 6), vm.entry(GRANTED, sport, 443)
    FLOWS.set(key, v[:28] + struct.pack("<H", struct.unpack_from("<H", v, 28)[0] - secs & 0xffff) + v[30:])


@case
def a_new_connection_waits_until_the_old_one_is_silent_for_61_s():
    for end in (RST, ACK | FIN, ACK):
        vm = Vm(flags=ALL)
        vm.grant()
        at = opened(vm)
        clock(vm, 200)
        eq(vm.out(tcp(ME, GRANTED, 1, 443, end, seq=at)), NEXT, "the last segment, after a long silence")
        again = lambda ahead: vm.out(tcp(ME, GRANTED, 1, 443, SYN, seq=at + ahead))
        eq([again(a) for a in (1, 100_000, 1 << 31)], [DROP] * 3, "at once")
        # The clock may be about to reach the next second.
        clock(vm, 59)
        eq((again(100_000), vm.drops()), (DROP, {31: 4}), "after 59 s")
        clock(vm, 2)
        eq(again(100_000), NEXT, "after 61 s")


@case
def a_checked_connection_waits_where_no_gate_has_watched():
    syn = tcp(ME, GRANTED, 1, 443, SYN, seq=5_000_000)
    # A listed port, then a policy without it.
    vm = Vm(flags=ALL)
    vm.grant(), vm.port(443, 6)
    eq(vm.out(tcp(ME, GRANTED, 1, 443, SYN, seq=999)), NEXT)
    PORTS.rm(struct.pack("<IHBB", vm.vid, 443, 6, 0)), vm.bump()
    eq((vm.out(syn), vm.drops()), (DROP, {31: 1}), "the port was open to all names a moment ago")
    vm.age(129, GRANTED, 1, 443)
    eq(vm.out(syn), DROP, "after 129 s")
    # The other side opened it, and the guest has answered or not.
    for answers, want in ((True, DROP), (False, NEXT)):
        vm = Vm(flags=ALL)
        vm.grant()
        eq(vm.to(tcp(GRANTED, ME, 443, 1, SYN, seq=5000)), 0)
        if answers:
            eq(vm.out(tcp(ME, GRANTED, 1, 443, SYN | ACK, seq=999, ack=5001)), NEXT)
        eq(vm.out(syn), want, f"a call, answered: {answers}")


@case
def after_a_reset_the_same_syn_waits_too():
    vm = Vm(flags=ALL)
    vm.grant()
    syn = tcp(ME, GRANTED, 1, 443, SYN, seq=999)
    eq((vm.out(syn), vm.out(syn)), (NEXT, NEXT), "a SYN and its copy")
    eq(vm.to(tcp(GRANTED, ME, 443, 1, ACK, seq=5000, ack=77_777)), 0, "the server still has another connection")
    eq(vm.out(tcp(ME, GRANTED, 1, 443, RST, seq=77_777)), NEXT, "the guest resets that one")
    eq((vm.out(syn), vm.drops()), (DROP, {31: 1}), "the same SYN again")
    clock(vm, 61)
    eq(talk(vm), 1000 + len(hello("example.com")), "a minute later, and all after it")


@case
def a_guest_may_ask_for_a_reset_again():
    vm = Vm(flags=ALL)
    vm.grant()
    at = opened(vm)
    eq(vm.to(tcp(GRANTED, ME, 443, 1, ACK, b"\x17" * 1400, seq=2086, ack=at)), 0)
    eq(vm.to(tcp(GRANTED, ME, 443, 1, RST, seq=3486)), 0)
    eq(vm.out(tcp(ME, GRANTED, 1, 443, ACK, seq=at, ack=2086)), NEXT, "the data was lost on the TAP: a challenge ACK")
    eq(vm.out(tcp(ME, GRANTED, 1, 443, ACK, b"\x17", seq=at, ack=2086)), DROP, "data")


@case
def the_older_way_to_hide_a_name_is_refused_too():
    vm = Vm(flags=ALL)
    vm.grant()
    for n, (kind, want) in enumerate(((0x7777, NEXT), (0xfe0d, DROP), (0xffce, DROP)), 1):
        eq(vm.out(tcp(ME, GRANTED, n, 443, SYN, seq=999)), NEXT)
        eq(vm.to(tcp(GRANTED, ME, 443, n, SYN | ACK, seq=1999, ack=1000)), 0)
        eq(vm.out(tcp(ME, GRANTED, n, 443, ACK, hello("example.com", struct.pack("!HH4x", kind, 4)))), want, f"extension {kind:#x}")
    eq(vm.drops(), {38: 2})


# ---- its slots

def slots(vm):
    return {k: HELLOS.get(k) for k in HELLOS.keys() if k[:4] == u32(vm.vid)}


@case
def a_hello_has_30_seconds_and_its_slot_goes_to_sentryd_then():
    for secs, want in ((25, NEXT), (31, DROP)):
        vm = Vm(flags=ALL)
        vm.grant()
        eq(vm.out(tcp(ME, GRANTED, 1, 443, SYN, seq=999)), NEXT)
        eq(vm.to(tcp(GRANTED, ME, 443, 1, SYN | ACK, seq=1999, ack=1000)), 0)
        whole = hello("example.com")
        eq(vm.out(tcp(ME, GRANTED, 1, 443, ACK, whole[:20])), NEXT)
        (key, slot), = slots(vm).items()
        since = struct.unpack_from("<Q", slot, 16)[0]
        assert 0 <= now() - since < 10 * S, f"taken at {since}, now {now()}"
        HELLOS.set(key, slot[:16] + struct.pack("<Q", since - secs * S) + slot[24:])
        eq(vm.out(tcp(ME, GRANTED, 1, 443, ACK, whole[20:], seq=1020)), want, f"the rest after {secs} s")
        if want == DROP:
            eq((vm.drops(), len(slots(vm))), ({40: 1}, 1))
            eq((vm.out(tcp(ME, GRANTED, 1, 443, RST, seq=1020)), len(slots(vm))), (NEXT, 1), "a reset leaves it to sentryd")
            clock(vm, 61)
            eq(vm.out(tcp(ME, GRANTED, 1, 443, SYN, seq=900_000_000)), NEXT, "a new connection")
            eq(vm.to(tcp(GRANTED, ME, 443, 1, SYN | ACK, seq=1999, ack=900_000_001)), 0)
            eq(vm.out(tcp(ME, GRANTED, 1, 443, ACK, whole, seq=900_000_001)), NEXT, "with a slot of its own")


@case
def a_flow_never_frees_the_slot_of_another():
    vm = Vm(flags=ALL)
    vm.grant()
    talk(vm)
    (key, slot), = slots(vm).items()
    theirs = struct.pack("<IIHHBxxx", vm.vid, num(GRANTED), 2, 443, 6) + slot[16:]
    HELLOS.set(key, theirs)
    eq(vm.out(tcp(ME, GRANTED, 1, 443, RST, seq=1100)), NEXT)
    eq(slots(vm), {key: theirs})


@case
def eight_hellos_find_a_slot_wherever_they_begin():
    vm = Vm(flags=ALL)
    vm.grant()
    first = lambda sport: ((num(GRANTED) ^ sport << 16 ^ 443) * 0x9e3779b1 & 0xffffffff) >> 26
    ports = [p for p in range(1, 9000) if first(p) == first(1)][:9]
    said = []
    for p in ports:
        eq(vm.out(tcp(ME, GRANTED, p, 443, SYN, seq=999)), NEXT)
        eq(vm.to(tcp(GRANTED, ME, 443, p, SYN | ACK, seq=1999, ack=1000)), 0)
        said.append(vm.out(tcp(ME, GRANTED, p, 443, ACK, hello("example.com"))))
    eq((said, vm.drops()), ([NEXT] * 8 + [DROP], {40: 1}))
    eq(vm.out(tcp(ME, GRANTED, ports[0], 443, RST, seq=1000 + len(hello("example.com")))), NEXT)
    eq(vm.out(tcp(ME, GRANTED, ports[8], 443, ACK, hello("example.com"))), NEXT, "sent again, with a slot free")


# ---- meter, budget, events

@case
def gso_frames_cost_what_leaves_the_card():
    vm = Vm(flags=0)
    vm.budget()
    f = tcp(ME, OTHER, 40000, 443, ACK, b"x" * 3000, options=b"\x01" * 12)
    eq(vm.out(f, gso=1000), NEXT)
    head = 14 + 20 + 32
    eq(vm.count()[:3], [len(f), 3000 + 3 * head, 3], "skb, wire, segments")
    eq(vm.spent()[0], 3000 + 3 * head)
    vm.to(tcp(OTHER, ME, 443, 40000, ACK, b"x" * 2001), gso=1000)
    eq(vm.count()[3:6], [54 + 2001, 2001 + 3 * 54, 3])


@case
def four_cpus_never_pass_more_than_the_budget():
    vm = Vm(flags=0)
    f = udp(ME, OTHER, 1, 2, b"x" * 958)   # 1,000 B
    vm.budget(tx=20_000_000)
    pushers = [threading.Thread(target=run, args=(INGRESS, f), kwargs=dict(repeat=30_000)) for _ in range(4)]
    [t.start() for t in pushers], [t.join() for t in pushers]
    sent, dropped = vm.count()[1], vm.drops().get(1)
    eq((sent, dropped), (20_000_000, 100_000))
    breaches = BREACH.drain()
    eq([(b.kind, b.reason, b.action, b.vid) for b in breaches], [(2, 1, 2, vm.vid)], "one breach event")
    assert vm.spent()[2] == 1 and vm.spent()[0] <= 20_000_000 + 1000 * 4, vm.spent()


@case
def forks_spend_the_budget_of_their_root():
    root = Vm(flags=0)
    root.budget(tx=1500)
    f = udp(ME, OTHER, 1, 2, b"x" * 958)
    eq(root.out(f), NEXT)
    fork = Vm(flags=0, root=root.vid)
    eq(fork.out(f), DROP)
    breach, = BREACH.drain()
    eq((breach.vid, breach.bytes), (fork.vid, 2000))


@case
def a_limit_without_its_count_lets_nothing_out():
    vm = Vm(flags=0)
    vm.budget(tx=10**9, spent=False)
    eq((vm.out(udp(ME, OTHER, 1, 2)), vm.drops()), (DROP, {25: 1}))


@case
def without_an_entry_for_the_budget_nothing_passes():
    vm = Vm(flags=0)
    BUDGET.rm(u32(vm.vid))
    eq((vm.out(udp(ME, OTHER, 1, 2)), vm.to(udp(OTHER, ME, 2, 1)), vm.drops()), (DROP, DROP, {25: 2}))
    BUDGET.set(u32(vm.vid), bytes(24))
    eq(vm.out(udp(ME, OTHER, 1, 2)), NEXT)


@case
def a_limit_set_below_what_is_spent_is_a_breach():
    vm = Vm(flags=0)
    vm.budget()
    f = udp(ME, OTHER, 1, 2, b"x" * 958)
    eq([vm.out(f) for _ in range(3)], [NEXT] * 3)
    BUDGET.set(u32(vm.vid), struct.pack("<QQQ", 1000, 0, 2))
    eq([vm.out(f) for _ in range(3)], [DROP] * 3)
    eq(([(b.kind, b.reason, b.bytes) for b in BREACH.drain()], vm.spent()), ([(2, 1, 3000)], (3000, 0, 1, 0)))


@case
def a_breach_the_ring_had_no_room_for_is_reported_later():
    vm = Vm(flags=0)
    f = udp(ME, OTHER, 1, 2)
    for n in range(2000):
        vm.budget(tx=1)
        eq(vm.out(f), DROP)
        if vm.spent()[2] != 1:
            break
    assert 500 < n < 1999 and vm.spent()[2] != 0, f"after {n} breaches: {vm.spent()}"
    eq(len(BREACH.drain()), n)
    eq([vm.out(f) for _ in range(3)], [DROP] * 3)
    eq((len(BREACH.drain()), vm.spent()[2]), (1, 1))


@case
def a_breach_of_the_receive_budget_ends_sending():
    for action, sends in ((2, DROP), (3, DROP), (1, NEXT)):
        vm = Vm()
        vm.budget(rx=1000, action=action)
        eq(vm.connect(PEER, 5000), (0, NEXT))
        eq(vm.to(udp(PEER, ME, 6000, 8080, b"x" * 1400)), DROP, "past the limit")
        eq(vm.out(tcp(ME, PEER, 8080, 5000, ACK, b"x" * 1400)), sends, f"action {action}, an answer")
        eq(vm.out(udp(ME, GW, 40000, 53)), sends, f"action {action}, DNS")
        eq(([(b.reason, b.action) for b in BREACH.drain()], vm.spent()[2]), ([(2, action)], 1))
        if sends == DROP:
            eq(vm.spent()[0], 54, "only what was sent before")
            BUDGET.set(u32(vm.vid), struct.pack("<QQQ", 0, 10**6, action))
            eq(vm.out(udp(ME, GW, 40000, 53)), NEXT, "with a higher limit it sends again")


@case
def what_does_not_arrive_opens_nothing():
    vm = Vm()
    vm.budget(rx=1000, action=1)
    eq(vm.to(udp(PEER, ME, 6000, 8080, b"x" * 1400)), DROP)
    eq((vm.flow(PEER, 8080, 6000, 17), vm.out(udp(ME, PEER, 8080, 6000))), (None, DROP))


@case
def received_bytes_have_their_own_limit():
    vm = Vm(flags=0)
    vm.budget(rx=1500, action=1)
    f = udp(OTHER, ME, 2, 1, b"x" * 958)
    eq((vm.to(f), vm.to(f), vm.out(udp(ME, OTHER, 1, 2))), (0, DROP, NEXT))
    eq([(b.reason, b.reset) for b in BREACH.drain()], [(2, 0)])


@case
def the_rate_holds_for_frames_larger_than_the_burst():
    vm = Vm(flags=0)
    f = udp(ME, OTHER, 1, 2, b"x" * 958)
    RATE.set(u32(vm.vid), struct.pack("<QQQQ", 1, 500, 500, now()))
    eq((vm.out(f), vm.out(f)), (NEXT, DROP), "one goes on credit")
    RATE.set(u32(vm.vid), struct.pack("<QQqQ", 10**6, 500, -400, now() - S))
    eq((vm.out(f), vm.out(f)), (NEXT, DROP), "a second refills it, up to the burst")
    eq(vm.drops(), {3: 2})


@case
def a_long_pause_fills_a_bucket_far_below_zero():
    f = udp(ME, OTHER, 1, 2, b"x" * 958)
    for secs in (30, 61):   # at 10,000 B/s; 7 s would do
        vm = Vm(flags=0)
        while now() < secs * S:   # right after boot
            time.sleep(1)
        RATE.set(u32(vm.vid), struct.pack("<QQqQ", 10_000, 1500, -64_000, now() - secs * S))
        eq([vm.out(f) for _ in range(3)], [NEXT, NEXT, DROP], f"after {secs} s: the burst, and one on credit")


# ---- what LIMITS.md says

@case
def what_the_rules_on_flows_refuse_has_cost_its_bytes():
    vm = Vm(east_west=0)
    vm.grant(), vm.budget(tx=10**6, rx=10**6)
    f = tcp(NEAR, ME, 5000, 80, SYN)
    eq((vm.to(f), vm.drops(), vm.spent()[1]), (DROP, {14: 1}, len(f)), "a neighbour's")
    eq((vm.to(tcp(NEAR, ME, 5000, 80, ACK)), vm.spent()[1]), (0, 2 * len(f)), "what opens nothing even arrives")
    f = udp(ME, OTHER, 1, 2)
    eq((vm.out(f), vm.spent()[0]), (DROP, 0), "what the policy refuses costs nothing")


@case
def fragments_and_options_from_outside_arrive_and_open_nothing():
    vm = Vm()
    for f in (udp(PEER, ME, 6000, 8080, frag=0x2000), udp(PEER, ME, 6000, 8080, options=b"\x01" * 4)):
        eq((run(EGRESS, f)[:2], vm.made()), ((0, f), 0))
        eq(vm.out(udp(ME, PEER, 8080, 6000)), DROP, "so the guest cannot answer")


@case
def a_flood_of_drops_makes_few_events():
    vm = Vm()
    f = tcp(ME, OTHER, 40000, 443, SYN)
    run(INGRESS, f, repeat=1000)
    seen = EVENTS.drain()
    eq(vm.drops(), {5: 1000})
    assert 1 <= len(seen) <= 3, len(seen)
    eq((seen[0].vid, seen[0].vm, seen[0].dst, seen[0].dport, seen[0].reason), (vm.vid, num(ME), num(OTHER), 443, 5))
    vm = Vm()
    for port in range(1001, 2001):
        vm.out(tcp(ME, OTHER, 40000, port, SYN))
    n = len(EVENTS.drain())
    assert 64 <= n <= 200, f"{n} events for 1,000 ports"
    eq((vm.drops(), vm.count()[70]), ({5: 1000}, 0), "drops, events lost")
    keys = sum(k[:4] == u32(vm.vid) for k in LIMITER.keys())
    assert keys <= n + 1, f"{keys} places in the limiter that all machines share, for {n} events"


bad = 0
for f in CASES:
    if len(sys.argv) > 2 and not any(w in f.__name__ for w in sys.argv[2:]):
        continue
    try:
        f()
        print(f"ok    {f.__name__}")
    except (AssertionError, OSError, TypeError, ValueError, struct.error) as e:
        bad += 1
        at = e.__traceback__
        while at.tb_next and at.tb_next.tb_frame.f_code.co_name not in ("eq", "elem"):
            at = at.tb_next
        print(f"FAIL  {f.__name__}, line {at.tb_lineno}: {type(e).__name__} {e}")
vm = Vm()
vm.grant(), vm.budget(tx=1 << 60, rx=1 << 60)
vm.out(tcp(ME, GRANTED, 40000, 443, SYN)), vm.to(tcp(GRANTED, ME, 443, 40000, SYN | ACK))
for what, prog, f, times in (("open flow, 1,400 B out", INGRESS, tcp(ME, GRANTED, 40000, 443, ACK, b"x" * 1400), 200_000),
                             ("open flow, 1,400 B in", EGRESS, tcp(GRANTED, ME, 443, 40000, ACK, b"x" * 1400), 200_000),
                             ("refused SYN", INGRESS, tcp(ME, OTHER, 40000, 443, SYN), 200_000),
                             ("question within the burst", INGRESS, udp(ME, SGW, 40000, 53), 190)):
    print(f"time  {what}: {run(prog, f, repeat=times)[3]} ns, test run without a guest")
subprocess.run(["ip", "link", "del", DEV])
print(f"{bad} failed on {os.uname().release}")
sys.exit(bad != 0)
