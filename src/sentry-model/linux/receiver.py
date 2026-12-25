#!/usr/bin/env python3
"""What the Linux receive path does with the segments the Hello Gate has rules for.

Root, Linux. Makes a network namespace and a veth pair of its own and removes both.
The client is this script on a packet socket, so no kernel answers for it.
"""
import hashlib, os, select, socket, struct, subprocess, sys, time

NS, HERE, THERE = "hellogate", "hg0", "hg1"
C, S = "10.99.0.2", "10.99.0.1"
CM, SM = "02:00:00:00:00:02", "02:00:00:00:00:01"
SYN, ACK, RST, FIN, URG, PSH = 2, 16, 4, 1, 32, 8
sh = lambda c: subprocess.run(c, shell=True, check=True)
ip4 = socket.inet_aton
mac = lambda m: bytes.fromhex(m.replace(":", ""))


def csum(b):
    b += b"\0" * (len(b) % 2)
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


class Server:
    """A listener in the namespace, run by a child; one line of output per connection."""

    def __init__(self, port, proto=0, wait=1.0):
        code = f"""
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM, {proto}); s.setsockopt(1, 2, 1)
s.bind(("{S}", {port})); s.listen(5); print("ready", flush=True)
while True:
    c, a = s.accept(); c.settimeout({wait}); got = b""
    try:
        while d := c.recv(4096): got += d
    except OSError: pass
    print("read", got.decode("latin1").replace(chr(10), "|") or "(nothing)", flush=True)
"""
        self.p = subprocess.Popen(["ip", "netns", "exec", NS, sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
        assert self.p.stdout.readline() == "ready\n"

    def reads(self, wait=1.8):
        out = []
        end = time.time() + wait
        while (left := end - time.time()) > 0 and select.select([self.p.stdout], [], [], left)[0]:
            out.append(self.p.stdout.readline().strip()[5:])
        return out or ["no connection"]

    def stop(self):
        self.p.kill()
        self.p.wait()


class Client:
    port = 40000

    def __init__(self, dport):
        Client.port += 1
        self.sport, self.dport, self.isn = Client.port, dport, 1000
        self.s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
        self.s.bind((HERE, 0))

    def send(self, flags, seq, ack=0, data=b"", urg=0, opts=b""):
        seq, ack = seq & 0xFFFFFFFF, ack & 0xFFFFFFFF
        t = struct.pack("!HHIIBBHHH", self.sport, self.dport, seq, ack, (5 + len(opts) // 4) << 4, flags, 65000, 0, urg) + opts
        c = csum(ip4(C) + ip4(S) + struct.pack("!BBH", 0, 6, len(t) + len(data)) + t + data)
        t = t[:16] + struct.pack("!H", c) + t[18:]
        i = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(t) + len(data), 1, 0x4000, 64, 6, 0) + ip4(C) + ip4(S)
        i = i[:10] + struct.pack("!H", csum(i)) + i[12:]
        self.s.send(mac(SM) + mac(CM) + b"\x08\0" + i + t + data)

    def replies(self, wait=0.3):
        """(flags, seq, ack, options, data) from the server"""
        out, end = [], time.time() + wait
        while (left := end - time.time()) > 0 and select.select([self.s], [], [], left)[0]:
            f = self.s.recv(65535)
            if f[23] == 6 and f[26:30] == ip4(S) and struct.unpack("!HH", f[34:38]) == (self.dport, self.sport):
                seq, ack = struct.unpack("!II", f[38:46])
                h = (f[46] >> 4) * 4
                total = struct.unpack("!H", f[16:18])[0]
                out.append((f[47], seq, ack, f[54:34 + h], f[34 + h:14 + total]))
        return out

    def open(self, opts=b""):
        """SYN, SYN-ACK. No ACK yet. Returns the server's first number and options."""
        self.send(SYN, self.isn, opts=opts)
        r = [x for x in self.replies() if x[0] & (SYN | ACK) == SYN | ACK]
        assert r, "no SYN-ACK"
        return r[0][1], r[0][3]


def names(rs):
    n = {SYN: "SYN", ACK: "ACK", RST: "RST", FIN: "FIN"}
    return [" ".join(v for k, v in n.items() if f & k) + f" ack=start{(a - 1001) & 0xFFFFFFFF:+d}" for f, _, a, _, _ in rs] or ["silence"]


def cookies(mode):
    sh(f"ip netns exec {NS} sysctl -qw net.ipv4.tcp_syncookies={mode}")


MSS = b"\x02\x04\x05\xb4"
STREAM = bytes(range(0x41, 0x5B)) * 3


def cookie_shift():
    print("\n1. SYN cookies: data whose sequence and acknowledgement numbers are both moved")
    for mode in (2, 1):
        cookies(mode)
        for seq, ack in ((0, 0), (1, 0), (3, 0), (4, 0), (0, 4), (30, 0), (30, 30), (66, 66)):
            srv = Server(8000)
            c = Client(8000)
            irs, _ = c.open(MSS)
            c.send(ACK | PSH, 1001 + seq, irs + 1 + ack, STREAM[seq:seq + 5])
            print(f"  tcp_syncookies={mode}, seq +{seq}, ack +{ack}: server reads {srv.reads(1.3)}")
            srv.stop()


def cookie_again():
    print("\n2. The connection is reset by the client; then one more segment without a new SYN")
    for mode in (2, 1):
        cookies(mode)
        srv = Server(8000)
        c = Client(8000)
        irs, _ = c.open(MSS)
        c.send(ACK | PSH, 1001, irs + 1, b"first")
        c.send(RST, 1006)
        time.sleep(0.1)
        c.send(ACK | PSH, 1001 + 500, irs + 1 + 500, b"second")
        print(f"  tcp_syncookies={mode}: server reads {srv.reads(2.3)}")
        srv.stop()
    cookies(1)


def urgent():
    print("\n3. An urgent pointer on an empty segment, then that byte in a normal one")
    for flags, n in ((ACK, "without URG"), (ACK | URG, "with URG")):
        srv = Server(8000)
        c = Client(8000)
        irs, _ = c.open(MSS)
        c.send(ACK, 1001, irs + 1)
        c.send(ACK | PSH, 1001, irs + 1, b"abc")
        c.send(flags, 1004, irs + 1, urg=1)
        c.send(ACK | PSH, 1004, irs + 1, b"Xdef")
        print(f"  {n}: server reads {srv.reads()}")
        srv.stop()


def second_syn():
    print("\n4. A second SYN on the same ports, 30 above the first")
    srv = Server(8000)
    c = Client(8000)
    c.open(MSS)
    c.send(SYN, 1030, opts=MSS)
    print("  before the handshake ends:", names(c.replies(0.4)))
    c = Client(8000)
    irs, _ = c.open(MSS)
    c.send(ACK | PSH, 1001, irs + 1, b"abc")
    c.replies(0.1)
    c.send(SYN, 1030, opts=MSS)
    print("  on an open connection:", names(c.replies(0.4)))
    srv.stop()


def overlap():
    print("\n5. Two copies of bytes 3..6 that differ, before byte 0..3 arrives")
    for first, then in ((b"NEW", b"OLD"), (b"OLD", b"NEW")):
        srv = Server(8000)
        c = Client(8000)
        irs, _ = c.open(MSS)
        c.send(ACK, 1001, irs + 1)
        c.send(ACK | PSH, 1004, irs + 1, first)
        c.send(ACK | PSH, 1004, irs + 1, then + b"-tail")
        c.send(ACK | PSH, 1001, irs + 1, b"abc")
        print(f"  {first.decode()} then {then.decode()}: server reads {srv.reads()}")
        srv.stop()


def multipath():
    print("\n6. Multipath TCP server: the second bytes in TCP order are mapped first")
    if not os.path.exists("/proc/sys/net/mptcp/enabled"):
        print("  no MPTCP in this kernel")
        return
    key = bytes(range(8))
    idsn = lambda k: struct.unpack("!Q", hashlib.sha256(k).digest()[-8:])[0]
    for asks in (True, False):
        srv = Server(8000, proto=262)
        c = Client(8000)
        irs, o = c.open(MSS + (b"\x1e\x04\x01\x01" if asks else b""))
        at = o.find(b"\x1e\x0c")
        print(f"  SYN {'with' if asks else 'without'} MP_CAPABLE: SYN-ACK {'has' if at >= 0 else 'has no'} MPTCP option")
        peer = o[at + 4:at + 12] if at >= 0 else bytes(8)
        c.send(ACK, 1001, irs + 1, opts=b"\x1e\x14\x01\x01" + key + peer)
        c.replies(0.1)

        def dss(data_at, sub, n):
            return b"\x1e\x1a\x20\x0f" + struct.pack("!QQIH", (idsn(peer) + 1) % 2**64, (idsn(key) + 1 + data_at) % 2**64, sub, n) + b"\x01\x01"
        c.send(ACK | PSH, 1001, irs + 1, b"GRANTED", opts=dss(5, 1, 7))
        c.send(ACK | PSH, 1008, irs + 1, b"OTHER", opts=dss(0, 8, 5))
        print(f"    TCP order GRANTED OTHER, server reads {srv.reads()}")
        srv.stop()


def clean():
    subprocess.run(f"ip link del {HERE}; ip netns del {NS}", shell=True, capture_output=True)


clean()
try:
    sh(f"ip netns add {NS}; ip link add {HERE} address {CM} type veth peer name {THERE} address {SM} netns {NS}")
    sh(f"ip link set {HERE} up; ip netns exec {NS} sh -c 'ip link set lo up; ip addr add {S}/24 dev {THERE}; ip link set {THERE} up; "
       f"ip neigh add {C} lladdr {CM} dev {THERE}; ethtool -K {THERE} gro off tso off gso off >/dev/null 2>&1; true'")
    time.sleep(0.5)
    print("Linux", os.uname().release)
    for t in (cookie_shift, cookie_again, urgent, second_syn, overlap, multipath):
        try:
            t()
        except AssertionError as e:
            print("  failed:", e)
finally:
    clean()
