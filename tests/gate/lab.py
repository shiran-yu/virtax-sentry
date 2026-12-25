"""One virtax node in namespaces of its own: two TAPs, virtax-net0, the tunnel, a card, and the ingress
node's namespace, with upstream's own at_the_machine over private maps. Device names are upstream's."""
import fcntl, os, socket, struct, subprocess, time
from bpf import Map, hash_of_u32, pin

PINS = "/sys/fs/bpf/gate-test"
NET, SENTRY = PINS + "/net", PINS + "/sentry"
HOST, OUT, ING = "gt-host", "gt-out", "vx-ingress"
TAPS = {"a": ("virtax-xa", 101, "10.64.0.2"), "b": ("virtax-xb", 102, "10.64.0.3"), "c": ("virtax-xc", 103, "10.64.0.4"),
        "d": ("virtax-xd", 104, "10.64.0.5"), "e": ("virtax-xe", 105, "10.64.0.6")}
NET0, TUN, CARD, VETH = 110, 111, 112, 113
GW, SERVICE, HERE, FAR = "10.64.0.1", "10.64.255.253", "192.0.2.1", "192.0.2.2"
SINGLE, ELSEWHERE, ANSWERED = "192.0.2.9", "10.64.9.9", "192.0.2.77"
FAR_VLAN, FAR_BOND = "198.51.100.2", "203.0.113.2"  # behind card.5 and bond0
IFINDEX = {}


def ip4(a): return bytes(map(int, a.split(".")))
def mac(a): return b"\2\0" + ip4(a)
def net(name): return Map(f"{NET}/VIRTAX_{name}")


def sh(cmd, ns=None, ok=False):
    # nsenter, not "ip netns exec": that one mounts /sys anew and hides the pins.
    pre = ["nsenter", f"--net=/run/netns/{ns}"] if ns else []
    r = subprocess.run(pre + ["sh", "-c", cmd], capture_output=True, text=True)
    if r.returncode and not ok:
        raise SystemExit(f"{cmd}: {r.stderr}")
    return r.stdout


def enter(ns):
    fd = os.open(f"/run/netns/{ns}", os.O_RDONLY)
    os.setns(fd, 0x40000000)
    os.close(fd)


def inside(ns, make):
    enter(ns)
    try: return make()
    finally: enter(HOST)


def tap(which):
    """A machine's TAP as upstream sets it up: device, at_the_machine, map entries, up."""
    name, index, addr = TAPS[which]
    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
    fcntl.ioctl(fd, 0x400454CA, struct.pack("16sH22x", name.encode(), 0x0002 | 0x1000 | 0x4000))
    fcntl.ioctl(fd, 0x400454D8, struct.pack("i", 12))
    i = IFINDEX[which] = socket.if_nametoindex(name)
    sh(f"bpftool net attach tcx_ingress pinned {NET}/at_the_machine dev {name}", HOST)
    net("NETS").set(ip4(addr), struct.pack("<QQIBB2x", 7, 0, i, 1, 0))
    net("EGRESS").set(ip4(addr), bytes([1]) + bytes(515))
    net("TAPS").set(struct.pack("<I", i), ip4(addr))
    sh(f"ip link set {name} mtu 1450 up", HOST)
    return fd


def up():
    for ns in (HOST, OUT, ING):
        sh(f"ip netns add {ns}")
        sh("ip link set lo up; for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > $f; done; sysctl -qw net.ipv4.conf.default.rp_filter=0", ns)
    sh(f"""set -e
ip link add virtax-net0 index {NET0} address 02:00:0a:40:00:01 type dummy; ip link set virtax-net0 arp off up
ip addr add {GW}/32 dev virtax-net0; ip addr add {SERVICE}/32 dev virtax-net0
ip link add virtax-net-tun index {TUN} type geneve external dstport 6082; ip link set virtax-net-tun up
ip link add card index {CARD} type veth peer name far0 netns {OUT}
ip addr add {HERE}/24 dev card; ip link set card up
ip link add link card name card.5 type vlan id 5; ip addr add 198.51.100.1/24 dev card.5; ip link set card.5 up
ip link add nic1 type veth peer name far1 netns {OUT}; ip link add bond0 type bond mode active-backup
ip link set nic1 master bond0; ip addr add 203.0.113.1/24 dev bond0; ip link set bond0 up; ip link set nic1 up
ip link add vx-ing index {VETH} type veth peer name vx-ing0 netns {ING}; ip link set vx-ing up
sysctl -qw net.ipv4.ip_forward=1
nft add table ip t; nft add chain ip t out '{{ type nat hook postrouting priority srcnat; }}'
nft add rule ip t out oifname card ip saddr 10.64.0.0/16 masquerade""", HOST)
    sh(f"""set -e
ip addr add {FAR}/24 dev far0; ip link set far0 up; ip addr add {FAR_BOND}/24 dev far1; ip link set far1 up
ip link add link far0 name far0.5 type vlan id 5; ip addr add {FAR_VLAN}/24 dev far0.5; ip link set far0.5 up""", OUT)
    sh(f"ip addr add {SINGLE}/32 dev lo; ip link set vx-ing0 up; ip route add default dev vx-ing0", ING)
    sh("ip route add default via " + FAR, HOST)
    sh(f"ip route add 10.64.0.0/16 dev virtax-net0 src {GW}; bpftool net attach tcx_egress pinned {NET}/from_this_host dev virtax-net0", HOST)
    sh(f"bpftool net attach tcx_ingress pinned {NET}/from_other_hosts dev virtax-net-tun", HOST)
    enter(HOST)
    peer = bytes.fromhex(sh("ip -o link show vx-ing0", ING).split("link/ether ")[1][:17].replace(":", ""))
    zero = bytes(4)
    net("CONFIG").set(zero, ip4(GW) + ip4("255.255.0.0") + ip4(HERE) * 2 + struct.pack("<IIHBB", TUN, NET0, 1450, 0, 0) + bytes(16))
    net("NETS").set(ip4(ELSEWHERE), struct.pack("<QQ4sBB2x", 7, 0, ip4(FAR), 2, 0))
    net("EGRESS").set(ip4(ELSEWHERE), bytes([1]) + bytes(515))
    net("UNDER").set(ip4(FAR), ip4(FAR) + b"\2\0\0\0")
    net("SERVICES").set(ip4(SERVICE), b"\1")
    net("SINGLE_NODE_CONFIG").set(zero, ip4(SINGLE) + struct.pack("<II", VETH, CARD) + peer + bytes(2 + 8 + 256))
    net("SINGLE_NODE_PORTS").set(struct.pack("<I", 17 << 16 | 443), b"\1")
    net("ANSWERED_FROM").set(zero, bytes([1, 0, 0, 0]) + ip4(ANSWERED) + b"\xff" * 4 + bytes(15 * 8))
    for far in (FAR, FAR_VLAN, FAR_BOND): sh(f"ping -c1 -W2 {far}", HOST, True)  # resolves the next hop


def flow(which, port, caller=FAR):
    """A caller has reached `port` of this machine; 8081 is answered by the worker itself."""
    key = ip4(TAPS[which][2]) + ip4(caller) + struct.pack("!HH", port, 5555) + bytes([17, 0, 0, 0])
    net("FLOWS").set(key, ip4(FAR))
    if port == 8081: net("ANSWERS").set(key, ip4(ANSWERED) + struct.pack("!H", 80) + b"\0\0")


def swap_taps(fd=None):
    """Another map at upstream's pin of VIRTAX_TAPS, a copy of the present one without `fd`; the one that was there."""
    path = NET + "/VIRTAX_TAPS"; was = Map(path)
    if fd is None:
        fd = hash_of_u32(16384); copy = Map.__new__(Map); copy.fd = fd
        for which, i in IFINDEX.items(): copy.set(struct.pack("<I", i), ip4(TAPS[which][2]))
    os.unlink(path); pin(fd, path)
    return was.fd


def from_another_worker(token):
    """What a machine at ELSEWHERE sends outside, brought here in upstream's wrapping LEFT (4)."""
    inner = frame("a", FAR_VLAN, 4000, 9000, token, ELSEWHERE)[12:]
    def make():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(b"\0\0\x65\x58\0\0\4\0" + inner, (HERE, 6082)); s.close()
    inside(OUT, make)


def csum(b):
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16: s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def frame(which, dst, sport, dport, payload, src=None):
    src = src or TAPS[which][2]
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 28 + len(payload), 1, 0, 64, 17, 0) + ip4(src) + ip4(dst)
    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    return bytes(12) + mac(GW) + mac(src) + b"\x08\0" + ip + udp + payload


def sniffer(ns, dev):
    def make():
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        s.setsockopt(socket.SOL_SOCKET, 33, 1 << 24)  # SO_RCVBUFFORCE
        s.bind((dev, 0)); s.setblocking(False)
        return s
    return inside(ns, make)


def listener(ns, addr, port):
    def make():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((addr, port)); s.setblocking(False)
        return s
    return inside(ns, make)


def drain(source):
    out = []
    while True:
        try: out.append(source.recv(4096) if hasattr(source, "recv") else os.read(source, 4096))
        except BlockingIOError: return out
