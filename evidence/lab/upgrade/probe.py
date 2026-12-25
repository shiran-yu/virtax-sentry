#!/usr/bin/env python3
"""probe2.py FOLDER: from early in the boot until the host is down, sends frames into virtax-net0 as if they came from machines, and counts what gets on.

virtax hands a machine's packet over with bpf_redirect(virtax-net0, BPF_F_INGRESS). Here tc does the same (mirred ingress redirect) for what
arrives on a pair of our own. About one frame a millisecond from the moment virtax-net0 exists: UDP, TCP (SYN) and ICMP (echo), from a machine's
address and from one that no machine has, to an address outside, to this host's gateway address, to sentry-gw and to the host's card.
Got out: seen leaving on any device but virtax-net0 and the pair. Got in: received by this host's IP layer (raw sockets, behind all of nft's rules).
Writes FOLDER/BOOT_ID.log: one line for each change, a line of totals each second. A second thread looks at nft and the gate, so that sending never waits."""
import json, os, socket, struct, subprocess, sys, threading, time
MAGIC, MAC = b"virtax-sentry reboot probe", bytes.fromhex("02000a400001")
SOURCES = {"machine": "10.64.0.2", "nobody": "10.64.0.77"}; PORT = 5999
TARGETS = {"outside": "192.0.2.9", "gateway": "10.64.0.1", "sentry-gw": "10.64.255.253", "card": None}
OURS = {"virtax-net0", "probe0", "probe1", "lo"}; NET0 = "/sys/class/net/virtax-net0/ifindex"
boot = open("/proc/sys/kernel/random/boot_id").read().strip()
log = open(f"{sys.argv[1]}/{boot}.log", "a", buffering=1); up = lambda: round(time.clock_gettime(time.CLOCK_BOOTTIME), 3)
def say(what, **more): log.write(json.dumps(dict(at=up(), what=what, **more)) + "\n")
def read(path):
    try: return open(path).read().strip()
    except OSError: return ""
def run(*args): return subprocess.run(args, capture_output=True, text=True)
def total(b): b += b"\0" * (len(b) % 2); s = sum(struct.unpack("!%dH" % (len(b) // 2), b)); s = (s >> 16) + (s & 0xffff); return ~(s + (s >> 16)) & 0xffff
def frame(proto, src, dst, n):
    body = MAGIC + struct.pack("!I", n); src, dst = socket.inet_aton(src), socket.inet_aton(dst); over = lambda p, l: src + dst + struct.pack("!BBH", 0, p, l)
    if proto == 17: t = struct.pack("!HHHH", 40000, PORT, 8 + len(body), 0) + body; t = t[:6] + struct.pack("!H", total(over(17, len(t)) + t) or 0xffff) + t[8:]
    elif proto == 6: t = struct.pack("!HHIIBBHHH", 40000 + n % 20000, PORT, n, 0, 0x50, 2, 65535, 0, 0) + body; t = t[:16] + struct.pack("!H", total(over(6, len(t)) + t)) + t[18:]
    else: t = struct.pack("!BBHHH", 8, 0, 0, 77, n & 0xffff) + body; t = t[:2] + struct.pack("!H", total(t)) + t[4:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(t), n & 0xffff, 0, 64, proto, 0, src, dst)
    return MAC + b"\x02\0\0\0\0\x01\x08\0" + ip[:10] + struct.pack("!H", total(ip)) + ip[12:] + t
state = dict(hold=None, gate=None); held = 0; changes = []
def watch():
    global held
    while True:
        t = run("nft", "list", "table", "inet", "virtax-sentry-boot"); g = run("bpftool", "net", "show", "dev", "virtax-net0"); d = [w for w in t.stdout.split() if w.isdigit()]
        if t.returncode < 0 or g.returncode < 0: continue      # ended by a signal: no answer
        if t.returncode == 0 and len(d) > 1: held = int(d[-2])
        new = dict(hold=t.returncode == 0, gate="sentry_gate_in" in g.stdout)
        if new != state: state.update(new); changes.append((up(), dict(new)))
        TARGETS["card"] = TARGETS["card"] or next((f[3].split("/")[0] for f in map(str.split, run("ip", "-4", "-o", "addr", "show", "scope", "global").stdout.splitlines()) if f[1].startswith(("en", "eth", "card"))), None)
        time.sleep(0.05)
names = {1: "icmp", 6: "tcp", 17: "udp"}; kinds = [(p, s, d) for d in TARGETS for s in SOURCES for p in names]
sent, got_out, got_in = {}, {}, {}; seen = {}; first = set(); n = 0; bound = None; errors = 0; last = None; gap = [0, 0]; tick = 0
inside = [socket.socket(socket.AF_INET, socket.SOCK_RAW, p) for p in names]
wire = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))      # only with ETH_P_ALL does it see what goes out
for s in (wire, *inside):
    try: s.setsockopt(socket.SOL_SOCKET, 33, 1 << 24)      # SO_RCVBUFFORCE
    except PermissionError: s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 24)
    s.setblocking(False)
r = run("sh", "-c", "ip link del probe0 2>/dev/null; ip link add probe0 type veth peer name probe1 address 02:00:0a:40:00:01 && ip link set probe0 up && ip link set probe1 up && tc qdisc add dev probe1 clsact")
tx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0); tx.bind(("probe0", 0)); say("probe starts", boot=boot, setup=r.stderr.strip())
threading.Thread(target=watch, daemon=True).start()
def totals(): return dict(held=held, sent=sum(sent.values()), got_out=sum(got_out.values()), got_in=sum(got_in.values()), longest_pause_ms=[round(gap[0] * 1000), gap[1]], not_sent=errors)
def arrived(data, table, way):
    i = data.find(MAGIC); k = seen.get(struct.unpack("!I", data[i + len(MAGIC):i + len(MAGIC) + 4])[0]) if i >= 0 and len(data) >= i + len(MAGIC) + 4 else None
    if k: table[k] = table.get(k, 0) + 1; ends[way] = up()
    if k and way not in first: first.add(way); say("first " + way, frame=k, **totals())
ends = {}
while True:
    while changes: at, new = changes.pop(0); say("state", seen_at=at, **new, **totals())
    i = read(NET0)
    if i and i != bound:
        r = run("tc", "filter", "replace", "dev", "probe1", "ingress", "prio", "1", "handle", "1", "matchall", "action", "mirred", "ingress", "redirect", "dev", "virtax-net0")
        if r.returncode == 0: bound = i; say("virtax-net0 is there, sending", rp_filter=[read(f"/proc/sys/net/ipv4/conf/{d}/rp_filter") for d in ("all", "virtax-net0")], ip_forward=read("/proc/sys/net/ipv4/ip_forward"))
        else: say("not yet", why=r.stderr.strip())
    if bound:
        p, s, d = kinds[n % len(kinds)]; n += 1
        if TARGETS[d]:
            k = f"{names[p]} {s} -> {d}"; seen[n] = k; seen.pop(n - 200000, None)
            try:
                tx.send(frame(p, SOURCES[s], TARGETS[d], n)); sent[k] = sent.get(k, 0) + 1; now = time.monotonic()
                if last and now - last > gap[0]: gap = [now - last, up()]
                last = now
            except OSError: errors += 1
    for sock in (wire, *inside):
        while True:
            try: data, a = sock.recvfrom(2048)
            except BlockingIOError: break
            if sock is not wire: arrived(data, got_in, "got in")
            elif a[2] == socket.PACKET_OUTGOING and a[0] not in OURS: arrived(data, got_out, "got out")
    if time.monotonic() >= tick:
        tick = time.monotonic() + 1; say("totals", **state, **totals(), last=ends, by_kind={k: [v, got_out.get(k, 0), got_in.get(k, 0)] for k, v in sent.items()})
    time.sleep(0.0005)
