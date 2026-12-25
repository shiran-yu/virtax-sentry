"""Exit gate (U4) with sentryd's own links and upstream's own program. See run.sh."""
import atexit, glob, json, os, re, signal, socket, struct, subprocess, sys, threading, time
from bpf import run, run_first
from lab import *

SENTRYD, OBJECT = sys.argv[1:3]
SOCK, LOG = "/run/gate-test.sock", "/run/gate-test.log"
# Since U1 sentryd has files of its own and drops a machine it was not told of.
OWN = "/run/gate-test.d"
U1 = "--state-dir" in subprocess.run([SENTRYD, "--help"], capture_output=True, text=True).stdout
UNSTAMPED = 13
CPUS = int(open("/sys/devices/system/cpu/possible").read().split("-")[-1]) + 1
failures = 0


def check(what, ok, seen=""):
    global failures
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} {what}{f'  [{seen}]' if seen != '' else ''}", flush=True)


def ctrl(**request):
    s = socket.socket(socket.AF_UNIX); s.connect(SOCK); s.sendall(json.dumps(request).encode() + b"\n")
    return json.loads(s.makefile().readline())


def start():
    if os.path.exists(SOCK): os.unlink(SOCK)
    files = ["--state-dir", OWN, "--policies", OWN + "/policies.toml"] if U1 else []
    p = subprocess.Popen([SENTRYD, "--ebpf-obj", OBJECT, "--pin-dir", SENTRY, "--virtax-pin-dir", NET, *files, "run",
                          "--ctrl-sock", SOCK, "--metrics-listen", "127.0.0.1:0"], stdout=open(LOG, "a"), stderr=subprocess.STDOUT)
    atexit.register(p.kill)  # one left behind would fight the next run over the links
    # A first start has the verifier read every program, which took up to 10 s on a busy machine.
    if not until(lambda: os.path.exists(SOCK) or p.poll() is not None, 60) or p.poll() is not None:
        raise SystemExit("sentryd ended or never listened:\n" + open(LOG).read()[-2000:])
    time.sleep(0.3)
    if U1:  # TapMeta of a machine without a policy: vid, address, flags, epoch, root, OBSERVE, east_west
        for which, i in IFINDEX.items():
            meta = struct.pack("<IIIIIBB10x", i, int.from_bytes(ip4(TAPS[which][2])), 0, 1, i, 1, 1)
            Map(SENTRY + "/SENTRY_TAPS_V2").set(struct.pack("<I", i), meta)
    return p


def without_link(which):
    """Takes the TAP's link while sentryd is held, so that it cannot put it back; `daemon` goes on with SIGCONT."""
    daemon.send_signal(signal.SIGSTOP); time.sleep(0.02)
    link = f"{SENTRY}/ingress/if_{IFINDEX[which]}"
    if os.path.exists(link): os.unlink(link)
    until(lambda: "sentry_ingress" not in chain(TAPS[which][0]))  # the kernel lets go some ms later


def unstamped(at=48):
    """Frames without a stamp that were dropped; with 584 those that went on, as the node only observes (`Counters`)."""
    try: v = Map(SENTRY + "/SENTRY_COUNTERS").get(bytes(4), CPUS * 1096)
    except OSError: return 0
    return sum(struct.unpack_from("<Q", v, c * 1096 + at + 8 * UNSTAMPED)[0] for c in range(CPUS))


def chain(dev, ns=HOST): return sh(f"bpftool net show dev {dev}", ns)


def until(cond, limit=2.0):
    t = time.monotonic()
    while time.monotonic() - t < limit:
        if cond(): return True
        time.sleep(0.02)
    return False


up()
# /sys shows the devices of the namespace it was mounted in, and sentryd looks for TAPs there.
sh("mkdir -p /run/gate-test.d/bpf; mount --bind /sys/fs/bpf /run/gate-test.d/bpf; mount -t sysfs none /sys; mount --bind /run/gate-test.d/bpf /sys/fs/bpf; umount /run/gate-test.d/bpf")
fds = {w: tap(w) for w in "ab"}
for w in TAPS: flow(w, 8080), flow(w, 8081), flow(w, 8081, FAR_VLAN), flow(w, 8081, FAR_BOND)
card, vlan, bond = (sniffer(OUT, dev) for dev in ("far0", "far0.5", "far1"))
names, service = listener(HOST, GW, 53), listener(HOST, SERVICE, 53)
single = listener(ING, SINGLE, 443)
other = {"a": "b", "b": "a", "c": "a", "d": "a"}
GENEVE = struct.pack("!H", 6082)
PATHS = {  # destination, ports, where it must show up, and what proves the way it took
    "outside, by the host": (lambda w: FAR, 4000, 9000, lambda w: card, ip4(HERE)),
    "machine to machine": (lambda w: TAPS[other[w]][2], 4000, 9000, lambda w: fds[other[w]], b""),
    "names at the gateway": (lambda w: GW, 4000, 53, lambda w: names, b""),
    "host service": (lambda w: SERVICE, 4000, 53, lambda w: service, b""),
    "node's own public port": (lambda w: SINGLE, 4000, 443, lambda w: single, b""),
    "machine on another worker": (lambda w: ELSEWHERE, 4000, 9000, lambda w: card, GENEVE),
    "answer by the ingress node": (lambda w: FAR, 8080, 5555, lambda w: card, GENEVE),
    "answer from the worker": (lambda w: FAR, 8081, 5555, lambda w: card, ip4(ANSWERED)),
    "the same by a VLAN on the card": (lambda w: FAR_VLAN, 8081, 5555, lambda w: vlan, ip4(ANSWERED)),
    "the same by a bond": (lambda w: FAR_BOND, 8081, 5555, lambda w: bond, ip4(ANSWERED)),
}
serial = 0


def arrives(which, path):
    global serial
    dst, sport, dport, where, proof = PATHS[path]
    serial += 1
    token = f"token-{serial:06d}".encode()
    drain(where(which))
    os.write(fds[which], frame(which, dst(which), sport, dport, token))
    time.sleep(0.03)
    return any(token in f and proof in f for f in drain(where(which)))


def round_(label, which, expected, counted):
    """`counted`: whether the frames count as unstamped; those that pass all the same as observed, the others as drops."""
    for path in PATHS:
        before = unstamped(), unstamped(584)
        got = arrives(which, path)
        drops, seen = unstamped() - before[0], unstamped(584) - before[1]
        ok = got == expected and (counted is None or (drops > 0, seen > 0) == (counted and not expected, counted and expected))
        check(f"{label}: {path} {'passes' if expected else 'is dropped'}", ok, f"arrived={got} unstamped=+{drops} observed=+{seen}")


print("== control: upstream alone, no sentry")
round_("no sentry", "a", True, None)
def node_talks(label):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((HERE, 0)); drain(card)
    s.sendto(b"from-the-host", (FAR, 9000)); time.sleep(0.05)
    check(f"{label}: the node's own traffic leaves", any(b"from-the-host" in f for f in drain(card)))
    drain(fds["b"]); names.sendto(b"to-the-machine", (TAPS["b"][2], 4000)); time.sleep(0.05)
    check(f"{label}: the node reaches a machine", any(b"to-the-machine" in f for f in drain(fds["b"])))
node_talks("no sentry")

print("== sentryd running")
daemon = start()
gate_in, gate_out, gate_card, gate_tunnel = (f"sentry_gate_{at}" for at in ("in", "out", "nic", "tun"))
wanted = [("virtax-net0", gate_in), ("virtax-net-tun", gate_out), ("virtax-net-tun", gate_tunnel)] + [(d, gate_card) for d in ("card", "card.5", "bond0", "nic1")]
missing = [f"{name} on {dev}" for dev, name in wanted if name not in chain(dev)] + [gate_in] * (gate_in not in chain("vx-ing0", ING))
check("links are on virtax-net0, both ways of the tunnel, every card and vx-ing0", not missing, missing)
round_("served machine", "a", True, False)
without_link("b")
check("machine b lost sentry_ingress", "sentry_ingress" not in chain("virtax-xb"))
round_("machine without its link", "b", False, True)
def switch(**request):
    daemon.send_signal(signal.SIGCONT); ctrl(op="set_node", **request); without_link("b")
print("== the switches, by the control socket")
switch(mode="observe")
round_("observe", "b", True, True)
switch(mode="enforce", gate=False)
round_("gate off", "b", True, False)
switch(gate=True)
round_("gate on again", "b", False, True)
print("== upstream's map says that the machine runs elsewhere, its TAP is still here")
here = net("NETS").get(ip4(TAPS["b"][2]), 24)
net("NETS").set(ip4(TAPS["b"][2]), struct.pack("<QQ4sBB2x", 7, 0, ip4(FAR), 2, 0))
before = unstamped(); got = arrives("b", "outside, by the host")
check("its unstamped frame is dropped", not got and unstamped() > before, f"arrived={got} unstamped=+{unstamped() - before}")
net("NETS").set(ip4(TAPS["b"][2]), here)
def elsewhere(label, passes):
    global serial
    serial += 1; token = f"token-{serial:06d}".encode(); drain(vlan); before = unstamped()
    from_another_worker(token); time.sleep(0.05); got = any(token in f for f in drain(vlan))
    check(f"{label}: a machine of another worker {'gets out here' if passes else 'does not'}", got == passes, f"arrived={got} unstamped=+{unstamped() - before}")
elsewhere("gate on", True)
daemon.send_signal(signal.SIGCONT)

print("== frames that are no machine's")
node_talks("gate on")
node = Map(SENTRY + "/SENTRY_NODE").get(bytes(4), 40); mark, mask = struct.unpack_from("<II", node, 12); wrong = mark ^ (mask & -mask)
NEXT, DROP = -1, 2
def prog(name, dev): return int((re.search(name + r" prog_id (\d+)", chain(dev)) or [0, 0])[1])
def judged(prog_id, *a): return run(prog_id, *a) if prog_id else (None, 0, 0)
came_in, goes_out, by_card, by_tunnel = prog(gate_in, "virtax-net0"), prog(gate_out, "virtax-net-tun"), prog(gate_card, "card"), prog(gate_tunnel, "virtax-net-tun")
def source(ip, kind=b"\x08\0"):
    f = bytearray(frame("b", GW, 1, 2, bytes(40))[12:]); f[12:14] = kind; f[26:30] = ip4(ip); return bytes(f)
for what, ip, kind, m, want in (
        ("a machine here", TAPS["b"][2], b"\x08\0", 0, DROP), ("one upstream has not entered yet", "10.64.77.7", b"\x08\0", 0, DROP),
        ("a machine of another worker that the tunnel did not bring", ELSEWHERE, b"\x08\0", 0, DROP),
        ("the gateway", GW, b"\x08\0", 0, NEXT), ("a host service", SERVICE, b"\x08\0", 0, NEXT), ("an outside address", FAR, b"\x08\0", 0, NEXT),
        ("ARP", TAPS["b"][2], b"\x08\6", 0, NEXT), ("the exact mark", TAPS["b"][2], b"\x08\0", mark, NEXT),
        ("one bit of the mark wrong", TAPS["b"][2], b"\x08\0", wrong, DROP), ("another mark", TAPS["b"][2], b"\x08\0", 1, DROP)):
    got, after, _ = judged(came_in, source(ip, kind), m)
    check(f"in: {what} {'goes on' if want == NEXT else 'is dropped'}", got == want and (m != mark or after == 0), f"verdict={got} mark {m:#x} -> {after:#x}")
B = TAPS["b"][2]
for what, by, ip, m, want in (("made by the node", 0, FAR, 0, NEXT), ("from the tunnel", TUN, B, 0, NEXT), ("from the card", CARD, B, 0, NEXT),
                          ("from a TAP", IFINDEX["b"], FAR, 0, DROP), ("from a TAP with the mark", IFINDEX["b"], B, mark, NEXT), ("from a TAP, one bit wrong", IFINDEX["b"], B, wrong, DROP),
                          ("a machine's, from a device nobody knows", 999, B, 0, DROP), ("an outside address, from a device nobody knows", 999, FAR, 0, NEXT)):
    for at, prog_id, left in (("out", goes_out, 0), ("card", by_card, mark)):
        got, after, _ = judged(prog_id, source(ip), m, by)
        check(f"{at}: {what} {'goes on' if want == NEXT else 'is dropped'}", got == want and (m != mark or after == left), f"verdict={got} mark {m:#x} -> {after:#x}")
for what, ip, want in (("a machine's frame is stamped", ELSEWHERE, mark), ("an outside address is not", FAR, 0)):
    got, after, _ = judged(by_tunnel, source(ip), 0)
    check(f"tunnel: {what}", got == NEXT and after == want, f"verdict={got} mark 0x0 -> {after:#x}")
cost = lambda *a: sorted(run(*a, repeat=1_000_000)[2] for _ in range(5))
print("ns per run, 5 times 1 M, in this VM: in, an outside address", cost(came_in, source(FAR), 0), " out, from the card", cost(goes_out, source(FAR), 0, CARD))

print("== a link taken away under traffic")
daemon.terminate(); daemon.wait(); daemon = start()
check("a restart serves machine b again", arrives("b", "outside, by the host"))
sent, stop = [0], threading.Event()
def flood():
    while not stop.is_set():
        os.write(fds["b"], frame("b", FAR, 4000, 9000, b"flood-%08d" % sent[0])); sent[0] += 1; time.sleep(0.0005)
drain(card); t = threading.Thread(target=flood); t.start(); time.sleep(0.5)
without_link("b"); time.sleep(0.05); cut = sent[0] + 1; time.sleep(0.5); stop.set(); t.join(); time.sleep(0.05)
seen = [int(m) for f in drain(card) for m in re.findall(rb"flood-(\d{8})", f)]
check("frames left before, none after", seen and max(seen) < cut and sent[0] > cut + 100, f"sent={sent[0]} link gone by={cut} left={len(seen)} last={max(seen, default=None)}")
daemon.send_signal(signal.SIGCONT)

print("== repair")
os.unlink(f"{SENTRY}/gate-in/if_{NET0}"); t0 = time.monotonic()
check("the sweep puts a lost gate link back", until(lambda: gate_in in chain("virtax-net0")), f"{time.monotonic() - t0:.2f}s")
os.unlink(f"{SENTRY}/gate-ingress/" + os.listdir(f"{SENTRY}/gate-ingress")[0]); t0 = time.monotonic()
check("also in the ingress namespace", until(lambda: gate_in in chain("vx-ing0", ING)), f"{time.monotonic() - t0:.2f}s")
sh("ip link set vx-ing0 down; ip link set vx-ing0 name moved", ING)
os.unlink(f"{SENTRY}/gate-out/if_{TUN}")
check("one part that fails (no vx-ing0) does not keep the tunnel's link away", until(lambda: gate_out in chain("virtax-net-tun")))
sh("ip link set moved name vx-ing0; ip link set vx-ing0 up; ip route add default dev vx-ing0", ING)
first = lambda: re.search(r"tcx/ingress (\S+)", chain("virtax-net0")).group(1)
without_link("b"); run_first(NET0, 0)
got = arrives("b", "outside, by the host")
check("control: a program ahead of the gate that ends the chain lets b out", got and first() != gate_in, f"arrived={got} first={first()}")
daemon.send_signal(signal.SIGCONT)
check("the sweep puts the gate first again", until(lambda: first() == gate_in), first())
without_link("b"); check("b is shut again", not arrives("b", "outside, by the host")); daemon.send_signal(signal.SIGCONT)

print("== new devices are served on their link message")
took = []
for i in range(20):
    time.sleep(0.013 * i % 0.25)
    t0 = time.time(); sh(f"ip link add new{i} index {600 + i} type dummy")
    until(lambda: glob.glob(f"{SENTRY}/gate-*/if_{600 + i}")); took.append(1000 * (time.time() - t0))
    sh(f"ip link del new{i}")
took.sort(); check("20 cards, from before ip(8) to the gate pinned", took[10] < 80, f"median {took[10]:.0f} ms, most {took[-1]:.0f} ms, timer 250 ms")
took = []
for i in range(20):
    time.sleep(0.013 * i % 0.25)
    index = 500 + i
    t0 = time.time(); sh(f"ip link add virtax-xn{i} index {index} type dummy")
    time.sleep(0.015); net("TAPS").set(struct.pack("<I", index), ip4(f"10.64.1.{i + 1}"))  # upstream's order
    until(lambda: os.path.exists(f"{SENTRY}/egress/if_{index}")); took.append(1000 * (time.time() - t0))
    net("TAPS").delete(struct.pack("<I", index)); sh(f"ip link del virtax-xn{i}")
took.sort(); check("20 TAPs, from before ip(8) to both links pinned", took[10] < 80, f"median {took[10]:.0f} ms, most {took[-1]:.0f} ms, timer 250 ms")

print("== upstream makes VIRTAX_TAPS anew, and a machine starts that the programs' map does not hold")
daemon.terminate(); daemon.wait(); upstreams = swap_taps(); daemon = start()
daemon.send_signal(signal.SIGKILL); daemon.wait(); os.close(swap_taps(upstreams))
fds["d"] = tap("d")
round_("map made anew", "d", False, True)
round_("map made anew, a served machine", "a", True, False)

print("== a config that upstream has not filled yet")
config = net("CONFIG").get(bytes(4), 44); net("CONFIG").set(bytes(4), bytes(44))
for sub in ("gate-in", "gate-ingress"): [os.unlink(link) for link in glob.glob(f"{SENTRY}/{sub}/*")]
try: p = start(); p.kill(); p.wait()
except SystemExit: pass  # older ones end
said = open(LOG).read()
check("the gate is not attached with a range that holds every address", "no range of the machines" in said and gate_in not in chain("virtax-net0"))
net("CONFIG").set(bytes(4), config); daemon = start()

print("== sentryd killed, then a machine starts")
daemon.send_signal(signal.SIGKILL); daemon.wait()
fds["c"] = tap("c")
round_("started without sentryd", "c", False, True)
round_("machine served before", "a", True, False)
fds["e"] = tap("e"); other["c"] = "e"; before = unstamped(); got = arrives("c", "machine to machine")
print(f"known gap: between two machines started without sentryd  [arrived={got} unstamped=+{unstamped() - before}]"); other["c"] = "a"
if os.path.exists(link := f"{SENTRY}/gate-tunnel/if_{TUN}"): os.unlink(link)
until(lambda: gate_tunnel not in chain("virtax-net-tun")); elsewhere("the tunnel's stamp taken away", False)

print("== detach-all")
subprocess.run([SENTRYD, "--pin-dir", SENTRY, "detach-all"], check=True)
left = [d for d, ns in ((*((d, HOST) for d in ("virtax-net0", "virtax-net-tun", "card", "card.5", "bond0", "nic1", "virtax-xa")), ("vx-ing0", ING))) if "sentry_" in chain(d, ns)]
check("no link of sentry is left", not left, left)
round_("after detach-all", "c", True, None)
print("== what virtax alone holds back when a net's egress is nothing, as a breach leaves it")
net("EGRESS").set(ip4(TAPS["c"][2]), bytes([2]) + bytes(515))
for path in PATHS:
    got = arrives("c", path); shut = path in ("outside, by the host", "node's own public port")
    check(f"egress nothing, no sentry: {path} {'is dropped' if shut else 'passes'}", got != shut, f"arrived={got}")
print(f"{failures} failed")
sys.exit(failures > 0)
