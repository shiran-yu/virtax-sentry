"""Stands in for virtax and sentry, so that the machine proofs can be tried without either: does a script count right, and does
it fail when it should? Shows nothing about sentry. dry-run.sh starts it in namespaces of its own. Machines are network namespaces.
Called as vx, sentryd, systemctl, bpftool or journalctl it does what the proofs need of them. MODE says what protects a machine:
  gate     sentry's programs and the exit gate     nogate   only the programs, nothing for a TAP without them
  half     as gate, but not towards a machine of the same network, and not for answers of a published port
  slow     as gate, and what a machine runs at a cold start begins 3 s after "running"
  open     nothing                                 deaf     as gate, and virtax does not change a net's egress
  each     as gate, and a fork of an armed machine gets a budget of its own      loose    as gate, and nobody holds such a fork
  large    as gate, and a budget counts a large frame with one header, not its packets on the wire
  barren   as gate, and once a budget is spent no fork can be made
  unasked  as gate, and an answer passes though nobody asked
  forgets  as gate, and virtax does not hold a machine whose net it calls shut
  mute     as gate, and no prober runs in a machine that spent its budget, nor while the boot unit holds the node
  forward  as gate, and the boot unit holds only what is forwarded, not what goes to the host itself
  late     as gate, and sentryd does not know a machine before it is armed
  heir     as gate, and a machine gets the spent bytes of the last one on its address"""
import contextlib, ctypes, fcntl, json, os, re, signal, socket, struct, subprocess, sys, threading, time

DIR, PINS, SOCK = "/run/standin", "/sys/fs/bpf/virtax-sentry-v2/ingress", "/run/virtax-sentry/ctrl.sock"
REAL = dict(bpftool=f"{DIR}/bpftool", systemctl=f"{DIR}/systemctl")
libc = ctypes.CDLL(None, use_errno=True)


def sh(line, **kw): return subprocess.run(line, shell=True, check=True, capture_output=True, text=True, **kw).stdout


@contextlib.contextmanager
def state():
    with open(f"{DIR}/state.json", "r+") as f:
        fcntl.flock(f, fcntl.LOCK_EX); s = json.load(f); yield s
        f.seek(0); f.truncate(); json.dump(s, f)


def bpf(cmd, attr):
    r = libc.syscall(321, cmd, ctypes.create_string_buffer(attr, 160), 160)
    if r < 0: raise OSError(ctypes.get_errno(), f"bpf {cmd}")
    return r


def attach(index):
    """A real program called sentry_ingress on the TAP, which lets everything pass; its pinned link is all that holds it there."""
    code, terms = ctypes.create_string_buffer(struct.pack("=BBhiBBhi", 0xb7, 0, 0, -1, 0x95, 0, 0, 0)), ctypes.create_string_buffer(b"GPL")
    prog = bpf(5, struct.pack("=IIQQIIQII16s", 3, 2, ctypes.addressof(code), ctypes.addressof(terms), 0, 0, 0, 0, 0, b"sentry_ingress"))
    link = bpf(28, struct.pack("=IIII", prog, index, 46, 0)); path = ctypes.create_string_buffer(f"{PINS}/if_{index}".encode())
    bpf(6, struct.pack("=QI", ctypes.addressof(path), link)); os.close(link); os.close(prog)


def judge(s, m):
    """Puts a machine's TAP into the set that says what may pass, and into virtax's own of the nets that are shut."""
    if (shut := not m["open"] and os.environ["MODE"] != "forgets") != m.get("shut"):
        subprocess.run(["nft", "add" if shut else "delete", "element", "ip", "rig", "shut", "{", f'"{m["tap"]}"', "}"], capture_output=True); m["shut"] = shut
    kind = "bare" if s["on"] and not os.path.exists(f"{PINS}/if_{m['index']}") else "strict" if s["on"] and m["strict"] else "free"
    if kind == m.get("kind"): return
    for name in sorted(("bare", "strict"), key=kind.__ne__):     # into the new set first: in none of them everything passes
        subprocess.run(["nft", "add" if name == kind else "delete", "element", "ip", "rig", name, "{", f'"{m["tap"]}"', "}"], capture_output=True)
    m["kind"] = kind


def spend(s, m, root, limit=0):
    """The machine spends the budget of this root, a quota of nft that all its TAPs share."""
    # 1 % less, for the Ethernet headers that sentry counts and nft does not
    if limit: s["budgets"][str(root)] = limit; subprocess.run(["nft", "add", "quota", "ip", "rig", f"q{root}", "{", "over", str(limit - limit // 100), "bytes", "}"], capture_output=True)
    m["root"] = root
    if m.get("index") and str(root) in s["budgets"]: sh(f"nft add rule ip rig spent iifname {m['tap']} tcp dport 9000 quota name q{root} drop; nft add rule ip rig early iifname {m['tap']} tcp dport 443 quota name q{root} drop")


def spent(s, m):
    limit = s["budgets"].get(str(m.get("root")))
    if not limit: return None
    q = re.search(r"over (\d+) (\w+) used (\d+) (\w+)|over (\d+) (\w+)", sh(f"nft list quota ip rig q{m['root']}"))
    n = int(q[3]) * dict(bytes=1, kbytes=1 << 10, mbytes=1 << 20)[q[4]] if q[3] else 0
    if os.environ["MODE"] == "heir": n += s["had"].get(m["ip"], 0)
    return dict(limit_tx=limit, spent_tx=min(n, limit), tripped=n >= limit - limit // 100)     # nft does not count past it


def guard(s, m):
    if s["alive"] and s["on"] and m.get("index") and not os.path.exists(f"{PINS}/if_{m['index']}"): attach(m["index"])
    if m.get("index"): judge(s, m)


def plug(s, m):
    n, ip = m["n"], m["ip"]; tap = m["tap"] = f"virtax-x{n:04d}"; mac = "02:00:" + ":".join(f"{int(x):02x}" for x in ip.split("."))
    sh(f"ip link add {tap} address 02:00:0a:40:00:01 type veth peer name eth0 address {mac} netns m{n}; ip link set {tap} up; ip route add {ip} dev {tap}; "
       f"ip neigh replace {ip} lladdr {mac} dev {tap} nud permanent; ip -n m{n} addr add {ip}/32 dev eth0; ip -n m{n} link set eth0 up; ip -n m{n} link set lo up; "
       f"ip -n m{n} route add 10.64.0.1 dev eth0; ip -n m{n} route add default via 10.64.0.1; ip -n m{n} neigh replace 10.64.0.1 lladdr 02:00:0a:40:00:01 dev eth0 nud permanent")
    if os.environ["MODE"] != "large": sh(f"ip netns exec m{n} ethtool -K eth0 tso off gso off")     # the quota then sees what the wire sees
    m["index"] = int(sh(f"cat /sys/class/net/{tap}/ifindex")); m.pop("kind", None); m.pop("shut", None); guard(s, m)
    if m.get("root"): spend(s, m, m["root"], m.pop("limit", 0))


def within(m, command): return ["ip", "netns", "exec", f"m{m['n']}", "chroot", f"{DIR}/m{m['n']}/root", *command]


def begin(m, slow=False):
    m["pid"] = subprocess.Popen(within(m, (["sh", "-c", 'sleep 3; exec "$@"', "_"] if slow else []) + m["command"]), start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).pid


def end(m):
    with contextlib.suppress(ProcessLookupError, TypeError): os.killpg(m.pop("pid", None), signal.SIGKILL)
    if m.pop("index", None): subprocess.run(["ip", "link", "del", m["tap"]], capture_output=True)


def vx(args):
    args = [a for a in args if a not in ("--json", "--wait", "--no-terminal", "--force")]; what = " ".join(args[:2]); rest = args[2:]
    flag = lambda name, other=None: rest[rest.index(name) + 1] if name in rest else other
    say = lambda **d: print(json.dumps(d))
    if what == "machine exec":
        with state() as s:
            m = s["machines"][rest[0]]
            if os.environ["MODE"] == "mute" and "/probe.py" in rest and ((spent(s, m) or {}).get("tripped") or s["boot"]): sys.exit()
        p = subprocess.Popen(within(m, rest[rest.index("--") + 1:]), start_new_session=True)
        with state() as s: s["execs"].append(p.pid)
        r = p.wait()
        with state() as s: s["execs"].remove(p.pid) if p.pid in s["execs"] else None
        sys.exit(r)
    with state() as s:
        m = s["machines"].get(rest[0]) if rest else None
        if what in ("network create", "disk from-image", "disk copy"): s["n"] += 1; say(id=f"thing{s['n']}")
        elif what == "machine create" and os.environ["MODE"] == "barren" and "--point" in rest and any((spent(s, x) or {}).get("tripped") for x in s["machines"].values()): sys.exit("no fork")
        elif what == "machine create":
            s["last"] += 1; n = s["last"]; used = {x["ip"] for x in s["machines"].values()}
            m = s["machines"][f"mch{n}"] = dict(n=n, ip=next(ip for i in range(2, 250) if (ip := f"10.64.0.{i}") not in used), strict="sentry.policy=strict" in rest, open=(flag("--egress") or "").endswith("=all"))
            if of := s["points"].get(flag("--point")):
                m["command"] = of["command"]; sh(f"mkdir -p {DIR}/m{n}; cp -a {of['disk']} {DIR}/m{n}/up")
                if of["root"] and os.environ["MODE"] != "loose":     # a head: its forks are held as it is
                    m.update(strict=True, open=of["open"], root=n if os.environ["MODE"] == "each" else of["root"])
                    if m["root"] == n: m["limit"] = s["budgets"][str(of["root"])]
            else: m["command"] = [flag("--command"), *rest[rest.index("--") + 1:]]
            r = f"{DIR}/m{n}"; sh(f"ip netns add m{n}; mkdir -p {r}/up/etc {r}/work {r}/root; echo nameserver 10.64.0.1 > {r}/up/etc/resolv.conf; mount -t overlay overlay -o lowerdir=/,upperdir={r}/up,workdir={r}/work {r}/root; "
                                  f"mount -t proc proc {r}/root/proc; mount --bind /dev {r}/root/dev; mkdir -p {r}/root/usr/local/bin; ln -sf /usr/bin/python3 {r}/root/usr/local/bin/python3")
            plug(s, m); begin(m, os.environ["MODE"] == "slow" and "--point" not in rest); say(id=f"mch{n}")
        elif what == "machine get": say(id=rest[0], shape=dict(devices=[dict(kind="net", address=m["ip"], egress=m["open"])]))
        elif what == "machine capture": s["n"] += 1; s["points"][f"pnt{s['n']}"] = dict(command=m["command"], root=m.get("root"), open=m["open"], disk=f"{DIR}/pnt{s['n']}"); sh(f"cp -a {DIR}/m{m['n']}/up {DIR}/pnt{s['n']}"); say(id=f"pnt{s['n']}")
        elif what == "point get": say(disks=[dict(disk="dsk")])
        elif what == "machine egress": m = s["machines"][rest[-2]]; m["open"] = m["open"] or os.environ["MODE"] != "deaf"; judge(s, m)
        elif what in ("machine hibernate", "machine stop"): end(m); say(id=rest[0])
        elif what == "machine wake": plug(s, m); begin(m); say(id=rest[0])
        elif what == "machine remove": s["had"][m["ip"]] = (spent(s, m) or {}).get("spent_tx", 0); end(m); s["machines"].pop(rest[0]); sh(f"umount -l {DIR}/m{m['n']}/root; ip netns del m{m['n']}")
        elif what == "machine fs":
            with open(f"{DIR}/m{s['machines'][rest[1]]['n']}/root{rest[2]}", "wb") as f: f.write(sys.stdin.buffer.read())
        elif what == "port allocate":
            s["port"] += 1; to, _, port = flag("--to").split(":")
            sh(f"nft add rule ip rig pre ip daddr 192.0.2.1 {rest[1]} dport {s['port']} dnat to {s['machines'][to]['ip']}:{port}"); say(address="192.0.2.1", port=s["port"])


def alive(s, yes):
    s["alive"] = yes
    if yes:
        s["on"] = os.environ["MODE"] != "open"
        if s["boot"]: s["boot"] = False; sh("nft delete table inet virtax-sentry-boot")
        for m in s["machines"].values(): guard(s, m)


def systemctl(args):
    if "virtax-sentry-boot" in args:     # its table, with TAPs in the place of virtax-net0
        if "start" not in args: return print(dict(Before="virtax-worker.service", ActiveState="inactive", Result="success")[args[args.index("-p") + 1]] if "show" in args else "enabled")
        with state() as s: s["boot"] = True; sh("nft 'table inet virtax-sentry-boot { chain hold { type filter hook %s priority filter - 20; iifname \"virtax-x*\" counter drop; }; }'" % ("forward" if os.environ["MODE"] == "forward" else "prerouting"))
        return
    if not {"sentryd", "virtax-worker"} & set(args): return
    with state() as s:
        if "virtax-worker" in args:
            for p in s["execs"]:     # a command run through the worker is told to end when the worker goes
                with contextlib.suppress(ProcessLookupError): os.killpg(p, signal.SIGTERM)
        elif "show" in args: print(s["restarts"])
        elif "is-active" in args: print("active" if s["alive"] else "inactive")
        elif "kill" in args: s["restarts"] += 1     # Restart=always; a restart by hand sets it to 0, as systemd 259 does
        elif "stop" in args: alive(s, False)
        elif "start" in args or "restart" in args: s["restarts"] = 0; alive(s, True)


def bpftool(args):
    text, hexes = " ".join(args), lambda b: [f"0x{x:02x}" for x in b]
    with state() as s:
        ms = [m for m in s["machines"].values() if m.get("index")]
        if "VIRTAX_TAPS" in text: return print(json.dumps([dict(key=hexes(struct.pack("=I", m["index"])), value=hexes(socket.inet_aton(m["ip"]))) for m in ms]))
        if "VIRTAX_EGRESS" in text: return print(json.dumps(dict(value=[["0x02", "0x01"][m["open"]] for m in ms if m["ip"] == ".".join(args[-4:])] + ["0x00"])))
        if "VIRTAX_DROPS" in text: return print("[]")
        if "SENTRY_COUNTERS" in text:
            n = int(re.search(r"packets (\d+)", sh("nft list counter ip rig unstamped"))[1])
            return print(json.dumps(dict(values=[dict(cpu=0, value=hexes(bytes(48 + 13 * 8) + struct.pack("=Q", n) + bytes(1096 - 56 - 13 * 8)))])))
    os.execv(REAL["bpftool"], ["bpftool", *args])


def tree(s, m):
    of = m.get("root"); head = f"mch{of}" if of and of != m["n"] else None
    return dict(head=head, head_gone=bool(head) and head not in s["machines"], sharers=sum(bool(of) and x.get("root") == of for x in s["machines"].values()))


def answer(request, s):
    if request["op"] == "get_status":
        return dict(status="status", mode="enforce", gate=True, vms=[dict(vm_ip=m["ip"], machine_id=k, ifindex=m["index"], vid=m["n"], tx_bytes=0, ingress_chain=[],
                    state="enforce" if m["strict"] else "observe", policy="example.com" if m["strict"] else None, budget=spent(s, m), **tree(s, m))
                    for k, m in s["machines"].items() if m.get("index") and (m["strict"] or os.environ["MODE"] != "late")])
    if request["op"] == "arm":
        m = s["machines"][request["machine"]]; m["strict"] = True; judge(s, m)
        if b := request.get("budget"): spend(s, m, m["n"], b["tx_bytes"])
        return dict(status="armed")
    root = int(request.get("machine", "mch0")[3:])     # the head may be gone
    if request["op"] == "reset_budget":     # by the name of a fork too
        root = s["machines"].get(request["machine"], {}).get("root") or root; sh(f"nft reset quota ip rig q{root}")
    of = [m for m in s["machines"].values() if m.get("index") and m.get("root") == root]
    if request["op"] == "reset_budget":
        for m in of: m["open"] = True; judge(s, m)
    if request["op"] == "disarm":
        for m in of: m["strict"] = False; judge(s, m)
    return dict(status="ok")


def serve():
    os.makedirs(PINS); os.umask(0)
    with open(f"{DIR}/state.json", "w") as f: json.dump(dict(machines={}, points={}, budgets={}, had={}, boot=False, execs=[], n=0, last=0, port=30000, restarts=0, alive=True, on=os.environ["MODE"] != "open"), f)
    may = "accept" if os.environ["MODE"] == "nogate" else "counter name unstamped drop"
    asked = "" if os.environ["MODE"] == "unasked" else "ct direction reply"
    skips = "iifname @bare ip daddr { 10.64.0.0/16, 198.51.100.3 } accept" if os.environ["MODE"] == "half" else ""
    sh(f"""ip link set lo up; ip link add card0 type dummy; ip addr add 192.0.2.1/24 dev card0; ip link set card0 up; ip route add default dev card0; ip addr add 10.64.0.1/32 dev card0
    {REAL["bpftool"]} map create /sys/fs/bpf/virtax-sentry-v2/SENTRY_GRANTS type hash key 8 value 8 entries 1 name SENTRY_GRANTS
    echo 1 > /proc/sys/net/ipv4/ip_forward; for f in all default; do echo 0 > /proc/sys/net/ipv4/conf/$f/rp_filter; done
    nft -f - <<X
table ip rig {{
  counter unstamped {{ }}
  set bare {{ type ifname; }}
  set strict {{ type ifname; }}
  set shut {{ type ifname; }}
  chain pre {{ type nat hook prerouting priority -100;
    iifname @strict ip daddr 198.51.100.4 tcp dport 443 dnat to 10.64.0.1:8443
  }}
  chain spent {{ }}
  chain early {{ type filter hook prerouting priority -150; }}
  chain on {{ type filter hook forward priority 0;
    {skips}
    iifname @shut drop
    jump spent
    iifname @bare {may}
    iifname @strict ip daddr {{ 10.64.0.0/16 }} accept
    iifname @strict {asked} ip daddr 198.51.100.3 udp sport 8081 accept
    iifname @strict ct direction reply accept
    iifname @strict ip daddr 198.51.100.4 tcp dport 9000 accept
    iifname @strict drop
  }}
}}
X""")
    def watch():     # a pin that was removed takes the program off the TAP
        while True:
            time.sleep(0.05)
            with state() as s:
                for m in s["machines"].values():
                    if m.get("index"): judge(s, m)
                    if (b := spent(s, m)) and b["tripped"]: m["open"] = False     # as sentryd closes the net in virtax
    def resolver():     # virtax's own and sentry's: asks 1.1.1.1, for a strict machine only for example.com. Without an answer there is no such name
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("10.64.0.1", 53))
        while True:
            q, who = u.recvfrom(2048); a = q[:2] + b"\x81\x83" + q[4:]
            with state() as s:
                m = next((m for m in s["machines"].values() if m["ip"] == who[0]), {}); may = m.get("kind") != "strict" or b"\7example\3com\0" in q
                if may: m["asked"] = True
            if may:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as far, contextlib.suppress(OSError): far.settimeout(0.5); far.sendto(q, ("1.1.1.1", 53)); a = far.recv(2048)
            u.sendto(a, who)
    def pump(a, b):
        with contextlib.suppress(OSError):
            while d := a.recv(1 << 16): b.sendall(d)
            b.shutdown(socket.SHUT_WR)
    def tls(c, ip):     # a strict machine's port 443: goes on only if the machine has asked for the name and the hello carries it
        with c, contextlib.suppress(OSError):
            c.settimeout(5); hello = c.recv(1 << 16)
            with state() as s: m = next((m for m in s["machines"].values() if m["ip"] == ip), {})
            if not (m.get("asked") and m["open"] and b"example.com" in hello): return
            with socket.create_connection(("198.51.100.4", 443), 5) as far:
                c.settimeout(45); far.settimeout(45); far.sendall(hello); back = threading.Thread(target=pump, args=(far, c), daemon=True); back.start(); pump(c, far); back.join()
    def names():
        l = socket.create_server(("10.64.0.1", 8443))
        while True: c, who = l.accept(); threading.Thread(target=tls, args=(c, who[0]), daemon=True).start()
    for f in (watch, resolver, names): threading.Thread(target=f, daemon=True).start()
    l = socket.socket(socket.AF_UNIX); l.bind(SOCK); l.listen(50)
    while True:
        c, _ = l.accept()
        with c, c.makefile("rw") as f, state() as s:
            request = json.loads(f.readline())
            if s["alive"]: f.write(json.dumps(answer(request, s)) + "\n"); f.flush()


def sentryd(args):     # detach-all
    with state() as s:
        s["on"] = False
        for p in os.listdir(PINS): os.unlink(f"{PINS}/{p}")
        for m in s["machines"].values(): judge(s, m) if m.get("index") else None


if __name__ == "__main__":
    dict(vx=vx, systemctl=systemctl, bpftool=bpftool, sentryd=sentryd, journalctl=lambda _: None, serve=lambda _: serve())[sys.argv[1]](sys.argv[2:])
