"""Root, on the worker. Makes forks, forks of forks, woken, restarted and copied machines, and prints after each step
what every trace says of their origin. Args: LOGDIR"""
import ctypes, fcntl, json, os, re, socket, struct, subprocess, sys, threading, time
import grpc
from google.protobuf import descriptor_pb2, descriptor_pool, json_format, message_factory
HERE = os.path.dirname(os.path.abspath(__file__)); VX = os.environ["HOME"] + "/.local/bin/vx"; L = sys.argv[1]
HELD = "/var/lib/virtax/worker/held.json"
sets = descriptor_pb2.FileDescriptorSet.FromString(open(HERE + "/facts-api.pb", "rb").read())
pool = descriptor_pool.DescriptorPool()
for f in sets.file: pool.Add(f)
auth = (("authorization", "Bearer " + os.environ["VIRTAX_API_KEY"]),)
def dial(): return grpc.insecure_channel(os.environ["VIRTAX_API"] + ":7400", options=[("grpc.use_local_subchannel_pool", 1)])
ch = dial()
def call(service, method, _on=None, _timeout=30, **fields):
    m = pool.FindServiceByName("virtax.control." + service).FindMethodByName(method)
    q, a = message_factory.GetMessageClass(m.input_type), message_factory.GetMessageClass(m.output_type)
    kind = (_on or ch).unary_stream if m.server_streaming else (_on or ch).unary_unary
    return kind(f"/virtax.control.{service}/{method}", request_serializer=q.SerializeToString, response_deserializer=a.FromString)(json_format.ParseDict(fields, q()), metadata=auth, timeout=_timeout)
def plain(m): return json_format.MessageToDict(m, preserving_proto_field_name=True)
START = time.time()
def say(*a): print(f"[{time.time() - START:7.3f}]", *a, flush=True)
def origin(p): return getattr(p, "from") if p.HasField("from") else None
def get(m, on=None): return call("machine.Machine", "Get", _on=on, machine=m)
def attempt(what, f):
    try: return f()
    except grpc.RpcError as e: say(what, "REFUSED", e.code().name, e.details()[:200])
def until(m, phase, limit=20):
    end = time.time() + limit
    while time.time() < end:
        g = get(m)
        if g.phase == phase and g.wanted == phase: return g
        time.sleep(.003)
    say("NEVER", m, phase); return g
RUNNING, HIBERNATED, STOPPED = 1, 3, 0
def tap_name(machine, net="eth0"):
    h = 0x811c9dc5
    for b in f"{machine}/{net}".encode(): h = ((h ^ b) * 0x01000193) & 0xffffffff
    return f"virtax-x{h:08x}"[:15]
def inside(m, *command, limit=15):
    try: r = subprocess.run([VX, "machine", "exec", "--no-terminal", m, "--", *command], capture_output=True, text=True, timeout=limit)
    except subprocess.TimeoutExpired: return "timed out"
    return (r.stdout + r.stderr).strip()

# ---- what is watched all the time: events, held.json, new devices, frames of the machines' TAPs
SEEN, HELD_AT, LINK, FRAME = {}, {}, {}, {}
def follow(m, t):
    """Get by id as soon as the event is here, then until `from` is empty."""
    own = dial(); r = SEEN[m]
    try:
        g = get(m, own); r["first_get"] = time.time(); r["first_from"] = origin(g); r["first_phase"] = g.phase; r["gets"] = 1
        if origin(g): r["last_from"] = r["first_get"]
        while time.time() < t + 15:
            g = get(m, own); now = time.time(); r["gets"] += 1
            if origin(g): r["last_from"] = now
            else: r["empty"] = now; r["empty_phase"] = g.phase; break
    except grpc.RpcError as e: r["error"] = e.code().name
def events():
    for e in call("cluster.Cluster", "Events", _on=dial(), _timeout=None):
        t = time.time()
        if e.HasField("machine_created"):
            m = e.machine_created.machine; SEEN[m] = {"event": t, "said": e.time.seconds + e.time.nanos / 1e9}
            threading.Thread(target=follow, args=(m, t), daemon=True).start()
def held():
    try: return json.load(open(HELD))
    except (OSError, ValueError) as e: return {"unreadable": str(e)}
def watch_held():
    was = None
    while True:
        try: s = os.stat(HELD); now = (s.st_ino, s.st_mtime_ns)
        except OSError: now = None
        if now != was:
            was, t = now, time.time()
            for m, h in held().items():
                if isinstance(h, dict) and h.get("regions") and m not in HELD_AT: HELD_AT[m] = (t, h["regions"][0]["under"])
        time.sleep(.0005)
def links():
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0); s.bind((0, 1))
    while True:
        d = s.recv(65536); t = time.time()
        if struct.unpack("=H", d[4:6])[0] == 16:
            for n in re.findall(rb"virtax-x[0-9a-f]{7}", d): LINK.setdefault(n.decode(), t)
def frames():
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    while True:
        _, w = s.recvfrom(64)
        if w[0].startswith("virtax-x") and w[2] != 4: FRAME.setdefault(w[0], time.time())
for f in (events, watch_held, links, frames): threading.Thread(target=f, daemon=True).start()
time.sleep(1)

# ---- machines
GUEST = """import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
while True:
    try: s.sendto(b'beat', ('10.64.0.1', 7777))
    except OSError: pass
    time.sleep(.01)"""
NET = json.loads(subprocess.check_output([VX, "--json", "network", "create", "--name", "lineage"]))["id"]
NAMES = {}
def net(): return {"net": {"name": "eth0", "network": NET, "egress": {"everything": False}}}
def image(name):
    d = call("disk.Disk", "FromImage", image="mirror.gcr.io/library/python:3.14-alpine", described={"name": name}); call("disk.Disk", "Ready", _timeout=90, disk=d.id); return d.id
def copy(d): c = call("disk.Disk", "Copy", disk=d); call("disk.Disk", "Ready", disk=c.id); return c.id
def cold(name, disk, services=(), **by):
    oci = {"disk": disk, "size": {"cpus": 1, "memory": 536870912}, "inside": {"run": {"command": ["/usr/local/bin/python3"], "args": ["-u", "-c", GUEST]}}}
    if services: oci["inside"]["services"] = [{"service": s} for s in services]
    m = call("machine.Machine", "Create", start={"oci": oci}, described={"name": name, **by}, devices=[net()]).id; NAMES[m] = name; until(m, RUNNING); return m
def capture(m): p = call("machine.Machine", "Capture", machine=m); call("point.Point", "Ready", point=p.id); return call("point.Point", "Get", point=p.id)
def fork(point, name, disk=None, **by):
    disk = disk or copy(point.disks[0].disk); t = time.time()
    p = call("machine.Machine", "Create", start={"point": {"point": point.id, "disk": disk}}, described={"name": name, **by}, devices=[net()])
    NAMES[p.id] = name; return t, p
def boot_disk(m): return [d.block.disk for d in get(m).shape.devices if d.HasField("block")][0]
def gone(m):
    for c in (["stop", m, "--force", "--wait"], ["remove", m]): subprocess.run([VX, "machine", *c], capture_output=True)

# ---- traces
def chains():
    r = subprocess.run(["virtax-control", "--config", "/etc/virtax/control.toml", "layers"], capture_output=True, text=True); out, disk = {}, None
    for l in r.stdout.splitlines():
        p = l.split("\t")
        if p[0] == "DISK": disk = out[p[1]] = []
        elif len(p) == 4 and p[0] != "LAYER": disk.append(f"{p[0]}:{p[1]}")
    return out, r.returncode, r.stderr.strip()[:200]
def files_with(what):
    r = subprocess.run(["find", "/var/lib/virtax", "/run/virtax", "/etc/virtax", "-type", "f", "-size", "-262144k", "-exec", "grep", "-laF", what, "{}", "+"], capture_output=True, text=True)
    return sorted(set(re.sub(r"[0-9]{3,}|[0-9a-f]{16,}", "N", f) for f in r.stdout.split()))
def regions():
    """The host module's own list, ioctl 16 of /dev/virtax-control."""
    f = os.open("/dev/virtax-control", os.O_RDONLY); buf = ctypes.create_string_buffer(224 * 256)
    q = bytearray(struct.pack("5Q", ctypes.addressof(buf), 256, 0, 0, 0)); fcntl.ioctl(f, 3 << 30 | 40 << 16 | ord("x") << 8 | 16, q); os.close(f)
    n = struct.unpack("5Q", q)[3]; name = lambda b: b.split(b"\0")[0].decode()
    return [tuple(name(buf.raw[i * 224 + k * 64:i * 224 + k * 64 + 64]) for k in range(3)) for i in range(n)]
def dump(step, machines):
    say("=====", step); h = held(); ch_, rc, err = chains()
    if rc: say("layers failed", rc, err)
    for m in machines:
        try: g = get(m)
        except grpc.RpcError as e: say(f"  {NAMES[m]:<7}{m} {e.code().name}"); continue
        d = [x.block.disk for x in g.shape.devices if x.HasField("block")][0]; r = h.get(m, {}).get("regions", [])
        say(f"  {NAMES[m]:<7}{m} phase={g.phase} from={origin(g)} labels={dict(g.labels)} tags={list(g.tags)}")
        say("         held.json: " + ("no entry" if m not in h else " | ".join(f"at={x['at']} under={x['under']} own={x['own']} unsure={x.get('unsure', False)}" for x in r) or "no regions"))
        say(f"         layers of {d}: {ch_.get(d)}")
def points(): say("  points:", [(p.id, "of", NAMES.get(p.of, p.of)) for p in call("point.Point", "List").points])

say("== machines"); R = cold("root", image("root"), labels={"labels": {"sentry.policy": "strict"}}, tags={"tags": ["t1"]}); K = cold("plain", image("plain")); say("root is", R)
P1 = capture(R)
C = cold("copied", copy(P1.disks[0].disk))
say("== how long `from` is there: forks one after another, then with a guest service, then four at once")
HOOKED = attempt("hooked root", lambda: cold("hooked", image("hooked"), services=["sentry-guest"])); PH = capture(HOOKED) if HOOKED else None
def ms(t, base): return None if t is None else round((t - base) * 1e3, 1)
def timing(kind, made):
    for t, p in made: until(p.id, RUNNING)
    time.sleep(.6)
    for t, p in made:
        r = SEEN.get(p.id, {}); e = r.get("event"); dev = tap_name(p.id)
        if e is None: say("TIMING", kind, p.id, "NO EVENT"); continue
        say("TIMING", kind, json.dumps({"machine": p.id, "create_answer_from": origin(p), "event_after_create_ms": ms(e, t), "event_lag_ms": ms(e, r["said"]), "first_get_ms": ms(r.get("first_get"), e), "first_get_from": r.get("first_from"),
            "last_get_with_from_ms": ms(r.get("last_from"), e), "first_get_empty_ms": ms(r.get("empty"), e), "phase_when_empty": r.get("empty_phase"), "gets": r.get("gets"), "newlink_ms": ms(LINK.get(dev), e),
            "held_json_ms": ms(HELD_AT.get(p.id, (None,))[0], e), "held_under": HELD_AT.get(p.id, (0, None))[1], "first_frame_ms": ms(FRAME.get(dev), e), "error": r.get("error")}))
    for t, p in made: gone(p.id)
for i in range(12): timing("plain", [fork(P1, f"t{i}")])
if PH:
    for i in range(3): timing("guest-service", [fork(PH, f"h{i}")])
    gone(HOOKED)
for i in range(2):
    disks = [copy(P1.disks[0].disk) for _ in range(4)]; made = []
    ts = [threading.Thread(target=lambda d=d, n=n: made.append(fork(P1, f"b{i}{n}", d))) for n, d in enumerate(disks)]
    [x.start() for x in ts]; [x.join() for x in ts]; timing("four at once", made)

say("== forks that stay"); F = [fork(P1, "f1")[1].id, fork(P1, "f2", labels={"labels": {"x": "y"}})[1].id, fork(P1, "f3")[1].id, fork(P1, "f4")[1].id]
for m in F: until(m, RUNNING)
time.sleep(1); ALL = [R, K, C, *F]; dump("1. after the forks; f2 was given a label of its own", ALL); points()
say("  Disk/Get of f1's boot disk:", json.dumps({k: v for k, v in plain(call("disk.Disk", "Get", disk=boot_disk(F[0]))).items() if k != "says"}))
say("  host module's list (region, own layer, memory):"); [say("   ", *r) for r in regions()]
for f in (HELD, "/etc/virtax/control.toml"):
    s = os.stat(f); say(f"  {f}: mode {s.st_mode & 0o7777:o} uid {s.st_uid} {s.st_size} bytes")
CAPS = "CAP_BPF CAP_NET_ADMIN CAP_PERFMON CAP_SYS_ADMIN CAP_CHOWN"
r = subprocess.run(["systemd-run", "-q", "--pipe", "--wait", "-p", f"CapabilityBoundingSet={CAPS}", "sh", "-c", f"wc -c < {HELD}; virtax-control --config /etc/virtax/control.toml layers | grep -c DISK"], capture_output=True, text=True); say("  read with the capabilities of sentryd's unit:", (r.stdout + r.stderr).split())
t = time.time(); chains(); say(f"  `virtax-control layers` takes {(time.time() - t) * 1e3:.0f} ms")
say("  processes of the vmms: what names the machine or its origin")
for pid in filter(str.isdigit, os.listdir("/proc")):
    try:
        cmd = open(f"/proc/{pid}/cmdline").read().split("\0")
        if not cmd[0].endswith("virtax-vmm"): continue
        fds = [(os.readlink(f"/proc/{pid}/fd/{n}"), open(f"/proc/{pid}/fdinfo/{n}").read()) for n in os.listdir(f"/proc/{pid}/fd")]
        tap = {x for _, i in fds for x in re.findall(r"iff:\s+(\S+)", i)}; who = next((NAMES[m] for m in ALL if tap_name(m) in tap), "spare")
        maps = {l.split(None, 5)[5].strip() for l in open(f"/proc/{pid}/maps") if len(l.split(None, 5)) == 6}
        text = " ".join(cmd) + open(f"/proc/{pid}/environ").read() + " ".join(maps) + "".join(a + b for a, b in fds) + open(f"/proc/{pid}/cgroup").read()
        log = next((c for c in cmd if c.endswith(".sock")), "").replace(".sock", ".log"); text_log = open(log).read() if log and os.path.exists(log) else ""
        say(f"   vmm {who}: cmdline={' '.join(cmd).strip()} cgroup={open(f'/proc/{pid}/cgroup').read().strip()} files={sorted(set(re.sub('[0-9]+', 'N', a) for a, _ in fds))} root's id in /proc: {R in text}, in its log: {R in text_log}, any machine id in /proc: {sorted(set(re.findall('mch_[0-9a-f]+', text)))}, in its log: {sorted(set(re.findall('mch_[0-9a-f]+', text_log)))}")
    except OSError: pass
say("  files that hold root's id:", files_with(R))
say("  files that hold f1's id:", files_with(F[0]))
BOOT = "cat /proc/sys/kernel/random/boot_id"
for m in (R, F[0], F[1], C, K): say(f"  boot_id inside {NAMES[m]}: {inside(m, 'sh', '-c', BOOT)}")
say("  f4 forges it:", inside(F[3], "sh", "-c", f"echo 00000000-0000-4000-8000-000000000000 > /tmp/b; mount --bind /tmp/b /proc/sys/kernel/random/boot_id; {BOOT}"))

say("== 2. a fork of a fork"); P2 = capture(F[0]); _, g = fork(P2, "grand"); say("  Create's answer: from", origin(g)); G = g.id; until(G, RUNNING); time.sleep(1); dump("2. fork of f1", [F[0], G]); points()

say("== 3. hibernate f1, capture it asleep, fork that, wake f1")
call("machine.Machine", "Hibernate", machine=F[0]); until(F[0], HIBERNATED); dump("3a. f1 hibernated", [F[0]])
P3 = attempt("capture asleep", lambda: capture(F[0])); H = None
if P3:
    say("  point of the sleeping f1:", P3.id, "of", NAMES.get(P3.of)); _, h = fork(P3, "asleep"); H = h.id; say("  Create's answer: from", origin(h), "machine", H); until(H, RUNNING)
call("machine.Machine", "Wake", machine=F[0]); until(F[0], RUNNING); time.sleep(1); LIVE = [R, *F, G] + ([H] if H else []); dump("3b. f1 woken, `asleep` is the fork of the sleeping f1", LIVE)

say("== 4. the points go")
for p in (P1, P2, P3):
    if p: attempt("remove point", lambda: call("point.Point", "Remove", point=p.id))
points(); time.sleep(1); dump("4. no point left", LIVE)
say("== 5. root goes, then its disk"); D = boot_disk(R); gone(R); LIVE.remove(R); time.sleep(1); dump("5a. root removed", LIVE)
attempt("remove root's disk", lambda: call("disk.Disk", "Remove", disk=D)); time.sleep(1); dump("5b. root's disk removed", LIVE); say("  files that hold root's id:", files_with(R))
say("== 6. worker restarted, then control")
for u in ("virtax-worker", "virtax-control"):
    subprocess.run(["systemctl", "restart", u]); time.sleep(6)
    for _ in range(40):
        try: get(F[0]); break
        except grpc.RpcError: time.sleep(.5)
    dump(f"6. after a restart of {u}", LIVE)
say("== 7. the guest of f3 restarts itself"); say("  before:", inside(F[2], "sh", "-c", BOOT + "; cat /proc/uptime")); say("  reboot -f:", inside(F[2], "reboot", "-f", limit=6)); time.sleep(5)
say("  after:", inside(F[2], "sh", "-c", BOOT + "; cat /proc/uptime")); dump("7. f3 after its own reboot", [F[2]])
say("== 8. f2 stopped and started"); subprocess.run([VX, "machine", "stop", F[1], "--force", "--wait"], capture_output=True); until(F[1], STOPPED); dump("8a. f2 stopped", [F[1]])
attempt("start", lambda: call("machine.Machine", "Start", machine=F[1])); until(F[1], RUNNING); time.sleep(1); dump("8b. f2 started again", [F[1], C, K])
def cycles(n, what):
    for i in range(n):
        if attempt("hibernate", lambda: call("machine.Machine", "Hibernate", machine=F[3])) is None: return
        until(F[3], HIBERNATED); call("machine.Machine", "Wake", machine=F[3]); until(F[3], RUNNING); time.sleep(.7)
        say(f"  {what} {i + 1}: under=", [u for x in held().get(F[3], {}).get("regions", []) for u in x["under"]])
say("== 9. f4 hibernates and wakes many times, with its relatives there"); cycles(9, "cycle"); time.sleep(3); dump("9a. f4", [F[3]])
for m in LIVE:
    if m != F[3]: gone(m)
LIVE = [F[3]]; say("   the same with every relative removed"); cycles(9, "alone, cycle"); time.sleep(5); dump("9b. f4 alone", [F[3]]); say("  files that hold root's id:", files_with(R))
json.dump({"names": NAMES, "seen": SEEN, "held_at": HELD_AT}, open(L + "/raw.json", "w"), indent=1); os._exit(0)
