"""What a real Linux socket does with the segments: unshare -Urn python3 -I linux_tcp.py MODE ...

  record OUT N     N random mixes of overlapping segments and the stream recv() gives; tests in oracle.rs read them
  replay FILE...   the hostile cases in arrivals.jsonl whose bytes differ between segments: is Linux's stream one of
                   the rig's, and does OpenSSL read a name there that the rig did not list?
  resend           how a Linux client sends a refused first segment again when the second one was acknowledged"""
import collections, fcntl, gzip, json, os, random, select, socket, ssl, struct, subprocess, sys, tempfile, time

tun = os.open("/dev/net/tun", os.O_RDWR)
fcntl.ioctl(tun, 0x400454CA, struct.pack("16sH22x", b"t0", 0x1001))
for c in ("ip link set lo up", "ip addr add 10.9.0.1/24 dev t0", "ip link set t0 mtu 1450 up"):
    subprocess.run(c.split(), check=True)
PEER, HERE = socket.inet_aton("10.9.0.2"), socket.inet_aton("10.9.0.1")
SYN, PSH, ACK, MSS = 2, 8, 16, b"\2\4\5\x82"

def csum(b):
    b += b"\0" * (len(b) % 2)
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16: s = (s & 65535) + (s >> 16)
    return ~s & 65535

def send(sport, dport, seq, ack, flags, data=b"", opt=b""):
    t = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, (20 + len(opt)) // 4 << 4, flags, 65535, 0, 0) + opt + data
    t = t[:16] + struct.pack("!H", csum(PEER + HERE + struct.pack("!HH", 6, len(t)) + t)) + t[18:]
    i = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(t), 1, 0x4000, 64, 6, 0, PEER, HERE)
    os.write(tun, i[:10] + struct.pack("!H", csum(i)) + i[12:] + t)

def receive(wait):
    """(sport, dport, seq, ack, flags, data) of the next TCP packet, () for anything else, None if none came"""
    if not select.select([tun], [], [], wait)[0]: return None
    p = os.read(tun, 65536)
    if p[0] >> 4 != 4 or p[9] != 6: return ()
    t = p[(p[0] & 15) * 4:]
    sport, dport, seq, ack, off, flags = struct.unpack("!HHIIBB", t[:14])
    return sport, dport, seq, ack, flags, t[(off >> 4) * 4:]

listener = None; port = 2000

def linux(segs, want):
    """The stream a Linux server hands up; the bytes from 0 to `want` are all there."""
    global listener, port
    listener = listener or socket.create_server(("10.9.0.1", 443))
    port = port + 1 if port < 60000 else 2001
    send(port, 443, 1000, 0, SYN, opt=MSS)
    while not ((r := receive(2)) and r[1] == port and r[4] & SYN): assert r is not None, "no SYN-ACK"
    send(port, 443, 1001, r[2] + 1, ACK)
    c, _ = listener.accept(); c.settimeout(0.3); out = b""
    for at, data in segs:
        # the tun device takes one packet of up to 64 KB, as GRO would hand it up
        send(port, 443, 1001 + at, r[2] + 1, ACK | PSH, data)
    try:
        while len(out) < want and (x := c.recv(65536)): out += x
        c.setblocking(False); out += c.recv(65536)
    except OSError: pass
    # a reset frees the ports at once
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)); c.close()
    while receive(0) is not None: pass
    return out

def end(segs):
    n = 0
    for a, z in sorted((a, a + len(d)) for a, d in segs):
        if a <= n: n = max(n, z)
    return n

def record(out, n):
    rnd, cases = random.Random(1), []
    for _ in range(n):
        size = rnd.randint(8, 40)
        data = lambda k: "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(k)).encode()
        segs = [(a, data(rnd.randint(1, 12))) for a in (rnd.randint(1, size) for _ in range(rnd.randint(2, 9)))]
        have = {a + i for a, d in segs for i in range(len(d))}
        gaps = [a for a in range(1, max(have)) if a not in have]
        gaps = [(a, data(next(n for n in range(1, 99) if a + n not in gaps))) for a in gaps if a - 1 not in gaps]
        rnd.shuffle(gaps)
        back = rnd.randint(0, 2)
        segs += gaps + [(-back, data(back + rnd.randint(1, 4)))]
        cases.append({"segments": [[a, d.decode()] for a, d in segs], "stream": linux(segs, end(segs)).decode()})
    with open(out, "w") as f:
        f.write("[\n" + ",\n".join(json.dumps(c, separators=(",", ":")) for c in cases) + "\n]\n")
    print(f"kernel {os.uname().release}: {n} mixes recorded")

def names(stream):
    got = []
    ctx.sni_callback = lambda s, n, _: got.append(n and n.lower())
    i, o = ssl.MemoryBIO(), ssl.MemoryBIO()
    s = ctx.wrap_bio(i, o, server_side=True); i.write(stream)
    try: s.do_handshake()
    except ssl.SSLError: pass
    return {n for n in got if n}

def one_rule(segs, newest):
    """The stream if the newest, or the oldest, bytes win everywhere."""
    have, n = {}, 0
    for at, data in segs:
        for i, b in enumerate(data):
            if at + i >= n and (newest or at + i not in have): have[at + i] = b
        while n in have: n += 1
    return bytes(have[i] for i in range(n))

def replay(files):
    global ctx
    d = tempfile.mkdtemp()
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", d + "/k", "-out", d + "/c",
                    "-days", "3", "-subj", "/CN=x"], check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(d + "/c", d + "/k")
    print(f"kernel {os.uname().release}, {ssl.OPENSSL_VERSION}")
    cols = ("cases", "neither rule alone", "stream not in rig", "denied by OpenSSL", "missed by rig")
    for path in files:
        rows, missed = collections.OrderedDict(), []
        for line in (gzip.open if path.endswith(".gz") else open)(path, "rt"):
            x = json.loads(line)
            segs = [(a, bytes.fromhex(h)) for a, h in x["arrived"]]
            got = linux(segs, end(segs)); read = names(got) - set(x["allowed"])
            r = rows.setdefault(x["family"], collections.Counter())
            r["cases"] += 1; r["neither rule alone"] += got not in (one_rule(segs, True), one_rule(segs, False))
            # the rig lists no empty streams
            r["stream not in rig"] += bool(got) and got.hex() not in x["streams"]
            r["denied by OpenSSL"] += bool(read)
            if read - set(x["read"]): r["missed by rig"] += 1; missed.append((x["family"], x["client"], x["label"], sorted(read), x["verdict"]))
        print(f"\n{path}\n{'family':18}" + "".join(f"{c:>20}" for c in cols))
        for f, r in rows.items(): print(f"{f:18}" + "".join(f"{r[c]:>20}" for c in cols))
        for m in missed[:20]: print("  missed:", *m)

def resend():
    """A filter that refuses an incomplete first segment stands before a server that takes the second one."""
    size, first = 327, 100
    for sack in (True, False):
        c = socket.socket(); c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1); c.setblocking(False)
        c.connect_ex(("10.9.0.2", 443))
        while not ((r := receive(2)) and r[4] & SYN): pass
        me, isn = r[0], r[2]
        send(443, me, 5000, isn + 1, SYN | ACK, opt=MSS + (b"\1\1\4\2" if sack else b""))
        time.sleep(0.1); c.send(b"a" * first); c.send(b"b" * (size - first)); start = time.time(); log = []
        while time.time() - start < 14:
            r = receive(0.2)
            if not r or r[0] != me or not r[5]: continue
            at, n = r[2] - isn - 1, len(r[5]); log.append((round(time.time() - start, 1), at, n))
            if at == 0 and n < size: continue
            if at == 0: break
            opt = b"\1\1\5\x0a" + struct.pack("!II", isn + 1 + at, isn + 1 + at + n) if sack else b""
            send(443, me, 5001, isn + 1, ACK, opt=opt)
        print(f"kernel {os.uname().release}, {size} B written as {first} + {size - first}, server {'with' if sack else 'without'} SACK; (s, offset, bytes): {log}")
        c.close()

mode, args = sys.argv[1], sys.argv[2:]
if mode == "record": record(args[0], int(args[1]))
elif mode == "replay": replay(args)
else: resend()
