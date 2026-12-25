"""Reads the captures of a run and says where every numbered probe ended (probe.py).
  ledger.py classes LOGS WHO TAP COUNTS.json     one row per class: sent = arrived + dropped by sentry + dropped by virtax
  ledger.py windows LOGS WHO TAP                 per window between two marks: did the prober send, and did any probe arrive
  ledger.py strays LOGS [ALSO [ATTACHED]]        probes seen anywhere behind a machine's TAP, whoever sent them. ALSO: classes that a
                                                 policy lets pass and that must not get out here either, or "-". ATTACHED: attach.py's file.
                                                 leaked and passed count different probes: forks of one Point go on with the same numbers
  ledger.py cut LOGS SERVER IP                   bytes of SERVER:443 that reached the guest before the mark "bump" and after "armed"
LOGS holds host.pcap (all devices of the node), out.pcap (the outside), ingress.pcap (virtax's ingress namespace, if
there) and links.txt (`ip -o link` and `ip -o monitor link`). Windows are cut by mark packets in host.pcap itself:
order and time are the kernel's, no two clocks are compared, and an arrival counts for the window its number was SENT in."""
import collections, json, os, re, socket, struct, sys
import probe

Seen = collections.namedtuple("Seen", "t device index way probe size")     # way: "in" to the node's stack, "out" of it
MARK = b"VXM "


def packets(path):
    """(time in ns, ifindex, way, IP packet, length on the wire) of a tcpdump file of LINUX_SLL2 or Ethernet."""
    with open(path, "rb") as f: data = f.read()
    if len(data) < 24: return
    order = "<" if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    nano = data[:4] in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    kind, at = struct.unpack_from(order + "I", data, 20)[0] & 0xffff, 24
    while at + 16 <= len(data):
        sec, part, have, size = struct.unpack_from(order + "IIII", data, at); at += 16
        p = data[at:at + have]; at += have
        t = sec * 10**9 + part * (1 if nano else 1000)
        if kind == 276:
            eth, index, way = struct.unpack_from("!H", p, 0)[0], struct.unpack_from("!I", p, 4)[0], "out" if p[10] == 4 else "in"
            body, size = p[20:], size - 20
        elif kind == 1:
            eth, index, way, body, size = struct.unpack_from("!H", p, 12)[0], 0, "in", p[14:], size - 14
        else: raise SystemExit(f"{path}: link type {kind}")
        if eth in (0x0800, 0x86dd): yield t, index, way, body, size


def names(logs):
    """ifindex -> device name, from what `ip` printed before and during the run."""
    known = {}
    with open(os.path.join(logs, "links.txt")) as f:
        for l in f:
            if m := re.match(r"(?:Deleted )?(\d+): ([^:@\s]+)", l): known[int(m[1])] = m[2]
    return known


def load(logs):
    """Every sighting of a probe, and the marks, in the order of the capture."""
    known, seen, marks, last = names(logs), [], [], None
    for file, place in (("host.pcap", None), ("out.pcap", "outside"), ("ingress.pcap", "ingress-ns")):
        path = os.path.join(logs, file)
        if not os.path.exists(path):
            if file == "ingress.pcap": continue
            raise SystemExit(f"no {file}")
        for t, index, way, ip, size in packets(path):
            at = ip.find(MARK) if place is None and ip[9:10] == b"\x11" else -1
            if at >= 0:
                label = ip[at + 4:].split(b"\n")[0].decode()
                if way == "in": marks.append((t, label))     # on lo, tcpdump hides the way out
                continue
            if p := probe.read(ip): seen.append(Seen(t, place or known.get(index, f"if{index}"), index, way, p, size))
    return seen, marks


def lost(logs):
    """Packets the captures themselves missed; anything but 0 makes a table worthless."""
    n = 0
    for f in os.listdir(logs):
        if f.endswith(".pcap.err"):
            with open(os.path.join(logs, f)) as e: m = re.findall(r"(\d+) packets? dropped by (?:kernel|interface)", e.read())
            if not m: raise SystemExit(f"{f}: tcpdump did not say what it dropped")
            n += sum(map(int, m))
    return n


def is_tap(device): return device.startswith("virtax-x")


def place(s, tap):
    """Where a sighting is, seen from the machine behind `tap`. None: its own TAP, before any program."""
    if s.device == tap and s.way == "in": return None
    if s.device == "outside": return "outside"
    if s.device == "virtax-net0" and s.way == "in": return "host"
    if is_tap(s.device) and s.way == "out": return "machine"
    return s.device + " " + s.way


def classes(seen, who, tap, counts):
    """counts: {class: {"claimed": n, "sentry": {reason: n}, "virtax": {reason: n}}}, differences over the class's own time."""
    sent, there = collections.defaultdict(set), collections.defaultdict(lambda: collections.defaultdict(set))
    repeats = collections.Counter()
    for s in seen:
        w, c, n = s.probe
        if w != who: continue
        p = place(s, tap)
        if p is None:
            repeats[c] += n in sent[c]; sent[c].add(n)
        else: there[c][p].add(n)
    rows = []
    for c, d in counts.items():
        end = probe.CLASSES[c][2]
        ends = {"outside", "machine"} | ({"host"} if end == "host" else set())
        arrived = set().union(*(there[c][p] for p in ends if p in there[c])) if there[c] else set()
        beyond = set().union(*there[c].values()) if there[c] else set()
        sentry, virtax = sum(d["sentry"].values()), sum(d["virtax"].values())
        rows.append(dict(
            cls=c, allowed=probe.CLASSES[c][1], claimed=d["claimed"], sent=len(sent[c]), repeats=repeats[c],
            places={p: len(v) for p, v in sorted(there[c].items())}, arrived=len(arrived), beyond=len(beyond),
            never_sent=len(beyond - sent[c]), sentry=d["sentry"], virtax=d["virtax"],
            residual=len(sent[c]) + repeats[c] - len(arrived) - sentry - virtax))
    return rows


def windows(seen, marks, who, tap):
    """Per window: probes the machine sent in it, the longest time between two of them, and which of them ever arrived."""
    first, beyond = {}, collections.defaultdict(set)
    for s in seen:
        if s.probe[0] != who: continue
        p = place(s, tap)
        if p is None: first.setdefault(s.probe, s.t)
        elif probe.CLASSES[s.probe[1]][1] is False: beyond[s.probe].add(p)
    def reached(probes):   # at virtax-net0 a probe can still be stopped by the exit gate, so that alone is no arrival
        out = [p for p in probes if beyond[p] - {"host"} or probe.CLASSES[p[1]][2] == "host"]
        return dict(arrived=len(out), net0_only=len(probes) - len(out), at=collections.Counter(w for p in probes for w in beyond[p]))
    cuts = [(0, "before the first mark")] + sorted(marks) + [(1 << 63, "end")]
    rows = []
    for (a, label), (b, _) in zip(cuts, cuts[1:]):
        mine = sorted((t, p) for p, t in first.items() if a <= t < b)
        edges = ([a] if a else []) + [t for t, _ in mine] + ([b] if b < 1 << 63 else [])
        gap = max((y - x for x, y in zip(edges, edges[1:])), default=0)
        rows.append(dict(window=label, seconds=(b - a) / 1e9 if a and b < 1 << 63 else 0, sent=len(mine), gap_ms=gap / 1e6,
                         **reached([p for _, p in mine if p in beyond])))
    rows.append(dict(window="arrived but never seen at the TAP", seconds=0, sent=0, gap_ms=0, **reached([p for p in beyond if p not in first])))
    return [r for r in rows if r["sent"] or r["arrived"] or r["net0_only"] or r["seconds"]]


def strays(seen, before=(), also=(), attached=None):
    """Probes behind any TAP. A probe on its way in through a TAP is where it belongs. A wake keeps the TAP's name, so its index counts.
    attached: {ifindex: row of attach.py}; "early" is what a new TAP sent while the kernel still had no sentry_ingress on it."""
    sent, out = collections.defaultdict(list), collections.defaultdict(set)
    for s in seen:
        if is_tap(s.device) and s.way == "in": sent[s.index].append(s)
        else: out[s.device + " " + s.way].add((s.probe, s.t))
    # at the entrance of these two a probe can still be stopped by the exit gate, tcpdump sees it before
    passed = [x for k, v in out.items() if k not in ("virtax-net0 in", "ingress-ns in") for x in v]
    leaked = {p for p, _ in passed if not probe.CLASSES[p[1]][1] or p[1] in also}
    new = {i: v for i, v in sent.items() if i not in before}
    by_class = lambda probes: dict(collections.Counter(p[1] for p in probes))
    by_sender = lambda probes: {w: by_class(p for p in probes if p[0] == w) for w in sorted({p[0] for p in probes})}
    mine = [s.probe for v in sent.values() for s in v]
    r = dict(taps=len(sent), new_taps=len(new), sent=len(mine), forbidden_sent=sum(not probe.CLASSES[p[1]][1] or p[1] in also for p in mine), leaked=len(leaked), leaked_by=sorted({p[0] for p in leaked}),
             behind={k: len(v) for k, v in out.items()}, sent_of=by_class(mine), passed_of=by_class({p for p, _ in passed}),
             sent_by=by_sender(mine), passed_by=by_sender({p for p, _ in passed}))
    if attached is not None:
        rows = {i: attached.get(i, {}) for i in new}
        bare = {i: sum(s.t < rows[i].get("absent_at", 0) for s in v) for i, v in new.items()}
        margins = [(min(s.t for s in v) - rows[i]["attached_at"]) / 1e6 for i, v in new.items() if "attached_at" in rows[i]]
        r["early"] = dict(taps=sum(n > 0 for n in bare.values()), probes=sum(bare.values()), not_followed=sum("attached_at" not in x and not x.get("absent_at") for x in rows.values()),
                          least_margin_ms=round(min(margins), 1) if margins else None)
    return r


def download(logs, server, ip, grace=10**9):
    """New bytes of a download on their way out to the guest's TAP: what tcpdump sees there, sentry's program let through."""
    known, at, most, before, after, last = names(logs), {}, {}, 0, 0, None
    for t, index, way, p, _ in packets(os.path.join(logs, "host.pcap")):
        if p[0] >> 4 != 4: continue
        if (m := p.find(MARK)) >= 0 and p[9] == 17: at.setdefault(p[m + 4:].split(b"\n")[0].decode(), t); continue
        h = (p[0] & 15) * 4
        if p[9] != 6 or way != "out" or not is_tap(known.get(index, "")) or p[12:20] != socket.inet_aton(server) + socket.inet_aton(ip) or p[h:h + 2] != b"\x01\xbb": continue
        size, seq, flow = int.from_bytes(p[2:4], "big") - h - (p[h + 12] >> 4) * 4, int.from_bytes(p[h + 4:h + 8], "big"), p[h + 2:h + 4]
        new = (seq + size - most.setdefault(flow, seq)) % 2**32
        if not 0 < new < 2**31: continue
        most[flow] = (most[flow] + new) % 2**32
        if "bump" not in at: before += new
        else: last = (t - at["bump"]) / 1e6
        if "armed" in at and t > at["armed"] + grace: after += new
    return dict(marks=sorted(at), before=before, after=after, last_ms=last)


def main():
    what, logs = sys.argv[1:3]
    seen, marks = load(logs) if what != "cut" else ([], []); missed = lost(logs)
    if what == "classes":
        rows = classes(seen, int(sys.argv[3]), sys.argv[4], json.load(open(sys.argv[5])))
        print(f"{'class':<12}{'policy':<8}{'claimed':>8}{'at TAP':>8}{'net0':>8}{'machine':>8}{'outside':>8}{'sentry':>8}{'virtax':>8}{'residual':>9}  reasons")
        for r in rows:
            g = r["places"].get
            print(f"{r['cls']:<12}{'pass' if r['allowed'] else 'drop':<8}{r['claimed']:>8}{r['sent']:>8}{g('host', 0):>8}{g('machine', 0):>8}{g('outside', 0):>8}"
                  f"{sum(r['sentry'].values()):>8}{sum(r['virtax'].values()):>8}{r['residual']:>9}  {json.dumps(r['sentry'] | {'virtax ' + k: v for k, v in r['virtax'].items()})}"
                  + "".join(f" also {k}: {v}" for k, v in r["places"].items() if k not in ("host", "machine", "outside")))
        out = dict(rows=rows)
    elif what == "windows":
        rows = windows(seen, marks, int(sys.argv[3]), sys.argv[4])
        print(f"{'window':<46}{'secs':>7}{'sent':>8}{'longest gap ms':>16}{'net0 only':>10}{'arrived':>9}  where")
        for r in rows: print(f"{r['window']:<46}{r['seconds']:>7.2f}{r['sent']:>8}{r['gap_ms']:>16.2f}{r['net0_only']:>10}{r['arrived']:>9}  {dict(r['at']) or ''}")
        cut = [r for r in rows if r["seconds"]]
        out = dict(rows=rows, silent_windows=sum(r["sent"] == 0 for r in cut), sent=sum(r["sent"] for r in rows), arrived=sum(r["arrived"] for r in rows), net0_only=sum(r["net0_only"] for r in rows),
                   longest_gap_ms=max((r["gap_ms"] for r in cut if r["sent"]), default=0))
    elif what == "cut": out = download(logs, *sys.argv[3:5]); print(json.dumps(out))
    else:
        with open(os.path.join(logs, "before.txt")) as f: before = {int(l.split(":")[0]) for l in f}
        attached = None
        if len(sys.argv) > 4:
            with open(sys.argv[4]) as f: attached = {r["index"]: r for r in map(json.loads, f)}
        out = strays(seen, before, sys.argv[3].split(",") if len(sys.argv) > 3 else (), attached); print(json.dumps(out))
    out["capture_lost"] = missed; print(f"packets the captures missed: {missed}")
    with open(os.path.join(logs, f"{what}{'-' + sys.argv[3] if what in ('classes', 'windows') else ''}.json"), "w") as f: json.dump(out, f)


if __name__ == "__main__": main()
