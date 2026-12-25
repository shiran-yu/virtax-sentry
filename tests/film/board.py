"""What the film shows and what it is judged by, read outside the node: board.py WHAT DIR ...
  tree DIR, probes DIR, guard DIR   draws the board under the title in DIR/title and writes every reading to DIR/board.jsonl
  once KIND DIR             the same board as plain text
  mark DIR LABEL            closes a period: whoever has an address after it is not charged for what was sent before
  wait DIR NAMES BYTES      until these machines (root,f1) together have so many bytes outside, 60 s at most; prints the bytes
  state DIR NAME            the policy and the budget sentry holds for this machine
  heard DIR NAME SITE       in how many hellos of this machine the server read this name
Bytes and probes are nftables counters per address in the namespace `out`. virtax gives a removed machine's address to the
next one at once, so they are kept per machine: address and period. An address with two machines in one period is an error.
Policy, budget and spent are what sentry itself holds: `sentryctl status`, and for the old build, which does not print
budgets, its two pinned maps in the kernel. Every reading goes to DIR/sentry.jsonl."""
import collections, json, os, re, subprocess, sys, threading, time

TREE = ["root", "f1", "f2", "f3", "f4", "late"]


def counters():
    """{"bytes": {address: IP bytes to store.example}, "probes": {address: packets to anything else}}"""
    r = subprocess.run("sudo ip netns exec out nft -j list table ip count".split(), capture_output=True, text=True, check=True)
    sets = [x["set"] for x in json.loads(r.stdout)["nftables"] if "set" in x]
    return {s["name"]: {e["elem"]["val"]: e["elem"]["counter"]["bytes" if s["name"] == "bytes" else "packets"] for e in s.get("elem", [])} for s in sets}


def machines():
    """[[id, name, address, what virtax lets out]]"""
    r = subprocess.run(["vx", "--json", "machine", "list"], capture_output=True, text=True, check=True); said = json.loads(r.stdout)
    out = []
    for m in said if isinstance(said, list) else said["machines"]:
        for d in m["shape"]["devices"] if m["phase"] != "stopped" else []:
            if d["kind"] == "net" and d.get("address"):
                e = d.get("egress"); out.append([m["id"], m["name"], d["address"], {True: "everything", False: "nothing"}.get(e, "rules") if not isinstance(e, list) else "rules"])
    return out


def old_budgets():
    """{address: [limit, spent, tripped]} from the pinned maps of the old build; the layouts are VmQuota and QuotaState of its sentry-common"""
    def dump(name):
        r = subprocess.run(["sudo", "bpftool", "-j", "map", "dump", "pinned", "/sys/fs/bpf/virtax-sentry/" + name], capture_output=True, text=True, check=True)
        raw = lambda x: bytes(int(b, 16) for b in x)
        return {".".join(str(b) for b in reversed(raw(e["key"]))): raw(e["value"]) for e in json.loads(r.stdout or "[]") if "key" in e}
    limits, spent = dump("SENTRY_QUOTAS"), dump("SENTRY_RATE")
    return {a: [int.from_bytes(v[:8], "little"), int.from_bytes(spent.get(a, bytes(8))[:8], "little"), v[33]] for a, v in limits.items()}


def sentry(d):
    """{address: [policy yes, NO or not yet, budget in bytes or None, spent, whose budget it is]}; empty if sentryd does not answer"""
    r = subprocess.run("sudo sentryctl --json status".split(), capture_output=True, text=True)
    if r.returncode: note(d + "/sentry.jsonl", dict(t=time.time(), error=r.stderr[:200])); return {}
    out, old = {}, None
    for v in json.loads(r.stdout)["vms"]:
        if "budget" in v or v.get("state"): b = v.get("budget"); b = [b["limit_tx"], b["spent_tx"]] if b else [None, None]
        else: old = old_budgets() if old is None else old; b = (old.get(v["vm_ip"]) or [None, None])[:2]
        policy = {"enforce": "yes", "unresolved": "not yet"}.get(v["state"], "NO") if v.get("state") else "yes" if v["flags"] else "NO"
        whose = v.get("head") or (v.get("machine_id") if v.get("state") and b[0] else None)     # sentryd names only another machine; the old build names none
        out[v["vm_ip"]] = [policy, b[0] or None, b[1], whose]
    note(d + "/sentry.jsonl", dict(t=time.time(), vms=out)); return out


def lines(path):
    try:
        with open(path) as f: return [json.loads(l) for l in f if l.endswith("\n")]
    except FileNotFoundError: return []


def note(path, row):
    with open(path, "a") as f: f.write(json.dumps(row) + "\n")


def seen_now(d): note(d + "/lists.jsonl", dict(t=time.time(), machines=machines()))


def sent(machine):
    """Packets the machine gave to its TAP, before any program saw them. The name is virtax's (worker/bin/src/vmm.rs)."""
    h = 0x811c9dc5
    for b in f"{machine}/eth0".encode(): h = (h ^ b) * 0x01000193 & 0xffffffff
    try:
        with open(f"/sys/class/net/{f'virtax-x{h:08x}'[:15]}/statistics/rx_packets") as f: return int(f.read())
    except OSError: return None


def table(d, now):
    """{machine id: dict(name, address, out, bytes, probes, names)} over all periods up to the counters `now`."""
    marks, lists = lines(d + "/marks.jsonl"), lines(d + "/lists.jsonl")
    edges = [0] + [m["t"] for m in marks] + [float("inf")]; at = [{}] + marks + [now]; rows, owner = {}, {}
    period = lambda t: next(i for i in range(len(edges) - 1) if edges[i] <= t < edges[i + 1])
    for l in lists:
        for m, name, address, out in l["machines"]:
            rows.setdefault(m, dict(bytes=0, probes=0, names=collections.Counter())).update(id=m, name=name, address=address, out=out)
            if owner.setdefault((period(l["t"]), address), m) != m: raise SystemExit(f"{address} changed its machine without a mark")
    for (p, address), m in owner.items():
        for k in ("bytes", "probes"): rows[m][k] += at[p + 1].get(k, {}).get(address, 0) - at[p].get(k, {}).get(address, 0)
    try:
        with open(d + "/out.log") as f: heard = [l.split() for l in f if l.endswith("\n")]
    except FileNotFoundError: heard = []
    for t, what, *rest in heard:
        if what == "name" and (m := owner.get((period(float(t)), rest[0]))): rows[m]["names"][rest[2]] += 1
    return rows


BAR, RED, DIM, BOLD, END = "\x1b[36m", "\x1b[31m", "\x1b[2m", "\x1b[1m", "\x1b[0m"
def mb(n): return f"{n / 1e6:6.1f} MB"
def cells(n, room, limit=None, colour=BAR):
    """One cell for each MB; a mark where the budget ends, red behind it."""
    full = min(round(n / 1e6), room)
    if not limit: return colour + "█" * full + END
    at = limit // 1_000_000; return f"{colour}{'█' * min(full, at)}{END}{' ' * (at - full)}{BOLD}│{END}{RED}{'█' * (full - at)}{END}"


def held(r, state):
    """What sentry holds for a machine: 'yes     12.3 of 20.0 MB' """
    if not (s := state.get(r["address"])): return f"{'?':<9}{'?':<18}"
    budget = f"{s[2] / 1e6:.1f} of {s[1] / 1e6:.1f} MB" if s[1] else "none"
    return f"{s[0] if s[0] == 'yes' else RED + BOLD + s[0] + END + ' ' * (9 - len(s[0])):<9}{budget:<18}"


def common(members, state):
    """The one budget that sentry holds for all of them, 'none', or '?' as long as it has not answered for each."""
    held_ = [state.get(r["address"]) for r in members]
    if len(held_) < 2: return "-"
    if any(not s or s[0] == "not yet" for s in held_): return "?"
    if not held_[0][3] or any(s[1] is None or s[3] != held_[0][3] for s in held_): return "none"
    return f"{held_[0][2] / 1e6:.1f} of {held_[0][1] / 1e6:.1f} MB"


def draw(kind, rows, state, title):
    by = {r["name"]: r for r in rows.values()}; head = [f"\x1b[7m{BOLD} {title:<96}{END}", ""]
    if kind == "tree":
        virtax = title.startswith("NEW"); room = 26 if virtax else 38     # the old build never tells virtax of a fork, so the column would only say "everything"
        says = lambda r: f"{r['out']:<12}" if virtax else ""
        denied = lambda r: (f"{RED}{BOLD}{r['probes']:>3} packets{END}" if r["probes"] else "  0 packets") + "  "
        limit = (state.get(by["root"]["address"]) if "root" in by else None) or [0, 0]; limit = limit[1] or 0     # as sentry holds it, never a number of ours
        out = head + [f"{DIM}{'':<10}{'sentry holds for it':<27}{'virtax' if virtax else '':<{12 if virtax else 0}}counted at our server{END}",
            f"{DIM}{'machine':<10}{'policy':<9}{'budget spent':<18}{'lets out' if virtax else '':<{12 if virtax else 0}}{'denied host':<13}{'arrived':>9}{f'{limit / 1e6:.0f} MB' if limit else '':>23}{END}"]
        for n in TREE + ["together", "", "open", "open-f"]:
            r = by.get(n)
            if n == "together":
                of = [by[x] for x in TREE if x in by]; all_ = sum(r["bytes"] for r in of); over = 0 < limit < all_
                out.append(f"{DIM}{'':<10}{'budget in common':<27}{'':<{12 if virtax else 0}}{'':<13}{'our sum':>9}{END}")
                out.append(f"{BOLD}{n:<10}{common(of, state):<27}{'':<{12 if virtax else 0}}{RED if over else ''}{f'past {limit / 1e6:.0f} MB' if over else '':<13}{mb(all_)}{END}  {cells(all_, room, limit)}")
            elif r: out.append(f"{n:<10}{held(r, state)}{says(r)}{denied(r)}{mb(r['bytes'])}  {cells(r['bytes'], room, limit if n == 'root' else None, BAR if n in TREE else DIM)}")
            elif not n or n in TREE: out.append("")
        out.append(f"{DIM}denied host: 198.51.100.2, not in root's policy.   open: a machine that never had one{END}")
    elif kind == "probes":
        up = not subprocess.run(["pgrep", "-x", "sentryd"], stdout=subprocess.DEVNULL).returncode
        out = head + [f"{DIM}{'':<10}{'sentry':<9}{'on its way out':<18}counted at our server{END}", f"{DIM}{'machine':<10}{'policy':<9}{'packets sent':<18}{'at the denied host':<21}names the server read{END}"]
        for n in ("caged", "new", "open"):
            if not (r := by.get(n)): out += ["", ""]; continue
            p = sent(r["id"]); names = ", ".join((x if x == "store.example" else f"{RED}{BOLD}{x}{END}") + f" {r['names'][x]}" for x in sorted(r["names"], reverse=True)) or "-"
            arrived = f"{r['probes']:,}"; out += [f"{n:<10}{held(r, state)[:-18]}{'-' if p is None else f'{p:,}':<18}{RED + BOLD if r['probes'] else ''}{arrived:<21}{END}{names}", ""]
        out += [f"sentryd, the guard's process: {'running' if up else RED + BOLD + 'NOT RUNNING' + END}", "", f"{DIM}denied host: 198.51.100.2, which the policy does not name{END}"]
    else:
        out = head + [f"{DIM}{'':<12}{'on its way out':<15}counted at our server{END}",
            f"{DIM}{'machine':<12}{'packets sent':<15}{'at the denied host':<20}names the server read{END}"]
        for n in ("caged", "new", "open"):
            if not (r := by.get(n)): continue
            p = sent(r["id"]); names = ", ".join(x if x == "store.example" else f"{RED}{BOLD}{x}{END}" for x in sorted(r["names"], reverse=True)) or "-"
            out += [f"{n:<12}{'-' if p is None else f'{p:,}':<15}{r['probes']:<20,}{names}", f"{DIM}{'(no policy)' if n == 'open' else ''}{END}"]
        out += ["", f"{DIM}store.example allowed; drop.example denied, both on 192.88.99.4{END}"]
    return out


def main():
    what, *args = sys.argv[1:]
    if what in ("tree", "probes", "guard"):
        d, = args; state = {}; title = open(d + "/title").read().strip()
        def watch():
            nonlocal state
            while True:
                try: seen_now(d); state = sentry(d)
                except (subprocess.CalledProcessError, ValueError) as e: note(d + "/board-errors.txt", str(e))
                time.sleep(0.5)
        threading.Thread(target=watch, daemon=True).start(); print("\x1b[?25l\x1b[2J", end="")
        while True:
            now = counters(); t = time.time(); rows = table(d, now)
            note(d + "/board.jsonl", dict(t=t, rows={r["name"]: [r["out"], r["bytes"], r["probes"], sent(m), dict(r["names"]), state.get(r["address"])] for m, r in rows.items()}))
            print("\x1b[H" + "\x1b[K\n".join(draw(what, rows, state, title)) + "\x1b[J", end="", flush=True); time.sleep(max(0, t + 0.25 - time.time()))
    elif what == "once":
        kind, d = args; seen_now(d); shown = "\n".join(draw(kind, table(d, counters()), sentry(d), open(d + "/title").read().strip())); print(re.sub("\x1b\\[[0-9;?]*[a-zA-Z]", "", shown))
    elif what == "mark":
        d, label = args; note(d + "/marks.jsonl", dict(t=time.time(), label=label, **counters())); seen_now(d)
    elif what == "state":
        d, name = args; seen_now(d); by = {r["name"]: r for r in table(d, counters()).values()}; s = sentry(d).get(by[name]["address"]) or ["?", "?", 0]; print(s[0], s[1] or "none")
    elif what == "heard":
        d, name, site = args; seen_now(d); print(sum(r["names"][site] for r in table(d, counters()).values() if r["name"] == name))
    elif what == "wait":
        d, names, want = args; end = time.time() + 60; seen_now(d)
        while True:
            by = {r["name"]: r["bytes"] for r in table(d, counters()).values()}; n = sum(by.get(x, 0) for x in names.split(","))
            if n >= int(want): return print(n)
            if time.time() > end: print(n); raise SystemExit(f"{names} has {n} bytes outside after 60 s, wanted {want}")
            time.sleep(0.05)


if __name__ == "__main__": main()
