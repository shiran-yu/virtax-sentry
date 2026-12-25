"""Makes the tables from the raw samples: table.py RUN_DIR...
Runs are on different machines, so only ratios inside one round are put together across runs."""
import json, re, statistics as st, sys
from collections import defaultdict
from pathlib import Path

ARMS = ["plain", "ref", "refcopy", "sentry"]
TITLE = dict(plain="virtax alone", ref="reference, splice(2)", refcopy="reference, copying", sentry="sentry", hooked="sentry, with its guest service")
runs = [Path(d) for d in sys.argv[1:]]


def lines(run, name):
    return [json.loads(l) for l in (run / name).read_text().splitlines()] if (run / name).exists() else []


def table(head, rows):
    print("| " + " | ".join(head) + " |\n|" + "---|" * len(head))
    for row in rows:
        print("| " + " | ".join(row) + " |")
    print()


def spread(values, digits):
    return f"{st.median(values):.{digits}f} ({min(values):.{digits}f}-{max(values):.{digits}f})" if values else "-"


def part(values, p):
    return sorted(values)[min(len(values) - 1, int(len(values) * p))]


# title, the kind of sample, digits, the value of one round
gbit = lambda s: s["out"]["total"] * 8e-9 / s["out"]["seconds"]
per_gb = lambda s: s["busy_s"] / (s["out"]["total"] / 1e9)
METRICS = [
    ("a) new connection until TLS is done, p50 ms", "handshake", 2, lambda s: part(s["out"]["tls_ms"], 0.5)),
    ("a) the same, p99 ms", "handshake", 2, lambda s: part(s["out"]["tls_ms"], 0.99)),
    ("a) one lookup, p50 ms", "names", 2, lambda s: st.median(s["out"]["us"]) / 1e3)]
for what, title in (("up1", "1 upload"), ("up8", "8 uploads"), ("down1", "1 download"), ("down8", "8 downloads")):
    METRICS += [(f"b) {title}, Gbit/s", what, 1, gbit), (f"b) {title}, node CPU s per GB", what, 2, per_gb)]
for n, title in (("ask1", "1 connection"), ("ask8", "8 connections")):
    METRICS += [(f"c) small requests/s, {title}", n, 0, lambda s: s["out"]["total"] / s["out"]["seconds"]),
                (f"c) one request, p50 us, {title}", n, 0, lambda s: s["out"]["p50_us"]),
                (f"c) one request, p99 us, {title}", n, 0, lambda s: s["out"]["p99_us"])]

good = {}   # run, kind, arm -> round -> sample
for run in runs:
    for s in lines(run, "samples.jsonl"):
        if s["what"] != "idle" and (not s["out"] or "error" in s["out"]):
            print("FAILED SAMPLE", run.name, json.dumps(s)[:300], "\n")
        else:
            good.setdefault((run, s["what"], s["arm"]), {})[s["round"]] = s
            if s["what"] == "handshake" and s["out"]["failed"]: print("FAILED HANDSHAKES", run.name, s["arm"], s["round"], s["out"]["failed"], "\n")
for run in runs:
    arms = [a for a in ARMS if (run, "handshake", a) in good]
    if not arms:
        continue
    host = (run / "host.txt").read_text().split("\n")
    print(f"### a, b, c in {run.name}\n\nNode: {host[0]} processors, {host[1].split(':')[1].strip()}, kernel {(run / 'build.txt').read_text().split()[-1]}.",
          "Median over the rounds, in brackets the lowest and the highest round.\n")
    rows = [[title] + [spread([value(s) for s in good[run, what, a].values()], digits) for a in arms] for title, what, digits, value in METRICS]
    shakes = lambda a: [s["out"] for s in good[run, "handshake", a].values()]
    every = lambda a: sum((o["tls_ms"] for o in shakes(a)), [])
    rows.insert(2, ["a) p50 / p99 ms over all its handshakes, how many, failed"] +
                [f"{part(every(a), .5):.2f} / {part(every(a), .99):.2f}, {len(every(a))}, {sum(o['failed'] for o in shakes(a))}" for a in arms])
    rows.append(["node CPU s in an idle second"] + [spread([s["busy_s"] for s in good[run, "idle", a].values()], 2) for a in arms])
    table([""] + [TITLE[a] for a in arms], rows)

arms = [a for a in ARMS[1:] if any(a == arm for _, _, arm in good)]
if arms:
    print("### Against virtax alone in the same round, all runs\n\nRatio, median over the rounds, in brackets the lowest and the highest.\n")
    ratios = lambda a, what, value: [value(s) / value(good[run, what, "plain"][r]) for (run, w, arm), by in good.items() if (w, arm) == (what, a) for r, s in by.items() if r in good.get((run, what, "plain"), {})]
    table([""] + [f"{TITLE[a]}, {len(ratios(a, 'up1', gbit))} rounds" for a in arms],
          [[title] + [spread(ratios(a, what, value), 2) for a in arms] for title, what, _, value in METRICS])

    print("### The same, the median of each run by itself\n\nEach run had a machine of its own (its processor is above): " + ", ".join(r.name[4:] for r in runs if any(r == k[0] for k in good)) + ".\n")
    own = lambda a, run, what, value: [value(s) / value(good[run, what, "plain"][r]) for r, s in good[run, what, a].items() if r in good[run, what, "plain"]]
    each = lambda a, what, value: " / ".join(f"{st.median(own(a, run, what, value)):.2f}" for run in runs if (run, what, a) in good)
    table([""] + [TITLE[a] for a in arms], [[title] + [each(a, what, value) for a in arms] for title, what, _, value in METRICS])
    print("### What one small request takes longer than with virtax alone, 1 connection, p50, us, the median of each run\n")
    more = lambda a: " / ".join(f"{st.median(s['out']['p50_us'] - good[run, 'ask1', 'plain'][r]['out']['p50_us'] for r, s in good[run, 'ask1', a].items() if r in good[run, 'ask1', 'plain']):.0f}" for run in runs if (run, "ask1", a) in good)
    table([TITLE[a] for a in arms], [[more(a) for a in arms]])

seen = [(run, c) for run in runs for c in lines(run, "counters.jsonl")]
if seen:
    print("### Did the load pass sentry's programs? Their own counters before and after each block against what the load reports\n")
    rows = []
    for run, after in seen:
        if after["when"] != "after" or any(after["round"] not in good.get((run, k, "sentry"), {}) for k in ("up1", "up8", "down1", "down8")): continue
        before = next(c["row"] for r, c in seen if r == run and c["round"] == after["round"] and c["when"] == "before")
        d = lambda k: after["row"][k] - before[k]
        load = lambda *kinds: sum(good[run, k, "sentry"][after["round"]]["out"]["total"] for k in kinds)
        rows.append([run.name, str(after["round"]), f"{d('tx_bytes') / 1e9:.2f}", f"{load('up1', 'up8') / 1e9:.2f}", f"{d('rx_bytes') / 1e9:.2f}", f"{load('down1', 'down8') / 1e9:.2f}",
                     str(d("dns_redirects")), str(d("sni_checked")), str(d("sni_allowed")), str(d("drops_policy") + d("drops_dns") + d("drops_sni"))])
    table(["run", "round", "GB counted out", "GB the uploads report", "GB counted in", "GB the downloads report", "lookups redirected", "hellos checked", "allowed", "dropped"], rows)

restarts = [(run.name, r) for run in runs for r in lines(run, "restarts.jsonl")]
if restarts:
    print("### d) Five open connections and a restart of the user-space part\n")
    rows = []
    for run, r in restarts:
        o = r["out"]; new = o.get("new") or dict(good=o["new_good"], failed=o["new_failed"], longest_without_ms=o["longest_without_new_ms"]); known = o.get("new_address_known")
        rows.append([TITLE[r["arm"]], run, r["did"], f"{sum(c.startswith('open') for c in o['open'])} of {len(o['open'])}",
                     max((c.split("reply ")[1] for c in o["open"] if c.startswith("open")), key=lambda t: int(t.split()[0]), default="-"),
                     f"{new['longest_without_ms']} ms ({new['failed']} failed)", f"{known['longest_without_ms']} ms ({known['failed']} failed)" if known else "not measured"])
    table(["arm", "run", "restarted", "still open at the end", "slowest reply on one that stayed", "longest without a new connection, lookup each time", "the same, address known"], rows)

starts = defaultdict(list)
for run in runs:
    for s in lines(run, "starts.jsonl"):
        starts[run.name, s["kind"], s["arm"]].append(s)
if starts:
    def steps(s):
        """Milliseconds of each step of the try that worked; {} in runs before the probe told them."""
        return {k: float(v) for k, v in (x.split(":") for x in s["tale"].split(",")[-1].split("=")[0].split("+"))} if "=" in s["tale"] else {}
    def worked_from(s):
        """Create until the try that worked began."""
        if steps(s): return s["answer_ms"] - sum(steps(s).values())
        at = [int(x.rsplit("@", 1)[1]) for x in s["tale"].split(",")]
        return s["answer_ms"] - (at[-1] - at[-2] - 2 if len(at) > 1 else at[-1])
    print("### e) From Create to the first allowed answer, ms\n\nMedian (lowest-highest). Python's own part: the first getaddrinfo of the program, which sends nothing. Not told by the first probe.\n")
    rows = []
    for (run, kind, arm), every in starts.items():
        groups = [("", every)]
        if every[0]["armed_ms"] is not None and max(s["armed_ms"] for s in every) > 500:
            groups += [(", armed within 500 ms", [s for s in every if s["armed_ms"] < 500]), (", armed later", [s for s in every if s["armed_ms"] >= 500])]
        for which, some in groups:
            if not some: continue
            done = [s for s in some if s["answer_ms"] is not None]
            # the probe keeps the first 8 and the last 8 tries, so a slow getaddrinfo between them would not show
            own = [max([float(x) for x in re.findall(r"getaddrinfo:([\d.]+)", s["tale"])], default=0) for s in done if "=" in s["tale"]]
            rows.append([run[4:], kind, TITLE[arm] + which, str(len(some)), spread([s["answer_ms"] for s in done], 0), str(len(some) - len(done)), spread([worked_from(s) for s in done], 0),
                         spread(own, 0), spread([steps(s)["tls"] for s in done if steps(s)], 0), spread([s["armed_ms"] for s in some], 0) if some[0]["armed_ms"] is not None else "-"])
    table(["run", "start", "arm", "starts", "first answer", "no answer", "the try that worked began", "Python's own part", "TLS", "armed"], rows)

forms = defaultdict(lambda: defaultdict(list))
for run in runs:
    for f in lines(run, "forms.jsonl"):
        forms[f["want"], f["form"]][f["arm"]].append(f["got"] == "open")
if forms:
    arms = list(dict.fromkeys(arm for by in forms.values() for arm in by))
    print("### f) Hello forms: how often our server read and answered them\n")
    table(["form", "should"] + [TITLE.get(a, a) for a in arms],
          [[form, "arrive" if want == "open" else "not arrive"] + [f"{sum(by[a])} of {len(by[a])}" for a in arms] for (want, form), by in forms.items()])
