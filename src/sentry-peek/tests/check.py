#!/usr/bin/env python3
"""Holds sentry-peek against what the guest said. usage: check.py MACHINE TRUTH [--churn] [--pids] [CROWD]

TRUTH has the lines of guest.py: `case ...` and, for the task list, `ps ...` taken before and after ours.
The truth's `wire udp FROM TO` lines are what was seen outside; without one, a trick with a datagram proves nothing.
CROWD has the line `took PID PORT,PORT...` of guest.py crowd: who has bound a UDP port since.
--pids: only who is named counts, not how: for an older reader, as the control.
PEEK_LEVEL: how many pid namespaces below the first the guest's own numbers were taken in (virtax's command: 1).
Exits 1 if anything was answered wrongly, or nothing rightly, or more than one in twenty of any one case `unknown`:
most tricks are made once, so for them one `unknown` is too many. With --churn alone the guest does not hold still, and
`unknown` is the honest answer then: too many is more than one in ten of all lookups, or more than half of a case with five or more.
`port taken`: the asked-for UDP socket is gone and an unconnected one has its port; right only if the guest says so too.
"""
import collections, os, re, statistics, subprocess, sys

machine, truth = sys.argv[1], open(sys.argv[2]).read().splitlines()
PEEK = os.environ.get("PEEK", "sudo sentry-peek").split()
churn, only_pids = "--churn" in sys.argv, "--pids" in sys.argv
crowd = [a for a in sys.argv[3:] if not a.startswith("--")]
level = int(os.environ.get("PEEK_LEVEL", 0))


def there(pids):  # a process the guest's namespace does not have is no number there
    pids = pids.split("/")
    return pids[level] if len(pids) > level else None


def peek(*args):
    done = subprocess.run([*PEEK, *args], capture_output=True, text=True)
    if done.returncode not in (0, 2):     # 2: unknown
        sys.exit(f"sentry-peek failed with {done.returncode}: {done.stderr}")
    return done.stdout


# What the answer has to be where `held` by those named, all of them in the first namespace, is not enough.
CLOSED = r"unheld state=\d+ open=false|absent"
SHAPE = {
    "closed": CLOSED, "liar-namespace-alone": CLOSED, "absent": "absent", "udp-closed": "absent",
    "hidden": "unheld state=1 open=true",
    "udp-reuseport": r"held .* sockets=2 unheld=0 .*", "udp-with-v6only": r"held .* sockets=1 .*", "udp-beside-v6only": r"held .* sockets=1 .*",
    "liar-same-interface": r"held state=2 .* sockets=2 unheld=0 .*", "tcp-rebound": "held state=2 .*",
    "leader-exited": r"held .* exe=/\S+", "exe-by-mount": r"held .* uid=1000 .* namespace=own .* exe=/guest.py",
    "renamed": r"held .* name=a\\x20exe=/bin/ls exe=\S+",
}
count, times, wrong = collections.Counter(), [], []
taker = {}
for line in truth:
    if line.startswith("case ") and line.split()[2] == "udp" and line.split()[5] != "-":
        taker[line.split()[3].split(":")[1]] = line.split()[5]
if crowd:
    _, pid, ports = open(crowd[0]).read().split()
    taker.update(dict.fromkeys(ports.split(","), pid))
for line in truth:
    if not line.startswith("case "):
        continue
    _, case, protocol, local, peer, pids = line.split()
    said = peek("who", machine, protocol, local, peer)
    answer = re.search(r"took_us=(\d+) (\w+)(.*)", said, re.S)
    if not answer:
        if not said.startswith("unknown "): sys.exit(f"sentry-peek said for {line}: {said!r}")
        count[case, "unknown"] += 1
        print("unknown", line, said.strip()); continue
    times.append(int(answer[1]))
    got = sorted(str(there(pids)) for pids in re.findall(r"^  pid=(\S+)", said, re.M))
    want = sorted(pids.split(",")) if pids != "-" else []
    said = answer[0].split(" ", 1)[1].strip()
    match = "port" if protocol == "udp" else "connection"
    syn = "2" if case == "syn-sent" or case.startswith("drop-") else r"\d+"
    shape = SHAPE.get(case, rf"held state={syn} .* unheld=0 .*")
    fits = only_pids or (re.fullmatch(shape, said, re.S) and (answer[2] != "held" or f" match={match} " in said)
                         and ("namespace=own" in said) == (case == "exe-by-mount"))
    if answer[2] == "unknown":
        count[case, "unknown"] += 1
        print("unknown", line, answer[3].strip())
    elif not want and protocol == "udp" and answer[2] == "held" and got == [taker.get(local.split(":")[1])]:
        count[case, "port taken"] += 1
        print("port taken", line, "\n    " + said)
    elif fits and got == want:
        count[case, "right"] += 1
        if count[case, "right"] == 1:
            print("right  ", line, "\n    " + said)
    else:
        count[case, "WRONG"] += 1
        wrong.append(line)
        print("WRONG  ", line, "\n    " + said)
for (case, what), n in sorted(count.items()):
    print(f"{case:24} {what:10} {n}")
if times:
    print(f"one lookup, us: median {statistics.median(times):.0f}, max {max(times)}, n {len(times)}")

# A process in both of the guest's own lists was there throughout, so it must be in ours, and alike.
if "LIAR FAILED" in truth:
    sys.exit("a liar did not get its socket: the case proves nothing")
unseen = [line for line in truth if line.startswith("case ") and line.split()[4].endswith(":5300") and f"wire udp {' '.join(line.split()[3:5])}" not in truth]
if unseen:
    sys.exit(f"never seen on the wire: {unseen}")
lists = "\n".join(truth).split("ps-again\n")
if len(lists) == 2 and not churn:
    listed = open(sys.argv[2] + ".tasks").read()
    every = list(re.finditer(r"^pid=(\S+) ppid=(\d+) uid=\d+ kernel=(\w+) started_ns=(\d+) namespace=\w+ name=(\S*) exe=(\S*)$", listed, re.M))
    ours = {there(m[1]): m for m in every if there(m[1])}
    first = {m[1].split("/")[0]: there(m[1]) or "0" for m in every} | {"0": "0"}
    parse = lambda t: {l.split()[1]: l.split(maxsplit=5)[2:] for l in t.splitlines() if l.startswith("ps ")}
    before, after = map(parse, lists)
    steady = {p for p in before if before[p] == after.get(p)}
    off = [p for p in steady if p not in ours or [first[ours[p][2]], int(ours[p][4]) // 10**7] != [before[p][0], int(before[p][1])]
           # /proc adds a kernel worker's task to its name.
           or not (before[p][3].startswith(ours[p][5]) if ours[p][3] == "true" else before[p][3] == ours[p][5].encode().decode("unicode_escape"))]
    # The guest's /proc names a path from its own root; ours is from the first mount.
    exes = [p for p in steady - set(off) if before[p][2] != "-" and not ours[p][6].endswith(before[p][2])]
    extra = [ours[p][0] for p in ours if p not in before and p not in after]
    print(f"tasks: guest lists {len(before)} then {len(after)}, steady {len(steady)}, ours {len(ours)} there and {len(every) - len(ours)} above, "
          f"steady but missing or different {len(off)}, other exe {len(exes)}, only in ours {len(extra)}")
    for p in off + exes:
        print("  differs:", before[p], "ours:", ours[p][0] if p in ours else None)
    for e in extra:
        print("  only ours:", e)
    wrong += off + exes
answered, unknown, taken = (sum(n for (_, w), n in count.items() if w == what) for what in ("right", "unknown", "port taken"))
print("wrong answers:", len(wrong), " right:", answered, " unknown:", unknown, " port taken:", taken)
often = [case for (case, what), n in count.items() if what == "unknown" and n * 20 > sum(m for (c, _), m in count.items() if c == case)]
if churn and not crowd:
    each = {case: sum(m for (c, _), m in count.items() if c == case) for case, _ in count}
    often = [case for case, m in each.items() if m >= 5 and count[case, "unknown"] * 2 > m] + ["in all"] * (unknown * 10 > sum(each.values()))
if often:
    print("too often unknown:", *often)
# A run in which nothing was answered is no proof either.
sys.exit(bool(wrong) or not count and len(lists) != 2 or bool(count) and not answered or bool(often))
