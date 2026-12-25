"""On the node: sample.py FILE ARM ROUND WHAT MACHINE COMMAND... Runs the command in the machine, keeps its last line and the CPU time the node spent."""
import glob, json, os, subprocess, sys
HZ = os.sysconf("SC_CLK_TCK"); path, arm, round_, what, machine, *command = sys.argv[1:]
FIELDS = "user nice system idle iowait irq softirq steal".split()   # guest time is part of user
def node(): return dict(zip(FIELDS, (int(v) / HZ for v in open("/proc/stat").readline().split()[1:9])))
def services():
    t = {}
    for stat in glob.glob("/proc/[0-9]*/stat"):
        try: name, rest = open(stat).read().split("(", 1)[1].rsplit(")", 1)
        except OSError: continue
        if name in ("sentryd", "sentry-gw", "bench-splice"):
            f = rest.split(); t[name] = t.get(name, 0) + (int(f[11]) + int(f[12])) / HZ
    return t
a, sa = node(), services()
r = subprocess.run(["vx", "machine", "exec", "--no-terminal", machine, "--", *command], capture_output=True, text=True, timeout=60)
b, sb = node(), services()
try: out = json.loads(r.stdout.strip().splitlines()[-1])
except (IndexError, ValueError): out = None if what == "idle" else dict(error=(r.stdout + r.stderr)[-400:])
cpu = {k: round(b[k] - a[k], 2) for k in FIELDS}
line = dict(arm=arm, round=int(round_), what=what, busy_s=round(sum(v for k, v in cpu.items() if k not in ("idle", "iowait", "steal")), 2),
            cpu=cpu, services={k: round(v - sa.get(k, 0), 2) for k, v in sb.items()}, out=out)
open(path, "a").write(json.dumps(line) + "\n")
short = {k: v for k, v in (out or {}).items() if not isinstance(v, list)}
print(f"{arm:7} {round_} {what:9} busy={line['busy_s']:.2f}s steal={cpu['steal']:.2f}s {json.dumps(short)}", flush=True)
