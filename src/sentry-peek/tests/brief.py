#!/usr/bin/env python3
"""How short a UDP socket may live and still be named: looks each datagram up as it is seen on the wire.

usage: brief.py MACHINE LOCAL_IP COMMAND...   COMMAND runs `guest.py brief` in the guest and prints what it says.
Exits 1 if another process was named, or if a socket that lived for a second was missed more than once in ten.
"""
import collections, os, re, subprocess, sys, time

machine, own, *command = sys.argv[1:]
level = int(os.environ.get("PEEK_LEVEL", 0))
wire = subprocess.Popen(["sudo", "timeout", "40", "tcpdump", "-i", "any", "-n", "-l", "-tt", "--immediate-mode", f"udp and src host {own} and dst portrange 20000-20039"],
                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
time.sleep(1)
guest = subprocess.Popen(command, stdout=subprocess.PIPE, text=True)
answers = {}
for line in wire.stdout:
    m = re.match(r"(\S+) .*IP (\S+)\.(\d+) > (\S+)\.(\d+): UDP", line)
    if not m or m[5] in answers:
        continue
    said = subprocess.run(["sudo", "sentry-peek", "who", machine, "udp", f"{m[2]}:{m[3]}", f"{m[4]}:{m[5]}"], capture_output=True, text=True).stdout
    answers[m[5]] = said, (time.time() - float(m[1])) * 1000
    if len(answers) == 40:
        break
count, wrong, late = collections.Counter(), 0, []
for line in guest.communicate()[0].splitlines():
    if not line.startswith("brief "):
        continue
    _, far, _, lives, pid = line.split()
    said, ms = answers.get(far, ("not seen on the wire", 0))
    late.append(ms)
    named = [p.split("/")[level] if p.count("/") >= level else p for p in re.findall(r"^  pid=(\S+)", said, re.M)]
    what = "named" if named == [pid] and "match=port" in said else "WRONG" if named else re.sub(r".*took_us=\d+ ", "", said, flags=re.S).strip()
    count[int(lives), what] += 1
    if what == "WRONG":
        wrong += 1
        print("WRONG", line, said)
for (lives, what), n in sorted(count.items()):
    print(f"socket closed after {lives:4} ms: {what:20} {n}")
print(f"{len(late)} datagrams; from the packet to the answer, ms: median {sorted(late)[len(late) // 2]:.0f}, max {max(late):.0f}" if late else "the guest said nothing")
sys.exit(bool(wrong) or count[1000, "named"] < 9)
