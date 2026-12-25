#!/usr/bin/env python3
"""race.py PINS: two processors on one flow.

0. Two segments of an open flow at once: `Gate::top` never goes back.
1. An open flow: how often does a segment not get the lock, and what does it cost?
2. The rest of one hello sent twice at once, with a granted and with a denied name:
   what leaves names the granted one, whichever is judged first.
3. A segment that waits for the lock is judged on what its holder leaves behind."""
import mmap, os, pickle
from gate import *

GOOD, EVIL = b"ok.io", b"no.io"
KEY, ISN = flow_key(), 1000
setup()
grant(0, siphash(GOOD))
bad = 0


def both(jobs):
    """runs every job in a process on a processor of its own; they leave the line together"""
    line, out = mmap.mmap(-1, 4096), []
    for i, job in enumerate(jobs):
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.sched_setaffinity(0, {i})
            line[i] = 1
            while line[:len(jobs)] != b"\1" * len(jobs):
                pass
            os.write(w, pickle.dumps(job()))
            os._exit(0)
        os.close(w)
        out.append((pid, r))
    got = []
    for pid, r in out:
        with open(r, "rb") as f:
            got.append(pickle.loads(f.read()))
        os.waitpid(pid, 0)
    return got


def connect():
    forget(KEY)
    assert run(guest, tcp(ISN, 0, 2, b""))[0] == NEXT
    run(server, tcp(5000, ISN + 1, 0x12, b"", 443, 40000))


h, e = hello(GOOD, 1700), hello(EVIL, 1700)
connect()
assert run(guest, tcp(ISN + 1, 5001, 0x10, h))[0] == NEXT, reason()
run(server, tcp(5001, ISN + 1 + len(h), 0x10, b"\x16\3\3\0\x50\2" + bytes(80), 443, 40000))
data = tcp(ISN + 1 + len(h), 5001, 0x10, b"\x17" * 1400)
assert run(guest, data)[0] == NEXT and not slots(), reason()
end = ISN + 1 + len(h) + 1400
turn = mmap.mmap(-1, 4096)


def climb(me):
    back = 0
    for k in range(5000):
        at = end + (2 * k + me) * 100
        f = tcp(at, 5001, 0x10, b"\x17" * 100)
        turn[me] = k & 255
        while turn[1 - me] not in (k & 255, k + 1 & 255):
            pass
        if run(guest, f)[0] == NEXT:
            top = struct.unpack_from("<I", lookup(flows, KEY, 80), 20)[0]
            back += (top - at - 100) % (1 << 32) >= 1 << 31
    turn[me] = k + 1 & 255
    return back


back = sum(both([lambda: climb(0), lambda: climb(1)]))
print(f"5000 times two segments at once: {back} times the last number sent was forgotten")
bad += back != 0
connect()
run(guest, tcp(ISN + 1, 5001, 0x10, h))
run(server, tcp(5001, ISN + 1 + len(h), 0x10, b"\x16\3\3\0\x50\2" + bytes(80), 443, 40000))
assert run(guest, data)[0] == NEXT
count = get("COUNT")
busy = lambda: struct.unpack("<Q", lookup(count, struct.pack("<I", 40), 8))[0]
N = 500_000
alone = run(guest, data, N)[1]
before = busy()
together = [r[1] for r in both([lambda: run(guest, data, N)] * 2)]
lost = busy() - before
print(f"open flow, 1400 B: {alone} ns alone, {together} ns with two processors on it, {lost} of {2 * N} did not get the lock")
# A processor that is taken away while it holds the lock costs the other one's segment; TCP sends it again.
bad += lost > 2 * N // 1000

# Cut before the name, so the two copies of the rest differ in it.
cut, trials, passed, before = 40, 300, 0, busy()
for _ in range(trials):
    connect()
    assert run(guest, tcp(ISN + 1, 5001, 0x10, h[:cut]))[0] == NEXT, reason()
    f = [tcp(ISN + 1 + cut, 5001, 0x10, x[cut:]) for x in (h, e)]
    for ret, _, out in both([lambda x=x: run(guest, x) for x in f]):
        if ret == NEXT:
            passed += 1
            bad += out[54:] != h[cut:]
print(f"{trials} hellos whose rest was sent twice at once, for {GOOD.decode()} and {EVIL.decode()}: {passed} of {2 * trials} passed, "
      f"{busy() - before} did not get the lock, {bad} wrong")

# `hold` has the lock before the guest's segment is sent, and gives it back after the server's reset is noted.
connect()
run(guest, tcp(ISN + 1, 5001, 0x10, h))
run(server, tcp(5001, ISN + 1 + len(h), 0x10, b"\x16\3\3\0\x50\2" + bytes(80), 443, 40000))
assert run(guest, data)[0] == NEXT, reason()
opened, trials = lookup(flows, KEY, 80), 2000
held, line = mmap.mmap(get("HELD"), 4096), mmap.mmap(-1, 4096)


def holder():
    for k in range(trials):
        line[0] = k & 255
        while line[1] != k & 255:
            pass
        ready(get_hold, tcp(5087, 0, 4, b"", 443, 40000))()


def sender():
    said = {OK: 0, CLOSED: 0, BUSY: 0}
    for k in range(trials):
        while line[0] != k & 255:
            pass
        update(flows, KEY, opened)
        go = ready(guest, data)
        held[0] = 0
        line[1] = k & 255
        while not held[0]:
            pass
        passed = go()[0] == NEXT
        said[OK if passed else reason()] += 1
    return said


OK, CLOSED, BUSY = 0, 34, 40
get_hold = get("hold")
line[0] = line[1] = 255
said = both([holder, sender])[1]
print(f"{trials} segments sent while the server's reset was noted: {said[CLOSED]} refused as closed, {said[BUSY]} did not get the lock, "
      f"{said[OK]} judged on the state before it")
bad += said[OK] != 0 or said[CLOSED] < trials // 10
connect()
sys.exit(bad != 0)
