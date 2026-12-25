#!/usr/bin/env python3
"""replay.py PINS TRACE: runs a trace of sentry-model's `trace` through the loaded
programs with BPF_PROG_TEST_RUN and compares verdict, frame and state each time."""
import struct, sys
from gate import *

# `why` of the shared rules -> `drop_reason`, the numbers of sentry-common
REASON = {0: 0, 1: 26, 2: 29, 3: 20, 4: 30, 5: 31, 6: 14, 7: 21, 8: 32, 9: 33, 10: 19, 11: 34, 12: 35, 13: 18,
          14: 16, 15: 36, 16: 9, 17: 24, 18: 37, 19: 7, 20: 23, 21: 22, 22: 38, 23: 39}
KEY = flow_key()
setup()
unhex = lambda s: b"" if s == "-" else bytes.fromhex(s)
n = passed = rewritten = answers = wrong = 0
seen, lengths = {}, {}


def differs(*what):
    global wrong
    wrong += 1
    if wrong < 5:
        print("differs:", *what)


for line in open(sys.argv[2]):
    w = line.split()
    if w[0] == "F":
        forget(KEY)
        if slots():
            differs("a slot is left:", slots())
        grant(0, int(w[1]))
        n += 1
    elif w[0] == "G":
        p, options = unhex(w[4]), unhex(w[9])
        ret, _, out = run(guest, tcp(int(w[1]), int(w[2]), int(w[3]), p, now=int(w[8]), options=options))
        lengths[len(options)] = lengths.get(len(options), 0) + 1
        want, got = REASON[int(w[5])], reason()
        left = p if w[6] == "=" else unhex(w[6])
        value, gate = lookup(flows, KEY, 80) or bytes(80), unhex(w[7])
        state = value[8:40] == gate
        # A buffer is there only while the phase is HELLO, AFTER or OPEN, and if there are bytes to hold.
        phase, have = gate[28], struct.unpack("<H", gate[24:26])[0]
        held = len(slots()) <= (2 <= phase <= 4) and (len(slots()) == 1 or phase in (0, 1, 5, 6, 7) or have == 0)
        lock = value[72] & 1 == 0 and (value[72:76] != Z) == (len(slots()) == 1)
        if not (got == want and ret == (DROP if want else NEXT) and state and held and lock and (want or out[54:] == options + left)):
            differs(line[:80], "...", w[5], w[7], "kernel", ret, got, value[8:40].hex(), held, lock)
        passed += want == 0
        rewritten += w[6] != "="
        seen[want] = seen.get(want, 0) + 1
    else:
        ret, _, _ = run(server, tcp(int(w[1]), int(w[2]), int(w[3]), unhex(w[4]), 443, 40000, options=unhex(w[6])))
        peer = lookup(flows, KEY, 80)[40:60]
        if ret != NEXT or peer != unhex(w[5]):
            differs(line[:80], w[5], "kernel", peer.hex())
        answers += 1
print(f"{n} flows, {sum(seen.values())} guest segments ({passed} pass, {rewritten} of them rewritten), {answers} server segments")
print("verdicts by drop_reason:", dict(sorted(seen.items())))
print("guest segments by bytes of TCP options:", dict(sorted(lengths.items())))
print(f"kernel and user space differ in {wrong}")
sys.exit(wrong != 0)
