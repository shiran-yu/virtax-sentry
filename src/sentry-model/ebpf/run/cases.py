#!/usr/bin/env python3
"""cases.py PINS: what surrounds the rules: grants, slots, the tail call, the lock."""
import time
from gate import *

ISN, bad = 1000, 0
OK, NOT_GRANTED, REUSE, BUSY = 0, 7, 31, 40
now = lambda: time.clock_gettime_ns(time.CLOCK_MONOTONIC)
h = hello(b"ok.io", 1700)


def check(what, got, want):
    global bad
    bad += got != want
    print(f"{'ok ' if got == want else 'BAD'} {what}: {got}" + ("" if got == want else f", not {want}"))


def connect(sport=40000):
    forget(flow_key(sport=sport))
    run(guest, tcp(ISN, 0, 2, b"", sport))
    run(server, tcp(5000, ISN + 1, 0x12, b"", 443, sport))


def part(a, b, sport=40000):
    run(guest, tcp(ISN + 1 + a, 5001, 0x10, h[a:b], sport))
    return reason()


def whole(sport=40000):
    connect(sport)
    return part(0, len(h), sport)


setup()
good, second = siphash(b"ok.io"), 1_000_000_000
grant(0, good)
check("a grant", whole(), OK)
grant(0, siphash(b"no.io"))
check("another name's grant", whole(), NOT_GRANTED)
delete(grants, struct.pack("<II", VID, 0))
check("no grant", whole(), NOT_GRANTED)
update(grants, struct.pack("<II", VID + 1, 0), struct.pack("<QQ", good, FOREVER) + bytes(48))
check("another machine's grant", whole(), NOT_GRANTED)
delete(grants, struct.pack("<II", VID + 1, 0))
grant(0, good, now() - 20 * second)
check("a grant that ran out 20 s ago", whole(), OK)
grant(0, good, now() - 31 * second)
check("a grant that ran out 31 s ago", whole(), NOT_GRANTED)
update(grants, struct.pack("<II", VID, 0), bytes(48) + struct.pack("<QQ", good, FOREVER))
check("a grant in the last place", whole(), OK)
grant(0, good)

# Ports whose flows begin at the same slot: eight find a place, the ninth waits for one.
first = lambda sport: ((sport << 16 ^ 443) * 0x9e3779b1 & 0xffffffff) >> 26
ports = [p for p in range(40000, 44000) if first(p) == first(40000)][:9]
for p in ports:
    connect(p)
check("nine flows with one first slot", [part(0, 900, p) for p in ports], [OK] * 8 + [BUSY])
check("slots taken", len(slots()), 8)
check("the first one's rest", part(900, len(h), ports[0]), OK)
run(server, tcp(5001, ISN + 1 + len(h), 0x10, b"\x16\3\3\0\x50\2" + bytes(80), 443, ports[0]))
run(guest, tcp(ISN + 1 + len(h), 5001, 0x10, b"\x17" * 10, ports[0]))
check("its data", reason(), OK)
check("the ninth again", part(0, 900, ports[8]), OK)
for p in ports:
    check("the rest", part(900, len(h), p), OK) if p != ports[0] else None
for p in ports:
    forget(flow_key(sport=p))
check("slots left", len(slots()), 0)

# The buffer goes while the hello is under way: nothing passes until a new connection.
connect()
part(0, 900)
delete(buffers, struct.pack("<II", VID, slots()[0]))
check("the rest without the buffer", part(900, len(h)), BUSY)
run(guest, tcp(ISN + 1_000_000, 0, 2, b"", now=60))
check("a new connection after 60 s", reason(), REUSE)
run(guest, tcp(ISN + 1_000_000, 0, 2, b"", now=61))
run(server, tcp(5000, ISN + 1_000_001, 0x12, b"", 443, 40000))
run(guest, tcp(ISN + 1_000_001, 5001, 0x10, h, now=61))
check("a new connection after 61 s", reason(), OK)

# A slot is the flow's for 30 s: then it neither reads nor removes it, as sentryd may have.
begun = lambda secs: run(guest, tcp(ISN + 1, 5001, 0x10, h[:900], now=secs))[0]
connect()
begun(100)
run(guest, tcp(ISN + 901, 5001, 0x10, h[900:], now=130))
check("the rest after 30 s", reason(), OK)
connect()
begun(100)
run(guest, tcp(ISN + 901, 5001, 0x10, h[900:], now=131))
check("the rest after 31 s", reason(), BUSY)
at = slots()
run(guest, tcp(ISN + 901, 5001, 4, b"", now=131))
check("a reset after 31 s leaves the slot to sentryd", (reason(), slots()), (OK, at))
# Another flow has the slot meanwhile.
connect()
begun(100)
slot = struct.pack("<II", VID, slots()[0])
theirs = flow_key(sport=1) + lookup(buffers, slot, SIZE["buffer"])[16:]
update(buffers, slot, theirs)
run(guest, tcp(ISN + 901, 5001, 0x10, h[900:], now=101))
check("the rest with another flow's slot", reason(), BUSY)
run(guest, tcp(ISN + 901, 5001, 4, b"", now=101))
check("a reset leaves another flow's slot", (reason(), lookup(buffers, slot, SIZE["buffer"]) == theirs), (OK, True))
delete(buffers, slot)

jump = get("SENTRY_JUMP")
delete(jump, Z)
check("no program behind the tail call", whole(), BUSY)
setup()
check("the same segment once it is back", part(0, len(h)), OK)

connect()
v = bytearray(lookup(flows, flow_key(), 80))
v[72] |= 1
update(flows, flow_key(), bytes(v))
check("a lock that nobody gives back", part(0, len(h)), BUSY)
run(server, tcp(5001, ISN + 1, 0x10, b"\x16", 443, 40000))
check("a segment of the server then, and the flow", (reason(), lookup(flows, flow_key(), 80) == bytes(v)), (BUSY, True))
forget(flow_key())
check("slots left", len(slots()), 0)
print(f"{bad} wrong")
sys.exit(bad != 0)
