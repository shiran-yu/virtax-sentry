"""Root on the node: how long is a new TAP without sentry? attach.py OUT ; runs until it is stopped.
Hears of a TAP from the kernel (RTM_NEWLINK) and asks the kernel for the programs at its tcx ingress until sentry_ingress is there.
absent_at: when it was last seen without; attached_at: first seen with it. Both on the clock of tcpdump's times."""
import ctypes, json, os, re, socket, struct, sys, threading, time

libc = ctypes.CDLL(None, use_errno=True)
def bpf(cmd, attr):
    buf = ctypes.create_string_buffer(attr, 160); r = libc.syscall(321, cmd, buf, 160)     # x86_64
    if r < 0: raise OSError(ctypes.get_errno(), "bpf")
    return r, buf.raw


NAMES = {}
def name(prog):
    if prog not in NAMES:
        fd, _ = bpf(13, struct.pack("=III", prog, 0, 0)); info = ctypes.create_string_buffer(256)
        bpf(15, struct.pack("=IIQ", fd, 256, ctypes.addressof(info))); os.close(fd)
        NAMES[prog] = info.raw[64:80].split(b"\0")[0].decode()
    return NAMES[prog]


def programs(index):
    ids = (ctypes.c_uint32 * 64)()
    _, b = bpf(16, struct.pack("=IIIIQII", index, 46, 0, 0, ctypes.addressof(ids), 64, 0))
    return [name(i) for i in ids[:struct.unpack_from("=I", b, 24)[0]]]


def follow(index, tap, born):
    upstream, absent = None, 0     # 0: it was there at the first look
    while time.monotonic_ns() - born < 20e9:
        asked = time.time_ns()
        try: there = programs(index)
        except OSError as e: say(tap=tap, index=index, absent_at=absent, ended=os.strerror(e.errno), ms=(time.monotonic_ns() - born) / 1e6); return
        t = (time.monotonic_ns() - born) / 1e6
        if upstream is None and any(p.startswith("at_the_machin") for p in there): upstream = t
        if "sentry_ingress" in there: say(tap=tap, index=index, absent_at=absent, attached_at=time.time_ns(), attached_ms=t, upstream_ms=upstream); return
        absent = asked
        time.sleep(0.0002)
    say(tap=tap, index=index, absent_at=absent, ended="never")


def say(**row): OUT.write(json.dumps(row) + "\n")


OUT = open(sys.argv[1], "a", buffering=1)
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0); s.bind((0, 1)); known = set()     # RTMGRP_LINK
while True:
    data, at, t = s.recv(1 << 16), 0, time.monotonic_ns()
    while at + 16 <= len(data):
        size, kind = struct.unpack_from("=IH", data, at)
        if kind == 16 and (m := re.search(rb"virtax-x[^\0]*", data[at:at + size])):
            index = struct.unpack_from("=i", data, at + 20)[0]
            if index not in known: known.add(index); threading.Thread(target=follow, args=(index, m[0].decode(), t), daemon=True).start()
        at += size + 3 & ~3
