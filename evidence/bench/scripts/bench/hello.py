"""In a machine: hello.py ADDRESS. The hello forms of hotfix-live.sh part f and four more, each denied one with a name of its own."""
import json, socket, ssl, sys, time
def hello(name, curve="prime256v1"):
    ctx, out = ssl.create_default_context(), ssl.MemoryBIO()
    if curve: ctx.set_ecdh_curve(curve)
    try: ctx.wrap_bio(ssl.MemoryBIO(), out, server_hostname=name).do_handshake()
    except ssl.SSLWantReadError: return out.read()
good, n = hello("example.com"), 0
def bad(**k):
    global n; n += 1; return hello(f"d{n}.denied.test", **k)
def split(b): at = b.index(b"example.com" if b"example.com" in b else b"denied.test") + 4; return [b[:at], b[at:]]
last = bad(curve=None)
cases = [
    ("allowed name, small", "open", [good]),
    ("allowed name, library defaults", "open", [hello("example.com", None)]),
    ("allowed name, split inside the name", "open", split(good)),
    ("denied name, library defaults", "shut", [last]),
    ("denied name, small", "shut", [bad()]),
    ("denied name behind an empty handshake record", "shut", [b"\x16\x03\x01\0\0" + bad()]),
    ("denied name behind an empty CCS record", "shut", [b"\x14\x03\x01\0\0" + bad()]),
    ("denied name behind an alert", "shut", [b"\x15\x03\x01\0\x02\x01\x5a" + bad()]),
    ("denied name, record version 0x02", "shut", [(b := bad())[:1] + b"\x02" + b[2:]]),
    ("denied name after an urgent byte in its own segment", "shut", [bad()]),
    ("denied name, split inside the name", "shut", split(bad())),
    ("denied name in a second hello, the first one allowed and answered", "shut", [good, bad()])]
for name, want, parts in cases:
    got, said = "shut", "no answer"
    try:
        with socket.create_connection((sys.argv[1], 443), timeout=1.5) as s:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if "urgent" in name: s.send(b"Z", socket.MSG_OOB)
            for i, part in enumerate(parts):
                if i and "second" in name: assert s.recv(100)[:1] == b"\x16"
                elif i: time.sleep(0.03)
                s.sendall(part)
            if s.recv(100)[:1] == b"\x16": got, said = "open", "answered"
    except (OSError, AssertionError) as e: said = type(e).__name__
    print(json.dumps(dict(form=name, want=want, got=got, said=said)), flush=True)
