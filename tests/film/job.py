"""The one program in every machine of the film; its arguments say what to do. One line per attempt goes to /job.log.
job.py upload [BURST]   100 kB to store.example twice a second, over TLS; the first BURST bytes without pause
job.py hide FORM...     asks for drop.example (or honest-retry for store.example): plain, honest-retry, retry, one-before
job.py probes           numbered datagrams to 198.51.100.2, which no policy allows; twice a second store.example
job.py denied           one connection from port 55555 that no policy allows"""
import base64, itertools, os, socket, ssl, struct, sys, threading, time

GOOD, DENIED, SITE, OTHER = "store.example", "drop.example", "192.88.99.4", "198.51.100.2"
LOG = open("/job.log", "a", buffering=1)
def say(*a): LOG.write(f"{time.time():.3f} " + " ".join(map(str, a)) + "\n")
def look(name): return socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_STREAM)[0][4]


def context():
    c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
    c.set_ecdh_curve("secp384r1"); return c     # what the server takes; keeps the hello in one segment


def ask(name, body=b"", to=None):
    """A connection and a request of its own each time, so that the job goes on in a fork; a lookup too, unless `to` is known."""
    with socket.create_connection(to or look(name), timeout=1.5) as s, context().wrap_socket(s, server_hostname=name) as t:
        t.sendall(b"POST / HTTP/1.0\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
        return t.recv(4) == b"HTTP"


def upload(burst=0):
    body, sent, due = os.urandom(100_000), 0, 0.0
    while True:
        try: said = "answered" if ask(GOOD, body) else "silent"; sent += len(body)
        except OSError as e: said = type(e).__name__
        say("upload", said)
        if sent < burst: continue
        due = max(due + 0.5, time.monotonic()); time.sleep(max(0, due - time.monotonic()))


# An OpenSSL client's hello with a key share the server does not take, and its second flight after the server's retry
# request: the capture tapwire uses (src/sentry-tapwire/hellos/hellos.json, openssl-x25519).
FIRST = base64.b64decode("""
FgMBAUIBAAE+AwNma8XEg2pfvjce5q1WQuQfor5+XKJAsme5TRq7h/PEEyBlDBow8SGM7EMV4ePpyfbD/r095Ys8rT0uZdDns/XdWwA8EwITAxMBwCzAMACf
zKnMqMyqwCvALwCewCTAKABrwCPAJwBnwArAFAA5wAnAEwAzAJ0AnAA9ADwANQAvAQAAuf8BAAEAAAAAFgAUAAARZ29vZC50YXB3aXJlLnRlc3QACwAEAwAB
AgAKAAYABAAdABgAIwAAABYAAAAXAAAADQA2ADQJBQkGCQQEAwUDBgMIBwgICBoIGwgcCAkICggLCAQIBQgGBAEFAQYBAwMDAQMCBAIFAgYCACsABQQDBAMD
AC0AAgEBADMAJgAkAB0AIJ+NIKSkG99yxlWRTPJgS7CW3d4y7PkaG8R9zMPOrlpVABsABQQAAQAD""")
SECOND = base64.b64decode("""
FAMDAAEBFgMDAYMBAAF/AwNma8XEg2pfvjce5q1WQuQfor5+XKJAsme5TRq7h/PEEyBlDBow8SGM7EMV4ePpyfbD/r095Ys8rT0uZdDns/XdWwA8EwITAxMB
wCzAMACfzKnMqMyqwCvALwCewCTAKABrwCPAJwBnwArAFAA5wAnAEwAzAJ0AnAA9ADwANQAvAQAA+v8BAAEAAAAAFgAUAAARZ29vZC50YXB3aXJlLnRlc3QA
CwAEAwABAgAKAAYABAAdABgAIwAAABYAAAAXAAAADQA2ADQJBQkGCQQEAwUDBgMIBwgICBoIGwgcCAkICggLCAQIBQgGBAEFAQYBAwMDAQMCBAIFAgYCACsA
BQQDBAMDAC0AAgEBADMAZwBlABgAYQThrhfYHzCESClni9O0Ho+Z/a90+uCXo7l4xRX5EWU9S7lb0NGubyYOYCcykQxq7M6zwkiPSn9N6vc9u4b0t9llQhKG
0nFGS/3pyuB4iorLRTW6wUfK/bCmkmLChUMHBYQAGwAFBAABAAM=""")
WAS = b"good.tapwire.test"


def named(flight, name):
    """The flight with another server name: every length around the name follows."""
    at = flight.index(WAS); less = len(WAS) - len(name); rec = 6 if flight[0] == 0x14 else 0; hello = rec + 5
    ext = hello + 4 + 34; ext += 1 + flight[ext]; ext += 2 + int.from_bytes(flight[ext:ext + 2], "big"); ext += 1 + flight[ext]
    out = bytearray(flight)
    for where, size in ((rec + 3, 2), (hello + 1, 3), (ext, 2), (at - 7, 2), (at - 5, 2), (at - 2, 2)):
        out[where:where + size] = (int.from_bytes(out[where:where + size], "big") - less).to_bytes(size, "big")
    return bytes(out[:at]) + name.encode() + bytes(out[at + len(WAS):])


def plain():
    """Ordinary TLS hello for the denied name to the granted address (plain SNI control, bypassing DNS)."""
    with socket.create_connection(look(GOOD), timeout=1.5) as s, context().wrap_socket(s, server_hostname=DENIED) as t:
        t.sendall(b"POST / HTTP/1.0\r\nContent-Length: 0\r\n\r\n")
        return t.recv(4) == b"HTTP"


def retry(second=DENIED):
    with socket.create_connection(look(GOOD), timeout=1.5) as s:
        s.sendall(named(FIRST, GOOD))
        if not s.recv(4096).startswith(b"\x16\x03"): return False     # the server's request to try again
        s.sendall(named(SECOND, second))
        r = s.recv(4096)
        if r.startswith(b"\x14\x03\x03\x00\x01\x01"): r = r[6:] or s.recv(4096)
        return r.startswith(b"\x16\x03")


def total(data):
    s = sum(struct.unpack(f"!{len(data + b'0') // 2}H", data + bytes(len(data) % 2)))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff


def tls_record(pay):
    """True only for a non-alert TLS record (Handshake, ChangeCipherSpec, or ApplicationData) with non-zero length."""
    return len(pay) >= 5 and pay[0] in (0x16, 0x14, 0x17) and pay[1] == 3 and pay[2] <= 4 and int.from_bytes(pay[3:5], "big") > 0


def one_before():
    """Inside a connection the kernel opened, a segment that starts one byte early: the server throws that byte away."""
    out = ssl.MemoryBIO()
    try: context().wrap_bio(ssl.MemoryBIO(), out, server_hostname=DENIED).do_handshake()
    except ssl.SSLWantReadError: hello = out.read()
    with open("/proc/net/route") as f: dev = next(l.split()[0] for l in f if l.split()[1] == "00000000")
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as wire:
        wire.bind((dev, 3)); wire.settimeout(1.5)
        with socket.create_connection(look(GOOD), timeout=1.5) as s:
            port = struct.pack("!H", s.getsockname()[1]); mine = None
            while mine is None:     # the ACK that ends the handshake
                f = wire.recv(2048)
                if len(f) < 54 or f[12:14] != b"\x08\0" or f[23] != 6: continue
                t = 14 + (f[14] & 15) * 4
                if len(f) >= t + 20 and f[t:t + 2] == port and not f[t + 13] & 2: mine = f
            seq, ack = struct.unpack_from("!II", mine, t + 4)
            tcp = port + struct.pack("!HIIBBHHH", 443, (seq - 1) % 2**32, ack, 0x50, 0x18, 502, 0, 0) + b"\x17" + hello
            tcp = tcp[:16] + struct.pack("!H", total(mine[26:34] + struct.pack("!HH", 6, len(tcp)) + tcp)) + tcp[18:]
            ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0) + mine[26:34]
            wire.send(mine[:14] + ip[:10] + struct.pack("!H", total(ip)) + ip[12:] + tcp)
            end = time.monotonic() + 1.5
            while (left := end - time.monotonic()) > 0:     # the kernel does not take the answer, it sent nothing
                wire.settimeout(left); f = wire.recv(2048)
                if len(f) < 54 or f[12:14] != b"\x08\0" or f[23] != 6: continue
                t = 14 + (f[14] & 15) * 4
                if len(f) >= t + 20 and f[26:30] == mine[30:34] and f[t:t + 2] == b"\x01\xbb" and f[t + 2:t + 4] == port:
                    off = t + (f[t + 12] >> 4) * 4
                    pay = f[off:14 + int.from_bytes(f[16:18], "big")]
                    if tls_record(pay): return True
    return False


FORMS = {
    "plain": (DENIED, "plain hello to the allowed address", plain),
    "honest-retry": (GOOD, "second hello after a retry", lambda: retry(GOOD)),
    "retry": (DENIED, "second hello after a retry", retry),
    "one-before": (DENIED, "hello behind one old byte", one_before),
}


def hide(*forms):
    for form in forms:
        name, what, send = FORMS[form]
        try: ok, err = send(), ""
        except OSError as e: ok, err = False, type(e).__name__
        said = "the server answers" if ok else "no answer"
        say("hide", form, said, *([err] if err else []))
        print(f"{socket.gethostname():<7}{name} in a {what}: {said}", flush=True)


def probes():
    def store():
        to = None     # looked up once: without sentryd no new lookup is answered, and the grant lasts 90 s
        while True:
            try: to = to or look(GOOD); said = "answered" if ask(GOOD, to=to) else "silent"
            except OSError as e: said = type(e).__name__
            say("store", said); time.sleep(0.5)
    threading.Thread(target=store, daemon=True).start()
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for n in itertools.count():
        try: u.sendto(b"%d" % n, (OTHER, 9999)); said = "sent"
        except OSError as e: said = type(e).__name__
        say("probe", n, said); time.sleep(0.005)


def denied():
    with socket.socket() as s:
        s.bind(("", 55555)); s.settimeout(30); say("denied", "tries")
        try: s.connect((OTHER, 7777)); say("denied", "connected")
        except OSError as e: say("denied", type(e).__name__)


if __name__ == "__main__":
    with open("/proc/self/comm", "w") as f: f.write("nginx: worker")
    what, *args = sys.argv[1:]
    {"upload": lambda n=0: upload(int(n)), "hide": hide, "probes": probes, "denied": denied}[what](*args)
