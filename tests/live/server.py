"""The outside network's servers, in the namespace `out`: server.py LOG CERT KEY
443 any address: TLS for any name, logs the name; GET /N sends N bytes of a known stream, GET /N/RATE at that many a second; POST is counted
9000: counts what it gets; with a number N in together.txt beside LOG it says "go" to N clients at once, as soon as all are there.
7000: plain TCP download, the client names the size. One line per event; time is for reading only.
It also sends a datagram from CALLER:50001 every 50 ms to each "address port" in ask.txt beside LOG, so that answers can be sent there."""
import hashlib, os, socket, ssl, sys, threading, time

LOG = open(sys.argv[1], "a", buffering=1)
def say(*a): LOG.write(f"{time.time():.3f} " + " ".join(map(str, a)) + "\n")
BLOCK = hashlib.sha256(b"rig").digest() * 2048     # 64 KiB


def stream(send, size, rate=0):
    sent, h, began = 0, hashlib.sha256(), time.monotonic()
    while sent < size:
        part = BLOCK[:min(len(BLOCK), size - sent)]
        for i in range(0, len(part), 1400 if rate else len(part)):     # slow means evenly, not in bursts
            send(part[i:i + 1400] if rate else part)
            if rate: time.sleep(max(0, began + (sent + i) / rate - time.monotonic()))
        h.update(part); sent += len(part)
    return h.hexdigest()


def tls(c, peer):
    name, size, got = [None], 0, None     # got: what a POST has brought so far
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(sys.argv[2], sys.argv[3]); ctx.num_tickets = 0
    def asked(sock, sni, _): name[0] = sni
    ctx.sni_callback = asked
    try:
        c.settimeout(20)
        with ctx.wrap_socket(c, server_side=True) as s:
            want = b""
            while b"\r\n\r\n" not in want and (d := s.recv(1 << 16)): want += d
            if want.startswith(b"POST "):
                head, _, body = want.partition(b"\r\n\r\n"); size, got = int(head.split(b"Content-Length: ")[1].split()[0]), len(body); together(s)
                while got < size and (d := s.recv(1 << 18)): got += len(d)
                s.sendall(b"%d\n" % got); return say("post", peer[0], peer[1], name[0], got, "of", size)
            size, _, rate = want.split(b" ")[1].strip(b"/").partition(b"/") if want.startswith(b"GET /") else (b"", b"", b"")
            size, rate = int(size or 0), int(rate or 0)
            s.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % size); stream(s.sendall, size, rate)
            say("tls", peer[0], peer[1], name[0], "done", size)
    except (OSError, ValueError) as e:
        if got is None: say("tls", peer[0], peer[1], name[0], type(e).__name__)
        else: say("post", peer[0], peer[1], name[0], got, "of", size, type(e).__name__)


GROUPS = {}
def together(c):
    try:
        with open(os.path.join(os.path.dirname(sys.argv[1]), "together.txt")) as f: n = int(f.read())
    except FileNotFoundError: return
    try: GROUPS.setdefault(n, threading.Barrier(n)).wait(30)
    except threading.BrokenBarrierError: GROUPS.pop(n, None); say("not all", n, "came")
    c.sendall(b"go\n")


def sink(c, peer):
    n, said, h = 0, time.monotonic(), hashlib.sha256()
    try:
        together(c)
        while d := c.recv(1 << 18):
            n += len(d); h.update(d)
            if time.monotonic() - said > 0.1: say("upload", peer[0], peer[1], n); said = time.monotonic()
        say("upload", peer[0], peer[1], n, "end", h.hexdigest()); c.sendall(b"%d %s\n" % (n, h.hexdigest().encode()))
    except OSError as e: say("upload", peer[0], peer[1], n, type(e).__name__)
    finally: c.close()


def source(c, peer):
    try:
        size = int(c.makefile("rb").readline()); d = stream(c.sendall, size); say("download", peer[0], peer[1], size, d)
        c.shutdown(socket.SHUT_WR); c.settimeout(30); c.recv(1)
    except (OSError, ValueError) as e: say("download", peer[0], peer[1], type(e).__name__)
    finally: c.close()


def serve(port, what):
    s = socket.create_server(("", port), backlog=2048)
    while True:
        c, peer = s.accept(); say("accept", port, peer[0], peer[1])
        threading.Thread(target=what, args=(c, peer), daemon=True).start()


def ask():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("198.51.100.3", 50001)); s.setblocking(False)
    path = os.path.join(os.path.dirname(sys.argv[1]), "ask.txt")
    while True:
        time.sleep(0.05)
        try:
            with open(path) as f: to = [l.split() for l in f]
            for address, port in to: s.sendto(b"anybody there", (address, int(port)))
            while True: s.recv(100)
        except (OSError, ValueError): pass


threading.Thread(target=ask, daemon=True).start()
for port, what in ((9000, sink), (7000, source), (7001, source)): threading.Thread(target=serve, args=(port, what), daemon=True).start()
say("ready"); serve(443, tls)
